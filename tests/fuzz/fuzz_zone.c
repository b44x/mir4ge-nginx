
/*
 * Fuzzes the scoreboard in shared memory: a tiny zone, so eviction runs
 * all the time, and a stream of operations from the input (scores, 404s,
 * dry runs, time passing, forced eviction).
 *
 * After every operation the tree and the LRU queue must hold the same
 * nodes, the tree must be ordered, and values must stay in their bounds.
 * At the end every node is freed and the slab must be back where it was
 * after the zone was set up: nothing leaks.
 *
 * Copyright (C) Michell Hoduń (b4x), https://github.com/b44x
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "fuzz_common.h"


#define FZ_ZONE_PAGES  8        /* a few hundred nodes: always full */
#define FZ_CLIENTS     64


static u_char                       *fz_shm;
static size_t                        fz_shm_size;
static ngx_http_mir4ge_loc_conf_t   *fz_lcf;


int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    fz_init_nginx();

    fz_shm_size = FZ_ZONE_PAGES * ngx_pagesize;
    FZ_CHECK(posix_memalign((void **) &fz_shm, ngx_pagesize, fz_shm_size)
             == 0);

    fz_lcf = fz_loc_conf();

    return 0;
}


/* what ngx_init_zone_pool() and the module do for a new zone */

static void
fz_zone_init(ngx_shm_zone_t *shm_zone, ngx_http_mir4ge_zone_t *zone)
{
    ngx_slab_pool_t  *sp;

    ngx_memzero(fz_shm, fz_shm_size);
    ngx_memzero(shm_zone, sizeof(ngx_shm_zone_t));

    sp = (ngx_slab_pool_t *) fz_shm;
    sp->end = fz_shm + fz_shm_size;
    sp->min_shift = 3;
    sp->addr = fz_shm;

    FZ_CHECK(ngx_shmtx_create(&sp->mutex, &sp->lock, NULL) == NGX_OK);
    ngx_slab_init(sp);

    shm_zone->shm.addr = fz_shm;
    shm_zone->shm.size = fz_shm_size;
    ngx_str_set(&shm_zone->shm.name, "fuzz");
    shm_zone->shm.log = &fz_log;
    shm_zone->data = zone;

    FZ_CHECK(ngx_http_mir4ge_init_zone(shm_zone, NULL) == NGX_OK);
}


static ngx_uint_t
fz_slab_used(ngx_slab_pool_t *sp)
{
    ngx_uint_t  i, n, used;

    n = ngx_pagesize_shift - sp->min_shift;
    used = 0;

    for (i = 0; i < n; i++) {
        used += sp->stats[i].used;
    }

    return used * 1000 + sp->pfree;
}


static ngx_http_mir4ge_node_t  *fz_prev;


/* walks the tree in order: node bounds, order, links, red-black rules */

static ngx_uint_t
fz_tree_check(ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel,
    ngx_uint_t *black)
{
    ngx_uint_t               n, in_left, bl, br;
    ngx_http_mir4ge_node_t  *mn;

    if (node == sentinel) {
        *black = 1;
        return 0;
    }

    in_left = fz_tree_check(node->left, sentinel, &bl);

    mn = (ngx_http_mir4ge_node_t *) node;

    FZ_CHECK(mn->len == 4 || mn->len == 16
             || mn->len == 4 + 1 + 12 || mn->len == 16 + 1 + 12);
    FZ_CHECK(mn->score <= NGX_HTTP_MIR4GE_THRESHOLD_MAX);

    if (mn->len > 16) {
        /* a 404 bucket: never scored, never banned */
        FZ_CHECK(mn->u.nf.period >= 1000 && mn->score == 0
                 && mn->ban_until == 0);
        FZ_CHECK(mn->u.nf.excess <= 100000ULL * 1000);

    } else {
        FZ_CHECK(mn->u.seen.period == 0);

        /* the rules hit last, none of them twice, no gaps */
        for (n = 0; n + 1 < NGX_HTTP_MIR4GE_SEEN; n++) {
            FZ_CHECK(mn->u.seen.rules[n] || mn->u.seen.rules[n + 1] == 0);
            FZ_CHECK(mn->u.seen.rules[n] == 0
                     || mn->u.seen.rules[n] != mn->u.seen.rules[n + 1]);
        }

        FZ_CHECK(mn->u.seen.rules[0] == 0
                 || mn->u.seen.rules[0] != mn->u.seen.rules[2]);
    }

    if (node->left != sentinel) {
        FZ_CHECK(node->left->parent == node);
    }

    if (node->right != sentinel) {
        FZ_CHECK(node->right->parent == node);
    }

    if (ngx_rbt_is_red(node)) {
        FZ_CHECK(ngx_rbt_is_black(node->left) && ngx_rbt_is_black(node->right));
    }

    if (fz_prev) {
        FZ_CHECK(fz_prev->node.key < node->key
                 || (fz_prev->node.key == node->key
                     && ngx_memn2cmp(fz_prev->addr, mn->addr, fz_prev->len,
                                     mn->len) <= 0));
    }

    fz_prev = mn;

    n = in_left + 1 + fz_tree_check(node->right, sentinel, &br);

    FZ_CHECK(bl == br);
    *black = bl + ngx_rbt_is_black(node);

    return n;
}


static void
fz_check(ngx_http_mir4ge_zone_t *zone)
{
    ngx_uint_t               in_tree, in_queue, black;
    ngx_queue_t             *q;
    ngx_http_mir4ge_node_t  *mn;

    fz_prev = NULL;
    in_tree = fz_tree_check(zone->sh->rbtree.root, zone->sh->rbtree.sentinel,
                            &black);
    FZ_CHECK(ngx_rbt_is_black(zone->sh->rbtree.root));

    in_queue = 0;

    for (q = ngx_queue_head(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_next(q))
    {
        FZ_CHECK(ngx_queue_next(ngx_queue_prev(q)) == q);
        mn = ngx_queue_data(q, ngx_http_mir4ge_node_t, queue);

        /* every queued node can be found in the tree */
        FZ_CHECK(ngx_http_mir4ge_find(zone, mn->addr, mn->len, mn->node.key)
                 == mn);

        in_queue++;
        FZ_CHECK(in_queue <= fz_shm_size / sizeof(ngx_http_mir4ge_node_t));
        FZ_CHECK(mn->ban_until == 0);
    }

    for (q = ngx_queue_last(&zone->sh->bans);
         q != ngx_queue_sentinel(&zone->sh->bans);
         q = ngx_queue_prev(q))
    {
        FZ_CHECK(ngx_queue_next(ngx_queue_prev(q)) == q);
        mn = ngx_queue_data(q, ngx_http_mir4ge_node_t, queue);

        FZ_CHECK(ngx_http_mir4ge_find(zone, mn->addr, mn->len, mn->node.key)
                 == mn);

        in_queue++;
        FZ_CHECK(in_queue <= fz_shm_size / sizeof(ngx_http_mir4ge_node_t));

        /* only bans, over or not, in any order */
        FZ_CHECK(mn->ban_until != 0);
    }

    FZ_CHECK(in_tree == in_queue);
}


/* bans that are not over, bans that are, and the rest */

static void
fz_count(ngx_http_mir4ge_zone_t *zone, time_t now, ngx_uint_t *n)
{
    ngx_queue_t             *q;
    ngx_http_mir4ge_node_t  *mn;

    n[0] = n[1] = n[2] = 0;

    for (q = ngx_queue_head(&zone->sh->bans);
         q != ngx_queue_sentinel(&zone->sh->bans);
         q = ngx_queue_next(q))
    {
        mn = ngx_queue_data(q, ngx_http_mir4ge_node_t, queue);
        n[mn->ban_until <= now]++;
    }

    for (q = ngx_queue_head(&zone->sh->queue);
         q != ngx_queue_sentinel(&zone->sh->queue);
         q = ngx_queue_next(q))
    {
        n[2]++;
    }
}


static void
fz_client(ngx_http_mir4ge_ctx_t *ctx, uint8_t who, ngx_flag_t dry_run,
    ngx_http_mir4ge_zone_t *zone)
{
    struct sockaddr_in6  sin6;

    /* a few IPv4 clients and a few IPv6 networks, so they meet again */

    ngx_memzero(&sin6, sizeof(sin6));

    if (who % 2) {
        struct sockaddr_in  *sin = (struct sockaddr_in *) &sin6;

        sin->sin_family = AF_INET;
        sin->sin_addr.s_addr = htonl(0x0a000000 + who % FZ_CLIENTS);

    } else {
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr.s6_addr[0] = 0x20;
        sin6.sin6_addr.s6_addr[1] = 0x01;
        sin6.sin6_addr.s6_addr[7] = (u_char) (who % FZ_CLIENTS);
        sin6.sin6_addr.s6_addr[15] = who;   /* below /64: same client */
    }

    ngx_memzero(ctx, sizeof(*ctx));
    FZ_CHECK(ngx_http_mir4ge_key((struct sockaddr *) &sin6, zone->ipv6_prefix,
                                 ctx->key, &ctx->key_len)
             == NGX_OK);

    ctx->hash = ngx_crc32_short(ctx->key, ctx->key_len);
    if (dry_run) {
        ctx->hash = ~ctx->hash;
    }

    ctx->lcf = fz_lcf;
}


/* the rules of a request, few enough to come again; returns their points */

static ngx_uint_t
fz_hits(ngx_http_mir4ge_ctx_t *ctx, ngx_uint_t n)
{
    ngx_uint_t  k, sum;

    for (k = 0, sum = 0; k < NGX_HTTP_MIR4GE_HITS; k++) {
        if (n & (1 << k)) {
            ctx->hits[k].rule = (uint32_t) (1 + k * 10 + (n >> 2) % 5);
            ctx->hits[k].score = 1 + (n + k) % 12;
            sum += ctx->hits[k].score;
        }
    }

    return sum ? sum : n;
}


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    u_char                   buf[NGX_HTTP_MIR4GE_BUCKET_LEN];
    size_t                   i;
    time_t                   now;
    uint8_t                  op, a, b;
    uint32_t                 policy[3], hash;
    ngx_int_t                rc;
    ngx_str_t                key;
    ngx_uint_t               score, baseline, was[3], is[3];
    ngx_queue_t             *q;
    ngx_shm_zone_t           shm_zone;
    ngx_http_mir4ge_ctx_t    ctx;
    ngx_http_mir4ge_zone_t   zone;

    if (size < 4) {
        return 0;
    }

    ngx_memzero(&zone, sizeof(zone));
    zone.threshold = 1 + data[0] % 30;
    zone.ban_time = 1 + data[1] % 120;
    zone.window = 1 + data[2] % 120;
    zone.ipv6_prefix = 32 + data[3] % 97;
    zone.repeat = data[0] / 30;             /* 0: off */

    fz_zone_init(&shm_zone, &zone);
    baseline = fz_slab_used(zone.shpool);

    now = 1000000;
    ngx_current_msec = 5000000;

    for (i = 4; i + 2 < size; i += 3) {

        op = data[i];
        a = data[i + 1];
        b = data[i + 2];

        switch (op % 6) {

        case 0:     /* a request is judged, with this score */
        case 1:
            fz_client(&ctx, a, b & 0x80, &zone);

            /* sometimes the zone has no memory left at all */
            fz_alloc_fail = (op % 6 == 1 && (b & 0x40));
            rc = ngx_http_mir4ge_lookup(&zone, &ctx, fz_hits(&ctx, b % 40),
                                        now, &score);
            fz_alloc_fail = 0;

            FZ_CHECK(rc == NGX_ERROR || rc == NGX_HTTP_MIR4GE_CLEAN
                     || rc == NGX_HTTP_MIR4GE_SCORED
                     || rc == NGX_HTTP_MIR4GE_BANNED_NOW
                     || rc == NGX_HTTP_MIR4GE_BANNED);
            FZ_CHECK(rc == NGX_ERROR || score <= NGX_HTTP_MIR4GE_THRESHOLD_MAX);

            /* nothing recorded: unknown, never "none" */
            FZ_CHECK((ngx_http_mir4ge_ban_state(rc)
                      == NGX_HTTP_MIR4GE_BAN_UNKNOWN) == (rc == NGX_ERROR));
            FZ_CHECK(ngx_http_mir4ge_ban_state(rc) != NGX_HTTP_MIR4GE_BAN_UNSET);

            if (rc == NGX_HTTP_MIR4GE_BANNED_NOW) {
                FZ_CHECK(score >= zone.threshold);
            }
            break;

        case 2:     /* a 404, counted as the log handler does */
            fz_client(&ctx, a, b & 0x80, &zone);
            fz_lcf->notfound_n = 1 + b % 5;
            fz_lcf->notfound_t = 1000 * (1 + (b >> 3) % 4);
            fz_lcf->notfound_score = 1 + b % 12;

            policy[0] = (uint32_t) fz_lcf->notfound_n;
            policy[1] = (uint32_t) fz_lcf->notfound_t;
            policy[2] = (uint32_t) fz_lcf->notfound_score;
            ngx_memcpy(buf, ctx.key, ctx.key_len);
            buf[ctx.key_len] = (u_char) ((b & 0x80) != 0);
            ngx_memcpy(buf + ctx.key_len + 1, policy, sizeof(policy));
            key.data = buf;
            key.len = ctx.key_len + 1 + sizeof(policy);
            hash = ngx_crc32_short(key.data, key.len);

            score = 0;
            rc = ngx_http_mir4ge_notfound(&zone, &ctx, &key, hash, now,
                                          &score);
            FZ_CHECK(score <= NGX_HTTP_MIR4GE_THRESHOLD_MAX);
            (void) rc;
            break;

        case 3:     /* time passes, seconds and milliseconds */
            now += a % 64;
            ngx_current_msec += (ngx_msec_t) b * 97;
            break;

        case 4:     /* workers' clocks disagree a little; a reload, "ban=" */
            ngx_current_msec -= (ngx_msec_t) (a % 8);
            now -= a % 3;

            if (b & 1) {
                zone.ban_time = 1 + b % 120;
            }
            break;

        default:    /* the zone runs out of memory */
            fz_count(&zone, now, was);
            ngx_http_mir4ge_expire(&zone, now, a & 1);
            fz_count(&zone, now, is);

            if (!(a & 1) || was[2]) {
                /* no ban ends early while there is anything else */
                FZ_CHECK(is[0] == was[0]);

            } else if (was[0] + was[1] <= NGX_HTTP_MIR4GE_EVICT_SCAN) {
                /* nor while there is one that is over */
                FZ_CHECK(is[0] == was[0] - (was[0] && !was[1]));
                FZ_CHECK(!was[1] || is[1] < was[1]);
            }

            FZ_CHECK(!(a & 1) || was[0] + was[1] + was[2] == 0
                     || is[0] + is[1] + is[2] < was[0] + was[1] + was[2]);
            break;
        }

        fz_check(&zone);
    }

    /* free everything: the slab must be back to its state after setup */

    while (!ngx_queue_empty(&zone.sh->queue)
           || !ngx_queue_empty(&zone.sh->bans))
    {
        q = ngx_queue_empty(&zone.sh->queue) ? ngx_queue_head(&zone.sh->bans)
                                             : ngx_queue_head(&zone.sh->queue);
        ngx_http_mir4ge_free(&zone,
                             ngx_queue_data(q, ngx_http_mir4ge_node_t, queue));
    }

    FZ_CHECK(zone.sh->rbtree.root == zone.sh->rbtree.sentinel);
    FZ_CHECK(fz_slab_used(zone.shpool) == baseline);

    return 0;
}
