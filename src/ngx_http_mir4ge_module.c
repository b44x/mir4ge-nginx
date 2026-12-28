
/*
 * mir4ge: honeypot traps and automated scanner banning for nginx.
 *
 * Copyright (C) Michell Hoduń (b4x), https://github.com/b44x
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * How it works, in short:
 *
 *   - "traps" are URIs that the site does not use
 *     (/.env, /.git/config, /wp-login.php on a site without WordPress...);
 *   - "ua" rules match User-Agent strings of known scanning tools;
 *   - "sig" rules match attack payloads in the query string and headers;
 *   - bursts of "404 Not Found" answers betray content discovery tools;
 *   - every hit adds points to the client's score, kept in shared memory;
 *   - a client whose score reaches the zone threshold is banned for a while,
 *     and banned clients can be held in a tarpit instead of getting a 403;
 *   - a trap answers with 404, or with a decoy document that is answered
 *     like a static file (headers, ranges, conditional requests).
 *
 * Security notes:
 *
 *   - the module never reads client supplied addresses itself: it uses the
 *     connection address, which is only changed by the realip module, and
 *     only for proxies listed in set_real_ip_from;
 *   - decoy documents are read once, at configuration time, with a size
 *     limit; requests can never make the module touch the filesystem;
 *   - scores and 404 counters use shared memory; when the zone is
 *     full, the least recently seen entries are evicted, and if that is not
 *     enough the module fails open (it does not block anybody);
 *   - everything taken from a request is escaped before it is logged.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#define NGX_HTTP_MIR4GE_KEY_LEN        16
/* A 404 key appends the mode and three normalized rule parameters. */
#define NGX_HTTP_MIR4GE_BUCKET_LEN     (NGX_HTTP_MIR4GE_KEY_LEN + 1          \
                                        + 3 * sizeof(uint32_t))
#define NGX_HTTP_MIR4GE_SEEN           3
#define NGX_HTTP_MIR4GE_HITS           3    /* a trap, a ua, a sig */
#define NGX_HTTP_MIR4GE_KIND_UA        100  /* beside the types of traps */
#define NGX_HTTP_MIR4GE_KIND_SIG       101
#define NGX_HTTP_MIR4GE_SCORE_MAX      1000
#define NGX_HTTP_MIR4GE_THRESHOLD_MAX  100000
#define NGX_HTTP_MIR4GE_TIME_MAX       (30 * 24 * 60 * 60)
#define NGX_HTTP_MIR4GE_FAKE_MAX       65536
#define NGX_HTTP_MIR4GE_TYPE_MAX       128
#define NGX_HTTP_MIR4GE_UA_MAX         1024
#define NGX_HTTP_MIR4GE_BASIC_MAX      4096   /* base64 of "user:password" */
#define NGX_HTTP_MIR4GE_LOG_MAX        256
#define NGX_HTTP_MIR4GE_VAR_MAX        0x0fffffffU  /* ngx_variable_value_t.len:28 */
#define NGX_HTTP_MIR4GE_EVICT_SCAN     64
#define NGX_HTTP_MIR4GE_EXPIRE_N       2
#define NGX_HTTP_MIR4GE_EVICT_N        16
#define NGX_HTTP_MIR4GE_NOMEM_LOG      60
#define NGX_HTTP_MIR4GE_REGEX_LOG      60
#define NGX_HTTP_MIR4GE_TARPIT_STEP    1000

/*
 * Every pattern is compiled with these limits in front of it.  nginx runs
 * PCRE with the library defaults (10 million steps, gigabytes of
 * backtracking memory per match), so one badly written pattern, such as
 * "(a+)+$", could make each request burn seconds of CPU.  The limits keep
 * any pattern on any input to a few milliseconds and a few megabytes.
 * The shipped rules never get near them; the fuzzing harness checks that.
 */
#if (NGX_PCRE2 && (PCRE2_MAJOR > 10 || PCRE2_MINOR >= 30))
#define NGX_HTTP_MIR4GE_REGEX_LIMITS   "(*LIMIT_MATCH=100000)(*LIMIT_HEAP=8192)"
#elif (NGX_PCRE2)
#define NGX_HTTP_MIR4GE_REGEX_LIMITS   "(*LIMIT_MATCH=100000)"
#else
#define NGX_HTTP_MIR4GE_REGEX_LIMITS   "(*LIMIT_MATCH=100000)"                \
                                       "(*LIMIT_RECURSION=10000)"
#endif

#define NGX_HTTP_MIR4GE_DEFAULT_SCORE  10

/* trap match types */
#define NGX_HTTP_MIR4GE_PREFIX         0
#define NGX_HTTP_MIR4GE_EXACT          1
#define NGX_HTTP_MIR4GE_REGEX          2

/* what to do with a banned client */
#define NGX_HTTP_MIR4GE_DENY           0
#define NGX_HTTP_MIR4GE_CLOSE          1
#define NGX_HTTP_MIR4GE_TARPIT         2

/* where signatures look */
#define NGX_HTTP_MIR4GE_IN_URI         0x01
#define NGX_HTTP_MIR4GE_IN_ARGS        0x02
#define NGX_HTTP_MIR4GE_IN_HEADERS     0x04

/* results of a scoreboard lookup */
#define NGX_HTTP_MIR4GE_CLEAN          0
#define NGX_HTTP_MIR4GE_SCORED         1
#define NGX_HTTP_MIR4GE_BANNED_NOW     2
#define NGX_HTTP_MIR4GE_BANNED         3

/* per request status, exposed as $mir4ge_status */
#define NGX_HTTP_MIR4GE_ST_NONE        0
#define NGX_HTTP_MIR4GE_ST_PASS        1
#define NGX_HTTP_MIR4GE_ST_ALLOW       2
#define NGX_HTTP_MIR4GE_ST_SCORED      3
#define NGX_HTTP_MIR4GE_ST_TRAP        4
#define NGX_HTTP_MIR4GE_ST_BAN         5
#define NGX_HTTP_MIR4GE_ST_DRY_TRAP    6
#define NGX_HTTP_MIR4GE_ST_DRY_BAN     7
#define NGX_HTTP_MIR4GE_ST_REFUSED     8

/* whether a signature named "canary" matched, as $mir4ge_canary_hit */
#define NGX_HTTP_MIR4GE_CANARY_NONE    0      /* "-": none looked at */
#define NGX_HTTP_MIR4GE_CANARY_MISS    1      /* "0" */
#define NGX_HTTP_MIR4GE_CANARY_HIT     2      /* "1" */

/* what the scoreboard said about the client, as $mir4ge_ban_state */
#define NGX_HTTP_MIR4GE_BAN_UNSET      0      /* the zone was not asked */
#define NGX_HTTP_MIR4GE_BAN_NONE       1
#define NGX_HTTP_MIR4GE_BAN_NEW        2
#define NGX_HTTP_MIR4GE_BAN_ACTIVE     3
#define NGX_HTTP_MIR4GE_BAN_UNKNOWN    4      /* the zone was full */


typedef struct {
    ngx_rbtree_node_t            node;        /* address hash by mode */
    ngx_queue_t                  queue;       /* LRU, most recent first */
    time_t                       last;
    time_t                       ban_until;
    ngx_uint_t                   score;
    union {                                   /* "period" says which */
        struct {
            uint32_t             period;      /* a 404 bucket: its lifetime
                                                 in ms, never 0 */
            uint32_t             excess;      /* 1/1000 units */
            ngx_msec_t           last;        /* last 404 */
        } nf;
        struct {
            uint32_t             period;      /* a score: 0 */
            uint32_t             rules[NGX_HTTP_MIR4GE_SEEN];
                                              /* the last ones hit */
        } seen;
    } u;
    u_char                       len;
    u_char                       addr[NGX_HTTP_MIR4GE_BUCKET_LEN];
} ngx_http_mir4ge_node_t;


typedef struct {
    ngx_rbtree_t                 rbtree;
    ngx_rbtree_node_t            sentinel;
    ngx_queue_t                  queue;       /* not banned, by last seen */
    ngx_queue_t                  bans;        /* in no order */
    time_t                       nomem_logged;
} ngx_http_mir4ge_shctx_t;


typedef struct {
    ngx_http_mir4ge_shctx_t     *sh;
    ngx_slab_pool_t             *shpool;
    ngx_str_t                    name;
    ngx_uint_t                   threshold;
    time_t                       ban_time;
    time_t                       window;
    ngx_uint_t                   ipv6_prefix;
    ngx_uint_t                   repeat;      /* points for the same rule
                                                 again, 0: all of them */
} ngx_http_mir4ge_zone_t;


typedef struct {
    ngx_str_t                    pattern;
    ngx_str_t                    name;        /* empty: the pattern */
    ngx_uint_t                   type;
    ngx_uint_t                   score;
#if (NGX_PCRE)
    ngx_regex_t                 *regex;
#endif
    ngx_str_t                    fake;        /* data == NULL: answer 404 */
    ngx_str_t                    fake_type;   /* empty: like a static file */
    time_t                       fake_mtime;
} ngx_http_mir4ge_trap_t;


typedef struct {
    ngx_str_t                    pattern;
    ngx_str_t                    name;        /* empty: the pattern */
    ngx_uint_t                   score;
#if (NGX_PCRE)
    ngx_regex_t                 *regex;
#endif
} ngx_http_mir4ge_ua_t;


typedef struct {
    ngx_str_t                    pattern;
    ngx_str_t                    name;        /* empty: the pattern */
    ngx_uint_t                   score;
    ngx_uint_t                   in;
    ngx_uint_t                   canary;      /* named "canary" */
    ngx_uint_t                   refuse;      /* 403 for this request */
#if (NGX_PCRE)
    ngx_regex_t                 *regex;
#endif
} ngx_http_mir4ge_sig_t;


typedef struct {
    ngx_flag_t                   enabled;
    ngx_msec_t                   tarpit_delay;
    ngx_uint_t                   tarpit_max;
    ngx_uint_t                   tarpit_overflow;  /* CLOSE or DENY */
    ngx_array_t                  regexes;     /* ngx_http_mir4ge_compiled_t,
                                                 of this configuration */
} ngx_http_mir4ge_main_conf_t;


typedef struct {
    ngx_str_t                    pattern;
    ngx_uint_t                   caseless;
#if (NGX_PCRE)
    ngx_regex_t                 *regex;
#endif
} ngx_http_mir4ge_compiled_t;


typedef struct {
    ngx_shm_zone_t              *shm_zone;    /* NULL: off */
    ngx_array_t                 *traps;       /* ngx_http_mir4ge_trap_t */
    ngx_array_t                 *uas;         /* ngx_http_mir4ge_ua_t */
    ngx_array_t                 *sigs;        /* ngx_http_mir4ge_sig_t */
    ngx_array_t                 *allow;       /* ngx_cidr_t */
    ngx_uint_t                   action;
    ngx_flag_t                   dry_run;
    ngx_flag_t                   stealth;
    ngx_uint_t                   notfound_n;  /* 0: off */
    ngx_msec_t                   notfound_t;
    ngx_uint_t                   notfound_score;
    ngx_str_t                    notfound_rule;
} ngx_http_mir4ge_loc_conf_t;


typedef struct {
    uint32_t                     rule;        /* 0: none */
    ngx_uint_t                   score;
} ngx_http_mir4ge_hit_t;


typedef struct {
    ngx_str_t                    uri;         /* URI before any rewrite */
    ngx_str_t                    args;        /* and its query string */
    ngx_uint_t                   status;
    ngx_uint_t                   score;
    ngx_http_mir4ge_hit_t        hits[NGX_HTTP_MIR4GE_HITS];
    ngx_http_mir4ge_loc_conf_t  *lcf;         /* where it was judged */
    const char                  *event;       /* what matched, for */
    ngx_str_t                   *rule;        /* $mir4ge_rule */
    uint32_t                     hash;
    ngx_msec_t                   tarpit_end;  /* when the tarpit lets go */
    ngx_uint_t                   canary;      /* NGX_HTTP_MIR4GE_CANARY_* */
    ngx_uint_t                   ban;         /* NGX_HTTP_MIR4GE_BAN_* */
    ngx_int_t                    refuse;      /* 0, or 403/404: never let
                                                 the application see it */
    size_t                       key_len;
    u_char                       key[NGX_HTTP_MIR4GE_KEY_LEN];
} ngx_http_mir4ge_ctx_t;


static ngx_int_t ngx_http_mir4ge_post_read_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_mir4ge_handler(ngx_http_request_t *r);
static ngx_http_mir4ge_ctx_t *ngx_http_mir4ge_get_ctx(ngx_http_request_t *r);
static ngx_http_mir4ge_ctx_t *ngx_http_mir4ge_create_ctx(
    ngx_http_request_t *r);
static void ngx_http_mir4ge_cleanup(void *data);
static ngx_int_t ngx_http_mir4ge_key(struct sockaddr *sa, ngx_uint_t prefix,
    u_char *key, size_t *len);
static ngx_http_mir4ge_trap_t *ngx_http_mir4ge_match_trap(
    ngx_http_request_t *r, ngx_array_t *traps, ngx_str_t *uri);
static ngx_http_mir4ge_ua_t *ngx_http_mir4ge_match_ua(ngx_http_request_t *r,
    ngx_array_t *uas);
static ngx_http_mir4ge_sig_t *ngx_http_mir4ge_match_sig(
    ngx_http_request_t *r, ngx_array_t *sigs, ngx_str_t *uri,
    ngx_str_t *query, ngx_uint_t *canary, ngx_http_mir4ge_sig_t **hit);
#if (NGX_PCRE)
static ngx_uint_t ngx_http_mir4ge_match_one(ngx_http_request_t *r,
    ngx_http_mir4ge_sig_t *sig, ngx_str_t *uri, ngx_str_t *query,
    ngx_str_t *args, ngx_uint_t *decoded, ngx_str_t *basic);
static void ngx_http_mir4ge_basic(ngx_http_request_t *r, ngx_str_t *out);
static ngx_int_t ngx_http_mir4ge_exec(ngx_http_request_t *r, ngx_regex_t *re,
    ngx_str_t *s, ngx_str_t *label);
static ngx_int_t ngx_http_mir4ge_decode_args(ngx_http_request_t *r,
    ngx_str_t *query, ngx_str_t *out);
#endif
static ngx_uint_t ngx_http_mir4ge_ban_state(ngx_int_t rc);
static ngx_uint_t ngx_http_mir4ge_banned_here(ngx_http_request_t *r,
    ngx_http_mir4ge_loc_conf_t *lcf, u_char *key, size_t *len,
    ngx_uint_t *score);
static ngx_int_t ngx_http_mir4ge_tarpit_full(ngx_http_request_t *r,
    ngx_http_mir4ge_main_conf_t *mcf);
static ngx_int_t ngx_http_mir4ge_forbidden(ngx_http_request_t *r);
static ngx_int_t ngx_http_mir4ge_block(ngx_http_request_t *r,
    ngx_http_mir4ge_loc_conf_t *lcf);
static void ngx_http_mir4ge_tarpit_handler(ngx_http_request_t *r);
static void ngx_http_mir4ge_tarpit_cleanup(void *data);
static ngx_int_t ngx_http_mir4ge_log_handler(ngx_http_request_t *r);
static void ngx_http_mir4ge_unlock(ngx_http_request_t *r,
    ngx_http_mir4ge_zone_t *zone, ngx_int_t rc, time_t now);
static ngx_int_t ngx_http_mir4ge_lookup(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_ctx_t *ctx, ngx_uint_t delta, time_t now, ngx_uint_t *score);
static ngx_int_t ngx_http_mir4ge_notfound(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_ctx_t *ctx, ngx_str_t *key, uint32_t hash, time_t now,
    ngx_uint_t *score);
static ngx_http_mir4ge_node_t *ngx_http_mir4ge_find(
    ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len, uint32_t hash);
static ngx_http_mir4ge_node_t *ngx_http_mir4ge_create(
    ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len, uint32_t hash,
    time_t now);
static void ngx_http_mir4ge_refresh(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_node_t *mn, time_t now);
static ngx_int_t ngx_http_mir4ge_add(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_node_t *mn, ngx_uint_t delta, ngx_http_mir4ge_hit_t *hits,
    time_t now, ngx_uint_t *score);
static void ngx_http_mir4ge_expire(ngx_http_mir4ge_zone_t *zone, time_t now,
    ngx_uint_t force);
static void ngx_http_mir4ge_free(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_node_t *mn);
static ngx_int_t ngx_http_mir4ge_send_fake(ngx_http_request_t *r,
    ngx_http_mir4ge_trap_t *trap);
static void ngx_http_mir4ge_log(ngx_http_request_t *r, ngx_uint_t level,
    const char *event, ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len,
    ngx_uint_t score, ngx_str_t *rule, ngx_uint_t banned, ngx_flag_t dry_run);
static ngx_int_t ngx_http_mir4ge_escape(ngx_pool_t *pool, ngx_str_t *src,
    ngx_str_t *dst);

static void ngx_http_mir4ge_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel);
static ngx_int_t ngx_http_mir4ge_init_zone(ngx_shm_zone_t *shm_zone,
    void *data);

static ngx_int_t ngx_http_mir4ge_status_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_mir4ge_score_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_mir4ge_rule_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_mir4ge_canary_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_mir4ge_ban_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data);
static ngx_int_t ngx_http_mir4ge_parse_name(ngx_conf_t *cf, ngx_str_t *value,
    ngx_str_t *name);

static char *ngx_http_mir4ge_zone(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge(ngx_conf_t *cf, ngx_command_t *cmd, void *conf);
static char *ngx_http_mir4ge_trap(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge_ua(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge_sig(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge_notfound_conf(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge_tarpit(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static char *ngx_http_mir4ge_allow(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_mir4ge_parse_score(ngx_str_t *value);
static char *ngx_http_mir4ge_init_main_conf(ngx_conf_t *cf, void *conf);
static char *ngx_http_mir4ge_read_fake(ngx_conf_t *cf, ngx_str_t *name,
    ngx_str_t *body, time_t *mtime);
#if (NGX_PCRE)
static ngx_regex_t *ngx_http_mir4ge_regex(ngx_conf_t *cf, ngx_str_t *pattern,
    ngx_uint_t caseless);
#endif

static ngx_int_t ngx_http_mir4ge_add_variables(ngx_conf_t *cf);
static void *ngx_http_mir4ge_create_main_conf(ngx_conf_t *cf);
static void *ngx_http_mir4ge_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_mir4ge_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static ngx_int_t ngx_http_mir4ge_init(ngx_conf_t *cf);


static ngx_conf_enum_t  ngx_http_mir4ge_actions[] = {
    { ngx_string("deny"), NGX_HTTP_MIR4GE_DENY },
    { ngx_string("close"), NGX_HTTP_MIR4GE_CLOSE },
    { ngx_string("tarpit"), NGX_HTTP_MIR4GE_TARPIT },
    { ngx_null_string, 0 }
};


static ngx_command_t  ngx_http_mir4ge_commands[] = {

    { ngx_string("mir4ge_zone"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_1MORE,
      ngx_http_mir4ge_zone,
      0,
      0,
      NULL },

    { ngx_string("mir4ge"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_mir4ge,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_trap"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_mir4ge_trap,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_ua"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE123,
      ngx_http_mir4ge_ua,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_sig"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_1MORE,
      ngx_http_mir4ge_sig,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_notfound"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE12,
      ngx_http_mir4ge_notfound_conf,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_tarpit"),
      NGX_HTTP_MAIN_CONF|NGX_CONF_TAKE123,
      ngx_http_mir4ge_tarpit,
      NGX_HTTP_MAIN_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_allow"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_http_mir4ge_allow,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

    { ngx_string("mir4ge_action"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_TAKE1,
      ngx_conf_set_enum_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mir4ge_loc_conf_t, action),
      &ngx_http_mir4ge_actions },

    { ngx_string("mir4ge_dry_run"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mir4ge_loc_conf_t, dry_run),
      NULL },

    { ngx_string("mir4ge_stealth"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_CONF_FLAG,
      ngx_conf_set_flag_slot,
      NGX_HTTP_LOC_CONF_OFFSET,
      offsetof(ngx_http_mir4ge_loc_conf_t, stealth),
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_mir4ge_module_ctx = {
    ngx_http_mir4ge_add_variables,         /* preconfiguration */
    ngx_http_mir4ge_init,                  /* postconfiguration */

    ngx_http_mir4ge_create_main_conf,      /* create main configuration */
    ngx_http_mir4ge_init_main_conf,        /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_mir4ge_create_loc_conf,       /* create location configuration */
    ngx_http_mir4ge_merge_loc_conf         /* merge location configuration */
};


ngx_module_t  ngx_http_mir4ge_module = {
    NGX_MODULE_V1,
    &ngx_http_mir4ge_module_ctx,           /* module context */
    ngx_http_mir4ge_commands,              /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_variable_t  ngx_http_mir4ge_vars[] = {

    { ngx_string("mir4ge_status"), NULL,
      ngx_http_mir4ge_status_variable, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("mir4ge_score"), NULL,
      ngx_http_mir4ge_score_variable, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("mir4ge_rule"), NULL,
      ngx_http_mir4ge_rule_variable, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("mir4ge_canary_hit"), NULL,
      ngx_http_mir4ge_canary_variable, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

    { ngx_string("mir4ge_ban_state"), NULL,
      ngx_http_mir4ge_ban_variable, 0, NGX_HTTP_VAR_NOCACHEABLE, 0 },

      ngx_http_null_variable
};


/* requests held in the tarpit by this worker */
static ngx_uint_t  ngx_http_mir4ge_tarpits;

/* when this worker last logged a full tarpit */
static time_t      ngx_http_mir4ge_tarpit_logged;

#if (NGX_PCRE)
/* when this worker last logged a failed match */
static time_t      ngx_http_mir4ge_regex_logged;
#endif


/* indexed by NGX_HTTP_MIR4GE_ST_* */
static ngx_str_t  ngx_http_mir4ge_status_text[] = {
    ngx_null_string,
    ngx_string("pass"),
    ngx_string("allow"),
    ngx_string("scored"),
    ngx_string("trap"),
    ngx_string("ban"),
    ngx_string("dry_trap"),
    ngx_string("dry_ban"),
    ngx_string("refused")
};


/* indexed by NGX_HTTP_MIR4GE_CANARY_* */
static ngx_str_t  ngx_http_mir4ge_canary_text[] = {
    ngx_string("-"),
    ngx_string("0"),
    ngx_string("1")
};


/* indexed by NGX_HTTP_MIR4GE_BAN_* */
static ngx_str_t  ngx_http_mir4ge_ban_text[] = {
    ngx_null_string,
    ngx_string("none"),
    ngx_string("new"),
    ngx_string("active"),
    ngx_string("unknown")
};


/*
 * Runs before server level rewrites and remembers the URI the client asked
 * for, so that a rewrite cannot hide a trap.  The client address is not
 * used here: realip may not have run yet.
 */

static ngx_int_t
ngx_http_mir4ge_post_read_handler(ngx_http_request_t *r)
{
    /* internal redirects never start from the post-read phase */

    if (r != r->main) {
        return NGX_DECLINED;
    }

    if (ngx_http_mir4ge_get_ctx(r) == NULL
        && ngx_http_mir4ge_create_ctx(r) == NULL)
    {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    return NGX_DECLINED;
}


/*
 * The same rule in every server, after a reload and for the workers of before
 * it, whatever its place in the configuration: what it says, not a number.
 */

static uint32_t
ngx_http_mir4ge_rule_id(ngx_str_t *pattern, ngx_uint_t kind)
{
    u_char    k;
    uint32_t  id;

    k = (u_char) kind;

    ngx_crc32_init(id);
    ngx_crc32_update(&id, pattern->data, pattern->len);
    ngx_crc32_update(&id, &k, 1);
    ngx_crc32_final(id);

    return id ? id : 1;
}


/*
 * The points of a request: those of each rule, or "repeat" for a rule the
 * client hit before.  Then puts the rules in front of the last few, which are
 * kept.  All are looked up first, or the new ones would push out one that is
 * hit again by the same request.
 */

static ngx_uint_t
ngx_http_mir4ge_points(uint32_t *seen, ngx_http_mir4ge_hit_t *hits,
    ngx_uint_t repeat)
{
    ngx_uint_t  i, k, points;

    points = 0;

    for (k = 0; k < NGX_HTTP_MIR4GE_HITS; k++) {

        if (hits[k].rule == 0) {
            continue;
        }

        for (i = 0; i < NGX_HTTP_MIR4GE_SEEN; i++) {
            if (seen[i] == hits[k].rule) {
                break;
            }
        }

        points += i == NGX_HTTP_MIR4GE_SEEN ? hits[k].score
                                            : ngx_min(hits[k].score, repeat);
    }

    for (k = 0; k < NGX_HTTP_MIR4GE_HITS; k++) {

        if (hits[k].rule == 0) {
            continue;
        }

        for (i = 0; i < NGX_HTTP_MIR4GE_SEEN - 1; i++) {
            if (seen[i] == hits[k].rule) {
                break;
            }
        }

        for ( /* void */ ; i > 0; i--) {
            seen[i] = seen[i - 1];
        }

        seen[0] = hits[k].rule;
    }

    return points;
}


static ngx_int_t
ngx_http_mir4ge_handler(ngx_http_request_t *r)
{
    u_char                       key[NGX_HTTP_MIR4GE_KEY_LEN];
    size_t                       key_len;
    time_t                       now;
    ngx_int_t                    rc;
    ngx_str_t                   *rule;
    ngx_uint_t                   delta, score, banned, refuse;
    const char                  *event;
    ngx_http_mir4ge_ua_t        *ua;
    ngx_http_mir4ge_sig_t       *sig, *canary;
    ngx_http_mir4ge_ctx_t       *ctx;
    ngx_http_mir4ge_trap_t      *trap;
    ngx_http_mir4ge_zone_t      *zone;
    ngx_http_mir4ge_loc_conf_t  *lcf;

    /*
     * Each request sent by the client is judged once.  Subrequests were
     * made by the server.  Internal redirects (index, try_files, error_page)
     * find the context of the first pass, already judged, in the pool
     * cleanup.  Note that r->internal cannot be used to tell them apart:
     * nginx also sets it on every "rewrite", and skipping rewritten
     * requests would let banned clients through.
     *
     * The 403 of a banned client goes on to the site's error page, as does
     * the 404 of a trap.  Were that page made by the application
     * ("error_page 403 = @app", /index.php), or a static page to pull
     * something from it (an SSI include), the request would reach the
     * application after all: where it would be handed to a content handler
     * (proxy_pass, fastcgi_pass and the like, also through the "if" blocks
     * of their location), it gets nginx's bare page instead, whether or not
     * mir4ge is on there.  Static pages still answer.
     */

    ctx = NULL;

    if (r != r->main || r->internal) {
        ctx = ngx_http_mir4ge_get_ctx(r->main);

        if (ctx && ctx->refuse && r->content_handler) {
            /* nor another error page, should it loop back here */
            r->error_page = 1;
            return ctx->refuse;
        }

        if (r != r->main) {

            /*
             * Not judged, but a subrequest (an SSI include, auth_request,
             * mirror) of a request judged in a dry run, with another zone
             * or not at all does not take a client a zone banned to the
             * content handler of a location enforcing that zone.
             */

            lcf = ngx_http_get_module_loc_conf(r, ngx_http_mir4ge_module);

            if (ctx && r->content_handler && lcf->shm_zone && !lcf->dry_run
                && (ctx->lcf == NULL || ctx->lcf->dry_run
                    || ctx->lcf->shm_zone != lcf->shm_zone)
                && ngx_http_mir4ge_banned_here(r, lcf, key, &key_len, &score))
            {
                ngx_http_mir4ge_log(r,
                                (ctx->canary == NGX_HTTP_MIR4GE_CANARY_HIT)
                                ? NGX_LOG_WARN : NGX_LOG_INFO,
                                "blocked", lcf->shm_zone->data, key, key_len,
                                score, NULL, 1, 0);
                r->error_page = 1;
                return ngx_http_mir4ge_forbidden(r);
            }

            return NGX_DECLINED;
        }
    }

    lcf = ngx_http_get_module_loc_conf(r, ngx_http_mir4ge_module);

    if (lcf->shm_zone == NULL) {
        return NGX_DECLINED;
    }

    if (ctx == NULL) {
        ctx = ngx_http_mir4ge_get_ctx(r);
    }

    if (ctx == NULL) {
        ctx = ngx_http_mir4ge_create_ctx(r);
        if (ctx == NULL) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    if (ctx->status != NGX_HTTP_MIR4GE_ST_NONE) {

        /*
         * Judged already.  If that was in a dry run, with another zone or
         * by a location that let the client in (mir4ge_allow), a location
         * that enforces this zone still stops the clients this zone has
         * banned, unless its own mir4ge_allow lets them in: a "try_files
         * ... /index.php" from a location under observation, or trusting
         * its client, must not take them to the application.  Once
         * refused, the way on to the error page is not judged again.
         * Without ctx->lcf the client was let in or has no IP address.
         */

        if (!lcf->dry_run && !ctx->refuse
            && (ctx->lcf == NULL || ctx->lcf->dry_run
                || ctx->lcf->shm_zone != lcf->shm_zone)
            && ngx_http_mir4ge_banned_here(r, lcf, key, &key_len, &score))
        {
            ngx_http_mir4ge_log(r, (ctx->canary == NGX_HTTP_MIR4GE_CANARY_HIT)
                                   ? NGX_LOG_WARN : NGX_LOG_INFO,
                                "blocked", lcf->shm_zone->data, key, key_len,
                                score, NULL, 1, 0);

            ctx->status = NGX_HTTP_MIR4GE_ST_BAN;
            ctx->score = score;
            ctx->ban = NGX_HTTP_MIR4GE_BAN_ACTIVE;
            ctx->refuse = NGX_HTTP_FORBIDDEN;

            return ngx_http_mir4ge_block(r, lcf);
        }

        return NGX_DECLINED;
    }

    if (lcf->allow
        && ngx_cidr_match(r->connection->sockaddr, lcf->allow) == NGX_OK)
    {
        ctx->status = NGX_HTTP_MIR4GE_ST_ALLOW;
        return NGX_DECLINED;
    }

    zone = lcf->shm_zone->data;

    if (ngx_http_mir4ge_key(r->connection->sockaddr, zone->ipv6_prefix,
                            ctx->key, &ctx->key_len)
        != NGX_OK)
    {
        /* unix sockets and other non-IP clients are not scored */
        ctx->status = NGX_HTTP_MIR4GE_ST_PASS;
        return NGX_DECLINED;
    }

    /* remembered for the log phase, where 404 answers are counted */
    ctx->lcf = lcf;

    /*
     * A dry run and enforcement can share a zone, even across a reload.
     * Complementing the hash gives the same address two distinct tree
     * keys. The full address still breaks ties between different clients.
     * Reuse this key when counting 404s in the log phase.
     */
    ctx->hash = ngx_crc32_short(ctx->key, ctx->key_len);
    if (lcf->dry_run) {
        ctx->hash = ~ctx->hash;
    }

    trap = ngx_http_mir4ge_match_trap(r, lcf->traps, &ctx->uri);
    ua = ngx_http_mir4ge_match_ua(r, lcf->uas);
    sig = ngx_http_mir4ge_match_sig(r, lcf->sigs, &ctx->uri, &ctx->args,
                                    &ctx->canary, &canary);

    /*
     * A stolen decoy secret counts whatever else matched first: its points
     * are added once, and it names the rule unless a trap matched.
     * Otherwise a payload that comes first in the same request (an agent
     * fuzzing parameters with the key it found) would keep it from banning.
     */

    delta = (trap ? trap->score : 0) + (ua ? ua->score : 0)
            + (sig ? sig->score : 0)
            + ((canary && canary != sig) ? canary->score : 0);

    refuse = (sig && sig->refuse);

    if (zone->repeat && !canary) {
        /* with a canary all points count, however often it comes */

        if (trap) {
            ctx->hits[0].rule = ngx_http_mir4ge_rule_id(&trap->pattern,
                                                        trap->type);
            ctx->hits[0].score = trap->score;
        }

        if (ua) {
            ctx->hits[1].rule = ngx_http_mir4ge_rule_id(&ua->pattern,
                                                   NGX_HTTP_MIR4GE_KIND_UA);
            ctx->hits[1].score = ua->score;
        }

        if (sig) {
            ctx->hits[2].rule = ngx_http_mir4ge_rule_id(&sig->pattern,
                                                   NGX_HTTP_MIR4GE_KIND_SIG);
            ctx->hits[2].score = sig->score;
        }
    }

    if (canary) {
        sig = canary;
    }

    now = ngx_time();

    ngx_shmtx_lock(&zone->shpool->mutex);

    rc = ngx_http_mir4ge_lookup(zone, ctx, delta, now, &score);

    ngx_http_mir4ge_unlock(r, zone, rc, now);

    ctx->ban = ngx_http_mir4ge_ban_state(rc);

    if (rc == NGX_ERROR) {
        /* the zone is full: fail open, but traps still answer as traps */
        rc = NGX_HTTP_MIR4GE_SCORED;
        score = delta;
    }

    ctx->score = score;

    if (rc == NGX_HTTP_MIR4GE_BANNED) {

        /* a banned client using a stolen secret is worth a warning */

        ngx_http_mir4ge_log(r, canary ? NGX_LOG_WARN : NGX_LOG_INFO,
                            "blocked", zone, ctx->key, ctx->key_len, score,
                            NULL, 1, lcf->dry_run);

        if (lcf->dry_run) {
            ctx->status = NGX_HTTP_MIR4GE_ST_DRY_BAN;
            return NGX_DECLINED;
        }

        ctx->status = NGX_HTTP_MIR4GE_ST_BAN;
        ctx->refuse = NGX_HTTP_FORBIDDEN;

        return ngx_http_mir4ge_block(r, lcf);
    }

    if (trap) {
        event = "trap";
        rule = trap->name.len ? &trap->name : &trap->pattern;

    } else if (sig) {
        event = "sig";
        rule = sig->name.len ? &sig->name : &sig->pattern;

    } else if (ua) {
        event = "ua";
        rule = ua->name.len ? &ua->name : &ua->pattern;

    } else {
        ctx->status = NGX_HTTP_MIR4GE_ST_PASS;
        return NGX_DECLINED;
    }

    banned = (rc == NGX_HTTP_MIR4GE_BANNED_NOW);

    ctx->event = event;
    ctx->rule = rule;

    ngx_http_mir4ge_log(r, NGX_LOG_WARN, event, zone, ctx->key, ctx->key_len,
                        score, rule, banned, lcf->dry_run);

    if (trap) {

        if (lcf->dry_run) {
            ctx->status = NGX_HTTP_MIR4GE_ST_DRY_TRAP;
            return NGX_DECLINED;
        }

        ctx->status = NGX_HTTP_MIR4GE_ST_TRAP;

        /*
         * A trap answers like a missing page, through the site's error
         * page.  But a payload that got its sender banned, or one of a
         * signature with "refuse", never reaches the application, trap or
         * not: neither through its error page, nor in stealth mode.
         */

        if ((banned && sig) || refuse) {
            ctx->refuse = NGX_HTTP_NOT_FOUND;
        }

        /*
         * Judged on the way to an error page: the location answered the
         * request itself ("return 404", "try_files ... =404"...), so the
         * site's error page is the answer, as for any other such path.  A
         * decoy with the error status, or a 404 of our own (nginx's bare
         * page, the error page being used up), would make trap paths stand
         * out.  A page the application would make is not made for a client
         * this request banned: nginx's own, with the status it was for.
         */

        if (r->err_status) {

            if (ctx->refuse && r->content_handler) {
                r->error_page = 1;

                /* "error_page 404 =200 @app": not a status to refuse with */
                return (r->err_status >= NGX_HTTP_BAD_REQUEST)
                       ? (ngx_int_t) r->err_status
                       : (ngx_int_t) ctx->refuse;
            }

            return NGX_DECLINED;
        }

        /*
         * Even when this hit got the client banned, it receives the trap
         * answer: a decoy is worth more than a closed connection.
         *
         * A decoy is only given for the very path of its trap, with the
         * same case, as a real file would be: "/.env.x" or "/.ENV" for a
         * "= /.env" decoy get the answer of a missing file, otherwise one
         * odd request would tell a honeypot from a real server.
         */

        if (trap->fake.data
            && ctx->uri.len == trap->pattern.len
            && ngx_strncmp(ctx->uri.data, trap->pattern.data, ctx->uri.len)
               == 0)
        {
            ngx_http_finalize_request(r, ngx_http_mir4ge_send_fake(r, trap));
            return NGX_DONE;
        }

        /*
         * In stealth mode the site answers a trap as it answers any other
         * URI (a 404 page, an SPA fallback...), so trap paths cannot be told
         * from the rest.  The price: a real file at a trap path is served.
         */

        return (lcf->stealth && !ctx->refuse) ? NGX_DECLINED
                                              : NGX_HTTP_NOT_FOUND;
    }

    if (!banned) {
        ctx->status = NGX_HTTP_MIR4GE_ST_SCORED;

        if (refuse && !lcf->dry_run) {
            ctx->status = NGX_HTTP_MIR4GE_ST_REFUSED;
            /* this request, not the client: nor through an error page */
            ctx->refuse = NGX_HTTP_FORBIDDEN;
            return ngx_http_mir4ge_forbidden(r);
        }

        return NGX_DECLINED;
    }

    if (lcf->dry_run) {
        ctx->status = NGX_HTTP_MIR4GE_ST_DRY_BAN;
        return NGX_DECLINED;
    }

    /* an attack payload that got its sender banned never reaches the site */

    ctx->status = NGX_HTTP_MIR4GE_ST_BAN;
    ctx->refuse = NGX_HTTP_FORBIDDEN;

    return ngx_http_mir4ge_block(r, lcf);
}


/*
 * A 403 for this client alone: no cache may keep it and give it to others.
 * The header stays when the site's error page answers.  It is only put on the
 * list, not in headers_out.cache_control, where "expires" in the location of
 * that page would write over it.  A trap's 404 does not get it: that would
 * tell a trap from a missing page.
 *
 * In a subrequest (auth_request, an SSI include) it is the answer to the
 * client that depends on who asks.
 */

static ngx_int_t
ngx_http_mir4ge_forbidden(ngx_http_request_t *r)
{
    ngx_table_elt_t  *h;

    if (r->main->header_sent) {
        return NGX_HTTP_FORBIDDEN;
    }

    h = ngx_list_push(&r->main->headers_out.headers);
    if (h == NULL) {
        return NGX_HTTP_CLOSE;
    }

    h->hash = 1;
    ngx_str_set(&h->key, "Cache-Control");
    ngx_str_set(&h->value, "no-store");
#if (nginx_version >= 1023000)
    h->next = NULL;
#endif

    return NGX_HTTP_FORBIDDEN;
}


/*
 * Banned clients get 403, a closed connection, or the tarpit: the request
 * is held for a random 50% to 100% of the tarpit delay and then the
 * connection is closed without an answer, like an overloaded server would.
 * A held request costs its memory and a timer, woken once a second.  Each
 * worker holds at most "max" of them and answers beyond that as "overflow"
 * says, so the tarpit itself holds at most workers x "max" requests; during
 * a reload the old workers count theirs apart.  This bounds what the
 * tarpit costs: it does not shield nginx from connection floods, which
 * worker_connections and the limits in front of nginx are for.
 */

static ngx_int_t
ngx_http_mir4ge_block(ngx_http_request_t *r, ngx_http_mir4ge_loc_conf_t *lcf)
{
    ngx_msec_t                    delay;
    ngx_event_t                  *wev;
    ngx_pool_cleanup_t           *cln;
    ngx_http_mir4ge_ctx_t        *ctx;
    ngx_http_mir4ge_main_conf_t  *mcf;

    /*
     * Judged on the way to an error page, the request carries the error's
     * status, which $status logs first.  A dropped client is sent nothing:
     * the log says 444, as for any other.
     */

    if (lcf->action != NGX_HTTP_MIR4GE_DENY) {
        r->err_status = 0;
    }

    switch (lcf->action) {

    case NGX_HTTP_MIR4GE_CLOSE:
        return NGX_HTTP_CLOSE;

    case NGX_HTTP_MIR4GE_TARPIT:
        break;

    default:
        return ngx_http_mir4ge_forbidden(r);
    }

    mcf = ngx_http_get_module_main_conf(r, ngx_http_mir4ge_module);
    ctx = ngx_http_mir4ge_get_ctx(r);

    if (ctx == NULL || ngx_http_mir4ge_tarpits >= mcf->tarpit_max) {
        return ngx_http_mir4ge_tarpit_full(r, mcf);
    }

    cln = ngx_pool_cleanup_add(r->pool, 0);
    if (cln == NULL) {
        return NGX_HTTP_CLOSE;
    }

    cln->handler = ngx_http_mir4ge_tarpit_cleanup;
    ngx_http_mir4ge_tarpits++;

    delay = mcf->tarpit_delay / 2
            + (ngx_msec_t) ngx_random() % (mcf->tarpit_delay / 2 + 1);

    ctx->tarpit_end = ngx_current_msec + delay;

    /* as limit_req does: a client may have left already, with no event due */

    if (r->connection->read->ready) {
        ngx_post_event(r->connection->read, &ngx_posted_events);

    } else if (ngx_handle_read_event(r->connection->read, 0) != NGX_OK) {
        return NGX_HTTP_CLOSE;
    }

    r->read_event_handler = ngx_http_test_reading;
    r->write_event_handler = ngx_http_mir4ge_tarpit_handler;

    /*
     * The delay is waited out a second at a time: when the worker shuts
     * down (reload, quit), held clients are let go at the next step and
     * their connections closed the regular way, not after the whole delay
     * and not left open behind an exiting worker.
     */

    wev = r->connection->write;
    wev->delayed = 1;
    ngx_add_timer(wev, ngx_min(delay, NGX_HTTP_MIR4GE_TARPIT_STEP));

    return NGX_AGAIN;
}


/*
 * Whether the zone of LCF holds an enforcement ban for this client: only
 * looked up, nothing is scored or created.
 */

static ngx_uint_t
ngx_http_mir4ge_banned_here(ngx_http_request_t *r,
    ngx_http_mir4ge_loc_conf_t *lcf, u_char *key, size_t *len,
    ngx_uint_t *score)
{
    uint32_t                 hash;
    ngx_uint_t               banned;
    ngx_http_mir4ge_node_t  *mn;
    ngx_http_mir4ge_zone_t  *zone;

    if (lcf->allow
        && ngx_cidr_match(r->connection->sockaddr, lcf->allow) == NGX_OK)
    {
        return 0;
    }

    zone = lcf->shm_zone->data;

    if (ngx_http_mir4ge_key(r->connection->sockaddr, zone->ipv6_prefix, key,
                            len)
        != NGX_OK)
    {
        return 0;
    }

    hash = ngx_crc32_short(key, *len);

    ngx_shmtx_lock(&zone->shpool->mutex);

    mn = ngx_http_mir4ge_find(zone, key, *len, hash);
    banned = (mn && mn->ban_until > ngx_time());
    *score = mn ? mn->score : 0;

    ngx_shmtx_unlock(&zone->shpool->mutex);

    return banned;
}


/* $mir4ge_ban_state of a lookup result: unknown when nothing was recorded */

static ngx_uint_t
ngx_http_mir4ge_ban_state(ngx_int_t rc)
{
    switch (rc) {

    case NGX_ERROR:
        return NGX_HTTP_MIR4GE_BAN_UNKNOWN;

    case NGX_HTTP_MIR4GE_BANNED_NOW:
        return NGX_HTTP_MIR4GE_BAN_NEW;

    case NGX_HTTP_MIR4GE_BANNED:
        return NGX_HTTP_MIR4GE_BAN_ACTIVE;

    default:
        return NGX_HTTP_MIR4GE_BAN_NONE;
    }
}


/*
 * The tarpit is full: the connection is dropped or, with overflow=deny, the
 * request gets nginx's bare 403, which nobody may keep and which costs no
 * more: not the site's error page.  Logged at most once a minute.
 */

static ngx_int_t
ngx_http_mir4ge_tarpit_full(ngx_http_request_t *r,
    ngx_http_mir4ge_main_conf_t *mcf)
{
    time_t  now;

    now = ngx_time();

    if (now - ngx_http_mir4ge_tarpit_logged >= NGX_HTTP_MIR4GE_NOMEM_LOG) {
        ngx_http_mir4ge_tarpit_logged = now;

        ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                      "mir4ge: tarpit full, %ui held by this worker: %s",
                      mcf->tarpit_max,
                      (mcf->tarpit_overflow == NGX_HTTP_MIR4GE_DENY)
                      ? "denying" : "dropping");
    }

    if (mcf->tarpit_overflow != NGX_HTTP_MIR4GE_DENY) {
        return NGX_HTTP_CLOSE;
    }

    r->error_page = 1;

    return ngx_http_mir4ge_forbidden(r);
}


static void
ngx_http_mir4ge_tarpit_handler(ngx_http_request_t *r)
{
    ngx_event_t            *wev;
    ngx_msec_int_t          left;
    ngx_http_mir4ge_ctx_t  *ctx;

    wev = r->connection->write;

    if (wev->delayed) {
        /* woken up before the timer */
        if (ngx_handle_write_event(wev, 0) != NGX_OK) {
            ngx_http_finalize_request(r, NGX_HTTP_CLOSE);
        }

        return;
    }

    ctx = ngx_http_mir4ge_get_ctx(r);

    if (ctx && !ngx_exiting) {
        left = (ngx_msec_int_t) (ctx->tarpit_end - ngx_current_msec);

        if (left > 0) {
            wev->delayed = 1;
            ngx_add_timer(wev, ngx_min((ngx_msec_t) left,
                                       NGX_HTTP_MIR4GE_TARPIT_STEP));
            return;
        }
    }

    ngx_http_finalize_request(r, NGX_HTTP_CLOSE);
}


static void
ngx_http_mir4ge_tarpit_cleanup(void *data)
{
    ngx_http_mir4ge_tarpits--;
}


/*
 * Log phase: counts "404 Not Found" answers per client in a leaky bucket.
 * "mir4ge_notfound 50/10s" lets a client have 50 of them at once and then
 * 50 every 10 seconds. An overflow adds the configured score.
 */

static ngx_int_t
ngx_http_mir4ge_log_handler(ngx_http_request_t *r)
{
    u_char                       buf[NGX_HTTP_MIR4GE_BUCKET_LEN];
    uint32_t                     policy[3], hash;
    ngx_str_t                    key;
    time_t                       now;
    ngx_int_t                    rc;
    ngx_uint_t                   score;
    ngx_http_mir4ge_ctx_t       *ctx;
    ngx_http_mir4ge_zone_t      *zone;
    ngx_http_mir4ge_loc_conf_t  *lcf;

    if (r != r->main || r->headers_out.status != NGX_HTTP_NOT_FOUND) {
        return NGX_OK;
    }

    ctx = ngx_http_mir4ge_get_ctx(r);

    if (ctx == NULL || ctx->lcf == NULL || ctx->lcf->notfound_n == 0) {
        return NGX_OK;
    }

    switch (ctx->status) {

    case NGX_HTTP_MIR4GE_ST_PASS:
    case NGX_HTTP_MIR4GE_ST_SCORED:
    case NGX_HTTP_MIR4GE_ST_REFUSED:
    case NGX_HTTP_MIR4GE_ST_TRAP:
    case NGX_HTTP_MIR4GE_ST_DRY_TRAP:
        break;

    default: /* allowed, banned, not judged */
        return NGX_OK;
    }

    lcf = ctx->lcf;
    zone = lcf->shm_zone->data;

    /*
     * Bucket keys (17 or 29 bytes) cannot equal score keys (4 or 16).
     * Use values rather than configuration pointers so inherited rules
     * and unchanged rules across reloads keep the same bucket.
     */
    policy[0] = (uint32_t) lcf->notfound_n;
    policy[1] = (uint32_t) lcf->notfound_t;
    policy[2] = (uint32_t) lcf->notfound_score;
    ngx_memcpy(buf, ctx->key, ctx->key_len);
    buf[ctx->key_len] = (u_char) lcf->dry_run;
    ngx_memcpy(buf + ctx->key_len + 1, policy, sizeof(policy));
    key.data = buf;
    key.len = ctx->key_len + 1 + sizeof(policy);
    hash = ngx_crc32_short(key.data, key.len);
    now = ngx_time();

    ngx_shmtx_lock(&zone->shpool->mutex);

    rc = ngx_http_mir4ge_notfound(zone, ctx, &key, hash, now, &score);

    ngx_http_mir4ge_unlock(r, zone, rc, now);

    if (rc == NGX_HTTP_MIR4GE_SCORED || rc == NGX_HTTP_MIR4GE_BANNED_NOW) {
        ctx->score = score;
        ctx->event = "notfound";
        ctx->rule = &lcf->notfound_rule;
        ngx_http_mir4ge_log(r, NGX_LOG_WARN, "notfound", zone, ctx->key,
                            ctx->key_len, score, &lcf->notfound_rule,
                            rc == NGX_HTTP_MIR4GE_BANNED_NOW, lcf->dry_run);
    }

    return NGX_OK;
}


/*
 * The module context is reset by internal redirects (error_page...), but
 * $mir4ge_status must survive them, so the context lives in a pool cleanup
 * and can be found there again, as the realip module does.
 */

static ngx_http_mir4ge_ctx_t *
ngx_http_mir4ge_get_ctx(ngx_http_request_t *r)
{
    ngx_pool_cleanup_t     *cln;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_get_module_ctx(r, ngx_http_mir4ge_module);

    if (ctx) {
        return ctx;
    }

    for (cln = r->pool->cleanup; cln; cln = cln->next) {
        if (cln->handler == ngx_http_mir4ge_cleanup) {
            ctx = cln->data;
            ngx_http_set_ctx(r, ctx, ngx_http_mir4ge_module);
            break;
        }
    }

    return ctx;
}


static ngx_http_mir4ge_ctx_t *
ngx_http_mir4ge_create_ctx(ngx_http_request_t *r)
{
    u_char                 *p, *last;
    ngx_str_t               query;
    ngx_pool_cleanup_t     *cln;
    ngx_http_mir4ge_ctx_t  *ctx;

    cln = ngx_pool_cleanup_add(r->pool, sizeof(ngx_http_mir4ge_ctx_t));
    if (cln == NULL) {
        return NULL;
    }

    ctx = cln->data;
    ngx_memzero(ctx, sizeof(ngx_http_mir4ge_ctx_t));

    if (r->uri.len) {
        ctx->uri.data = ngx_pnalloc(r->pool, r->uri.len);
        if (ctx->uri.data == NULL) {
            return NULL;
        }

        ngx_memcpy(ctx->uri.data, r->uri.data, r->uri.len);
        ctx->uri.len = r->uri.len;
    }

    /*
     * The query string as the client sent it: an error page given as a URI
     * takes the place of r->args.  Whatever follows a raw "#" too: nginx
     * stops the path and r->args there, a backend handed the request line
     * as it came (proxy_pass without a URI, $request_uri) may not.
     */

    query = r->args;

    if (r->unparsed_uri.len) {
        last = r->unparsed_uri.data + r->unparsed_uri.len;

        for (p = r->unparsed_uri.data; p < last; p++) {
            if (*p == '?' || *p == '#') {
                query.data = p + 1;
                query.len = (size_t) (last - query.data);
                break;
            }
        }
    }

    if (query.len) {
        ctx->args.data = ngx_pnalloc(r->pool, query.len);
        if (ctx->args.data == NULL) {
            return NULL;
        }

        ngx_memcpy(ctx->args.data, query.data, query.len);
        ctx->args.len = query.len;
    }

    cln->handler = ngx_http_mir4ge_cleanup;
    ngx_http_set_ctx(r, ctx, ngx_http_mir4ge_module);

    return ctx;
}


static void
ngx_http_mir4ge_cleanup(void *data)
{
    /* nothing to free: the handler only marks our context */
}


/*
 * IPv4 clients are keyed by their address.  IPv6 clients are keyed by their
 * network prefix (/64 by default), as one host usually owns a whole /64 and
 * could otherwise walk around a ban.  IPv4-mapped IPv6 addresses are keyed
 * as the IPv4 address they carry.
 */

static ngx_int_t
ngx_http_mir4ge_key(struct sockaddr *sa, ngx_uint_t prefix, u_char *key,
    size_t *len)
{
#if (NGX_HAVE_INET6)
    u_char               *a;
    ngx_uint_t            n, bits;
    struct sockaddr_in6  *sin6;
#endif

    switch (sa->sa_family) {

    case AF_INET:
        ngx_memcpy(key, &((struct sockaddr_in *) sa)->sin_addr, 4);
        *len = 4;
        return NGX_OK;

#if (NGX_HAVE_INET6)
    case AF_INET6:
        sin6 = (struct sockaddr_in6 *) sa;
        a = sin6->sin6_addr.s6_addr;

        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            ngx_memcpy(key, &a[12], 4);
            *len = 4;
            return NGX_OK;
        }

        ngx_memcpy(key, a, 16);

        n = prefix / 8;
        bits = prefix % 8;

        if (n < 16) {
            if (bits) {
                key[n] &= (u_char) (0xff << (8 - bits));
                n++;
            }

            ngx_memzero(&key[n], 16 - n);
        }

        *len = 16;
        return NGX_OK;
#endif

    default:
        return NGX_DECLINED;
    }
}


/*
 * Traps are matched in configuration order and the first match wins.
 * Prefix and exact traps ignore case: nobody asks for "/.ENV" by accident.
 * The URI is the normalized one: "%2e", "//" and "/x/../" are already
 * resolved by nginx, so they cannot be used to step around a trap.
 */

static ngx_http_mir4ge_trap_t *
ngx_http_mir4ge_match_trap(ngx_http_request_t *r, ngx_array_t *traps,
    ngx_str_t *uri)
{
    ngx_uint_t               i;
    ngx_http_mir4ge_trap_t  *trap;

    if (traps == NULL) {
        return NULL;
    }

    trap = traps->elts;

    for (i = 0; i < traps->nelts; i++) {

        switch (trap[i].type) {

        case NGX_HTTP_MIR4GE_EXACT:
            if (uri->len == trap[i].pattern.len
                && ngx_strncasecmp(uri->data, trap[i].pattern.data,
                                   uri->len)
                   == 0)
            {
                return &trap[i];
            }
            break;

        case NGX_HTTP_MIR4GE_PREFIX:
            if (uri->len >= trap[i].pattern.len
                && ngx_strncasecmp(uri->data, trap[i].pattern.data,
                                   trap[i].pattern.len)
                   == 0)
            {
                return &trap[i];
            }
            break;

#if (NGX_PCRE)
        default: /* NGX_HTTP_MIR4GE_REGEX */
            if (ngx_http_mir4ge_exec(r, trap[i].regex, uri, &trap[i].pattern)
                > 0)
            {
                return &trap[i];
            }
            break;
#endif
        }
    }

    return NULL;
}


static ngx_http_mir4ge_ua_t *
ngx_http_mir4ge_match_ua(ngx_http_request_t *r, ngx_array_t *uas)
{
#if (NGX_PCRE)
    ngx_str_t              s;
    ngx_uint_t             i;
    ngx_http_mir4ge_ua_t  *ua;

    if (uas == NULL || r->headers_in.user_agent == NULL) {
        return NULL;
    }

    /*
     * Only the start of the User-Agent is looked at: a scanner that pads it
     * might as well change it, so looking further would buy nothing.
     */

    s = r->headers_in.user_agent->value;

    if (s.len > NGX_HTTP_MIR4GE_UA_MAX) {
        s.len = NGX_HTTP_MIR4GE_UA_MAX;
    }

    ua = uas->elts;

    for (i = 0; i < uas->nelts; i++) {
        if (ngx_http_mir4ge_exec(r, ua[i].regex, &s,
                                 ua[i].name.len ? &ua[i].name : &ua[i].pattern)
            > 0)
        {
            return &ua[i];
        }
    }
#endif

    return NULL;
}


/*
 * Signatures look at the decoded URI and the query string the client sent
 * (decoded twice, with "+" as a space), and the request headers, all of
 * them: a payload must not get through by coming after enough padding or
 * enough headers.  nginx
 * bounds how large these can be (large_client_header_buffers), so the work
 * grows with the request.  A pattern that hits its match limits is not run
 * again on the same request, which bounds a costly pattern to one failed
 * match per request.
 *
 * Returns the first signature, in configuration order, that matches.
 * Signatures named "canary" are still looked at after that first match:
 * *hit is the first canary that matched, if any, and *canary says whether
 * one matched or was looked for.  So are those with "refuse", until one
 * matches, which then counts in place of the first: a harmless match in
 * front must not let a payload through.  The others are not.  Each
 * signature runs at most once per input.
 */

static ngx_http_mir4ge_sig_t *
ngx_http_mir4ge_match_sig(ngx_http_request_t *r, ngx_array_t *sigs,
    ngx_str_t *uri, ngx_str_t *query, ngx_uint_t *canary,
    ngx_http_mir4ge_sig_t **hit)
{
#if (NGX_PCRE)
    ngx_str_t               args, basic;
    ngx_uint_t              i, decoded;
    ngx_http_mir4ge_sig_t  *sig, *first;
#endif

    *hit = NULL;

#if (NGX_PCRE)

    if (sigs == NULL) {
        return NULL;
    }

    sig = sigs->elts;
    first = NULL;
    decoded = 0;
    ngx_str_null(&args);
    ngx_http_mir4ge_basic(r, &basic);

    for (i = 0; i < sigs->nelts; i++) {

        if (sig[i].canary) {
            if (*hit) {
                continue;
            }

            *canary = NGX_HTTP_MIR4GE_CANARY_MISS;

        } else if (first && (first->refuse || !sig[i].refuse)) {
            continue;
        }

        if (!ngx_http_mir4ge_match_one(r, &sig[i], uri, query, &args,
                                       &decoded, &basic))
        {
            continue;
        }

        if (first == NULL || (sig[i].refuse && !first->refuse)) {
            first = &sig[i];
        }

        if (sig[i].canary) {
            *hit = &sig[i];
        }
    }

    if (*hit) {
        *canary = NGX_HTTP_MIR4GE_CANARY_HIT;
    }

    return first;

#else

    return NULL;

#endif
}


#if (NGX_PCRE)

/*
 * 1 if the signature matches the URI, the decoded query string (decoded
 * once per request, on first need) or a header.  A failed match (the
 * pattern at its limits) counts as none and ends the search for this
 * signature.
 */

static ngx_uint_t
ngx_http_mir4ge_match_one(ngx_http_request_t *r, ngx_http_mir4ge_sig_t *sig,
    ngx_str_t *uri, ngx_str_t *query, ngx_str_t *args, ngx_uint_t *decoded,
    ngx_str_t *basic)
{
    ngx_int_t         rc;
    ngx_str_t        *label;
    ngx_uint_t        j;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    /* a named rule is logged by its name: a canary pattern is secrets */
    label = sig->name.len ? &sig->name : &sig->pattern;

    if (sig->in & NGX_HTTP_MIR4GE_IN_URI) {
        rc = ngx_http_mir4ge_exec(r, sig->regex, uri, label);

        if (rc != 0) {
            return (rc > 0) ? 1 : 0;
        }
    }

    if ((sig->in & NGX_HTTP_MIR4GE_IN_ARGS) && query->len) {

        if (!*decoded) {
            *decoded = 1;

            if (ngx_http_mir4ge_decode_args(r, query, args) != NGX_OK) {
                ngx_str_null(args);
            }
        }

        if (args->len) {
            rc = ngx_http_mir4ge_exec(r, sig->regex, args, label);

            if (rc != 0) {
                return (rc > 0) ? 1 : 0;
            }
        }
    }

    if (sig->in & NGX_HTTP_MIR4GE_IN_HEADERS) {

        part = &r->headers_in.headers.part;
        h = part->elts;

        for (j = 0; /* void */ ; j++) {

            if (j >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                h = part->elts;
                j = 0;
            }

            rc = ngx_http_mir4ge_exec(r, sig->regex, &h[j].value, label);

            if (rc != 0) {
                return (rc > 0) ? 1 : 0;
            }
        }

        /* "curl -u user:password", the way to try a password from a decoy */

        if (basic->len) {
            rc = ngx_http_mir4ge_exec(r, sig->regex, basic, label);

            if (rc != 0) {
                return (rc > 0) ? 1 : 0;
            }
        }
    }

    return 0;
}


/* the "user:password" of an "Authorization: Basic" header, if any */

static void
ngx_http_mir4ge_basic(ngx_http_request_t *r, ngx_str_t *out)
{
    u_char     *p, *last;
    ngx_str_t   enc;

    ngx_str_null(out);

    if (r->headers_in.authorization == NULL) {
        return;
    }

    p = r->headers_in.authorization->value.data;
    last = p + r->headers_in.authorization->value.len;

    if (last - p < 6 || ngx_strncasecmp(p, (u_char *) "Basic ", 6) != 0) {
        return;
    }

    for (p += 6; p < last && *p == ' '; p++) { /* void */ }

    enc.data = p;
    enc.len = (size_t) (last - p);

    if (enc.len == 0 || enc.len > NGX_HTTP_MIR4GE_BASIC_MAX) {
        return;
    }

    out->data = ngx_pnalloc(r->pool, ngx_base64_decoded_length(enc.len));
    if (out->data == NULL) {
        return;
    }

    if (ngx_decode_base64(out, &enc) != NGX_OK) {
        ngx_str_null(out);
    }
}

#endif


#if (NGX_PCRE)

/*
 * Returns 1 on a match, 0 on none, and NGX_ERROR when the pattern hit its
 * limits, which counts as no match.  That is logged at most once a minute
 * per worker: the input comes from clients, and a client must not be able
 * to flood the error log.
 */

static ngx_int_t
ngx_http_mir4ge_exec(ngx_http_request_t *r, ngx_regex_t *re, ngx_str_t *s,
    ngx_str_t *label)
{
    time_t     now;
    ngx_int_t  rc;

    rc = ngx_regex_exec(re, s, NULL, 0);

    if (rc >= 0) {
        return 1;
    }

    if (rc == NGX_REGEX_NO_MATCHED) {
        return 0;
    }

    now = ngx_time();

    if (now - ngx_http_mir4ge_regex_logged >= NGX_HTTP_MIR4GE_REGEX_LOG) {
        ngx_http_mir4ge_regex_logged = now;
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "mir4ge: " ngx_regex_exec_n " failed: %i on \"%V\", "
                      "counted as no match; the pattern is probably too "
                      "costly (logged once a minute)", rc, label);
    }

    return NGX_ERROR;
}


/*
 * Decodes "%XX" the way lenient applications read a query string (PHP,
 * Python, browsers): an invalid escape stays as it is.  ngx_unescape_uri()
 * drops it together with the character after it, so "%5${jndi:...}" would
 * reach the signatures as "{jndi:...}" while the application sees
 * "%5${jndi:...}".  The output is never longer than the input.
 */

static ngx_int_t
ngx_http_mir4ge_hex(u_char ch)
{
    u_char  c;

    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }

    c = (u_char) (ch | 0x20);

    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }

    return -1;
}


static size_t
ngx_http_mir4ge_unescape(u_char *dst, u_char *src, size_t len)
{
    u_char     *d, *last;
    ngx_int_t   hi, lo;

    d = dst;
    last = src + len;

    while (src < last) {

        if (*src == '%' && last - src >= 3) {
            hi = ngx_http_mir4ge_hex(src[1]);
            lo = ngx_http_mir4ge_hex(src[2]);

            if (hi >= 0 && lo >= 0) {
                *d++ = (u_char) ((hi << 4) | lo);
                src += 3;
                continue;
            }
        }

        *d++ = *src++;
    }

    return (size_t) (d - dst);
}


static ngx_int_t
ngx_http_mir4ge_decode_args(ngx_http_request_t *r, ngx_str_t *query,
    ngx_str_t *out)
{
    size_t       len, i;
    u_char      *buf, *src, *dst, *t;
    ngx_uint_t   pass;

    len = query->len;

    buf = ngx_pnalloc(r->pool, len * 2);
    if (buf == NULL) {
        return NGX_ERROR;
    }

    for (i = 0; i < len; i++) {
        buf[i] = (query->data[i] == '+') ? ' ' : query->data[i];
    }

    /* decoding twice defeats double encoding ("%2524" for "$") */

    src = buf;
    dst = buf + len;

    for (pass = 0; pass < 2; pass++) {

        len = ngx_http_mir4ge_unescape(dst, src, len);

        t = src;
        src = dst;
        dst = t;

        if (ngx_strlchr(src, src + len, '%') == NULL) {
            break;
        }
    }

    out->data = src;
    out->len = len;

    return NGX_OK;
}

#endif


/* Reserve the log slot under the zone lock, then do I/O outside it. */
static void
ngx_http_mir4ge_unlock(ngx_http_request_t *r, ngx_http_mir4ge_zone_t *zone,
    ngx_int_t rc, time_t now)
{
    ngx_uint_t  report;

    report = rc == NGX_ERROR
             && now - zone->sh->nomem_logged >= NGX_HTTP_MIR4GE_NOMEM_LOG;
    if (report) {
        zone->sh->nomem_logged = now;
    }

    ngx_shmtx_unlock(&zone->shpool->mutex);

    if (report) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "mir4ge: zone \"%V\" is full, client is not "
                      "scored; consider a larger zone", &zone->name);
    }
}


/*
 * All the functions below are called with the zone mutex held.
 *
 * ngx_http_mir4ge_lookup() returns NGX_HTTP_MIR4GE_CLEAN, _SCORED,
 * _BANNED_NOW, _BANNED, or NGX_ERROR if the zone is full.
 */

static ngx_int_t
ngx_http_mir4ge_lookup(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_ctx_t *ctx, ngx_uint_t delta, time_t now, ngx_uint_t *score)
{
    ngx_http_mir4ge_node_t  *mn;

    mn = ngx_http_mir4ge_find(zone, ctx->key, ctx->key_len, ctx->hash);

    if (mn && mn->ban_until > now) {
        mn->last = now;
        *score = mn->score;
        return NGX_HTTP_MIR4GE_BANNED;
    }

    if (mn == NULL) {
        *score = 0;

        /* clients that did nothing suspicious take no memory */

        if (delta == 0) {
            return NGX_HTTP_MIR4GE_CLEAN;
        }

        mn = ngx_http_mir4ge_create(zone, ctx->key, ctx->key_len,
                                    ctx->hash, now);
        if (mn == NULL) {
            return NGX_ERROR;
        }
    }

    if (delta == 0) {
        ngx_http_mir4ge_refresh(zone, mn, now);
        *score = mn->score;
        return NGX_HTTP_MIR4GE_CLEAN;
    }

    return ngx_http_mir4ge_add(zone, mn, delta, ctx->hits, now, score);
}


static ngx_int_t
ngx_http_mir4ge_notfound(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_ctx_t *ctx, ngx_str_t *key, uint32_t hash, time_t now,
    ngx_uint_t *score)
{
    uint64_t                     leak, excess, capacity;
    ngx_msec_t                   ms;
    ngx_msec_int_t               elapsed;
    ngx_http_mir4ge_node_t      *mn;
    ngx_http_mir4ge_loc_conf_t  *lcf = ctx->lcf;

    mn = ngx_http_mir4ge_find(zone, ctx->key, ctx->key_len, ctx->hash);
    if (mn && mn->ban_until > now) {
        return NGX_HTTP_MIR4GE_BANNED;
    }

    mn = ngx_http_mir4ge_find(zone, key->data, key->len, hash);
    ms = ngx_current_msec;

    if (mn == NULL) {
        mn = ngx_http_mir4ge_create(zone, key->data, key->len, hash, now);
        if (mn == NULL) {
            return NGX_ERROR;
        }

        mn->u.nf.period = (uint32_t) lcf->notfound_t;
        mn->u.nf.last = ms;
        mn->u.nf.excess = 1000;
        return NGX_HTTP_MIR4GE_CLEAN;
    }

    /* Worker clocks may differ slightly. Never move the bucket back. */
    elapsed = (ngx_msec_int_t) (ms - mn->u.nf.last);
    if (elapsed < 0) {
        elapsed = 0;
    } else {
        mn->u.nf.last = ms;
    }

    capacity = (uint64_t) lcf->notfound_n * 1000;
    leak = ngx_min((uint64_t) elapsed, mn->u.nf.period) * capacity
           / mn->u.nf.period;
    excess = mn->u.nf.excess > leak ? mn->u.nf.excess - leak : 0;
    excess += 1000;

    if (excess <= capacity) {
        /* Configuration caps capacity at 100000 * 1000. */
        mn->u.nf.excess = (uint32_t) excess;
        ngx_queue_remove(&mn->queue);
        ngx_queue_insert_head(&zone->sh->queue, &mn->queue);
        return NGX_HTTP_MIR4GE_CLEAN;
    }

    /* Release the empty bucket before allocating a score in a full zone. */
    ngx_http_mir4ge_free(zone, mn);
    ngx_memzero(ctx->hits, sizeof(ctx->hits));
    return ngx_http_mir4ge_lookup(zone, ctx, lcf->notfound_score, now, score);
}


static ngx_http_mir4ge_node_t *
ngx_http_mir4ge_find(ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len,
    uint32_t hash)
{
    ngx_int_t                rc;
    ngx_rbtree_node_t       *node, *sentinel;
    ngx_http_mir4ge_node_t  *mn;

    node = zone->sh->rbtree.root;
    sentinel = zone->sh->rbtree.sentinel;

    while (node != sentinel) {

        if (hash < node->key) {
            node = node->left;
            continue;
        }

        if (hash > node->key) {
            node = node->right;
            continue;
        }

        /* hash == node->key */

        mn = (ngx_http_mir4ge_node_t *) node;

        rc = ngx_memn2cmp(key, mn->addr, len, (size_t) mn->len);

        if (rc == 0) {
            return mn;
        }

        node = (rc < 0) ? node->left : node->right;
    }

    return NULL;
}


static ngx_http_mir4ge_node_t *
ngx_http_mir4ge_create(ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len,
    uint32_t hash, time_t now)
{
    ngx_http_mir4ge_node_t  *mn;

    ngx_http_mir4ge_expire(zone, now, 0);

    mn = ngx_slab_alloc_locked(zone->shpool, sizeof(ngx_http_mir4ge_node_t));

    if (mn == NULL) {
        ngx_http_mir4ge_expire(zone, now, 1);

        mn = ngx_slab_alloc_locked(zone->shpool,
                                   sizeof(ngx_http_mir4ge_node_t));
        if (mn == NULL) {
            return NULL;
        }
    }

    ngx_memzero(mn, sizeof(ngx_http_mir4ge_node_t));

    mn->node.key = hash;
    mn->last = now;
    mn->len = (u_char) len;
    ngx_memcpy(mn->addr, key, len);

    ngx_rbtree_insert(&zone->sh->rbtree, &mn->node);
    ngx_queue_insert_head(&zone->sh->queue, &mn->queue);

    return mn;
}


/* the ban is over or the scoring window passed: start over */

static void
ngx_http_mir4ge_refresh(ngx_http_mir4ge_zone_t *zone,
    ngx_http_mir4ge_node_t *mn, time_t now)
{
    if (mn->ban_until || now - mn->last >= zone->window) {
        mn->ban_until = 0;
        mn->score = 0;
        ngx_memzero(mn->u.seen.rules, sizeof(mn->u.seen.rules));
        mn->last = now;

        ngx_queue_remove(&mn->queue);
        ngx_queue_insert_head(&zone->sh->queue, &mn->queue);
    }
}


static ngx_int_t
ngx_http_mir4ge_add(ngx_http_mir4ge_zone_t *zone, ngx_http_mir4ge_node_t *mn,
    ngx_uint_t delta, ngx_http_mir4ge_hit_t *hits, time_t now,
    ngx_uint_t *score)
{
    ngx_http_mir4ge_refresh(zone, mn, now);

    /* the same thing again, such as a picture on a page: no new evidence */

    if (zone->repeat && (hits[0].rule || hits[1].rule || hits[2].rule)) {
        delta = ngx_http_mir4ge_points(mn->u.seen.rules, hits, zone->repeat);
    }

    ngx_queue_remove(&mn->queue);

    mn->score = ngx_min(mn->score + delta, NGX_HTTP_MIR4GE_THRESHOLD_MAX);
    mn->last = now;

    *score = mn->score;

    if (mn->score >= zone->threshold) {
        mn->ban_until = now + zone->ban_time;
        ngx_queue_insert_head(&zone->sh->bans, &mn->queue);
        return NGX_HTTP_MIR4GE_BANNED_NOW;
    }

    ngx_queue_insert_head(&zone->sh->queue, &mn->queue);

    return NGX_HTTP_MIR4GE_SCORED;
}


/*
 * Normally looks at the two oldest entries of either kind and frees those that
 * are stale: clients outside the scoring window, and bans that are over.
 *
 * When the zone is out of memory ("force"), clients that are not banned go
 * first, however many bans there are, so that a crowd of merely suspicious
 * clients cannot wash active bans out of the zone.  A ban that is not over is
 * only freed when the zone holds nothing but bans, and then the one that ends
 * first of those looked at.
 *
 * Nothing is assumed about the order in which bans end: "ban=" may change with
 * a reload, and workers read the clock before they take the lock.  So a ban that
 * is looked at and not over goes to the other end, and all get their turn.
 */

static void
ngx_http_mir4ge_expire(ngx_http_mir4ge_zone_t *zone, time_t now,
    ngx_uint_t force)
{
    ngx_uint_t               n, freed;
    ngx_queue_t             *q;
    ngx_http_mir4ge_node_t  *mn, *first;

    freed = 0;

    while (freed < (force ? NGX_HTTP_MIR4GE_EVICT_N : NGX_HTTP_MIR4GE_EXPIRE_N)
           && !ngx_queue_empty(&zone->sh->queue))
    {
        q = ngx_queue_last(&zone->sh->queue);
        mn = ngx_queue_data(q, ngx_http_mir4ge_node_t, queue);

        if (!force) {

            if (mn->u.nf.period) {
                if ((ngx_msec_int_t) (ngx_current_msec - mn->u.nf.last)
                    < (ngx_msec_int_t) mn->u.nf.period)
                {
                    break;
                }

            } else if (now - mn->last < zone->window) {
                break;
            }
        }

        ngx_http_mir4ge_free(zone, mn);
        freed++;
    }

    if (force && freed) {
        return;
    }

    freed = 0;
    first = NULL;

    for (n = 0;
         n < (force ? NGX_HTTP_MIR4GE_EVICT_SCAN : NGX_HTTP_MIR4GE_EXPIRE_N)
         && !ngx_queue_empty(&zone->sh->bans)
         && freed < NGX_HTTP_MIR4GE_EVICT_N;
         n++)
    {
        q = ngx_queue_last(&zone->sh->bans);
        mn = ngx_queue_data(q, ngx_http_mir4ge_node_t, queue);

        if (mn->ban_until <= now) {
            ngx_http_mir4ge_free(zone, mn);
            freed++;
            continue;
        }

        if (first == NULL || mn->ban_until < first->ban_until) {
            first = mn;
        }

        ngx_queue_remove(q);
        ngx_queue_insert_head(&zone->sh->bans, q);
    }

    if (force && freed == 0 && first) {
        ngx_http_mir4ge_free(zone, first);
    }
}


static void
ngx_http_mir4ge_free(ngx_http_mir4ge_zone_t *zone, ngx_http_mir4ge_node_t *mn)
{
    ngx_queue_remove(&mn->queue);
    ngx_rbtree_delete(&zone->sh->rbtree, &mn->node);
    ngx_slab_free_locked(zone->shpool, mn);
}


/*
 * Answers like the static module does for a real file: 405 for methods
 * other than GET and HEAD, the Content-Type of the location ("types",
 * "default_type"), Last-Modified from the decoy file, ETag, byte ranges and
 * conditional requests.
 */

static ngx_int_t
ngx_http_mir4ge_send_fake(ngx_http_request_t *r, ngx_http_mir4ge_trap_t *trap)
{
    size_t        i;
    ngx_int_t     rc;
    ngx_buf_t    *b;
    ngx_str_t    *uri;
    ngx_chain_t   out;

    if (!(r->method & (NGX_HTTP_GET|NGX_HTTP_HEAD))) {
        return NGX_HTTP_NOT_ALLOWED;
    }

    rc = ngx_http_discard_request_body(r);

    if (rc != NGX_OK) {
        return rc;
    }

    r->headers_out.status = NGX_HTTP_OK;
    r->headers_out.content_length_n = (off_t) trap->fake.len;
    r->headers_out.last_modified_time = trap->fake_mtime;

    if (ngx_http_set_etag(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    if (trap->fake_type.len) {
        r->headers_out.content_type = trap->fake_type;
        r->headers_out.content_type_len = trap->fake_type.len;

    } else {
        /* the extension of the trap path, as ngx_http_set_exten() does */

        uri = &trap->pattern;
        ngx_str_null(&r->exten);

        for (i = uri->len - 1; i > 1; i--) {
            if (uri->data[i] == '.' && uri->data[i - 1] != '/') {
                r->exten.len = uri->len - i - 1;
                r->exten.data = &uri->data[i + 1];
                break;
            }

            if (uri->data[i] == '/') {
                break;
            }
        }

        if (ngx_http_set_content_type(r) != NGX_OK) {
            return NGX_HTTP_INTERNAL_SERVER_ERROR;
        }
    }

    r->allow_ranges = 1;

    rc = ngx_http_send_header(r);

    if (rc == NGX_ERROR || rc > NGX_OK || r->header_only) {
        return rc;
    }

    b = ngx_calloc_buf(r->pool);
    if (b == NULL) {
        return NGX_ERROR;
    }

    if (trap->fake.len) {
        b->pos = trap->fake.data;
        b->last = trap->fake.data + trap->fake.len;
        b->memory = 1;
    }

    b->last_buf = 1;
    b->last_in_chain = 1;

    out.buf = b;
    out.next = NULL;

    return ngx_http_output_filter(r, &out);
}


static void
ngx_http_mir4ge_log(ngx_http_request_t *r, ngx_uint_t level,
    const char *event, ngx_http_mir4ge_zone_t *zone, u_char *key, size_t len,
    ngx_uint_t score, ngx_str_t *rule, ngx_uint_t banned, ngx_flag_t dry_run)
{
    u_char                 *p;
    ngx_str_t               text, erule, euri, eua, empty;
    ngx_http_mir4ge_ctx_t  *ctx;
    u_char                  buf[NGX_SOCKADDR_STRLEN + sizeof("/128")];

    if (r->connection->log->log_level < level) {
        return;
    }

    ngx_str_null(&empty);

    p = buf + ngx_inet_ntop((len == 4) ? AF_INET : AF_INET6, key, buf,
                            NGX_SOCKADDR_STRLEN);

    if (len != 4) {
        p = ngx_sprintf(p, "/%ui", zone->ipv6_prefix);
    }

    text.data = buf;
    text.len = (size_t) (p - buf);

    ctx = ngx_http_mir4ge_get_ctx(r);

    if (ngx_http_mir4ge_escape(r->pool, rule ? rule : &empty, &erule)
           != NGX_OK
        || ngx_http_mir4ge_escape(r->pool, ctx ? &ctx->uri : &r->uri, &euri)
           != NGX_OK
        || ngx_http_mir4ge_escape(r->pool,
                                  r->headers_in.user_agent
                                  ? &r->headers_in.user_agent->value
                                  : &empty, &eua)
           != NGX_OK)
    {
        return;
    }

    /* the canary mark before what the client wrote: no request fakes it */

    ngx_log_error(level, r->connection->log, 0,
                  "mir4ge: %s key=%V score=%ui/%ui banned=%s%s%s rule=\"%V\" "
                  "uri=\"%V\" ua=\"%V\"",
                  event, &text, score, zone->threshold,
                  banned ? "yes" : "no", dry_run ? " dry_run=on" : "",
                  (ctx && ctx->canary == NGX_HTTP_MIR4GE_CANARY_HIT)
                  ? " canary=yes" : "",
                  &erule, &euri, &eua);
}


/*
 * Escapes control characters, non-ASCII bytes, quotes and backslashes as
 * \xHH, and truncates long strings: requests must not be able to forge log
 * lines or smuggle terminal escape sequences into an operator's console.
 * Note that the URI is the decoded one, so "%0a" arrives here as a newline.
 */

static ngx_int_t
ngx_http_mir4ge_escape(ngx_pool_t *pool, ngx_str_t *src, ngx_str_t *dst)
{
    u_char      c, *p;
    size_t      len, i;

    static u_char  hex[] = "0123456789abcdef";

    len = ngx_min(src->len, NGX_HTTP_MIR4GE_LOG_MAX);

    p = ngx_pnalloc(pool, len * 4 + sizeof("...") - 1);
    if (p == NULL) {
        return NGX_ERROR;
    }

    dst->data = p;

    for (i = 0; i < len; i++) {
        c = src->data[i];

        if (c < 0x20 || c > 0x7e || c == '"' || c == '\\') {
            *p++ = '\\';
            *p++ = 'x';
            *p++ = hex[c >> 4];
            *p++ = hex[c & 0xf];

        } else {
            *p++ = c;
        }
    }

    if (src->len > len) {
        p = ngx_cpymem(p, "...", sizeof("...") - 1);
    }

    dst->len = (size_t) (p - dst->data);

    return NGX_OK;
}


static void
ngx_http_mir4ge_rbtree_insert_value(ngx_rbtree_node_t *temp,
    ngx_rbtree_node_t *node, ngx_rbtree_node_t *sentinel)
{
    ngx_rbtree_node_t       **p;
    ngx_http_mir4ge_node_t   *mn, *mt;

    for ( ;; ) {

        if (node->key < temp->key) {
            p = &temp->left;

        } else if (node->key > temp->key) {
            p = &temp->right;

        } else { /* node->key == temp->key */

            mn = (ngx_http_mir4ge_node_t *) node;
            mt = (ngx_http_mir4ge_node_t *) temp;

            p = (ngx_memn2cmp(mn->addr, mt->addr, (size_t) mn->len,
                              (size_t) mt->len)
                 < 0)
                ? &temp->left : &temp->right;
        }

        if (*p == sentinel) {
            break;
        }

        temp = *p;
    }

    *p = node;
    node->parent = temp;
    node->left = sentinel;
    node->right = sentinel;
    ngx_rbt_red(node);
}


static ngx_int_t
ngx_http_mir4ge_init_zone(ngx_shm_zone_t *shm_zone, void *data)
{
    ngx_http_mir4ge_zone_t  *ozone = data;

    size_t                   len;
    ngx_http_mir4ge_zone_t  *zone;

    zone = shm_zone->data;

    if (ozone) {
        /*
         * Entries hold the masked address only: read with another prefix,
         * the ban of one network would be that of another.
         */

        if (ozone->ipv6_prefix != zone->ipv6_prefix) {
            ngx_log_error(NGX_LOG_EMERG, shm_zone->shm.log, 0,
                          "mir4ge_zone \"%V\" has ipv6_prefix=%ui while "
                          "previously it had %ui: give it another name or "
                          "restart nginx", &shm_zone->shm.name,
                          zone->ipv6_prefix, ozone->ipv6_prefix);
            return NGX_ERROR;
        }

        /* reload: keep the scores and bans gathered so far */
        zone->sh = ozone->sh;
        zone->shpool = ozone->shpool;
        return NGX_OK;
    }

    zone->shpool = (ngx_slab_pool_t *) shm_zone->shm.addr;

    if (shm_zone->shm.exists) {
        zone->sh = zone->shpool->data;
        return NGX_OK;
    }

    zone->sh = ngx_slab_alloc(zone->shpool, sizeof(ngx_http_mir4ge_shctx_t));
    if (zone->sh == NULL) {
        return NGX_ERROR;
    }

    zone->shpool->data = zone->sh;

    ngx_memzero(zone->sh, sizeof(ngx_http_mir4ge_shctx_t));

    ngx_rbtree_init(&zone->sh->rbtree, &zone->sh->sentinel,
                    ngx_http_mir4ge_rbtree_insert_value);

    ngx_queue_init(&zone->sh->queue);
    ngx_queue_init(&zone->sh->bans);

    len = sizeof(" in mir4ge zone \"\"") + shm_zone->shm.name.len;

    zone->shpool->log_ctx = ngx_slab_alloc(zone->shpool, len);
    if (zone->shpool->log_ctx == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(zone->shpool->log_ctx, " in mir4ge zone \"%V\"%Z",
                &shm_zone->shm.name);

    /* running out of memory is expected under attack, we log it ourselves */
    zone->shpool->log_nomem = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_mir4ge_set_variable(ngx_http_variable_value_t *v, u_char *data,
    size_t len)
{
    /* Reject truncation when converting size_t to nginx's 28-bit field. */
    if (len > NGX_HTTP_MIR4GE_VAR_MAX) {
        return NGX_ERROR;
    }

    v->len = len & NGX_HTTP_MIR4GE_VAR_MAX;
    v->data = data;
    v->valid = 1;
    v->no_cacheable = 0;
    v->not_found = 0;

    return NGX_OK;
}


static ngx_int_t
ngx_http_mir4ge_status_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t              *status;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_mir4ge_get_ctx(r->main);

    if (ctx == NULL || ctx->status == NGX_HTTP_MIR4GE_ST_NONE) {
        v->not_found = 1;
        return NGX_OK;
    }

    status = &ngx_http_mir4ge_status_text[ctx->status];
    return ngx_http_mir4ge_set_variable(v, status->data, status->len);
}


static ngx_int_t
ngx_http_mir4ge_score_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    u_char                 *p, *end;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_mir4ge_get_ctx(r->main);

    if (ctx == NULL || ctx->status == NGX_HTTP_MIR4GE_ST_NONE) {
        v->not_found = 1;
        return NGX_OK;
    }

    p = ngx_pnalloc(r->pool, NGX_INT_T_LEN);
    if (p == NULL) {
        return NGX_ERROR;
    }

    end = ngx_sprintf(p, "%ui", ctx->score);
    return ngx_http_mir4ge_set_variable(v, p, (size_t) (end - p));
}


/*
 * "trap:/.env", "sig:log4shell", "ua:scanner"...: what scored this request.
 * Request data never gets here, only configured patterns and names.  404
 * bursts are counted after the access log is written, so it does not show
 * them; the error log does.
 */

static ngx_int_t
ngx_http_mir4ge_rule_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    size_t                  len;
    u_char                 *p;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_mir4ge_get_ctx(r->main);

    if (ctx == NULL || ctx->event == NULL) {
        v->not_found = 1;
        return NGX_OK;
    }

    len = ngx_strlen(ctx->event) + 1 + ctx->rule->len;

    p = ngx_pnalloc(r->pool, len);
    if (p == NULL) {
        return NGX_ERROR;
    }

    ngx_sprintf(p, "%s:%V", ctx->event, ctx->rule);
    return ngx_http_mir4ge_set_variable(v, p, len);
}


/*
 * "1" when a signature named "canary" matched the request, "0" when such
 * signatures were looked at and none matched (a pattern at its limits
 * counts as no match), "-" when none applied: an allowed client, no canary
 * in this location, a request mir4ge did not judge by its content.  In a
 * dry run too: $mir4ge_status tells the modes apart.
 */

static ngx_int_t
ngx_http_mir4ge_canary_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t              *text;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_mir4ge_get_ctx(r->main);

    if (ctx == NULL || ctx->status == NGX_HTTP_MIR4GE_ST_NONE) {
        v->not_found = 1;
        return NGX_OK;
    }

    text = &ngx_http_mir4ge_canary_text[ctx->canary];
    return ngx_http_mir4ge_set_variable(v, text->data, text->len);
}


/*
 * What the scoreboard said about the client: "none", "new" (this request
 * started the ban), "active" (an earlier one did), "unknown" (the zone was
 * full, nothing was recorded).  In a dry run, what enforcement would have
 * done.  Not found when the zone was not asked: allowed or non-IP clients.
 * A ban started by a burst of 404s comes after the access log is written,
 * so that line still says "none".
 */

static ngx_int_t
ngx_http_mir4ge_ban_variable(ngx_http_request_t *r,
    ngx_http_variable_value_t *v, uintptr_t data)
{
    ngx_str_t              *text;
    ngx_http_mir4ge_ctx_t  *ctx;

    ctx = ngx_http_mir4ge_get_ctx(r->main);

    if (ctx == NULL || ctx->ban == NGX_HTTP_MIR4GE_BAN_UNSET) {
        v->not_found = 1;
        return NGX_OK;
    }

    text = &ngx_http_mir4ge_ban_text[ctx->ban];
    return ngx_http_mir4ge_set_variable(v, text->data, text->len);
}


/*
 * mir4ge_zone zone=name:size [threshold=N] [ban=time] [window=time]
 *             [ipv6_prefix=N];
 */

static char *
ngx_http_mir4ge_zone(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    u_char                  *p;
    ssize_t                  size;
    ngx_int_t                n;
    ngx_str_t               *value, name, s;
    ngx_uint_t               i;
    ngx_shm_zone_t          *shm_zone;
    ngx_http_mir4ge_zone_t  *zone;

    value = cf->args->elts;

    zone = ngx_pcalloc(cf->pool, sizeof(ngx_http_mir4ge_zone_t));
    if (zone == NULL) {
        return NGX_CONF_ERROR;
    }

    zone->threshold = 10;
    zone->ban_time = 3600;
    zone->window = 600;
    zone->ipv6_prefix = 64;

    size = 0;
    ngx_str_null(&name);

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "zone=", 5) == 0) {

            name.data = value[i].data + 5;

            p = (u_char *) ngx_strchr(name.data, ':');

            if (p == NULL) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            name.len = (size_t) (p - name.data);

            if (name.len == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone name \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            s.data = p + 1;
            s.len = (size_t) (value[i].data + value[i].len - s.data);

            size = ngx_parse_size(&s);

            if (size == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid zone size \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (size < (ssize_t) (8 * ngx_pagesize)) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "zone \"%V\" is too small", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "threshold=", 10) == 0) {

            n = ngx_atoi(value[i].data + 10, value[i].len - 10);

            if (n == NGX_ERROR || n < 1 || n > NGX_HTTP_MIR4GE_THRESHOLD_MAX)
            {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid threshold \"%V\", it must be "
                                   "between 1 and %d", &value[i],
                                   NGX_HTTP_MIR4GE_THRESHOLD_MAX);
                return NGX_CONF_ERROR;
            }

            zone->threshold = (ngx_uint_t) n;
            continue;
        }

        if (ngx_strncmp(value[i].data, "ban=", 4) == 0
            || ngx_strncmp(value[i].data, "window=", 7) == 0)
        {
            s.data = (u_char *) ngx_strchr(value[i].data, '=') + 1;
            s.len = (size_t) (value[i].data + value[i].len - s.data);

            n = ngx_parse_time(&s, 1);

            if (n == NGX_ERROR || n < 1 || n > NGX_HTTP_MIR4GE_TIME_MAX) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid time \"%V\", it must be between "
                                   "1s and 30d", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (value[i].data[0] == 'b') {
                zone->ban_time = (time_t) n;

            } else {
                zone->window = (time_t) n;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "repeat=", 7) == 0) {

            n = ngx_atoi(value[i].data + 7, value[i].len - 7);

            if (n == NGX_ERROR || n < 1 || n > 1000) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid repeat \"%V\", it must be "
                                   "between 1 and 1000", &value[i]);
                return NGX_CONF_ERROR;
            }

            zone->repeat = (ngx_uint_t) n;
            continue;
        }

        if (ngx_strncmp(value[i].data, "ipv6_prefix=", 12) == 0) {

            n = ngx_atoi(value[i].data + 12, value[i].len - 12);

            if (n == NGX_ERROR || n < 32 || n > 128) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid ipv6_prefix \"%V\", it must be "
                                   "between 32 and 128", &value[i]);
                return NGX_CONF_ERROR;
            }

            zone->ipv6_prefix = (ngx_uint_t) n;
            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (name.len == 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" must have \"zone\" parameter",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (zone->threshold > NGX_HTTP_MIR4GE_SCORE_MAX) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "threshold of zone \"%V\" is above %d, the most "
                           "one rule scores: no rule bans on its own",
                           &name, NGX_HTTP_MIR4GE_SCORE_MAX);
    }

    shm_zone = ngx_shared_memory_add(cf, &name, (size_t) size,
                                     &ngx_http_mir4ge_module);
    if (shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    if (shm_zone->data) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "duplicate zone \"%V\"", &name);
        return NGX_CONF_ERROR;
    }

    zone->name = shm_zone->shm.name;

    shm_zone->init = ngx_http_mir4ge_init_zone;
    shm_zone->data = zone;

    return NGX_CONF_OK;
}


/* mir4ge zone=name | off; */

static char *
ngx_http_mir4ge(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    ngx_str_t                    *value, name;
    ngx_http_mir4ge_main_conf_t  *mcf;

    if (lcf->shm_zone != NGX_CONF_UNSET_PTR) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        lcf->shm_zone = NULL;
        return NGX_CONF_OK;
    }

    if (value[1].len <= 5 || ngx_strncmp(value[1].data, "zone=", 5) != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\", expected "
                           "\"zone=name\" or \"off\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    name.data = value[1].data + 5;
    name.len = value[1].len - 5;

    /* a zone that is never declared fails later with "zero size" */

    lcf->shm_zone = ngx_shared_memory_add(cf, &name, 0,
                                          &ngx_http_mir4ge_module);
    if (lcf->shm_zone == NULL) {
        return NGX_CONF_ERROR;
    }

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mir4ge_module);
    mcf->enabled = 1;

    return NGX_CONF_OK;
}


/* mir4ge_trap [= | ~ | ~*] pattern [score=N] [fake=file [type=mime]]; */

static char *
ngx_http_mir4ge_trap(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    u_char                  *c;
    ngx_int_t                score;
    ngx_str_t               *value, file;
    ngx_uint_t               i;
    ngx_http_mir4ge_trap_t  *trap;

    value = cf->args->elts;

    if (lcf->traps == NULL) {
        lcf->traps = ngx_array_create(cf->pool, 16,
                                      sizeof(ngx_http_mir4ge_trap_t));
        if (lcf->traps == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    trap = ngx_array_push(lcf->traps);
    if (trap == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(trap, sizeof(ngx_http_mir4ge_trap_t));

    trap->type = NGX_HTTP_MIR4GE_PREFIX;
    trap->score = NGX_HTTP_MIR4GE_DEFAULT_SCORE;
    i = 1;

    if (value[1].len == 1 && value[1].data[0] == '=') {
        trap->type = NGX_HTTP_MIR4GE_EXACT;
        i = 2;

    } else if (value[1].len == 1 && value[1].data[0] == '~') {
        trap->type = NGX_HTTP_MIR4GE_REGEX;
        i = 2;

    } else if (value[1].len == 2 && value[1].data[0] == '~'
               && value[1].data[1] == '*')
    {
        trap->type = NGX_HTTP_MIR4GE_REGEX;
        i = 2;
    }

    if (i >= cf->args->nelts) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "missing trap pattern");
        return NGX_CONF_ERROR;
    }

    trap->pattern = value[i++];

    if (trap->type == NGX_HTTP_MIR4GE_REGEX) {
#if (NGX_PCRE)
        /* Only the two-character operator "~*" ignores case. */
        trap->regex = ngx_http_mir4ge_regex(cf, &trap->pattern,
                                            value[1].len == 2);
        if (trap->regex == NULL) {
            return NGX_CONF_ERROR;
        }
#else
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "using regex \"%V\" requires PCRE library",
                           &trap->pattern);
        return NGX_CONF_ERROR;
#endif

    } else if (trap->pattern.len < 2 || trap->pattern.data[0] != '/') {
        /* a trap on "/" would ban every visitor of the site */
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid trap \"%V\": it must start with \"/\" "
                           "and must not be \"/\" alone", &trap->pattern);
        return NGX_CONF_ERROR;
    }

    for ( /* void */ ; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "score=", 6) == 0) {

            score = ngx_http_mir4ge_parse_score(&value[i]);
            if (score == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid score \"%V\", it must be between "
                                   "1 and %d", &value[i],
                                   NGX_HTTP_MIR4GE_SCORE_MAX);
                return NGX_CONF_ERROR;
            }

            trap->score = (ngx_uint_t) score;
            continue;
        }

        if (ngx_strncmp(value[i].data, "name=", 5) == 0) {

            if (ngx_http_mir4ge_parse_name(cf, &value[i], &trap->name)
                != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "fake=", 5) == 0) {

            file.data = value[i].data + 5;
            file.len = value[i].len - 5;

            if (file.len == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid parameter \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            if (trap->type != NGX_HTTP_MIR4GE_EXACT) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "\"fake=\" needs an exact trap "
                                   "(\"mir4ge_trap = %V ...\"): a decoy "
                                   "answered for many paths gives the "
                                   "honeypot away", &trap->pattern);
                return NGX_CONF_ERROR;
            }

            if (ngx_http_mir4ge_read_fake(cf, &file, &trap->fake,
                                          &trap->fake_mtime)
                != NGX_CONF_OK)
            {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "type=", 5) == 0) {

            trap->fake_type.data = value[i].data + 5;
            trap->fake_type.len = value[i].len - 5;

            /* the value goes into a response header: printable ASCII only */

            if (trap->fake_type.len == 0
                || trap->fake_type.len > NGX_HTTP_MIR4GE_TYPE_MAX)
            {
                goto invalid_type;
            }

            for (c = trap->fake_type.data;
                 c < trap->fake_type.data + trap->fake_type.len;
                 c++)
            {
                if (*c < 0x20 || *c > 0x7e) {
                    goto invalid_type;
                }
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (trap->fake_type.len && trap->fake.data == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"type=\" requires \"fake=\"");
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;

invalid_type:

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "invalid parameter \"%V\": the type must be 1 to %d "
                       "printable ASCII characters", &value[i],
                       NGX_HTTP_MIR4GE_TYPE_MAX);
    return NGX_CONF_ERROR;
}


/* mir4ge_ua regex [score=N]; */

static char *
ngx_http_mir4ge_ua(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
#if (NGX_PCRE)
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    ngx_int_t              score;
    ngx_str_t             *value;
    ngx_uint_t             i;
    ngx_http_mir4ge_ua_t  *ua;

    value = cf->args->elts;

    if (lcf->uas == NULL) {
        lcf->uas = ngx_array_create(cf->pool, 8,
                                    sizeof(ngx_http_mir4ge_ua_t));
        if (lcf->uas == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    ua = ngx_array_push(lcf->uas);
    if (ua == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(ua, sizeof(ngx_http_mir4ge_ua_t));

    ua->pattern = value[1];
    ua->score = NGX_HTTP_MIR4GE_DEFAULT_SCORE;

    for (i = 2; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "name=", 5) == 0) {

            if (ngx_http_mir4ge_parse_name(cf, &value[i], &ua->name)
                != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "score=", 6) != 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid parameter \"%V\"", &value[i]);
            return NGX_CONF_ERROR;
        }

        score = ngx_http_mir4ge_parse_score(&value[i]);
        if (score == NGX_ERROR) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid score \"%V\", it must be between "
                               "1 and %d", &value[i],
                               NGX_HTTP_MIR4GE_SCORE_MAX);
            return NGX_CONF_ERROR;
        }

        ua->score = (ngx_uint_t) score;
    }

    /* User-Agent strings are matched case-insensitively */

    ua->regex = ngx_http_mir4ge_regex(cf, &ua->pattern, 1);
    if (ua->regex == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;

#else

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "\"%V\" requires PCRE library", &cmd->name);
    return NGX_CONF_ERROR;

#endif
}


/*
 * mir4ge_sig "regex" [in=uri,args,headers] [score=N];
 */

static char *
ngx_http_mir4ge_sig(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
#if (NGX_PCRE)
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    u_char                 *p, *last, *next;
    ngx_int_t               score;
    ngx_str_t              *value, word;
    ngx_uint_t              i;
    ngx_http_mir4ge_sig_t  *sig;

    value = cf->args->elts;

    if (lcf->sigs == NULL) {
        lcf->sigs = ngx_array_create(cf->pool, 8,
                                     sizeof(ngx_http_mir4ge_sig_t));
        if (lcf->sigs == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    sig = ngx_array_push(lcf->sigs);
    if (sig == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(sig, sizeof(ngx_http_mir4ge_sig_t));

    sig->pattern = value[1];
    sig->score = NGX_HTTP_MIR4GE_DEFAULT_SCORE;
    sig->in = NGX_HTTP_MIR4GE_IN_URI|NGX_HTTP_MIR4GE_IN_ARGS
              |NGX_HTTP_MIR4GE_IN_HEADERS;

    for (i = 2; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "name=", 5) == 0) {

            if (ngx_http_mir4ge_parse_name(cf, &value[i], &sig->name)
                != NGX_OK)
            {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "score=", 6) == 0) {

            score = ngx_http_mir4ge_parse_score(&value[i]);
            if (score == NGX_ERROR) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid score \"%V\", it must be between "
                                   "1 and %d", &value[i],
                                   NGX_HTTP_MIR4GE_SCORE_MAX);
                return NGX_CONF_ERROR;
            }

            sig->score = (ngx_uint_t) score;
            continue;
        }

        if (ngx_strcmp(value[i].data, "refuse") == 0) {
            sig->refuse = 1;
            continue;
        }

        if (ngx_strncmp(value[i].data, "in=", 3) == 0) {

            sig->in = 0;
            p = value[i].data + 3;
            last = value[i].data + value[i].len;

            while (p < last) {
                next = ngx_strlchr(p, last, ',');
                if (next == NULL) {
                    next = last;
                }

                word.data = p;
                word.len = (size_t) (next - p);

                if (word.len == 3 && ngx_strncmp(p, "uri", 3) == 0) {
                    sig->in |= NGX_HTTP_MIR4GE_IN_URI;

                } else if (word.len == 4 && ngx_strncmp(p, "args", 4) == 0) {
                    sig->in |= NGX_HTTP_MIR4GE_IN_ARGS;

                } else if (word.len == 7
                           && ngx_strncmp(p, "headers", 7) == 0)
                {
                    sig->in |= NGX_HTTP_MIR4GE_IN_HEADERS;

                } else {
                    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                       "invalid place \"%V\" in \"%V\", use "
                                       "uri, args or headers",
                                       &word, &value[i]);
                    return NGX_CONF_ERROR;
                }

                p = next + 1;
            }

            if (sig->in == 0) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "empty \"%V\"", &value[i]);
                return NGX_CONF_ERROR;
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    /*
     * A signature named "canary" stands for secrets that only a thief holds
     * (mir4ge-init writes one from the decoys).  It scores like any other
     * and is also looked for after another signature matched.  The name
     * comes from the configuration, never from a request.
     */

    if (sig->name.len == sizeof("canary") - 1
        && ngx_strncmp(sig->name.data, "canary", sig->name.len) == 0)
    {
        sig->canary = 1;
    }

    /* signatures are matched case-insensitively */

    sig->regex = ngx_http_mir4ge_regex(cf, &sig->pattern, 1);
    if (sig->regex == NULL) {
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;

#else

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "\"%V\" requires PCRE library", &cmd->name);
    return NGX_CONF_ERROR;

#endif
}


/*
 * mir4ge_notfound off;
 * mir4ge_notfound N/time [score=N];
 */

static char *
ngx_http_mir4ge_notfound_conf(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    u_char      *slash;
    ngx_int_t    n, score, ms;
    ngx_str_t   *value, t;

    if (lcf->notfound_n != NGX_CONF_UNSET_UINT) {
        return "is duplicate";
    }

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {

        if (cf->args->nelts != 2) {
            return "has too many parameters with \"off\"";
        }

        lcf->notfound_n = 0;
        return NGX_CONF_OK;
    }

    slash = ngx_strlchr(value[1].data, value[1].data + value[1].len, '/');

    if (slash == NULL) {
        goto invalid;
    }

    n = ngx_atoi(value[1].data, (size_t) (slash - value[1].data));

    t.data = slash + 1;
    t.len = (size_t) (value[1].data + value[1].len - t.data);

    ms = ngx_parse_time(&t, 0);

    if (n == NGX_ERROR || n < 1 || n > 100000
        || ms == NGX_ERROR || ms < 1000 || ms > 3600000)
    {
        goto invalid;
    }

    lcf->notfound_n = (ngx_uint_t) n;
    lcf->notfound_t = (ngx_msec_t) ms;
    lcf->notfound_score = NGX_HTTP_MIR4GE_DEFAULT_SCORE;

    lcf->notfound_rule.len = sizeof("notfound ") - 1 + value[1].len;
    lcf->notfound_rule.data = ngx_pnalloc(cf->pool, lcf->notfound_rule.len);
    if (lcf->notfound_rule.data == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_sprintf(lcf->notfound_rule.data, "notfound %V", &value[1]);

    if (cf->args->nelts == 3) {

        if (ngx_strncmp(value[2].data, "score=", 6) != 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid parameter \"%V\"", &value[2]);
            return NGX_CONF_ERROR;
        }

        score = ngx_http_mir4ge_parse_score(&value[2]);
        if (score == NGX_ERROR) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid score \"%V\", it must be between "
                               "1 and %d", &value[2],
                               NGX_HTTP_MIR4GE_SCORE_MAX);
            return NGX_CONF_ERROR;
        }

        lcf->notfound_score = (ngx_uint_t) score;
    }

    return NGX_CONF_OK;

invalid:

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "invalid rate \"%V\", it must look like \"50/10s\": "
                       "1 to 100000 answers per 1s to 1h", &value[1]);
    return NGX_CONF_ERROR;
}


/*
 * mir4ge_tarpit [delay=time] [max=N] [overflow=close|deny];
 */

static char *
ngx_http_mir4ge_tarpit(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_mir4ge_main_conf_t *mcf = conf;

    ngx_int_t    n, ms;
    ngx_str_t   *value, s;
    ngx_uint_t   i;

    if (mcf->tarpit_delay != NGX_CONF_UNSET_MSEC
        || mcf->tarpit_max != NGX_CONF_UNSET_UINT
        || mcf->tarpit_overflow != NGX_CONF_UNSET_UINT)
    {
        return "is duplicate";
    }

    value = cf->args->elts;

    for (i = 1; i < cf->args->nelts; i++) {

        if (ngx_strncmp(value[i].data, "delay=", 6) == 0) {

            s.data = value[i].data + 6;
            s.len = value[i].len - 6;

            ms = ngx_parse_time(&s, 0);

            if (ms == NGX_ERROR || ms < 1000 || ms > 600000) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid delay \"%V\", it must be between "
                                   "1s and 10m", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->tarpit_delay = (ngx_msec_t) ms;
            continue;
        }

        if (ngx_strncmp(value[i].data, "max=", 4) == 0) {

            n = ngx_atoi(value[i].data + 4, value[i].len - 4);

            if (n == NGX_ERROR || n < 1 || n > 100000) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "invalid max \"%V\", it must be between "
                                   "1 and 100000", &value[i]);
                return NGX_CONF_ERROR;
            }

            mcf->tarpit_max = (ngx_uint_t) n;
            continue;
        }

        if (ngx_strcmp(value[i].data, "overflow=close") == 0) {
            mcf->tarpit_overflow = NGX_HTTP_MIR4GE_CLOSE;
            continue;
        }

        if (ngx_strcmp(value[i].data, "overflow=deny") == 0) {
            mcf->tarpit_overflow = NGX_HTTP_MIR4GE_DENY;
            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    return NGX_CONF_OK;
}


/* mir4ge_allow address | CIDR; */

static char *
ngx_http_mir4ge_allow(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_mir4ge_loc_conf_t *lcf = conf;

    ngx_int_t    rc;
    ngx_str_t   *value;
    ngx_cidr_t  *cidr;

    value = cf->args->elts;

    if (lcf->allow == NULL) {
        lcf->allow = ngx_array_create(cf->pool, 4, sizeof(ngx_cidr_t));
        if (lcf->allow == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    cidr = ngx_array_push(lcf->allow);
    if (cidr == NULL) {
        return NGX_CONF_ERROR;
    }

    rc = ngx_ptocidr(&value[1], cidr);

    if (rc == NGX_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid address or network \"%V\"", &value[1]);
        return NGX_CONF_ERROR;
    }

    if (rc == NGX_DONE) {
        ngx_conf_log_error(NGX_LOG_WARN, cf, 0,
                           "low address bits of %V are meaningless",
                           &value[1]);
    }

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_mir4ge_parse_score(ngx_str_t *value)
{
    ngx_int_t  n;

    n = ngx_atoi(value->data + 6, value->len - 6);

    if (n == NGX_ERROR || n < 1 || n > NGX_HTTP_MIR4GE_SCORE_MAX) {
        return NGX_ERROR;
    }

    return n;
}


/* "name=" gives a rule a short name for logs: [A-Za-z0-9._-], 1 to 32 */

static ngx_int_t
ngx_http_mir4ge_parse_name(ngx_conf_t *cf, ngx_str_t *value, ngx_str_t *name)
{
    u_char  c, *p, *last;

    p = value->data + 5;
    last = value->data + value->len;

    if (last - p < 1 || last - p > 32) {
        goto invalid;
    }

    for (name->data = p; p < last; p++) {
        c = *p;

        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
        {
            goto invalid;
        }
    }

    name->len = (size_t) (last - name->data);

    return NGX_OK;

invalid:

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                       "invalid name \"%V\": 1 to 32 letters, digits, "
                       "\".\", \"_\" or \"-\"", value);
    return NGX_ERROR;
}


/*
 * Decoy documents are read here, once, while the configuration is parsed:
 * the request path never touches the filesystem, and the size is bounded.
 */

static char *
ngx_http_mir4ge_read_fake(ngx_conf_t *cf, ngx_str_t *name, ngx_str_t *body,
    time_t *mtime)
{
    char             *rv;
    off_t             size;
    u_char           *buf;
    ssize_t           n;
    ngx_fd_t          fd;
    ngx_file_t        file;
    ngx_file_info_t   fi;

    if (ngx_conf_full_name(cf->cycle, name, 1) != NGX_OK) {
        return NGX_CONF_ERROR;
    }

    fd = ngx_open_file(name->data, NGX_FILE_RDONLY, NGX_FILE_OPEN, 0);

    if (fd == NGX_INVALID_FILE) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_open_file_n " \"%s\" failed", name->data);
        return NGX_CONF_ERROR;
    }

    rv = NGX_CONF_ERROR;

    if (ngx_fd_info(fd, &fi) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, ngx_errno,
                           ngx_fd_info_n " \"%s\" failed", name->data);
        goto done;
    }

    if (!ngx_is_file(&fi)) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" is not a regular file", name->data);
        goto done;
    }

    size = ngx_file_size(&fi);

    if (size > NGX_HTTP_MIR4GE_FAKE_MAX) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" is too large: %O bytes, the limit is %d",
                           name->data, size, NGX_HTTP_MIR4GE_FAKE_MAX);
        goto done;
    }

    buf = ngx_pnalloc(cf->pool, (size_t) size + 1);
    if (buf == NULL) {
        goto done;
    }

    ngx_memzero(&file, sizeof(ngx_file_t));

    file.fd = fd;
    file.name = *name;
    file.log = cf->log;

    n = ngx_read_file(&file, buf, (size_t) size, 0);

    if (n == NGX_ERROR) {
        goto done;
    }

    if ((off_t) n != size) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%s\" changed while it was read", name->data);
        goto done;
    }

    body->data = buf;
    body->len = (size_t) size;
    *mtime = ngx_file_mtime(&fi);

    rv = NGX_CONF_OK;

done:

    if (ngx_close_file(fd) == NGX_FILE_ERROR) {
        ngx_conf_log_error(NGX_LOG_ALERT, cf, ngx_errno,
                           ngx_close_file_n " \"%s\" failed", name->data);
    }

    return rv;
}


#if (NGX_PCRE)

static ngx_regex_t *
ngx_http_mir4ge_regex(ngx_conf_t *cf, ngx_str_t *pattern, ngx_uint_t caseless)
{
    u_char                       *p;
    u_char                        errstr[NGX_MAX_CONF_ERRSTR];
    ngx_uint_t                    i;
    ngx_regex_compile_t           rc;
    ngx_http_mir4ge_compiled_t   *one;
    ngx_http_mir4ge_main_conf_t  *mcf;

    /*
     * The same rules are included in every server.  With pcre_jit on, each
     * copy of them compiled takes half a megabyte, so a pattern is compiled
     * once and its result used wherever it stands.  A match only reads it.
     * The list goes with the configuration it was made for, like the
     * patterns: the next one starts with its own.
     */

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mir4ge_module);
    one = mcf->regexes.elts;

    for (i = 0; i < mcf->regexes.nelts; i++) {
        if (one[i].caseless == caseless
            && one[i].pattern.len == pattern->len
            && ngx_memcmp(one[i].pattern.data, pattern->data, pattern->len)
               == 0)
        {
            return one[i].regex;
        }
    }

    ngx_memzero(&rc, sizeof(ngx_regex_compile_t));

    rc.pattern.len = sizeof(NGX_HTTP_MIR4GE_REGEX_LIMITS) - 1 + pattern->len;
    rc.pattern.data = ngx_pnalloc(cf->pool, rc.pattern.len + 1);
    if (rc.pattern.data == NULL) {
        return NULL;
    }

    p = ngx_cpymem(rc.pattern.data, NGX_HTTP_MIR4GE_REGEX_LIMITS,
                   sizeof(NGX_HTTP_MIR4GE_REGEX_LIMITS) - 1);
    p = ngx_cpymem(p, pattern->data, pattern->len);
    *p = '\0';                      /* PCRE1 reads up to it, PCRE2 the length */

    rc.pool = cf->pool;
    rc.options = caseless ? NGX_REGEX_CASELESS : 0;
    rc.err.len = NGX_MAX_CONF_ERRSTR;
    rc.err.data = errstr;

    if (ngx_regex_compile(&rc) == NGX_OK) {

        one = ngx_array_push(&mcf->regexes);
        if (one == NULL) {
            return NULL;
        }

        one->pattern = *pattern;
        one->caseless = caseless;
        one->regex = rc.regex;

        return rc.regex;
    }

    /* report the error against the pattern as it was written */

    rc.pattern = *pattern;
    rc.err.len = NGX_MAX_CONF_ERRSTR;

    if (ngx_regex_compile(&rc) == NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "the PCRE library does not support the match "
                           "limits mir4ge needs (\"%s\")",
                           NGX_HTTP_MIR4GE_REGEX_LIMITS);
        return NULL;
    }

    ngx_conf_log_error(NGX_LOG_EMERG, cf, 0, "%V", &rc.err);
    return NULL;
}

#endif


static ngx_int_t
ngx_http_mir4ge_add_variables(ngx_conf_t *cf)
{
    ngx_http_variable_t  *var, *v;

    for (v = ngx_http_mir4ge_vars; v->name.len; v++) {
        var = ngx_http_add_variable(cf, &v->name, v->flags);
        if (var == NULL) {
            return NGX_ERROR;
        }

        var->get_handler = v->get_handler;
        var->data = v->data;
    }

    return NGX_OK;
}


static void *
ngx_http_mir4ge_create_main_conf(ngx_conf_t *cf)
{
    ngx_http_mir4ge_main_conf_t  *mcf;

    mcf = ngx_pcalloc(cf->pool, sizeof(ngx_http_mir4ge_main_conf_t));
    if (mcf == NULL) {
        return NULL;
    }

    mcf->tarpit_delay = NGX_CONF_UNSET_MSEC;
    mcf->tarpit_max = NGX_CONF_UNSET_UINT;
    mcf->tarpit_overflow = NGX_CONF_UNSET_UINT;

    if (ngx_array_init(&mcf->regexes, cf->pool, 128,
                       sizeof(ngx_http_mir4ge_compiled_t))
        != NGX_OK)
    {
        return NULL;
    }

    return mcf;
}


static char *
ngx_http_mir4ge_init_main_conf(ngx_conf_t *cf, void *conf)
{
    ngx_http_mir4ge_main_conf_t  *mcf = conf;

    ngx_conf_init_msec_value(mcf->tarpit_delay, 30000);
    ngx_conf_init_uint_value(mcf->tarpit_max, 64);
    ngx_conf_init_uint_value(mcf->tarpit_overflow, NGX_HTTP_MIR4GE_CLOSE);

    return NGX_CONF_OK;
}


static void *
ngx_http_mir4ge_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_mir4ge_loc_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_mir4ge_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    /*
     * set by ngx_pcalloc():
     *
     *     conf->traps = NULL;
     *     conf->uas = NULL;
     *     conf->allow = NULL;
     */

    conf->shm_zone = NGX_CONF_UNSET_PTR;
    conf->action = NGX_CONF_UNSET_UINT;
    conf->dry_run = NGX_CONF_UNSET;
    conf->stealth = NGX_CONF_UNSET;
    conf->notfound_n = NGX_CONF_UNSET_UINT;

    return conf;
}


/*
 * Like other nginx list directives (add_header, allow...), traps, ua rules
 * and allow entries are inherited from the outer level only when the inner
 * level defines none of its own.
 */

static ngx_uint_t
ngx_http_mir4ge_has_canary(ngx_array_t *sigs)
{
    ngx_uint_t              i;
    ngx_http_mir4ge_sig_t  *sig;

    sig = sigs->elts;

    for (i = 0; i < sigs->nelts; i++) {
        if (sig[i].canary) {
            return 1;
        }
    }

    return 0;
}


static char *
ngx_http_mir4ge_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_mir4ge_loc_conf_t *prev = parent;
    ngx_http_mir4ge_loc_conf_t *conf = child;

    ngx_http_core_loc_conf_t   *clcf;

    ngx_conf_merge_ptr_value(conf->shm_zone, prev->shm_zone, NULL);

    if (conf->traps == NULL) {
        conf->traps = prev->traps;
    }

    if (conf->uas == NULL) {
        conf->uas = prev->uas;
    }

    if (conf->sigs == NULL) {
        conf->sigs = prev->sigs;

    } else if (prev->sigs && conf->sigs != prev->sigs
               && ngx_http_mir4ge_has_canary(prev->sigs)
               && !ngx_http_mir4ge_has_canary(conf->sigs))
    {
        /* merged at the end of "http": its line would say nothing */
        clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

        ngx_log_error(NGX_LOG_WARN, cf->log, 0,
                      "mir4ge_sig in %s%V%s replaces the signatures of the "
                      "outer level, its canary among them: include the "
                      "canary there too",
                      clcf->name.len ? "location \"" : "a server",
                      &clcf->name, clcf->name.len ? "\"" : "");
    }

    if (conf->notfound_n == NGX_CONF_UNSET_UINT) {
        conf->notfound_n = prev->notfound_n;
        conf->notfound_t = prev->notfound_t;
        conf->notfound_score = prev->notfound_score;
        conf->notfound_rule = prev->notfound_rule;
    }

    if (conf->notfound_n == NGX_CONF_UNSET_UINT) {
        conf->notfound_n = 0;
    }

    if (conf->allow == NULL) {
        conf->allow = prev->allow;
    }

    ngx_conf_merge_uint_value(conf->action, prev->action,
                              NGX_HTTP_MIR4GE_DENY);
    ngx_conf_merge_value(conf->dry_run, prev->dry_run, 0);
    ngx_conf_merge_value(conf->stealth, prev->stealth, 0);

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_mir4ge_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt          *h;
    ngx_http_core_main_conf_t    *cmcf;
    ngx_http_mir4ge_main_conf_t  *mcf;

    mcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_mir4ge_module);

    /* not used anywhere: cost nothing */

    if (!mcf->enabled) {
        return NGX_OK;
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_POST_READ_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_mir4ge_post_read_handler;

    /*
     * In the preaccess phase the client address is already the one realip
     * set (realip configured at http or server level does it in post-read).
     * Handlers of a phase run in reverse order of registration, so this one
     * runs before limit_req and limit_conn, and banned clients do not use
     * up their limits.
     */

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_PREACCESS_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_mir4ge_handler;

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_mir4ge_log_handler;

    return NGX_OK;
}
