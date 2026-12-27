
/*
 * Fuzzes everything mir4ge does with the data of one request: matching the
 * shipped traps, User-Agent rules and signatures, decoding the query
 * string, escaping for the log, keying the client address, the variables.
 *
 * Input: one flags byte, then fields separated by "\n": the URI, the query
 * string, the User-Agent, and header values.  When the input carries a
 * Log4Shell lookup, the top three flag bits may pad the request the way an
 * attacker would to push it out of sight: 5 KB in front of the query
 * string, 1.5 KB in front of the last header, or 100 headers in front of
 * all but the User-Agent.
 *
 * Checks, besides ASan and UBSan:
 *   - no shipped pattern ever fails a match (hits its PCRE limits) on any
 *     input: that would be a ReDoS, and a way to slip past the rule;
 *   - no blind spots: a Log4Shell lookup anywhere in the URI, the decoded
 *     query string or any header is found, whatever comes before it;
 *   - log escaping yields printable ASCII only, no quote, and decodes back
 *     to the original;
 *   - the decoded query string is never longer than the query string;
 *   - IPv6 keys keep no bits past the prefix.
 *
 * Copyright (C) Michell Hoduń (b4x), https://github.com/b44x
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include "fuzz_common.h"


#define FZ_FIELDS_MAX  80
#define FZ_PAD_ARGS    1
#define FZ_PAD_VALUE   2
#define FZ_PAD_HEADERS 3

/* a decoy secret, last as mir4ge-init's local/canaries.conf comes */
#define FZ_CANARY      "Cnry7Tok3nAbcdEfgh9Zq"
#define FZ_CANARY2     "Zx9Second7CanaryTokQ"


/*
 * 0: the shipped rules and a canary, 1: the same with JIT, 2: canaries
 * first and last, and a pattern that hits its limits, 3: no rules at all
 */
static ngx_http_mir4ge_loc_conf_t  *fz_lcf[4];


/*
 * The second configuration matches with PCRE2 JIT ("pcre_jit on;"), which
 * fails differently (JIT stack).  nginx's regex allocator only works while
 * the configuration is read, so the patterns are compiled here again, with
 * the limits and options the module gave them.
 */

static ngx_regex_t *
fz_jit_copy(ngx_regex_t *re, ngx_str_t *pattern)
{
    int          err;
    u_char      *p;
    size_t       off, len;
    uint32_t     options;
    pcre2_code  *jit;

    FZ_CHECK(pcre2_pattern_info(re, PCRE2_INFO_ARGOPTIONS, &options) == 0);

    len = sizeof(NGX_HTTP_MIR4GE_REGEX_LIMITS) - 1 + pattern->len;
    p = ngx_pnalloc(fz_conf_pool, len);
    FZ_CHECK(p != NULL);
    ngx_memcpy(ngx_cpymem(p, NGX_HTTP_MIR4GE_REGEX_LIMITS,
                          sizeof(NGX_HTTP_MIR4GE_REGEX_LIMITS) - 1),
               pattern->data, pattern->len);

    jit = pcre2_compile(p, len, options, &err, &off, NULL);
    FZ_CHECK(jit != NULL);
    FZ_CHECK(pcre2_jit_compile(jit, PCRE2_JIT_COMPLETE) == 0);

    return jit;
}


static void
fz_jit(ngx_http_mir4ge_loc_conf_t *lcf)
{
    ngx_uint_t               i;
    ngx_http_mir4ge_ua_t    *ua;
    ngx_http_mir4ge_sig_t   *sig;
    ngx_http_mir4ge_trap_t  *trap;

    trap = lcf->traps->elts;
    for (i = 0; i < lcf->traps->nelts; i++) {
        if (trap[i].type == NGX_HTTP_MIR4GE_REGEX) {
            trap[i].regex = fz_jit_copy(trap[i].regex, &trap[i].pattern);
        }
    }

    ua = lcf->uas->elts;
    for (i = 0; i < lcf->uas->nelts; i++) {
        ua[i].regex = fz_jit_copy(ua[i].regex, &ua[i].pattern);
    }

    sig = lcf->sigs->elts;
    for (i = 0; i < lcf->sigs->nelts; i++) {
        sig[i].regex = fz_jit_copy(sig[i].regex, &sig[i].pattern);
    }
}


static void
fz_add_sig(ngx_http_mir4ge_loc_conf_t *lcf, const char *directive)
{
    ngx_conf_t  cf;

    fz_conf(&cf);
    cf.args = fz_tokenize(fz_conf_pool, directive);

    FZ_CHECK(ngx_http_mir4ge_sig(&cf, NULL, lcf) == NGX_CONF_OK);
}


static void
fz_add_canary(ngx_http_mir4ge_loc_conf_t *lcf)
{
    fz_add_sig(lcf, "mir4ge_sig \"" FZ_CANARY "\" name=canary score=1000;");
    FZ_CHECK(((ngx_http_mir4ge_sig_t *) lcf->sigs->elts)
             [lcf->sigs->nelts - 1].canary);
}


int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
    const char  *dir;

    dir = getenv("MIR4GE_RULES");
    if (dir == NULL) {
        dir = "/build/rules";
    }

    fz_init_nginx();

    fz_lcf[0] = fz_loc_conf();
    fz_load_rules(fz_lcf[0], dir);
    fz_add_canary(fz_lcf[0]);

    fz_lcf[1] = fz_loc_conf();
    fz_load_rules(fz_lcf[1], dir);
    fz_add_canary(fz_lcf[1]);
    fz_jit(fz_lcf[1]);

    fz_lcf[2] = fz_loc_conf();
    fz_add_sig(fz_lcf[2], "mir4ge_sig \"" FZ_CANARY2 "\" name=canary;");
    fz_load_rules(fz_lcf[2], dir);
    fz_add_sig(fz_lcf[2], "mir4ge_sig \"^(x+x+)+y$\" in=args,headers "
                          "name=redos;");
    fz_add_canary(fz_lcf[2]);

    fz_lcf[3] = fz_loc_conf();

    return 0;
}


/* a failed match is a pattern at its limits: never for shipped rules */

static void
fz_never_fails(ngx_regex_t *re, ngx_str_t *s, ngx_str_t *pattern)
{
    ngx_int_t  rc;

    rc = ngx_regex_exec(re, s, NULL, 0);

    if (rc < 0 && rc != NGX_REGEX_NO_MATCHED) {
        fprintf(stderr, "pattern failed with %d on %zu bytes: %.*s\n",
                (int) rc, s->len, (int) pattern->len, pattern->data);
        abort();
    }
}


static void
fz_pad(ngx_pool_t *pool, ngx_str_t *s, size_t n, u_char fill, u_char sep)
{
    u_char  *p;

    p = ngx_pnalloc(pool, n + 1 + s->len);
    FZ_CHECK(p != NULL);
    ngx_memset(p, fill, n);
    p[n] = sep;
    ngx_memcpy(p + n + 1, s->data, s->len);
    s->data = p;
    s->len += n + 1;
}


static ngx_uint_t
fz_has(ngx_str_t *s, const char *needle)
{
    return s->len && memmem(s->data, s->len, needle, strlen(needle)) != NULL;
}


static ngx_str_t
fz_cap(ngx_str_t s, size_t max)
{
    if (s.len > max) {
        s.len = max;
    }

    return s;
}


static void
fz_check_limits(ngx_http_request_t *r, ngx_http_mir4ge_loc_conf_t *lcf,
    ngx_str_t *uri, ngx_str_t *args, ngx_str_t *fields, ngx_uint_t nfields)
{
    ngx_str_t                s;
    ngx_uint_t               i, j;
    ngx_http_mir4ge_ua_t    *ua;
    ngx_http_mir4ge_sig_t   *sig;
    ngx_http_mir4ge_trap_t  *trap;

    trap = lcf->traps->elts;
    for (i = 0; i < lcf->traps->nelts; i++) {
        if (trap[i].type == NGX_HTTP_MIR4GE_REGEX) {
            fz_never_fails(trap[i].regex, uri, &trap[i].pattern);
        }
    }

    if (r->headers_in.user_agent) {
        s = fz_cap(r->headers_in.user_agent->value, NGX_HTTP_MIR4GE_UA_MAX);
        ua = lcf->uas->elts;
        for (i = 0; i < lcf->uas->nelts; i++) {
            fz_never_fails(ua[i].regex, &s, &ua[i].pattern);
        }
    }

    sig = lcf->sigs->elts;
    for (i = 0; i < lcf->sigs->nelts; i++) {

        if (sig[i].in & NGX_HTTP_MIR4GE_IN_URI) {
            fz_never_fails(sig[i].regex, uri, &sig[i].pattern);
        }

        if ((sig[i].in & NGX_HTTP_MIR4GE_IN_ARGS) && args->len) {
            fz_never_fails(sig[i].regex, args, &sig[i].pattern);
        }

        if (sig[i].in & NGX_HTTP_MIR4GE_IN_HEADERS) {
            for (j = 2; j < nfields; j++) {
                fz_never_fails(sig[i].regex, &fields[j], &sig[i].pattern);
            }
        }
    }
}


/*
 * What match_sig must return, worked out the slow way: every signature on
 * every input it looks at.  Shipped patterns never fail (checked above),
 * so a match is a match.
 */

/* 1: matched, 0: no match, -1: failed, which ends the search */

static ngx_int_t
fz_exec(ngx_http_mir4ge_sig_t *sig, ngx_str_t *s)
{
    ngx_int_t  rc;

    rc = ngx_regex_exec(sig->regex, s, NULL, 0);

    return (rc >= 0) ? 1 : (rc == NGX_REGEX_NO_MATCHED) ? 0 : -1;
}


static ngx_uint_t
fz_sig_matches(ngx_http_request_t *r, ngx_http_mir4ge_sig_t *sig,
    ngx_str_t *uri, ngx_str_t *args)
{
    ngx_int_t         rc;
    ngx_str_t         enc, dec;
    ngx_uint_t        i;
    ngx_list_part_t  *part;
    ngx_table_elt_t  *h;

    if (sig->in & NGX_HTTP_MIR4GE_IN_URI) {
        rc = fz_exec(sig, uri);
        if (rc != 0) {
            return rc > 0;
        }
    }

    if ((sig->in & NGX_HTTP_MIR4GE_IN_ARGS) && args->len) {
        rc = fz_exec(sig, args);
        if (rc != 0) {
            return rc > 0;
        }
    }

    if (!(sig->in & NGX_HTTP_MIR4GE_IN_HEADERS)) {
        return 0;
    }

    for (part = &r->headers_in.headers.part; part; part = part->next) {
        h = part->elts;

        for (i = 0; i < part->nelts; i++) {
            rc = fz_exec(sig, &h[i].value);
            if (rc != 0) {
                return rc > 0;
            }
        }
    }

    /* and the credentials of "Authorization: Basic", decoded */

    h = r->headers_in.authorization;

    if (h && h->value.len > 6
        && ngx_strncasecmp(h->value.data, (u_char *) "basic ", 6) == 0)
    {
        enc.data = h->value.data + 6;
        enc.len = h->value.len - 6;

        while (enc.len && enc.data[0] == ' ') {
            enc.data++;
            enc.len--;
        }

        if (enc.len && enc.len <= 4096) {
            dec.data = ngx_pnalloc(r->pool, ngx_base64_decoded_length(enc.len));
            FZ_CHECK(dec.data != NULL);

            if (ngx_decode_base64(&dec, &enc) == NGX_OK && dec.len) {
                return fz_exec(sig, &dec) > 0;
            }
        }
    }

    return 0;
}


static void
fz_check_sig_order(ngx_http_request_t *r, ngx_http_mir4ge_loc_conf_t *lcf,
    ngx_str_t *uri, ngx_str_t *args, ngx_http_mir4ge_sig_t *got,
    ngx_uint_t canary, ngx_http_mir4ge_sig_t *got_canary)
{
    ngx_uint_t              i, n, looked;
    ngx_http_mir4ge_sig_t  *sig, *first, *refuse, *hit;

    sig = lcf->sigs ? lcf->sigs->elts : NULL;
    n = lcf->sigs ? lcf->sigs->nelts : 0;
    first = NULL;
    refuse = NULL;
    hit = NULL;
    looked = 0;

    for (i = 0; i < n; i++) {
        looked = looked || sig[i].canary;

        if (fz_sig_matches(r, &sig[i], uri, args)) {
            if (first == NULL) {
                first = &sig[i];
            }

            if (refuse == NULL && sig[i].refuse) {
                refuse = &sig[i];
            }

            if (hit == NULL && sig[i].canary) {
                hit = &sig[i];
            }
        }
    }

    /* the first match, but the first with "refuse" if there is one, and the
     * first canary that matched, whatever came before it */

    FZ_CHECK(got == (refuse ? refuse : first));
    FZ_CHECK(got_canary == hit);
    FZ_CHECK(canary == (hit ? NGX_HTTP_MIR4GE_CANARY_HIT
                        : looked ? NGX_HTTP_MIR4GE_CANARY_MISS
                        : NGX_HTTP_MIR4GE_CANARY_NONE));
}


static void
fz_check_escape(ngx_pool_t *pool, ngx_str_t *src)
{
    u_char     c, d[NGX_HTTP_MIR4GE_LOG_MAX];
    size_t     i, n;
    ngx_str_t  dst;

    FZ_CHECK(ngx_http_mir4ge_escape(pool, src, &dst) == NGX_OK);
    FZ_CHECK(dst.len <= NGX_HTTP_MIR4GE_LOG_MAX * 4 + 3);

    n = 0;

    for (i = 0; i < dst.len; i++) {
        c = dst.data[i];

        FZ_CHECK(c >= 0x20 && c <= 0x7e && c != '"');

        if (src->len > NGX_HTTP_MIR4GE_LOG_MAX && i == dst.len - 3) {
            FZ_CHECK(ngx_strncmp(&dst.data[i], "...", 3) == 0);
            break;
        }

        if (c == '\\') {
            FZ_CHECK(i + 3 < dst.len);
            FZ_CHECK(dst.data[i + 1] == 'x');
            FZ_CHECK(isxdigit(dst.data[i + 2]) && isxdigit(dst.data[i + 3]));
            c = (u_char) ((ngx_hextoi(&dst.data[i + 2], 2)) & 0xff);
            i += 3;
        }

        FZ_CHECK(n < sizeof(d));
        d[n++] = c;
    }

    /* it decodes back to what was logged */
    FZ_CHECK(n == ngx_min(src->len, NGX_HTTP_MIR4GE_LOG_MAX));
    FZ_CHECK(ngx_memcmp(d, src->data, n) == 0);
}


static void
fz_check_key(const uint8_t *data, size_t size)
{
    u_char               key[NGX_HTTP_MIR4GE_KEY_LEN];
    size_t               len, i;
    ngx_uint_t           prefix;
    struct sockaddr_in   sin;
    struct sockaddr_in6  sin6;

    if (size < 17) {
        return;
    }

    ngx_memzero(&sin, sizeof(sin));
    sin.sin_family = AF_INET;
    ngx_memcpy(&sin.sin_addr, data, 4);
    FZ_CHECK(ngx_http_mir4ge_key((struct sockaddr *) &sin, 64, key, &len)
             == NGX_OK);
    FZ_CHECK(len == 4 && ngx_memcmp(key, data, 4) == 0);

    prefix = 32 + data[16] % 97;            /* 32 to 128, as configured */

    ngx_memzero(&sin6, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    ngx_memcpy(sin6.sin6_addr.s6_addr, data, 16);
    FZ_CHECK(ngx_http_mir4ge_key((struct sockaddr *) &sin6, prefix, key, &len)
             == NGX_OK);

    if (IN6_IS_ADDR_V4MAPPED(&sin6.sin6_addr)) {
        FZ_CHECK(len == 4 && ngx_memcmp(key, &data[12], 4) == 0);
        return;
    }

    FZ_CHECK(len == 16);

    for (i = 0; i < 128; i++) {
        if (i < prefix) {
            FZ_CHECK(((key[i / 8] ^ data[i / 8]) & (0x80 >> (i % 8))) == 0);
        } else {
            FZ_CHECK((key[i / 8] & (0x80 >> (i % 8))) == 0);
        }
    }
}


int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    u_char                       *hash;
    const uint8_t                *p, *last, *next;
    void                         *ctxs[1];
    ngx_str_t                     fields[FZ_FIELDS_MAX], args, sent;
    ngx_uint_t                    nfields, i, j, flags, pad;
    ngx_pool_t                   *pool;
    ngx_table_elt_t              *h;
    ngx_connection_t              c;
    ngx_http_request_t            r;
    ngx_http_mir4ge_ctx_t        *ctx;
    ngx_http_mir4ge_zone_t        zone;
    ngx_uint_t                    lookup;
    ngx_http_variable_value_t     v;
    ngx_http_mir4ge_sig_t        *sig, *canary;
    ngx_http_mir4ge_loc_conf_t   *lcf;

    if (size < 1) {
        return 0;
    }

    flags = data[0];
    pad = memmem(data, size, "${jndi", 6) ? flags >> 5 : 0;
    fz_check_key(data + 1, size - 1);

    pool = ngx_create_pool(4096, &fz_log);
    FZ_CHECK(pool != NULL);

    /*
     * Every field gets an allocation of its own, and pools are built with
     * NGX_DEBUG_PALLOC (one malloc per allocation): ASan sees a read even
     * one byte past the end of a field.
     */

    p = data + 1;
    last = data + size;

    for (nfields = 0; nfields < FZ_FIELDS_MAX; nfields++) {
        next = memchr(p, '\n', (size_t) (last - p));

        fields[nfields].len = (size_t) ((next ? next : last) - p);
        fields[nfields].data = ngx_pnalloc(pool, fields[nfields].len);
        FZ_CHECK(fields[nfields].data != NULL);
        ngx_memcpy(fields[nfields].data, p, fields[nfields].len);

        if (next == NULL) {
            nfields++;
            break;
        }

        p = next + 1;
    }

    if (pad == FZ_PAD_ARGS && nfields > 1) {
        fz_pad(pool, &fields[1], 5000, 'a', '&');
    }

    if (pad == FZ_PAD_VALUE && nfields > 3) {
        fz_pad(pool, &fields[nfields - 1], 1500, 'x', ' ');
    }

    ngx_memzero(&c, sizeof(c));
    c.log = &fz_log;

    ngx_memzero(&r, sizeof(r));
    r.connection = &c;
    r.pool = pool;
    r.main = &r;
    r.ctx = ctxs;
    ctxs[0] = NULL;
    ngx_http_mir4ge_module.ctx_index = 0;

    /*
     * The query string as sent comes after the first "?" or "#" of the
     * request line; nginx stops r.args at a "#", which the module must not.
     */

    r.uri = fields[0];
    ngx_str_null(&sent);
    ngx_str_set(&r.unparsed_uri, "/u");

    if (nfields > 1) {
        sent = fields[1];

        r.unparsed_uri.len = 3 + sent.len;
        r.unparsed_uri.data = ngx_pnalloc(pool, r.unparsed_uri.len);
        FZ_CHECK(r.unparsed_uri.data != NULL);
        ngx_memcpy(r.unparsed_uri.data, (flags & 2) ? "/u#" : "/u?", 3);
        ngx_memcpy(r.unparsed_uri.data + 3, sent.data, sent.len);

        r.args = sent;
        hash = ngx_strlchr(sent.data, sent.data + sent.len, '#');
        if (hash) {
            r.args.len = (size_t) (hash - sent.data);
        }
        if (flags & 2) {
            ngx_str_null(&r.args);
        }
    }

    FZ_CHECK(ngx_list_init(&r.headers_in.headers, pool, 4,
                           sizeof(ngx_table_elt_t))
             == NGX_OK);

    for (i = 2; i < nfields; i++) {
        h = ngx_list_push(&r.headers_in.headers);
        FZ_CHECK(h != NULL);
        ngx_memzero(h, sizeof(ngx_table_elt_t));
        h->hash = 1;
        ngx_str_set(&h->key, "X-Fuzz");
        h->value = fields[i];

        if (i == 2) {
            ngx_str_set(&h->key, "User-Agent");
            r.headers_in.user_agent = h;
        }

        if (i == 3) {
            ngx_str_set(&h->key, "Authorization");
            r.headers_in.authorization = h;
        }

        for (j = 0; i == 2 && pad == FZ_PAD_HEADERS && j < 100; j++) {
            h = ngx_list_push(&r.headers_in.headers);
            FZ_CHECK(h != NULL);
            ngx_memzero(h, sizeof(ngx_table_elt_t));
            h->hash = 1;
            ngx_str_set(&h->key, "X-Pad");
            ngx_str_set(&h->value, "x");
        }
    }

    lcf = fz_lcf[(flags & 1) | ((flags >> 6) & 2)];

    ctx = ngx_http_mir4ge_create_ctx(&r);
    FZ_CHECK(ctx != NULL);
    FZ_CHECK(ngx_http_mir4ge_get_ctx(&r) == ctx);

    /* what the request handler does with the request */

    (void) ngx_http_mir4ge_match_trap(&r, lcf->traps, &ctx->uri);
    (void) ngx_http_mir4ge_match_ua(&r, lcf->uas);
    FZ_CHECK(ctx->args.len == sent.len
             && (sent.len == 0
                 || ngx_memcmp(ctx->args.data, sent.data, sent.len) == 0));

    sig = ngx_http_mir4ge_match_sig(&r, lcf->sigs, &ctx->uri, &ctx->args,
                                    &ctx->canary, &canary);

    ngx_str_null(&args);

    if (sent.len) {
        FZ_CHECK(ngx_http_mir4ge_decode_args(&r, &ctx->args, &args)
                 == NGX_OK);
        FZ_CHECK(args.len <= sent.len);

        /* nothing to decode: the query string comes out as it went in */

        if (ngx_strlchr(sent.data, sent.data + sent.len, '%') == NULL
            && ngx_strlchr(sent.data, sent.data + sent.len, '+') == NULL)
        {
            FZ_CHECK(args.len == sent.len
                     && ngx_memcmp(args.data, sent.data, args.len) == 0);
        }
    }

    /*
     * No blind spots: "rce" looks everywhere, so a lookup is always found.
     * The raw query string counts too, so a decoder that cut it short or
     * dropped bytes would not hide itself: decoding keeps invalid escapes,
     * so a "${" in the raw query string is still there after it.
     */

    lookup = fz_has(&ctx->uri, "${jndi") || fz_has(&args, "${jndi")
             || fz_has(&sent, "${jndi");

    for (i = 2; i < nfields; i++) {
        lookup = lookup || fz_has(&fields[i], "${jndi");
    }

    if (lookup && lcf->sigs) {
        FZ_CHECK(sig != NULL);
    }

    /* the shipped patterns never fail; the third configuration's may */
    if (lcf == fz_lcf[0] || lcf == fz_lcf[1]) {
        fz_check_limits(&r, lcf, &ctx->uri, &args, fields, nfields);
    }
    fz_check_sig_order(&r, lcf, &ctx->uri, &args, sig, ctx->canary, canary);

    if (lcf->sigs
        && (fz_has(&ctx->uri, FZ_CANARY) || fz_has(&args, FZ_CANARY)))
    {
        FZ_CHECK(ctx->canary == NGX_HTTP_MIR4GE_CANARY_HIT);
    }

    for (i = 0; i < nfields; i++) {
        fz_check_escape(pool, &fields[i]);
    }

    /* the log line and the variables, as a scored request has them */

    ngx_memzero(&zone, sizeof(zone));
    zone.threshold = 10;
    zone.ipv6_prefix = 64;

    ctx->key_len = (flags & 2) ? 16 : 4;
    ngx_memzero(ctx->key, sizeof(ctx->key));
    ngx_memcpy(ctx->key, data, ngx_min(size, ctx->key_len));
    ctx->status = 1 + (flags >> 2) % 7;
    ctx->score = flags;
    ctx->event = "trap";
    ctx->rule = &fields[nfields - 1];

    ngx_http_mir4ge_log(&r, NGX_LOG_WARN, "trap", &zone, ctx->key,
                        ctx->key_len, ctx->score, ctx->rule, flags & 1,
                        flags & 2);

    FZ_CHECK(ngx_http_mir4ge_status_variable(&r, &v, 0) == NGX_OK);
    FZ_CHECK(ngx_http_mir4ge_score_variable(&r, &v, 0) == NGX_OK);
    FZ_CHECK(ngx_http_mir4ge_rule_variable(&r, &v, 0) == NGX_OK);
    FZ_CHECK(v.len == sizeof("trap:") - 1 + ctx->rule->len);

    ctx->canary = (flags >> 3) % 3;
    FZ_CHECK(ngx_http_mir4ge_canary_variable(&r, &v, 0) == NGX_OK);
    FZ_CHECK(!v.not_found && v.len == 1);

    ctx->ban = (flags >> 4) % 5;
    v.not_found = 0;
    FZ_CHECK(ngx_http_mir4ge_ban_variable(&r, &v, 0) == NGX_OK);
    FZ_CHECK(v.not_found == (ctx->ban == NGX_HTTP_MIR4GE_BAN_UNSET));

    ngx_destroy_pool(pool);

    return 0;
}
