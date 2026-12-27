
/*
 * mir4ge fuzzing harnesses, built with libFuzzer, ASan and UBSan.
 *
 * The module source is included, so its static functions are called
 * directly, and the harness is linked with the objects of a plain nginx
 * build: the real pool, slab, rbtree, regex and unescape code runs.
 *
 * Copyright (C) Michell Hoduń (b4x), https://github.com/b44x
 * SPDX-License-Identifier: BSD-2-Clause
 */

/* the zone's allocations go through fz_slab_alloc_locked(), which can fail */
#define ngx_slab_alloc_locked  fz_slab_alloc_locked
#include "../../src/ngx_http_mir4ge_module.c"
#undef ngx_slab_alloc_locked

/* the macro renamed nginx's own declaration too */
void *ngx_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size);

static ngx_uint_t  fz_alloc_fail;

void *
fz_slab_alloc_locked(ngx_slab_pool_t *pool, size_t size)
{
    return fz_alloc_fail ? NULL : ngx_slab_alloc_locked(pool, size);
}

#include <ctype.h>
#include <glob.h>
#include <stdio.h>
#include <stdlib.h>


#define FZ_UNUSED  __attribute__((unused))


#define FZ_CHECK(cond)                                                        \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "check failed: %s at %s:%d\n", #cond,             \
                    __FILE__, __LINE__);                                      \
            abort();                                                          \
        }                                                                     \
    } while (0)


static ngx_log_t        fz_log;
static ngx_open_file_t  fz_log_file;
static ngx_cycle_t      fz_cycle;
static ngx_pool_t      *fz_conf_pool;


static void
fz_init_nginx(void)
{
    ngx_uint_t  n;

    ngx_use_stderr = 0;
    ngx_pid = getpid();
    ngx_time_init();

    ngx_pagesize = (ngx_uint_t) getpagesize();
    for (n = ngx_pagesize; n >>= 1; ngx_pagesize_shift++) { /* void */ }
    ngx_cacheline_size = NGX_CPU_CACHE_LINE;

    ngx_slab_sizes_init();
    ngx_regex_init();

    /* everything is logged, and formatted, into /dev/null */

    fz_log_file.fd = open("/dev/null", O_WRONLY);
    FZ_CHECK(fz_log_file.fd != -1);
    fz_log.file = &fz_log_file;
    fz_log.log_level = NGX_LOG_DEBUG;

    /* the slab and regex code log through the cycle */
    fz_cycle.log = &fz_log;
    ngx_cycle = &fz_cycle;

    fz_conf_pool = ngx_create_pool(16384, &fz_log);
    FZ_CHECK(fz_conf_pool != NULL);
}


/*
 * A configuration to read directives into, with the main configuration of the
 * module, where the patterns compiled so far are.
 */

FZ_UNUSED static void
fz_conf(ngx_conf_t *cf)
{
    static void                 *main_conf[1];
    static ngx_http_conf_ctx_t   ctx;

    ngx_memzero(cf, sizeof(ngx_conf_t));
    cf->pool = fz_conf_pool;
    cf->temp_pool = fz_conf_pool;
    cf->log = &fz_log;

    if (main_conf[0] == NULL) {
        ngx_http_mir4ge_module.ctx_index = 0;
        main_conf[0] = ngx_http_mir4ge_create_main_conf(cf);
        FZ_CHECK(main_conf[0] != NULL);
        ctx.main_conf = main_conf;
    }

    cf->ctx = &ctx;
}


/*
 * Splits one line of a rule pack into arguments the way nginx does: quotes,
 * the escapes nginx knows (\" \' \\ \t \r \n), the final ";".
 */

FZ_UNUSED static ngx_array_t *
fz_tokenize(ngx_pool_t *pool, const char *line)
{
    char         quote;
    u_char      *buf, *d;
    ngx_str_t   *arg;
    const char  *s;
    ngx_array_t *args;

    args = ngx_array_create(pool, 8, sizeof(ngx_str_t));
    FZ_CHECK(args != NULL);

    for (s = line; *s; ) {

        while (*s == ' ' || *s == '\t') {
            s++;
        }

        if (*s == '\0' || *s == ';' || *s == '#' || *s == '\n') {
            break;
        }

        buf = ngx_pnalloc(pool, strlen(s) + 1);
        FZ_CHECK(buf != NULL);
        d = buf;
        quote = 0;

        if (*s == '"' || *s == '\'') {
            quote = *s++;
        }

        while (*s) {
            if (quote ? *s == quote
                      : (*s == ' ' || *s == '\t' || *s == ';' || *s == '\n'))
            {
                break;
            }

            if (*s == '\\') {
                switch (s[1]) {
                case '"': case '\'': case '\\':
                    s++;
                    break;
                case 't': *d++ = '\t'; s += 2; continue;
                case 'r': *d++ = '\r'; s += 2; continue;
                case 'n': *d++ = '\n'; s += 2; continue;
                }
            }

            *d++ = (u_char) *s++;
        }

        if (quote && *s == quote) {
            s++;
        }

        *d = '\0';

        arg = ngx_array_push(args);
        FZ_CHECK(arg != NULL);
        arg->data = buf;
        arg->len = (size_t) (d - buf);
    }

    return args;
}


/*
 * Loads every shipped rule pack (the .conf files in rules/) into a location
 * configuration with the module's own directive handlers.  Decoys are left
 * out: they would need files, and the harness looks at matching.
 */

FZ_UNUSED static void
fz_load_rules(ngx_http_mir4ge_loc_conf_t *lcf, const char *dir)
{
    char          pattern[1024], line[8192], *path;
    FILE         *f;
    char         *rv;
    glob_t        g;
    ngx_str_t    *a;
    ngx_uint_t    i, j, n;
    ngx_conf_t    cf;
    ngx_array_t  *args;

    fz_conf(&cf);

    snprintf(pattern, sizeof(pattern), "%s/*.conf", dir);
    FZ_CHECK(glob(pattern, 0, NULL, &g) == 0 && g.gl_pathc > 0);

    for (n = 0; n < g.gl_pathc; n++) {

        path = g.gl_pathv[n];
        f = fopen(path, "r");
        FZ_CHECK(f != NULL);

        while (fgets(line, sizeof(line), f)) {

            args = fz_tokenize(fz_conf_pool, line);
            if (args->nelts == 0) {
                continue;
            }

            a = args->elts;

            /* drop decoy parameters */
            for (i = 1, j = 1; i < args->nelts; i++) {
                if (ngx_strncmp(a[i].data, "fake=", 5) == 0
                    || ngx_strncmp(a[i].data, "type=", 5) == 0)
                {
                    continue;
                }
                a[j++] = a[i];
            }
            args->nelts = j;

            cf.args = args;

            if (ngx_strcmp(a[0].data, "mir4ge_trap") == 0) {
                rv = ngx_http_mir4ge_trap(&cf, NULL, lcf);

            } else if (ngx_strcmp(a[0].data, "mir4ge_ua") == 0) {
                rv = ngx_http_mir4ge_ua(&cf, NULL, lcf);

            } else if (ngx_strcmp(a[0].data, "mir4ge_sig") == 0) {
                rv = ngx_http_mir4ge_sig(&cf, NULL, lcf);

            } else {
                fprintf(stderr, "unknown directive in %s: %s", path, line);
                abort();
            }

            if (rv != NGX_CONF_OK) {
                fprintf(stderr, "rule refused in %s: %s", path, line);
                abort();
            }
        }

        fclose(f);
    }

    globfree(&g);

    FZ_CHECK(lcf->traps && lcf->uas && lcf->sigs);
}


FZ_UNUSED static ngx_http_mir4ge_loc_conf_t *
fz_loc_conf(void)
{
    ngx_http_mir4ge_loc_conf_t  *lcf;

    lcf = ngx_http_mir4ge_create_loc_conf(&(ngx_conf_t) {
                                              .pool = fz_conf_pool });
    FZ_CHECK(lcf != NULL);

    lcf->shm_zone = NULL;
    lcf->action = NGX_HTTP_MIR4GE_DENY;
    lcf->dry_run = 0;
    lcf->stealth = 0;
    lcf->notfound_n = 0;

    return lcf;
}
