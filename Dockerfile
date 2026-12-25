# syntax=docker/dockerfile:1
#
# Targets:
#   test     nginx + mir4ge built with AddressSanitizer/UBSan, runs the suite
#   fuzz     libFuzzer harnesses for request handling and the shared zone
#   release  official nginx image with the mir4ge dynamic module installed
#
#   docker build --target test -t mir4ge-test . && docker run --rm mir4ge-test
#   docker build --target release -t mir4ge .

ARG NGINX_VERSION=1.30.9
# sha256 of nginx-1.30.9.tar.gz, taken after checking its PGP signature
# (Roman Arutyunyan, 4338 7825 DDB1 BB97 EC36 BA5D 007C 8D7C 15D8 7369)
ARG NGINX_SHA256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039


# --- test: sanitizer build -------------------------------------------------

# With another PCRE: "make test-pcre1".  Debian has PCRE1 up to bookworm.
ARG TEST_DEBIAN=trixie-slim
FROM debian:${TEST_DEBIAN} AS test
ARG NGINX_VERSION
ARG NGINX_SHA256
ARG PCRE_PACKAGE=libpcre2-dev
ARG PCRE_OPTIONS=
LABEL mir4ge.build=test

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl ${PCRE_PACKAGE} zlib1g-dev python3 \
      python3-h2 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
 && mv "nginx-${NGINX_VERSION}" nginx

COPY config /build/mir4ge/config
COPY src /build/mir4ge/src

# alignment checks are off: the nginx core reads unaligned words on purpose;
# NGX_DEBUG_PALLOC makes every pool allocation a malloc of its own, so ASan
# sees overreads of pool memory too
RUN cd nginx \
 && ./configure \
      --prefix=/opt/nginx \
      --with-debug \
      --with-compat \
      --with-http_realip_module \
      --with-http_v2_module --with-http_auth_request_module \
      ${PCRE_OPTIONS} \
      --add-dynamic-module=/build/mir4ge \
      --with-cc-opt="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=alignment -DNGX_DEBUG_PALLOC=1" \
      --with-ld-opt="-fsanitize=address,undefined" \
 && make modules CC="cc -Wconversion -Wshadow" \
 && make -j"$(nproc)" \
 && make install

COPY conf /build/conf
COPY rules /build/rules
COPY fake /build/fake
COPY tools /build/tools
COPY examples/static-site.conf /build/examples/static-site.conf
COPY contrib/fail2ban/hits.conf /build/contrib/fail2ban/hits.conf
COPY tests /build/tests

# detect_odr_violation=0: nginx itself defines ngx_module_names both in the
# binary and in every dynamic module (objs/*_modules.c), which ASan reports
ENV ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:detect_odr_violation=0 \
    UBSAN_OPTIONS=print_stacktrace=1 \
    NGINX_BIN=/opt/nginx/sbin/nginx \
    MIR4GE_MODULE=/opt/nginx/modules/ngx_http_mir4ge_module.so \
    MIR4GE_ROOT=/build

CMD ["python3", "-u", "/build/tests/test_mir4ge.py", "-v"]


# --- fuzz: libFuzzer harnesses ---------------------------------------------
#
# A plain nginx built with clang, ASan, UBSan and coverage; each harness
# includes the module source and links the nginx objects, so the real pool,
# slab, rbtree, regex and unescape code runs.  NGX_DEBUG_PALLOC makes every
# pool allocation a malloc of its own, so ASan sees overreads of pool memory.

FROM debian:trixie-slim AS fuzz
ARG NGINX_VERSION
ARG NGINX_SHA256
LABEL mir4ge.build=fuzz

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      binutils ca-certificates clang curl libc6-dev libclang-rt-19-dev \
      libpcre2-dev llvm make zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
 && mv "nginx-${NGINX_VERSION}" nginx

ENV FUZZ_CFLAGS="-O1 -g -fno-omit-frame-pointer -fno-sanitize=alignment -DNGX_DEBUG_PALLOC=1"

RUN cd nginx \
 && ./configure --with-cc=clang --with-compat \
      --with-cc-opt="$FUZZ_CFLAGS -fsanitize=address,undefined,fuzzer-no-link" \
      --with-ld-opt="-fsanitize=address,undefined" \
 && make -j"$(nproc)" \
 && objcopy --redefine-sym main=nginx_main objs/src/core/nginx.o

COPY src /build/src
COPY rules /build/rules
COPY tests/fuzz /build/tests/fuzz

RUN cd nginx \
 && for f in request zone; do \
      clang $FUZZ_CFLAGS -fsanitize=address,undefined,fuzzer -Wall \
        -I src/core -I src/event -I src/event/modules -I src/event/quic \
        -I src/os/unix -I src/http -I src/http/modules -I objs \
        -o /build/fuzz_$f /build/tests/fuzz/fuzz_$f.c \
        $(find objs/src -name '*.o') objs/ngx_modules.o \
        -lcrypt -lpcre2-8 -lz || exit 1; \
    done

ENV ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 \
    UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
    MIR4GE_RULES=/build/rules


# --- module: built against the official image ------------------------------

FROM nginx:${NGINX_VERSION} AS module
ARG NGINX_VERSION
ARG NGINX_SHA256

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl libpcre2-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

# a dynamic module only loads into the exact nginx version it was built for
RUN nginx -v 2>&1 | grep -qx "nginx version: nginx/${NGINX_VERSION}"

WORKDIR /build
RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
 && mv "nginx-${NGINX_VERSION}" nginx

COPY config /build/mir4ge/config
COPY src /build/mir4ge/src

RUN cd nginx \
 && ./configure \
      --with-compat \
      --add-dynamic-module=/build/mir4ge \
      --with-cc-opt="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIC" \
      --with-ld-opt="-Wl,-z,relro -Wl,-z,now" \
 && make modules \
 && strip --strip-unneeded objs/ngx_http_mir4ge_module.so


# --- release ---------------------------------------------------------------

FROM nginx:${NGINX_VERSION} AS release

LABEL org.opencontainers.image.source="https://github.com/b44x/mir4ge-nginx" \
      org.opencontainers.image.description="nginx with mir4ge: honeypot traps and silent bans for web scanners and AI pentest agents" \
      org.opencontainers.image.licenses="BSD-2-Clause"

COPY --from=module /build/nginx/objs/ngx_http_mir4ge_module.so \
     /usr/lib/nginx/modules/ngx_http_mir4ge_module.so
COPY conf /etc/nginx/mir4ge
COPY rules /etc/nginx/mir4ge/rules
COPY fake /etc/nginx/mir4ge/fake
COPY examples/static-site.conf /etc/nginx/mir4ge/static-site.conf
# works out of the box; mount your own nginx.conf over it
COPY examples/nginx.conf /etc/nginx/nginx.conf
COPY tools/mir4ge-init /usr/local/bin/mir4ge-init
# every new container gets its own decoys, and markers in them, at first start
COPY tools/40-mir4ge-init.sh /docker-entrypoint.d/40-mir4ge-init.sh
