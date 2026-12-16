# syntax=docker/dockerfile:1
#
# Targets:
#   test     nginx + mir4ge built with AddressSanitizer/UBSan, runs the suite
#   release  official nginx image with the mir4ge dynamic module installed
#
#   docker build --target test -t mir4ge-test . && docker run --rm mir4ge-test
#   docker build --target release -t mir4ge .

ARG NGINX_VERSION=1.30.9
# sha256 of nginx-1.30.9.tar.gz, taken after checking its PGP signature
# (Roman Arutyunyan, 4338 7825 DDB1 BB97 EC36 BA5D 007C 8D7C 15D8 7369)
ARG NGINX_SHA256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039


# --- test: sanitizer build -------------------------------------------------

FROM debian:trixie-slim AS test
ARG NGINX_VERSION
ARG NGINX_SHA256

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl libpcre2-dev zlib1g-dev python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /build
RUN curl -fsSLO "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" \
 && echo "${NGINX_SHA256}  nginx-${NGINX_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "nginx-${NGINX_VERSION}.tar.gz" \
 && mv "nginx-${NGINX_VERSION}" nginx

COPY config /build/mir4ge/config
COPY src /build/mir4ge/src

# alignment checks are off: the nginx core reads unaligned words on purpose
RUN cd nginx \
 && ./configure \
      --prefix=/opt/nginx \
      --with-debug \
      --with-compat \
      --with-http_realip_module \
      --add-dynamic-module=/build/mir4ge \
      --with-cc-opt="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize=alignment" \
      --with-ld-opt="-fsanitize=address,undefined" \
 && make modules CC="cc -Wconversion -Wshadow" \
 && make -j"$(nproc)" \
 && make install

COPY conf /build/conf
COPY rules /build/rules
COPY fake /build/fake
COPY tools /build/tools
COPY tests /build/tests

# detect_odr_violation=0: nginx itself defines ngx_module_names both in the
# binary and in every dynamic module (objs/*_modules.c), which ASan reports
ENV ASAN_OPTIONS=detect_leaks=0:abort_on_error=1:detect_odr_violation=0 \
    UBSAN_OPTIONS=print_stacktrace=1 \
    NGINX_BIN=/opt/nginx/sbin/nginx \
    MIR4GE_MODULE=/opt/nginx/modules/ngx_http_mir4ge_module.so \
    MIR4GE_ROOT=/build

CMD ["python3", "-u", "/build/tests/test_mir4ge.py", "-v"]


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
# works out of the box; mount your own nginx.conf over it
COPY examples/nginx.conf /etc/nginx/nginx.conf
COPY tools/mir4ge-init /usr/local/bin/mir4ge-init
# every new container gets its own decoys and secret traps at first start
COPY tools/40-mir4ge-init.sh /docker-entrypoint.d/40-mir4ge-init.sh
