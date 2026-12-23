#!/bin/sh
# Are the nginx versions pinned here still the latest?  Exit 1 when not.
#   Dockerfile: stable, what is released    compat.yml: mainline, tested only
set -eu
cd "$(dirname "$0")/.."
page=$(curl -fsSL --retry 3 https://nginx.org/en/download.html)
# "Mainline version ... nginx-X ... Stable version ... nginx-Y ... Legacy versions"
latest() {
    printf '%s' "$page" | tr '\n' ' ' | sed "s/.*$1 version//; s/$2 version.*//" |
        grep -oE 'nginx-[0-9]+\.[0-9]+\.[0-9]+' | head -1 | cut -d- -f2
}
mainline=$(latest Mainline Stable)
stable=$(latest Stable Legacy)
have_stable=$(sed -n 's/^ARG NGINX_VERSION=\([0-9.]*\)$/\1/p' Dockerfile)
have_mainline=$(sed -n 's/.*nginx: \([0-9.]*\), who: mainline.*/\1/p' .github/workflows/compat.yml)
[ -n "$mainline" ] && [ -n "$stable" ] || { echo "nginx.org has changed its page: cannot tell"; exit 1; }
echo "stable:   pinned $have_stable, latest $stable"
echo "mainline: pinned $have_mainline, latest $mainline"
[ "$have_stable" = "$stable" ] && [ "$have_mainline" = "$mainline" ] || {
    echo "Raise the pinned version: check the PGP signature, then update version and sha256."
    exit 1
}
