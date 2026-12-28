#!/bin/sh
# Run by the official nginx image entrypoint: gives every new container its
# own decoys and the markers in them, once.  With MIR4GE_ROBOTS=/path/robots.txt
# it also makes listed traps, and puts their paths into that robots.txt.
set -e
if [ -n "${MIR4GE_ROBOTS:-}" ]; then
    # a robots.txt it refuses to touch (a link) must not keep nginx down
    /usr/local/bin/mir4ge-init --robots "$MIR4GE_ROBOTS" /etc/nginx/mir4ge \
        || /usr/local/bin/mir4ge-init /etc/nginx/mir4ge
else
    /usr/local/bin/mir4ge-init /etc/nginx/mir4ge
fi
