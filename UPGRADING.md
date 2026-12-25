# Upgrading

The [releases](https://github.com/b44x/mir4ge-nginx/releases) say what is new. Whatever the version:

- a module fits one nginx version: build it again when nginx is updated;
- a new module needs nginx **restarted**. Run `nginx -t` first;
- with Docker, keep `fake/` and `local/` in volumes, as the
  [examples](examples) do, or a new container gets new decoys.

## Put a new module in place

When you built it yourself, in the directory of the nginx source, as root:

```sh
M=/usr/lib/nginx/modules/ngx_http_mir4ge_module.so
OLD=/root/mir4ge_module.old
{ [ ! -e $OLD ] || { echo "STOP: $OLD is there already"; false; }; } &&
  install -m 600 $M $OLD.part && cmp $M $OLD.part && mv -f $OLD.part $OLD &&
  install -m 644 objs/ngx_http_mir4ge_module.so $M.new && mv -f $M.new $M &&
  nginx -t && systemctl restart nginx && echo "DONE: now open your site"
```

Each step waits for the one before, and nginx is only restarted when it accepts the
new module. **No `DONE` at the end? Then go back**, whatever it was that failed:

```sh
M=/usr/lib/nginx/modules/ngx_http_mir4ge_module.so
OLD=/root/mir4ge_module.old
install -m 644 $OLD $M.new && mv -f $M.new $M &&
  nginx -t && systemctl restart nginx && echo "BACK: now open your site"
```

- `STOP`: nothing was changed. The copy is from last time, and it may be the only
  module that works, so it is not written over. **Run `nginx -t`.** Does it fail?
  Then go back, even if your sites answer: nginx has the old module in memory, and
  the copy is the last good one on disk. Does it pass, and did you restart nginx
  since? Then `rm /root/mir4ge_module.old` and start again.
- `cannot stat '/root/mir4ge_module.old'` when going back: it stopped before
  anything was changed, and there is nothing to go back to.
- The restart failed: your sites are down until you went back.

When your sites work, delete `/root/mir4ge_module.old`, or it stops the next update.

**Never `cp` over the module itself.** That writes into the file a running nginx is
using, and its workers crash at once. The README said `cp` until 0.1.8. Here the new
file is written beside the old one and then takes its name, so nginx goes on with
the old one until the restart.

## To 0.1.9

**The module is new, the first change since 0.1.5: restart nginx.** A reload is not
enough. nginx goes on with the module it has in memory, says nothing about it, and
everything looks as if the update were done.

- You built it yourself: build the new one and [put it in place](#put-a-new-module-in-place).
  The steps there restart nginx and keep the old module to go back to.
- Docker: take the new image and `docker compose up -d`, which makes a new container.

The restart forgets all bans and scores. No directive, variable or log format
changes. What the module does differently:

- a zone that is full lets clients without a ban go first, however many bans there
  are. A crowd of addresses, each with one missing page, could push out active bans.
  The limit is in the [README](README.md#mir4ge_zone);
- with `error_page 404 =200` and an application behind it, a request that tripped a
  trap and a signature at once got no answer at all, and with `=302` a redirect
  without an address. It gets a 404 now;
- clients that hang up at once no longer hold their place in the tarpit;
- a reload that changes `ipv6_prefix` of a zone is refused. Restart nginx for that, or
  give the zone another name. `nginx -t` does not notice, the error log does.

Two traps of `rules/traps-common.conf` changed as well: they
matched `.env`, `.git`, `.docker` and files such as `config.php.bak` anywhere in
a path and so banned people who opened or synced their own files in Gitea,
Nextcloud or over WebDAV. They now match at the top of a site and up to three deep
below the directories scanners try (`/app/.env`, `/api/v1/.git/config`). What is
not a trap any more: these names below any other directory, such as
`/uploads/.env`, `/files/.git/config` or `/wp-content/plugins/x/.env`. On six public
word lists of scanners that is 3 of about 1100 paths; scanners you meet may differ.
A path that matters to you can be a trap of your own: `mir4ge_trap /uploads/.env;`.

Copy the new `rules/` before you restart; the new image has them. Do not copy `conf/http.conf` and
`conf/server.conf` over yours if you changed them: they are the same as before,
and your settings would be gone.

Copy `tools/mir4ge-init` too and run it once before the restart (a container does so
when it starts). About every second installation had a decoy `/.git/HEAD` as old as
the package or the image, so with the same `ETag` as many others: one request was
enough to recognise mir4ge. Your decoys and secret traps stay.

The Prometheus exporter can now count what caught a client from the access log,
where strangers cannot add lines, as they can in the error log. Add the field
`mechanism` to your `mir4ge_json` format as shown under
[Variables](README.md#variables), reload nginx, then start the exporter with
`--detections SITE=access`. Without that it counts as before, and
`mir4ge_exporter_detections_verified` is 0.

A server whose addresses are people's own files from the top down (a WebDAV
share at `/`) still meets these traps: set `mir4ge off` in that location.

## From 0.1.5 to 0.1.8

Nothing to do. The module, the rules and the default configuration are the
same.

## From 0.1.4

Replace the module or the image and restart nginx. The configuration stays as
it is, with one thing to check: a client that `mir4ge_allow` exempts in one
location, and that is banned, is now refused when `try_files` or `error_page`
takes it to a location without that `mir4ge_allow`. Add it there too if such
clients should pass. The [notes of 0.1.5](https://github.com/b44x/mir4ge-nginx/releases/tag/v0.1.5) have the
details.

## From 0.1.3

Replace the module (or the image) and run `mir4ge-init` again;
the Docker image runs it at every start, so it needs `/etc/nginx/mir4ge`
writable. A new module needs nginx restarted, not reloaded (a reload keeps
the module it has loaded); put the file in place with `install` or `mv`,
not by copying over the one in use. With Docker, keep `fake/` and `local/`
in volumes: a new container without them gets new decoys, and secrets read
from the old ones stop being canaries. A volume over the whole
`/etc/nginx/mir4ge` keeps the old `conf/` and `rules/` too: the image's new
ones never show. It keeps `fake/` (secrets already read from the decoys stay
canaries) and the secret trap paths (they are in your `robots.txt`), names
the secret traps `trap:secret`, makes the canaries tell case and writes
`local/breadcrumbs.conf`: if your configuration includes `local/` files one
by one rather than `local/*.conf`, include that one too. With the decoys
kept from 0.1.3 that file usually holds no trap: the breadcrumb is the admin
path that newer decoys name. `MIR4GE_FORCE=1` makes new decoys and secret
trap paths, and secrets read from the old decoys then stop being canaries.

The `mir4ge` log format ends with `ban=... canary=...` now, and the error
log line of a request that carried a canary has `canary=yes` after
`banned=`: check log parsers anchored at the end of the line or expecting
`banned=yes rule=`.

## Rolling back to 0.1.3

Prepare the configuration **before restarting nginx with 0.1.3**. The old
module rejects the new trap names, variables and tarpit overflow option.

1. In the mir4ge directory, remove trap names from the generated files.

   ```sh
   sed -i 's/ name=[A-Za-z0-9._-]*;/;/' local/*.conf
   ```

2. Restore `http.conf`, `server.conf` and `rules/` from 0.1.3. The old
   image provides them unless a volume covers the whole directory.
3. In custom configuration files, remove `name=` from `mir4ge_trap`,
   `overflow=` from `mir4ge_tarpit` and any include of `static-site.conf`.
   Remove `$mir4ge_ban_state` and `$mir4ge_canary_hit` from your own
   `log_format` directives and any other references to these variables.
4. Check the prepared configuration with `nginx -t` using the 0.1.3 module
   or image before starting the service.

Secret traps, canaries and the breadcrumb keep working on 0.1.3.
