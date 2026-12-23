# Upgrading

The [releases](https://github.com/b44x/mir4ge-nginx/releases) say what is new. Whatever the version:

- a module fits one nginx version: build it again when nginx is updated;
- a new module needs nginx **restarted**. Run `nginx -t` first;
- with Docker, keep `fake/` and `local/` in volumes, as the
  [examples](examples) do, or a new container gets new decoys.

## From 0.1.5 or later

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
