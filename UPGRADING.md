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

## To 0.2.0

Take the new module and restart nginx: you built it yourself, then
[put it in place](#put-a-new-module-in-place); with Docker, take the new image. The restart
forgets bans and scores. From an older version, read [0.1.10](#to-0110) and
[0.1.9](#to-019) too. **Keep the old module, or the name of the old image, for some days**, to
be able to go [back](#back-to-0110).

**Whom mir4ge bans, for how long and with what answer does not change by itself,** with one
exception: secret traps in a container that does not keep `local/`. `http.conf` with `server.conf`, the rules,
your decoys and your canaries stay as they are, and so does what the Docker image does without a
configuration of yours: an hour in the tarpit. This does change:

| | before | now | you have to do something |
|---|---|---|---|
| 403 of a ban, with `mir4ge_action deny` | no `Cache-Control` | `no-store`, so that a cache in front does not give it to others | no. Did you add it yourself? Then it is there twice, which does no harm |
| memory, with many sites | each site has the patterns once more | they are there once | no |
| secret traps, of a new installation | `mir4ge-init` made 2 to 5, one hit banned | none | no |
| secret traps you have | one hit bans | the same, as long as `local/` stays: no Docker, or a volume for it | [read this](#secret-traps) |
| secret traps in a container without a volume for `local/`, also with one for `fake/` | new ones with each container | none | [read this](#secret-traps) |
| `MIR4GE_ROBOTS`, `--robots`, without secret traps | made them | makes [listed traps](README.md#staying-invisible), which ban nobody | no |
| the [examples](examples) | refused nobody until you took out `mir4ge_dry_run on` | refuse nobody until you write `block-docker` | [when you run one from a clone](#an-example-from-a-clone) |

### The new modes

They are there if you want them: [detect and block](README.md#detect-then-block). Copy `modes.conf`,
`detect.conf`, `block.conf`, `block-docker.conf`, `allow-private.conf` and
`ruleset.conf` from `conf/` to `/etc/nginx/mir4ge/`, and `rules/sigs-block.conf` to
`/etc/nginx/mir4ge/rules/`. The Docker image has them. **Restart nginx with the new
module before you use them:** a reload goes on with the old one, which does not know `repeat`
and `refuse`, though `nginx -t` says that all is well.

New words in the log, only where you use `refuse`: `$mir4ge_status` can be `refused`. Does
something of yours count refusals or act on `$mir4ge_status`? `refused` is one request that got
403, not a ban. Update the exporter first: the one from before counts such a line as the event
`other` and not as a refusal.

### Secret traps

**`mir4ge-init` makes no new ones any more.** Their paths are in your public `robots.txt`, so
anybody can put one into a page as a picture, and your visitors are banned for looking at it.

Do you have some already? What `local/secret-traps.conf` says decides, not that the file is there:

- **It has a `mir4ge_trap` line that is not commented out:** nothing changes. The traps, `robots.txt`
  and hidden links stay. `MIR4GE_FORCE=1` makes new ones, as before.
- **It has none, or there is no such file:** you have no secret traps, and `mir4ge-init` makes none,
  also with `MIR4GE_FORCE=1`. With `--robots` or `MIR4GE_ROBOTS` you get listed traps, and their
  paths take the place of the old ones in `robots.txt`.

To give them up, in this order:

1. take the links of `local/hidden-links.html` out of your pages, if you put them there;
2. delete `local/secret-traps.conf` and `local/hidden-links.html`, then `nginx -t` and reload.
   Nobody is banned for these paths from here on;
3. take the lines of `local/robots.txt` out of your `robots.txt`. Or run
   `mir4ge-init --robots /path/to/robots.txt`: it puts [listed traps](README.md#staying-invisible) in
   their place, which are only logged. With Docker and `MIR4GE_ROBOTS`, the next start does that.

A container without a volume for `local/` has no secret traps from its first start with the
new image on, also when it has one for `fake/`. With `MIR4GE_ROBOTS` it gets listed traps. The lines of earlier containers stay
in your `robots.txt`, since nothing tells them from yours, and do no harm.

### An example from a clone

The examples use the modes and do not start with an older image. After `git pull`, run
`docker compose pull` before `docker compose up -d`.

**Did you switch blocking on,** with `mir4ge_dry_run off`? A change you did not commit
stops `git pull`, and nothing changes until you decide. If you committed it, git merges: with a
conflict, or without one and without asking. So look before you start it again:

```sh
grep -nE 'include mir4ge/|mir4ge_dry_run' conf.d/site.conf
```

You may keep your file: it works with the new image as before. The new one says
`include mir4ge/detect.conf` and bans nobody: write `block-docker` in place of `detect`. That is
not the same as before. A ban is ten minutes
and a plain 403, where it was an hour, in some examples in the tarpit. Missing pages no longer
count, and private addresses are never banned, except in a location with a `mir4ge_allow` of its
own: that replaces the list.

### Back to 0.1.10

**You use none of the modes, no `repeat` and no `refuse`?** Then nothing in your configuration has to
change: put the old module back, with the second block of commands
[above](#put-a-new-module-in-place), or name the image `ghcr.io/b44x/mir4ge-nginx:0.1.10`.

Otherwise the configuration goes first: 0.1.10 does not know these two words, and nginx does not start
with them. Without them the modes work there too. So a site in `detect` stays in `detect`, and one
with a zone of its own, such as `own.conf`, keeps it. **Do not write `server.conf` for
`detect.conf`:** that bans for an hour at the first trap.

With a module you built yourself, as root:

1. Take the words out of two files of mir4ge. What you changed in them stays. `File exists`? Then you
   did this before.

   ```sh
   cd /etc/nginx/mir4ge && mkdir /root/mir4ge-0.2.0 && cp -a . /root/mir4ge-0.2.0/ &&
     sed -i '/^ *mir4ge_zone /s/ repeat=[0-9]*//' modes.conf &&
     sed -i 's/sigs-block\.conf/sigs-common.conf/' ruleset.conf
   ```

2. Take them out of lines of your own. This shows where they are, and nothing when you are done:

   ```sh
   nginx -t && nginx -T 2>/dev/null | awk '/^# configuration file /{f=$4}
     /^[^#]*(mir4ge_zone.* repeat=|mir4ge_sig.* refuse|sigs-block)/{print f $0}'
   ```

   Write `sigs-common.conf` for `sigs-block.conf`, and nothing for `repeat=1` and `refuse`.
3. Let the old module read all of it, while nginx goes on with the new one:

   ```sh
   ( cd /etc/nginx && T=$(mktemp nginx.conf.try.XXXXXX) && trap 'rm -f "$T"' EXIT &&
     sed 's|^ *load_module .*ngx_http_mir4ge_module\.so.*|load_module /root/mir4ge_module.old;|' nginx.conf > "$T" &&
     grep mir4ge_module.old "$T" && nginx -t -c "/etc/nginx/$T" )
   ```

   It has to show the line with `mir4ge_module.old`, and `successful`. An error names the line to
   correct. Nothing at all? Your `load_module` is in another file: look for it, and try with a copy.
   You did not keep the old module? Build `v0.1.10` again, and put it there under that name.
4. Only then put the old module back, with the second block of commands [above](#put-a-new-module-in-place).

With Docker Compose, in the directory of `compose.yaml`. The image of 0.1.10 does not have the files of
the modes, so this makes one that does, from those you run now:

```sh
( mkdir mir4ge-back &&
  for f in modes detect block block-docker allow-private ruleset; do
    docker compose exec -T nginx cat /etc/nginx/mir4ge/$f.conf > mir4ge-back/$f.conf || exit 1; done &&
  sed -i.new -e '/^ *mir4ge_zone /s/ repeat=[0-9]*//' -e 's/sigs-block\.conf/sigs-common.conf/' mir4ge-back/*.conf &&
  printf 'FROM ghcr.io/b44x/mir4ge-nginx:0.1.10\nCOPY *.conf /etc/nginx/mir4ge/\n' | docker build -t mir4ge:back -f - mir4ge-back ) &&
C=$(docker compose ps -q nginx) &&
  docker run --rm --network "container:$C" --volumes-from "$C:ro" --entrypoint nginx mir4ge:back -t
```

Each step waits for the one before. Did it stop before `nginx:` said anything, or is it `File exists`?
Then there is no new image, and an old `mir4ge:back` says nothing about today: correct what failed,
`rm -r mir4ge-back`, and run the whole block again.

The last command only reads: nginx of 0.1.10 looks at the files of the container that runs, which goes on.
Does it name a line of your own files? Take `repeat=1` or `refuse` out there, and run that command
again. When it says `successful`:

```sh
MIR4GE_IMAGE=mir4ge:back docker compose up -d
```

Write `MIR4GE_IMAGE=mir4ge:back` into the file `.env` next to `compose.yaml`, or the next `up` takes another
image. There is no example for Nginx Proxy Manager in 0.1.10:
[take mir4ge out](examples/README.md#you-run-nginx-proxy-manager-already) there.

What is different then, in `block` and in zones of your own:

- **Every hit counts in full.** The same trap twice bans, where it took eleven hits. A page that shows a
  trap as a picture can ban who opens it twice. Is that too strict? Go back to `detect`.
- A clear payload is 10 points and goes on to your application. It gets no 403 of its own.
- A ban's 403 has no `Cache-Control`. With a cache or CDN in front, do not let it keep 403.

nginx restarts and forgets bans and scores. Decoys, canaries and secret traps stay when `fake/` and
`local/` do, and listed traps go on banning nobody. **A container that does not keep `local/` gets
secret traps again**, as every one of 0.1.10 does, and with `MIR4GE_ROBOTS` their paths are added to
your `robots.txt`.

Leave the exporter as it is: the one of 0.2.0 reads the log of both. An older one does not
take the counts of the new one when there is a `refused` in them. It puts the file aside as `.bad`
and counts again from the log that is there.

## To 0.1.10

Nothing in your configuration has to change, and no default does.

**Does your nginx use the old PCRE?** Then take the new module, and restart nginx.
With it, 0.1.2 to 0.1.9 could refuse to start or to reload, at random, saying `the PCRE
library does not support the match limits mir4ge needs`. Look:

```sh
nginx -V 2>&1 | tr ' ' '\n' | grep -i pcre
ldd "$(command -v nginx)" | grep pcre
```

`libpcre.so.3`, `--without-pcre2` or `--with-pcre=.../pcre-8...` is the old one;
`libpcre2-8.so.0` is not. The Docker images and the nginx of Debian 12 and 13 have the new
one. For these the module does the same as that of 0.1.9, so you may update it another time.
You built it yourself: [put it in place](#put-a-new-module-in-place).

**`robots.txt` changes with the next run of `mir4ge-init`**, which the Docker image does at
every start. Google's AdsBot ignores `User-agent: *`, so it gets a group with the secret trap
paths, and a file that names only some crawlers gets one for `*`:

- `local/robots.txt`, unless you changed it;
- your own file, if you name it with `--robots` or `MIR4GE_ROBOTS`. None of your lines
  changes, nor what they mean for any crawler;
- your application makes the file: add the group for AdsBot [there](README.md#staying-invisible).

**Did you use `--robots` or `MIR4GE_ROBOTS` before, and does a `Sitemap` or `Crawl-delay` stand
between two `User-agent` lines of your file?** Older versions put the trap paths there, and the
first of the two crawlers lost the rules below. `mir4ge-init` now names the two, but does not put
them together again: only you know what you meant. What it adds to every file, such as a missing
group for `*`, it adds here too. Compare the file with `local/robots.txt.orig`, the copy from before
the first run, and put the names together yourself. The next run adds the paths in the right place.

New, if you want them:

- four fields in the JSON log: `request_id`, `server_name`, `rule` and `upstream_status`.
  Copy the `log_format` under [Variables](README.md#variables), then `nginx -t` and reload. They
  are at the end of the line. The exporter and the dashboard count as before, with old
  lines, new ones, or both in one file. A SIEM that knows the fields by heart has to learn them first;
- `tools/mir4ge-remove` takes mir4ge out of a configuration and puts it back. Copy it to
  `/usr/local/bin` before you need it: [when something is wrong](TROUBLESHOOTING.md).

Back to 0.1.9: put the old module or image back and restart nginx. The JSON fields and the
new groups in `robots.txt` can stay.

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
