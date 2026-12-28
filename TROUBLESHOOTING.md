# When something is wrong

- [nginx does not start](#nginx-does-not-start)
- [Build the module again](#build-the-module-again)
- [Take mir4ge out](#take-mir4ge-out)
- [Somebody cannot get in](#somebody-cannot-get-in)
- [Everybody is banned](#everybody-is-banned)
- [mir4ge logs nothing](#mir4ge-logs-nothing)
- [Before nginx is updated](#before-nginx-is-updated)

## nginx does not start

`nginx -t` says why. While it fails, do not stop or restart nginx: a running one
goes on with the configuration it has.

| `nginx -t` says | what happened | what to do |
|---|---|---|
| `module "...mir4ge_module.so" version 1026002 instead of 1026003` | nginx was updated to another version | [build the module again](#build-the-module-again), or [take mir4ge out](#take-mir4ge-out) for now |
| `... is not binary compatible` | the module was built without `--with-compat` | build it with the commands of the README |
| `unknown directive "mir4ge_..."` | `load_module` is missing, or below another line than the first | put it at the top of `nginx.conf` |
| `duplicate zone "mir4ge"` | `modes.conf` and `http.conf` are both included | keep `modes.conf`, it contains the other |
| `"mir4ge..." directive is duplicate` | two modes in one server, or a line that the mode sets too | keep one mode; for settings of your own see [a mode of your own](README.md#detect-then-block) |
| `duplicate location "/.env"` | your site has that location, and `detect.conf` brings one | remove yours |
| `open() ".../mir4ge/..." failed` | a file is missing | copy `conf/`, `rules/` and `fake/` again, then run `mir4ge-init` |

## Build the module again

After nginx got a new version number. This leaves `/etc/nginx/mir4ge`, with your
settings and your decoys, as it is:

```sh
V=$(nginx -v 2>&1 | sed 's/.*nginx\///; s/ .*//')
cd /usr/local/src
curl -fO https://nginx.org/download/nginx-$V.tar.gz
curl -fO https://nginx.org/download/nginx-$V.tar.gz.asc
for k in arut pluknet sb thresh; do curl -fsS https://nginx.org/keys/$k.key | gpg --import; done
M=/usr/lib/nginx/modules/ngx_http_mir4ge_module.so
gpg --verify nginx-$V.tar.gz.asc nginx-$V.tar.gz && tar xzf nginx-$V.tar.gz &&
  cd nginx-$V && ./configure --with-compat --add-dynamic-module=../mir4ge && make modules &&
  install -m 644 objs/ngx_http_mir4ge_module.so $M.new && mv -f $M.new $M &&
  nginx -t && echo "DONE: now restart nginx"
```

Only after `DONE`: `systemctl restart nginx`, and open your site. Without it, nginx
goes on as it is while you do not restart it; the lines above say what failed, and
you can run the block again. **Never copy over the module with `cp`:** that writes
into the file a running nginx is using, and its workers crash. If the update of the
nginx package had stopped in the middle, finish it with `dpkg --configure -a`.

## Take mir4ge out

`mir4ge-remove` comes with mir4ge, in `tools/`. It works with an nginx that does
not start, and never starts or stops nginx itself:

```sh
mir4ge-remove               # shows what would go, changes nothing
mir4ge-remove --apply       # takes it out and runs nginx -t
```

Is your configuration not in `/etc/nginx`, name the directory at the end:
`mir4ge-remove --apply /usr/local/nginx/conf`. That one is changed, and that one is
tested. An nginx you start with `-p DIRECTORY` needs the same `-p` here.

Only when it says `done`: `systemctl restart nginx`. A restart, not a reload: only
that lets go of the module. Then **open your sites**: a page made by PHP or your application, and one
that should be closed. `nginx -t` checks the grammar, not that.

It warns about files such as `.env`, `.git` or backups in your document roots.
mir4ge answered for many of these names; without it nginx hands them out, unless a
`deny` of yours covers them. It knows common names and looks four directories deep:
no warning does not mean there is nothing. An older installation does not have the script:

```sh
curl -fO https://raw.githubusercontent.com/b44x/mir4ge-nginx/main/tools/mir4ge-remove
sh mir4ge-remove
```

It takes out single directives, not lines, and logs and headers that only record
what mir4ge says. It stops, names the line and changes nothing when only you can know
what your site should do without it: something else depends on mir4ge, such as an
`if` with `$mir4ge_status`, or a file in `mir4ge/` has rules of your own, such as a
`deny`. Move those to a file elsewhere. It also stops at a configuration with Lua
blocks (the nginx bouncer of CrowdSec has some), which it cannot read: then delete
the lines with `mir4ge` by hand.

If `nginx -t` fails afterwards, everything is put back. If it was killed in the
middle, or the power went, the next run says so, and `mir4ge-remove --restore` puts
back what was there: do that before you restart nginx. A site that is switched off,
in `sites-available` only, is not looked at; take mir4ge out of it before you switch
it on again.

Please do not do this with `sed`: on a line
such as `location ~ \.php$ { mir4ge_notfound off; fastcgi_pass ...; }` the rest of
the location would go too, and nginx would hand out your PHP files as text.

Back again, once the module fits:

```sh
mir4ge-remove --restore
```

A file you edited in between is left as it is, and named. If nginx does not accept
the result, because the module still does not fit, everything stays without mir4ge.

For good: take it out as above, restart nginx, and then

```sh
rm -r /etc/nginx/mir4ge /usr/lib/nginx/modules/ngx_http_mir4ge_module.so
rm /usr/local/bin/mir4ge-init /usr/local/bin/mir4ge-remove
```

The files as they were stay in `/var/backups/mir4ge` until you delete them. Also
remove the lines of `local/robots.txt` from your `robots.txt`, and the hidden links
of a version before 0.2.0 from your pages, if you put them there. fail2ban and
the exporter have [their](contrib/fail2ban/README.md#remove-it)
[own](contrib/prometheus/README.md#run-it-as-a-service) instructions.

With Docker, go back to the image you had.

**Less than out:** write `detect` in place of `block`. Nobody is banned any more,
from the next reload on.

## Somebody cannot get in

Ask for their address (a search for "what is my IP" shows it) and look:

```sh
grep -h 'key=192.0.2.7 ' /var/log/nginx/*error.log | tail
```

With Docker the log is not a file:

```sh
docker compose logs --no-log-prefix nginx | grep 'key=192.0.2.7 ' | tail
```

(The service may have another name, such as `mir4ge`.) The last line with
`banned=yes` names the rule and what they asked for. For IPv6,
look for the first four groups: `key=2001:db8:1:2:`. No line at all? Then it was
not mir4ge. Strangers can add lines to this log, so it is a hint; the
[access log](README.md#variables) with `mir4ge_status` is the proof.

- With `block.conf` they are back ten minutes after the ban began. With
  `server.conf` it takes an hour, and until then the site just hangs.
- To let one address in at once, add `mir4ge_allow 192.0.2.7;` to the server and
  reload. **A server with a `mir4ge_allow` of its own does not see those in
  `http`:** repeat them. The ban goes on underneath: remove the line only when it
  is over.
- To forget all bans, restart nginx.

**You switched on the jail for fail2ban?** Then the firewall can keep them out as well, also when
the lines say `banned=no`. Look there, and let them back in:

```sh
fail2ban-client status mir4ge
grep ' 192.0.2.7 ' /var/log/nginx/mir4ge-hits.log | tail      # why
fail2ban-client set mir4ge unbanip 192.0.2.7                  # let them back in
```

Then see to the cause: [Keeping visitors in](README.md#keeping-visitors-in).

## Everybody is banned

First open the site again. What helps depends on what your server includes:

| in your server | do this |
|---|---|
| `block.conf` or `block-docker.conf` | write `detect` in its place, `nginx -t`, reload |
| `server.conf`, also the Docker image as it comes | add the line `mir4ge_dry_run on;` below it, `nginx -t`, reload |
| any of them, and you switched on the jail for fail2ban | also `fail2ban-client unban --all && fail2ban-client stop mir4ge`. This lifts the bans of all jails; with `stop` alone they come back when fail2ban starts again, as it does with `systemctl restart fail2ban` once the cause is found |

mir4ge sees one address for all visitors, that of a proxy or of Docker, and one
of them hit a trap. Find out which addresses it sees (with Docker, put `docker
compose logs --no-log-prefix nginx |` in front and leave out the file):

```sh
grep -ohE 'mir4ge: [a-z]+ key=[^ ]+' /var/log/nginx/*error.log | sort | uniq -c | sort -rn | head
```

If your proxy is among them, set `set_real_ip_from` and `real_ip_header`
([Client addresses](README.md#client-addresses)). Only then switch it on again.

## mir4ge logs nothing

Try it yourself: `curl -i http://localhost/.env`. Then, one after the other:

1. The level. `error_log` needs `warn` at the end, in `nginx.conf` **and** in
   every site with an `error_log` of its own.
2. The site. Is the mode included in the server that answers? `nginx -T` shows the
   configuration nginx reads.
3. Redirects. A server that only does `return 301 https://...` answers before
   mir4ge looks. That is fine: the other server sees the request.
4. Old logs. After a rotation the lines are in `error.log.1` and `error.log.*.gz`:
   use `zgrep`.
5. An exception. With `mir4ge_allow` for your own network your tests are not
   logged.

`/.env` answers 403 in `detect` and not with the decoy? nginx's workers cannot
read the file: `chmod 644 /etc/nginx/mir4ge/fake/*.txt`. On a site behind a
password 401 is right: the decoys are behind it too.

## Before nginx is updated

The module fits one version of nginx. `nginx -v` shows yours.

- Security updates of Debian and Ubuntu keep the version (`1.26.3-3+deb13u10` to
  `1.26.3-3+deb13u12`): nothing to do.
- A new release of the distribution, or the packages of nginx.org, bring another
  version. Build the module for it first. To be asked rather than surprised:
  `apt-mark hold nginx`, and `apt-mark unhold nginx` when the new module is ready.
  While nginx is held it gets no security updates either.
