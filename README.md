# mir4ge

[![ci](https://github.com/b44x/mir4ge-nginx/actions/workflows/ci.yml/badge.svg)](https://github.com/b44x/mir4ge-nginx/actions/workflows/ci.yml)

> What the scanner sees isn't there.

**mir4ge is an nginx module that sets traps for web scanners. A hit scores
points. A client with enough of them is banned for a while, and nginx refuses
its new requests in place of passing them to your application.**

- **A trap** is a path nobody visits by accident: `/.env`, `/.git/config`.
  Scanners and AI pentest agents ask for such files first. Only choose paths
  your site does not use.
- **A decoy** can answer in place of a 404: a believable `.env` full of secrets
  that open nothing. Whoever tries one of them later gives themselves away.
- **A ban** covers the address in all nginx workers. The scanner gets a 403, or
  waits in a tarpit until its connection is dropped. How many points it takes,
  and how long it lasts, is yours to set. You begin with a mode that only takes
  notes ([detect](#detect-then-block)).

Bursts of missing pages, attack payloads in URLs and headers, and scanner
User-Agents count as well.

[![A scanner hits the /.env trap. Its next request waits 24.14 seconds. A visitor from another IP gets the page in 2.48 ms.](https://github.com/b44x/mir4ge-nginx/releases/download/v0.1.4/mir4ge-demo.gif)](https://b44x.github.io/mir4ge-nginx/#demo)

*One local Docker run with two simulated clients; the wait plays at 4× speed.*

**What it cannot do.** A scanner that avoids the traps, goes slowly or changes
its address gets through, and so does everything it asks for before it is
banned. A ban hits everybody behind the address. mir4ge is not a WAF, does not
protect a login, and does not replace updates. Begin with a
[dry run](#keeping-visitors-in) and read the [limitations](#known-limitations).

| I want to | go to |
|---|---|
| see it work, now | [Quick start](#quick-start), or the [demo in the browser](https://b44x.github.io/mir4ge-nginx/#demo) ([video, 34 s](https://github.com/b44x/mir4ge-nginx/releases/download/v0.1.4/mir4ge-demo-EN.mp4)) |
| put it in front of my site | [examples](examples): static site, reverse proxy, behind a CDN or Traefik, WordPress |
| add it to the nginx I have | [With the nginx you have](#with-the-nginx-you-have) |
| look up a directive | [Configuration guide](https://b44x.github.io/mir4ge-nginx/configuration.html), or [below](#directives) |
| watch it | [Grafana dashboard, alerts and exporter](contrib/prometheus) |
| know what it costs and what it stops | [benchmarks](https://b44x.github.io/mir4ge-nginx/benchmarks.html), and the [test for your own site](tests/efficacy) |
| keep them out in the firewall | [filter and jail for fail2ban](contrib/fail2ban) |
| solve a problem, or take it out | [When something is wrong](TROUBLESHOOTING.md) |
| update, or go back | [Upgrading](UPGRADING.md) |
| report or change something | [Contributing](CONTRIBUTING.md), [security](SECURITY.md) |

By Michell Hoduń ([b4x](https://github.com/b44x)). BSD licensed.

## Quick start

With Docker (amd64 or arm64):

```sh
docker run --rm -p 127.0.0.1:8080:80 ghcr.io/b44x/mir4ge-nginx:latest
```

In a second terminal, be the scanner:

```sh
curl -i http://127.0.0.1:8080/        # 200
curl -i http://127.0.0.1:8080/.env    # a decoy, and you are banned
curl -i http://127.0.0.1:8080/        # hangs in the tarpit, then nothing
```

You have banned yourself, for an hour: restart the container to get back in.
(This is the strictest set of rules. On a site of your own you begin with
[detect](#detect-then-block), which bans nobody, and `block` is ten minutes and a
plain 403.)

For a site of your own, take one of the [examples](examples). They start with
`docker compose up -d`, begin with a dry run and keep their decoys. First stop
the container above with Ctrl+C in its terminal: both use port 8080.

```sh
git clone https://github.com/b44x/mir4ge-nginx
cd mir4ge-nginx/examples/compose
docker compose up -d                  # http://127.0.0.1:8080
```

The image is the official nginx image with mir4ge, its rules and
`examples/nginx.conf`; mount your own `nginx.conf` over
`/etc/nginx/nginx.conf`. Every container gets its own decoys and secret
traps when it first starts. `latest` is the last release; `edge` is what will
be the next one.

### With the nginx you have

There is no package: build the module for the nginx version you run. Tested
with nginx 1.22, 1.24, 1.26, 1.30 and 1.31: among them those of Debian 12 and
13 and Ubuntu 24.04. On Debian and Ubuntu, as root:

```sh
apt-get install -y build-essential curl git gnupg libpcre2-dev zlib1g-dev
cd /usr/local/src
git clone https://github.com/b44x/mir4ge-nginx mir4ge
git -C mir4ge checkout -q $(git -C mir4ge describe --tags --abbrev=0)   # the last release

V=$(nginx -v 2>&1 | sed 's/.*nginx\///; s/ .*//')
curl -fO https://nginx.org/download/nginx-$V.tar.gz
curl -fO https://nginx.org/download/nginx-$V.tar.gz.asc
for k in arut pluknet sb thresh; do curl -fsS https://nginx.org/keys/$k.key | gpg --import; done
gpg --verify nginx-$V.tar.gz.asc nginx-$V.tar.gz && tar xzf nginx-$V.tar.gz
cd nginx-$V
./configure --with-compat --add-dynamic-module=../mir4ge
make modules
mkdir -p /usr/lib/nginx/modules
install -m 644 objs/ngx_http_mir4ge_module.so /usr/lib/nginx/modules/

mkdir -p /etc/nginx/mir4ge
cd ../mir4ge
cp conf/*.conf /etc/nginx/mir4ge/
cp -r rules fake /etc/nginx/mir4ge/
cp tools/mir4ge-init tools/mir4ge-remove /usr/local/bin/
mir4ge-init                      # unique decoys, and markers in them
```

The source is unpacked only after a "Good signature" of an
[nginx developer](https://nginx.org/en/pgp_keys.html). gpg warns that the key
is not certified: the keys come from nginx.org as well, so this finds a damaged
or exchanged file, not a nginx.org that was taken over.

**Build it again whenever nginx gets a new version number**, before
restarting: nginx does not start with a module built for another one
([how](TROUBLESHOOTING.md#build-the-module-again): the steps above are for a first
installation, and would replace your settings and decoys). The
bundled rules need PCRE. A build without it supports exact and prefix traps
and 404 counting only: leave out regex traps, `mir4ge_ua` and `mir4ge_sig`.

The `mir4ge` directory goes next to `nginx.conf`: relative paths in the rules
start there. Then:

```nginx
load_module modules/ngx_http_mir4ge_module.so;
pcre_jit on;

error_log /var/log/nginx/error.log warn;    # replaces the line that is there

http {
    include mir4ge/modes.conf;

    server {
        include mir4ge/detect.conf;     # later: mir4ge/block.conf
        ...
    }
}
```

That's all: `nginx -t`, then restart nginx.

**Mind the `warn`.** Debian and Ubuntu log errors only, and then the error log
says nothing about mir4ge. The access log still has the refused requests (403,
444 or 499), but a plain one does not say why; the `mir4ge` format of
`http.conf` adds the rule and the state of the ban. Which 404s started a ban
is only ever in the error log, at `warn`.

To watch it in Grafana, with alerts, see
[`contrib/prometheus`](contrib/prometheus).

### Detect, then block

| | `detect.conf` | `block.conf` |
|---|---|---|
| decoys: `/.env`, `/.git/config`, `/.git/HEAD` | served by nginx | served by nginx |
| a client that hits a trap | gets the decoy, or what your site has there, and goes on as before | gets the decoy or a 404: 10 points |
| a clear attack payload: Log4Shell, `/etc/passwd`... | goes on as before | this request gets 403: 10 points |
| a scanner's User-Agent | goes on as before | goes on: 10 points |
| what may be a search for code: `<script`, `union select`... | goes on as before | goes on: 5 points |
| the same rule again | noted | 1 point |
| 20 points in ten minutes | nobody is banned | 403 for ten minutes, for everybody behind that address |
| the path or a secret from the decoy | noted | banned at once |
| your site | sees every request but those for the decoys | sees no hit on a trap, no clear payload and nothing from banned clients |
| the rule that was hit | in the log | in the log up to the start of the ban; what is refused after it names none |
| missing pages | logged when they come in bursts | not counted |

Begin with `detect`. **mir4ge bans nobody in that mode**, however many points
they collect, because it is a [dry run](#mir4ge_dry_run). That holds for every
location that does not set `mir4ge_dry_run off` or a mode of its own.
**Other programs still can.** One that reads mir4ge's lines and acts on them, such as a
filter of your own for fail2ban or a rule in your SIEM, bans in `detect` as well: a dry run holds
for nginx only. [Our jail](contrib/fail2ban) is off, and leaves `detect` alone unless you tell it.
Let such a program act only where both are true: `$mir4ge_status` is `trap` or `ban`, **and**
`$mir4ge_ban_state` is `new`. Neither will do alone. `ban` is also the status of every refusal
after the first, and `new` can stand beside `dry_trap` in `detect`. `scored` is written in both modes.
`refused` is no reason to ban: a link somebody sent can make a visitor's browser ask for that.

**It hides nothing you really have.** Is there an `/api/.env` or a `backup.sql` in
your site, nginx hands it out in `detect`, as it did before. Look for such files
first, mir4ge or not:

```sh
find /var/www -maxdepth 5 \( -name '.env*' -o -name .git -o -name '*.sql*' -o -name '*.bak' -o -name '*.key' \)
```

After some days, look at who was noted:

```sh
grep -hE 'mir4ge: (trap|ua|sig) ' /var/log/nginx/error.log
zgrep -hE 'mir4ge: (trap|ua|sig) ' /var/log/nginx/*error.log*     # older ones too
```

A site with an `error_log` of its own has them there. In `block`, the first line of
an address for each rule counts in full, 10 points or 5, the next ones for the same rule
1 point, and 20 ban the address. Those with `sig` and the rule `rce`, `ssti` or `lfi-ssrf`
would have been refused. Is there somebody in them who only used your site? [Keeping visitors in](#keeping-visitors-in) says
what to do. Then write `block` in place of `detect`, `nginx -t` and reload. What
`detect` noted does not count there: everybody starts without points, except
who was banned in `block` less than ten minutes ago.

`nginx -t` warns that no rule bans on its own in the zone `mir4ge_detect`. That
is meant. An address can still get there with many hits: 100 with a private marker, or 10 000
others. For a second it is then noted as `dry_ban`, without the rule. It is not refused.

**All sites in `block` share their bans:** who is banned on one gets 403 on the others.
For a site that is to ban on its own, such as that of another owner, make a copy with
another zone:

```sh
cd /etc/nginx/mir4ge && sed 's/zone=mir4ge_block/zone=own/' block.conf > own.conf
```

Below `include mir4ge/modes.conf;` add
`mir4ge_zone zone=own:10m threshold=20 ban=10m window=10m repeat=1;`, and include
`mir4ge/own.conf` in that server.

Those who come back after a ban can be kept out of the whole server for longer, in the
firewall: there is a jail for [fail2ban](contrib/fail2ban), to switch on yourself. Programs that
act on hits should read the log `mir4ge_hits` described there, never the error
log: anybody can write lines into that.

`http.conf` with `server.conf`, the set of earlier versions (tarpit, an hour,
missing pages count), stays as it is. Moving over is up to you: put `modes.conf`
in place of `http.conf`, then change one server after the other.

A mode of your own, say for each customer, so that a ban on one site leaves
the others open:

```nginx
# in http
mir4ge_zone zone=customer1:5m threshold=20 ban=5m window=10m repeat=1;

# in that server, in place of detect.conf or block.conf
mir4ge zone=customer1;
mir4ge_action deny;
include mir4ge/ruleset.conf;
```

> **Behind a reverse proxy, load balancer or CDN?** Read
> [Client addresses](#client-addresses) first: without it you would ban your own
> proxy. `block` answers with a plain 403, as it should there. `server.conf` sets the
> tarpit: [use `deny`](#behind-a-reverse-proxy-use-deny) in its place, or one banned
> client may take the site away from others.

## How it works

1. Every request is checked against the **traps** (URI rules), **ua** rules
   (User-Agent patterns) and **sig** rules (attack payloads in the query
   string and headers) of its location. The first match of each kind adds
   its score. After the answer, a **404** counts in a per client bucket;
   overflowing it adds a score too.
2. Scores are kept per client in a shared memory zone: IPv4 address, or IPv6
   /64 network. A scored request or a counted 404 creates a zone entry.
3. When the score reaches the zone `threshold`, the client is banned for
   `ban` time. Each new scoring event restarts the `window` timer. After
   a full window without points, the entire score resets. A ban expires
   on its own timer.
4. A trap always answers as a trap: `404`, or the decoy given with `fake=`.
   Banned clients get `403` (`mir4ge_action deny`), have their connection
   closed without an answer (`close`), or wait in the tarpit (`tarpit`).

The URI that traps see is the one the client asked for, normalized by nginx:
`/%2eenv`, `//.env`, `/x/../.env` and `/.ENV` all hit a `/.env` trap, and
server level rewrites cannot hide it.

## Directives

### mir4ge_zone

```
mir4ge_zone zone=name:size [threshold=N] [ban=time] [window=time] [ipv6_prefix=N]
            [repeat=N];
context: http
```

Declares a shared memory zone for scores and bans. Defaults: `threshold=10`,
`ban=1h`, `window=10m`, `ipv6_prefix=64`. A rule scores at most 1000: with a
`threshold` above that, no rule bans on its own, the breadcrumb and canaries
included, and nginx warns about it. One request still adds up the points
of its trap, User-Agent rule and signatures. A 10 MB zone holds about 80 000
entries on a typical 64-bit build. Each client can have one score entry
and one entry per active 404 counter in each mode. When the zone fills up,
nginx lets older entries go, those without a ban first: many addresses, each with a
404 or a few points, do not push out active bans.

**When nothing but bans is left, any new entry takes the place of one:** a new ban,
but also the first points of a client, or its first 404. nginx looks at 64 bans then.
Those that are over go; if none of the 64 is, the one of them that ends first goes,
though it is still active. So in a zone full of bans a single 404 can end a ban
early, even while a ban that is over is still in it. Nobody is banned wrongly by
that, a scanner only comes back sooner. Size the zone for your traffic.

**`repeat=N`** (1 to 1000): a rule that this client has hit before counts N points at most.
Without it, each hit counts in full. A page that shows `/.git/logo.png` as a picture makes
a visitor's browser ask again and again; that says no more than the first time.

- The rule counts, not the address asked for: with the trap `/.git`, `/.git/index` after
  `/.git/config` is the same rule. It is the same rule on every site that uses the zone.
- mir4ge remembers the last three rules of a client, until its points are forgotten: when
  it hit nothing for `window`, and after a ban. A fourth one pushes out the oldest, which then
  counts in full again.
- Canaries and bursts of 404s always count in full. A dry run has a memory of its own.
- A change needs only a reload. What was remembered stays: with `repeat` taken out all hits count
  in full, and put back within the window, the rules from before are still known.
- Rules are told apart by a 32-bit checksum. Should two of yours have the same, which is
  very unlikely, the second one counts as a repeat: a ban comes later, never sooner.

Scores and bans survive `nginx -s reload`.
**Changing `ipv6_prefix` needs a restart**, or a new name for the zone: the old bans
would count for other networks. nginx refuses such a reload and goes on with the
configuration it has. `nginx -t` does not notice, so look into the error log after
the reload.

### mir4ge

```
mir4ge zone=name | off;
context: http, server, location
```

Turns the module on for this level, with the given zone.

### mir4ge_trap

```
mir4ge_trap [= | ~ | ~*] pattern [score=N] [name=name] [fake=file [type=mime]];
context: http, server, location
```

- `/path` is a prefix match, `= /path` an exact match, both case-insensitive.
  A trap on `/` alone is refused.
- `~` and `~*` are regular expressions (case-sensitive and case-insensitive).
- `score` is 1 to 1000, 10 by default (one hit bans with the default zone).
- `name` is what `$mir4ge_rule` (`trap:name`) and the error log show
  instead of the pattern: one name to alert on for many paths.
- `fake` answers with this file instead of 404, exactly as nginx answers for
  a real static file: Content-Type from `types`/`default_type`,
  Last-Modified from the file, ETag, byte ranges, 304, and 405 for methods
  other than GET and HEAD. It needs an exact trap (`=`), and is only given
  for that very path: `/.ENV` or `/.env.bak` get the 404 a real server would
  give (and still count as trap hits). Files are read once, when the
  configuration is loaded (64 KiB at most); relative paths start in the
  nginx configuration directory. `type` overrides the Content-Type.

Traps are checked in order and the first match wins: put specific traps
before broad ones.

### mir4ge_ua

```
mir4ge_ua regex [score=N] [name=name];
context: http, server, location
```

A case-insensitive regular expression for the User-Agent header (its first
1024 bytes). The first matching rule counts.

### mir4ge_sig

```
mir4ge_sig regex [in=uri,args,headers] [score=N] [name=name] [refuse];
context: http, server, location
```

A case-insensitive regular expression for attack payloads (start it with
`(?-i)` to tell case). `in` says where
to look, everywhere by default:

- `uri`: the decoded, normalized path;
- `args`: the query string as the client sent it, and whatever follows a
  raw `#` (nginx stops the path there, a backend may not), decoded twice (double encoding does not
  hide anything) with `+` as a space; an invalid escape stays as it is, the
  way most applications read it;
- `headers`: every request header, and the user name and password of
  `Authorization: Basic`, decoded.

They are looked at whole, so padding or extra headers in front of a payload
do not hide it; nginx already limits their size
(`large_client_header_buffers`). Every pattern runs with match limits, and
one that hits them counts as no match and is not run again on that request.
**Set `pcre_jit on;` before you write patterns of your own**, here or in a trap, and
test them with long input. Without it one with `.*` in the middle took a third of a
second for a single long request in a local test, and other visitors wait. The JIT
helps with many patterns, not with all.

With `refuse`, a request that matches gets 403 and does not reach your application, not
through its error page either. That is this request only: its points count, and the address is
banned when they reach the threshold, not before. So a link somebody else wrote closes nothing
for the visitor who follows it. `$mir4ge_status` says `refused`. It is a 403 with every
`mir4ge_action`, a trap keeps its own answer, and a dry run refuses nothing.

The first matching rule counts, or the first with `refuse` if there is one. A request
whose signature gets its client banned is refused, unless in a dry run. `name` (letters, digits, `.`, `_`, `-`, up
to 32) is shown in logs instead of the pattern; `mir4ge_ua` takes it too.
Request bodies are not inspected: that is a WAF's job.

A signature named exactly `canary` (as `mir4ge-init` writes) is also looked
for after another one matched: its points are added to the first match's,
it names the rule (unless a trap matched too), and `$mir4ge_canary_hit`
says whether it matched. A
stolen secret bans its client even in a request whose payload a signature
catches first.

Write a backslash as `\x5c` in your patterns: nginx unescapes `\\`, `\t`,
`\n` and `\r` inside quoted strings before the regex sees them.

### mir4ge_notfound

```
mir4ge_notfound N/time [score=N] | off;     default: off
context: http, server, location
```

Each client has a leaky bucket for 404 responses. With `50/10s` the bucket
holds 50 responses and drains at five per second. Overflow adds `score`
(10 by default) and empties the bucket. The count ranges from 1 to 100000
and the period from 1 second to 1 hour.

Within a zone, locations with the same count, period and score share a
bucket, including locations that inherit the rule. Changing any of these
values selects a separate bucket. For example, a 404 under `50/10s` does
not count toward a location's `1/1m` limit. Both rules contribute to the
same client score and ban within each mode.

In the access log, `$mir4ge_score` shows the score before the 404 was
counted.

### mir4ge_allow

```
mir4ge_allow address | CIDR;
context: http, server, location
```

Use this list to exempt trusted clients from scoring and ban enforcement
in this location. Examples include monitoring systems and authorized testers.

If `try_files` internally redirects an exempt client to `@app`, the
allowlist in effect at `@app` determines whether an existing ban applies.
If `@app` enforces the ban and the client is absent from its list, nginx
applies the target's `mir4ge_action` (403 with the default `deny`).
The redirect does not score the request again.

**A list replaces the outer one.** A server with a `mir4ge_allow` of its own does
not see those in `http`, nor a location those of its server, and nginx does not
warn. Repeat them.

There is no unban command. To restore access, allow the client in each
relevant location and reload nginx. The ban stays in the zone until it
expires after `ban=`. A restart clears all bans.

### mir4ge_action

```
mir4ge_action deny | close | tarpit;     default: deny
context: http, server, location
```

`deny` answers banned clients with 403. The site's `error_page 403` still
answers if it is a static page; a location that would hand the request to
the application instead (`error_page 403 = @app`, `/index.php`, an SSI
include of it, an error page fetched from a CDN) gets nginx's own 403,
even with `mir4ge off` there, so that a banned client's request is not handed to
the application ([exceptions](#known-limitations)). Set `server_tokens off` so that page does not show the nginx
version. `close` drops the connection without an answer (like
`return 444`), which tells scanners nothing. `tarpit` holds the request for
a while, then drops the connection: to the scanner the site just looks
slow and broken, and it wastes its time.

Over HTTP/2, `close` and the end of the tarpit reset the request's stream,
as `return 444` does, and leave the connection open for the other requests on
it.

#### Behind a reverse proxy, use `deny`

`tarpit` and `close` end a request without an answer. A proxy can take that for
a server that is down, and send nobody there for a while:

- **Other visitors can lose the site.** In a local test nginx 1.30.9, with its
  default `max_fails` and `fail_timeout`, passed requests on to two servers with
  mir4ge 0.1.9 and `server.conf`. A client banned on both sent six ordinary
  requests at once, one time. Another client, asking once a second for 50
  seconds, got 12 to 18 answers `502` in three runs; with `close`, 11 in each;
  with `deny`, none. With only one server behind the proxy there were none
  either: nginx does not take the last one out. This is one setup on one
  machine. Other proxies were not tested for it: what yours does depends on how
  it checks its servers and when it tries again.
- **Slots.** Where the proxy caps its connections to nginx (HAProxy `maxconn`,
  nginx `max_conns`), a request in the tarpit holds one of them.
- **Repeats.** A proxy may send a request again when its connection was dropped
  (nginx: `proxy_next_upstream`). In a local test Traefik 3.8.2 sent every GET
  that ended in the tarpit twice, and each once with `deny`; it did not repeat
  POSTs.

`server.conf` sets the tarpit. In your copy, `mir4ge/server.conf`, change that
line to `mir4ge_action deny;`, then `nginx -t` and reload. A second
`mir4ge_action` next to the `include` does not work: nginx refuses it as a
duplicate. With the Docker image, write the lines of the file into your `server`
block instead of the `include`, as the
[example](https://github.com/b44x/mir4ge-nginx/blob/main/examples/behind-proxy/conf.d/site.conf)
does.

A ban's 403 says `Cache-Control: no-store`, also when your own error page answers it, so a
cache in front does not give one client's ban to the next visitor. A trap's 404 does not
say it, because that would tell traps from missing pages. The
[examples](https://github.com/b44x/mir4ge-nginx/blob/main/examples/behind-proxy/conf.d/site.conf)
add it to traps and decoys: do that if your cache keeps 404 answers. A CDN that is
set to ignore the header has to be told not to cache 403.

### mir4ge_tarpit

```
mir4ge_tarpit [delay=time] [max=N] [overflow=close | deny];
                                        default: delay=30s max=64 overflow=close
context: http
```

A request in the tarpit waits a random 50% to 100% of `delay` (1s to 10m),
then its connection is dropped. nginx uses a timer while the request waits,
woken once a second. Each worker process holds at most `max` such requests.
Beyond that it drops the connection at once (`overflow=close`) or answers
nginx's own 403 with `Cache-Control: no-store`, without the site's error
page (`overflow=deny`, which tells a scanner it was caught: not for sites
that want to stay quiet); it logs `tarpit full` at most once a minute. Each
pending request still uses memory and a connection or stream. On a reload
or shutdown they are let go within a second.

### mir4ge_stealth

```
mir4ge_stealth on | off;        default: off
context: http, server, location
```

Traps without a decoy let the request through, so the site answers them as
it answers any other URI (its 404 page, an SPA fallback, the backend...):
trap paths cannot be told from the rest. The client is still scored and
banned, and its next requests are refused; the one that banned it goes on
to the site like any other, unless it also carried a payload a signature
caught. The price: if a real file exists at a trap path, it is served.

### mir4ge_dry_run

```
mir4ge_dry_run on | off;        default: off
context: http, server, location
```

Logs simulated scores and bans and lets requests through to the site,
including requests for trap paths. Protect real files independently.

Dry-run scores, 404 counters and bans are separate from enforcement, even
when both modes share a zone. A request judged in a dry run (or with
another zone, or not at all) that an internal redirect or a subrequest (an
SSI include, `auth_request`, `mirror`) takes to an enforcing location
(`try_files ... /index.php`) is stopped there if that location's zone has
banned its client. Switching dry run off and reloading nginx
keeps unexpired enforcement bans and ignores simulated bans. Both modes
use the same zone memory and eviction queue.

Like `add_header` and `allow`, the list directives (`mir4ge_trap`,
`mir4ge_ua`, `mir4ge_sig`, `mir4ge_allow`) are inherited from the outer
level only if the inner level has none of its own: a location with a
`mir4ge_sig` of its own no longer has the server's signatures, the canary
of `local/canaries.conf` included. Include that file again there:
`nginx -t` warns about a location that drops the canary.

## Variables

- `$mir4ge_status`: `pass`, `allow`, `scored`, `refused`, `trap`, `ban`, `dry_trap`,
  `dry_ban`, or `-` in logs when the module did not look at the request.
  `trap`, `ban` and `refused` are enforcement, `dry_trap` and `dry_ban` a dry run. `scored`
  can be either: a signature or a User-Agent that started no ban. `refused` is a signature
  with `refuse` that started none: that request got 403, the client goes on. `ban` is the
  request that started one and every refusal after it: `$mir4ge_ban_state` tells them apart.
- `$mir4ge_score`: the client's score after this request.
- `$mir4ge_rule`: what scored this request, such as `trap:/.env`,
  `sig:rce` or `ua:scanner`: a rule's name, or its pattern if it has none.
- `$mir4ge_ban_state`: `none`, `new` (this request started the ban),
  `active` (an earlier one did) or `unknown` (the zone was full, nothing was
  recorded). In a dry run, what enforcement would have done. `-` in logs
  when the zone was not asked: allowed clients, requests not looked at.
- `$mir4ge_canary_hit`: `1` when a signature named `canary` matched, even if
  the client was already banned or the request also hit a trap or another
  signature; `0` when one was looked for and did not match; `-` otherwise.

404 bursts are counted after the access log line is written: the request
that starts such a ban shows in the error log, and the client's next one
shows `active`.

`conf/http.conf` defines a `mir4ge` log format with all five. For a SIEM,
a JSON line of fixed values only, nothing a client wrote:

```nginx
map $mir4ge_status $mir4ge_event {
    ""      0;
    pass    0;
    allow   0;
    default 1;
}

# 1 when nginx handed the request to an upstream, or tried to
map $upstream_addr $mir4ge_upstream_seen {
    ""      0;
    default 1;
}

# what caught the client: trap, ua or sig
map $mir4ge_rule $mir4ge_mechanism {
    "~^(?<mir4ge_kind>trap|ua|sig):"    $mir4ge_kind;
    default                             "";
}

log_format mir4ge_json escape=json
    '{"time":"$time_iso8601","ip":"$remote_addr","status":$status,'
    '"mir4ge":"$mir4ge_status","score":"$mir4ge_score",'
    '"ban":"$mir4ge_ban_state","canary":"$mir4ge_canary_hit",'
    '"mechanism":"$mir4ge_mechanism","upstream":$mir4ge_upstream_seen,'
    '"request_id":"$request_id","server_name":"$server_name",'
    '"rule":"$mir4ge_rule","upstream_status":"$upstream_status"}';

access_log /var/log/nginx/mir4ge.json mir4ge_json if=$mir4ge_event;
```

`upstream` tells the requests mir4ge let through to the application from
those nginx answered itself. A failed connection counts as 1: it says
nginx tried, not that the application ran.

`upstream_status` has the status of each attempt to pass the request on
(`502, 200`), and is empty when there was none. **It does not prove that your
application answered:** it can be a `502` when nginx could not even select a
server. To know, pass the id on with `proxy_set_header X-Request-ID $request_id;`,
let your application log it, and look for the same `request_id` in both logs.

**A trap with the status 200 is not a leak by itself.** It can be a decoy, a file of
yours, or the page your application has for every address: look what was sent.

`server_name` is the first name of the `server` block in your configuration, not
what the client asked for. `request_id` is made by nginx, new for each request.

`rule` is the pattern of a rule without a name; the traps `mir4ge-init` writes
are named `secret` and `breadcrumb`. A request that is refused because of an earlier
one has none: look for the line of the same address with `"ban":"new"`.

This log has the address of the client, so keep it as short a time as your access
log. The error log has more: nginx adds the request to each line, with whatever
was in its query string.

## Rule packs

| file | use on |
|------|--------|
| `rules/traps-common.conf` | every site: secrets, VCS, backups, logs, traversal |
| `rules/traps-appliances.conf` | every site: router, camera and VPN gateway probes |
| `rules/scanners-ua.conf` | every site: sqlmap, nikto, nuclei, ffuf, zgrab... |
| `rules/sigs-block.conf` | the same patterns for `detect.conf` and `block.conf`: the clear ones refuse the request |
| `rules/sigs-common.conf` | every site: Log4Shell, Shellshock, SSTI, SQLi, XSS probes... (dry run first where visitors search for code) |
| `rules/traps-wordpress.conf` | sites that do **not** run WordPress |
| `rules/traps-php.conf` | sites that do **not** run PHP |
| `rules/traps-frameworks.conf` | review line by line: Spring, Laravel, Exchange... |

The first four are in `conf/server.conf`, together with
`mir4ge_action tarpit` and `mir4ge_notfound 50/10s score=5`.

A static site, one that runs no PHP, can count every `.php` request
instead of missing pages: `examples/static-site.conf` (the sixth bans for
five minutes).

## Staying invisible

mir4ge is open source: scanner authors can read its rules and learn to spot
it. So nothing in it should be the same on two servers, and nothing should
look different from a real site:

- **Unique decoys.** `mir4ge-init` writes decoys with random, plausible
  values (a Laravel, Node or Django `.env`, a matching `.git/config` and
  `.git/HEAD`), keys in random order and an old modification time. The
  Docker image runs it at every start. Once `local/.initialized` exists,
  the script reuses the decoys unless you set `MIR4GE_FORCE=1`.
  The repository includes fallback decoys.
- **Shared volumes.** Share the whole mir4ge directory, or both `fake/`
  and `local/`, never just one of them: the canaries and the breadcrumb in
  `local/` are made from the decoys in `fake/`. Concurrent runs of
  `mir4ge-init` then take turns, if the filesystem supports `flock` on
  directories. If `flock` is missing or a lock fails, the script warns
  and does not keep runs apart: run one initializer at a time.
  The script writes every file first and then renames them into place
  one after the other. Each rename is atomic; replacing the whole set is
  not. A run that fails before the renames leaves the previous files. A
  failure during the renames can leave a partly replaced set and no
  `local/.initialized`; the next run then generates everything again and
  repairs it. After any error, run `mir4ge-init` again until it finishes
  without one, then `nginx -t`, and only then reload nginx. A new file
  keeps the owner, group, mode and ACL of the file it replaces; where it
  cannot, only its owner may read it. Hard links keep pointing to the
  old files.
- **Private markers.** What `mir4ge-init` hides in the decoys, and nothing public
  names: the canaries and the breadcrumb. Whoever uses one has read a decoy.
- **Breadcrumb.** The decoy `.env` names an admin path (`TELESCOPE_PATH`,
  `ADMIN_PATH` or `DJANGO_ADMIN_URL`) that nothing else names, and
  `local/breadcrumbs.conf` traps it (`trap:breadcrumb`, score 1000, the most a rule
  gives, so one hit bans with any `threshold` up to 1000):
  whoever asks for it read the decoy and acted on it, perhaps from another
  address than the one that read it. While an address is banned, its hit on the
  breadcrumb is logged as any refused request, without the rule (a canary still
  has `canary=yes`): to watch for this, use [detect](https://github.com/b44x/mir4ge-nginx#detect-then-block). Rewritten from `fake/env.txt` on every
  run; the trap is that path and what is under it, not every path it
  begins, and a value without a letter and a digit or shorter than 8
  characters (`/v2`, `/admin`) gets no trap: `mir4ge-init` says so. Never put a real path there.
- **Listed traps**, if you ask for them: `mir4ge-init --robots /var/www/robots.txt` makes
  2 to 5 random paths, asks crawlers in your `robots.txt` to leave them alone, and
  writes `local/listed.http`, a log of who goes there all the same. Its first lines say
  how to switch the log on. **They give no points and ban nobody.** `robots.txt` is public:
  anybody can read the paths there and put one into a page as a picture, and then it is
  your visitors who ask for it. So do not let another program ban for them either.
  Before 0.2.0 such paths were *secret traps*, and one hit banned. An installation that
  has them [keeps them](https://github.com/b44x/mir4ge-nginx/blob/main/UPGRADING.md#to-020) until you decide.

  The paths go into **every** group of the file (a crawler obeys only the most
  specific group naming it), and a group for all others is added where the
  file names only some crawlers. The file as it was before the first run is kept as
  `local/robots.txt.orig`. Run it as often as you like: lines
  from earlier runs are replaced, nothing else changes, and nothing in the
  file mentions mir4ge. It knows its earlier lines from `local/robots-paths`: without
  that file it adds new ones and leaves the old, so with Docker, where you set
  `MIR4GE_ROBOTS=/path/robots.txt`, keep `fake/` and `local/` in volumes. Run as root, it
  touches only a `robots.txt` nobody
  else can swap for a link or another file: in a directory, and below
  directories, that only root can write to (or sticky ones, like `/tmp`,
  with root's files in them). In a docroot the application can write to it
  refuses: name a copy of the file elsewhere, and put that in place yourself.
  If your application generates `robots.txt` (WordPress, Django...), name a file with the
  line `User-agent: *` in it, add its `Disallow` lines to every group in the settings of
  the application, and the group for AdsBot.
- **Ads.** Google's AdsBot, which looks at the pages your ads lead to,
  [ignores](https://developers.google.com/crawling/docs/crawlers-fetchers/google-special-case-crawlers)
  `User-agent: *`. So it has a group of its own, with the trap paths and nothing else:
  your other `Disallow` lines did not hold for it before, and do not now. A group of yours
  that names it stays, and gets the trap paths. Do you show ads of AdSense? Its crawler
  `Mediapartners-Google` ignores `*` as well: add such a group for it.
- **Canaries.** `mir4ge-init` also writes `local/canaries.conf`, a
  signature for the secrets in your `fake/env.txt`. Nobody has them but
  whoever read the decoy, so a request that carries one (an API key as a
  bearer token, `curl -u` with the decoy's user and password, a password in
  the query string) bans its client at once
  (score 1000, added to whatever else the request matched: a SQL injection
  probe carrying the key is banned by the key). An AI agent tries what it
  finds. `$mir4ge_canary_hit` shows it even for a client banned before,
  whose score it no longer changes; the error log then says `blocked` at
  `warn` level instead of `info`.
  Run `mir4ge-init` again after editing `fake/env.txt`.
- **Decoys answer like files.** Same headers as a static file, ranges, 304,
  405 for POST, and only for their exact path.
- **Stealth traps.** With `mir4ge_stealth on`, traps without a decoy get the
  answer the site gives to any other URI.
- **Silent bans.** With `mir4ge_action tarpit`, a banned scanner sees a slow,
  failing site, not a 403 that tells it it was caught.
- **Behaviour, not lists.** A scanner can learn every public trap and still
  not avoid the 404 bucket and the payload signatures: guessing paths and
  sending payloads is what scanning is.

To watch what a scanner does with what it read, raise the zone's
`threshold` to 30: ordinary traps then need three hits, while secret
traps, the breadcrumb and canaries still ban at once, so the log shows a
key read from the decoy `.env` being tried, or its admin path visited.

Canaries catch stolen secrets used against this server. To get warned when
they are used anywhere else, put canary credentials (for example an AWS key
from canarytokens.org) in your `fake/env.txt`, run `mir4ge-init` again, and
keep them out of public repositories.

## Client addresses

Clients sharing a NAT address share a score and ban. With the example
threshold of 10, one 10-point trap can block that address for an hour.
Review matches in dry run and adjust the rules and threshold for your site.

mir4ge scores the connection address. Behind a proxy, load balancer or CDN
that is the proxy, so configure the realip module, at http or server level,
with **only** your proxies:

```nginx
set_real_ip_from 10.0.0.0/8;          # your load balancer, never 0.0.0.0/0
real_ip_header   X-Forwarded-For;
real_ip_recursive on;
```

If `set_real_ip_from` trusts everybody, any client can claim any address:
dodge bans, pose as an allowed address, or get somebody else banned.

**In a container, Docker may be such a proxy.** With Docker Desktop, rootless Docker
or IPv6 without an IPv6 network all visitors come from one address of Docker's. One
scanner then closes the site to everybody. Include `mir4ge/block-docker.conf` and
not `block.conf`, add `mir4ge/allow-private.conf` to every location that has a
`mir4ge_allow` of its own, and [look who is who](https://github.com/b44x/mir4ge-nginx/tree/main/examples#before-you-write-block-docker).

Behind a CDN or a load balancer:

- `set_real_ip_from` lists the CDN's published ranges, kept up to date,
  at http or server level;
- `mir4ge_action deny`: the tarpit and `close` hold or drop the proxy's
  connections, not the scanner's. The proxy may repeat what they drop, or take
  nginx for down and [refuse other visitors](#behind-a-reverse-proxy-use-deny);
- `mir4ge_allow` the proxy's own health checks if they ever ask for a
  trap path.

## Keeping visitors in

mir4ge bans addresses, not people: a visitor can be banned for what their
browser was made to ask for, or for what somebody else behind the same
address did. What is on depends on how you set it up:

| | the module alone | `server.conf`, the Docker image | `block.conf` |
|---|---|---|---|
| ban | `ban=1h`, `threshold=10` | the same | `ban=10m`, `threshold=20`, `repeat=1` |
| banned clients get | 403 (`deny`) | the tarpit | 403 |
| 404 counter | off | `mir4ge_notfound 50/10s score=5` | off |
| traps, User-Agent rules, signatures | those you include | the shipped packs, and `mir4ge-init`'s canaries and breadcrumb | the same |

`detect.conf` has the same rules and bans nobody.

**Start with a dry run.** Where it is on, nobody is refused, and the error log
says who would have been banned, and why:

```nginx
server {
    include mir4ge/server.conf;
    mir4ge_dry_run on;
}
```

```
grep -E 'mir4ge: (trap|ua|sig|notfound) .* banned=yes dry_run=on' /var/log/nginx/error.log
```

(In `detect.conf` hardly anybody reaches the threshold, so look for `mir4ge: ` alone, as
[above](https://github.com/b44x/mir4ge-nginx#detect-then-block).)

These lines are written at `warn`: the error log lacks them unless `error_log`
names that level or a lower one (`error_log /var/log/nginx/error.log warn;`;
without a level it is `error`). An access log with the mir4ge
[variables](#variables) shows trap, User-Agent and signature hits either way,
but not which 404 started a ban. Lines with `notfound`, and traps hit by
addresses that otherwise browse your site, are the ones to look at before you
switch it off.

A location that sets `mir4ge_dry_run off` still enforces. That includes
requests an internal redirect or a subrequest takes there from a location in
dry run: a client banned in that zone is refused
([details](#mir4ge_dry_run)). For a pure observation, leave no such location.

**A shorter ban** gives a wrongly banned address its access back sooner. Edit the
`ban=` of your zone: in `mir4ge/modes.conf` for `block.conf`, in `mir4ge/http.conf`
for `server.conf`. With Docker, where these files are in the image, make
[a mode of your own](https://github.com/b44x/mir4ge-nginx#detect-then-block) in your `conf.d` instead:

```nginx
mir4ge_zone zone=mine:10m threshold=20 ban=5m window=10m repeat=1;
```

Scanners get it back sooner too. After each ban, a scanner that is still
there reaches your application again until its next trap, signature or 404
burst: with `ban=5m` that can be twelve times an hour, with `ban=1h` once.
How many requests that is depends on its speed and on how soon it hits
something. After a reload, bans that had started keep their old end.

**Files you offer yourself.** Some sites really have a trap's name at the top:
`/docker-compose.yml` or `/Dockerfile` to download, `/composer.json`, `/backup.zip`,
a page called `/shell` or `/vpns/`, a WebDAV share that begins at `/`. Whoever fetches it is noted, and gets
a 404 in `block`. `detect` shows this before anybody is refused. Then turn mir4ge off for
that one path: `location = /docker-compose.yml { mir4ge off; }`.

**Missing files of your own**, such as old galleries or images users deleted,
count as 404s like a scanner's guesses. Turn the counter off where they are,
by adding one line to the location you already have:

```nginx
location /uploads/ {
    mir4ge_notfound off;
    # what was here stays: root, try_files, proxy_pass, expires, ...
}
```

Traps, User-Agent rules, signatures and existing bans still work there, and
404s elsewhere still count. Put the line in the location nginx picks for the
request, after any `rewrite`: that one decides, not the one `try_files` or
`error_page` leads to. So

- if `location ~* \.(jpg|png)$` serves the images, `/uploads/` never sees
  them: add the line there. It then covers those files on the whole site.
  Turning the prefix into `location ^~ /uploads/` would limit it to that
  directory, but it changes which location answers: none of the server's
  regular expression locations apply there any more, such as one that hands
  `.php` files to PHP or denies them;
- with `try_files $uri @app`, it goes next to `try_files`; in `@app` it does
  nothing.

**Many visitors behind one address** (an office, a school, a mobile
operator) share one score, one 404 counter and one ban. If they get 404s
together, let the counter hold more, in `mir4ge/server.conf`, in place of the
line that is there:

```nginx
mir4ge_notfound 200/10s score=5;
```

Raising `threshold=` instead would also let a client hit a trap without being
banned. No number is safe for every site: it depends on how many people
share the address, how many files each page misses and how fast they load.
An address you know and trust can be exempted with
[`mir4ge_allow`](#mir4ge_allow), from everything mir4ge does.

## Logs

One line per event, at `warn` level (requests of already banned clients at
`info`, unless they carry a canary):

```
mir4ge: trap key=203.0.113.5 score=10/10 banned=yes rule="/.env" uri="/.env" ua="curl/8.7.1"
mir4ge: sig key=198.51.100.9 score=10/10 banned=yes rule="rce" uri="/" ua="..."
mir4ge: notfound key=2001:db8:1:2::/64 score=5/10 banned=no rule="notfound 50/10s" uri="/admin.bak" ua="..."
```

The event is `trap`, `ua`, `sig`, `notfound` or `blocked`. A request that
carried a canary has `canary=yes` after `banned=`, before the fields the
client wrote.

In these lines, everything taken from the request is escaped (`\xHH`) and cut at
256 bytes. **The error log as a whole can still be forged:** nginx copies the path
of a missing file into its own messages as it is, line breaks included, so anybody
can add a line that looks like one of mir4ge's. Read it to find out what happened,
and let programs act only on an access log with fixed fields: the JSON line under
[Variables](#variables), or `mir4ge_hits` for [fail2ban](https://github.com/b44x/mir4ge-nginx/tree/main/contrib/fail2ban).

## Upgrading

0.1.9 has a new module, the first since 0.1.5, and narrows two traps that banned
owners of files in Gitea or Nextcloud: take its `rules/`, too.

Replace the module or the image, run `mir4ge-init` again
and **restart** nginx: a reload keeps the module it has loaded. What else
changes is in [UPGRADING.md](https://github.com/b44x/mir4ge-nginx/blob/main/UPGRADING.md).

### Rolling back to 0.1.3

Prepare the configuration before you restart nginx with the old module:
[the steps](https://github.com/b44x/mir4ge-nginx/blob/main/UPGRADING.md#rolling-back-to-013).

## Memory and performance

- Shared memory is fixed by `mir4ge_zone`. It never grows. When it is full,
  the oldest entries are evicted, and if that is not enough the client is
  simply not scored (fail open, logged at most once a minute).
- Each evaluated request looks up the score under the zone lock. With
  `mir4ge_notfound` enabled, a 404 also checks the ban and updates the
  appropriate bucket in the log phase. Add `pcre_jit on;` to the main
  configuration.
- In a [local v0.1.4 benchmark](https://b44x.github.io/mir4ge-nginx/benchmarks.html),
  the full preset reduced median throughput by 8.6% for a 1 KiB static
  file and 0.6% with a simulated 5 ms backend delay (two pinned workers).
  Results varied between rounds. The benchmark includes both CPU layouts,
  raw data and instructions to repeat the comparison.
- The number of requests in the tarpit is capped per worker.
- If no `mir4ge zone=...` appears in the configuration, the module registers
  nothing and costs nothing.

## Known limitations

- Requests answered by `return` or redirected by `rewrite ... redirect` never
  reach the preaccess phase, where mir4ge works. If the answer goes through
  an `error_page`, mir4ge judges the request there: traps count, banned
  clients are stopped, and a trap gets the site's error page like any other
  such path. Without one, banned clients get those answers.
- realip configured at location level runs after mir4ge: configure it at http
  or server level.
- mir4ge keeps a banned client's request from content handlers (proxy,
  FastCGI, uwsgi, gRPC, SCGI, memcached, njs, perl, Lua `content_by_lua`).
  Code that talks to the application before that (`access_by_lua`,
  `rewrite_by_lua`), or WebDAV methods in a named location an error page
  leads to, is not stopped: keep those out of error page locations.
- A trap's 404 goes through the site's `error_page 404` like any missing
  page's: if the application makes that page, it sees the trap request (as
  it would see any request for a missing page). New
  requests of a client that got banned are then refused by nginx.
- Signatures do not look at request bodies: a payload in a POST body is not
  seen. They stop the payloads scanners send, not an attacker set on getting
  past them (SQL comments, other XSS vectors, other IP notations).
- With `merge_slashes off`, `//.env` gets past exact and prefix traps (the
  regular expression traps still count it): leave it on.
- A scanner with many addresses (botnet, residential proxies) gets one ban per
  address; an IPv6 client, one per /64, so one with a whole /48 has 65 536
  of them. mir4ge raises the cost of scanning, it does not replace a WAF,
  patching, or a firewall.
- A scanner slower than the 404 bucket (with the shipped 50/10s: under 5
  missing pages a second, 50 at once) is caught only by traps and
  signatures.
- Anyone can make a visitor's browser ask for a trap, with an `<img>` on
  another site, or in a comment on your own if users can post pictures by
  address: that visitor's address is banned for `ban=`. The secret
  traps of an installation from before 0.2.0 are in its public `robots.txt`. Whoever read the decoy can do the
  same with a canary or the breadcrumb: a link or an `<img>` with a token in
  its query string, a page that sends its full address as `Referer`
  (`referrerpolicy="unsafe-url"`), a cookie set by a neighbouring subdomain
  or reflected by the application (renewing the ban for as long as the
  cookie lives); crawlers and link previews that follow such a link get
  banned too. Not through a host name (`Referer` or `Origin` from
  `https://<token>.example`): browsers write it in small letters, and the
  canaries `mir4ge-init` writes tell case and have capitals. A canary of
  your own should too: `(?-i)` and a capital. Keep `ban=` short where
  visitors matter more than scanners, and watch for bans of clients with a
  browser's `Referer` from another site.
- Canaries catch secrets a client sends (keys, tokens, passwords), not
  signing keys (`APP_KEY`, `JWT_SECRET`) used to forge tokens offline, nor
  secrets in request bodies (login forms, JSON).
- A ban stops new requests, not those under way (WebSocket, long polling,
  slow uploads).
- A scanner that knows mir4ge can tell its trap paths by their shape (the
  word list of `mir4ge-init` is public) and its decoys by what is around
  them (`/.git/HEAD` answers, `/.git/` is a 404; a decoy answers before
  `location ~ /\. { deny all; }` does). Traps catch scanners that do not
  look; the 404 bucket and signatures catch the ones that do.

## Development

```sh
make test     # builds with and without PCRE, ASan + UBSan end-to-end tests
make test-pcre1   # the same tests with the PCRE before PCRE2
make fuzz     # libFuzzer harnesses, FUZZ_TIME=60 seconds each by default
make smoke    # release image with examples/nginx.conf
make examples # every directory of examples/, started and used
```

The nginx source is checked against a pinned SHA-256 taken after verifying
its PGP signature. More in [CONTRIBUTING.md](CONTRIBUTING.md).

## License

BSD 2-Clause, like nginx itself: see [LICENSE](LICENSE).
