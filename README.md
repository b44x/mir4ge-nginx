# mir4ge

[![ci](https://github.com/b44x/mir4ge-nginx/actions/workflows/ci.yml/badge.svg)](https://github.com/b44x/mir4ge-nginx/actions/workflows/ci.yml)

> What the scanner sees isn't there.

**mir4ge** is an nginx module that sets honeypot traps for automated web
scanners and AI pentest agents, and bans the clients that fall into them.

Automated scanners often look for `/.env`, `/.git/config` or `/wp-login.php`.
Choose traps for paths your site does not use. mir4ge answers such
requests with a 404 or a believable decoy (a fake `.env` that leads nowhere),
adds points to the client's score, and once the score reaches a threshold the
client is banned. Bursts of 404s and matching payload signatures can also
add points. The ban is shared by all nginx workers, and a banned client
can be held in a tarpit instead of getting a tell-tale 403.

By Michell Hoduń ([b4x](https://github.com/b44x)).

## Quick start

Try it with Docker (amd64 and arm64):

```sh
docker run --rm -p 8080:80 ghcr.io/b44x/mir4ge-nginx:edge
curl -i http://127.0.0.1:8080/        # 200
curl -i http://127.0.0.1:8080/.env    # a decoy, and you are banned
curl -i http://127.0.0.1:8080/        # hangs in the tarpit, then nothing
```

The image is the official nginx image with mir4ge, its rules and
`examples/nginx.conf`; mount your own `nginx.conf` over
`/etc/nginx/nginx.conf`. Every container gets its own decoys and secret
traps when it first starts.

For a source build, use the nginx version you run (`nginx -v`). The bundled
rules require PCRE. A build without PCRE supports exact and prefix traps
and 404 counting. Omit regex traps, `mir4ge_ua` and `mir4ge_sig` in that case.

```sh
cd nginx-1.30.9
./configure --with-compat --add-dynamic-module=/path/to/mir4ge
make modules
cp objs/ngx_http_mir4ge_module.so /usr/lib/nginx/modules/

mkdir -p /etc/nginx/mir4ge
cp /path/to/mir4ge/conf/*.conf /etc/nginx/mir4ge/
cp -r /path/to/mir4ge/rules /path/to/mir4ge/fake /etc/nginx/mir4ge/
cp /path/to/mir4ge/tools/mir4ge-init /usr/local/bin/
mir4ge-init                      # unique decoys and secret traps
```

The `mir4ge` directory goes next to `nginx.conf`: relative paths in the rules
start there. Then:

```nginx
load_module modules/ngx_http_mir4ge_module.so;

http {
    include mir4ge/http.conf;

    server {
        include mir4ge/server.conf;
        # mir4ge_dry_run on;     # first day: only log, block nothing
        ...
    }
}
```

That's all: `nginx -t && nginx -s reload`. Run with `mir4ge_dry_run on` for a
day, look at the `mir4ge:` lines in the error log, then switch it off.

> **Behind a load balancer or CDN?** Read [Client addresses](#client-addresses)
> first. Without it you would ban your own proxy.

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
mir4ge_zone zone=name:size [threshold=N] [ban=time] [window=time] [ipv6_prefix=N];
context: http
```

Declares a shared memory zone for scores and bans. Defaults: `threshold=10`,
`ban=1h`, `window=10m`, `ipv6_prefix=64`. A 10 MB zone holds about 80 000
entries on a typical 64-bit build. Each client can have one score entry
and one entry per active 404 counter in each mode. When the zone fills up,
nginx evicts older entries, preferring those without an active ban.
Scores and bans survive `nginx -s reload`.

### mir4ge

```
mir4ge zone=name | off;
context: http, server, location
```

Turns the module on for this level, with the given zone.

### mir4ge_trap

```
mir4ge_trap [= | ~ | ~*] pattern [score=N] [fake=file [type=mime]];
context: http, server, location
```

- `/path` is a prefix match, `= /path` an exact match, both case-insensitive.
  A trap on `/` alone is refused.
- `~` and `~*` are regular expressions (case-sensitive and case-insensitive).
- `score` is 1 to 1000, 10 by default (one hit bans with the default zone).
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
mir4ge_sig regex [in=uri,args,headers] [score=N] [name=name];
context: http, server, location
```

A case-insensitive regular expression for attack payloads. `in` says where
to look, everywhere by default:

- `uri`: the decoded, normalized path;
- `args`: the query string, decoded twice (double encoding does not hide
  anything) with `+` as a space; an invalid escape stays as it is, the way
  most applications read it;
- `headers`: every request header.

They are looked at whole, so padding or extra headers in front of a payload
do not hide it; nginx already limits their size
(`large_client_header_buffers`). Every pattern runs with match limits, and
one that hits them counts as no match and is not run again on that request.

The first matching rule counts. A request whose signature gets its client
banned never reaches the site. `name` (letters, digits, `.`, `_`, `-`, up
to 32) is shown in logs instead of the pattern; `mir4ge_ua` takes it too.
Request bodies are not inspected: that is a WAF's job.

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

Clients that are never scored nor banned: your monitoring, your office, your
own authorized pentests.

### mir4ge_action

```
mir4ge_action deny | close | tarpit;     default: deny
context: http, server, location
```

`deny` answers banned clients with 403. `close` drops the connection without
an answer (like `return 444`), which tells scanners nothing. `tarpit` holds
the request for a while, then drops the connection: to the scanner the site
just looks slow and broken, and it wastes its time.

Over HTTP/2, `close` and the end of the tarpit reset the request's stream,
as `return 444` does, and leave the connection open: other clients on a
shared connection, such as a CDN's or a proxy's, are not affected.

### mir4ge_tarpit

```
mir4ge_tarpit [delay=time] [max=N];     default: delay=30s max=64
context: http
```

A request in the tarpit waits a random 50% to 100% of `delay` (1s to 10m),
then its connection is dropped. nginx uses a timer while the request waits.
Each worker process holds at most `max` such requests and drops the
connection at once beyond that. Each pending request still uses memory
and a connection or stream. On a reload or shutdown they are let go within
a second.

### mir4ge_stealth

```
mir4ge_stealth on | off;        default: off
context: http, server, location
```

Traps without a decoy let the request through, so the site answers them as
it answers any other URI (its 404 page, an SPA fallback, the backend...):
trap paths cannot be told from the rest. The client is still scored and
banned. The price: if a real file exists at a trap path, it is served.

### mir4ge_dry_run

```
mir4ge_dry_run on | off;        default: off
context: http, server, location
```

Logs simulated scores and bans and lets requests through to the site,
including requests for trap paths. Protect real files independently.

Dry-run scores, 404 counters and bans are separate from enforcement, even
when both modes share a zone. Switching dry run off and reloading nginx
keeps unexpired enforcement bans and ignores simulated bans. Both modes
use the same zone memory and eviction queue.

Like `add_header` and `allow`, the list directives (`mir4ge_trap`,
`mir4ge_ua`, `mir4ge_sig`, `mir4ge_allow`) are inherited from the outer level only if the
inner level has none of its own.

## Variables

- `$mir4ge_status`: `pass`, `allow`, `scored`, `trap`, `ban`, `dry_trap`,
  `dry_ban`, or `-` in logs when the module did not look at the request.
- `$mir4ge_score`: the client's score after this request.
- `$mir4ge_rule`: what scored this request, such as `trap:/.env`,
  `sig:rce` or `ua:scanner`. 404 bursts are counted after the access
  log line is written: they show in the error log only.

`conf/http.conf` defines a `mir4ge` log format with all three. For a SIEM,
use `log_format ... escape=json` with the same variables.

## Rule packs

| file | use on |
|------|--------|
| `rules/traps-common.conf` | every site: secrets, VCS, backups, logs, traversal |
| `rules/traps-appliances.conf` | every site: router, camera and VPN gateway probes |
| `rules/scanners-ua.conf` | every site: sqlmap, nikto, nuclei, ffuf, zgrab... |
| `rules/sigs-common.conf` | every site: Log4Shell, Shellshock, SSTI, SQLi, XSS probes... |
| `rules/traps-wordpress.conf` | sites that do **not** run WordPress |
| `rules/traps-php.conf` | sites that do **not** run PHP |
| `rules/traps-frameworks.conf` | review line by line: Spring, Laravel, Exchange... |

The first four are in `conf/server.conf`, together with
`mir4ge_action tarpit` and `mir4ge_notfound 50/10s score=5`.

## Staying invisible

mir4ge is open source: scanner authors can read its rules and learn to spot
it. So nothing in it should be the same on two servers, and nothing should
look different from a real site:

- **Unique decoys.** `mir4ge-init` writes decoys with random, plausible
  values (a Laravel, Node or Django `.env`, a matching `.git/config` and
  `.git/HEAD`) and an old modification time. The Docker image runs it at the first start of each
  container. The decoys in the repository are only a fallback.
- **Secret traps.** `mir4ge-init` also writes `local/secret-traps.conf`:
  three random paths that are in no public rule list, plus `robots.txt`
  lines and hidden links that lead to them. Search engines respect
  `Disallow` and never go there; scanners and AI agents read `robots.txt`
  precisely to go there. One hit bans (score 1000, the most a rule gives).

  Have a `robots.txt` already? `mir4ge-init --robots /var/www/robots.txt`
  puts the paths into **every** group of it (a crawler obeys only the most
  specific group naming it: a `User-agent: Googlebot` group without them
  would send Googlebot into a trap). Run it as often as you like: lines
  from earlier runs are replaced, nothing else changes, and nothing in the
  file mentions mir4ge. With Docker, set `MIR4GE_ROBOTS=/path/robots.txt`.
  If your application generates `robots.txt` (WordPress, Django...), add the
  lines of `local/robots.txt` to every group in its settings.
- **Canaries.** `mir4ge-init` also writes `local/canaries.conf`, a
  signature for the secrets in your `fake/env.txt`. Nobody has them but
  whoever read the decoy, so a request that carries one (an API key as a
  bearer token, a password in the query string) bans its client at once.
  An AI agent tries what it finds. Run `mir4ge-init` again after editing
  `fake/env.txt`.
- **Decoys answer like files.** Same headers as a static file, ranges, 304,
  405 for POST, and only for their exact path.
- **Stealth traps.** With `mir4ge_stealth on`, traps without a decoy get the
  answer the site gives to any other URI.
- **Silent bans.** With `mir4ge_action tarpit`, a banned scanner sees a slow,
  failing site, not a 403 that tells it it was caught.
- **Behaviour, not lists.** A scanner can learn every public trap and still
  not avoid the 404 bucket and the payload signatures: guessing paths and
  sending payloads is what scanning is.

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

## Logs

One line per event, at `warn` level (requests of already banned clients at
`info`):

```
mir4ge: trap key=203.0.113.5 score=10/10 banned=yes rule="/.env" uri="/.env" ua="curl/8.7.1"
mir4ge: sig key=198.51.100.9 score=10/10 banned=yes rule="rce" uri="/" ua="..."
mir4ge: notfound key=2001:db8:1:2::/64 score=5/10 banned=no rule="notfound 50/10s" uri="/admin.bak" ua="..."
```

The event is `trap`, `ua`, `sig`, `notfound` or `blocked`.

Everything taken from the request is escaped (`\xHH`) and cut at 256 bytes,
so requests cannot forge log lines or send escape sequences to your terminal.

## Memory and performance

- Shared memory is fixed by `mir4ge_zone`. It never grows. When it is full,
  the oldest entries are evicted, and if that is not enough the client is
  simply not scored (fail open, logged at most once a minute).
- Each evaluated request looks up the score under the zone lock. With
  `mir4ge_notfound` enabled, a 404 also checks the ban and updates the
  appropriate bucket in the log phase. Add `pcre_jit on;` to the main
  configuration. Measured on the bare static file benchmark (2 workers, a
  browser-like request with 6 headers and a query string): about 0.4 µs of
  CPU per request for traps and User-Agent rules, about 1.5 µs with the
  signature pack. That is 20% of serving a tiny cached file, and nothing next
  to any application behind nginx.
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
- Signatures do not look at request bodies: a payload in a POST body is not
  seen.
- A scanner with many addresses (botnet, residential proxies) gets one ban per
  address. mir4ge raises the cost of scanning, it does not replace a WAF,
  patching, or a firewall.

## Development

```sh
make test     # builds with and without PCRE, ASan + UBSan end-to-end tests
make fuzz     # libFuzzer harnesses, FUZZ_TIME=60 seconds each by default
make smoke    # release image with examples/nginx.conf
```

The nginx source is checked against a pinned SHA-256 taken after verifying
its PGP signature.

## License

BSD 2-Clause, like nginx itself: see [LICENSE](LICENSE).
