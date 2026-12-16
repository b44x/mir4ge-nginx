# Security

## Reporting a vulnerability

Please do not open a public issue. Report privately through GitHub
security advisories of the repository, with steps to reproduce.

## What mir4ge guarantees

- **Bounded memory.** Scores and bans live in a fixed size shared memory
  zone. When it is full, the least recently seen clients are evicted; if
  that is still not enough, the client is not scored (fail open). Decoys are
  limited to 64 KiB each and are read once, at configuration load.
- **No filesystem access from requests.** Nothing a client sends is ever
  used as a path.
- **No trust in client headers.** The module uses the connection address
  only. Proxies are trusted through the realip module, and only those listed
  in `set_real_ip_from`.
- **Rewrites, encodings and case cannot dodge a trap or a ban.** Traps see
  the normalized URI the client sent, before rewrites. Every client request
  is judged once, also when the server rewrites it.
- **Hard to fingerprint.** Decoys are answered exactly like static files and
  only for their exact path; `mir4ge-init` makes decoys and secret traps
  unique per installation; stealth mode makes trap paths answer like any
  other path.
- **Bounded work.** Signatures look at a bounded part of the request (4 KiB
  of query string, 1 KiB of 64 headers); the tarpit holds a bounded number
  of requests per worker and never delays a reload.
- **Safe logs.** Request data is escaped and truncated before it is logged.
- **Safe configuration.** Values that end up in response headers are checked,
  scores and times are range checked, and a trap on `/` is refused.

## What it does not do

mir4ge raises the cost of automated reconnaissance. It does not replace
patching, a WAF, rate limiting or a network firewall. A determined attacker
with many addresses gets one ban per address.

## How it is tested

Every change runs the suite (`make test`) against nginx built with
AddressSanitizer and UndefinedBehaviorSanitizer: end-to-end tests of traps,
bans, IPv6 grouping, rewrites, log escaping, zone exhaustion, parallel
clients across workers, refused configurations, and a fuzzing pass with
hostile URIs and headers. The build uses `-Werror`.
