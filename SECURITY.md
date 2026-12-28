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
  only for their exact path; `mir4ge-init` makes decoys, canaries and the
  breadcrumb unique per installation; stealth mode makes trap paths answer like any
  other path.
- **No blind spots, bounded work.** Signatures look at the whole query
  string and every header, so padding cannot hide a payload; nginx bounds
  their size. The shipped patterns took about a
  millisecond or less in local tests. **Set `pcre_jit on;` before you write
  patterns of your own**: every pattern has match and memory limits, but
  without the JIT they hold for each start position alone. In a local test one
  request of 8 KB, made for the pattern `<.*script.*>`, kept a worker busy for
  0.37 s without it and for about a millisecond with it. That is no limit and
  no promise: it depends on the pattern, the PCRE library and the build of
  nginx. Test your patterns with long input. The tarpit holds a bounded number of
  requests per worker and lets them go within a second when nginx reloads
  or shuts down.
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

`make fuzz` runs coverage-guided libFuzzer harnesses, also on every change:
one feeds request data through the shipped rules, decoding and log
escaping, and checks that no shipped pattern ever hits its limits; the
other drives the shared memory zone through full-zone eviction and checks
its tree, queue and memory accounting after every step.
