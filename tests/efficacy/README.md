# mir4ge efficacy benchmark

What does a mir4ge configuration do to scanners, and what to visitors? This
measures it on your machine, for the shipped configurations or your own:
what gets detected and blocked, how many requests still reach the
application, who gets locked out by mistake, and when they get back in. It
measures protection, not speed.

## Run it

In the image of `make test` (nginx with the module, Python, nothing else):

    make test
    mkdir -p out
    docker run --rm -v "$PWD/tests/efficacy:/efficacy:ro" -v "$PWD/out:/out" \
        mir4ge-test python3 -I /efficacy/efficacy.py --set light --out /out/light

| set | what for | time (10-CPU laptop) |
|---|---|---|
| `light` | outcomes far from every limit: the same on a slow machine, fit for CI | about half a minute |
| `full` (default) | every scenario against every profile, with bans of a minute seen to their end | about 7 minutes |
| `scanner` | what the length of a ban costs the application: a scanner that keeps coming for ten minutes, ten path lists per length | 11 minutes |

`--profiles`, `--scenarios` and `--offsets` narrow a set, `--list` shows what
would run. To measure your own configuration, add a profile to
`profiles.json`. `--expect /efficacy/expected-light.json` compares the
light set with the outcomes of the shipped rules and exits with 2 when one
differs.

On another architecture, build the image for it. The outcomes are the same:

    docker build --platform linux/amd64 --target test -t mir4ge-test:amd64 .
    docker run --rm --platform linux/amd64 -v "$PWD/tests/efficacy:/efficacy:ro" \
        -v "$PWD/out:/out" mir4ge-test:amd64 python3 -I /efficacy/efficacy.py \
        --set light --out /out/amd64 --expect /efficacy/expected-light.json

## Read the result

`report.md` has a line per profile and scenario; `report.json` and
`sessions.jsonl` have the numbers behind it.

- **label**: `positive`, an attacker mir4ge should keep out; `negative`, a
  visitor, or requests another site made a visitor's browser send;
  `boundary`, close to a limit on purpose.
- **detected**: a ban started, and what started it (`trap`, `ua`, `sig`,
  `notfound`: the 404 counter). In a dry run, a ban that would have.
- **reached the application**: requests the application itself received,
  matched one by one with nginx's log by request id. nginx's
  `$upstream_addr` cannot tell: it is set as soon as nginx tries to connect.
- **refused**: requests of a banned address.
- **access back after**: from probes after the session, by a second client on
  the same address, so also what a ban does to others behind a NAT. "5-30 s":
  still blocked after 5 s, not after 30 s.

`Measurement: unreliable` (exit status 3) means requests were lost for
reasons that are not mir4ge's, such as a full accept queue or a timeout: the
warnings say which, `undelivered.jsonl` has each one. Do not use the numbers.

## Compare versions or configurations

    git archive v0.1.4 | docker build --target test -t mir4ge-test:v0.1.4 -
    # run both images with the same set, the base twice, then:
    python3 tests/efficacy/compare.py out/base/report.json out/new/report.json \
        --repeat out/base-again/report.json

| exit | verdict |
|---|---|
| 0 | OK: no regression in the checks that decide the verdict |
| 1 | REGRESSION |
| 3 | NOT COMPARABLE: the runs measured different things (profiles, scenarios, offsets, nginx, ...) |
| 4 | UNRELIABLE: a report is damaged, incomplete, or its measurement failed |

Compare runs made on the same machine under the same load. The 404 counter
drains with time, so a slower client gets more requests through before its
ban: the light set on half a CPU has the expected outcomes (`--expect`), and
yet compares as a regression against a run on ten.

These are `compare.py`'s; for `efficacy.py`, 3 means an unreliable
measurement.

What OK does not say: request counts of scenarios that send requests at the
same time are shown and not judged, and changes within the noise (5 requests
or 5 %) are not shown. A refused request that reaches the application always
counts. Nor are the counts of a session judged that the base build banned more
than once, as in the `scanner` set with short bans: one path list moved from
242 to 149 application calls between two runs of one build. There the calls
before the first refusal are judged instead; for the rest, compare medians and
ranges over the ten lists. With a ban that outlasts the scan the counts
repeat exactly, and decide. Detection, access and refused requests that reach
the application decide everywhere.

## The browser tier

The deterministic tier sends the headers `efficacy.py` gives it. The browser
tier checks, in real Chromium, Firefox and WebKit, what browsers send and
whether the outcome is the same. It needs a 2.6 GB image and takes about a
quarter of an hour, and its results depend on the browsers' versions:

    docker build -t mir4ge-efficacy-browser tests/efficacy/browser
    make release
    python3 tests/efficacy/browser/run.py --image mir4ge --out out/browser

## Limits

- The scenarios are written by hand. They stand for known kinds of traffic,
  not for unknown scanners, and no number here is a detection rate. A
  configuration tuned on them needs others to be judged.
- One machine and no network in between: images load fast and 404s pile up
  faster than on the internet, so the 404 counter bans sooner here.
- HTTP/1.1 only in the deterministic tier.
- Everything is synthetic. The decoys' secrets and secret paths are written
  as `<canary>` and `<secret>`.

`python3 tests/efficacy/test_efficacy.py` tests the benchmark's own judgement.
