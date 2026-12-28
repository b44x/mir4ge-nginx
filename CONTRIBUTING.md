# Contributing

Thank you for looking. Reports from real sites help most: a visitor banned by
mistake, a scanner that got through, a step in the guide that did not work.

**Found a vulnerability?** Do not open an issue. [Report it
privately](https://github.com/b44x/mir4ge-nginx/security/advisories/new); see [SECURITY.md](SECURITY.md).

## Before you post a log

Logs hold personal data and secrets. Replace visitors' addresses (use
`192.0.2.1`), your host names, and everything that looks like a token,
**also those of your decoys**: published canaries are of no use any more. Do
not post what `mir4ge-init` wrote to `local/` and `fake/`.

## Changes

For anything larger than a fix, open an issue first. mir4ge stays small: what
nginx can do by itself, or what belongs in a WAF or in the application, does
not go into the module.

You need Docker, and Python 3 for some tests.

| you changed | run |
|---|---|
| the module, `rules/`, `conf/`, `tools/mir4ge-*` | `make test`; for parsing, matching or the shared zone also `make fuzz` |
| `Dockerfile`, `examples/nginx.conf` | `make smoke` |
| `examples/` | `make examples` |
| the installation in `README.md`, `UPGRADING.md`, `TROUBLESHOOTING.md` | `python3 tests/test_install.py` |
| `contrib/fail2ban/` | `make fail2ban` |
| `contrib/prometheus/` | `python3 contrib/prometheus/test_exporter.py`, `test_monitoring.py`, `test_service.py` |
| `tests/efficacy/` | `python3 tests/efficacy/test_efficacy.py` |
| `README.md`, `docs/`, other guides | `make docs docs-check` (needs pandoc) |

- A bug fix comes with a test that fails without it.
- A new rule says what sends such requests, and which real sites could use the
  path. A rule that can hit ordinary visitors does not go into the common packs.
- Behaviour, configuration and log formats stay compatible. If something has to
  change, say so in the pull request.
- C code follows nginx's style and builds without warnings.
- Directives and variables are described in `README.md`: the
  [configuration guide](https://b44x.github.io/mir4ge-nginx/configuration.html)
  is made from it. Headings there are link targets, so do not rename them.
- One change for each pull request. CI has to pass.
- Pull requests go to `main`. One that changes the examples together with what is in the
  image goes to `develop`: a clone of `main` has to run with the image that is published
  (`python3 tests/test_fresh_clone.py`).

By contributing you agree that your work is published under the project's
[BSD 2-Clause licence](LICENSE).
