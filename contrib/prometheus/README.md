# Prometheus exporter for mir4ge logs

Optional, and outside nginx: a small Python program (standard library only)
that reads the logs you already have and serves counters to Prometheus. It
never talks to nginx, the zone or your application.

    python3 mir4ge_exporter.py \
        --log mysite=/var/log/nginx/mir4ge.json --mode mysite=enforce \
        --errorlog mysite=/var/log/nginx/error.log --errorlog-level mysite=warn \
        --state /var/lib/mir4ge-exporter/state.json

The access log is the `mir4ge_json` format of the main README
(`escape=json` is required). `--mode` says how the site runs, so that a
dashboard can tell "nothing refused" from "dry run". Bans by the 404 counter
are only in the error log, so without `--errorlog` they are not counted.
`python3 mir4ge_exporter.py --help` and the top of the file describe the
options and every metric.

A Grafana dashboard and alerts come with it, in the same directory.

**Look at these first.** A counter that stands still can mean peace or a file
nobody reads:

| metric | what to do |
|---|---|
| `mir4ge_exporter_source_up` is 0 | the file is missing, unreadable or hangs: `..._source_errors_total` says which |
| `mir4ge_exporter_source_gaps_total` grows | lines may have been missed at that moment. `copytruncate` can lose lines: rotate with `create` and `nginx -s reopen` |
| `mir4ge_exporter_source_retired_files` stays above 0 | normal for a few seconds after a rotation (`--rotate-wait`); longer means nginx still writes the rotated file and was not told to reopen its logs |
| `mir4ge_notfound_ban_starts_complete` is 0 | do not rely on the number of 404 bans: some may be missing or, after a damaged state file, counted again |
| `mir4ge_exporter_state_saved` is 0 | saving fails (disk full, no permission): counts stay at their last saved values, or are absent if nothing was ever saved |
| `mir4ge_exporter_state_enabled` is 0 | not a fault: no `--state`. Counts live in memory and a restart reads the logs again |

## What the counts guarantee

Counts and places in the logs are saved together, in one file that is
replaced as a whole. `/metrics` shows a count only once it is saved.

- After a restart, a crash or `kill -9`, reading goes on from the last save.
  Lines read since are read again and were never shown, so a count does not go
  back and a line is not shown twice, **as long as the log file is still
  there**.
- **Not exactly once.** Lines can be lost when a log rotates while the
  exporter is down, with `copytruncate`, or when a rotated file is written
  after the exporter let go of it. A damaged state file makes the logs be read
  from their start: lines still in them are counted again. Each of these
  raises `..._source_gaps_total`, except writes to a rotated file that was let
  go.
- **`copytruncate` is not always noticed.** The exporter tells a truncated
  log by its size, its first 256 bytes and the 256 bytes before the place it had
  read to. If the log has grown back to its old size by the next look and all
  of these are the same as before, lines are missed with no gap reported and
  `..._source_complete` at 1. Nothing in the file can tell when all that was
  read is there again. A time in each line, as in `mir4ge_json`, makes that
  unlikely; lines without one can repeat. Rotate by renaming, with `create` and
  `nginx -s reopen`, and keep `--rotate-wait` longer than nginx needs to
  finish writing the old file.
- **A deleted state file is not noticed.** It looks like a first start: counts
  begin again from what is in the logs, with no gap reported and
  `..._source_complete` at 1. That is true of this process and says nothing
  about earlier counts. To Prometheus it is a counter reset, or no change at
  all when the new count reaches the old one. Deleted while the exporter
  runs, the file is written again with the next new line in a log. Do not
  delete the file to fix something, and put it where nothing cleans up (not `/tmp`).
- After a power cut, the guarantee is that of your disk's `fsync`.
- Counts appear up to `--save-interval` (5 s) late. The time of the last
  canary match, file health and save errors are shown at once.
- While saving fails, counts stay at their last saved values and catch up in
  one step later. If nothing was ever saved, they are absent, not zero.
- `mir4ge_exporter_source_errors_total` and `..._state_errors_total` are not
  saved: they describe the running process.

The file is private (0600), has a format version and a checksum, and holds
log paths, inode numbers, offsets, hashes of the two
256-byte pieces of each log named above, and the counts: no line and nothing a client sent. A damaged one is kept as
`.bad`. One process at a time can use it (`FILE.lock`); keep it on a local
disk. The exporter refuses to start when it cannot read the file or does not
know its format, rather than replace it.

Without `--state`, a restart reads the logs from their start again.

`--errorlog-level` states what your `error_log` is set to; the exporter cannot
check it. A level above `warn` leaves the bans out.

Run it as a user of its own that can read the logs and write the state file,
and keep it on `127.0.0.1` or an internal network: it has no authentication.
No address, path, User-Agent or token is ever part of its output.

## See it first

A dashboard on invented data, with a day of history, in Docker:

    cd demo && docker compose up

Then open `http://127.0.0.1:3300`. `docker compose down -v` removes all of it.
It listens on this machine only; ports are `GRAFANA_PORT` and
`PROMETHEUS_PORT`. The images take about 1.8 GB. Stop the exporter
(`docker compose stop exporter`) to see what a failure looks like.

## Connect it to your own

1. Start the exporter, as at the top.
2. Add the job of `prometheus.yml` to your Prometheus. The alerts expect the
   name `mir4ge`.
3. Copy `alerts.yml` next to your rules and list it under `rule_files`. Check
   with `promtool check config`, then reload Prometheus.
4. In Grafana: Dashboards, New, Import, `grafana/mir4ge.json`. Choose your
   Prometheus at the top. Set the scrape interval in the data source's
   settings if it is not 15 s.

Tested with Prometheus 3.5.0 and Grafana 13.4.0; older versions are untested.

### Reading the dashboard

Read it from the top. The first row says whether the rest can be trusted: is
the exporter up, is every log read, was a gap noticed. "Unknown" and a break in
a line mean no data, not a quiet hour.

- **Refused** are requests, not visitors and not attacks stopped. One
  stubborn scanner makes thousands.
- **Bans** is not how many are in force, and one address can be banned
  again. **Would-be** come from sites in dry run.
- **404 bans** deserve a look: missing files of your own, or many
  people behind one address, cause them too.
- **Canaries** mean that somebody sent a secret from a decoy file. It
  opens nothing. A planted link can make a visitor's browser do it.
- Prometheus estimates increases between scrapes. Small numbers can be off by
  one; the log has the exact ones.

It cannot tell how many visitors were banned by mistake, how many bans are in
force, or what mir4ge saved you: nothing measures that.

### Alerts

| alert | what to do |
|---|---|
| `Mir4geExporterDown`, `Mir4geExporterMissing` | restart it, then look through the logs of that time: canaries older than 15 minutes do not alert |
| `Mir4geLogNotRead` | the file is missing or not readable for the exporter's user |
| `Mir4geCountsNotSaved` | free the disk or fix the state directory |
| `Mir4geLogNotReopened` | add `nginx -s reopen` to the log rotation |
| `Mir4geLogGap` | do not rely on the counts around that time |
| `Mir4geCanaryMatched` | find `canary=yes` in the error log |
| `Mir4geZoneFull` | give `mir4ge_zone` more memory |

A ban or a trap hit alerts nobody: it is daily routine. `alerts-optional.yml`
has two more, for surges, with thresholds only you can set. Let a week of data
come in first.

Counting several metrics at once? `increase()` drops the metric's name, so
`increase({__name__=~"mir4ge_.*_total"}[1h])` fails with "vector cannot contain
metrics with the same labelset". Write one `increase()` for each metric.

## Tests

`python3 test_exporter.py` tests the exporter. `python3 test_monitoring.py` tests
the dashboard's queries and the alerts with Prometheus' own `promtool`, from
PATH or Docker.
