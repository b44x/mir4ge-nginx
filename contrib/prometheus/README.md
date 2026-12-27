# Prometheus exporter for mir4ge logs

Optional, and outside nginx: a small Python program (standard library only)
that reads the logs you already have and serves counters to Prometheus. It
never talks to nginx, the zone or your application.

    python3 mir4ge_exporter.py \
        --log mysite=/var/log/nginx/mir4ge.json --mode mysite=enforce \
        --detections mysite=access \
        --errorlog mysite=/var/log/nginx/error.log --errorlog-level mysite=warn \
        --state /var/lib/mir4ge-exporter/state.json

The access log is the `mir4ge_json` format of the main README
(`escape=json` is required). `--mode` says how the site runs, so that a
dashboard can tell "nothing refused" from "dry run". `--detections mysite=access`
counts what caught a client from that log; it needs its field `mechanism`, which
the format has since 0.1.9. Bans by the 404 counter are only in the error log, so
without `--errorlog` they are not counted.
The format's `request_id`, `server_name`, `rule` and `upstream_status` are for people
and a SIEM: the exporter does not read them, and logs without them count the same.
`python3 mir4ge_exporter.py --help` and the top of the file describe the
options and every metric.

A Grafana dashboard and alerts come with it, in the same directory.

**An `access_log` in a server or a location replaces the outer ones.** What mir4ge
catches there never reaches the exporter, and every metric, `..._source_complete`
included, says all is well: they know of lines, not of requests. A usual case is
`location ~ /\. { deny all; access_log off; }`, just where scanners go. Look for
them, and write the log with `mir4ge_json` there as well:

    nginx -T 2>/dev/null | grep -nE '^# configuration file|access_log'

Then ask each site for `/.env` and for `/.git/index`: the hits of that site in the
dashboard have to go up by two. The second is the one such a location hides.

**After you switch a dry run off** or on again, change `--mode` too and restart the
exporter. The dashboard shows no refusals for a site it believes to be dry. A site
where one location differs from the others has no one mode: leave `--mode` out for it.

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
  after the exporter let go of it: `--rotate-wait` after its last line, and not
  before the new one has a line, but at once when the exporter itself is restarted. A damaged state file makes the logs be read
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
- **Which counts strangers can raise.** nginx copies the path of a missing file
  into its error log, line breaks included, so a request can add a line there that
  looks like one of mir4ge's. The access log holds only what nginx and mir4ge
  found out themselves.

  | count | from | can be raised |
  |---|---|---|
  | refusals, events, canaries, bans with `source="access_log"` | access log | no |
  | `mir4ge_detections_total` for `trap`, `ua`, `sig` with `--detections SITE=access` | access log | no |
  | the same without it, as before 0.1.9 | error log | **yes** |
  | `mechanism="notfound"`, and bans with `source="error_log"` | error log | **yes, always** |
  | `mir4ge_exporter_errorlog_lines_total` and the other counts of lines in that log | error log | **yes, always** |

  In the dashboard, "Bans", "Would-be" and the bans of each site are the first kind;
  bans for missing pages stand apart, as "404 bans".

  `mir4ge_exporter_detections_verified` is 1 for a site in the second row and 0 in
  the third. **When you add `--detections SITE=access`, the counts of the second row
  begin at 0 for that site**: what came from the error log cannot be verified
  afterwards. Everything else of the site goes on. What Prometheus stored before stays
  there; the dashboard says "Verified: yes" only when it was so in the whole time shown. Raising is all they can do: no count goes down, no label is added, and
  nobody is banned. Bursts of 404s are counted by mir4ge after nginx has written
  the access log line, so no log that is safe has them.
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

## Run it as a service

For systemd, with nginx's logs in `/var/log/nginx`. Tested on Debian 12,
Debian 13 and Ubuntu 24.04. As root, in this directory:

```sh
install -D -m 644 mir4ge_exporter.py /usr/local/lib/mir4ge/mir4ge_exporter.py
install -m 644 systemd/mir4ge-exporter.service /etc/systemd/system/
install -m 644 systemd/mir4ge-exporter.default /etc/default/mir4ge-exporter
install -m 644 systemd/mir4ge.logrotate /etc/logrotate.d/mir4ge
```

nginx makes a new log readable for everybody, and this one holds addresses.
Give it the rights of the other logs; the rotation keeps them (with the
packages of nginx.org the user is `nginx`):

```sh
chown www-data:adm /var/log/nginx/mir4ge.json
chmod 640 /var/log/nginx/mir4ge.json
```

Say which logs to read in `/etc/default/mir4ge-exporter`, then:

```sh
systemctl daemon-reload
systemctl enable --now mir4ge-exporter
curl -s http://127.0.0.1:9842/metrics | grep source_up
```

Every log should show 1. If one shows 0, `journalctl -u mir4ge-exporter` and
`mir4ge_exporter_source_errors_total` say why. `permission`: the log has to be
readable for the group `adm`, or for the one you name in the service.

- **Who can reach it:** every user and program of this machine, and nobody
  else, as it listens on 127.0.0.1. If Prometheus runs elsewhere, let it come
  through a tunnel or a proxy with a password.
- **A second lock, not on every host:** `IPAddressDeny` makes systemd drop
  other addresses even if somebody changes `--listen`. It needs cgroup v2 and
  BPF; in some containers and virtual servers it does nothing, and systemd only
  says so in its log: `journalctl -b | grep -i firewall`. Do not rely on it alone.
- **What it can do:** read, and write to `/var/lib/mir4ge-exporter`. It has no
  user account and no privileges.
- **What it can read** is more than nginx's logs: the group `adm` may read most
  of `/var/log` on Debian and Ubuntu, `auth.log` and `syslog` among it. The
  exporter opens only the files you name. To allow no more than that, give
  these files a group of their own, in the logrotate files too, and name it in
  `SupplementaryGroups` (`systemctl edit mir4ge-exporter`, with an empty
  `SupplementaryGroups=` line first).
- **After a reboot** it goes on where it stopped.
- **If it loses its state directory** (rights, a full disk), it goes on
  serving: counts stay at their last saved values,
  `mir4ge_exporter_state_saved` turns 0 (alert `Mir4geCountsNotSaved`), and
  they catch up when saving works again. If it cannot *read* its counts at
  the start, it does not start, rather than begin from zero.
- **Log rotation:** the file above rotates `mir4ge*.json` every day and tells
  nginx to open the new file. Your distribution's rotates the error log. Try
  it with `logrotate --force /etc/logrotate.d/mir4ge`.

To update, install `mir4ge_exporter.py` again and
`systemctl restart mir4ge-exporter`.

To remove it, with its counts:

```sh
systemctl disable --now mir4ge-exporter
systemctl clean --what=state mir4ge-exporter
rm /etc/systemd/system/mir4ge-exporter.service /etc/default/mir4ge-exporter
rm /usr/local/lib/mir4ge/mir4ge_exporter.py
rmdir --ignore-fail-on-non-empty /usr/local/lib/mir4ge
systemctl daemon-reload
```

`rmdir` leaves the directory if you keep files of your own in it. `systemctl
clean` deletes the saved counts; leave it out to keep them.

Remove `/etc/logrotate.d/mir4ge` too once nginx no longer writes the JSON log.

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
   with `promtool check config`, then reload Prometheus. It only shows them on
   its page: to get a message, set up Alertmanager as well.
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
| `Mir4geMechanismMissing` | add the field `mechanism` to the log format of that site, or leave out `--detections` |
| `Mir4geModeWrong` | give the exporter the `--mode` the site runs in, and restart it |
| `Mir4geCanaryMatched` | find `"canary":"1"` in the JSON access log and look what that client did before and after. Not in the error log: strangers can add lines there |
| `Mir4geZoneFull` | give `mir4ge_zone` more memory |

A ban or a trap hit alerts nobody: it is daily routine. `alerts-optional.yml`
has two more, for surges, with thresholds only you can set. Let a week of data
come in first. No alert in `alerts.yml` depends on a count that strangers can
raise; `Mir4ge404BansMany` in the optional file does.

Counting several metrics at once? `increase()` drops the metric's name, so
`increase({__name__=~"mir4ge_.*_total"}[1h])` fails with "vector cannot contain
metrics with the same labelset". Write one `increase()` for each metric.

## Tests

`python3 test_service.py` boots systemd in a privileged container and follows
"Run it as a service" step by step.

`python3 test_exporter.py` tests the exporter. `python3 test_monitoring.py` tests
the dashboard's queries and the alerts with Prometheus' own `promtool`, from
PATH or Docker.
