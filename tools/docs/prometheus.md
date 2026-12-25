## Connect Prometheus

Run the command above from `contrib/prometheus/` in a checkout that includes the exporter.
Use the [JSON access log example](#variables) and check the [NGINX error log](#logs).
Use separate log files for each site. Give the exporter read access to those
logs and a private, writable directory for its state. Set `--mode` only if all
locations in that log use the same mode.

When Prometheus and the exporter share a host and network namespace, add
this job under `scrape_configs` in `prometheus.yml`.

```yaml
- job_name: mir4ge
  scrape_interval: 15s
  static_configs:
    - targets: ["127.0.0.1:9842"]
```

Check the configuration with `promtool check config prometheus.yml` and reload
Prometheus. If the two processes run in separate containers, use an internal
network and the exporter's service name. Keep the metrics endpoint private.
It has no authentication.

## Grafana dashboard, alerts and a demo

A ready [dashboard](https://github.com/b44x/mir4ge-nginx/blob/main/contrib/prometheus/grafana/mir4ge.json)
shows whether the numbers can be trusted, what was refused, what detected it
and where. To look at it first, with a day of invented data, run this in a
checkout and open `http://127.0.0.1:3300`:

```sh
cd contrib/prometheus/demo && docker compose up
```

For your own data, import `grafana/mir4ge.json` in Grafana and add
[`alerts.yml`](https://github.com/b44x/mir4ge-nginx/blob/main/contrib/prometheus/alerts.yml)
to the `rule_files` of Prometheus. The alerts expect the job name `mir4ge`.
They report monitoring that stopped or lost lines, a canary that was used and
a full zone. Single bans alert nobody. Tested with Prometheus 3.5.0 and
Grafana 13.4.0. How to read the panels and what each alert asks for is in the
[exporter README](https://github.com/b44x/mir4ge-nginx/tree/main/contrib/prometheus#connect-it-to-your-own).

## Check the data first

Open the Prometheus query page and run each expression separately.
A value of 1 means Prometheus can reach the exporter.

```promql
up{job="mir4ge"}
```

Check both the access log and error log for each site. Investigate any zero
or missing series before interpreting traffic. Each file should have its own series with a value of 1.

```promql
mir4ge_exporter_source_up{job="mir4ge"}
```

Check for gaps that the exporter detected in the past hour. A positive
value means counts may be incomplete or duplicated. Check the log indicated
by `site` and `kind` and use `reason` to investigate. Some rotations can
still go undetected.

```promql
sum by (site, kind, reason) (
  increase(mir4ge_exporter_source_gaps_total{job="mir4ge"}[1h])
) > 0
```

## How many requests did mir4ge refuse?

Use the graph view for the average number of refusals per second over five
minutes. A single banned address can account for many refusals. Sites running
only in dry run have no enforced refusals.

```promql
sum by (site) (rate(mir4ge_refusals_total{job="mir4ge"}[5m]))
```

## What started a ban?

Compare mechanisms over the last hour. The result is an estimate based on
scrapes. Keep simulated and enforced bans separate. A 404 burst counts as
one detection even when many files were missing. The mechanism `notfound` is
unverified: it comes from the NGINX error log, where a request can add lines. So
are the others for a site where `mir4ge_exporter_detections_verified` is 0.

```promql
sum by (site, mode, mechanism) (
  increase(mir4ge_detections_total{job="mir4ge",ban_started="yes"}[1h])
)
```

## Did a canary appear recently?

This query shows the age in seconds of the latest canary match for each site
and mode in the last 15 minutes. An empty result can also mean missing data.
A match can come from an already banned client or a browser following a link.

```promql
0 <= (time() - mir4ge_canary_last_seen_timestamp_seconds{job="mir4ge"}) < 900
```

## Keep the counts useful

Rotate logs by renaming the old file, creating a new one and running
`nginx -s reopen`. Set `--rotate-wait` long enough for NGINX to finish
writing to the old file.

With `copytruncate`, the exporter can miss lines without reporting a gap.
It checks the file size and compares two samples of up to 256 bytes each.
One starts at the beginning of the file and the other ends at the previous
read position. If the file grows back to at least its old size between reads
and both samples match, changes elsewhere can go undetected.

Keep the state file in a persistent directory. If it disappears before a restart, the exporter reads
the current logs from the beginning. No gap is reported. A completeness
value of 1 only covers the current process. If the file disappears while
the exporter is running, `mir4ge_exporter_state_saved` can stay at 1 until
the next log entry triggers a new save. Monitor the file separately if you
need to detect deletion during quiet periods.

Check the
[exporter README](https://github.com/b44x/mir4ge-nginx/tree/main/contrib/prometheus)
for restart behavior and the limits of the counters.
