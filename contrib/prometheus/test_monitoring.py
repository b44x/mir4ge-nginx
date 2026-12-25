#!/usr/bin/env python3
"""Tests of the dashboard, the alerts and the example configuration, with the
PromQL engine of Prometheus itself (promtool; standard library otherwise).

Needs promtool in PATH, or Docker: PROMTOOL_IMAGE (prom/prometheus:v3.5.0).

Every query of the dashboard runs on data where the same site is watched by
two exporters of one job and by a second job, and has its result written down
here: a missing sum, a wrong filter or a result with the same labels twice
does not pass.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mir4ge_exporter as ex  # noqa: E402

IMAGE = os.environ.get("PROMTOOL_IMAGE", "prom/prometheus:v3.5.0")


def promtool(*args, cwd=HERE):
    if shutil.which("promtool"):
        cmd = ["promtool", *args]
    else:
        cmd = ["docker", "run", "--rm", "--network", "none", "-v", f"{cwd}:/w:ro", "-w", "/w",
               "--entrypoint", "promtool", IMAGE, *args]
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def dashboard():
    with open(os.path.join(HERE, "grafana", "mir4ge.json")) as f:
        return json.load(f)


def queries():
    """{"Panel title/refId": expression}, as written in the dashboard."""
    out = {}
    for p in dashboard()["panels"]:
        for t in p.get("targets", []):
            out[f"{p['title']}/{t['refId']}"] = t["expr"]
    return out


def filled(expr, job="mir4ge", site=".+"):
    for k, v in (("$job", job), ("$site", site), ("$__range", "1h"), ("$__rate_interval", "5m")):
        expr = expr.replace(k, v)
    assert "$" not in expr, expr
    return expr


# (job, exporter, site, mode, a factor to tell the numbers apart).  shop is
# there three times; docs runs dry.
WATCHED = (("mir4ge", "a:1", "shop", "enforce", 1), ("mir4ge", "b:1", "shop", "enforce", 2),
           ("other", "a:1", "shop", "enforce", 100), ("mir4ge", "a:1", "docs", "dry", 5))


def data():
    """One sample a minute for two hours: "0+n" grows by n a minute, 60 n an hour."""
    s = {}
    for job, inst, site, mode, n in WATCHED:
        def put(name, values, **labels):
            lab = dict(labels, job=job, instance=inst)
            s[name + "{" + ",".join(f'{k}="{v}"' for k, v in sorted(lab.items())) + "}"] = values
        enforce = mode == "enforce"
        put("up", "1x120")
        put("mir4ge_exporter_state_enabled", "1x120")
        put("mir4ge_exporter_state_saved", "1x120")
        put("mir4ge_exporter_site_mode_declared_info", "1x120", site=site, mode=mode)
        put("mir4ge_notfound_ban_starts_complete", "1x120", site=site)
        put("mir4ge_exporter_detections_verified", f"{int(site == 'shop')}x120", site=site)
        for o, k in (("403", 1), ("444", 3), ("499", 0), ("other", 0)):
            put("mir4ge_refusals_total", f"0+{k * n if enforce else 0}x120", site=site, outcome=o)
        for m in ("enforce", "dry"):
            on = n if m == mode else 0
            put("mir4ge_ban_starts_observed_total", f"0+{2 * on}x120", site=site, mode=m, source="access_log")
            put("mir4ge_ban_starts_observed_total", f"0+{on}x120", site=site, mode=m, source="error_log")
            put("mir4ge_canary_matches_total", f"0+{on}x120", site=site, mode=m)
            for mech, k in (("trap", 4), ("ua", 0), ("sig", 1), ("notfound", 2)):
                for b in ("yes", "no"):
                    put("mir4ge_detections_total", f"0+{k * on}x120", site=site, mode=m, mechanism=mech, ban_started=b)
        put("mir4ge_events_total", f"0+{n if enforce else 0}x120", site=site, mode="enforce", event="trap")
        put("mir4ge_events_total", f"0+{0 if enforce else n}x120", site=site, mode="dry", event="dry_trap")
        put("mir4ge_events_total", f"0+{7 * n}x120", site=site, mode=mode, event="scored")
        if enforce:
            put("mir4ge_canary_last_seen_timestamp_seconds", f"{1000 * n}x120", site=site, mode=mode)
        for kind in ("access", "error"):
            down = inst == "b:1" and kind == "error"
            put("mir4ge_exporter_source_up", f"{int(not down)}x120", site=site, kind=kind)
            put("mir4ge_exporter_source_complete", f"{int(not down)}x120", site=site, kind=kind)
            for r in ("truncated", "rotated_while_stopped"):
                put("mir4ge_exporter_source_gaps_total", f"0+{int(down)}x120", site=site, kind=kind, reason=r)
    s['ALERTS{alertname="Mir4geLogNotRead",alertstate="firing",severity="warning",site="shop",kind="error",'
      'instance="b:1",job="mir4ge"}'] = "1x120"
    s['ALERTS{alertname="Mir4geLogNotRead",alertstate="pending",severity="warning",site="docs",kind="error",'
      'instance="a:1",job="mir4ge"}'] = "1x120"
    s['ALERTS{alertname="SomebodyElses",alertstate="firing"}'] = "1x120"
    return s


# What each query gives after two hours for job "mir4ge", all sites, over the
# last hour.  shop counts 1 + 2 = 3 a minute times the kind's own factor.
SHOP, DOCS = '{site="shop"}', '{site="docs"}'
J = lambda site: f'{{job="mir4ge",site="{site}"}}'
LOG = lambda inst, site, kind: f'{{instance="{inst}",job="mir4ge",kind="{kind}",site="{site}"}}'
LOGS = [("a:1", "shop", "access"), ("a:1", "shop", "error"), ("b:1", "shop", "access"), ("b:1", "shop", "error"),
        ("a:1", "docs", "access"), ("a:1", "docs", "error")]
EXPECTED = {
    "Exporter/A": {"{}": 1},
    "Log files/A": {"{}": 1},
    "Gaps/A": {"{}": 120},
    "Uptime/A": {"{}": 1},
    "404 log/A": {"{}": 1},
    "Saved/A": {"{}": 1},
    "Refused/A": {"{}": 4 * 3 * 60},
    "Bans/A": {"{}": 3 * 2 * 60},                       # those from the access log
    "Would-be/A": {"{}": 2 * 5 * 60},
    "Trap hits/A": {"{}": (3 + 5) * 60},
    "Canaries/A": {"{}": (3 + 5) * 60},
    "404 bans/A": {"{}": 3 * 60},
    "Refused requests per minute/A": {SHOP: 12, DOCS: 0},
    "Bans started, by what caught the client/A": {'{mechanism="trap"}': 60, '{mechanism="ua"}': 0,
                                                 '{mechanism="sig"}': 15, '{mechanism="notfound"}': 30},
    "What detects/A": {'{mechanism="trap"}': 2 * 4 * 8 * 60, '{mechanism="ua"}': 0,
                       '{mechanism="sig"}': 2 * 8 * 60, '{mechanism="notfound"}': 2 * 2 * 8 * 60},
    "How refusals ended/A": {'{outcome="403"}': 180, '{outcome="444"}': 540, '{outcome="499"}': 0, '{outcome="other"}': 0},
    "404 bursts (unverified)/A": {SHOP: 2 * 2 * 3 * 5, DOCS: 2 * 2 * 5 * 5},
    "Sites/M": {'{job="mir4ge",mode="enforce",site="shop"}': 1, '{job="mir4ge",mode="dry",site="docs"}': 1},
    "Sites/A": {J("shop"): 720},                      # not 0 for docs: it refuses nobody
    "Sites/B": {J("shop"): 360},
    "Sites/C": {J("docs"): 600},
    "Sites/D": {J("shop"): 180, J("docs"): 300},
    "Sites/E": {J("shop"): 2000 * 1000},
    "Sites/F": {J("shop"): 1, J("docs"): 0},
    "Log files/B": {LOG(*x): int(x != ("b:1", "shop", "error")) for x in LOGS},
    "Log files/C": {LOG(*x): 120 * (x == ("b:1", "shop", "error")) for x in LOGS},
    "Firing alerts/A": {'{alertname="Mir4geLogNotRead",instance="b:1",kind="error",severity="warning",site="shop"}': 1},
}
LOG_TABLE_UP = EXPECTED["Log files/B"]


def evaluate(cases, series=None):
    """cases: [(expression, {labels: value})].  Returns promtool's output, "" when all are right."""
    doc = {"evaluation_interval": "1m", "tests": [{
        "interval": "1m",
        "input_series": [{"series": k, "values": v} for k, v in (series or data()).items()],
        "promql_expr_test": [{"expr": e, "eval_time": "2h",
                              "exp_samples": [{"labels": k, "value": v} for k, v in want.items()]} for e, want in cases]}]}
    with tempfile.TemporaryDirectory() as d:
        os.chmod(d, 0o755)
        with open(os.path.join(d, "test.yml"), "w") as f:
            json.dump(doc, f)                    # JSON is YAML
        code, out = promtool("test", "rules", "test.yml", cwd=d)
    return "" if code == 0 else out


class Dashboard(unittest.TestCase):
    def test_every_query_gives_the_right_numbers(self):
        # two panels are called "Log files": a stat and a table
        seen, cases = {}, []
        for p in dashboard()["panels"]:
            for t in p.get("targets", []):
                name = f"{p['title']}/{t['refId']}"
                want = LOG_TABLE_UP if name == "Log files/A" and p["type"] == "table" else EXPECTED[name]
                seen[name] = True
                cases.append((filled(t["expr"]), want))
        self.assertEqual(set(seen), set(EXPECTED))
        self.assertEqual(evaluate(cases), "")

    def test_filters(self):
        q = queries()["Refused/A"]
        self.assertEqual(evaluate([
            (filled(q, job="other"), {"{}": 4 * 100 * 60}), (filled(q, job="mir4ge|other"), {"{}": 4 * 103 * 60}),
            (filled(q, site="docs"), {"{}": 0}), (filled(q, site="nowhere"), {})]), "")

    def test_nothing_is_shown_as_zero_when_there_is_no_exporter(self):
        gone = {'up{job="nginx",instance="a:1"}': "1x120"}
        self.assertEqual(evaluate([(filled(e), {}) for e in queries().values()], gone), "")

    def test_states_of_saving(self):
        q = filled(queries()["Saved/A"])
        for on, saved, want in ((1, 1, 1), (1, 0, 0), (0, None, 2)):
            s = {'mir4ge_exporter_state_enabled{job="mir4ge",instance="a:1"}': f"{on}x120"}
            if saved is not None:
                s['mir4ge_exporter_state_saved{job="mir4ge",instance="a:1"}'] = f"{saved}x120"
            self.assertEqual(evaluate([(q, {"{}": want})], s), "", (on, saved))

    def test_verified_means_all_the_time_shown(self):
        """switched to the access log half an hour ago, or an age ago"""
        name, other = ('mir4ge_exporter_detections_verified{job="mir4ge",instance="a:1",site="%s"}' % n for n in ("new", "old"))
        s = {name: "0x90 1x30", other: "0x30 1x90"}
        self.assertEqual(evaluate([(filled(queries()["Sites/F"]), {'{job="mir4ge",site="new"}': 0,
                                                                   '{job="mir4ge",site="old"}': 1})], s), "")

    def test_increase_over_metrics_picked_by_a_pattern_is_an_error(self):
        # increase() drops the metric's name: two counters with the same labels
        # become one series twice.  Seen in the field; here to know it is caught.
        s = {f'{n}{{job="mir4ge",site="shop"}}': "0+1x120" for n in
             ("mir4ge_exporter_lines_total", "mir4ge_exporter_parse_errors_total")}
        out = evaluate([('increase({__name__=~"mir4ge_exporter_(lines|parse_errors)_total"}[1h])', {})], s)
        self.assertIn("same labelset", out)
        for text in list(queries().values()) + [open_text(f) for f in ("alerts.yml", "alerts-optional.yml")]:
            self.assertNotIn("__name__", text)

    def test_only_metrics_the_exporter_has_and_no_client_data(self):
        texts = list(queries().values()) + [open_text(f) for f in ("alerts.yml", "alerts-optional.yml")]
        texts += [v["definition"] for v in dashboard()["templating"]["list"] if v["type"] == "query"]
        for text in texts:
            for name in re.findall(r"\bmir4ge_[a-z0-9_]+", text):
                self.assertTrue(name in ex.METRICS or name in ("mir4ge_refusals", "mir4ge_zone"), name)
            for labels in re.findall(r"by \(([^)]*)\)", text):
                self.assertLessEqual(set(labels.replace(" ", "").split(",")),
                                     set(ex.LABELS) | {"job", "instance", "site", "alertname", "severity"})

    def test_it_imports_anywhere(self):
        d = dashboard()
        self.assertNotIn("id", d)
        self.assertEqual(len({p["id"] for p in d["panels"]}), len(d["panels"]))
        for p in d["panels"]:
            if p["type"] == "row":
                continue
            self.assertTrue(p["description"], p["title"])
            for x in [p] + p["targets"]:
                self.assertEqual(x["datasource"]["uid"], "${datasource}")
        self.assertNotRegex(json.dumps(d), r"https?://(?!b44x\.github\.io/)")


def open_text(name):
    with open(os.path.join(HERE, name)) as f:
        return "".join(ln for ln in f if not ln.lstrip().startswith("#"))


class Rules(unittest.TestCase):
    def check(self, *args):
        code, out = promtool(*args)
        self.assertEqual(code, 0, out)

    def test_configuration_and_rules_are_valid(self):
        self.check("check", "config", "prometheus.yml")
        self.check("check", "rules", "--lint=all", "--lint-fatal", "alerts.yml", "alerts-optional.yml")

    def test_alerts(self):
        self.check("test", "rules", "alerts_test.yml")
        self.check("test", "rules", "alerts-optional_test.yml")


if __name__ == "__main__":
    unittest.main(verbosity=1)
