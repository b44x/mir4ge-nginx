#!/usr/bin/env python3
"""Synthetic data for the demonstration: nothing here comes from a real site.

  synthetic.py history FILE   the last 24 hours, for promtool to import
  synthetic.py logs DIR       log lines from now on, for the real exporter

Three invented sites: a shop with a scan in progress now and then, a blog,
and documentation where mir4ge runs dry.  Addresses are from the ranges set
aside for documentation (RFC 5737).
"""
import json
import math
import os
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mir4ge_exporter as ex  # noqa: E402

SITES = {"shop.example": ("enforce", 1.0), "blog.example": ("enforce", 0.4), "docs.example": ("dry", 0.6)}
MECHANISMS = (("trap", 5), ("ua", 1.5), ("sig", 1.5), ("notfound", 1))
STEP = 30


def events(rng, site, t, seconds):
    """[(mechanism, banned, canary)], refused requests, for that long."""
    mode, size = SITES[site]
    busy = 1 + 0.5 * math.sin(t / 86400 * 2 * math.pi)
    if site == "shop.example" and int(t / 3600) % 9 == 4 and t % 3600 < 2400:
        busy *= 9                                           # a scan
    n = rng.random() * 2 * busy * size * seconds / 420
    found = []
    for _ in range(int(n) + (rng.random() < n % 1)):
        m = rng.choices([m for m, _ in MECHANISMS], [w for _, w in MECHANISMS])[0]
        found.append((m, rng.random() < .7, m == "sig" and rng.random() < .04))
    return found, int(rng.random() * 2 * busy * size * seconds / 9 + rng.random()) if mode == "enforce" else 0


OUTCOMES = lambda rng: rng.choices(("444", "499", "403"), (70, 18, 12))[0]


def history(path):
    rng, now = random.Random(6), int(time.time()) // STEP * STEP
    args = []
    for s, (mode, _) in SITES.items():
        args += ["--log", f"{s}=/nowhere/{s}.json", "--errorlog", f"{s}=/nowhere/{s}.error",
                 "--errorlog-level", f"{s}=warn", "--mode", f"{s}={mode}"]
    _, _, _, sources, ledger, _ = ex.build(ex.parse_args(args), ex.Counters())
    c = {k: v for k, v in ledger.counts.items() if not k[0].startswith("mir4ge_exporter_") or "gaps" in k[0]}
    out, target = {}, 'instance="exporter:9842",job="mir4ge"'

    def put(name, labels, v, t):
        lab = ",".join([f'{k}="{x}"' for k, x in labels] + [target])
        out.setdefault(name, {}).setdefault(lab, []).append(f"{name}{{{lab}}} {v} {t}\n")

    def add(name, **labels):
        k = ex.series(name, labels)
        c[k] = c.get(k, 0) + 1
    canary = {}
    for t in range(now - 86400, now - STEP, STEP):
        for site, (mode, _) in SITES.items():
            found, refused = events(rng, site, t, STEP)
            if site == "shop.example" and t == now - 3 * 3600:
                found.append(("sig", True, True))            # one secret sent, for sure
            for m, banned, is_canary in found:
                add("mir4ge_detections_total", site=site, mode=mode, mechanism=m, ban_started="yes" if banned else "no")
                if m == "trap":
                    add("mir4ge_events_total", site=site, mode=mode, event="trap" if mode == "enforce" else "dry_trap")
                if banned:
                    add("mir4ge_ban_starts_observed_total", site=site, mode=mode,
                        source="error_log" if m == "notfound" else "access_log")
                if is_canary:
                    add("mir4ge_canary_matches_total", site=site, mode=mode)
                    canary[(("mode", mode), ("site", site))] = t
            for _ in range(refused):
                add("mir4ge_refusals_total", site=site, outcome=OUTCOMES(rng))
        down = 0 < t - (now - 6 * 3600) < 1200                   # twenty minutes without an exporter
        put("up", (), int(not down), t)
        if down:
            continue
        if t == now - 6 * 3600 + 1200 + STEP:
            add("mir4ge_exporter_source_gaps_total", site="blog.example", kind="access", reason="rotated_while_stopped")
        for (name, labels), v in c.items():
            put(name, labels, v, t)
        for lab, v in canary.items():
            put("mir4ge_canary_last_seen_timestamp_seconds", lab, v, t)
        for name in ("mir4ge_exporter_state_enabled", "mir4ge_exporter_state_saved"):
            put(name, (), 1, t)
        for site, (mode, _) in SITES.items():
            put("mir4ge_exporter_site_mode_declared_info", (("mode", mode), ("site", site)), 1, t)
            put("mir4ge_notfound_ban_starts_complete", (("site", site),), 1, t)
            put("mir4ge_exporter_detections_verified", (("site", site),), 1, t)
            for kind in ("access", "error"):
                for name in ("up", "complete"):
                    put(f"mir4ge_exporter_source_{name}", (("kind", kind), ("site", site)), 1, t)
    with open(path, "w") as f:
        for name, series in out.items():
            f.write(f"# TYPE {name.removesuffix('_total')} {'counter' if name.endswith('_total') else 'gauge'}\n")
            for lines in series.values():
                f.writelines(lines)
        f.write("# EOF\n")
    print(f"24 hours of synthetic history, {len(c)} counters")


def logs(directory):
    rng, names = random.Random(), {"trap": "/.env", "ua": "scanner", "sig": "traversal", "notfound": "notfound 50/10s"}
    files = {(s, k): open(os.path.join(directory, f"{s}.{k}"), "a", buffering=1) for s in SITES for k in ("json", "error")}
    last = time.time() - 60
    while True:
        now = time.time()
        for site, (mode, _) in SITES.items():
            found, refused = events(rng, site, now, now - last)
            stamp = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(now))
            err = time.strftime("%Y/%m/%d %H:%M:%S", time.gmtime(now))

            def access(status, event, ban, canary="0", mechanism=""):
                files[(site, "json")].write(json.dumps({
                    "time": stamp, "ip": f"198.51.100.{rng.randrange(1, 255)}", "status": status, "mir4ge": event,
                    "score": "10", "ban": ban, "canary": canary, "mechanism": mechanism, "upstream": int(mode == "dry")}) + "\n")
            for m, banned, is_canary in found:
                ip, ban, can = f"203.0.113.{rng.randrange(1, 255)}", "new" if banned else "none", "1" if is_canary else "0"
                if m == "trap":
                    access(404, "trap" if mode == "enforce" else "dry_trap", ban, can, m)
                elif m != "notfound":
                    access(403 if banned and mode == "enforce" else 200,
                           "ban" if banned and mode == "enforce" else "scored", ban, can, m)
                files[(site, "error")].write(
                    f'{err} [warn] 7#7: *{rng.randrange(1, 99999)} mir4ge: {m} key={ip} score=10/10 '
                    f'banned={"yes" if banned else "no"}{" dry_run=on" if mode == "dry" else ""}'
                    f'{" canary=yes" if is_canary else ""} rule="{names[m]}" uri="/" ua="synthetic"\n')
            for _ in range(refused):
                access(int(OUTCOMES(rng)), "ban", "active")
        last = now
        time.sleep(5)


if __name__ == "__main__":
    {"history": history, "logs": logs}[sys.argv[1]](sys.argv[2])
