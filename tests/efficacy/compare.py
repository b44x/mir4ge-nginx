#!/usr/bin/env python3
"""Compare two efficacy reports (report.json of efficacy.py).

  python3 compare.py BASE/report.json NEW/report.json [--repeat BASE2/report.json]

Nothing is compared before every report has passed two gates; each verdict
has an exit status of its own:

  0  no regression
  1  regression: at least one change marked "worse"
  2  usage
  3  not comparable: the reports are sound but measured different things
     (profiles, scenarios, pairs, offsets, harness, nginx, timeouts, ...)
  4  unreliable: a report is damaged, incomplete or says itself that its
     measurement failed; a missing number is never read as zero

Pairs (profile x scenario) are compared one by one, so that a loss in one
scenario cannot hide behind a gain in another.  Detection and access are
compared exactly.  Request counts move a little between two runs of one build
(the 404 counter depends on milliseconds): a change within --noise (default 5
requests or 5 %, whichever is larger) is not reported.  With --repeat, a
second run of the base build, it must also exceed twice the difference
between the base's two runs.  In scenarios that send requests at the same
time, how many were in flight when a ban started is scheduling, not mir4ge:
their request counts are reported as "changed" and never decide the verdict;
detection, access and refused requests reaching the application do.
The same goes for a session the base build banned more than once: where in
its path list a scanner is when a ban ends is a matter of milliseconds.  There
the application calls before the first refusal decide instead: no ban had
ended yet.  With a single ban the totals repeat, and decide.
"""
import argparse
import json
import sys

OK, REGRESSION, NOT_COMPARABLE, UNRELIABLE = 0, 1, 3, 4
SCHEMA = 2
FLAGS = ("detected", "blocked_visitor", "blocked_second")
COUNTS = ("sent", "requests", "application_calls", "upstream_attempts", "answered_by_nginx",
          "refused", "refused_but_reached_application", "application_calls_before_first_refusal", "bans")
COMPARED = ("application_calls", "refused", "refused_but_reached_application")
BEFORE = "application_calls_before_first_refusal"
LABELS = ("positive", "negative", "boundary")
# what has to be equal for two runs to have measured the same thing
SAME = (("tier",), ("versions", "harness_sha256"), ("versions", "scenarios_sha256"),
        ("versions", "profiles_sha256"), ("versions", "nginx"), ("plan", "offsets"),
        ("plan", "timeout"), ("plan", "parallel"), ("environment", "backlog"))
BUILD = (("versions", "module_sha256"), ("versions", "rules_sha256"))
# what may differ, and is worth knowing
NOTED = (("environment", "machine"), ("environment", "cpus"), ("environment", "python"))


class Stop(Exception):
    def __init__(self, status, reasons):
        self.status, self.reasons = status, reasons


def at(report, path):
    for k in path:
        report = report[k]
    return report


def is_count(v):
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def problems(r):
    """Everything that keeps one report from being trusted."""
    if not isinstance(r, dict) or "schema" not in r:
        return ["not an efficacy report"]
    if r["schema"] != SCHEMA:
        return [f"schema {r['schema']!r}, not {SCHEMA}: made by another version of the "
                "benchmark, which did not record what this check needs; run it again"]
    out = []
    try:
        for path in SAME + BUILD + NOTED + (("run_id",), ("label",)):
            at(r, path)
        plan, results, offsets = r["plan"], r["results"], [str(o) for o in r["plan"]["offsets"]]
        pairs = [tuple(p) for p in plan["pairs"]]
        done = [(p, s) for p, scen in results.items() for s in scen]
        if not pairs or len(set(pairs)) != len(pairs):
            out.append("the plan has no pairs, or the same pair twice")
        if {p for p, _ in pairs} - set(plan["profiles"]) or {s for _, s in pairs} - set(plan["scenarios"]):
            out.append("the plan has pairs of profiles or scenarios it does not list")
        for what, some in (("planned but not measured", set(pairs) - set(done)),
                           ("measured but not planned", set(done) - set(pairs))):
            if some:
                out.append(f"{len(some)} pair(s) {what}: {listed(some)}")
        if r["sessions"] != len(done):
            out.append(f"{r['sessions']} sessions reported, {len(done)} present")
        for (p, s) in done:
            x, bad = results[p][s], []
            if x["label"] not in LABELS:
                bad.append("label")
            bad += [c for c in COUNTS if not is_count(x[c])]
            bad += [k for k in ("detected", "concurrent") if not isinstance(x[k], bool)]
            for who in FLAGS[1:]:
                if sorted(x[who]) != sorted(offsets) or not all(isinstance(v, bool) for v in x[who].values()):
                    bad.append(who)
            if bad:
                out.append(f"{p}/{s}: missing or damaged: {', '.join(bad)}")
                continue
            if x["invalid"]:
                out.append(f"{p}/{s}: {'; '.join(x['invalid'])}")
            if x["requests"] != x["sent"] or x["application_calls"] > x["upstream_attempts"] \
                    or x["upstream_attempts"] > x["requests"]:
                out.append(f"{p}/{s}: counts contradict each other")
        if not out and r["requests"] != sum(x["requests"] for sc in results.values() for x in sc.values()):
            out.append("the total of requests is not the sum of the sessions")
        if not out and totals(results) != {(p, lab): (t["sessions"], t["detected"], t["application_calls"])
                                           for p, labs in r["summary"].items() for lab, t in labs.items()}:
            out.append("the summary is not the sum of the sessions")
        if r["status"] != "measured" or r["warnings"]:
            out += [w for w in r["warnings"] if not any(w.startswith(f"{p}/{s}: ") for p, s in done)]
            if not out:
                out.append(f"status {r['status']!r}")
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        out.append(f"damaged: {type(e).__name__} {e}")
    return out


def totals(results):
    out = {}
    for p, scen in results.items():
        for x in scen.values():
            n, d, a = out.get((p, x["label"]), (0, 0, 0))
            out[(p, x["label"])] = (n + 1, d + x["detected"], a + x["application_calls"])
    return out


def listed(pairs, most=6):
    names = sorted("/".join(p) for p in pairs)
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def different(a, b, same=SAME):
    """Why the measurements of two sound reports do not compare."""
    out = [f"{'.'.join(k)}: {short(at(a, k))} / {short(at(b, k))}" for k in same if at(a, k) != at(b, k)]
    pa, pb = ({tuple(p) for p in r["plan"]["pairs"]} for r in (a, b))
    if pa - pb:
        out.append(f"{len(pa - pb)} pair(s) only in the first: {listed(pa - pb)}")
    if pb - pa:
        out.append(f"{len(pb - pa)} pair(s) only in the second: {listed(pb - pa)}")
    if a["run_id"] == b["run_id"]:
        out.append("the same run given twice")
    return out


def short(v):
    return v[:12] if isinstance(v, str) and len(v) == 64 else v


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            r = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        raise Stop(UNRELIABLE, [f"{path}: cannot be read: {e}"])
    bad = problems(r)
    if bad:
        raise Stop(UNRELIABLE, [f"{path}: {b}" for b in bad])
    return r


def worse(label, metric, a, b, timing_sensitive=False):
    """True for worse, None for a change that is neither."""
    if metric == "refused_but_reached_application":
        return b > a
    if timing_sensitive and metric in COMPARED:
        return None
    if label == "positive":
        if metric == "refused":
            return None                    # follows from the others
        return b > a if metric in ("application_calls", BEFORE) else a > b
    if label == "negative" and metric not in ("application_calls", BEFORE):
        return b > a
    return None


def outlives_a_ban(base):
    """Of the base only: a new build that bans again too soon is no excuse."""
    return base["bans"] > 1


def compare(A, B, R, noise):
    rows = []
    for prof, scen in A["results"].items():
        for sid, a in scen.items():
            b, r = B["results"][prof][sid], R and R["results"][prof][sid]
            flat = lambda x: {"detected": x["detected"], **{
                f"{who} at {o} s": x[who][o] for who in FLAGS[1:] for o in x[who]}}
            fa, fb = flat(a), flat(b)
            for k in fa:
                if fa[k] != fb[k]:
                    rows.append((prof, sid, a["label"], k, fa[k], fb[k], worse(a["label"], k, fa[k], fb[k])))
            timing_sensitive = outlives_a_ban(a) or a["concurrent"]
            for k in COMPARED + ((BEFORE,) if outlives_a_ban(a) else ()):
                d, spread = abs(a[k] - b[k]), abs(a[k] - r[k]) if r else 0
                limit = 0 if k == "refused_but_reached_application" else \
                    max(noise[0], noise[1] * max(a[k], b[k]), 2 * spread)
                if d > limit:
                    rows.append((prof, sid, a["label"], k, a[k], b[k],
                                 worse(a["label"], k, a[k], b[k], timing_sensitive)))
    return rows


def describe(name, r):
    v = r["versions"]
    return (f"{name}: {r['label'] or '-'} ({v['nginx']}, module {short(v['module_sha256'])}, rules "
            f"{short(v['rules_sha256'])}), set {r['plan']['set']}, {r['sessions']} sessions, {r['date']}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("base")
    ap.add_argument("new")
    ap.add_argument("--noise", default="5,0.05", help="requests,fraction")
    ap.add_argument("--repeat", help="report.json of a second run of the base build")
    a = ap.parse_args(argv)
    try:
        n, f = a.noise.split(",")
        noise = (int(n), float(f))
        if noise[0] < 0 or not 0 <= noise[1] < 1:
            raise ValueError
    except ValueError:
        ap.error("--noise is requests,fraction, e.g. 5,0.05")
    try:
        reports, bad = [], []
        for path in [a.base, a.new] + ([a.repeat] if a.repeat is not None else []):
            try:
                reports.append(load(path))
            except Stop as e:
                bad += e.reasons
        if bad:
            raise Stop(UNRELIABLE, bad)
        A, B, R = reports + [None] * (3 - len(reports))
        why = [f"base and new: {x}" for x in different(A, B)]
        if R:
            why += [f"base and --repeat: {x}" for x in different(A, R, SAME + BUILD)]
            if R["run_id"] == B["run_id"]:
                why.append("--repeat is the new run")
        if why:
            raise Stop(NOT_COMPARABLE, why)
    except Stop as e:
        name = {NOT_COMPARABLE: "NOT COMPARABLE", UNRELIABLE: "UNRELIABLE"}[e.status]
        print("\n".join("- " + r for r in e.reasons))
        print(f"\nVERDICT: {name}: nothing was compared")
        return e.status

    print(describe("base", A), describe("new ", B), *([describe("repeat", R)] if R else []), sep="\n")
    for k in NOTED:
        if at(A, k) != at(B, k):
            print(f"note: {'.'.join(k)} differs: {at(A, k)} / {at(B, k)}")
    n = sum(outlives_a_ban(x) for group in A["results"].values() for x in group.values())
    if n:
        print(f"note: {n} session(s) were banned more than once: their request counts are "
              "descriptive, those before the first refusal decide; compare medians and ranges")
    rows = compare(A, B, R, noise)
    if rows:
        print("\n| profile | scenario | label | metric | base | new | |\n|---|---|---|---|---|---|---|")
        for prof, sid, label, k, va, vb, w in rows:
            say = lambda v: {True: "yes", False: "no"}[v] if isinstance(v, bool) else v
            print(f"| {prof} | {sid} | {label} | {k} | {say(va)} | {say(vb)} | "
                  f"{'worse' if w else 'changed' if w is None else 'better'} |")
    n = sum(1 for r in rows if r[-1])
    print(f"\nVERDICT: {'REGRESSION' if n else 'OK'}: {len(A['plan']['pairs'])} pairs compared, "
          f"{len(rows)} change(s), {n} worse")
    return REGRESSION if n else OK


if __name__ == "__main__":
    sys.exit(main())
