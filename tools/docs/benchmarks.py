"""Render the published v0.1.4 measurements. Never run the workload during a site build."""
import csv
import io
import json
import math
from pathlib import Path
from statistics import median
from zipfile import ZipFile, ZipInfo

HERE = Path(__file__).resolve().parent
SITE = HERE.parents[1] / "docs"
DATA = HERE / "bench/v0.1.4"
PROFILES = {"bare": "NGINX alone", "lite": "Traps + UA", "full": "Full preset"}
SERIES = {"pinned": "Pinned CPUs", "default": "Default scheduling"}
WORK = {"proxy": "Reverse proxy", "static": "Static file"}
FIELDS = ("round", "work", "profile", "requests", "seconds", "rps", "cpu_us",
          "p50_ms", "p95_ms", "p99_ms", "backend")
DOWNLOAD = "mir4ge-v0.1.4"


def require(condition, reason):
    if not condition:
        raise SystemExit(f"Benchmark data error: {reason}")


def load(series):
    rows = [json.loads(line) for line in (DATA / f"{series}.ndjson").read_text().splitlines()]
    require(len(rows) == 40, "expected 40 records")
    for row, name in zip(rows[:3], ("exact", "observe", "enforce")):
        deny = name == "enforce"
        require(row == dict(kind="matrix", profile=name, trap404=200, visitors200=1000,
                            new_ip=404, same_ip=403 if deny else 200,
                            upstream_follow=0 if deny else 9800,
                            follow_codes={"403" if deny else "404": 9800}), name)
    demo = rows[-1]
    require(demo["kind"] == "demo" and demo["end"] == "EOF" and demo["backend"] == 1
            and demo["decoy_status"] == demo["visitor_status"] == 200
            and 0 < demo["visitor_ms"] < 1000 and 14.9 <= demo["wait_seconds"] < 32,
            "unexpected tarpit result")
    samples = rows[3:-1]
    for r in samples:
        require(r["kind"] == "perf" and set(r) == set(FIELDS) | {"kind"}
                and r["work"] in WORK and r["profile"] in PROFILES
                and r["requests"] > 0 and math.isclose(r["rps"], r["requests"] / r["seconds"])
                and 0 < r["p50_ms"] <= r["p95_ms"] <= r["p99_ms"] < math.inf
                and 0 < r["cpu_us"] < math.inf
                and r["backend"] == (r["requests"] if r["work"] == "proxy" else 0),
                "invalid performance record")
    return samples, demo


def panel(series, work, samples):
    groups = {}
    for key in PROFILES:
        group = [r for r in samples if r["work"] == work and r["profile"] == key]
        require([r["round"] for r in group] == list(range(1, 7)), "missing or duplicate rounds")
        groups[key] = group
    base = median(r["rps"] for r in groups["bare"])
    rows = []
    for key, label in PROFILES.items():
        def mid(field):
            return median(r[field] for r in groups[key])
        delta = "—" if key == "bare" else f'{100 * (mid("rps") / base - 1):+.2f}%'
        cells = [f'{mid("rps"):,.0f}', delta, f'{mid("cpu_us"):.2f}'] + [
            f'{mid(k):.3f}' for k in ("p50_ms", "p95_ms", "p99_ms")]
        tags = ("Req/s", "Δ req/s", "CPU µs/req", "p50 ms", "p95 ms", "p99 ms")
        values = ''.join(f'<td data-label="{tag}">{v}</td>' for tag, v in zip(tags, cells))
        rows.append(f'<tr><th scope="row">{label}</th>{values}</tr>')
    changes = [100 * (f["rps"] / b["rps"] - 1)
               for f, b in zip(groups["full"], groups["bare"])]
    scale = math.ceil(max(abs(c) for c in changes)) or 1
    bars = []
    for i, change in enumerate(changes, 1):
        height = abs(change) * 49 / scale
        y = 50 - height if change >= 0 else 50
        color = "up" if change >= 0 else "down"
        bars.append(f'<li>R{i}<svg viewBox="0 0 56 100" preserveAspectRatio="none" aria-hidden="true">'
                    f'<rect class="{color}" x="8" y="{y:.2f}" width="40" height="{height:.2f}" rx="2"/>'
                    f'</svg><b>{change:+.2f}%</b></li>')
    total = sum(r["requests"] for group in groups.values() for r in group)
    summary = (f'{100 * (median(r["rps"] for r in groups["full"]) / base - 1):+.2f}%')
    title = f'{WORK[work]} · {SERIES[series]}'
    return f'''<section class="measure" data-work="{work}" data-cpu="{series}">
      <h3>{title}</h3>
      <p class="sample">{total:,} requests · 6 rounds per profile · all HTTP 200</p>
      <table aria-label="{title}"><thead><tr><th scope="col">Profile</th>
      {''.join(f'<th scope="col">{t}</th>' for t in tags)}</tr></thead>
      <tbody>{''.join(rows)}</tbody></table>
      <div class="variation">
        <div><h4>Full preset vs. NGINX alone</h4>
        <strong>{summary}</strong><p>Change in median throughput.<br>Individual rounds ranged from {min(changes):+.2f}% to {max(changes):+.2f}%.</p></div>
        <div><ol aria-label="Throughput change by round">{''.join(bars)}</ol>
        <p>Zero line at center · scale ±{scale}%</p></div>
      </div>
    </section>'''


def bundle(csv_bytes):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as archive:
        for name in ("README.md", "IMAGE", "bench.go", "run.sh", "default.ndjson",
                     "pinned.ndjson", "measurements.csv", "LICENSE"):
            path = HERE.parents[1] / name if name == "LICENSE" else DATA / name
            require(not path.is_symlink(), name)
            info = ZipInfo(f"{DOWNLOAD}/{name}", date_time=(2026, 12, 20, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (0o100755 if name == "run.sh" else 0o100644) << 16
            archive.writestr(info, csv_bytes if name == "measurements.csv" else path.read_bytes())
    return buffer.getvalue()


def generate(header, footer, check):
    text = (HERE / "benchmarks.html").read_text(encoding="utf-8")
    table = io.StringIO()
    writer = csv.writer(table, lineterminator="\n")
    writer.writerow(("series", *FIELDS))
    panels, trials = [], []
    total = 0
    values = {"header": header, "footer": footer}
    for series, name in SERIES.items():
        samples, demo = load(series)
        if series == "pinned":
            for key in ("bare", "full"):
                cpu = median(r["cpu_us"] for r in samples
                             if r["work"] == "proxy" and r["profile"] == key)
                values[key + "_cpu"] = f"{cpu:.2f}"
        for work in WORK:
            panels.append(panel(series, work, samples))
        for r in samples:
            total += r["requests"]
            writer.writerow([series] + [r[k] for k in FIELDS])
        trials.append(f'<tr><th scope="row">{name}</th><td>{demo["wait_seconds"]:.2f} s</td>'
                      f'<td>{demo["visitor_ms"]:.2f} ms</td></tr>')
    values.update(panels="\n".join(panels), trials="".join(trials), total=f"{total:,}")
    for key, value in values.items():
        text = text.replace("{{" + key + "}}", value)
    require("{{" not in text, "unresolved template value")
    csv_bytes = table.getvalue().encode()
    for name, payload in (("benchmarks.html", text.encode()), (DOWNLOAD + ".csv", csv_bytes),
                          (DOWNLOAD + "-benchmark.zip", bundle(csv_bytes))):
        target = SITE / name
        if check:
            require(target.is_file() and target.read_bytes() == payload, f"stale {name}, run make docs")
        else:
            target.write_bytes(payload)
    print(f"Benchmarks verified ({total:,} requests across 72 performance runs)")
