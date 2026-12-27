#!/usr/bin/env python3
"""mir4ge efficacy benchmark, deterministic tier (no browser).

Starts nginx with the module and one server per profile (profiles.json),
a small application behind them that counts its own calls, and plays
every scenario (scenarios.json) against every profile, all sessions at
once, each from an address of its own (X-Forwarded-For from 127.0.0.1,
trusted by the realip module).  After a session it probes the site at
fixed offsets, as the visitor and as a second client on the address.

Standard library only.  Runs in the image of `make test`:

  docker run --rm -v "$PWD/tests/efficacy:/efficacy:ro" -v "$PWD/out:/out" \\
      mir4ge-test python3 -I /efficacy/efficacy.py --out /out

Environment: NGINX_BIN, MIR4GE_MODULE, MIR4GE_ROOT (as for tests/).
Writes OUT/sessions.jsonl, OUT/report.json and OUT/undelivered.jsonl; prints
report.md.  Every request carries nginx's $request_id to the application, so
what the application received is known request by request.  A session whose
requests were lost for reasons other than mir4ge (a full accept queue, a
timeout of a request that was not refused) is marked invalid and the report
"unreliable": its numbers say nothing about mir4ge.  Exit status: 0 measured,
1 sanitizer report, 2 outcomes differ from --expect, 3 unreliable.
Decoy secrets and secret paths are never written: they are replaced with
<canary> and <secret> in every output.
"""
import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import http.client
import http.server
import json
import os
import platform
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
NGINX = os.environ.get("NGINX_BIN", "/opt/nginx/sbin/nginx")
MODULE = os.environ.get("MIR4GE_MODULE", "/opt/nginx/modules/ngx_http_mir4ge_module.so")
ROOT = os.environ.get("MIR4GE_ROOT", os.path.dirname(os.path.dirname(HERE)))
APP_PORT, BASE_PORT = 19099, 19100
SCHEMA = 2
BACKLOG = 4096                 # the first wave opens hundreds of connections at once

BROWSER = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
TOOL = "Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))"


def fetch_md(site, mode, dest, user=False):
    h = {"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode, "Sec-Fetch-Dest": dest}
    if user:
        h["Sec-Fetch-User"] = "?1"
    return h


# what each kind of client sends; a spoofing scanner sends exactly what a
# browser sends for a cross-site image
PRESETS = {
    "nav": fetch_md("none", "navigate", "document", True),
    "nav-xs": fetch_md("cross-site", "navigate", "document", True),
    "img-so": fetch_md("same-origin", "no-cors", "image"),
    "img-ss": fetch_md("same-site", "no-cors", "image"),
    "img-xs": fetch_md("cross-site", "no-cors", "image"),
    "fetch-so": fetch_md("same-origin", "cors", "empty"),
    "spoof-xs": fetch_md("cross-site", "no-cors", "image"),
    "img-bare": {}, "bare": {}, "scanner": {}, "tool-ua": {},
}


# ------------------------------------------------------------ application
class App(http.server.BaseHTTPRequestHandler):
    """200 for pages and images, 404 under /n/ and /img/missing; counts
    every call it receives, by nginx's request id."""
    calls = collections.Counter()
    lock = threading.Lock()
    protocol_version = "HTTP/1.1"
    MISSING = re.compile(r"^/(n/|img/missing)")

    def do_GET(self):
        with App.lock:
            App.calls[self.headers.get("X-Efficacy-Id", "")] += 1
        code = 404 if App.MISSING.match(self.path) else 200
        body = b"<!doctype html><title>ok</title><p>ok" if code == 200 else b"not found"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = BACKLOG


# ------------------------------------------------------------ nginx setup
# {proxy} in profiles.json
PROXY = ("proxy_pass http://efficacy_app; proxy_http_version 1.1; "
         "proxy_set_header Connection \"\"; proxy_set_header X-Efficacy-Id $request_id;")


def install(prefix):
    """mir4ge's conf, rules and decoys under PREFIX/conf/mir4ge, then
    mir4ge-init as on a real server; returns the canary and a secret path."""
    conf = os.path.join(prefix, "conf")
    m = os.path.join(conf, "mir4ge")
    os.makedirs(os.path.join(prefix, "logs"))
    shutil.copytree(os.path.join(ROOT, "conf"), m)
    for d in ("rules", "fake"):
        shutil.copytree(os.path.join(ROOT, d), os.path.join(m, d))
    shutil.copy(os.path.join(ROOT, "examples", "static-site.conf"), os.path.join(m, "static-site.conf"))
    # as set up before 0.2.0: a new installation has no secret traps
    os.makedirs(os.path.join(m, "local"))
    with open(os.path.join(m, "local", "secret-traps.conf"), "w") as f:
        f.write("mir4ge_trap /admin-x7k2p score=1000 name=secret;\n")
    subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init"), m], check=True,
                   stdout=subprocess.DEVNULL)
    env = open(os.path.join(m, "fake", "env.txt")).read()
    canaries = open(os.path.join(m, "local", "canaries.conf")).read()
    canary = next((t for t in re.findall(r"[A-Za-z0-9]{16,}", env) if t in canaries), None)
    secret = open(os.path.join(m, "local", "robots-paths")).readline().strip()
    if not canary or not secret.startswith("/"):
        sys.exit("mir4ge-init gave no canary or secret path")
    www = os.path.join(prefix, "www")
    os.makedirs(os.path.join(www, "img"))
    for name in ("index.html", "page2.html", "page3.html", "404.html"):
        with open(os.path.join(www, name), "w") as f:
            f.write("<!doctype html><title>static</title><p>static\n")
    for s, n in (("a", 10), ("b", 10), ("c", 5)):
        for i in range(n):
            open(os.path.join(www, "img", f"{s}-{i}.jpg"), "wb").write(b"\xff\xd8\xff\xd9")
    return conf, canary, secret


def nginx_conf(conf, prefix, profiles):
    http_lines, servers = [], []
    for i, (name, p) in enumerate(profiles.items()):
        for line in p["http"].replace("{conf}", conf).splitlines():
            if line and line not in http_lines:
                http_lines.append(line)
        port = BASE_PORT + i
        p["port"] = port
        body = p["server"].replace("{conf}", conf)
        if p["site"] == "static":
            loc = (f"root {prefix}/www;\n    index index.html;\n"
                   "    location / { try_files $uri $uri.html $uri/ =404; }")
        else:
            loc = "location / {\n        {proxy}\n    }"
        servers.append((f"  server {{\n    listen 127.0.0.1:{port};\n    server_name victim.test;\n"
                        f"    {body}\n    {loc}\n  }}").replace("{proxy}", PROXY))
    return f"""load_module {MODULE};
daemon off;
master_process on;
worker_processes 2;
error_log logs/error.log info;
pid logs/nginx.pid;
events {{ worker_connections 4096; }}
http {{
  {chr(10).join('  ' + x for x in http_lines).strip()}
  set_real_ip_from 127.0.0.1;
  real_ip_header X-Forwarded-For;
  log_format efficacy escape=json '{{"t":$msec,"rt":$request_time,"ip":"$remote_addr",'
      '"port":$server_port,"m":"$request_method","uri":"$request_uri","st":$status,'
      '"m4":"$mir4ge_status","ban":"$mir4ge_ban_state","score":"$mir4ge_score",'
      '"rule":"$mir4ge_rule","canary":"$mir4ge_canary_hit",'
      '"fs":"$http_sec_fetch_site","id":"$request_id","ua":"$upstream_addr",'
      '"us":"$upstream_status","uc":"$upstream_connect_time","ub":"$upstream_bytes_sent"}}';
  access_log logs/efficacy.jsonl efficacy;
  upstream efficacy_app {{ server 127.0.0.1:{APP_PORT}; keepalive 32; }}
{chr(10).join(servers)}
}}
"""


# ------------------------------------------------------------ client side
def address(k):
    """198.18.0.0/15 is set aside for benchmarks (RFC 2544)."""
    return f"198.{18 + k // 62500}.{k // 250 % 250}.{k % 250 + 1}"


class Client:
    """One user; a connection per request, so a refusal by closing the
    connection costs only that request."""

    def __init__(self, port, ip, timeout):
        self.port, self.ip, self.timeout = port, ip, timeout

    def get(self, path, preset):
        h = {"Host": "victim.test", "X-Forwarded-For": self.ip,
             "User-Agent": TOOL if preset == "tool-ua" else BROWSER, "Accept": "*/*"}
        h.update(PRESETS[preset])
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            c.request("GET", path, headers=h)
            r = c.getresponse()
            r.read()
            return r.status
        except (socket.timeout, TimeoutError):
            return "timeout"
        except (ConnectionError, http.client.HTTPException, OSError):
            return "closed"
        finally:
            c.close()


def expand(path, i, ctx):
    path = path.replace("{i}", str(i))
    for k in range(3):
        path = path.replace(f"@trap{k}", ctx["traps"][k])
    return (path.replace("@decoy", "/.env").replace("@secret", ctx["secret"])
            .replace("@canary", "/api/session?token=" + ctx["canary"]))


def wordlist(n, traps_at, traps):
    out = []
    for i in range(n):
        if i in traps_at:
            out.append(traps[traps_at.index(i) % len(traps)])
        else:
            out.append(f"/n/word-{i}")
    return out


def seeded(scenarios):
    """A scenario with "seeds": N stands for N of them, each with a path list
    of its own: the spread between them is part of the result."""
    out = []
    for sc in scenarios:
        for seed in range(1, sc.get("seeds", 0) + 1):
            out.append(dict(sc, id=f"{sc['id']}-{seed:02d}", family=sc["id"], seed=seed))
        if not sc.get("seeds"):
            out.append(sc)
    return out


def random_wordlist(n, every, seed, traps):
    rng = random.Random(seed)
    return [rng.choice(traps) if rng.random() < 1 / every else f"/n/word-{seed}-{i}" for i in range(n)]


def run_user(client, steps, ctx, log):
    for st in steps:
        if "random_wordlist" in st:
            w = st["random_wordlist"]
            paths = random_wordlist(w["n"], w["trap_every"], ctx["seed"], ctx["traps"])
        elif "wordlist" in st:
            paths = wordlist(st["wordlist"]["n"], st["wordlist"]["traps_at"], ctx["traps"])
        else:
            paths = [expand(st["path"], i, ctx) for i in range(st.get("repeat", 1))]
        par, gap = st.get("parallel", 1), st.get("gap_ms", 0) / 1000
        patience, pace, began = st.get("give_up_after"), st.get("pace_ms", 0) / 1000, time.monotonic()
        for k in range(0, len(paths), par):
            batch = paths[k:k + par]
            if par == 1:
                log.append(client.get(batch[0], st["req"]))
            else:
                with concurrent.futures.ThreadPoolExecutor(par) as ex:
                    log.extend(ex.map(lambda p: client.get(p, st["req"]), batch))
            if patience and len(log) >= patience and all(
                    x in ("timeout", "closed") for x in log[-patience:]):
                break                    # no answer that many times in a row
            if gap:
                time.sleep(gap)
            if pace:                     # request k starts at k * pace, however long answers take
                time.sleep(max(0, began + (k + par) * pace - time.monotonic()))


def run_session(k, prof_name, prof, sc, ctx, offsets, timeout):
    ip = address(k)
    t0 = time.time()
    users = []
    for u in sc["users"]:
        users += [u["steps"]] * u.get("copies", 1)
    logs = [[] for _ in users]
    with concurrent.futures.ThreadPoolExecutor(len(users)) as ex:
        list(ex.map(lambda j: run_user(Client(prof["port"], ip, timeout), users[j], ctx, logs[j]),
                    range(len(users))))
    t_end = time.time()
    probes = []
    for off in offsets:
        wait = t_end + off - time.time()
        if wait > 0:
            time.sleep(wait)
        c = Client(prof["port"], ip, timeout)
        probes.append(dict(o=off, visitor=c.get(f"/?probe=visitor&o={off}", "nav"),
                           second=c.get(f"/?probe=second&o={off}", "nav")))
    return dict(k=k, ip=ip, profile=prof_name, scenario=sc["id"], label=sc["label"],
                cls=sc["class"], t0=t0, t_end=t_end, client=[x for lg in logs for x in lg],
                probes=probes)


def ok(st):
    return isinstance(st, int) and st < 400


# ------------------------------------------------------------ analysis
def analyse(sess, rows, errors, calls, dry):
    """What one session measured, and why it may be worth nothing.

    nginx fills $upstream_addr as soon as it tries to connect, so it cannot
    say that the application ran: application_calls come from the
    application, request by request.
    """
    start = lambda r: r["t"] - r["rt"]
    main = sorted((r for r in rows if "probe=" not in r["uri"]), key=start)
    probes = {(q.group(1), int(q.group(2))): r for r in rows
              for q in [re.search(r"probe=(\w+)&o=(\d+)", r["uri"])] if q}
    refused = [r for r in main if r["m4"] == "ban"]      # dry runs log dry_ban
    notfound = any("notfound" in e and "banned=yes" in e for e in errors)
    first = refused[0] if refused else None
    tried = [r for r in main if r["ua"]]
    got = [r for r in main if calls.get(r["id"])]
    lost = [r for r in tried if not calls.get(r["id"])]
    failed = [r for r in main if r["m4"] != "ban" and (r["st"] in (499, 502, 503, 504))]
    again = sum(calls[r["id"]] - 1 for r in got)
    sent = len(sess["client"])

    invalid = []
    if len(main) != sent:
        invalid.append(f"{sent} requests sent, {len(main)} logged by nginx")
    if lost:
        invalid.append(f"{len(lost)} requests nginx tried to pass on never reached the application")
    if failed:
        invalid.append(f"{len(failed)} requests failed (499, 502-504) that mir4ge had not refused")
    if again:
        invalid.append(f"{again} requests reached the application more than once")
    for pr in sess["probes"]:
        for who in ("visitor", "second"):
            r = probes.get((who, pr["o"]))
            if r is None or ok(pr[who]) == (r["m4"] == "ban"):
                invalid.append(f"probe {who}@{pr['o']}s: client saw {pr[who]}, "
                               f"nginx logged {r and r['m4']}")
    return dict(
        sent=sent, requests=len(main),
        client={str(k): v for k, v in sorted(collections.Counter(map(str, sess["client"])).items())},
        application_calls=len(got),
        upstream_attempts=len(tried),
        answered_by_nginx=sum(1 for r in main if not r["ua"] and r["m4"] != "ban"),
        refused=len(refused),
        refused_but_reached_application=sum(1 for r in refused if calls.get(r["id"])),
        detected=notfound or any(r["ban"] == "new" for r in rows),
        detected_how=sorted({("dry:" if dry else "") + (r["rule"].split(":")[0] or "?")
                             for r in rows if r["ban"] == "new"} | ({"notfound"} if notfound else set())),
        first_refusal_s=round(start(first) - start(main[0]), 3) if first else None,
        application_calls_before_first_refusal=sum(
            1 for r in got if first is None or start(r) < start(first)),
        blocked_visitor={str(p["o"]): not ok(p["visitor"]) for p in sess["probes"]},
        blocked_second={str(p["o"]): not ok(p["second"]) for p in sess["probes"]},
        bans=sum(1 for r in rows if r["ban"] == "new")
        + sum(1 for e in errors if "notfound" in e and "banned=yes" in e),
        invalid=invalid), lost


COUNTS = ("sent", "requests", "application_calls", "upstream_attempts", "answered_by_nginx",
          "refused", "refused_but_reached_application", "application_calls_before_first_refusal", "bans")


def summarise(results, offsets):
    """{profile: {label: totals}} of {profile: {scenario: result}}."""
    out = {}
    for prof, scen in sorted(results.items()):
        for r in scen.values():
            s = out.setdefault(prof, {}).setdefault(r["label"], dict(
                sessions=0, detected=0, **{c: 0 for c in COUNTS},
                blocked_visitor={str(o): 0 for o in offsets},
                blocked_second={str(o): 0 for o in offsets}))
            s["sessions"] += 1
            s["detected"] += r["detected"]
            for c in COUNTS:
                s[c] += r[c]
            for who in ("blocked_visitor", "blocked_second"):
                for o in s[who]:
                    s[who][o] += r[who][o]
    return out


def access_back(blocked):
    """When the address could use the site again, as far as the probes tell."""
    off = sorted(map(int, blocked))
    shut = [o for o in off if blocked[str(o)]]
    if not shut:
        return "never lost"
    later = [o for o in off if o > shut[-1]]
    return f"{shut[-1]}-{later[0]} s" if later else f"after {shut[-1]} s"


def markdown(report):
    v = report["versions"]
    L = ["# mir4ge efficacy, deterministic tier\n",
         f"{v['nginx']}; module {v['module_sha256'][:12]}; label {report['label'] or '-'}; "
         f"set {report['plan']['set']}; {report['sessions']} sessions, {report['requests']} requests, "
         f"{report['probe_requests']} probe requests; offsets {report['plan']['offsets']} s\n",
         f"Measurement: **{report['status']}**\n"]
    if report["warnings"]:
        L.append("\n".join("- " + w for w in report["warnings"]) + "\n")
    L += ["| profile | scenario | label | detected | requests | reached the application | refused | "
          "first refusal | access back after |", "|---|---|---|---|---|---|---|---|---|"]
    for prof, scen in report["results"].items():
        for sid, r in scen.items():
            how = ("yes (" + ", ".join(r["detected_how"]) + ")") if r["detected"] else "no"
            L.append(f"| {prof} | {sid} | {r['label']} | {how.replace('|', '/')} | {r['requests']} | "
                     f"{r['application_calls']} | {r['refused']} | "
                     f"{'-' if r['first_refusal_s'] is None else str(r['first_refusal_s']) + ' s'} | "
                     f"{access_back(r['blocked_second'])}{' INVALID' if r['invalid'] else ''} |")
    families = collections.defaultdict(list)
    for prof, scen in report["results"].items():
        for r in scen.values():
            if r.get("family"):
                families[(prof, r["family"])].append(r)
    if families:
        L += ["", "| profile | scenario | path lists | requests each | bans | reached the application: "
              "min / median / max |", "|---|---|---|---|---|---|"]
        for (prof, fam), rs in families.items():
            say = lambda k: "{} / {:g} / {}".format(*(f([r[k] for r in rs]) for f in (min, statistics.median, max)))
            L.append(f"| {prof} | {fam} | {len(rs)} | {rs[0]['requests']} | {say('bans')} | {say('application_calls')} |")
    return "\n".join(L) + "\n"


def outcome(r):
    """What has to come out the same on any machine.  The application's calls
    are part of it unless timing decides them: requests sent at the same time,
    or a ban by the 404 counter."""
    o = dict(detected=r["detected"], blocked=[o for o, b in r["blocked_second"].items() if b])
    if not r["concurrent"] and "notfound" not in r["detected_how"]:
        o["application_calls"] = r["application_calls"]
    return o


def differences(expected, results):
    """Pairs whose outcome is not the expected one: [(pair, expected, got)]."""
    out = []
    for prof in sorted(set(expected) | set(results)):
        for sid in sorted(set(expected.get(prof, {})) | set(results.get(prof, {}))):
            want, r = expected.get(prof, {}).get(sid), results.get(prof, {}).get(sid)
            got = r and outcome(r)
            if want != got:
                out.append((f"{prof}/{sid}", want, got))
    return out


def tcp_drops():
    """The kernel's counters of connections refused by a full accept queue."""
    try:
        names, values = [x.split()[1:] for x in open("/proc/net/netstat") if x.startswith("TcpExt:")][:2]
        d = dict(zip(names, map(int, values)))
        return {k: d[k] for k in ("ListenOverflows", "ListenDrops")}
    except (OSError, ValueError, KeyError):
        return {}


def sha256(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True)
    ap.add_argument("--set", default="full", help="a set of scenarios.json: light (for CI) or full")
    ap.add_argument("--profiles", nargs="*", help="only these profiles of the set")
    ap.add_argument("--scenarios", nargs="*", help="only these scenarios of the set")
    ap.add_argument("--offsets", help="seconds after a session to probe, comma separated "
                                      "(default: those of the set)")
    ap.add_argument("--expect", help="a file of expected outcomes: any difference is exit status 2")
    ap.add_argument("--list", action="store_true", help="print the pairs that would run, and exit")
    ap.add_argument("--write-expect", help="write this run's outcomes as such a file")
    ap.add_argument("--timeout", type=float, default=1.0,
                    help="client timeout per request (a tarpit holds banned requests)")
    ap.add_argument("--parallel", type=int, default=48, help="sessions at a time")
    ap.add_argument("--label", default="", help="free text for the report, e.g. a git describe")
    a = ap.parse_args()
    all_profiles = json.load(open(os.path.join(HERE, "profiles.json")))["profiles"]
    definitions = json.load(open(os.path.join(HERE, "scenarios.json")))
    all_scen, chosen = seeded(definitions["scenarios"]), definitions["sets"].get(a.set)
    if chosen is None:
        ap.error(f"no set {a.set!r}: {', '.join(definitions['sets'])}")
    offsets = [int(x) for x in a.offsets.split(",")] if a.offsets else chosen["offsets"]
    skip = set(chosen.get("except", []))

    def pick(asked, known):              # known: {name: the seeded scenario it comes from, or itself}
        unknown = set(asked or ()) - set(known) - set(known.values())
        if unknown:
            ap.error(f"unknown: {', '.join(sorted(unknown))}")
        return [n for n, f in known.items() if ({n, f} & set(asked) if asked else not {n, f} & skip)]
    want_p = pick(a.profiles or chosen.get("profiles"), {p: p for p in all_profiles})
    want_s = pick(a.scenarios or chosen.get("scenarios"), {x["id"]: x.get("family", x["id"]) for x in all_scen})
    if offsets != sorted(set(offsets)) or not offsets:
        ap.error("--offsets must grow")
    profiles = {k: v for k, v in all_profiles.items() if k in want_p}
    scen = [s for s in all_scen if s["id"] in want_s]
    if a.list:
        for pn, p in profiles.items():
            for sc in scen:
                if not sc.get("needs") or p.get(sc["needs"]):
                    print(pn, sc["id"])
        return 0
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(os.path.join(a.out, "report.json")):
        ap.error(f"{a.out} holds a report already: raw results are never overwritten")

    prefix = tempfile.mkdtemp(prefix="mir4ge-efficacy-")
    os.chmod(prefix, 0o755)                  # nginx workers read www/
    proc = app = None
    drops = tcp_drops()
    try:
        conf, canary, secret = install(prefix)
        with open(os.path.join(conf, "nginx.conf"), "w") as f:
            f.write(nginx_conf(conf, prefix, profiles))
        app = Server(("127.0.0.1", APP_PORT), App)
        threading.Thread(target=app.serve_forever, daemon=True).start()
        t = subprocess.run([NGINX, "-t", "-p", prefix, "-c", "conf/nginx.conf"],
                           capture_output=True, text=True)
        if t.returncode:
            sys.exit(t.stderr)
        proc = subprocess.Popen([NGINX, "-p", prefix, "-c", "conf/nginx.conf"])
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", BASE_PORT), 0.2).close()
                break
            except OSError:
                time.sleep(0.05)

        jobs, k = [], 0
        for pn, p in profiles.items():
            for sc in scen:
                ctx = dict(traps=p["traps"], canary=canary, secret=secret, seed=sc.get("seed", 0))
                if sc.get("needs") and not p.get(sc["needs"]):
                    continue
                jobs.append((k, pn, p, sc, ctx))
                k += 1
        with concurrent.futures.ThreadPoolExecutor(a.parallel) as ex:
            sessions = list(ex.map(lambda j: run_session(*j, offsets, a.timeout), jobs))

        # banned requests held by a tarpit are logged when nginx lets go
        logf = os.path.join(prefix, "logs", "efficacy.jsonl")
        last, quiet, deadline = -1, 0, time.time() + 45
        while time.time() < deadline and quiet < 3:
            n = os.path.getsize(logf)
            quiet = quiet + 1 if n == last else 0
            last = n
            time.sleep(1)
        rows = collections.defaultdict(list)
        for line in open(logf):
            r = json.loads(line)
            rows[(r["port"], r["ip"])].append(r)
        errors = collections.defaultdict(list)
        for line in open(os.path.join(prefix, "logs", "error.log"), errors="replace"):
            m = re.search(r"mir4ge: \w+ key=(\S+) ", line)
            if m:
                errors[m.group(1)].append(line[line.find("mir4ge:"):].strip())
        warnings = []
        if any("AddressSanitizer" in x or "runtime error" in x
               for x in open(os.path.join(prefix, "logs", "error.log"), errors="replace")):
            warnings.append("sanitizer report in error.log")
        results, undelivered = {}, []
        # requests in flight when a ban starts: how many depends on scheduling
        at_once = {x["id"]: any(u.get("copies", 1) > 1 or st.get("parallel", 1) > 1
                                   for u in x["users"] for st in u["steps"]) or len(x["users"]) > 1
                      for x in scen}
        family = {x["id"]: x.get("family", "") for x in scen}
        for sess in sessions:
            p = profiles[sess["profile"]]
            r, lost = analyse(sess, rows[(p["port"], sess["ip"])], errors[sess["ip"]],
                              App.calls, p.get("dry", False))
            sess["result"] = dict(r, label=sess["label"], cls=sess["cls"], family=family[sess["scenario"]],
                                  concurrent=at_once[sess["scenario"]])
            results.setdefault(sess["profile"], {})[sess["scenario"]] = sess["result"]
            undelivered += [dict(profile=sess["profile"], scenario=sess["scenario"], **x) for x in lost]
            warnings += [f"{sess['profile']}/{sess['scenario']}: {why}" for why in r["invalid"]]
        logged = {r["id"] for rs in rows.values() for r in rs}
        strays = sum(1 for i in App.calls if i not in logged)
        if strays:
            warnings.append(f"the application received {strays} requests nginx did not log")
        after = tcp_drops()
        drops = {k: after[k] - drops[k] for k in after if k in drops}
        if any(drops.values()):
            warnings.append(f"connections lost to a full accept queue: {drops}")
        nv = subprocess.run([NGINX, "-v"], capture_output=True, text=True).stderr.strip()
        report = dict(
            schema=SCHEMA, tier="deterministic", label=a.label, run_id=uuid.uuid4().hex,
            date=datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            status="unreliable" if warnings else "measured",
            versions=dict(nginx=nv, module_sha256=sha256(MODULE),
                          rules_sha256=hashlib.sha256(b"".join(
                              open(os.path.join(ROOT, "rules", f), "rb").read()
                              for f in sorted(os.listdir(os.path.join(ROOT, "rules"))))).hexdigest(),
                          harness_sha256=sha256(os.path.abspath(__file__)),
                          scenarios_sha256=sha256(os.path.join(HERE, "scenarios.json")),
                          profiles_sha256=sha256(os.path.join(HERE, "profiles.json"))),
            plan=dict(set=a.set, profiles=list(profiles), scenarios=[x["id"] for x in scen],
                      pairs=[[j[1], j[3]["id"]] for j in jobs], offsets=offsets,
                      timeout=a.timeout, parallel=a.parallel),
            environment=dict(python=platform.python_version(), machine=platform.machine(),
                             cpus=os.cpu_count(), backlog=BACKLOG, tcp_drops=drops),
            sessions=len(sessions), requests=sum(x["result"]["requests"] for x in sessions),
            probe_requests=2 * len(offsets) * len(sessions), warnings=warnings,
            summary=summarise(results, offsets), results=results)
        hide = lambda s: s.replace(canary, "<canary>").replace(secret, "<secret>")
        with open(os.path.join(a.out, "sessions.jsonl"), "w") as f:
            for r in sessions:
                f.write(hide(json.dumps(r)) + "\n")
        with open(os.path.join(a.out, "undelivered.jsonl"), "w") as f:
            for r in undelivered:
                f.write(hide(json.dumps(r)) + "\n")
        with open(os.path.join(a.out, "report.json"), "w") as f:
            f.write(hide(json.dumps(report, indent=1)) + "\n")
        md = hide(markdown(report))
        with open(os.path.join(a.out, "report.md"), "w") as f:
            f.write(md)
        sys.stdout.write(md)
        if any("sanitizer" in w for w in warnings):
            return 1
        if warnings:
            return 3
        if a.write_expect:
            with open(a.write_expect, "w") as f:
                f.write("{\n" + ",\n".join(f' "{p}": {{\n' + ",\n".join(
                    f'  "{s}": {json.dumps(outcome(r))}' for s, r in x.items()) + "\n }"
                    for p, x in results.items()) + "\n}\n")
        if a.expect:
            bad = differences(json.load(open(a.expect)), results)
            for pair, want, got in bad:
                print(f"UNEXPECTED {pair}: expected {want}, got {got}")
            print(f"{len(bad)} outcome(s) differ from {os.path.basename(a.expect)}")
            return 2 if bad else 0
        return 0
    finally:
        if proc:
            proc.send_signal(signal.SIGQUIT)
            try:
                proc.wait(timeout=40)
            except subprocess.TimeoutExpired:
                proc.kill()
        if app:
            app.shutdown()
        shutil.rmtree(prefix, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
