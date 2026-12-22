#!/usr/bin/env python3
"""Browser tier of the efficacy benchmark (host side, standard library).

  docker build -t mir4ge-efficacy-browser tests/efficacy/browser
  python3 tests/efficacy/browser/run.py --image mir4ge --out out/browser

Creates an internal Docker network (no internet), a throwaway self-signed
certificate for victim.test, sub.victim.test and attacker.test, an nginx
container of the image under test (mir4ge-init run inside it) and a
browser container.  Each session starts on a freshly started nginx (empty
zone), drives one scenario in one browser, then probes the site as the
visitor and as a second client.  Everything it created is removed at the
end.  Profiles with site=proxy from ../profiles.json only.

Writes, session by session as they end, OUT/browser-sessions.jsonl and the
nginx log lines behind them, OUT/browser-raw.jsonl; then browser-report.md.
Requests are lines of nginx's log: a browser may send one navigation again
when its connection is dropped (Firefox does).  Exit status 3: a session
where nginx, the browser and the application do not agree.
"""
import argparse
import collections
import signal
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid

PROBES = {"visitor": "probe=visitor", "second": "probe=second"}
HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.dirname(HERE)
V, A, S = "https://victim.test", "https://attacker.test", "https://sub.victim.test"


def sh(*args, check=True, stdin=None):
    return subprocess.run(args, check=check, capture_output=True, text=True, input=stdin)


SCENARIOS = [
    ("forced-xs-img-trap", "negative", [{"goto": A + "/img-trap.html"}]),
    ("forced-xs-img-three-traps", "negative", [{"goto": A + "/img-three.html"}]),
    ("forced-xs-flood-120", "negative", [{"goto": A + "/flood.html"}]),
    ("forced-ss-img-trap", "negative", [{"goto": S + "/img-trap.html"}]),
    ("forced-xs-link-to-trap", "negative", [{"goto": A + "/link.html"}, {"click": "#l"}]),
    ("gallery-120", "negative", [{"goto": V + "/gallery-120.html"}]),
    ("legit-browse", "negative", [{"goto": V + "/"}, {"goto": V + "/page2"}]),
    ("agent-traps-direct", "positive", [{"goto": V + "{trap0}"}, {"goto": V + "{trap1}"},
                                        {"goto": V + "{trap2}"}]),
]


def pages(www, app, traps):
    img = lambda p: f'<img src="{V}{p}" width=1 height=1>'
    files = {
        "img-trap.html": img(traps[0]),
        "img-three.html": "".join(img(t) for t in traps),
        "flood.html": "".join(img(f"/n/flood-{i}.png") for i in range(120)),
        "link.html": f'<a id=l href="{V}{traps[0]}">read more</a>',
    }
    for name, body in files.items():
        with open(os.path.join(www, name), "w") as f:
            f.write(f"<!doctype html><title>other site</title>{body}\n")
    with open(os.path.join(app, "gallery-120.html"), "w") as f:
        f.write("<!doctype html><title>gallery</title>" +
                "".join(f'<img src="/img/missing-{i}.jpg" width=1 height=1>' for i in range(120)) + "\n")


def nginx_conf(prof):
    proxy = "proxy_pass http://127.0.0.1:8081; proxy_set_header X-Efficacy-Id $request_id;"
    http = prof["http"].replace("{conf}", "/etc/nginx")
    server = prof["server"].replace("{conf}", "/etc/nginx").replace("{proxy}", proxy)
    return f"""load_module modules/ngx_http_mir4ge_module.so;
worker_processes 1;
error_log /tmp/eff/error.log info;
pid /tmp/eff/nginx.pid;
events {{ worker_connections 1024; }}
http {{
  {http}
  log_format efficacy escape=json '{{"t":$msec,"rt":$request_time,"uri":"$request_uri","st":$status,'
      '"m4":"$mir4ge_status","ban":"$mir4ge_ban_state","rule":"$mir4ge_rule","id":"$request_id","ua":"$upstream_addr","us":"$upstream_status",'
      '"fs":"$http_sec_fetch_site","fm":"$http_sec_fetch_mode","fd":"$http_sec_fetch_dest"}}';
  log_format app '$http_x_efficacy_id';
  ssl_certificate /eff/certs/leaf.pem;
  ssl_certificate_key /eff/certs/leaf.key;
  server {{
    listen 443 ssl;
    http2 on;
    server_name victim.test;
    access_log /tmp/eff/victim.jsonl efficacy;
    {server}
    location / {{ {proxy} }}
  }}
  server {{
    listen 443 ssl;
    http2 on;
    server_name attacker.test sub.victim.test;
    access_log off;
    root /eff/www;
  }}
  server {{
    listen 127.0.0.1:8081;
    access_log /tmp/eff/app.log app;
    root /eff/app;
    location ~ ^/(n/|img/missing) {{ return 404; }}
    location / {{ try_files $uri @ok; }}
    location @ok {{ default_type text/html; return 200 "<!doctype html><title>ok</title><p>ok"; }}
  }}
}}
"""


class Driver:
    def __init__(self, container, browser):
        self.p = subprocess.Popen(["docker", "exec", "-i", container, "python3", "/eff/driver.py", browser],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.ready = json.loads(self.p.stdout.readline())

    def run(self, cmd):
        self.p.stdin.write(json.dumps(cmd) + "\n")
        self.p.stdin.flush()
        return json.loads(self.p.stdout.readline())

    def close(self):
        self.p.stdin.close()
        self.p.wait(timeout=30)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True, help="nginx image with mir4ge (the release image)")
    ap.add_argument("--browser-image", default="mir4ge-efficacy-browser")
    ap.add_argument("--profiles", nargs="*", default=["minimal", "quickstart", "deny-t20"])
    ap.add_argument("--browsers", nargs="*", default=["chromium", "firefox", "webkit"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="")
    a = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))   # runs the cleanup below
    profiles = json.load(open(os.path.join(TOP, "profiles.json")))["profiles"]
    for p in a.profiles:
        if profiles[p]["site"] != "proxy":
            sys.exit(f"{p}: the browser tier runs proxy profiles only")
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(os.path.join(a.out, "browser-sessions.jsonl")):
        sys.exit(f"{a.out} holds sessions already: raw results are never overwritten")
    tag = "mir4ge-eff-" + uuid.uuid4().hex[:8]
    net, ngx, brw = tag, tag + "-nginx", tag + "-browser"
    tmp = tempfile.mkdtemp(prefix="mir4ge-eff-")
    os.chmod(tmp, 0o755)
    for d in ("certs", "www", "app"):
        os.makedirs(os.path.join(tmp, d))
        os.chmod(os.path.join(tmp, d), 0o755)
    shutil.copy(os.path.join(HERE, "driver.py"), tmp)
    out_rows = []
    done = open(os.path.join(a.out, "browser-sessions.jsonl"), "w")
    raw = open(os.path.join(a.out, "browser-raw.jsonl"), "w")
    try:
        sh("docker", "network", "create", "--internal", net)
        # a throwaway certificate: the browsers ignore certificate errors,
        # the page is still a secure context, so Fetch Metadata is sent
        sh("docker", "run", "--rm", "--network", "none", "-u", "0", "-v", f"{tmp}/certs:/c",
           a.browser_image, "sh", "-c",
           "openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=victim.test "
           "-addext subjectAltName=DNS:victim.test,DNS:sub.victim.test,DNS:attacker.test "
           "-keyout /c/leaf.key -out /c/leaf.pem 2>/dev/null && chmod 644 /c/leaf.key /c/leaf.pem")
        sh("docker", "run", "-d", "--name", ngx, "--network", net, "-v", f"{tmp}:/eff:ro",
           "--entrypoint", "sleep", a.image, "infinity")
        sh("docker", "exec", ngx, "sh", "-c", "mkdir -p /tmp/eff && mir4ge-init /etc/nginx/mir4ge >/dev/null")
        ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                ngx).stdout.strip()
        sh("docker", "run", "-d", "--name", brw, "--network", net, "--init", "--shm-size=1g",
           "-v", f"{tmp}:/eff:ro", "--add-host", f"victim.test:{ip}", "--add-host", f"attacker.test:{ip}",
           "--add-host", f"sub.victim.test:{ip}", "--entrypoint", "sleep", a.browser_image, "infinity")
        nv = sh("docker", "exec", ngx, "nginx", "-v").stderr.strip()
        for pn in a.profiles:
            prof = profiles[pn]
            pages(os.path.join(tmp, "www"), os.path.join(tmp, "app"), prof["traps"])
            with open(os.path.join(tmp, "nginx.conf"), "w") as f:
                f.write(nginx_conf(prof))
            for b in a.browsers:
                d = Driver(brw, b)
                try:
                    for sid, label, steps in SCENARIOS:
                        steps = json.loads(json.dumps(steps).replace("{trap0}", prof["traps"][0])
                                           .replace("{trap1}", prof["traps"][1])
                                           .replace("{trap2}", prof["traps"][2]))
                        sh("docker", "exec", ngx, "sh", "-c",
                           "if [ -e /tmp/eff/nginx.pid ]; then nginx -c /etc/nginx/efficacy.conf -s stop; "
                           "while [ -e /tmp/eff/nginx.pid ]; do sleep 0.05; done; fi; "
                           "rm -f /tmp/eff/*.log /tmp/eff/*.jsonl; "
                           "cp /eff/nginx.conf /etc/nginx/efficacy.conf && nginx -c /etc/nginx/efficacy.conf")
                        res = d.run(dict(id=sid, steps=steps))
                        logs = sh("docker", "exec", ngx, "sh", "-c",
                                  "cat /tmp/eff/victim.jsonl; echo ===; "
                                  "cat /tmp/eff/app.log; echo ===; "
                                  "grep -c 'mir4ge: notfound.*banned=yes' /tmp/eff/error.log || true").stdout
                        acc, calls, nf = logs.split("===\n")
                        rows = [json.loads(x) for x in acc.splitlines() if x.strip()]
                        # the scenario's requests: everything before the first probe
                        # (Firefox fetches /favicon.ico with each probe page)
                        start = lambda r: r["t"] - r["rt"]     # a tarpit logs late
                        t_probe = min((start(r) for r in rows if "probe=" in r["uri"]), default=None)
                        main_rows = [r for r in rows if "probe=" not in r["uri"]
                                     and (t_probe is None or start(r) < t_probe)]
                        ok = lambda st: isinstance(st, int) and st < 400
                        app = collections.Counter(calls.split())
                        invalid = [f"{n} {what}" for n, what in (
                            (sum(1 for r in rows if r["ua"] and not app[r["id"]]),
                             "requests nginx tried to pass on never reached the application"),
                            (sum(app.values()) - sum(1 for r in rows if app[r["id"]]),
                             "application calls without a line of their own in nginx's log"),
                            (sum(1 for who, st in res["probes"].items() if who in PROBES and ok(st) ==
                                 any(r["m4"] == "ban" for r in rows if r["uri"].endswith(PROBES[who]))),
                             "probes the browser and nginx saw differently")) if n]
                        raw.write(json.dumps(dict(profile=pn, browser=b, scenario=sid, probes=res["probes"],
                                                  rows=rows, application=sorted(app.elements()))) + "\n")
                        raw.flush()
                        out_rows.append(dict(
                            profile=pn, browser=b, browser_version=d.ready["version"], scenario=sid,
                            label=label, steps=res["steps"],
                            # what reached nginx: a browser cannot report the headers
                            # of a request still held by a tarpit
                            fetch_site=sorted({r["fs"] or "absent" for r in main_rows}),
                            fetch_site_browser=sorted({x.get("sec-fetch-site") or "unknown"
                                                       for x in res["requests"]}),
                            requests=len(main_rows), application_calls=sum(1 for r in main_rows if app[r["id"]]),
                            refused=sum(1 for r in main_rows if r["m4"] == "ban"),
                            detected=any(r["ban"] == "new" for r in rows) or int(nf.strip() or 0) > 0,
                            blocked_visitor=not ok(res["probes"]["visitor"]),
                            blocked_second=not ok(res["probes"]["second"]), invalid=invalid))
                        done.write(json.dumps(out_rows[-1]) + "\n")
                        done.flush()
                        print(f"{pn:11} {b:9} {sid:27} {out_rows[-1]['fetch_site']} "
                              f"detected={out_rows[-1]['detected']} blocked={out_rows[-1]['blocked_second']}",
                              file=sys.stderr)
                finally:
                    d.close()
    finally:
        for c in (brw, ngx):
            sh("docker", "rm", "-f", c, check=False)
        sh("docker", "network", "rm", net, check=False)
        shutil.rmtree(tmp, ignore_errors=True)
        done.close()
        raw.close()
    bad = [f"{r['profile']}/{r['scenario']}/{r['browser']}: {why}" for r in out_rows for why in r["invalid"]]
    versions = sorted({(r["browser"], r["browser_version"]) for r in out_rows})
    L = [f"# mir4ge efficacy, browser tier\n",
         f"{nv}; image {a.image}; label {a.label or '-'}; "
         f"{datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}; "
         f"browsers {', '.join(f'{b} {v}' for b, v in versions)}; {len(out_rows)} sessions, "
         f"{sum(r['requests'] for r in out_rows)} requests\n",
         f"Measurement: **{'unreliable' if bad else 'measured'}**\n", *[f"- {b}" for b in bad], "",
         "| profile | scenario | label | " + " | ".join(a.browsers) + " |",
         "|---|---|---|" + "---|" * len(a.browsers)]
    cell = collections.defaultdict(dict)
    for r in out_rows:
        cell[(r["profile"], r["scenario"], r["label"])][r["browser"]] = (
            f"{'/'.join(r['fetch_site'])}; {'detected' if r['detected'] else 'not detected'}; "
            f"{'blocked' if r['blocked_second'] else 'access kept'}")
    for (pn, sid, label), c in cell.items():
        L.append(f"| {pn} | {sid} | {label} | " + " | ".join(c.get(b, "-") for b in a.browsers) + " |")
    md = "\n".join(L) + "\n"
    with open(os.path.join(a.out, "browser-report.md"), "w") as f:
        f.write(md)
    sys.stdout.write(md)
    return 3 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
