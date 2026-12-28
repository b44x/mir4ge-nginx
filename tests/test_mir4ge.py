#!/usr/bin/env python3
"""mir4ge end-to-end tests.

Starts a real nginx (built with AddressSanitizer/UBSan in the Docker "test"
target) with tests/nginx.conf and talks HTTP to it.  Clients are simulated
with X-Forwarded-For, trusted from 127.0.0.1 by the realip module.

Environment:
  NGINX_BIN       nginx binary
  MIR4GE_MODULE   path of ngx_http_mir4ge_module.so
  MIR4GE_ROOT     repository root (with rules/, fake/, tests/)
"""

import contextlib
import fcntl
import functools
import glob
import http.client
import ipaddress
import json
import itertools
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

import h2.config
import h2.connection
import h2.errors
import h2.events
import h2.exceptions

NGINX = os.environ.get("NGINX_BIN", "/opt/nginx/sbin/nginx")
MODULE = os.environ.get("MIR4GE_MODULE",
                        "/opt/nginx/modules/ngx_http_mir4ge_module.so")
ROOT = os.environ.get("MIR4GE_ROOT",
                      os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MAIN, DRY, SHORT, REWRITE, TINY, RULES, BEHAVE, PACKS, ERRPAGE, APP = \
    range(18080, 18090)
STATIC = 18091                  # 18090: the Reload test starts its own
PORTS = (MAIN, DRY, SHORT, REWRITE, TINY, RULES, BEHAVE, PACKS, ERRPAGE, APP,
         STATIC)

CLOSED = "closed"          # the server dropped the connection (444)
RESET = "reset"            # the server reset the HTTP/2 stream

PREFIX = None
PROC = None

_ips = itertools.count(1)
_ips_lock = threading.Lock()
_sent = {}                  # client address -> requests sent
_answered = {}              # client address -> answers read by request()


class Logged:
    """Counts the lines of access.log for each client, reading on from where
    it stopped."""

    def __init__(self):
        self.lock = threading.Lock()
        self.pos = 0
        self.lines = {}

    def count(self, ip):
        with self.lock:
            with open(os.path.join(PREFIX, "logs", "access.log"), "rb") as f:
                f.seek(self.pos)
                new = f.read()
            new = new[:new.rfind(b"\n") + 1]
            self.pos += len(new)
            for line in new.splitlines():
                who = line.split(b" ", 1)[0].decode("latin-1")
                self.lines[who] = self.lines.get(who, 0) + 1
            return self.lines.get(ip, 0)

    def wait(self, ip, timeout=5):
        """nginx logs a request after it sent the answer.  A client that goes
        on at once can meet the other worker, and be logged there first."""
        deadline = time.time() + timeout
        while self.count(ip) < _answered.get(ip, 0) and time.time() < deadline:
            time.sleep(0.001)


_logged = Logged()


def fresh_ip():
    """A client address no other test has used."""
    with _ips_lock:
        n = next(_ips)
    return "10.%d.%d.%d" % ((n >> 16) & 255, (n >> 8) & 255, n & 255)


def request(port, path, ip, method="GET", ua="Mozilla/5.0 (mir4ge-test)",
            body=None, conn=None, headers=None):
    """Returns (status, headers, body); status is CLOSED on a dropped
    connection."""
    own = conn is None
    if own:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = dict(headers or {}, **{"X-Forwarded-For": ip})
    if own and port in PORTS:
        _logged.wait(ip)
    with _ips_lock:
        _sent[ip] = _sent.get(ip, 0) + 1
    if ua is not None:
        headers["User-Agent"] = ua
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    except (http.client.RemoteDisconnected, http.client.BadStatusLine,
            ConnectionResetError, BrokenPipeError):
        if not own:
            conn.close()
        return CLOSED, {}, b""
    finally:
        if own:
            conn.close()
        if port in PORTS:
            with _ips_lock:
                _answered[ip] = _answered.get(ip, 0) + 1


def _nginx_version():
    out = subprocess.run([NGINX, "-v"], capture_output=True, text=True).stderr
    return tuple(map(int, re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", out).groups()))


# "http2 on", and HTTP/1.1 and HTTP/2 on one cleartext port, came with 1.25.1:
# with an older nginx the suite speaks HTTP/1.1 and skips what needs HTTP/2
HTTP2 = _nginx_version() >= (1, 25, 1)


def for_this_nginx(conf):
    return conf if HTTP2 else re.sub(r"\n *http2 on;", "", conf)


class H2:
    """HTTP/2 with prior knowledge over cleartext, on python3-h2, with the
    control the tests need: several streams on one connection, resets from
    either side, and when and how each stream ended.

    A finished stream is (status, headers, body), or (RESET, {"error":
    code}, b"") when the server reset it, or (CLOSED, {}, b"") when the
    connection went away.  After a GOAWAY the server may still end the
    streams it had begun, but python3-h2 reads no frame past it: the next
    one ends the pending streams as reset."""

    def __init__(self, port, timeout=10, strict=True):
        if not HTTP2:
            raise unittest.SkipTest("nginx before 1.25.1: no HTTP/2 here")
        self.sock = socket.create_connection(("127.0.0.1", port), timeout)
        cfg = h2.config.H2Configuration(
            client_side=True, header_encoding="utf-8",
            validate_outbound_headers=strict,
            normalize_outbound_headers=strict)
        self.conn = h2.connection.H2Connection(cfg)
        self.conn.initiate_connection()
        self.streams = {}
        self.goaway = None          # error code of a GOAWAY, if any
        self.closed = False
        self.flush()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.sock.close()

    def flush(self):
        data = self.conn.data_to_send()
        if data:
            self.sock.sendall(data)

    def send(self, path, ip, method="GET", ua="Mozilla/5.0 (mir4ge-test)",
             headers=(), body=None):
        sid = self.conn.get_next_available_stream_id()
        hdrs = [(":method", method), (":scheme", "http"),
                (":authority", "localhost"), (":path", path),
                ("x-forwarded-for", ip)]
        if ua is not None:
            hdrs.append(("user-agent", ua))
        hdrs += list(headers)
        with _ips_lock:
            _sent[ip] = _sent.get(ip, 0) + 1
        self.streams[sid] = {"status": None, "headers": {}, "body": b"",
                             "error": None, "done": None}
        self.conn.send_headers(sid, hdrs, end_stream=body is None)
        if body is not None:
            self.conn.send_data(sid, body, end_stream=True)
        self.flush()
        return sid

    def reset(self, sid):
        self.conn.reset_stream(sid, h2.errors.ErrorCodes.CANCEL)
        self.flush()
        self.streams[sid].update(error="client reset", done=time.monotonic())

    def done(self, sid):
        return self.streams[sid]["done"] is not None

    def wait(self, sids, timeout=10):
        deadline = time.monotonic() + timeout
        while not all(self.done(sid) for sid in sids):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("HTTP/2 streams %s did not end" % sids)
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(65536)
            except (ConnectionResetError, BrokenPipeError):
                data = b""
            if not data:
                self.closed = True
                for st in self.streams.values():
                    if st["done"] is None:
                        st.update(error=CLOSED, done=time.monotonic())
                break
            try:
                events = self.conn.receive_data(data)
            except h2.exceptions.ProtocolError:
                if self.goaway is None:
                    raise
                for st in self.streams.values():
                    if st["done"] is None:
                        st.update(error="after goaway", done=time.monotonic())
                break
            for ev in events:
                self.event(ev)
            self.flush()
        return [self.result(sid) for sid in sids]

    def event(self, ev):
        st = self.streams.get(getattr(ev, "stream_id", None))
        now = time.monotonic()
        if isinstance(ev, h2.events.ConnectionTerminated):
            self.goaway = ev.error_code
        elif st is None:
            return
        elif isinstance(ev, h2.events.ResponseReceived):
            st["headers"] = dict(ev.headers)
            st["status"] = int(st["headers"].pop(":status"))
        elif isinstance(ev, h2.events.DataReceived):
            st["body"] += ev.data
            self.conn.acknowledge_received_data(ev.flow_controlled_length,
                                                ev.stream_id)
        elif isinstance(ev, h2.events.StreamEnded):
            st["done"] = now
        elif isinstance(ev, h2.events.StreamReset):
            st.update(error=ev.error_code, done=now)

    def result(self, sid):
        st = self.streams[sid]
        if st["error"] == CLOSED:
            return CLOSED, {}, b""
        if st["error"] is not None:
            return RESET, {"error": st["error"]}, b""
        return st["status"], st["headers"], st["body"]

    def get(self, path, ip, **kw):
        return self.wait([self.send(path, ip, **kw)])[0]


def read(name):
    with open(os.path.join(PREFIX, "logs", name), "rb") as f:
        return f.read().decode("latin-1")


def log_lines(name, ip, timeout=5):
    """Lines of log NAME for client IP.  nginx writes them after it sent
    the answer, so the client can be faster: wait for one line per request
    sent."""
    deadline = time.time() + timeout
    while True:
        lines = [line for line in read(name).splitlines()
                 if line.startswith(ip + " ")]
        if len(lines) >= _sent.get(ip, 0) or time.time() > deadline:
            return lines
        time.sleep(0.02)


def access_lines(ip):
    return log_lines("access.log", ip)


def state_of(line):
    """status, $mir4ge_status, score, ban state, canary hit and rule of a
    line of state.log"""
    return line.split('" ', 1)[1].split()


def wait_error_log(pattern, timeout=5):
    """Events counted in the log phase come after the answer too."""
    deadline = time.time() + timeout
    while not re.search(pattern, read("error.log")):
        if time.time() > deadline:
            return False
        time.sleep(0.02)
    return True


# UBSan reports in nginx's own code that are there without mir4ge as well.
# Each is one place and one message, so that nothing else hides behind them.
NGINX_REPORTS = [
    # memcpy(dst, NULL, 0): an empty -g at startup, and proxy_pass after a rewrite
    r"src/(core/ngx_string|http/modules/ngx_http_proxy_module)\.c:\d+:\d+: runtime "
    r"error: null pointer passed as argument 2, which is declared to never be null$",
]
# nginx before 1.25: the first byte of an IPv4-mapped address, in ngx_cidr_match(),
# for every caller.  With its stack only: the function has to be the one.
CIDR_SHIFT = (r"src/core/ngx_inet\.c:\d+:\d+: runtime error: left shift of \d+ by "
              r"24 places cannot be represented in type 'int'\n    #0 \S+ in ngx_cidr_match ")


def log_problems(logs, old_nginx=not HTTP2):
    """Sanitizer reports, crashes, alerts and emergencies in nginx logs.
    A UBSan report counts when mir4ge is in its first line or its stack.
    nginx 1.31 prints no stack: then every report counts that is not known
    to be nginx's own."""
    problems = [bad for bad in ("AddressSanitizer", "exited on signal",
                                "[alert]", "[emerg]") if bad in logs]
    for report in re.split(r"(?m)^(?=\S+: runtime error: )", logs)[1:]:
        # the log goes on right after it, and its lines name mir4ge too
        first, *rest = report.split("\n")
        stack = list(itertools.takewhile(lambda ln: ln.startswith("    #"), rest))
        report = "\n".join([first, *stack])
        if "mir4ge" in first:
            problems.append(report)
        elif old_nginx and re.match(CIDR_SHIFT, report):
            continue
        elif stack:
            if "mir4ge" in report:
                problems.append(report)
        elif not any(re.match(known, first) for known in NGINX_REPORTS):
            problems.append(report)
    return problems

def slurp(path):
    with open(path) as f:
        return f.read()


def fake(name):
    with open(os.path.join(ROOT, "fake", name), "rb") as f:
        return f.read()


def make_prefix():
    prefix = tempfile.mkdtemp(prefix="mir4ge-")
    os.chmod(prefix, 0o755)      # workers run as an unprivileged user
    for d in ("conf", "logs", "html/off", "html/deny", "html/ssi"):
        os.makedirs(os.path.join(prefix, d))

    shutil.copytree(os.path.join(ROOT, "fake"),
                    os.path.join(prefix, "conf/mir4ge/fake"))
    shutil.copytree(os.path.join(ROOT, "rules"),
                    os.path.join(prefix, "conf/mir4ge/rules"))
    for name in os.listdir(os.path.join(ROOT, "conf")):
        shutil.copy(os.path.join(ROOT, "conf", name),
                    os.path.join(prefix, "conf/mir4ge", name))
    shutil.copy(os.path.join(ROOT, "examples", "static-site.conf"),
                os.path.join(prefix, "conf/mir4ge", "static-site.conf"))
    open(os.path.join(prefix, "conf/mir4ge/fake/empty.txt"), "wb").close()

    for path, text in (("html/index.html", "ok\n"),
                       ("html/404.html", "custom 404\n"),
                       ("html/off/index.html", "off\n"),
                       ("html/deny/index.html", "deny\n"),
                       ("html/plainfile", "a real file\n"),
                       ("html/403.html", "custom 403\n"),
                       ("html/403ssi.html",
                        'before<!--# include virtual="/app/ssi" -->after\n'),
                       ("html/ssi/page.html",
                        'before<!--# include virtual="/app/ssi-page" -->'
                        'after\n')):
        with open(os.path.join(prefix, path), "w") as f:
            f.write(text)

    with open(os.path.join(ROOT, "tests", "nginx.conf")) as f:
        conf = f.read()
    with open(os.path.join(prefix, "conf", "nginx.conf"), "w") as f:
        f.write("load_module %s;\n\n%s" % (MODULE, for_this_nginx(conf)))

    return prefix


def before_0_2_0(d):
    """makes D (a mir4ge directory) one that mir4ge-init sees as set up before
    0.2.0, with secret traps: it goes on writing them there"""
    os.makedirs(os.path.join(d, "local"), exist_ok=True)
    with open(os.path.join(d, "local/secret-traps.conf"), "w") as f:
        f.write("mir4ge_trap /admin-x7k2p score=1000 name=secret;\n")


def wait_ports(timeout=30):
    deadline = time.time() + timeout
    for port in PORTS:
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                if time.time() > deadline or PROC.poll() is not None:
                    raise RuntimeError("nginx did not start:\n"
                                       + read("error.log"))
                time.sleep(0.1)


def setUpModule():
    global PREFIX, PROC
    PREFIX = make_prefix()
    with open(os.path.join(PREFIX, "logs", "stderr.log"), "wb") as stderr:
        PROC = subprocess.Popen([NGINX, "-p", PREFIX, "-c", "conf/nginx.conf"],
                                stdout=stderr, stderr=stderr)
    wait_ports()


def stop_nginx():
    if PROC and PROC.poll() is None:
        PROC.send_signal(signal.SIGQUIT)
        try:
            PROC.wait(15)
        except subprocess.TimeoutExpired:
            PROC.kill()
            PROC.wait()


def tearDownModule():
    stop_nginx()
    if os.environ.get("MIR4GE_KEEP"):
        print("\nnginx prefix kept in", PREFIX, file=sys.stderr)
    else:
        shutil.rmtree(PREFIX, ignore_errors=True)


class Traps(unittest.TestCase):

    def test_clean_client_passes(self):
        ip = fresh_ip()
        status, _, body = request(MAIN, "/", ip)
        self.assertEqual((status, body), (200, b"ok\n"))
        self.assertIn('"GET / HTTP/1.1" 200 pass 0', access_lines(ip)[-1])

    def test_fake_env_then_banned(self):
        ip = fresh_ip()
        status, headers, body = request(MAIN, "/.env", ip)
        self.assertEqual(status, 200)
        self.assertEqual(body, fake("env.txt"))

        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)
        self.assertEqual(request(MAIN, "/index.html", ip)[0], CLOSED)

        log = access_lines(ip)
        self.assertIn("200 trap 10", log[0])
        self.assertIn("444 ban 10", log[1])

    def test_ban_is_per_client(self):
        bad, good = fresh_ip(), fresh_ip()
        request(MAIN, "/.env", bad)
        self.assertEqual(request(MAIN, "/", bad)[0], CLOSED)
        self.assertEqual(request(MAIN, "/", good)[0], 200)

    def test_git_config_decoy_then_dump_blocked(self):
        ip = fresh_ip()
        status, headers, body = request(MAIN, "/.git/config", ip)
        self.assertEqual((status, body), (200, fake("git-config.txt")))
        self.assertEqual(headers["content-type"], "text/x-git")
        self.assertEqual(request(MAIN, "/.git/HEAD", ip)[0], CLOSED)

    def test_trap_without_decoy_is_404_and_error_page_keeps_status(self):
        ip = fresh_ip()
        status, _, body = request(MAIN, "/.git/HEAD", ip)
        # error_page 404 runs as an internal redirect: it must not be
        # judged again, and $mir4ge_status must survive it
        self.assertEqual((status, body), (404, b"custom 404\n"))
        self.assertIn("404 trap 10", access_lines(ip)[0])
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_scores_add_up(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/low", ip)[0], 404)       # 4
        self.assertEqual(request(MAIN, "/", ip)[0], 200)
        self.assertEqual(request(MAIN, "/low", ip)[0], 404)       # 8
        self.assertEqual(request(MAIN, "/", ip)[0], 200)
        self.assertEqual(request(MAIN, "/low", ip)[0], 404)       # 12: ban
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)
        scores = [line.split()[-1] for line in access_lines(ip)]
        self.assertEqual(scores, ["4", "4", "8", "8", "12", "12"])

    def test_regex_trap(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/index.php.BAK", ip)[0], 404)
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_normalized_uri_cannot_dodge_trap(self):
        # nginx resolves these to "/.env": a real file would be served too
        for path in ("/%2eenv", "//.env", "/foo/../.env", "/./.env",
                     "/.env?x=1", "/%2Eenv"):
            with self.subTest(path=path):
                ip = fresh_ip()
                status, _, body = request(MAIN, path, ip)
                self.assertEqual((status, body), (200, fake("env.txt")))
                self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_site_answer_wins_on_its_error_page(self):
        # "location ~ /\. { return 404; }": mir4ge judges such a request on
        # its way to the error page.  The answer must be the site's 404
        # page, as for any other missing path: neither a decoy with a 404
        # status nor nginx's bare 404 page.  The trap still bans, and a
        # banned client is dropped there too, logged as such.
        missing = request(MAIN, "/no-such-file", fresh_ip())
        self.assertEqual(missing[::2], (404, b"custom 404\n"))
        for path in ("/.hidden/decoy", "/.hidden/plain"):
            with self.subTest(path=path):
                ip = fresh_ip()
                self.assertEqual(request(MAIN, path, ip)[::2], missing[::2])
                self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)
                self.assertEqual(request(MAIN, path, ip)[0], CLOSED)
                self.assertIn('"GET %s HTTP/1.1" 444 ban' % path,
                              access_lines(ip)[-1])

    def test_decoy_only_for_its_exact_path(self):
        # a real server answers 404 to these: so must the decoy, or one
        # request would expose the honeypot; the client is banned anyway
        for path in ("/.ENV", "/.env.local", "/.env/", "/.envx"):
            with self.subTest(path=path):
                ip = fresh_ip()
                status, _, body = request(MAIN, path, ip)
                self.assertEqual((status, body), (404, b"custom 404\n"))
                self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_decoy_looks_like_a_real_file(self):
        _, real, _ = request(MAIN, "/plainfile", fresh_ip())
        status, decoy, _ = request(MAIN, "/.env", fresh_ip())
        self.assertEqual(status, 200)
        self.assertEqual(sorted(decoy), sorted(real))
        self.assertEqual(decoy["content-type"], real["content-type"])
        self.assertEqual(decoy["accept-ranges"], "bytes")
        mtime = os.stat(os.path.join(PREFIX, "conf/mir4ge/fake/env.txt"))
        self.assertEqual(decoy["etag"], '"%x-%x"' % (int(mtime.st_mtime),
                                                     len(fake("env.txt"))))
        self.assertEqual(decoy["last-modified"],
                         time.strftime("%a, %d %b %Y %H:%M:%S GMT",
                                       time.gmtime(mtime.st_mtime)))

    def test_decoy_ranges_and_conditional_requests(self):
        conn = http.client.HTTPConnection("127.0.0.1", MAIN, timeout=10)
        conn.request("GET", "/.env", headers={"X-Forwarded-For": fresh_ip(),
                                              "Range": "bytes=0-9"})
        resp = conn.getresponse()
        self.assertEqual((resp.status, resp.read()),
                         (206, fake("env.txt")[:10]))
        etag = resp.getheader("ETag")
        conn.close()

        conn = http.client.HTTPConnection("127.0.0.1", MAIN, timeout=10)
        conn.request("GET", "/.env", headers={"X-Forwarded-For": fresh_ip(),
                                              "If-None-Match": etag})
        self.assertEqual(conn.getresponse().status, 304)
        conn.close()

    def test_no_false_positives(self):
        for path in ("/environment", "/.github/x", "/docs/.env",
                     "/git/config", "/lowx", "/index.html"):
            with self.subTest(path=path):
                ip = fresh_ip()
                self.assertIn(request(MAIN, path, ip)[0], (200, 404))
                self.assertEqual(request(MAIN, "/", ip)[0], 200)

    def test_head_gets_decoy_headers_only(self):
        ip = fresh_ip()
        status, headers, body = request(MAIN, "/.env", ip, method="HEAD")
        self.assertEqual(status, 200)
        self.assertEqual(int(headers["content-length"]), len(fake("env.txt")))
        self.assertEqual(body, b"")

    def test_post_to_decoy_is_405_like_a_static_file(self):
        for path in ("/.env", "/plainfile"):
            with self.subTest(path=path):
                status, _, _ = request(MAIN, path, fresh_ip(), method="POST",
                                       body=b"a=1" * 1000)
                self.assertEqual(status, 405)

    def test_post_to_trap_is_404(self):
        ip = fresh_ip()
        status, _, _ = request(MAIN, "/.git/HEAD", ip, method="POST",
                               body=b"a=1" * 1000)
        self.assertEqual(status, 404)
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_stealth_trap_answers_like_any_other_path(self):
        other = request(MAIN, "/stealth/nothing-here", fresh_ip())
        ip = fresh_ip()
        trap = request(MAIN, "/stealth/secret/x", ip)
        self.assertEqual(trap[0::2], other[0::2])
        self.assertEqual(sorted(trap[1]), sorted(other[1]))
        self.assertIn("404 trap 10", access_lines(ip)[0])
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_empty_decoy(self):
        ip = fresh_ip()
        status, headers, body = request(MAIN, "/empty", ip)
        self.assertEqual((status, body), (200, b""))
        self.assertEqual(headers["content-length"], "0")


class UserAgents(unittest.TestCase):

    def test_scanner_ua_banned_at_once(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/", ip, ua="Mozilla/5.0 sqlmap/1.8")[0],
                         CLOSED)
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_low_score_ua_only_scored(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/", ip, ua="LowUA/1.0")[0], 200)
        self.assertIn("200 scored 4", access_lines(ip)[-1])

    def test_ua_needs_word_boundary(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/", ip, ua="Mozilla/5.0 sqlmapper")[0],
                         200)

    def test_missing_ua(self):
        ip = fresh_ip()
        self.assertEqual(request(MAIN, "/", ip, ua=None)[0], 200)


class Addresses(unittest.TestCase):

    def test_allowlist_is_never_trapped(self):
        ip = "198.51.100.7"
        status, _, body = request(MAIN, "/.env", ip)
        self.assertEqual((status, body), (404, b"custom 404\n"))
        self.assertEqual(request(MAIN, "/", ip)[0], 200)
        self.assertIn("404 allow", access_lines(ip)[0])

    def test_ipv6_clients_are_grouped_by_64(self):
        self.assertEqual(request(MAIN, "/.git/HEAD", "2001:db8:1::1")[0], 404)
        self.assertEqual(request(MAIN, "/", "2001:db8:1::ffff")[0], CLOSED)
        self.assertEqual(request(MAIN, "/", "2001:db8:1:0:a:b:c:d")[0], CLOSED)
        self.assertEqual(request(MAIN, "/", "2001:db8:2::1")[0], 200)
        log = read("error.log")
        self.assertIn("key=2001:db8:1::/64", log)

    def test_ipv4_mapped_ipv6_is_the_ipv4_client(self):
        self.assertEqual(request(MAIN, "/.git/HEAD", "::ffff:203.0.113.200")[0],
                         404)
        self.assertEqual(request(MAIN, "/", "203.0.113.200")[0], CLOSED)


class Locations(unittest.TestCase):

    def ban(self):
        ip = fresh_ip()
        request(MAIN, "/.git/HEAD", ip)
        return ip

    def test_action_deny(self):
        ip = self.ban()
        self.assertEqual(request(MAIN, "/deny/", ip)[0], 403)

    def test_off(self):
        ip = self.ban()
        status, _, body = request(MAIN, "/off/", ip)
        self.assertEqual((status, body), (200, b"off\n"))

    def test_rewrite_does_not_let_banned_clients_through(self):
        good = fresh_ip()
        self.assertEqual(request(MAIN, "/app/index.html", good)[:3:2],
                         (200, b"ok\n"))
        self.assertEqual(request(MAIN, "/old/index.html", good)[:3:2],
                         (200, b"ok\n"))
        ip = self.ban()
        self.assertEqual(request(MAIN, "/app/index.html", ip)[0], CLOSED)
        self.assertEqual(request(MAIN, "/old/index.html", ip)[0], CLOSED)

    def test_rewritten_request_is_judged_once(self):
        ip = fresh_ip()
        request(MAIN, "/old/index.html", ip, ua="LowUA")
        self.assertIn("200 scored 4", access_lines(ip)[-1])
        request(MAIN, "/old/index.html", ip, ua="LowUA")
        self.assertIn("200 scored 8", access_lines(ip)[-1])


class DryRun(unittest.TestCase):

    def test_dry_run_only_logs(self):
        ip = fresh_ip()
        self.assertEqual(request(DRY, "/.env", ip)[0], 404)
        self.assertEqual(request(DRY, "/", ip)[0], 200)
        log = access_lines(ip)
        self.assertIn("404 dry_trap 10", log[0])
        self.assertIn("200 dry_ban 10", log[1])
        self.assertRegex(read("error.log"),
                         r"mir4ge: trap key=%s score=10/10 banned=yes "
                         r"dry_run=on" % re.escape(ip))

    def test_dry_run_ua(self):
        ip = fresh_ip()
        self.assertEqual(request(DRY, "/", ip, ua="sqlmap/1.8")[0], 200)
        self.assertIn("200 dry_ban 10", access_lines(ip)[0])

    def test_bans_stay_in_their_mode(self):
        for ip in (fresh_ip(), "2001:db8:deca::1"):
            with self.subTest(ip=ip):
                request(DRY, "/.env", ip)
                self.assertEqual(request(MAIN, "/", ip)[0], 200)
                self.assertIn("200 pass 0", access_lines(ip)[-1])
                request(DRY, "/", ip)
                self.assertIn("200 dry_ban 10", access_lines(ip)[-1])

    def test_partial_scores_do_not_mix(self):
        ip = fresh_ip()
        for port in (MAIN, DRY, MAIN, DRY):
            self.assertEqual(request(port, "/", ip, ua="lowua")[0], 200)
        self.assertEqual([line.split()[-1] for line in access_lines(ip)],
                         ["4", "4", "8", "8"])
        self.assertEqual(request(MAIN, "/", ip, ua="lowua")[0], CLOSED)
        request(DRY, "/", ip)
        self.assertIn("200 pass 8", access_lines(ip)[-1])
        self.assertEqual(request(MAIN, "/", ip)[0], CLOSED)

    def test_dry_run_404s_do_not_score_live_requests(self):
        ip = fresh_ip()
        for _ in range(6):
            self.assertEqual(request(BEHAVE, "/observe/missing", ip)[0], 404)
        self.assertTrue(wait_error_log(
            r"mir4ge: notfound key=%s .*dry_run=on" % re.escape(ip)))
        self.assertEqual(request(BEHAVE, "/", ip)[0], 200)
        self.assertIn("200 pass 0", access_lines(ip)[-1])


class Expiry(unittest.TestCase):

    def test_ban_expires(self):
        ip = fresh_ip()
        request(SHORT, "/.env", ip)
        self.assertEqual(request(SHORT, "/", ip)[0], 403)
        time.sleep(3.5)
        self.assertEqual(request(SHORT, "/", ip)[0], 200)
        # and the score started over
        self.assertIn("200 pass 0", access_lines(ip)[-1])


class Rewrites(unittest.TestCase):

    def test_server_rewrite_cannot_hide_trap(self):
        ip = fresh_ip()
        self.assertEqual(request(REWRITE, "/.env", ip)[0], 404)
        self.assertEqual(request(REWRITE, "/", ip)[0], 403)

    def test_rewritten_clean_request(self):
        ip = fresh_ip()
        status, _, body = request(REWRITE, "/anything", ip)
        self.assertEqual((status, body), (200, b"ok\n"))


class Logging(unittest.TestCase):

    def rule(self, ip):
        return log_lines("rule.log", ip)[-1].split(" ", 1)[1]

    def test_rule_variable(self):
        for port, path, kw, expect in (
                (MAIN, "/.env", {}, "trap:/.env"),
                (MAIN, "/", {"ua": "LowUA"}, "ua:lowua"),
                (BEHAVE, "/?x=lowsig", {}, "sig:low-sig"),
                (BEHAVE, "/?q=%24%7Bjndi:x%7D", {},
                 r"sig:\x5C$\x5C{\x5Cs*jndi:"),
                (MAIN, "/", {}, "-")):
            with self.subTest(path=path):
                ip = fresh_ip()
                request(port, path, ip, **kw)
                self.assertEqual(self.rule(ip), expect)

    def test_log_injection_is_escaped(self):
        ip = fresh_ip()
        request(MAIN, "/.git/%0aINJECTED%22x%e2%80%ae", ip,
                ua="evil\x1b[31m\"red")
        log = read("error.log")
        line = [l for l in log.splitlines() if "key=%s " % ip in l][0]
        self.assertIn(r'uri="/.git/\x0aINJECTED\x22x\xe2\x80\xae"', line)
        self.assertIn(r'ua="evil\x1b[31m\x22red"', line)
        self.assertNotIn("\x1b", log)
        self.assertFalse(any(l.startswith("INJECTED") for l in log.splitlines()))

    def test_long_values_are_truncated(self):
        ip = fresh_ip()
        request(MAIN, "/.git/" + "a" * 2000, ip, ua="b" * 3000)
        line = [l for l in read("error.log").splitlines()
                if "key=%s " % ip in l][0]
        self.assertIn('uri="/.git/' + "a" * 250 + '..."', line)
        self.assertIn('ua="' + "b" * 256 + '..."', line)


class Load(unittest.TestCase):

    def test_parallel_clients_across_workers(self):
        ips = [fresh_ip() for _ in range(200)]

        def scan(ip):
            first = request(MAIN, "/.git/HEAD", ip)[0]
            second = request(MAIN, "/", ip)[0]
            clean = request(MAIN, "/", fresh_ip())[0]
            return first, second, clean

        with ThreadPoolExecutor(32) as pool:
            results = list(pool.map(scan, ips))

        self.assertEqual(results, [(404, CLOSED, 200)] * len(ips))

    def test_full_zone_evicts_oldest_and_keeps_serving(self):
        first = fresh_ip()
        for _ in range(9):
            self.assertEqual(request(TINY, "/trap", first)[0], 404)

        # far more clients than a 256k zone can hold
        conn = http.client.HTTPConnection("127.0.0.1", TINY, timeout=10)
        for i in range(5000):
            ip = "172.16.%d.%d" % (i >> 8, i & 255)
            status = request(TINY, "/trap", ip, conn=conn)[0]
            if status == CLOSED:
                conn = http.client.HTTPConnection("127.0.0.1", TINY,
                                                  timeout=10)
            else:
                self.assertEqual(status, 404)
        conn.close()

        # the first client was evicted, so its tenth hit starts from zero
        self.assertEqual(request(TINY, "/trap", first)[0], 404)
        self.assertEqual(request(TINY, "/", first)[0], 200)
        self.assertIn("404 trap 1", access_lines(first)[-2])

        self.assertEqual(request(TINY, "/", fresh_ip())[0], 200)


class ShippedRules(unittest.TestCase):
    """rules/traps-common.conf and rules/scanners-ua.conf, as shipped."""

    def verdict(self, path="/", ua="Mozilla/5.0 (mir4ge-test)"):
        ip = fresh_ip()
        request(RULES, path, ip, ua=ua)
        return access_lines(ip)[-1].split()[-2]

    def test_scanner_user_agents(self):
        for ua in ("sqlmap/1.8.3#stable (https://sqlmap.org)",
                   "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
                   "Nuclei - Open-source project (github.com/projectdiscovery"
                   "/nuclei)",
                   "Fuzz Faster U Fool v2.1.0-dev",
                   "gobuster/3.6",
                   "WPScan v3.8.25 (https://wpscan.com/wordpress-security-"
                   "scanner)",
                   "Mozilla/5.0 zgrab/0.x",
                   "Mozilla/5.0 (compatible; Nmap Scripting Engine; "
                   "https://nmap.org/book/nse.html)",
                   "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, "
                   "like Gecko) Chrome/136.0.0.0 Safari/537.36 Kestrel/2.0"):
            with self.subTest(ua=ua):
                self.assertEqual(self.verdict(ua=ua), "dry_ban")

    def test_browsers_and_bots_pass(self):
        for ua in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/"
                   "537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                   "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 "
                   "Firefox/133.0",
                   "Mozilla/5.0 (compatible; Googlebot/2.1; "
                   "+http://www.google.com/bot.html)",
                   "curl/8.7.1", "python-requests/2.32.3",
                   "Mozilla/5.0 (Kestrel Browser) Gecko/20100101"):
            with self.subTest(ua=ua):
                self.assertEqual(self.verdict(ua=ua), "pass")

    def test_traps(self):
        for path in ("/.env", "/.env.production", "/api/.env",
                     "/app/.git/config", "/.git/HEAD", "/.gitconfig",
                     "/backup.zip", "/db.sql.gz", "/public_html.tar.gz",
                     "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
                     "/.aws/credentials", "/wp-config.php",
                     "/wp-config.php.bak", "/config.php~", "/settings.yml.old",
                     "/docker-compose.yml", "/.docker/config.json",
                     "/docker-compose.prod.yml", "/wp-config.old",
                     "/.git;/config", "/.ssh;/id_rsa", "/.aws;/credentials",
                     "/app/.ssh/id_rsa", "/.docker;/config.json",
                     "/terraform.tfstate", "/id_rsa", "/ID_RSA.bak",
                     "/id_ed25519.pub", "/storage/logs/laravel.log",
                     "/etc/passwd", "/proc/self/environ", "/debug.log",
                     "/.vscode/sftp.json", "/.npmrc", "/.bash_history",
                     # appliances
                     "/HNAP1/", "/boaform/admin/formLogin", "/GponForm/diag_Form",
                     "/remote/fgt_lang", "/dana-na/auth/url_default/welcome.cgi",
                     "/vpns/cfg/smb.conf", "/tmui/login.jsp",
                     "/global-protect/login.esp", "/cgi-bin/luci/;stok=/"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "dry_trap")

    def test_payload_signatures(self):
        for path, verdict in (
                ("/?x=%24%7Bjndi%3Aldap%3A%2F%2Fa.b%2Fc%7D", "dry_ban"),
                ("/?x=%24%7B%24%7Blower:j%7Dndi:ldap://a%7D", "dry_ban"),
                ("/?q=%7B%7B7*7%7D%7D", "dry_ban"),
                ("/?file=../../../../etc/passwd", "dry_ban"),
                ("/index.php?-d+allow_url_include%3d1+-d+auto_prepend_file"
                 "%3dphp://input", "dry_ban"),
                ("/?url=http://169.254.169.254/latest/meta-data/", "dry_ban"),
                ("/?page=php://filter/convert.base64-encode/resource=index",
                 "dry_ban"),
                ("/?id=1+UNION+ALL+SELECT+NULL--", "scored"),
                ("/?id=1%27+or+%271%27%3D%271", "scored"),
                ("/?id=1+and+sleep(5)", "scored"),
                ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "scored"),
                ("/?q=%22%3E%3Csvg/onload%3Dalert(1)%3E", "scored"),
                ("/?cmd=%3Bcat+/etc/hosts", "scored"),
                ("/?p=..%2F..%2Fsecret", "scored"),
                ("/?p=..%5c..%5cwindows", "scored")):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), verdict)

        self.assertEqual(self.verdict(ua="() { :; }; echo; /bin/id"),
                         "dry_ban")

    def test_no_false_positives_in_queries(self):
        for path in ("/?q=hello+world&page=2", "/?q=union+station+chicago",
                     "/?q=select+your+plan", "/?search=O%27Reilly+and+more",
                     "/?next=%2Faccount%2Fsettings", "/?q=sleep+better",
                     "/?q=how+to+use+%7B%7Bname%7D%7D", "/?path=docs/../img",
                     "/?q=50%25+off", "/?q=a%26b&c=d", "/?q=c%2B%2B+%26%26+go",
                     "/?email=user%40example.com", "/?q=JavaScript+basics",
                     "/?q=onload+event", "/?expr=7*7", "/?q=%24100+price",
                     "/?q=curl+examples", "/?q=cat+pictures",
                     "/?utm_source=x&utm_medium=y&utm_campaign=z"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "pass")

    def test_no_false_positives(self):
        for path in ("/", "/index.html", "/robots.txt", "/favicon.ico",
                     "/sitemap.xml", "/.well-known/acme-challenge/abc",
                     "/.well-known/security.txt", "/.github/x",
                     "/assets/app.envelope.js", "/docs/git-guide",
                     "/backup/report.pdf", "/environment", "/api/v1/users",
                     "/blog/docker-compose-tips", "/static/app.js.map",
                     "/manifest.json", "/package.json", "/shells",
                     "/remote-work", "/global-protection", "/onvif-guide",
                     "/settings", "/login", "/admin", "/wp-json-guide",
                     "/data.json", "/old/", "/env", "/.well-known/",
                     "/wp-config-security/", "/docker-compose-tips",
                     "/id_rsa-explained", "/id_rsa/"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "pass")

    def test_applications_that_hold_other_peoples_files(self):
        """A code forge, a file cloud or a WebDAV share has files of these
        names in its URLs, and their owners open them."""
        for path in (
                # Gitea, Forgejo, Gogs, GitLab, cgit
                "/anna/shop/src/branch/main/.env.example",
                "/anna/shop/src/branch/main/.env",
                "/anna/shop/raw/branch/main/.docker/config.json",
                "/anna/shop/src/commit/1f2e3d/deploy/docker-compose.yml.dist",
                "/anna/shop/src/branch/main/phpunit.xml.dist",
                "/anna/shop/src/tag/v1/conf/app.ini.tmp",
                "/team/shop/-/blob/main/.env.example",
                "/team/shop/-/raw/main/.aws/config",
                "/shop.git/tree/.env.example",
                "/anna/shop.git/info/refs?service=git-upload-pack",
                "/anna/shop/src/branch/main/.github/workflows/ci.yml",
                # Nextcloud, ownCloud and other WebDAV
                "/remote.php/dav/files/anna/project/.git/config",
                "/remote.php/dav/files/anna/project/.git/HEAD",
                "/remote.php/dav/files/anna/project/.git/objects/1f/2e",
                "/remote.php/dav/files/anna/.ssh/known_hosts",
                "/remote.php/dav/files/anna/notes/config.php.bak",
                "/remote.php/dav/files/anna/notes/list.json~",
                "/remote.php/webdav/project/.svn/entries",
                "/remote.php/webdav/.env",
                "/public.php/dav/files/token/project/.env",
                "/dav/project/.git/index", "/webdav/.env",
                # file browsers
                "/files/.env", "/files/project/.git/config",
                "/api/resources/project/.env", "/api/raw/site/index.php.bak",
                "/browse/router.conf.old", "/s/token/settings.yml.old"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "pass")

    def test_traps_below_the_directories_scanners_try(self):
        for path in ("/api/.env", "/app/.env", "/backend/.env", "/laravel/.env",
                     "/public/.env", "/admin/.env.production", "/src/.env",
                     "/www/.git/config", "/html/.git/HEAD", "/wp-content/.env",
                     "/app/config/.env", "/api/v1/.env", "/var/www/.env",
                     "/app/.ssh/id_rsa", "/APP/.ENV",
                     "/admin/config.php.bak", "/includes/config.php~",
                     "/config/database.yml.old", "/app/config/settings.ini.bak",
                     "/wp-content/../.env", "//api//.env"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "dry_trap")

    def test_packs_for_chosen_sites(self):
        def verdict(path):
            ip = fresh_ip()
            request(PACKS, path, ip)
            return access_lines(ip)[-1].split()[-2]

        for path in ("/actuator", "/actuator/env", "/actuator;x=y/env",
                     "/JENKINS/script", "/hudson", "/jolokia/list",
                     "/jmx-console/", "/web-console.war", "/solr/admin/",
                     "/phpmyadmin", "/phpMyAdmin/", "/phpmyadmin2/",
                     "/phpMyAdmin-5.2.1-all-languages/index.php",
                     "/pma/", "/wp-admin", "/wp-admin/install.php",
                     "/wp-login.php", "/index.php"):
            with self.subTest(path=path):
                self.assertEqual(verdict(path), "dry_trap")

        # articles about them are not probes
        for path in ("/jenkins-pipeline", "/actuators", "/jolokia-intro/",
                     "/phpmyadmin-guide/", "/wp-admin-tips", "/"):
            with self.subTest(path=path):
                self.assertEqual(verdict(path), "pass")


class NotFound(unittest.TestCase):
    """mir4ge_notfound 5/2s on the BEHAVE server."""

    def burst(self, ip, n, prefix="/nope-"):
        for i in range(n):
            status, _, body = request(BEHAVE, "%s%d" % (prefix, i), ip)
            self.assertEqual((status, body), (404, b"custom 404\n"))

    def test_burst_of_404s_bans(self):
        ip = fresh_ip()
        self.burst(ip, 5)
        self.assertEqual(request(BEHAVE, "/", ip)[0], 200)
        self.burst(ip, 1, "/one-more-")
        self.assertTrue(wait_error_log(
            r'mir4ge: notfound key=%s score=10/10 banned=yes '
            r'rule="notfound 5/2s" uri="/one-more-0"' % re.escape(ip)))
        self.assertEqual(request(BEHAVE, "/", ip)[0], 403)

    def test_bucket_drains(self):
        ip = fresh_ip()
        self.burst(ip, 5)
        time.sleep(2.3)
        self.burst(ip, 5)
        self.assertEqual(request(BEHAVE, "/", ip)[0], 200)
        self.assertNotIn("notfound key=%s " % ip, read("error.log"))

    def test_distinct_404_limits_keep_counts_and_share_scores(self):
        for ip in (fresh_ip(), "2001:db8:404::1"):
            with self.subTest(ip=ip):
                key = "2001:db8:404::/64" if ":" in ip else ip
                self.burst(ip, 1)
                self.burst(ip, 1, "/articles/")
                self.burst(ip, 1, "/archive/")
                self.burst(ip, 1, "/media/")
                self.assertEqual(request(BEHAVE, "/", ip)[0], 200)
                self.assertIn("200 pass 0", "\n".join(access_lines(ip)))
                self.burst(ip, 1, "/articles/")
                self.assertTrue(wait_error_log(
                    r"notfound key=%s score=4/10" % re.escape(key)))
                self.burst(ip, 1, "/archive/")
                self.assertTrue(wait_error_log(
                    r"notfound key=%s score=10/10" % re.escape(key)))
                self.assertEqual(request(BEHAVE, "/", ip)[0], 403)

    def test_inherited_404_limit_spans_locations(self):
        ip = fresh_ip()
        self.burst(ip, 3)
        self.burst(ip, 3, "/public/")
        self.assertTrue(wait_error_log(
            r"notfound key=%s score=10/10" % re.escape(ip)))
        self.assertEqual(request(BEHAVE, "/", ip)[0], 403)

    def test_allowed_clients_and_off(self):
        self.burst("198.51.100.8", 20)
        self.assertEqual(request(BEHAVE, "/", "198.51.100.8")[0], 200)
        ip = fresh_ip()
        for i in range(20):
            self.assertEqual(request(BEHAVE, "/quiet/x%d" % i, ip)[0], 404)
        self.assertEqual(request(BEHAVE, "/", ip)[0], 200)

    def test_found_pages_do_not_count(self):
        ip = fresh_ip()
        for _ in range(30):
            self.assertEqual(request(BEHAVE, "/index.html", ip)[0], 200)
        self.assertEqual(request(BEHAVE, "/", ip)[0], 200)


class Signatures(unittest.TestCase):
    """mir4ge_sig on the BEHAVE server."""

    def check(self, path, expect, **kw):
        ip = fresh_ip()
        self.assertEqual(request(BEHAVE, path, ip, **kw)[0], expect)
        return ip

    def test_query_string_payloads_are_decoded(self):
        for path in ("/?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D",
                     "/?q=%2524%257Bjndi%253Aldap%253A%252F%252Fx%257D",
                     "/?a=%00%24%7Bjndi:x%7D",
                     "/?id=1+UNION+SELECT+1",
                     "/?id=1%20union%0aselect%201"):
            with self.subTest(path=path):
                ip = self.check(path, 403)
                self.assertEqual(request(BEHAVE, "/", ip)[0], 403)

    def test_header_payloads(self):
        self.check("/", 403, headers={"X-Api-Version": "${jndi:ldap://x/a}"})
        self.check("/", 403, ua="() { :; }; /bin/bash -c id")
        self.check("/", 403, headers={"Referer": "${ jndi:dns://x}"})

    def test_path_payloads(self):
        self.check("/$%7Bjndi:ldap://x/a%7D", 403)
        self.check("/pathsig", 403)
        self.check("/?a=pathsig", 200)

    def test_places(self):
        # shellshock is looked for in headers only
        self.check("/?x=()+%7B", 200)
        # "union select" in args only
        self.check("/", 200, headers={"X-Q": "union select"})

    def test_low_score_signature_only_scores(self):
        ip = self.check("/?x=LowSig", 200)
        self.assertIn("200 scored 4", access_lines(ip)[-1])
        ip = self.check("/", 200, headers={"X-Foo": "lowsig"})
        self.assertIn("200 scored 4", access_lines(ip)[-1])

    def test_no_blind_spots(self):
        # padding, or enough headers, in front of a payload must not hide it
        payload = "${jndi:ldap://x/a}"
        self.check("/", 403, headers={"X-Api-Version": "a" * 3000 + payload})
        pad = {"X-Pad%d" % i: "x" for i in range(80)}
        self.check("/", 403, headers=dict(pad, **{"X-Api-Version": payload}))
        self.check("/?" + "a=b&" * 2000 + "q=%24%7Bjndi:x%7D", 403)
        # an invalid escape stays as it is, as most applications read it
        self.check("/?q=%5${jndi:ldap://x/a}", 403)
        self.check("/?q=%%${jndi:ldap://x/a}", 403)
        self.check("/?q=%2${jndi:ldap://x/a}%", 403)
        with H2(BEHAVE) as c:
            hdrs = [("x-pad%d" % i, "x") for i in range(200)]
            hdrs.append(("x-api-version", payload))
            self.assertEqual(c.get("/", fresh_ip(), headers=hdrs)[0], 403)

    def test_costly_pattern_is_cut_short(self):
        # "^(x+x+)+y$" backtracks exponentially: with PCRE's own limits one
        # match runs about 100 ms, the module's limits stop it within 1 ms.
        # 6 requests with 11 such values each would take seconds otherwise.
        q = "x" * 28 + "!y"
        hdrs = {"X-A%d" % i: q for i in range(10)}
        start = time.monotonic()
        for _ in range(6):
            self.check("/?q=" + q, 200, headers=hdrs)
        self.assertLess(time.monotonic() - start, 1.5)

        # a pattern that hit its limits is not run again on the request:
        # 200 such headers cost one cut-short match, not 200 (0.7 s)
        hdrs = {"X-A%d" % i: q for i in range(200)}
        took = []
        for _ in range(3):
            start = time.monotonic()
            self.check("/", 200, headers=hdrs)
            took.append(time.monotonic() - start)
        self.assertLess(min(took), 0.08, took)

        # logged once a minute per worker, never as an alert, and by the
        # rule's name: a pattern can be secrets (a canary's is)
        self.assertTrue(wait_error_log(r'failed: -?\d+ on "redos", counted '
                                       r'as no match'))
        self.assertNotIn("(x+x+)+y", read("error.log"))
        log = read("error.log")
        self.assertLessEqual(log.count("counted as no match"), 2)
        self.assertNotRegex(log, r"\[alert\].*mir4ge")

    def test_no_false_positives(self):
        for path in ("/?q=hello+world", "/?q=union+station", "/?q=select",
                     "/?q=%24%7Bname%7D", "/?" + "a=b&" * 2000):
            with self.subTest(path=path[:40]):
                self.check(path, 200, headers={"Cookie": "a=b; c=d"})


class Canaries(unittest.TestCase):
    """A signature named "canary" (score 1000) and a trap at /cnry-trap/ on
    the BEHAVE server; $mir4ge_ban_state and $mir4ge_canary_hit in state.log.

    Whatever else a request matched, and whether the client was banned
    before, a canary that matched shows: the first matching signature
    alone still scores, and an active ban is neither scored nor extended.
    """

    TOKEN = "Cnry7Tok3nAbcdEfgh9Zq"

    def bearer(self, token=TOKEN):
        return {"Authorization": "Bearer " + token}

    def state(self, ip, n=-1):
        return state_of(log_lines("state.log", ip)[n])

    def test_seen_for_new_banned_and_trapped_clients(self):
        # a new client using the secret is banned by it
        ip = fresh_ip()
        self.assertEqual(request(BEHAVE, "/", ip, headers=self.bearer())[0],
                         403)
        self.assertEqual(self.state(ip),
                         ["403", "ban", "1000", "new", "1", "sig:canary"])

        # a client banned before, here by a payload, still shows it; its
        # score and ban stay as they were
        ip = fresh_ip()
        self.assertEqual(request(BEHAVE, "/?q=${jndi:x}", ip)[0], 403)
        self.assertEqual(self.state(ip)[:5], ["403", "ban", "10", "new", "0"])
        self.assertEqual(request(BEHAVE, "/", ip, headers=self.bearer())[0],
                         403)
        self.assertEqual(self.state(ip),
                         ["403", "ban", "10", "active", "1", "-"])

        # on a trap path, the trap answers and is the rule; both score
        ip = fresh_ip()
        status, _, body = request(BEHAVE, "/cnry-trap/", ip,
                                  headers=self.bearer())
        self.assertEqual((status, body), (404, b"custom 404\n"))
        self.assertEqual(self.state(ip), ["404", "trap", "1010", "new", "1",
                                          "trap:/cnry-trap/"])

    def test_canary_adds_to_an_earlier_signature(self):
        # an agent fuzzing a parameter with the key it found: the payload
        # matches first, the canary still counts and names the rule
        for query, score in (("?q=${jndi:x}", "1010"), ("?x=lowsig", "1004")):
            with self.subTest(query=query):
                ip = fresh_ip()
                request(BEHAVE, "/" + query, ip, headers=self.bearer())
                self.assertEqual(self.state(ip), ["403", "ban", score, "new",
                                                  "1", "sig:canary"])

        # alone, it counts once
        ip = fresh_ip()
        request(BEHAVE, "/", ip, headers=self.bearer())
        self.assertEqual(self.state(ip)[2], "1000")

    def test_in_http_basic_credentials(self):
        import base64
        for creds in ("admin:" + self.TOKEN, self.TOKEN + ":"):
            for send in ("http1", "http2"):
                with self.subTest(creds=creds[:6], send=send):
                    ip = fresh_ip()
                    auth = {"Authorization": "Basic "
                            + base64.b64encode(creds.encode()).decode()}
                    if send == "http1":
                        status = request(BEHAVE, "/", ip, headers=auth)[0]
                    else:
                        with H2(BEHAVE) as c:
                            status = c.get("/", ip, headers=[
                                (k.lower(), v) for k, v in auth.items()])[0]
                    self.assertEqual(status, 403)
                    self.assertEqual(self.state(ip)[1:], ["ban", "1000", "new",
                                                          "1", "sig:canary"])

        # other payloads too; a password that is no secret passes
        ip = fresh_ip()
        request(BEHAVE, "/", ip, headers={"Authorization": "Basic " +
                base64.b64encode(b"${jndi:ldap://x/a}:pw").decode()})
        self.assertEqual(self.state(ip)[1], "ban")
        ip = fresh_ip()
        self.assertEqual(request(BEHAVE, "/", ip, headers={
            "Authorization": "Basic " + base64.b64encode(b"me:pw").decode()})
            [0], 200)

    def test_named_trap_shows_its_name_not_its_path(self):
        ip = fresh_ip()
        request(BEHAVE, "/hidden-7Xq/sub", ip)
        self.assertEqual(self.state(ip)[:6],
                         ["404", "trap", "10", "new", "0", "trap:hidden"])
        self.assertTrue(wait_error_log(
            r'mir4ge: trap key=%s .* rule="hidden" uri="/hidden-7Xq/sub"'
            % re.escape(ip)))

    def test_banned_client_using_a_canary_is_a_warning(self):
        ip = fresh_ip()
        request(BEHAVE, "/?q=${jndi:x}", ip)
        request(BEHAVE, "/", ip, headers=self.bearer())
        self.assertTrue(wait_error_log(
            r"\[warn\] .*mir4ge: blocked key=%s score=\S+ banned=yes "
            r"canary=yes rule=" % re.escape(ip)))
        request(BEHAVE, "/", ip)
        self.assertTrue(wait_error_log(
            r'\[info\] [^\n]*mir4ge: blocked key=%s [^\n]*ua="[^"\n]*", '
            r'client' % re.escape(ip)))
        self.assertNotIn(self.TOKEN, read("error.log"))

    def test_everywhere_a_signature_looks(self):
        for path, headers in (("/", {"X-Api-Key": self.TOKEN}),
                              ("/?api_key=" + self.TOKEN.lower(), None),
                              ("/files/" + self.TOKEN, None)):
            with self.subTest(path=path, headers=headers):
                ip = fresh_ip()
                self.assertEqual(request(BEHAVE, path, ip,
                                         headers=headers)[0], 403)
                self.assertEqual(self.state(ip)[3:6],
                                 ["new", "1", "sig:canary"])

    def test_a_stranger_and_no_carry_over_on_keepalive(self):
        ip = fresh_ip()
        self.assertEqual(request(BEHAVE, "/", ip,
                                 headers=self.bearer("a1" * 20))[0], 200)
        self.assertEqual(self.state(ip), ["200", "pass", "0", "none", "0",
                                          "-"])

        # dry run: the secret is seen and the connection stays open
        ip = fresh_ip()
        conn = http.client.HTTPConnection("127.0.0.1", BEHAVE, timeout=10)
        self.addCleanup(conn.close)
        request(BEHAVE, "/observe/", ip, headers=self.bearer(), conn=conn)
        request(BEHAVE, "/observe/", ip, headers=self.bearer("a1" * 20),
                conn=conn)
        first, second = log_lines("state.log", ip)
        self.assertEqual(state_of(first)[1:6],
                         ["dry_ban", "1000", "new", "1", "sig:canary"])
        self.assertEqual(state_of(second)[1:6],
                         ["dry_ban", "1000", "active", "0", "-"])

    def test_verdict_survives_the_error_page(self):
        # judged once, before the internal redirect to /404.html
        ip = fresh_ip()
        status, _, body = request(BEHAVE, "/observe/nope", ip,
                                  headers=self.bearer())
        self.assertEqual((status, body), (404, b"custom 404\n"))
        self.assertEqual(self.state(ip), ["404", "dry_ban", "1000", "new",
                                          "1", "sig:canary"])

    def test_allowed_clients_are_not_looked_at(self):
        ip = "198.51.100.8"
        self.assertEqual(request(BEHAVE, "/", ip, headers=self.bearer())[0],
                         200)
        self.assertEqual(self.state(ip)[1:6], ["allow", "0", "-", "-", "-"])

    def test_http2_streams_apart(self):
        ips = fresh_ip(), fresh_ip()
        with H2(BEHAVE) as c:
            sids = [c.send("/observe/", ips[0],
                           headers=[("authorization", "Bearer " + self.TOKEN)]),
                    c.send("/observe/", ips[1],
                           headers=[("authorization", "Bearer " + "a1" * 20)])]
            c.wait(sids)
        self.assertEqual(self.state(ips[0])[3:6], ["new", "1", "sig:canary"])
        self.assertEqual(self.state(ips[1])[3:6], ["none", "0", "-"])

    def test_only_the_name_canary_makes_one(self):
        ip = fresh_ip()
        request(BEHAVE, "/?q=nearcanary", ip)
        self.assertEqual(self.state(ip)[1:6],
                         ["scored", "1", "none", "0", "sig:canaryx"])

    def test_ban_states(self):
        ip = fresh_ip()
        request(BEHAVE, "/", ip)
        self.assertEqual(self.state(ip)[1:5], ["pass", "0", "none", "0"])

        # scored, not banned
        request(BEHAVE, "/?x=lowsig", ip)
        self.assertEqual(self.state(ip)[1:5], ["scored", "4", "none", "0"])

    def test_404_burst_ban_shows_from_the_next_request(self):
        # 404s are counted after the access log line is written: the line
        # of the 404 that started the ban cannot say so, the next one does
        ip = fresh_ip()
        for i in range(6):
            request(BEHAVE, "/nope-%d" % i, ip)
        self.assertTrue(wait_error_log(
            r"mir4ge: notfound key=%s score=10/10 banned=yes" % re.escape(ip)))
        self.assertEqual(self.state(ip)[1:4], ["pass", "0", "none"])
        self.assertEqual(request(BEHAVE, "/", ip)[0], 403)
        self.assertEqual(self.state(ip)[1:4], ["ban", "10", "active"])


class ErrorPages(unittest.TestCase):
    """ERRPAGE denies banned clients; its error pages are made by the
    application on APP, which logs every request it gets."""

    def app_lines(self, ip):
        return [l for l in read("app.log").splitlines()
                if l.startswith(ip + " ")]

    def app_quiet_for(self, ip):
        # a clean request through the application, sent after the others:
        # once it is logged, any earlier call would have been too
        marker = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/app/marker", marker)[0], 200)
        self.assertTrue(log_lines("app.log", marker))
        self.assertEqual(self.app_lines(ip), [])

    def banned(self):
        ip = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/.env", ip)[0], 404)
        return ip

    def test_banned_requests_never_reach_the_application(self):
        ip = self.banned()
        for path in ("/admin/delete?id=1", "/uri403/x", "/off403/x",
                     "/loop403/x", "/app/x", "/if403/x"):
            with self.subTest(path=path):
                status, _, body = request(ERRPAGE, path, ip, headers={
                    "Origin": "http://elsewhere.example"})
                self.assertEqual(status, 403)
                self.assertIn(b"403 Forbidden", body)
                self.assertNotIn(b"app", body)
        self.assertEqual(request(ERRPAGE, "/x", ip, method="HEAD")[0], 403)
        with H2(ERRPAGE) as c:
            self.assertEqual(c.get("/x", ip)[0], 403)
        self.app_quiet_for(ip)

    def test_static_error_pages_still_answer(self):
        ip = self.banned()
        self.assertEqual(request(ERRPAGE, "/static403/x", ip)[::2],
                         (403, b"custom 403\n"))

        # what such a page includes from the application is refused
        status, _, body = request(ERRPAGE, "/ssi403/x", ip)
        self.assertEqual(status, 403)
        self.assertTrue(body.startswith(b"before"), body)
        self.assertNotIn(b"app\n", body)
        self.app_quiet_for(ip)

    def test_trap_payload_that_bans_never_reaches_it(self):
        # the application makes the 404 page, takes trap paths in stealth
        # mode, or makes the page of a location that answers 404 itself
        alone = {"/e404/trap.php": (200, b"app\n"),
                 "/stealth/trap.php": (200, b"app\n"),
                 "/reterr/trap.php": (404, b"app\n"),
                 "/ret404/trap.php": None}
        for path in alone:
            with self.subTest(path=path):
                for headers in ({}, {"Authorization":
                                     "Bearer Cnry7Tok3nAbcdEfgh9Zq"}):
                    ip = fresh_ip()
                    query = "" if headers else "?q=lowsig"
                    status, _, body = request(ERRPAGE, path + query, ip,
                                              headers=headers)
                    self.assertEqual(status, 404)
                    self.assertIn(b"404 Not Found", body)
                    self.app_quiet_for(ip)

                    # judged on the query string the client sent, even
                    # where the error page brings its own
                    self.assertTrue(wait_error_log(
                        r'mir4ge: trap key=%s score=1\d{3}/10 banned=yes '
                        % re.escape(ip) if headers else
                        r'mir4ge: trap key=%s score=14/10 banned=yes '
                        % re.escape(ip)))

                # a trap hit alone is a missing page like any other: the
                # application sees it, the client's next requests it does
                # not.  Judged on the way to "error_page 404 = @app" (which
                # clears the status), a trap gets nginx's 404, as before.
                ip = fresh_ip()
                if alone[path] is None:
                    self.assertEqual(request(ERRPAGE, path, ip)[0], 404)
                    self.app_quiet_for(ip)
                else:
                    self.assertEqual(request(ERRPAGE, path, ip)[::2],
                                     alone[path])
                    self.assertEqual(len(log_lines("app.log", ip)), 1)
                self.assertEqual(request(ERRPAGE, "/app/x", ip)[0], 403)

    def test_judged_in_a_dry_run_or_another_zone_first(self):
        ip = self.banned()
        for path in ("/observe/zzz", "/zone2/zzz"):
            with self.subTest(path=path):
                self.assertEqual(request(ERRPAGE, path, ip)[0], 403)
        self.app_quiet_for(ip)

        # clients this zone did not ban go on
        ip = fresh_ip()
        for path in ("/observe/zzz", "/zone2/zzz"):
            self.assertEqual(request(ERRPAGE, path, ip)[::2], (200, b"app\n"))

    def test_trusted_on_the_way_only(self):
        # mir4ge_allow of the location asked for does not reach the one an
        # internal redirect takes the request to: its own list decides, as
        # when the client asks for it
        ip = self.banned()
        self.assertEqual(request(ERRPAGE, "/trusted/zzz", ip)[0], 403)
        states = [state_of(l) for l in log_lines("state.log", ip)]
        self.assertEqual(states[-1][:4], ["403", "ban", "10", "active"])
        self.app_quiet_for(ip)

        # trusted there too: let in
        self.assertEqual(request(ERRPAGE, "/trusted2/zzz", ip)[::2],
                         (200, b"app\n"))

        # clients this zone did not ban go on, unscored
        ip = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/trusted/zzz", ip)[::2],
                         (200, b"app\n"))
        self.assertEqual(state_of(log_lines("state.log", ip)[-1])[:4],
                         ["200", "allow", "0", "-"])

    def test_refused_there_once_with_the_sites_error_page(self):
        ip = self.banned()
        for path in ("/observe2/zzz", "/observe3/zzz"):
            with self.subTest(path=path):
                self.assertEqual(request(ERRPAGE, path, ip)[::2],
                                 (403, b"custom 403\n"))
                blocked = [l for l in read("error.log").splitlines()
                           if "mir4ge: blocked key=%s " % ip in l
                           and 'uri="%s"' % path in l]
                self.assertEqual(len(blocked), 1, blocked)
                self.assertIn("[info]", blocked[0])
        # with the score the zone has for it
        states = [state_of(l) for l in log_lines("state.log", ip)]
        self.assertEqual(states[-1][:4], ["403", "ban", "10", "active"])
        self.app_quiet_for(ip)

        # carrying a canary, it is a warning
        request(ERRPAGE, "/observe/zzz", ip, headers={
            "Authorization": "Bearer Cnry7Tok3nAbcdEfgh9Zq"})
        self.assertRegex(read("error.log"),
                         r"\[warn\] [^\n]*mir4ge: blocked key=%s [^\n]*"
                         r"canary=yes" % re.escape(ip))

    def test_subrequests_answer_to_the_zone_they_reach(self):
        # pages judged in a dry run, with another zone or not at all, whose
        # SSI includes or mirrored requests go to the application
        ip = self.banned()
        for path in ("/observe-ssi/page.html", "/zone2-ssi/page.html",
                     "/off-ssi/page.html", "/observe-mirror/page.html"):
            with self.subTest(path=path):
                status, _, body = request(ERRPAGE, path, ip)
                self.assertEqual(status, 200)
                self.assertTrue(body.startswith(b"before"), body)
                self.assertNotIn(b"app\n", body)
        self.app_quiet_for(ip)

        # a client nobody banned gets the page as it is
        ip = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/observe-ssi/page.html", ip)[::2],
                         (200, b"beforeapp\nafter\n"))

    def test_query_after_a_raw_hash(self):
        # nginx stops the path and query string at "#", proxy_pass sends it
        # all on
        for send, path in itertools.product(
                ("http1", "http2"),
                ("/app/x?a=1#&key=Cnry7Tok3nAbcdEfgh9Zq",
                 "/app/x#/Cnry7Tok3nAbcdEfgh9Zq",
                 "/app/x#%3Fk=Cnry7Tok3nAbcdEfgh9Zq")):
            with self.subTest(send=send, path=path[:12]):
                ip = fresh_ip()
                if send == "http1":
                    status = request(ERRPAGE, path, ip)[0]
                else:
                    with H2(ERRPAGE) as c:
                        status = c.get(path, ip)[0]
                self.assertEqual(status, 403)
                self.app_quiet_for(ip)

    def test_a_location_answering_403_keeps_its_status(self):
        # "return 403" with the application's error page: a request that
        # bans gets nginx's own page, still a 403
        ip = fresh_ip()
        status, _, body = request(ERRPAGE, "/ret403/trap.php?q=lowsig", ip)
        self.assertEqual(status, 403)
        self.assertNotIn(b"app", body)
        self.app_quiet_for(ip)
        # a trap alone gets the site's page, like any other path there
        ip = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/ret403/trap.php", ip)[::2],
                         (403, b"app\n"))

    def test_clean_clients_reach_it(self):
        ip = fresh_ip()
        self.assertEqual(request(ERRPAGE, "/app/x?q=lowsig", ip)[::2],
                         (200, b"app\n"))
        self.assertEqual(len(log_lines("app.log", ip)), 1)

        # a stolen key in the same request as a low payload: never sent on
        self.assertEqual(request(ERRPAGE, "/app/x?q=lowsig", ip, headers={
            "Authorization": "Bearer Cnry7Tok3nAbcdEfgh9Zq"})[0], 403)
        marker = fresh_ip()
        request(ERRPAGE, "/app/marker", marker)
        self.assertTrue(log_lines("app.log", marker))
        self.assertEqual(len(self.app_lines(ip)), 1)


class StaticSite(unittest.TestCase):
    """examples/static-site.conf: .php files score on a site without PHP,
    missing pages do not."""

    def states(self, ip):
        return [state_of(l) for l in log_lines("state.log", ip)]

    def test_sixth_php_probe_bans(self):
        ip = fresh_ip()
        paths = ["/p%d.php" % i for i in range(1, 71)] + ["/wp-admin/",
                                                          "/p72.php"]
        conn = http.client.HTTPConnection("127.0.0.1", STATIC, timeout=10)
        self.addCleanup(conn.close)
        answers = [request(STATIC, p, ip, conn=conn) for p in paths]
        self.assertEqual([a[0] for a in answers], [404] * 6 + [403] * 66)
        states = self.states(ip)
        self.assertEqual(states[4][1:4], ["trap", "25", "none"])
        self.assertEqual(states[5][1:4], ["trap", "30", "new"])
        self.assertEqual(states[6][1:4], ["ban", "30", "active"])

        # the site's own 404 page; nobody keeps it, nor the 403
        self.assertEqual(answers[0][2], b"custom 404\n")
        for status, headers, _ in (answers[0], answers[5], answers[6]):
            self.assertEqual(headers.get("cache-control"), "no-store", status)

        # another client is not concerned
        self.assertEqual(request(STATIC, "/", fresh_ip())[0], 200)

    def test_missing_pages_never_ban(self):
        ip = fresh_ip()
        for i in range(72):
            self.assertEqual(request(STATIC, "/missing%d" % i, ip)[0], 404)
        self.assertEqual(request(STATIC, "/", ip)[0], 200)
        self.assertEqual(self.states(ip)[-1][1:4], ["pass", "0", "none"])
        self.assertIsNone(request(STATIC, "/", ip)[1].get("cache-control"))

    def test_what_counts(self):
        for path, method, status, score, rule in (
                ("/page?f=a.php", "GET", 404, "0", "-"),
                ("/a.php", "HEAD", 404, "5", "trap:\\x5C.php[0-9]?$"),
                ("/A.PHP", "GET", 404, "5", "trap:\\x5C.php[0-9]?$"),
                ("/a.php7", "GET", 404, "5", "trap:\\x5C.php[0-9]?$"),
                ("/a.php.txt", "GET", 404, "0", "-"),
                ("/shell.php", "GET", 404, "10", "trap:/shell.php"),
                # answered in the rewrite phase, before mir4ge looks
                ("/a.php", "POST", 405, "-", "-")):
            with self.subTest(path=path, method=method):
                ip = fresh_ip()
                self.assertEqual(request(STATIC, path, ip, method=method)[0],
                                 status)
                state = self.states(ip)[-1]
                self.assertEqual(state[2], score, state)
                self.assertEqual(state[5], rule, state)
                if method == "POST":
                    self.assertEqual(state[1], "-")

    def test_dry_run(self):
        ip = fresh_ip()
        for i in range(8):
            self.assertEqual(request(STATIC, "/dry/p%d.php" % i, ip)[0], 404)
        self.assertEqual([s[1:4] for s in self.states(ip)][4:7],
                         [["dry_trap", "25", "none"], ["dry_trap", "30", "new"],
                          ["dry_ban", "30", "active"]])
        self.assertEqual(request(STATIC, "/", ip)[0], 200)


UA = "Mozilla/5.0 (mir4ge-test)"


class JsonLog(unittest.TestCase):
    """The JSON log of the README: fixed fields, nothing a client wrote,
    and whether the request went to the application."""

    FIELDS = ["time", "ip", "status", "mir4ge", "score", "ban", "canary",
              "mechanism", "upstream", "request_id", "server_name", "rule",
              "upstream_status"]

    def records(self, name, ip, count):
        """Records of log NAME for client IP, once COUNT of them are in."""
        deadline = time.time() + 5
        while True:
            out = []
            for line in read(name).splitlines():
                record = json.loads(line)
                self.assertEqual(list(record), self.FIELDS, line)
                if record["ip"] == ip:
                    out.append(record)
            if len(out) >= count or time.time() > deadline:
                return out
            time.sleep(0.02)

    @staticmethod
    def brief(records, *keys):
        return [tuple(r[k] for k in keys) for r in records]

    def test_fields_and_upstream(self):
        ip = fresh_ip()
        for path, status in (("/nothing", 404), ("/app/x", 200),
                             ("/app/s404", 404), ("/app/s500", 500)):
            with self.subTest(path=path):
                self.assertEqual(request(ERRPAGE, path, ip, ua='x"},"u":1')[0],
                                 status)
        self.assertEqual(
            self.brief(self.records("all.json", ip, 4),
                       "status", "mir4ge", "upstream"),
            [(404, "pass", 0), (200, "pass", 1), (404, "pass", 1),
             (500, "pass", 1)])
        self.assertNotIn('"u":1', read("all.json"))

        # what the application answered, and one id for each request
        first = self.records("all.json", ip, 4)
        self.assertEqual(self.brief(first, "upstream_status"), [("",), ("200",), ("404",), ("500",)])
        for r in first:
            self.assertRegex(r["request_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(len({r["request_id"] for r in first}), 4)

        # banned, then denied on the way to the application
        request(ERRPAGE, "/.env", ip)
        self.assertEqual(request(ERRPAGE, "/app/x", ip)[0], 403)
        self.assertEqual(
            self.brief(self.records("all.json", ip, 6)[4:],
                       "status", "mir4ge", "ban", "upstream"),
            [(404, "trap", "new", 0), (403, "ban", "active", 0)])

        # what caught them, as the error log has it
        self.assertEqual(self.brief(self.records("all.json", ip, 6)[4:], "mechanism", "rule"),
                         [("trap", "trap:/.env"), ("", "")])

        # the README's filter keeps the events only
        self.assertEqual(self.brief(self.records("events.json", ip, 2),
                                    "mir4ge"), [("trap",), ("ban",)])

        # a request mir4ge never saw: empty values, still valid JSON
        ip = fresh_ip()
        self.assertEqual(request(STATIC, "/a.php", ip, method="POST")[0], 405)
        self.assertEqual(
            self.brief(self.records("all.json", ip, 1), "status", "mir4ge",
                       "score", "ban", "canary", "upstream"),
            [(405, "", "", "", "", 0)])
        self.assertEqual(self.records("events.json", ip, 0), [])


    def test_nothing_a_client_wrote(self):
        """not the name it asked for, nor an id it sent; also with rules whose
        patterns need escaping"""
        ip, mark = fresh_ip(), "written-by-me"
        self.assertEqual(request(ERRPAGE, "/.env?%s" % mark, ip, ua=mark, headers={
            "Host": mark + ".example", "X-Request-ID": mark, "Referer": "http://%s/" % mark})[0], 404)
        got = self.records("all.json", ip, 1)[0]
        self.assertNotIn(mark, json.dumps(got))
        self.assertEqual((got["rule"], got["upstream_status"]), ("trap:/.env", ""))
        ip = fresh_ip()
        request(MAIN, "/?q=%24%7Bjndi:x%7D", ip)
        self.records("all.json", ip, 1)             # json.loads() took every line

    def test_mechanism_agrees_with_the_error_log(self):
        """the exporter counts from either: one hit, one line, the same word"""
        for port, path, ua in (
                (MAIN, "/.env", UA), (MAIN, "/low", UA), (MAIN, "/", "sqlmap/1.8"), (MAIN, "/", "LowUA"),
                (MAIN, "/?x=LowSig", UA), (BEHAVE, "/?q=%24%7Bjndi:x%7D", UA), (DRY, "/.env", UA),
                (DRY, "/", "sqlmap/1.8"), (RULES, "/?q=%24%7Bjndi:x%7D", UA), (RULES, "/app/.env", UA),
                (MAIN, "/", UA), (MAIN, "/missing", UA)):
            with self.subTest(port=port, path=path, ua=ua):
                ip = fresh_ip()
                request(port, path, ip, ua=ua)
                got = self.records("all.json", ip, 1)[0]
                said = re.findall(r"mir4ge: (\w+) key=%s score=\d+/\d+ banned=(\w+)" % re.escape(ip),
                                  read("error.log"))
                self.assertEqual([(got["mechanism"], "yes" if got["ban"] == "new" else "no")]
                                 if got["mechanism"] else [], said)


class Tarpit(unittest.TestCase):
    """mir4ge_tarpit delay=2s max=3, "mir4ge_action tarpit" in /tarpit/."""

    def banned(self):
        ip = fresh_ip()
        request(BEHAVE, "/?q=%24%7Bjndi:x%7D", ip)
        return ip

    def timed(self, ip, path="/tarpit/"):
        start = time.monotonic()
        status = request(BEHAVE, path, ip)[0]
        return status, time.monotonic() - start

    def test_banned_client_waits_then_connection_drops(self):
        ip = self.banned()
        status, took = self.timed(ip)
        self.assertEqual(status, CLOSED)
        self.assertGreaterEqual(took, 0.9)
        self.assertLess(took, 4)
        self.assertIn("444 ban 10", access_lines(ip)[-1])

    def test_clean_client_is_not_delayed(self):
        status, took = self.timed(fresh_ip(), "/tarpit/x")
        self.assertEqual(status, 404)
        self.assertLess(took, 0.5)

    def test_held_requests_are_capped(self):
        ip = self.banned()
        with ThreadPoolExecutor(16) as pool:
            results = list(pool.map(lambda _: self.timed(ip), range(16)))
        self.assertTrue(all(status == CLOSED for status, _ in results))
        quick = sum(1 for _, took in results if took < 0.8)
        # 2 workers x 3 held at most: the rest is dropped at once
        self.assertGreaterEqual(quick, 10, results)
        self.assertTrue(wait_error_log(
            r"\[warn\] .*mir4ge: tarpit full, 3 held by this worker: "
            r"dropping"))
        # and nginx keeps serving everybody else meanwhile
        self.assertEqual(request(BEHAVE, "/", fresh_ip())[0], 200)

    def test_clients_giving_up_free_their_place(self):
        ip = self.banned()
        socks = []
        for _ in range(12):
            s = socket.create_connection(("127.0.0.1", BEHAVE), 5)
            s.sendall(b"GET /tarpit/ HTTP/1.1\r\nHost: t\r\n"
                      b"X-Forwarded-For: " + ip.encode() + b"\r\n\r\n")
            socks.append(s)
        time.sleep(0.3)
        for s in socks:
            s.close()
        time.sleep(0.5)
        # had the counter leaked, both workers would be full now
        with ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda _: self.timed(ip), range(2)))
        for status, took in results:
            self.assertEqual(status, CLOSED)
            self.assertGreaterEqual(took, 0.9, results)


class Http2(unittest.TestCase):
    """The same protection over HTTP/2, where many requests, possibly of
    many clients (a CDN, a proxy), share one connection."""

    def banned(self, port=MAIN):
        ip = fresh_ip()
        if port == MAIN:
            request(MAIN, "/.env", ip)
        else:
            request(BEHAVE, "/?q=%24%7Bjndi:x%7D", ip)
        return ip

    def test_decoy_is_the_same_as_over_http1(self):
        # comparing the protocols must not give the honeypot away
        s1, h1, b1 = request(MAIN, "/.env", fresh_ip())
        with H2(MAIN) as c:
            s2, h2_, b2 = c.get("/.env", fresh_ip())
            r1 = request(MAIN, "/.env", fresh_ip(),
                         headers={"Range": "bytes=2-5"})
            r2 = c.get("/.env", fresh_ip(), headers=[("range", "bytes=2-5")])
        self.assertEqual((s2, b2), (s1, b1))
        self.assertEqual(s2, 200)
        for name in ("content-type", "content-length", "etag",
                     "last-modified", "accept-ranges", "server"):
            self.assertEqual(h2_.get(name), h1.get(name), name)
        self.assertEqual(set(h2_), set(h1) - {"connection", "keep-alive"})
        self.assertEqual((r2[0], r2[2]), (r1[0], r1[2]))
        self.assertEqual(r2[0], 206)

    def test_ban_crosses_protocols(self):
        ip = fresh_ip()
        with H2(MAIN) as c:
            self.assertEqual(c.get("/.env", ip)[0], 200)
        self.assertEqual(request(MAIN, "/deny/", ip)[0], 403)

        ip = self.banned()
        with H2(MAIN) as c:
            self.assertEqual(c.get("/deny/", ip)[0], 403)

    def test_every_stream_of_a_banned_client_is_stopped(self):
        ip = self.banned()
        with H2(MAIN) as c:
            sids = [c.send("/deny/", ip) for _ in range(20)]
            self.assertEqual([r[0] for r in c.wait(sids)], [403] * 20)
        lines = access_lines(ip)
        self.assertEqual(sum('HTTP/2.0" 403 ban ' in l for l in lines), 20)

    def test_close_resets_only_the_stream(self):
        # "close" resets the stream exactly as nginx's own "return 444"
        # does; the connection, and other clients on it, carry on
        ip = self.banned()
        with H2(MAIN) as c:
            plain = c.get("/off/444", fresh_ip())
            banned = c.get("/", ip)
            self.assertEqual(banned[0], RESET)
            self.assertEqual(banned, plain)
            self.assertEqual(c.get("/", fresh_ip())[0], 200)
            self.assertIsNone(c.goaway)
            self.assertFalse(c.closed)

    def test_tarpit_holds_the_stream_not_the_connection(self):
        ip = self.banned(BEHAVE)
        with H2(BEHAVE) as c:
            start = time.monotonic()
            held = c.send("/tarpit/", ip)
            others = [c.send("/", fresh_ip()) for _ in range(5)]
            self.assertEqual([r[0] for r in c.wait(others)], [200] * 5)
            self.assertLess(time.monotonic() - start, 0.8)
            self.assertFalse(c.done(held))

            self.assertEqual(c.wait([held])[0][0], RESET)
            self.assertGreaterEqual(c.streams[held]["done"] - start, 0.9)
            self.assertEqual(c.get("/", fresh_ip())[0], 200)
            self.assertIsNone(c.goaway)

    def test_tarpit_cap_counts_streams(self):
        # one connection is served by one worker: 3 streams are held, the
        # others are reset at once
        ip = self.banned(BEHAVE)
        with H2(BEHAVE) as c:
            start = time.monotonic()
            sids = [c.send("/tarpit/", ip) for _ in range(6)]
            self.assertEqual({r[0] for r in c.wait(sids)}, {RESET})
            took = sorted(c.streams[sid]["done"] - start for sid in sids)
            self.assertLess(took[2], 0.8, took)
            self.assertGreaterEqual(took[3], 0.9, took)

    def test_reset_streams_free_their_place(self):
        ip = self.banned(BEHAVE)
        with H2(BEHAVE) as c:
            sids = [c.send("/tarpit/", ip) for _ in range(3)]
            time.sleep(0.3)
            for sid in sids:
                c.reset(sid)
            time.sleep(0.3)
            # same connection, same worker: had a place leaked, these
            # would be reset at once
            start = time.monotonic()
            sids = [c.send("/tarpit/", ip) for _ in range(3)]
            c.wait(sids)
            took = [c.streams[sid]["done"] - start for sid in sids]
            self.assertGreaterEqual(min(took), 0.9, took)

    def test_dropped_connections_free_their_places(self):
        ip = self.banned(BEHAVE)
        conns = [H2(BEHAVE) for _ in range(4)]
        for c in conns:
            for _ in range(3):
                c.send("/tarpit/", ip)
        time.sleep(0.3)
        for c in conns:
            c.sock.close()
        time.sleep(0.5)
        # had the counter leaked, both workers would be full now
        conns = [H2(BEHAVE) for _ in range(2)]
        start = time.monotonic()
        sids = [c.send("/tarpit/", ip) for c in conns]
        for c, sid in zip(conns, sids):
            with c:
                self.assertEqual(c.wait([sid])[0][0], RESET)
                self.assertGreaterEqual(c.streams[sid]["done"] - start, 0.9)

    def test_signatures_in_headers(self):
        with H2(BEHAVE) as c:
            hit = [("x-api-version", "${jndi:ldap://x/a}")]
            self.assertEqual(c.get("/", fresh_ip(), headers=hit)[0], 403)
            # HTTP/2 sends cookies in pieces; nginx joins them first
            pieces = [("cookie", "a=1"), ("cookie", "b=${jndi:x}")]
            self.assertEqual(c.get("/", fresh_ip(), headers=pieces)[0], 403)
            pieces = [("cookie", "a=1"), ("cookie", "b=2")]
            self.assertEqual(c.get("/", fresh_ip(), headers=pieces)[0], 200)

    def test_404_burst_over_one_connection(self):
        ip = fresh_ip()
        with H2(BEHAVE) as c:
            sids = [c.send("/h2-missing-%d" % i, ip) for i in range(12)]
            statuses = [r[0] for r in c.wait(sids)]
            self.assertEqual(statuses[:5], [404] * 5)
            self.assertIn(403, statuses)
            self.assertTrue(wait_error_log(
                r"mir4ge: notfound key=%s score=10/10 banned=yes "
                % re.escape(ip)))
            self.assertEqual(c.get("/", ip)[0], 403)


class TarpitOverflow(unittest.TestCase):
    """overflow=deny: beyond the cap, nginx's bare 403 that nobody keeps.
    An nginx of its own with one worker holding one request."""

    PORT = 18090
    CONF = """
daemon off;
master_process on;
worker_processes 1;
error_log logs/error.log info;
pid logs/overflow.pid;
events { worker_connections 64; }
http {
    access_log off;
    http2 on;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    mir4ge_zone zone=overflow:1m;
    mir4ge_tarpit delay=6s max=1 overflow=deny;
    server {
        listen 127.0.0.1:%d;
        root html;
        error_page 403 /403.html;
        mir4ge zone=overflow;
        mir4ge_action tarpit;
        mir4ge_trap /trap;
        location / { }
    }
}
"""

    def test_deny_beyond_the_cap(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        with open(os.path.join(prefix, "conf", "nginx.conf"), "w") as f:
            f.write("load_module %s;\n%s" % (MODULE, for_this_nginx(self.CONF % self.PORT)))
        with open(os.path.join(prefix, "logs", "stderr.log"), "wb") as err:
            proc = subprocess.Popen([NGINX, "-p", prefix,
                                     "-c", "conf/nginx.conf"],
                                    stdout=err, stderr=err)
        try:
            deadline = time.time() + 30
            while True:
                try:
                    socket.create_connection(("127.0.0.1", self.PORT),
                                             1).close()
                    break
                except OSError:
                    self.assertTrue(time.time() < deadline
                                    and proc.poll() is None)
                    time.sleep(0.1)

            ip = fresh_ip()
            self.assertEqual(request(self.PORT, "/trap", ip)[0], 404)

            held = {}
            t = threading.Thread(target=lambda: held.update(
                status=request(self.PORT, "/", ip)[0]))
            t.start()
            time.sleep(0.5)

            for method in ("GET", "GET", "HEAD"):
                start = time.monotonic()
                status, headers, body = request(self.PORT, "/", ip,
                                                method=method)
                self.assertLess(time.monotonic() - start, 1)
                self.assertEqual(status, 403)
                self.assertEqual(headers.get("cache-control"), "no-store")
                if method == "GET":
                    self.assertIn(b"403 Forbidden", body)
                    self.assertNotIn(b"custom 403", body)
            with H2(self.PORT) as c:
                self.assertEqual(c.get("/", ip)[0], 403)

            t.join(10)
            self.assertEqual(held.get("status"), CLOSED)
        finally:
            proc.send_signal(signal.SIGQUIT)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        logs = slurp(os.path.join(prefix, "logs/error.log"))
        self.assertEqual(len(re.findall(
            r"mir4ge: tarpit full, 1 held by this worker: denying", logs)), 1)
        self.assertEqual(log_problems(logs), [])


class Reload(unittest.TestCase):
    """A reload must not wait for clients held in the tarpit, over either
    protocol, and must keep the bans.  It runs an nginx of its own with a
    long tarpit, so that a prompt exit cannot be mistaken for the end of the
    delay."""

    PORT = 18090
    CONF = """
daemon off;
master_process on;
worker_processes 1;
error_log logs/error.log info;
pid logs/reload.pid;
events { worker_connections 64; }
http {
    access_log off;
    http2 on;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    mir4ge_zone zone=reload:1m;
    mir4ge_tarpit delay=60s max=8;
    server {
        listen 127.0.0.1:%d;
        root html;
        mir4ge zone=reload;
        mir4ge_action tarpit;
        mir4ge_trap /trap;
        location / { }
        location /deny/ { mir4ge_action deny; }
    }
}
"""

    def test_reload_does_not_wait_for_the_tarpit(self):
        prefix = make_prefix()
        with open(os.path.join(prefix, "conf", "nginx.conf"), "w") as f:
            f.write("load_module %s;\n%s" % (MODULE, for_this_nginx(self.CONF % self.PORT)))
        with open(os.path.join(prefix, "logs", "stderr.log"), "wb") as err:
            proc = subprocess.Popen([NGINX, "-p", prefix,
                                     "-c", "conf/nginx.conf"],
                                    stdout=err, stderr=err)
        try:
            deadline = time.time() + 30
            while True:
                try:
                    socket.create_connection(("127.0.0.1", self.PORT),
                                             1).close()
                    break
                except OSError:
                    self.assertTrue(time.time() < deadline
                                    and proc.poll() is None)
                    time.sleep(0.1)

            ip = fresh_ip()
            self.assertEqual(request(self.PORT, "/trap", ip)[0], 404)

            ended = {}

            def hold_http1():
                try:
                    ended["status"] = request(self.PORT, "/", ip)[0]
                except OSError as e:
                    ended["status"] = repr(e)
                ended["at"] = time.monotonic()

            t = threading.Thread(target=hold_http1)
            t.start()
            with H2(self.PORT, timeout=30) as c:
                sid = c.send("/", ip)
                time.sleep(0.5)
                self.assertFalse(c.done(sid))
                hup = time.monotonic()
                proc.send_signal(signal.SIGHUP)
                status = c.wait([sid], timeout=30)[0][0]
                self.assertIn(status, (RESET, CLOSED))
                self.assertLess(c.streams[sid]["done"] - hup, 5)
            t.join(30)
            self.assertEqual(ended.get("status"), CLOSED)
            self.assertLess(ended["at"] - hup, 5)

            # the new worker answers, and the ban outlived the reload
            self.assertEqual(request(self.PORT, "/", fresh_ip())[0], 200)
            self.assertEqual(request(self.PORT, "/deny/", ip)[0], 403)
        finally:
            proc.send_signal(signal.SIGQUIT)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            logs = (slurp(os.path.join(prefix, "logs", "error.log"))
                    + slurp(os.path.join(prefix, "logs", "stderr.log")))
            shutil.rmtree(prefix, ignore_errors=True)
        # in particular no "open socket left in connection" from the old
        # worker: held clients were let go before it exited
        self.assertEqual(log_problems(logs), [])


class Fuzz(unittest.TestCase):
    """Hostile input must never crash a worker or corrupt memory
    (the sanitizer check at the end reads what happened inside)."""

    PIECES = ["/", "/", ".", "..", "a", "Z", "env", "git", "%2e", "%2E",
              "%2f", "%5c", "%0a", "%0d", "%22", "%25", "%ff", "%e2%80%ae",
              "~", "*", "?", "&", "=", ";", ":", "@", "!", "$", "'", "(",
              ")", "+", ",", "-", "_", "[", "]", "|", "^", "`", "{", "}"]

    def test_random_requests(self):
        import random
        rnd = random.Random(1234)
        ports = (MAIN, DRY, REWRITE, TINY, BEHAVE)
        for i in range(3000):
            path = "/" + "".join(rnd.choice(self.PIECES)
                                 for _ in range(rnd.randint(0, 120)))
            ua = "".join(chr(rnd.choice([c for c in range(0x20, 0x100)]))
                         for _ in range(rnd.choice((0, 5, 50, 1500))))
            ip = (fresh_ip() if i % 3 else
                  "2001:db8:f%x::%x" % (i, rnd.randint(1, 0xffff)))
            method = rnd.choice(("GET", "HEAD", "POST", "OPTIONS", "PUT"))
            try:
                request(rnd.choice(ports), path, ip, method=method, ua=ua,
                        body=b"x" * rnd.randint(0, 3000))
            except (http.client.HTTPException, OSError):
                pass        # nginx may answer 400 and close: that is fine

        self.assertEqual(request(MAIN, "/", fresh_ip())[0], 200)

    def test_random_http2(self):
        # odd headers, bodies, streams reset by the client at any moment,
        # connections dropped in the middle; no stream may be left hanging
        import random
        rnd = random.Random(4321)
        ports = (MAIN, DRY, BEHAVE)
        names = ("x-a", "cookie", "referer", "x-api-version", "accept",
                 "user-agent", "range", "if-none-match")
        banned = [fresh_ip() for _ in range(4)]
        for ip in banned:
            request(MAIN, "/.env", ip)
        c, hung = None, []
        for i in range(1500):
            if c is None or c.closed or c.goaway is not None:
                c = H2(rnd.choice(ports), timeout=5, strict=False)
            path = "/" + "".join(rnd.choice(self.PIECES)
                                 for _ in range(rnd.randint(0, 80)))
            hdrs = [(rnd.choice(names),
                     "".join(chr(rnd.randint(0x20, 0xff))
                             for _ in range(rnd.choice((0, 3, 40, 2000)))))
                    for _ in range(rnd.randint(0, 6))]
            ip = rnd.choice(banned) if i % 5 == 0 else fresh_ip()
            body = b"x" * rnd.randint(1, 3000) if rnd.random() < 0.2 else None
            try:
                sid = c.send(path, ip, method=rnd.choice(("GET", "HEAD",
                                                          "POST")),
                             headers=hdrs, body=body)
                fate = rnd.random()
                if fate < 0.15:
                    c.reset(sid)
                elif fate < 0.2:
                    c.sock.close()
                    c = None
                else:
                    c.wait([sid], timeout=5)
            except TimeoutError:
                hung.append(path)
                c.sock.close()
                c = None
            except (h2.exceptions.H2Error, OSError):
                c.sock.close()
                c = None
        self.assertEqual(hung, [])
        with H2(MAIN) as c:
            self.assertEqual(c.get("/", fresh_ip())[0], 200)


class Config(unittest.TestCase):
    """Invalid configurations must be refused by nginx -t."""

    HTTP = "mir4ge_zone zone=z:1m;\n"

    @classmethod
    def setUpClass(cls):
        # nginx -t also writes to the default error log: keep it apart
        cls.prefix = make_prefix()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.prefix, ignore_errors=True)

    def nginx_t(self, http="", server="", base_http=True):
        conf = ("load_module %s;\nerror_log stderr;\npid logs/t.pid;\n"
                "events {}\nhttp {\n%s%s"
                "server {\nlisten 127.0.0.1:18999;\nmir4ge zone=z;\n%s\n}\n}\n"
                % (MODULE, self.HTTP if base_http else "", http, server))
        path = os.path.join(self.prefix, "conf", "t.conf")
        with open(path, "w") as f:
            f.write(conf)
        p = subprocess.run([NGINX, "-t", "-p", self.prefix, "-c", "conf/t.conf"],
                           capture_output=True, text=True, timeout=60)
        return p.returncode, p.stderr

    def refused(self, expect, **kw):
        rc, err = self.nginx_t(**kw)
        self.assertNotEqual(rc, 0, err)
        self.assertIn(expect, err)
        self.assertNotIn("AddressSanitizer", err)

    def test_valid_minimal(self):
        rc, err = self.nginx_t(server="mir4ge_trap /.env;")
        self.assertEqual(rc, 0, err)

    def test_threshold_above_one_rule_warns(self):
        for threshold in (1000, 1001, 100000):
            with self.subTest(threshold=threshold):
                rc, err = self.nginx_t(
                    http="mir4ge_zone zone=w:1m threshold=%d;" % threshold)
                self.assertEqual(rc, 0, err)
                self.assertEqual("no rule bans on its own" in err,
                                 threshold > 1000, err)

    def test_shipped_rules_load(self):
        rc, err = self.nginx_t(server="""
            include mir4ge/rules/traps-common.conf;
            include mir4ge/rules/traps-appliances.conf;
            include mir4ge/rules/traps-wordpress.conf;
            include mir4ge/rules/traps-php.conf;
            include mir4ge/rules/traps-frameworks.conf;
            include mir4ge/rules/scanners-ua.conf;
        """)
        self.assertEqual(rc, 0, err)

    def test_quick_start_loads(self):
        conf = ("load_module %s;\nerror_log stderr;\npid logs/t.pid;\n"
                "events {}\nhttp {\ninclude mir4ge/http.conf;\n"
                "access_log logs/q.log mir4ge;\n"
                "server {\nlisten 127.0.0.1:18999;\n"
                "include mir4ge/server.conf;\n"
                "mir4ge_trap /my-own-trap;\n}\n}\n" % MODULE)
        with open(os.path.join(self.prefix, "conf", "q.conf"), "w") as f:
            f.write(conf)
        p = subprocess.run([NGINX, "-t", "-p", self.prefix, "-c", "conf/q.conf"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_trap_on_root_refused(self):
        self.refused('must not be "/" alone', server="mir4ge_trap /;")
        self.refused('must not be "/" alone', server="mir4ge_trap = /;")
        self.refused('must start with "/"', server="mir4ge_trap .env;")

    def test_bad_scores(self):
        for s in ("0", "1001", "abc", "", "-1"):
            with self.subTest(score=s):
                self.refused("invalid score",
                             server="mir4ge_trap /x score=%s;" % s)
        self.refused("invalid score", server='mir4ge_ua "x" score=0;')

    def test_missing_fake_file(self):
        self.refused("nope.txt",
                     server="mir4ge_trap = /x fake=mir4ge/fake/nope.txt;")

    def test_fake_needs_exact_trap(self):
        self.refused("needs an exact trap",
                     server="mir4ge_trap /x fake=mir4ge/fake/env.txt;")
        self.refused("needs an exact trap",
                     server='mir4ge_trap ~ "^/x" fake=mir4ge/fake/env.txt;')

    def test_fake_must_be_a_regular_file(self):
        self.refused("is not a regular file",
                     server="mir4ge_trap = /x fake=mir4ge/fake;")

    def test_fake_too_large(self):
        with open(os.path.join(self.prefix, "conf/mir4ge/fake/big.txt"),
                  "wb") as f:
            f.write(b"x" * 65537)
        self.refused("is too large",
                     server="mir4ge_trap = /x fake=mir4ge/fake/big.txt;")

    def test_header_injection_in_type_refused(self):
        self.refused("printable ASCII", server=(
            'mir4ge_trap = /x fake=mir4ge/fake/env.txt '
            '"type=text/plain\\r\\nX-Evil: 1";'))

    def test_type_requires_fake(self):
        self.refused('requires "fake="', server="mir4ge_trap /x type=text/a;")

    def bad_pattern(self, pattern):
        """what nginx itself says to it, in the words of the library it is
        built with (PCRE1 or PCRE2)"""
        rc, err = self.nginx_t(server='location ~ "%s" { }' % pattern)
        self.assertNotEqual(rc, 0)
        said = re.search(r"pcre2?_compile\(\) failed: .+ in \"%s\"" % re.escape(pattern), err)
        self.assertTrue(said, err)
        return said[0]

    def test_bad_regex(self):
        self.refused(self.bad_pattern("("), server='mir4ge_trap ~ "(";')
        self.refused(self.bad_pattern("["), server='mir4ge_ua "[";')

    def test_patterns_of_every_length(self):
        """nothing behind a pattern is taken for a part of it: PCRE1 reads a
        string up to its zero, and pools give memory as somebody left it"""
        rules = "".join('mir4ge_trap ~ "%s"; mir4ge_ua "%s"; mir4ge_sig "%s";' % (("x" * n,) * 3)
                        for n in range(1, 130))
        rc, err = self.nginx_t(server=rules)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("emerg", err)

    def test_missing_pattern_and_unknown_parameter(self):
        self.refused("missing trap pattern", server="mir4ge_trap =;")
        self.refused("invalid parameter", server="mir4ge_trap /x bogus=1;")

    def test_bad_zones(self):
        self.refused("is too small", http="mir4ge_zone zone=a:1k;")
        self.refused("invalid threshold",
                     http="mir4ge_zone zone=a:1m threshold=0;")
        self.refused("invalid ipv6_prefix",
                     http="mir4ge_zone zone=a:1m ipv6_prefix=200;")
        self.refused("invalid time", http="mir4ge_zone zone=a:1m ban=0s;")
        self.refused("invalid time", http="mir4ge_zone zone=a:1m window=31d;")
        self.refused('must have "zone"', http="mir4ge_zone threshold=5;")
        self.refused("duplicate zone", http="mir4ge_zone zone=z:1m;")
        self.refused("different use",
                     http="limit_req_zone $binary_remote_addr zone=z:1m "
                          "rate=1r/s;")

    def test_unknown_zone(self):
        self.refused('zero size shared memory zone "nope"',
                     server="location /a { mir4ge zone=nope; }")

    def test_signatures(self):
        rc, err = self.nginx_t(server='mir4ge_sig "x" in=args,uri score=3;'
                                      'mir4ge_sig "y";')
        self.assertEqual(rc, 0, err)
        self.refused('invalid place "body"', server='mir4ge_sig "x" in=body;')
        self.refused('empty "in="', server='mir4ge_sig "x" in=;')
        self.refused("invalid score", server='mir4ge_sig "x" score=0;')
        self.refused("invalid parameter", server='mir4ge_sig "x" foo;')
        self.refused(self.bad_pattern("("), server='mir4ge_sig "(";')

    def test_rule_names(self):
        rc, err = self.nginx_t(server='mir4ge_sig "x" name=log4shell.v2_a-b;'
                                      'mir4ge_ua "y" score=3 name=tool;')
        self.assertEqual(rc, 0, err)
        for bad in ("", "a/b", "a b", "\\x41", "x" * 33):
            with self.subTest(name=bad):
                self.refused("invalid name",
                             server='mir4ge_sig "x" "name=%s";' % bad)
        self.refused("invalid name", server='mir4ge_ua "x" name=;')
        self.refused("invalid parameter", server='mir4ge_ua "x" bogus=1;')

        # the tarpit's overflow
        for good in ("overflow=close", "overflow=deny max=2",
                     "delay=5s max=2 overflow=deny"):
            rc, err = self.nginx_t(http="mir4ge_tarpit %s;" % good)
            self.assertEqual(rc, 0, err)
        self.refused("invalid parameter",
                     http="mir4ge_tarpit overflow=403;")
        self.refused("is duplicate", http="mir4ge_tarpit overflow=deny;"
                                          "mir4ge_tarpit max=2;")

        # a location with signatures of its own and without the canary
        canary = 'mir4ge_sig "Cnry7Tok3nAbcdEfgh9Zq" name=canary;'
        rc, err = self.nginx_t(server=canary + 'location /api/ '
                                              '{ mir4ge_sig "x"; }')
        self.assertEqual(rc, 0, err)
        self.assertIn("its canary among them", err)
        self.assertIn('mir4ge_sig in location "/api/" replaces', err)
        rc, err = self.nginx_t(server=canary + 'location /api/ '
                                              '{ mir4ge_sig "x"; %s }' % canary)
        self.assertNotIn("its canary among them", err)

        # traps too, with or without PCRE
        rc, err = self.nginx_t(server="mir4ge_trap /a-7x name=secret;"
                                      "mir4ge_trap = /b score=1000 name=b;")
        self.assertEqual(rc, 0, err)
        for bad in ("", "a/b", "x" * 33):
            with self.subTest(trap_name=bad):
                self.refused("invalid name",
                             server='mir4ge_trap /a "name=%s";' % bad)

    def test_notfound(self):
        rc, err = self.nginx_t(server="mir4ge_notfound 50/10s score=5;"
                                      "location /a { mir4ge_notfound off; }")
        self.assertEqual(rc, 0, err)
        for bad in ("10", "0/10s", "10/0s", "10/2h", "x/10s", "10/",
                    "100001/1m"):
            with self.subTest(rate=bad):
                self.refused("invalid rate", server="mir4ge_notfound %s;" % bad)
        self.refused("invalid score",
                     server="mir4ge_notfound 5/1s score=1001;")
        self.refused('too many parameters with "off"',
                     server="mir4ge_notfound off score=5;")
        self.refused("is duplicate",
                     server="mir4ge_notfound 5/1s; mir4ge_notfound off;")

    def test_tarpit(self):
        rc, err = self.nginx_t(http="mir4ge_tarpit delay=5s max=10;",
                               server="mir4ge_action tarpit;")
        self.assertEqual(rc, 0, err)
        self.refused("invalid delay", http="mir4ge_tarpit delay=0s;")
        self.refused("invalid delay", http="mir4ge_tarpit delay=11m;")
        self.refused("invalid max", http="mir4ge_tarpit max=0;")
        self.refused("invalid parameter", http="mir4ge_tarpit foo=1;")
        self.refused("is duplicate",
                     http="mir4ge_tarpit max=5; mir4ge_tarpit max=6;")
        self.refused("is not allowed here", server="mir4ge_tarpit max=5;")

    def test_bad_mir4ge_values(self):
        self.refused("invalid parameter", server="location /a { mir4ge on; }")
        self.refused("invalid parameter",
                     server="location /a { mir4ge zone=; }")
        self.refused("is duplicate", server="mir4ge zone=z;")
        self.refused("invalid value", server="mir4ge_action drop;")
        self.refused("invalid address", server="mir4ge_allow 300.1.1.1;")


class Init(unittest.TestCase):
    """tools/mir4ge-init: every installation unique, still valid.  With the
    secret traps of an installation from before 0.2.0, which keeps them; what a new
    one gets is in ListedTraps."""

    def init(self, d, force=False, robots=None):
        if not os.path.exists(os.path.join(d, "local/secret-traps.conf")):
            before_0_2_0(d)
        env = dict(os.environ, MIR4GE_FORCE="1" if force else "0")
        args = ["--robots", robots] if robots else []
        p = subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init")]
                           + args + [d], capture_output=True, text=True,
                           env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def told(self, path):
        """the paths of a robots.txt of ours: the same ones in each of its two
        groups, and nothing else in it"""
        groups = [re.findall(r"^Disallow: (\S+)$", g, re.M) for g in slurp(path).split("\n\n")]
        self.assertEqual(len(groups), 2, slurp(path))
        self.assertEqual(groups[0], groups[1])
        self.assertEqual(slurp(path), "User-agent: *\n%s\nUser-agent: AdsBot-Google\n"
                         "User-agent: AdsBot-Google-Mobile\n%s" % (("".join("Disallow: %s\n" % p for p in groups[0]),) * 2))
        return groups[0]

    def test_git_head_is_as_old_as_the_config(self):
        """nginx makes the ETag of a file's age: that of the image would be the
        same on every site"""
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        head, config = (os.path.join(d, "fake", n) for n in ("git-HEAD.txt", "git-config.txt"))
        shipped = slurp(head)
        for _ in range(40):                         # until the branch is the shipped one
            with open(head, "w") as f:
                f.write(shipped)
            self.init(d, force=True)
            self.assertEqual(os.stat(head).st_mtime_ns, os.stat(config).st_mtime_ns)
            if slurp(head) == shipped:
                break
        self.assertEqual(slurp(head), shipped)
        # an installation of before is mended, and nothing else in it changes
        os.utime(head)
        secrets = slurp(os.path.join(d, "local/secret-traps.conf"))
        self.init(d)
        self.assertEqual(os.stat(head).st_mtime_ns, os.stat(config).st_mtime_ns)
        self.assertEqual((slurp(head), slurp(os.path.join(d, "local/secret-traps.conf"))), (shipped, secrets))

    def test_unique_decoys_and_secret_traps_that_load(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")

        self.init(d)
        files = ("fake/env.txt", "fake/git-config.txt", "local/secret-traps.conf")
        first = [slurp(os.path.join(d, f)) for f in files]
        self.assertNotEqual(first[0].encode(), fake("env.txt"))
        self.assertIn("already initialized", self.init(d))

        # new secrets; .git/config is drawn from a few hundred, may repeat
        self.init(d, force=True)
        second = [slurp(os.path.join(d, f)) for f in files]
        self.assertNotEqual(first[0], second[0])
        self.assertNotEqual(first[2], second[2])

        # decoys look old, like files nobody touched for a while
        age = time.time() - os.stat(os.path.join(d, "fake/env.txt")).st_mtime
        self.assertGreater(age, 19 * 86400)

        # 2 to 5 secret traps; robots.txt and the links show them with a
        # final "/", the traps catch them with or without it
        traps = re.findall(
            r"^mir4ge_trap (/[a-z0-9_-]+(?:/[a-z0-9]+)?) score=1000 name=secret;$",
            second[2], re.M)
        self.assertEqual(len(traps),
                         len(re.findall("^mir4ge_trap", second[2], re.M)))
        self.assertTrue(2 <= len(traps) <= 5, second[2])
        links = slurp(os.path.join(d, "local/hidden-links.html"))
        for t in traps:
            self.assertIn('href="%s/"' % t, links)
        self.assertNotIn("mir4ge", links)

        # a breadcrumb: a path only the decoy names
        crumb = re.search(r"^(?:TELESCOPE_PATH=|ADMIN_PATH=/|DJANGO_ADMIN_URL=)"
                          r"([a-z]+-[a-z0-9]{5,9})/?$", second[0], re.M).group(1)
        self.assertEqual(
            slurp(os.path.join(d, "local/breadcrumbs.conf")).splitlines()[-2:],
            ["mir4ge_trap = /%s score=1000 name=breadcrumb;" % crumb,
             "mir4ge_trap /%s/ score=1000 name=breadcrumb;" % crumb])
        for f in ("local/robots.txt", "local/hidden-links.html",
                  "local/secret-traps.conf", "local/canaries.conf"):
            self.assertNotIn(crumb, slurp(os.path.join(d, f)))

        # .git/HEAD names the branch of .git/config
        branch = re.search(r'\[branch "(\w+)"\]', second[1]).group(1)
        self.assertEqual(slurp(os.path.join(d, "fake/git-HEAD.txt")),
                         "ref: refs/heads/%s\n" % branch)

        # every random secret of the decoy is a canary, nothing else is
        canaries = slurp(os.path.join(d, "local/canaries.conf"))
        pattern = re.search(r'mir4ge_sig "\(\?-i\)([^"]+)" name=canary '
                            r'score=1000;', canaries).group(1)
        secrets = {t for t in re.findall(r"[A-Za-z0-9]{16,}", second[0])
                   if re.search(r"\d", t) and re.search(r"[A-Za-z]", t)}
        self.assertGreaterEqual(len(secrets), 4)
        self.assertEqual(set(pattern.split("|")), secrets)
        robots = slurp(os.path.join(d, "local/robots.txt"))
        for t in traps:
            self.assertIn("Disallow: %s/\n" % t, robots)

        conf = ("load_module %s;\nerror_log stderr;\npid logs/t.pid;\n"
                "events {}\nhttp {\ninclude mir4ge/http.conf;\n"
                "server {\nlisten 127.0.0.1:18999;\n"
                "include mir4ge/server.conf;\n}\n}\n" % MODULE)
        with open(os.path.join(prefix, "conf", "i.conf"), "w") as f:
            f.write(conf)
        p = subprocess.run([NGINX, "-t", "-p", prefix, "-c", "conf/i.conf"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)


    def test_older_installation_gets_canaries_head_and_instant_bans(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        robots = os.path.join(prefix, "html/robots.txt")
        with open(robots, "w") as f:
            f.write("User-agent: *\nDisallow: /admin/\n")
        self.init(d, robots=robots)

        # what older versions of mir4ge-init left behind
        traps_file = os.path.join(d, "local/secret-traps.conf")
        paths = re.findall(r"^mir4ge_trap (/\S+) ", slurp(traps_file), re.M)
        old = "# old\n" + "".join(
            "mir4ge_trap %s/%s;\n" % (p, " score=1000" if i % 2 else "")
            for i, p in enumerate(paths))
        with open(traps_file, "w") as f:
            f.write(old)
        for f in ("local/canaries.conf", "local/breadcrumbs.conf",
                  "fake/git-HEAD.txt"):
            os.remove(os.path.join(d, f))
        env, robots_before = slurp(os.path.join(d, "fake/env.txt")), slurp(robots)

        out = self.init(d, robots=robots)
        self.assertIn("secret traps now ban at once, named trap:secret", out)
        self.assertEqual(slurp(traps_file), "# old\n" + "".join(
            "mir4ge_trap %s score=1000 name=secret;\n" % p for p in paths))
        self.assertIn("name=breadcrumb",
                      slurp(os.path.join(d, "local/breadcrumbs.conf")))
        self.assertTrue(os.path.exists(os.path.join(d, "fake/git-HEAD.txt")))
        self.assertIn("name=canary", slurp(os.path.join(d, "local/canaries.conf")))
        # same decoys, same trap paths, robots.txt untouched
        self.assertEqual(slurp(os.path.join(d, "fake/env.txt")), env)
        self.assertEqual(slurp(robots), robots_before)
        self.assertIn("already initialized", self.init(d))

    def test_refuses_links_and_short_breadcrumbs(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)

        # a robots.txt that is a link (or has another name) is not written
        victim = os.path.join(prefix, "victim.conf")
        with open(victim, "w") as f:
            f.write("secret = 1\n")
        for make in (os.symlink, os.link):
            with self.subTest(link=make.__name__):
                robots = os.path.join(prefix, "html/robots-%s.txt"
                                      % make.__name__)
                make(victim, robots)
                env = dict(os.environ, MIR4GE_FORCE="0")
                p = subprocess.run(["sh", os.path.join(ROOT, "tools",
                                                       "mir4ge-init"),
                                    "--robots", robots, d],
                                   capture_output=True, text=True, env=env,
                                   timeout=60)
                self.assertEqual(p.returncode, 1)
                self.assertIn("not a plain file", p.stderr)
                self.assertEqual(slurp(victim), "secret = 1\n")

        # a short admin path put into the decoy by hand gets no trap
        env_file = os.path.join(d, "fake/env.txt")
        lines = [l for l in slurp(env_file).splitlines()
                 if not re.match(r"(TELESCOPE_PATH|ADMIN_PATH|"
                                 r"DJANGO_ADMIN_URL)=", l)]
        for value, trap in (("ADMIN_PATH=/v2", None),
                            ("ADMIN_PATH=/admin", None),
                            ("OTHER=1", None),
                            ("ADMIN_PATH=/ops/2x7k9q", None),
                            ("ADMIN_PATH=/_ops-2x7k9q", None),
                            ("ADMIN_PATH=/ops.2x7k9q", None),
                            ("DJANGO_ADMIN_URL=ops_2x7k", "/ops_2x7k"),
                            ("ADMIN_PATH=/ops-2x7k9q/", "/ops-2x7k9q")):
            with self.subTest(value=value):
                with open(env_file, "w") as f:
                    f.write("\n".join(lines + [value]) + "\n")
                p = subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init"), d],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertEqual("no breadcrumb trap: %s/fake/env.txt" % d in p.stderr, trap is None, p.stderr)
                self.assertNotIn("no canary", p.stderr)
                conf = slurp(os.path.join(d, "local/breadcrumbs.conf"))
                traps = re.findall(r"^mir4ge_trap .*$", conf, re.M)
                self.assertEqual(traps, [] if trap is None else [
                    "mir4ge_trap = %s score=1000 name=breadcrumb;" % trap,
                    "mir4ge_trap %s/ score=1000 name=breadcrumb;" % trap])

        # a decoy without a secret has no canary either, and the run says so
        with open(env_file, "w") as f:
            f.write("APP_ENV=production\nADMIN_PATH=/ops-2x7k9q\n")
        p = subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init"), d],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("no canary: %s/fake/env.txt" % d, p.stderr)
        self.assertNotIn("no breadcrumb", p.stderr)
        self.assertNotIn("mir4ge_sig", slurp(os.path.join(d, "local/canaries.conf")))

    def assert_one_run(self, d):
        """The decoy, its canaries and breadcrumb, the secret traps and the
        robots.txt and links that show them come from one and the same run,
        with nothing half written or left over."""
        env = slurp(os.path.join(d, "fake/env.txt"))
        self.assertNotEqual(env.encode(), fake("env.txt"))
        secrets = {t for t in re.findall(r"[A-Za-z0-9]{16,}", env)
                   if re.search(r"\d", t) and re.search(r"[A-Za-z]", t)}
        canary = re.search(r'^mir4ge_sig "\(\?-i\)([^"]+)" name=canary '
                           r'score=1000;$',
                           slurp(os.path.join(d, "local/canaries.conf")), re.M)
        self.assertEqual(set(canary.group(1).split("|")), secrets)

        crumb = re.search(r"^(?:TELESCOPE_PATH=|ADMIN_PATH=/|DJANGO_ADMIN_URL=)"
                          r"([a-z]+-[a-z0-9]{5,9})/?$", env, re.M).group(1)
        self.assertIn("mir4ge_trap = /%s score=1000 name=breadcrumb;" % crumb,
                      slurp(os.path.join(d, "local/breadcrumbs.conf")))

        traps = re.findall(r"^mir4ge_trap (\S+) score=1000 name=secret;$",
                           slurp(os.path.join(d, "local/secret-traps.conf")),
                           re.M)
        self.assertTrue(traps)
        shown = [t + "/" for t in traps]
        self.assertEqual(self.told(os.path.join(d, "local/robots.txt")), shown)
        self.assertEqual(re.findall(r'href="([^"]+)"', slurp(
            os.path.join(d, "local/hidden-links.html"))), shown)
        # every trap path shown is in the history --robots takes them out by
        self.assertLessEqual(set(shown), set(slurp(
            os.path.join(d, "local/robots-paths")).split()))
        config = slurp(os.path.join(d, "fake/git-config.txt"))
        branch = re.search(r'\[branch "(\w+)"\]', config).group(1)
        self.assertEqual(slurp(os.path.join(d, "fake/git-HEAD.txt")),
                         "ref: refs/heads/%s\n" % branch)
        # the decoys name one application, on one domain
        dom, app = re.search(r"^\turl = git@git\.(\w+):\w+/(\w+)\.git$",
                             config, re.M).groups()
        self.assertIn("%s.%s" % (app, dom), env)

        left = [f for sub in ("local", "fake")
                for f in os.listdir(os.path.join(d, sub))
                if f.endswith((".tmp", ".new", ".merged"))]
        self.assertEqual(left, [])

    def test_runs_at_once_agree(self):
        # containers sharing the directory may start at the same time
        script = os.path.join(ROOT, "tools", "mir4ge-init")
        env = dict(os.environ, MIR4GE_FORCE="0")
        for attempt in range(8):
            prefix = make_prefix()
            self.addCleanup(shutil.rmtree, prefix, True)
            d = os.path.join(prefix, "conf/mir4ge")
            before_0_2_0(d)
            runs = [subprocess.Popen(["sh", script, d], env=env,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)
                    for _ in range(6)]
            for p in runs:
                err = p.communicate(timeout=60)[1]
                self.assertEqual(p.returncode, 0, err)
            with self.subTest(attempt=attempt):
                self.assert_one_run(d)
                # one run made trap paths, the others found them
                shown = self.told(os.path.join(d, "local/robots.txt"))
                self.assertEqual(slurp(os.path.join(
                    d, "local/robots-paths")).split(), shown)

    def test_files_keep_their_mode(self):
        # canaries.conf and the decoys hold the secrets: a mode given to
        # keep them from other local users stays, rewritten or made anew
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)
        names = ("local/canaries.conf", "local/breadcrumbs.conf",
                 "local/secret-traps.conf", "fake/env.txt",
                 "fake/git-config.txt")
        for name in names:
            self.assertEqual(os.stat(os.path.join(d, name)).st_mode & 0o777,
                             0o644)
            os.chmod(os.path.join(d, name), 0o600)
        for force in (False, True):
            self.init(d, force=force)
            for name in names:
                with self.subTest(force=force, name=name):
                    self.assertEqual(
                        os.stat(os.path.join(d, name)).st_mode & 0o777, 0o600)
        self.assert_one_run(d)

    def test_runs_sharing_fake_and_local_only_agree(self):
        # two volumes, fake/ and local/, shared by containers that each have
        # a mir4ge directory of their own
        script = os.path.join(ROOT, "tools", "mir4ge-init")
        env = dict(os.environ, MIR4GE_FORCE="0")
        for attempt in range(8):
            prefix = make_prefix()
            self.addCleanup(shutil.rmtree, prefix, True)
            shared = os.path.join(prefix, "shared")
            os.makedirs(os.path.join(shared, "local"))
            shutil.move(os.path.join(prefix, "conf/mir4ge/fake"),
                        os.path.join(shared, "fake"))
            before_0_2_0(shared)
            dirs = []
            for i in range(3):
                d = os.path.join(prefix, "container%d" % i)
                os.makedirs(d)
                for sub in ("fake", "local"):
                    os.symlink(os.path.join(shared, sub), os.path.join(d, sub))
                dirs.append(d)
            runs = [subprocess.Popen(["sh", script, d], env=env,
                                     stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, text=True)
                    for d in dirs for _ in range(2)]
            for p in runs:
                err = p.communicate(timeout=60)[1]
                self.assertEqual(p.returncode, 0, err)
            with self.subTest(attempt=attempt):
                self.assert_one_run(dirs[0])
                shown = self.told(os.path.join(shared, "local/robots.txt"))
                self.assertEqual(slurp(os.path.join(
                    shared, "local/robots-paths")).split(), shown)

    def fake_tools(self, **scripts):
        """A directory to put first on PATH, holding these commands."""
        d = tempfile.mkdtemp(prefix="mir4ge-bin-")
        self.addCleanup(shutil.rmtree, d, True)
        for name, body in scripts.items():
            with open(os.path.join(d, name), "w") as f:
                f.write("#!/bin/sh\n" + body)
            os.chmod(os.path.join(d, name), 0o755)
        return d

    def init_with_path(self, d, path, force=False):
        env = dict(os.environ, MIR4GE_FORCE="1" if force else "0", PATH=path)
        return subprocess.run(["/bin/sh", os.path.join(ROOT, "tools",
                                                       "mir4ge-init"), d],
                              capture_output=True, text=True, env=env,
                              timeout=60)

    def test_warns_without_flock(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        before_0_2_0(d)
        bare = tempfile.mkdtemp(prefix="mir4ge-path-")
        self.addCleanup(shutil.rmtree, bare, True)
        for src in ("/usr/local/bin", "/usr/bin", "/bin"):
            for name in os.listdir(src) if os.path.isdir(src) else ():
                link = os.path.join(bare, name)
                if name != "flock" and not os.path.lexists(link):
                    os.symlink(os.path.join(src, name), link)
        p = self.init_with_path(d, bare)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("mir4ge-init: flock not found", p.stderr)
        self.assert_one_run(d)

    def test_modes_never_widen_when_copying_fails(self):
        # cp -p fails where the owner cannot be kept; cp may fail as well:
        # then the file is for its owner alone
        real = shutil.which("cp")
        modes = {"local/canaries.conf": 0o600, "local/secret-traps.conf": 0o640,
                 "fake/env.txt": 0o600, "local/robots.txt": 0o644}
        for case, body in (
                ("cp -p fails", 'case $1 in -p) exit 1;; esac\n'
                                'exec %s "$@"\n' % real),
                ("cp fails", "exit 1\n")):
            with self.subTest(case=case):
                prefix = make_prefix()
                self.addCleanup(shutil.rmtree, prefix, True)
                d = os.path.join(prefix, "conf/mir4ge")
                self.init(d)
                for name, mode in modes.items():
                    os.chmod(os.path.join(d, name), mode)
                tools = self.fake_tools(cp=body)
                p = self.init_with_path(d, tools + ":" + os.environ["PATH"],
                                        force=True)
                self.assertEqual(p.returncode, 0, p.stderr)
                for name, mode in modes.items():
                    got = os.stat(os.path.join(d, name)).st_mode & 0o777
                    self.assertEqual(got, mode & 0o700, name)
                self.assert_one_run(d)

    def test_robots_history_survives_copy_failure(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        robots = os.path.join(prefix, "html/robots.txt")
        with open(robots, "w") as f:
            f.write("User-agent: *\nDisallow: /manual/\n")
        self.init(d, robots=robots)
        history = os.path.join(d, "local/robots-paths")
        before = slurp(history).splitlines()
        self.assertTrue(before)

        tools = self.fake_tools(cp="exit 1\n")
        p = self.init_with_path(d, tools + ":" + os.environ["PATH"], force=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        current = self.told(os.path.join(d, "local/robots.txt"))
        self.assertTrue(current)
        self.assertEqual(slurp(history).splitlines(), before + current)

        self.init(d, robots=robots)
        self.assertCountEqual(re.findall(r"^Disallow: (\S+)$", slurp(robots),
                                         re.M), ["/manual/"] + current * 2)

    def test_a_failed_run_changes_nothing(self):
        # new decoy secrets written, then a step before any of them is in
        # place fails: the shuffle of the decoy, or the canaries made from it
        names = ("fake/env.txt", "fake/git-config.txt", "local/robots.txt",
                 "local/secret-traps.conf", "local/canaries.conf",
                 "local/breadcrumbs.conf", "local/robots-paths")
        for stage, scripts in (
                ("shuffle", dict(cat='for a; do case $a in *.tmp.new) exit 1;;'
                                     ' esac; done\nexec %s "$@"\n'
                                     % shutil.which("cat"))),
                ("canaries", dict(grep='case $1 in -oE) exit 2;; esac\n'
                                       'exec %s "$@"\n'
                                       % shutil.which("grep")))):
            with self.subTest(stage=stage):
                prefix = make_prefix()
                self.addCleanup(shutil.rmtree, prefix, True)
                d = os.path.join(prefix, "conf/mir4ge")
                self.init(d)
                before = {n: slurp(os.path.join(d, n)) for n in names}

                tools = self.fake_tools(**scripts)
                p = self.init_with_path(d, tools + ":" + os.environ["PATH"],
                                        force=True)
                self.assertNotEqual(p.returncode, 0)
                for n in names:
                    self.assertEqual(slurp(os.path.join(d, n)), before[n], n)

                # what it left holds the new secrets: never for more readers
                # than the files they were to replace
                for sub in ("fake", "local"):
                    for f in os.listdir(os.path.join(d, sub)):
                        if f.endswith((".tmp", ".tmp.new")):
                            mode = os.stat(os.path.join(d, sub, f)).st_mode
                            dest = os.path.join(d, sub, f.split(".tmp")[0])
                            wide = (os.stat(dest).st_mode & 0o077
                                    if os.path.exists(dest) else 0)
                            if f.endswith(".new"):
                                wide = 0
                            self.assertEqual(mode & 0o077 & ~wide, 0, f)

                # the next start, not forced, is not bothered by it
                self.init(d)
                self.assert_one_run(d)

    def test_a_run_cut_short_between_renames(self):
        # a forced run stopped after any of its renames (killed, a full
        # disk): the next start, not forced, leaves the files of one run
        real = shutil.which("mv")
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)
        os.unlink(os.path.join(d, "fake/git-HEAD.txt"))
        tools = self.fake_tools(mv='echo x >> "$(dirname "$0")/calls"\n'
                                   'exec %s "$@"\n' % real)
        p = self.init_with_path(d, tools + ":" + os.environ["PATH"], force=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        renames = len(slurp(os.path.join(tools, "calls")).split())
        self.assertEqual(renames, 9)

        for k in range(1, renames + 1):
            with self.subTest(stopped_after=k - 1):
                prefix = make_prefix()
                self.addCleanup(shutil.rmtree, prefix, True)
                d = os.path.join(prefix, "conf/mir4ge")
                self.init(d)
                os.unlink(os.path.join(d, "fake/git-HEAD.txt"))
                tools = self.fake_tools(mv='c="$(dirname "$0")/calls"\n'
                                           'echo x >> "$c"\n'
                                           '[ $(wc -l < "$c") -ne %d ] || exit 1\n'
                                           'exec %s "$@"\n' % (k, real))
                p = self.init_with_path(d, tools + ":" + os.environ["PATH"],
                                        force=True)
                self.assertNotEqual(p.returncode, 0)
                self.init(d)
                self.assert_one_run(d)

    def test_owner_and_group_kept_or_for_the_owner_alone(self):
        # the mode bits alone do not say who may read a file: its owner and
        # group do too
        if os.geteuid() != 0 or not shutil.which("setpriv"):
            self.skipTest("needs root and setpriv")
        modes = {"local/canaries.conf": 0o640, "local/secret-traps.conf": 0o640,
                 "fake/env.txt": 0o640, "local/robots.txt": 0o644}

        def setup():
            prefix = make_prefix()
            self.addCleanup(shutil.rmtree, prefix, True)
            os.chmod(prefix, 0o755)
            d = os.path.join(prefix, "conf/mir4ge")
            self.init(d)
            for top, dirs, files in os.walk(d):
                for f in [top] + [os.path.join(top, f) for f in files]:
                    os.chown(f, 4242, 4243)
            for name, mode in modes.items():
                os.chmod(os.path.join(d, name), mode)
            return d

        def check(d, uid, gid, owner_only):
            for name, mode in modes.items():
                st = os.stat(os.path.join(d, name))
                self.assertEqual((st.st_uid, st.st_gid), (uid, gid), name)
                self.assertEqual(st.st_mode & 0o777,
                                 mode & 0o700 if owner_only else mode, name)
            self.assert_one_run(d)

        with self.subTest(case="root, cp -p keeps them"):
            d = setup()
            self.init(d, force=True)
            check(d, 4242, 4243, False)

        with self.subTest(case="root, cp -p fails"):
            d = setup()
            tools = self.fake_tools(cp='case $1 in -p) exit 1;; esac\n'
                                       'exec %s "$@"\n' % shutil.which("cp"))
            p = self.init_with_path(d, tools + ":" + os.environ["PATH"],
                                    force=True)
            self.assertEqual(p.returncode, 0, p.stderr)
            check(d, 0, 0, True)

        # the owner, no longer in the group of the files: cp -p keeps the
        # owner, cannot keep the group and says nothing
        with self.subTest(case="owner out of the group"):
            d = setup()
            p = subprocess.run(
                ["setpriv", "--reuid=4242", "--regid=4244", "--clear-groups",
                 "sh", os.path.join(ROOT, "tools", "mir4ge-init"), d],
                capture_output=True, text=True, timeout=60,
                env=dict(os.environ, MIR4GE_FORCE="1"))
            self.assertEqual(p.returncode, 0, p.stderr)
            check(d, 4242, 4244, True)

    def run_init(self, d, robots):
        return subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init"),
                               "--robots", robots, d], capture_output=True,
                              text=True, env=dict(os.environ, MIR4GE_FORCE="0"),
                              timeout=60)

    @unittest.skipUnless(os.geteuid() == 0, "needs root to give files away")
    def test_robots_only_where_nobody_else_can_swap_it(self):
        # run as root on a robots.txt the application could swap for a link
        # between a check and the write: it would write where that points
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)

        def place(*dirs, owner=0, file_owner=0):
            path = prefix
            for name, mode in dirs:
                path = os.path.join(path, name)
                os.makedirs(path, exist_ok=True)
                os.chown(path, owner, owner)
                os.chmod(path, mode)
            robots = os.path.join(path, "robots.txt")
            with open(robots, "w") as f:
                f.write("User-agent: *\n")
            os.chown(robots, file_owner, file_owner)
            return robots

        refused = {
            "writable by all": place(("a", 0o777)),
            "writable by its group": place(("b", 0o775)),
            "the application's": place(("c", 0o755), owner=33),
            "below one writable by all": place(("d", 0o777), ("in", 0o755)),
            "sticky, the application's file": place(("e", 0o1777),
                                                    file_owner=33),
        }
        for why, robots in refused.items():
            with self.subTest(why=why):
                p = self.run_init(d, robots)
                self.assertEqual(p.returncode, 1, p.stdout)
                self.assertIn("others than root can change", p.stderr)
                self.assertEqual(slurp(robots), "User-agent: *\n")

        # only root can swap these: written
        for robots in (place(("f", 0o755)), place(("g", 0o1777)),
                       place(("h", 0o755), file_owner=33)):
            with self.subTest(robots=robots):
                p = self.run_init(d, robots)
                self.assertEqual(p.returncode, 0, p.stderr)
                self.assertIn("Disallow: ", slurp(robots))

    def test_way_back_to_0_1_3_and_up_again(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        robots = os.path.join(prefix, "html/robots.txt")
        with open(robots, "w") as f:
            f.write("User-agent: *\nDisallow: /admin/\n")
        self.init(d, robots=robots)
        traps = os.path.join(d, "local/secret-traps.conf")
        paths = re.findall(r"^mir4ge_trap (/\S+) score=1000 name=secret;$",
                           slurp(traps), re.M)
        self.assertTrue(paths)

        # the way back the README gives, then what 0.1.3 writes there
        subprocess.run(["sed", "-i", "s/ name=[A-Za-z0-9._-]*;/;/",
                        traps, os.path.join(d, "local/breadcrumbs.conf")],
                       check=True)
        text = slurp(robots)
        for path in paths:
            text = text.replace("Disallow: %s/\n" % path,
                                "Disallow: %s\n" % path)
        with open(robots, "w") as f:
            f.write(text)

        # and up again: named once more, each path once
        self.init(d, robots=robots)
        self.assertEqual(
            re.findall(r"^mir4ge_trap (/\S+) score=1000 name=secret;$",
                       slurp(traps), re.M), paths)
        lines = slurp(robots).splitlines()
        for path in paths:                          # in the two groups
            self.assertEqual([l for l in lines
                              if l.rstrip("/") == "Disallow: " + path],
                             ["Disallow: %s/" % path] * 2)
        self.assertEqual(lines.count("Disallow: /admin/"), 1)

    @staticmethod
    def rules(text, *names):
        """What a robots.txt says to a crawler, as Google documents it: the
        groups of the first of NAMES that has any, together; "*" is not added
        to them, and only for those who heed it"""
        groups, agents, open_ = {}, [], False
        for line in text.replace("\r", "").split("\n"):
            key, _, value = line.split("#")[0].partition(":")
            key, value = key.strip().lower(), value.strip()
            if key == "user-agent":
                agents = agents if open_ else []
                open_ = True
                name = re.match(r"[a-z_-]+|\*|", value.lower())[0]
                agents.append(name)
                groups.setdefault(name, [])
            elif key in ("allow", "disallow"):
                open_ = False
                for name in agents:
                    groups[name].append((key, value))
        for name in names:
            if name in groups:
                return groups[name]
        return None                                 # free to go anywhere

    ADS, MOBILE = ("adsbot-google",), ("adsbot-google-mobile",)
    CRAWLERS = [ADS, MOBILE, MOBILE + ADS, ("googlebot", "*"), ("bingbot", "*")]

    ROBOTS = {
        "one group": "User-agent: *\nDisallow: /cart/\n",
        "no end of line": "User-agent: *\nDisallow: /cart/",
        "windows": "User-agent: *\r\nDisallow: /cart/\r\n\r\nSitemap: https://a.example/s.xml\r\n",
        "empty": "",
        "comments only": "# nothing here\n",
        "sitemap only": "Sitemap: https://a.example/s.xml\n",
        "a group without rules at the end": "User-agent: *\nDisallow: /cart/\n\nUser-agent: GPTBot\n",
        "ads named": "User-agent: *\nDisallow: /cart/\n\nUser-agent: AdsBot-Google\nDisallow: /landing/old/\n",
        "ads named, other letters": "user-agent: adsbot-google/2.1 (+http://www.google.com/adsbot.html)\ndisallow: /\n",
        "both named": "User-agent: *\nUser-agent: AdsBot-Google\nUser-agent: AdsBot-Google-Mobile\nDisallow: /cart/\n",
        "only the mobile one": "User-agent: AdsBot-Google-Mobile\nDisallow: /m/\n\nUser-agent: *\nAllow: /\n",
        "only some": "User-agent: GPTBot\nDisallow: /\n\nUser-agent: CCBot\nDisallow: /\n",
        "a sitemap between two names": "User-agent: AdsBot-Google\nSitemap: https://a.example/s.xml\n"
                                       "User-agent: Bingbot\nDisallow: /members/\n",
        "a delay between two names": "User-agent: Googlebot\nCrawl-delay: 5\n\n# and\nUser-agent: Bingbot\n"
                                     "Crawl-delay: 9\nDisallow: /members/\nAllow: /members/new\n\nUser-agent: *\nDisallow:\n",
        "a sitemap behind the last name": "User-agent: *\nDisallow: /cart/\n\nUser-agent: Bingbot\nSitemap: https://a.example/s.xml\n",
        "a shop's": "# we use Shopify\nUser-agent: *\nDisallow: /admin\nDisallow: /cart\n\n"
                    "User-agent: adsbot-google\nDisallow: /checkouts/\n\nUser-agent: Nutch\nDisallow: /\n",
    }

    def test_robots_for_crawlers_of_ads(self):
        """who does not feel addressed by "*" is told of the traps, whatever
        the owner wrote stays, and nobody gets or loses another rule"""
        for name, before in self.ROBOTS.items():
            with self.subTest(robots=name):
                prefix = make_prefix()
                self.addCleanup(shutil.rmtree, prefix, True)
                d, robots = os.path.join(prefix, "conf/mir4ge"), os.path.join(prefix, "html/robots.txt")

                def text():
                    with open(robots, newline="") as f:
                        return f.read()
                with open(robots, "w", newline="") as f:
                    f.write(before)
                seen = []
                for force in (False, False, False, True, False):
                    self.init(d, force=force, robots=robots)
                    after = text()
                    paths = re.findall(r"^mir4ge_trap (/\S+) score=1000 name=secret;$",
                                       slurp(os.path.join(d, "local/secret-traps.conf")), re.M)
                    traps = [("disallow", p + "/") for p in paths]
                    for crawler in self.CRAWLERS:
                        old, new = self.rules(before, *crawler), self.rules(after, *crawler)
                        if crawler == self.MOBILE and self.rules(before, *self.ADS) is not None \
                                and self.rules(before, *self.MOBILE) is None:
                            self.assertIsNone(new)          # left to the owner's words for AdsBot
                            continue
                        self.assertIsNotNone(new, (crawler, after))
                        self.assertEqual([r for r in new if r in traps], traps, (crawler, after))
                        self.assertEqual([r for r in new if r not in traps], old or [], (crawler, after))
                    # line by line, what was there is there, in its place
                    rest = iter(after.replace("\r", "").split("\n"))
                    for line in before.replace("\r", "").rstrip("\n").split("\n"):
                        self.assertIn(line, rest)
                    self.assertEqual("\r\n" in before, "\r\n" in after)
                    self.assertEqual(after.count("\n") if "\r\n" in before else 0, after.count("\r\n"))
                    self.assertLessEqual(len(re.findall("(?mi)^user-agent: *adsbot-google *\r?$", after)), 1)
                    self.assertNotRegex(after, "(?i)mir4ge|trap|honeypot")
                    seen.append(after)
                self.assertEqual(seen[0], seen[1])
                self.assertEqual(seen[1], seen[2])
                self.assertEqual(seen[3], seen[4])
                self.assertNotEqual(seen[2], seen[3])       # new paths, and the old ones are gone
                old = set(re.findall(r"Disallow: (\S+)", seen[2])) - set(re.findall(r"(?i)disallow: *(\S+)", before))
                self.assertTrue(old)
                self.assertFalse(old & set(re.findall(r"Disallow: (\S+)", seen[3])))

    def test_robots_an_older_run_took_apart(self):
        """until 0.1.9 the paths went in front of a Sitemap or Crawl-delay, and
        whoever stood above it lost the rules below.  What the owner meant is
        not guessed: the message names the copy from before"""
        owner = "User-agent: Googlebot\nSitemap: https://a.example/s.xml\nUser-agent: Bingbot\nDisallow: /members/\n"
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d, robots = os.path.join(prefix, "conf/mir4ge"), os.path.join(prefix, "html/robots.txt")

        def run(text=None):
            if text is not None:
                with open(robots, "w") as f:
                    f.write(text)
            p = subprocess.run(["sh", os.path.join(ROOT, "tools/mir4ge-init"), "--robots", robots, d],
                               capture_output=True, text=True, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            return "robots.txt.orig" in p.stderr
        self.assertFalse(run(owner))
        whole = slurp(robots)
        self.assertEqual(slurp(os.path.join(d, "local/robots.txt.orig")), owner)
        self.assertIn(("disallow", "/members/"), self.rules(whole, "googlebot"))
        lines = "".join("Disallow: %s\n" % p for p in self.told(os.path.join(d, "local/robots.txt")))
        apart = owner.replace("Googlebot\n", "Googlebot\n" + lines).replace("Bingbot\n", "Bingbot\n" + lines)
        for _ in range(2):                                  # said every time, and left as it is
            self.assertTrue(run(apart))
            self.assertEqual(self.rules(slurp(robots), "googlebot"), self.rules(apart, "googlebot"))
            self.assertTrue(run())
        self.assertFalse(run(owner))                        # put back as it was: all is well
        self.assertEqual(slurp(robots), whole)
        # nothing to say where nobody shared a group
        self.assertFalse(run("User-agent: *\n%sSitemap: https://a.example/s.xml\n" % lines))
        self.assertFalse(run())

    def test_robots_of_an_older_installation(self):
        """local/robots.txt gets the group with the next run, unless somebody
        changed it; the traps stay the same"""
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)
        robots, traps = os.path.join(d, "local/robots.txt"), os.path.join(d, "local/secret-traps.conf")
        now, secret = slurp(robots), slurp(traps)
        for crawler in self.CRAWLERS:
            self.assertEqual(self.rules(now, *crawler), self.rules(now, "*"))
        old = now.split("\n\n")[0] + "\n"                 # as 0.1.9 wrote it
        self.assertNotIn("AdsBot", old)
        for text, want in ((old, now), (old + "Disallow: /mine/\n", None), ("", None), (now, None)):
            with self.subTest(text=text):
                with open(robots, "w") as f:
                    f.write(text)
                out = self.init(d)
                self.assertEqual(slurp(robots), text if want is None else want)
                self.assertEqual("AdsBot" in out, want is not None)
        self.assertEqual(slurp(traps), secret)

    @contextlib.contextmanager
    def serve(self, threshold):
        """nginx on a fresh mir4ge-init configuration with THRESHOLD, the
        site denying; yields its prefix, port, token and a secret trap"""
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)

        http_conf = os.path.join(d, "http.conf")
        conf = slurp(http_conf)
        self.assertIn("threshold=10 ", conf)
        with open(http_conf, "w") as f:
            f.write(conf.replace("threshold=10 ", "threshold=%d " % threshold))

        port = 18998
        with open(os.path.join(prefix, "conf", "i.conf"), "w") as f:
            f.write("load_module %s;\ndaemon off;\nworker_processes 1;\n"
                    "error_log logs/error.log info;\npid logs/i.pid;\n"
                    "events {}\nhttp {\ninclude mir4ge/http.conf;\n"
                    "log_format state '$remote_addr \"$request\" $status "
                    "$mir4ge_status $mir4ge_score $mir4ge_ban_state "
                    "$mir4ge_canary_hit $mir4ge_rule';\n"
                    "access_log logs/state.log state;\n"
                    "set_real_ip_from 127.0.0.1;\n"
                    "real_ip_header X-Forwarded-For;\n"
                    "server {\nlisten 127.0.0.1:%d;\nroot html;\n"
                    "include mir4ge/server.conf;\n"
                    "location / { mir4ge_action deny; }\n}\n}\n"
                    % (MODULE, port))
        with open(os.path.join(prefix, "logs", "stderr.log"), "wb") as err:
            proc = subprocess.Popen([NGINX, "-p", prefix, "-c", "conf/i.conf"],
                                    stdout=err, stderr=err)
        try:
            deadline = time.time() + 30
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    self.assertTrue(time.time() < deadline
                                    and proc.poll() is None)
                    time.sleep(0.1)

            env = slurp(os.path.join(d, "fake/env.txt"))
            token = re.search(r"INTERNAL_API_(?:TOKEN|KEY)=(\w+)", env).group(1)
            secret = re.findall(r"mir4ge_trap (/\S+) ", slurp(
                os.path.join(d, "local/secret-traps.conf")))[0] + "/"
            yield prefix, port, token, secret
        finally:
            proc.send_signal(signal.SIGQUIT)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        logs = slurp(os.path.join(prefix, "logs/error.log"))
        self.assertEqual(log_problems(logs), [])

    def test_secret_traps_and_canaries_ban_whatever_the_threshold(self):
        # a threshold no ordinary trap reaches alone
        with self.serve(500) as (prefix, port, token, secret):
            d = os.path.join(prefix, "conf/mir4ge")
            branch = re.search(r'\[branch "(\w+)"\]', slurp(
                os.path.join(d, "fake/git-config.txt"))).group(1)
            bearer = {"Authorization": "Bearer " + token}

            def state(ip, timeout=5):
                # logged after the answer: wait for a line per request sent
                deadline = time.time() + timeout
                while True:
                    with open(os.path.join(prefix, "logs/state.log")) as f:
                        lines = [l for l in f if l.startswith(ip + " ")]
                    if len(lines) >= _sent[ip] or time.time() > deadline:
                        return [state_of(l) for l in lines]
                    time.sleep(0.02)

            # the decoy HEAD; an ordinary trap does not ban at 500
            ip = fresh_ip()
            self.assertEqual(request(port, "/.git/HEAD", ip)[::2],
                             (200, ("ref: refs/heads/%s\n" % branch).encode()))
            self.assertEqual(request(port, "/", ip)[0], 200)

            # one hit on a secret trap bans, with or without the final "/";
            # it is named, whatever the path
            for path in (secret, secret.rstrip("/"), secret.upper() + "x"):
                with self.subTest(path=path):
                    ip = fresh_ip()
                    request(port, path, ip)
                    self.assertEqual(request(port, "/", ip)[0], 403)
                    self.assertEqual(state(ip)[0][1:6],
                                     ["trap", "1000", "new", "0", "trap:secret"])

            # so does the admin path the decoy names, and nothing else
            crumb = re.search(r"^mir4ge_trap = (/\S+) ", slurp(os.path.join(
                d, "local/breadcrumbs.conf")), re.M).group(1)
            ip = fresh_ip()
            request(port, crumb + "/", ip)
            self.assertEqual(request(port, "/", ip)[0], 403)
            self.assertEqual(state(ip)[0][1:6],
                             ["trap", "1000", "new", "0", "trap:breadcrumb"])

            # so does a stolen secret, in a header or in the query string
            ip = fresh_ip()
            self.assertEqual(request(port, "/api/me", ip, headers=bearer)[0],
                             403)
            self.assertEqual(request(port, "/", ip)[0], 403)
            ip = fresh_ip()
            self.assertEqual(request(port, "/?api_key=" + token, ip)[0], 403)
            # as it was written: a key in other letters opens nothing anyway
            ip = fresh_ip()
            self.assertEqual(request(port, "/?api_key=" + token.lower(), ip)[0],
                             200)

            # a client banned by a secret trap shows the secret it uses next
            ip = fresh_ip()
            request(port, secret, ip)
            self.assertEqual(request(port, "/", ip, headers=bearer)[0], 403)
            self.assertEqual(state(ip)[-1][1:6],
                             ["ban", "1000", "active", "1", "-"])

            # the secret on the decoy it came from: the decoy answers
            ip = fresh_ip()
            self.assertEqual(request(port, "/.env", ip, headers=bearer)[0], 200)
            self.assertEqual(state(ip)[-1][1:6],
                             ["trap", "1010", "new", "1", "trap:/.env"])

            # a SQL injection probe carrying the stolen key: banned by the key
            ip = fresh_ip()
            self.assertEqual(request(port, "/?id=1+union+select+1", ip,
                                     headers=bearer)[0], 403)
            self.assertEqual(state(ip)[-1][1:6],
                             ["ban", "1005", "new", "1", "sig:canary"])

            # an unknown token is nobody's business
            ip = fresh_ip()
            self.assertEqual(request(port, "/", ip, headers={
                "Authorization": "Bearer " + "a1" * 20})[0], 200)
            self.assertEqual(state(ip)[-1][1:6], ["pass", "0", "none", "0", "-"])

            # a page on https://<token>.example cannot ban its visitors:
            # browsers send host names in small letters, canaries tell case
            tokens = re.search(r'"\(\?-i\)([^"]+)"', slurp(os.path.join(
                d, "local/canaries.conf"))).group(1).split("|")
            self.assertIn(token, tokens)
            for t in tokens:
                self.assertRegex(t, "[A-Z]")
                self.assertRegex(t, "[a-z]")
                for name in ("Referer", "Origin"):
                    ip = fresh_ip()
                    self.assertEqual(request(port, "/", ip, headers={
                        name: "https://%s.example" % t.lower()})[0], 200)
                    self.assertEqual(state(ip)[-1][1:6],
                                     ["pass", "0", "none", "0", "-"])
                # the key as it was written still bans, in any header
                ip = fresh_ip()
                self.assertEqual(request(port, "/", ip, headers={
                    "X-Api-Key": t})[0], 403)

        logs = slurp(os.path.join(prefix, "logs/error.log"))
        self.assertIn('rule="canary"', logs)
        # what mir4ge writes; nginx adds the request line the client sent
        own = [l.split(", client: ")[0] for l in logs.splitlines()
               if "mir4ge:" in l]
        self.assertTrue(own)
        for line in own:
            self.assertNotIn(token, line)

    def test_no_rule_bans_on_its_own_above_1000(self):
        for threshold, banned in ((1000, True), (1001, False),
                                  (100000, False)):
            with self.subTest(threshold=threshold):
                with self.serve(threshold) as (prefix, port, token, secret):
                    ip = fresh_ip()
                    request(port, secret, ip)
                    self.assertEqual(request(port, "/", ip)[0],
                                     403 if banned else 200)
                    ip = fresh_ip()
                    request(port, "/api/me", ip, headers={
                        "Authorization": "Bearer " + token})
                    self.assertEqual(request(port, "/", ip)[0],
                                     403 if banned else 200)

                    # one request adds up its trap and signature points
                    ip = fresh_ip()
                    status = request(port, "/.svn/entries", ip, headers={
                        "Authorization": "Bearer " + token})[0]
                    self.assertEqual(status, 404)
                    self.assertEqual(request(port, "/", ip)[0],
                                     403 if threshold <= 1010 else 200)
                # nginx -c reports configuration warnings on stderr
                # until it has opened the configured error log
                logs = (slurp(os.path.join(prefix, "logs/stderr.log"))
                        + slurp(os.path.join(prefix, "logs/error.log")))
                self.assertEqual("no rule bans on its own" in logs,
                                 not banned)

    def test_robots_merge(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        robots = os.path.join(prefix, "html/robots.txt")
        original = ("User-agent: Googlebot\nAllow: /\n\n# the rest\n"
                    "User-agent: *\nUser-agent: Bingbot\nDisallow: /admin/\n"
                    "\nSitemap: https://example.com/sitemap.xml\n")
        with open(robots, "w") as f:
            f.write(original)

        def traps():
            conf = slurp(os.path.join(d, "local/secret-traps.conf"))
            return [p + "/" for p in re.findall(r"mir4ge_trap (/\S+) ", conf)]

        ads = "\nUser-agent: AdsBot-Google\nUser-agent: AdsBot-Google-Mobile\n"

        def expected(paths):
            lines = "".join("Disallow: %s\n" % p for p in paths)
            return original.replace("Googlebot\n", "Googlebot\n" + lines) \
                           .replace("Bingbot\n", "Bingbot\n" + lines) + ads + lines

        self.init(d, robots=robots)
        first = traps()
        self.assertEqual(slurp(robots), expected(first))
        self.assertNotIn("mir4ge", slurp(robots))

        # again: same file; forced: new paths replace the old ones
        self.init(d, robots=robots)
        self.assertEqual(slurp(robots), expected(first))
        self.init(d, force=True, robots=robots)
        self.assertNotEqual(traps(), first)
        self.assertEqual(slurp(robots), expected(traps()))

        # a robots.txt without groups gets one
        with open(robots, "w") as f:
            f.write("Sitemap: /s.xml\n")
        self.init(d, robots=robots)
        lines = "".join("Disallow: %s\n" % p for p in traps())
        self.assertEqual(slurp(robots), "Sitemap: /s.xml\n\nUser-agent: *\n" + lines + ads + lines)


class SharedPatterns(unittest.TestCase):
    """A pattern that stands in many places is compiled once.  Nobody may
    notice, except by the memory it takes."""

    PORT = 18997
    HEAD = """
load_module %s;
daemon off; worker_processes 2; pcre_jit on; error_log logs/error.log info; pid logs/p.pid;
events { worker_connections 512; }
http { access_log off; server_names_hash_max_size 4096; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;
mir4ge_zone zone=p:1m; %s
}
"""
    # the same text as a pattern of each kind: with a "~" capitals matter
    SITES = {"exact": "mir4ge_trap ~ /AbC;", "any": "mir4ge_trap ~* /AbC;", "sig": 'mir4ge_sig "/AbC" in=args;',
             "ua": 'mir4ge_ua "/AbC";', "off": "mir4ge_trap ~* /AbC; mir4ge off;",
             "own": "mir4ge_trap ~* /other;"}
    ASKED = (("/AbC", "x"), ("/abc", "x"), ("/?q=/abc", "x"), ("/", "z/abc"), ("/OTHER", "x"))
    HITS = {"exact": (1, 0, 0, 0, 0), "any": (1, 1, 0, 0, 0), "sig": (0, 0, 1, 0, 0), "ua": (0, 0, 0, 1, 0),
            "off": (0, 0, 0, 0, 0), "own": (0, 0, 0, 0, 1)}

    def setUp(self):
        self.prefix = make_prefix()
        self.addCleanup(shutil.rmtree, self.prefix, True)
        self.proc = None
        self.addCleanup(self.stop)

    def write(self, http):
        with open(os.path.join(self.prefix, "conf/p.conf"), "w") as f:
            f.write(self.HEAD % (MODULE, http))

    def sites(self, names, extra=""):
        self.write("".join("server { listen 127.0.0.1:%d; server_name %s; add_header X-Rule $mir4ge_rule always; %s"
                           " location / { %s try_files $uri /index.html; } }\n" % (
                               self.PORT, n, "" if n == "off" else "mir4ge zone=p; mir4ge_dry_run on;",
                               self.SITES[n]) for n in names) + extra)

    def start(self, before=()):
        """before: a command that becomes nginx"""
        with open(os.path.join(self.prefix, "logs/stderr.log"), "wb") as err:
            self.proc = subprocess.Popen([*before, NGINX, "-p", self.prefix, "-c", "conf/p.conf"], stderr=err)
        deadline = time.time() + 30
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.PORT), 1).close()
                return
            except OSError:
                self.assertIsNone(self.proc.poll(), slurp(os.path.join(self.prefix, "logs/stderr.log")))
                self.assertLess(time.time(), deadline)
                time.sleep(0.1)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGQUIT)
            self.proc.wait(30)

    def workers(self):
        with open("/proc/%d/task/%d/children" % (self.proc.pid, self.proc.pid)) as f:
            return set(f.read().split())

    def reload(self):
        before = self.workers()
        self.proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 30
        while self.workers() & before or len(self.workers()) != 2:
            self.assertLess(time.time(), deadline, slurp(os.path.join(self.prefix, "logs/error.log"))[-900:])
            time.sleep(0.05)

    def table(self):
        return {n: tuple(int(bool(request(self.PORT, path, fresh_ip(), ua=ua, headers={"Host": n})[1].get("x-rule")))
                         for path, ua in self.ASKED) for n in self.SITES}

    def test_each_place_keeps_its_own_meaning(self):
        names = list(self.SITES)
        self.sites(names)
        self.start()
        self.assertEqual(self.table(), self.HITS)
        for turn in range(1, len(names) + 1):               # whoever comes first compiles it
            self.sites(names[turn:] + names[:turn])
            self.reload()
            self.assertEqual(self.table(), self.HITS, turn)

    def test_reloads_under_traffic(self):
        """the patterns of the old configuration go with its workers"""
        names, wrong, done, count = list(self.SITES), [], threading.Event(), [0]
        self.sites(names)
        self.start()

        def ask():
            while not done.is_set():
                for host in ("exact", "any"):
                    status, headers, _ = request(self.PORT, "/abc", fresh_ip(), headers={"Host": host})
                    count[0] += 1
                    if (status, bool(headers.get("x-rule"))) != (200, host == "any"):
                        wrong.append((host, status, headers))
        threads = [threading.Thread(target=ask) for _ in range(3)]
        for t in threads:
            t.start()
        try:
            for n in range(12):
                self.sites(names if n % 2 else names[::-1],
                           "" if n % 3 else "server { listen 127.0.0.1:18998; mir4ge zone=p; mir4ge_trap ~ /n%d; }" % n)
                self.reload()
        finally:
            done.set()
            for t in threads:
                t.join()
        self.assertEqual(wrong[:3], [])
        self.assertGreater(count[0], 100)
        self.assertEqual(self.table(), self.HITS)

    def test_memory_does_not_grow_with_the_sites(self):
        def used(n, rules):
            self.write("".join("server { listen 127.0.0.1:%d; server_name s%d; mir4ge zone=p; %s }\n" % (
                self.PORT, i, rules) for i in range(n)))
            self.start(before)
            # nginx takes connections before it has compiled all patterns; with the
            # workers there, it has
            deadline = time.time() + 30
            while len(self.workers()) < 2:
                self.assertLess(time.time(), deadline)
                time.sleep(0.01)
            self.assertRegex(slurp("/proc/%d/cmdline" % self.proc.pid), "nginx")
            self.assertNotRegex(slurp("/proc/%d/status" % self.proc.pid), r"THP_enabled:\s+1")
            with open("/proc/%d/smaps_rollup" % self.proc.pid) as f:
                kb = sum(int(x) for x in re.findall(r"^(?:Private|Shared)_Dirty:\s+(\d+)", f.read(), re.M))
            self.stop()
            return kb
        rules = "".join("include mir4ge/rules/%s.conf;" % r for r in ("traps-common", "scanners-ua", "sigs-common"))
        # the kernel may hand out 2 MB at once, to one start and not to the next.  A
        # process that becomes nginx says no to that, for itself: PR_SET_THP_DISABLE
        before = [sys.executable, "-c", "import ctypes, os, sys\n"
                  "if ctypes.CDLL(None).prctl(41, 1, 0, 0, 0): sys.exit('prctl')\n"
                  "os.execv(sys.argv[1], sys.argv[1:])"]
        self.PER_SITE = (used(41, rules) - used(1, rules) - (used(41, "") - used(1, ""))) / 40
        self.assertLess(self.PER_SITE, 150, "KB for the rules of each more site")


class ListedTraps(unittest.TestCase):
    """mir4ge-init since 0.2.0: no traps in robots.txt, or, for who asks for
    them, paths that are only watched.  Who had secret traps keeps them."""

    PORT = 18993
    start, stop = SharedPatterns.start, SharedPatterns.stop

    def setUp(self):
        self.prefix = make_prefix()
        self.addCleanup(shutil.rmtree, self.prefix, True)
        self.proc = None
        self.addCleanup(self.stop)
        self.dir = os.path.join(self.prefix, "conf/mir4ge")
        self.robots = os.path.join(self.prefix, "html/robots.txt")

    def init(self, robots=False, force=False, d=None):
        p = subprocess.run(["sh", os.path.join(ROOT, "tools/mir4ge-init")] + (["--robots", self.robots] if robots else [])
                           + [d or self.dir], capture_output=True, text=True, timeout=60,
                           env=dict(os.environ, MIR4GE_FORCE="1" if force else "0"))
        self.assertEqual(p.returncode, 0, p.stderr)
        self.out, self.err = p.stdout, p.stderr
        return set(os.listdir(os.path.join(d or self.dir, "local")))

    def owner(self, text="User-agent: *\nDisallow: /own/\n"):
        with open(self.robots, "w") as f:
            f.write(text)

    def listed(self):
        return re.findall(r'^    "~\^/\+(\S+)\(\?:\[/\?\]\|\$\)" 1;$', slurp(os.path.join(self.dir, "local/listed.http")), re.M)

    def disallowed(self):
        return set(re.findall(r"^Disallow: /(\S+)/$", slurp(self.robots), re.M)) - {"own"}

    MARKERS = {".initialized", "canaries.conf", "breadcrumbs.conf"}

    def test_a_new_installation_has_none(self):
        self.assertEqual(self.init(), self.MARKERS)
        self.assertNotIn("traps:", self.out)
        self.assertEqual(self.init(), self.MARKERS)
        self.assertIn("already initialized", self.out)
        self.assertEqual(self.init(force=True), self.MARKERS)
        # and gets them when it asks, without new decoys
        env = slurp(os.path.join(self.dir, "fake/env.txt"))
        self.owner()
        self.init(robots=True)
        self.assertTrue(self.listed())
        self.assertEqual(slurp(os.path.join(self.dir, "fake/env.txt")), env)

    def test_no_line_in_robots_without_a_log_and_no_trap_at_all(self):
        self.owner()
        files = self.init(robots=True)
        self.assertEqual(files, self.MARKERS | {"listed.http", "robots.txt", "robots-paths", "robots.txt.orig"})
        paths = self.listed()
        self.assertTrue(2 <= len(paths) <= 5)
        self.assertEqual(self.disallowed(), set(paths))
        self.assertIn("volumes", self.err)
        rules = "".join(slurp(os.path.join(self.dir, "local", n)) for n in files if n.endswith(".conf"))
        self.assertFalse([p for p in paths if p in rules])
        self.assertNotIn("mir4ge", slurp(self.robots))
        # again: the same paths, once each, and no more warnings
        before = slurp(self.robots)
        for _ in range(3):
            self.init(robots=True)
            self.assertEqual((self.listed(), slurp(self.robots)), (paths, before))
            self.assertNotIn("volumes", self.err)
        # new ones take the place of the old
        self.init(robots=True, force=True)
        self.assertFalse(set(self.listed()) & set(paths))
        self.assertEqual(self.disallowed(), set(self.listed()))

    def test_containers_without_volumes(self):
        """each starts from the image: it adds paths, says so, and takes away nothing
        it does not know, the owner's lines least of all"""
        self.owner()
        seen = set()
        for n in range(3):
            shutil.rmtree(os.path.join(self.dir, "local"), True)
            self.init(robots=True)
            self.assertIn("cannot take these out again", self.err)
            seen |= set(self.listed())
            self.assertEqual(self.disallowed(), seen)
            self.assertIn("Disallow: /own/\n", slurp(self.robots))
            self.assertNotIn("secret-traps.conf", os.listdir(os.path.join(self.dir, "local")))

    def test_who_had_secret_traps_keeps_them(self):
        before_0_2_0(self.dir)
        self.owner()
        self.init(robots=True, force=True)
        files = {n: slurp(os.path.join(self.dir, "local", n)) for n in os.listdir(os.path.join(self.dir, "local"))}
        self.assertIn("score=1000 name=secret;", files["secret-traps.conf"])
        text = slurp(self.robots)
        for robots in (False, True):
            self.init(robots=robots)
            self.assertEqual({n: slurp(os.path.join(self.dir, "local", n)) for n in files}, files)
            self.assertNotIn("listed.http", os.listdir(os.path.join(self.dir, "local")))
            self.assertEqual(slurp(self.robots), text)
        # as UPGRADING.md says: their file away, then either nothing, or only a log
        old = self.disallowed()
        os.remove(os.path.join(self.dir, "local/secret-traps.conf"))
        self.init()
        self.assertEqual(slurp(self.robots), text)
        self.init(robots=True)
        self.assertEqual(self.disallowed(), set(self.listed()))
        self.assertFalse(old & self.disallowed())

    def test_what_the_file_says_decides(self):
        """traps are found in each way of writing that mir4ge-init names: one that is
        missed loses its line in robots.txt, and bans the crawlers that obey it"""
        traps = lambda text: re.findall(r"(?m)^mir4ge_trap /(\S+) score=1000 name=secret;$", text)
        path = os.path.join(self.dir, "local/secret-traps.conf")

        def fresh():
            shutil.rmtree(os.path.join(self.dir, "local"), True)
            before_0_2_0(self.dir)
            self.owner()
            self.init(robots=True, force=True)
            text = slurp(path)
            self.assertEqual(self.disallowed(), set(traps(text)))
            return text
        for how, write in (
                ("indented", lambda t: re.sub("(?m)^mir4ge_trap", " \t mir4ge_trap", t)),
                ("more blanks", lambda t: t.replace("mir4ge_trap ", "mir4ge_trap \t ")),
                ("quoted", lambda t: re.sub(r"(?m)^mir4ge_trap (\S+)", r'mir4ge_trap "\1"', t)),
                ("with the final /", lambda t: t.replace(" score=1000", "/ score=1000")),
                ("on one line", lambda t: " ".join(l for l in t.splitlines() if l[:1] != "#")),
                ("on several", lambda t: t.replace(" score=1000", "\n    score=1000")),
                ("a comment behind", lambda t: t.replace(";", ";   # mine"))):
            with self.subTest(how):
                old = fresh()
                with open(path, "w") as f:
                    f.write(write(old))
                changed, robots = slurp(path), slurp(self.robots)
                self.assertNotEqual(changed, old)
                self.init(robots=True)
                self.assertEqual((slurp(path), slurp(self.robots)), (changed, robots))
                self.assertFalse(os.path.exists(os.path.join(self.dir, "local/listed.http")))
        for how, write in (("empty", lambda t: ""), ("commented out", lambda t: t.replace("mir4ge_trap", "  # mir4ge_trap"))):
            with self.subTest(how):
                old = traps(fresh())
                with open(path, "w") as f:
                    f.write(write(slurp(path)))
                changed, robots = slurp(path), slurp(self.robots)
                for force in (False, True):
                    self.init(force=force)
                    self.assertFalse(traps(slurp(path)))
                    self.assertEqual(slurp(self.robots), robots)
                self.init(robots=True)
                self.assertEqual(slurp(path), changed)
                self.assertEqual(self.disallowed(), set(self.listed()))
                self.assertFalse(set(old) & self.disallowed())
        # one of them taken out: the others keep their lines, its own goes
        old = fresh()
        gone = traps(old)[0]
        with open(path, "w") as f:
            f.write(old.replace("mir4ge_trap /%s score" % gone, "#mir4ge_trap /%s score" % gone))
        self.init(robots=True)
        self.assertEqual(self.disallowed(), set(traps(old)) - {gone})

    def test_watched_and_never_judged(self):
        self.owner()
        self.init(robots=True)
        path = "/" + self.listed()[0]
        log = os.path.join(self.prefix, "logs/listed.log")
        with open(os.path.join(self.prefix, "conf/p.conf"), "w") as f:
            f.write("""load_module %s;
daemon off; worker_processes 1; error_log logs/error.log info; pid logs/p.pid; events {}
http { set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; include mir4ge/http.conf; include mir4ge/local/listed.http;
    access_log logs/all.log; access_log logs/listed.log mir4ge_listed if=$mir4ge_listed;
    server { listen 127.0.0.1:%d; include mir4ge/server.conf; root html;
        add_header X-S $mir4ge_score always; location / { try_files $uri /index.html; } } }
""" % (MODULE, self.PORT))
        self.start()
        ip, asked = fresh_ip(), [path, path + "/", path + "/x?y=1", path + "?z", "/" + path + "/"]
        for p in asked * 30:
            status, headers, _ = request(self.PORT, p, ip)
            self.assertEqual((status, headers.get("x-s")), (200, "0"))
        for p in ("/", path + "x", "/a" + path, "/robots.txt", "/?q=" + path):
            request(self.PORT, p, ip)
        time.sleep(0.2)
        lines = slurp(log).splitlines()
        self.assertEqual([re.match(r'\S+ %s 200 "(\S+)" "' % re.escape(ip), l)[1] for l in lines], asked * 30)
        self.assertNotIn("mir4ge: ", slurp(os.path.join(self.prefix, "logs/error.log")))


class RefuseAndRepeat(unittest.TestCase):
    """"refuse" of a signature: this request, not the address.  "repeat" of a
    zone: the same rule again is no new evidence.  Without them, all as before."""

    PORT = 18993
    A, B, C, D = ("mir4ge_trap /a/ score=10 name=a;", "mir4ge_ua bbb score=5 name=b;",
                  'mir4ge_sig "ccc" in=args score=5 name=c;', "mir4ge_trap /d/ score=10 name=d;")
    R = 'mir4ge_sig "jndi" in=args score=5 name=rce refuse;'
    ZONE = "threshold=100 ban=2s window=3s repeat=1"

    start, stop = SharedPatterns.start, SharedPatterns.stop
    workers, reload = SharedPatterns.workers, SharedPatterns.reload

    def setUp(self):
        self.prefix = make_prefix()
        self.addCleanup(shutil.rmtree, self.prefix, True)
        self.proc = None
        self.addCleanup(self.stop)

    def conf(self, *sites, zone=ZONE, more=""):
        """sites of (name, directives), each with a zone of its own if they say so"""
        with open(os.path.join(self.prefix, "conf/p.conf"), "w") as f:
            f.write("load_module %s;\ndaemon off; worker_processes 2; error_log logs/error.log info; pid logs/p.pid;\n"
                    "events { worker_connections 512; }\nhttp { access_log off; set_real_ip_from 127.0.0.1;"
                    " real_ip_header X-Forwarded-For; root html; mir4ge_action deny;\n"
                    "log_format app $remote_addr; mir4ge_zone zone=z:1m %s; mir4ge_zone zone=y:1m %s;\n"
                    "server { listen 127.0.0.1:18992; set_real_ip_from 127.0.0.1; access_log logs/app.log app;"
                    " location / { return 200 app; } }\n%s\n%s}\n" % (MODULE, zone, zone, more, "".join(
                        "server { listen 127.0.0.1:%d; server_name %s; add_header X-S $mir4ge_score always;"
                        " add_header X-St $mir4ge_status always; proxy_set_header X-Forwarded-For $remote_addr;"
                        " %s location / { try_files $uri /index.html; } location /app/ { proxy_pass http://127.0.0.1:18992; } }\n"
                        % (self.PORT, n, body) for n, body in sites)))
        if self.proc:
            self.reload()
        else:
            self.start()

    def ask(self, ip, path="/", host="s", ua="x", **headers):
        status, h, _ = request(self.PORT, path, ip, ua=ua, headers=dict(headers, Host=host))
        self.answer = h
        return status, int(h.get("x-s") or 0), h.get("x-st")

    def points(self, *a, **k):
        return self.ask(*a, **k)[1]

    def app_saw(self, ip):
        time.sleep(0.1)
        return slurp(os.path.join(self.prefix, "logs/app.log")).split().count(ip)

    def test_refused_is_not_banned(self):
        self.conf(("s", "mir4ge zone=z;" + self.R), zone="threshold=20 ban=2s window=30s repeat=1")
        ip = fresh_ip()
        self.assertEqual(self.ask(ip, "/app/?q=jndi"), (403, 5, "refused"))
        self.assertEqual(self.answer.get("cache-control"), "no-store")
        self.assertEqual(self.ask(ip, "/app/"), (200, 5, "pass"))
        for n in range(14):
            self.assertEqual(self.ask(ip, "/app/?q=jndi"), (403, 6 + n, "refused"))
        self.assertEqual(self.ask(ip, "/app/")[0], 200)
        self.assertEqual(self.ask(ip, "/app/?q=jndi"), (403, 20, "ban"))        # the points still count
        self.assertEqual(self.ask(ip, "/app/")[::2], (403, "ban"))
        self.assertEqual(self.app_saw(ip), 2)
        # an ordinary request, however often, is none of its business
        for _ in range(50):
            self.assertEqual(self.ask("192.0.2.1", "/?q=hello"), (200, 0, "pass"))

    def test_nothing_hides_a_payload(self):
        """not a weaker match in front, not a trap in stealth mode, not an error
        page of the application, not a canary, not another action"""
        self.conf(
            ("s", "mir4ge zone=z;" + self.C + 'mir4ge_sig "key7" name=canary score=1;' + self.R),
            ("trap", "mir4ge zone=z; mir4ge_stealth on; mir4ge_trap /app/t score=1;" + self.R),
            ("page", "mir4ge zone=z; error_page 403 404 = @app; location @app { proxy_pass http://127.0.0.1:18992; }" + self.R),
            ("own", "mir4ge zone=z; error_page 403 /403.html;" + self.R),
            ("tar", "mir4ge zone=z; mir4ge_action tarpit;" + self.R),
            ("lost", "mir4ge zone=z; error_page 404 = @app; location @app { proxy_pass http://127.0.0.1:18992; }"
                     " location /gone { return 404; } mir4ge_trap /gone/t score=1;" + self.R))
        ip = fresh_ip()
        self.assertEqual(self.ask(ip, "/app/?ccc&jndi"), (403, 5, "refused"))
        self.assertEqual(self.ask(ip, "/app/?ccc&key7&jndi")[::2], (403, "refused"))
        self.assertEqual(self.ask(ip, "/app/?ccc")[::2], (200, "scored"))
        self.assertEqual(self.app_saw(ip), 1)
        ip = fresh_ip()
        self.assertEqual(self.ask(ip, "/app/t?jndi", "trap")[::2], (404, "trap"))
        self.assertEqual(self.ask(ip, "/app/t", "trap")[::2], (200, "trap"))     # stealth, as before
        self.assertEqual(self.app_saw(ip), 1)
        ip = fresh_ip()
        self.assertEqual(self.ask(ip, "/?jndi", "page")[::2], (403, "refused"))
        self.assertEqual(request(self.PORT, "/?jndi", ip, headers={"Host": "own"})[::2], (403, b"custom 403\n"))
        self.assertEqual(self.ask(ip, "/?jndi", "tar")[::2], (403, "refused"))
        for path in ("/gone?jndi", "/gone/t?jndi"):
            self.assertIn(self.ask(ip, path, "lost")[0], (403, 404))
        self.assertEqual(self.app_saw(ip), 0)

    def test_refused_when_the_zone_is_full(self):
        self.conf(("s", "mir4ge zone=tiny;" + self.R), more="mir4ge_zone zone=tiny:32k threshold=100 repeat=1;")
        for n in range(600):
            self.assertEqual(self.ask("10.1.%d.%d" % (n // 250, n % 250 + 1), "/app/?jndi")[0], 403)

    def test_a_repeated_rule_is_one_point(self):
        self.conf(("s", "mir4ge zone=z;" + self.A))
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/a/%d" % n) for n in range(3)], [10, 11, 12])
        time.sleep(4.1)                                                         # after the window, in full
        self.assertEqual([self.points(ip, "/a/") for _ in range(2)], [10, 11])
        self.conf(("s", "mir4ge zone=y;" + self.A + self.D), zone="threshold=20 ban=2s window=30s repeat=1")
        ip = fresh_ip()
        self.points(ip, "/a/")
        self.points(ip, "/d/")
        self.assertEqual(self.ask(ip)[0], 403)
        time.sleep(3.1)                                                         # and after a ban
        self.assertEqual([self.points(ip, "/a/") for _ in range(2)], [10, 11])

    def test_each_rule_of_a_request_for_itself(self):
        self.conf(("s", "mir4ge zone=z;" + self.A + self.B + self.C + self.D
                   + 'mir4ge_sig "eee" in=args score=5 name=e; mir4ge_sig "fff" in=args score=5 name=f;'))
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/a/?ccc", ua="bbb") for _ in range(2)], [20, 23])
        ip = fresh_ip()
        self.assertEqual([self.points(ip, p) for p in ("/a/", "/a/?ccc")], [10, 16])
        # the new ones do not push out one that comes again in the same request
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/?" + x) for x in ("ccc", "eee", "fff")], [5, 10, 15])
        self.assertEqual(self.points(ip, "/a/?ccc", ua="bbb"), 15 + 10 + 5 + 1)

    def test_the_same_rule_wherever_it_stands(self):
        zone = "threshold=100 ban=2s window=60s repeat=1"
        sites = [("s", "mir4ge zone=z;" + self.A + self.B + self.C + self.D),
                 ("s2", "mir4ge zone=z;" + self.D + self.A), ("s3", "mir4ge zone=y;" + self.A)]
        self.conf(*sites, zone=zone)
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/a/", h) for h in ("s", "s2", "s3", "s3")], [10, 11, 10, 11])
        self.conf(("s", "mir4ge zone=z; mir4ge_trap /new/;" + self.D + self.C + self.B + self.A), zone=zone)
        self.assertEqual([self.points(ip, p) for p in ("/a/", "/?ccc", "/d/")], [12, 17, 27])

    def test_changing_repeat_with_a_reload(self):
        """what was hit is remembered to the end of the window, also while repeat is off"""
        ip, got = fresh_ip(), []
        for repeat in ("repeat=1", "repeat=3", "", "repeat=1"):
            self.conf(("s", "mir4ge zone=z;" + self.A), zone="threshold=100 ban=2s window=60s " + repeat)
            got.append(self.points(ip, "/a/"))
        self.assertEqual(got, [10, 13, 23, 24])
        # a rule first hit while it is off is not remembered
        ip, got = fresh_ip(), []
        for repeat in ("", "repeat=1", "repeat=1"):
            self.conf(("s", "mir4ge zone=z;" + self.A), zone="threshold=100 ban=2s window=60s " + repeat)
            got.append(self.points(ip, "/a/"))
        self.assertEqual(got, [10, 20, 21])

    def test_a_dry_run_refuses_nothing_and_counts_apart(self):
        rules = self.A + self.R
        self.conf(("s", "mir4ge zone=z; mir4ge_dry_run on;" + rules), ("s2", "mir4ge zone=z;" + rules))
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/a/") for _ in range(2)], [10, 11])
        self.assertEqual(self.ask(ip, "/app/?jndi"), (200, 16, "scored"))
        self.assertNotIn("cache-control", self.answer)
        self.assertEqual([self.points(ip, "/a/", "s2") for _ in range(2)], [10, 11])
        self.assertEqual(self.ask(ip, "/app/?jndi", "s2"), (403, 16, "refused"))

    def test_missing_pages_and_canaries_count_in_full(self):
        self.conf(("s", 'mir4ge zone=z; mir4ge_notfound 3/10s score=5; mir4ge_sig "key7" name=canary score=20;'
                        " location /n/ { }" + self.A))
        ip = fresh_ip()
        self.assertEqual(self.points(ip, "/a/"), 10)
        for _ in range(4):
            self.ask(ip, "/n/x")
        time.sleep(0.1)
        self.assertEqual(self.points(ip, "/a/"), 16)
        self.assertEqual([self.points(ip, "/?key7") for _ in range(2)], [36, 56])

    def test_without_them_as_before(self):
        self.conf(("s", "mir4ge zone=z;" + self.A + self.C), zone="threshold=100 ban=2s window=30s")
        ip = fresh_ip()
        self.assertEqual([self.points(ip, "/a/?ccc") for _ in range(3)], [15, 30, 45])

    def test_what_nginx_says_to_a_wrong_value(self):
        for zone, site, message in (("repeat=0", "", 'invalid repeat "repeat=0"'), ("repeat=1001", "", "invalid repeat"),
                                    ("repeat=x", "", "invalid repeat"), ("", 'mir4ge_sig "x" refuse=1;', "invalid parameter"),
                                    ("", "mir4ge_trap /x refuse;", "invalid parameter")):
            with open(os.path.join(self.prefix, "conf/t.conf"), "w") as f:
                f.write("load_module %s; events {} http { mir4ge_zone zone=z:1m %s; server { listen 127.0.0.1:%d; mir4ge zone=z; %s } }"
                        % (MODULE, zone, self.PORT, site))
            p = subprocess.run([NGINX, "-t", "-p", self.prefix, "-c", "conf/t.conf"], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0, zone + site)
            self.assertIn(message, p.stderr)

    def test_the_two_files_have_the_same_patterns(self):
        common, block = ([l for l in slurp(os.path.join(ROOT, "rules", n)).splitlines() if l.startswith("mir4ge_sig")]
                         for n in ("sigs-common.conf", "sigs-block.conf"))
        self.assertEqual([l.replace(" refuse;", ";") for l in block], common)
        self.assertEqual([re.search(r"name=([\w-]+) refuse;", l)[1] for l in block if "refuse" in l],
                         ["rce", "ssti", "lfi-ssrf"])


class NoStore(unittest.TestCase):
    """What only one client is told, no cache may keep: whatever page the site
    answers a ban with.  Everybody else's answers stay as they are."""

    PORT = 18993
    CONF = """
load_module %s;
daemon off; worker_processes 2; error_log logs/error.log info; pid logs/p.pid;
events { worker_connections 512; }
http { access_log off; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For; root html;
mir4ge_zone zone=n:1m threshold=10 ban=1h; mir4ge_zone zone=few:1m threshold=5 ban=1h;
mir4ge zone=n; mir4ge_action deny; mir4ge_trap /trap; mir4ge_ua badbot; mir4ge_sig "jndi" in=args;
proxy_cache_path cache keys_zone=c:1m; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $remote_addr;
server { listen 127.0.0.1:18994; mir4ge off; proxy_cache c; proxy_cache_key $host$uri; proxy_cache_valid any 1m;
    add_header X-Cache $upstream_cache_status always; location / { proxy_pass http://127.0.0.1:18993; } }
server { listen 127.0.0.1:18992; mir4ge off; add_header Cache-Control "public, max-age=60" always;
    location / { return 200 app; } location /no { return 403; } }
server { listen 127.0.0.1:18993; server_name plain; location /closed { deny all; } location /app/ { proxy_pass http://127.0.0.1:18992/; } }
server { listen 127.0.0.1:18993; server_name page; error_page 403 /403.html; location = /403.html { internal; expires 1h; } }
server { listen 127.0.0.1:18993; server_name home; error_page 403 =200 /403.html;
    location = /403.html { internal; expires 1h; add_header Cache-Control public always; } }
server { listen 127.0.0.1:18993; server_name app; error_page 403 = @app; location @app { proxy_pass http://127.0.0.1:18992; } }
server { listen 127.0.0.1:18993; server_name away; error_page 403 https://example.org/; }
server { listen 127.0.0.1:18993; server_name few; mir4ge zone=few; mir4ge_notfound 2/10s score=5; location /none/ { } }
server { listen 127.0.0.1:18993; server_name dry; mir4ge_dry_run on; }
server { listen 127.0.0.1:18993; server_name auth; location / { mir4ge_dry_run on; auth_request /auth; }
    location = /auth { mir4ge_dry_run off; proxy_pass http://127.0.0.1:18992/; } }
}
"""

    def setUp(self):
        self.prefix = make_prefix()
        self.addCleanup(shutil.rmtree, self.prefix, True)
        self.proc = None
        self.addCleanup(self.stop)
        with open(os.path.join(self.prefix, "conf/p.conf"), "w") as f:
            f.write(self.CONF % MODULE)
        self.start()

    start = SharedPatterns.start
    stop = SharedPatterns.stop

    def ask(self, host, path, ip, port=PORT, ua="x"):
        """status, every Cache-Control, the names of all headers, X-Cache"""
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        try:
            conn.request("GET", path, headers={"Host": host, "X-Forwarded-For": ip, "User-Agent": ua})
            r = conn.getresponse()
            r.read()
            return (r.status, r.headers.get_all("Cache-Control") or [], sorted(k for k, _ in r.getheaders()),
                    r.getheader("X-Cache"))
        finally:
            conn.close()

    def banned(self, host="plain"):
        ip = fresh_ip()
        self.assertEqual(self.ask(host, "/trap", ip)[0], 404)
        return ip

    def test_each_way_to_a_ban(self):
        self.assertEqual(self.ask("plain", "/", fresh_ip(), ua="badbot")[:2], (403, ["no-store"]))
        self.assertEqual(self.ask("plain", "/?q=jndi", fresh_ip())[:2], (403, ["no-store"]))
        ip = self.banned()
        for path in ("/", "/trap", "/closed", "/app/", "/none"):
            self.assertEqual(self.ask("plain", path, ip)[:2], (403, ["no-store"]), path)
        ip = fresh_ip()
        for _ in range(3):
            self.assertEqual(self.ask("few", "/none/x", ip)[:2], (404, []))
        time.sleep(0.2)
        self.assertEqual(self.ask("few", "/", ip)[:2], (403, ["no-store"]))

    def test_whatever_page_answers(self):
        ip = self.banned()
        self.assertEqual(self.ask("page", "/", ip)[:2], (403, ["no-store"]))
        # "expires" and an add_header of the owner's stand beside it
        status, cache, _, _ = self.ask("home", "/", ip)
        self.assertEqual(status, 200)
        self.assertEqual(sorted(cache), ["max-age=3600", "no-store", "public"])
        self.assertEqual(self.ask("app", "/", ip)[:2], (403, ["no-store"]))
        self.assertEqual(self.ask("away", "/", ip)[:2], (302, ["no-store"]))
        # asked in a subrequest, by a page that only watches
        self.assertEqual(self.ask("auth", "/", ip)[:2], (403, ["no-store"]))
        self.assertEqual(self.ask("auth", "/", fresh_ip())[:2], (200, []))

    def test_nobody_else_gets_it(self):
        ip = fresh_ip()
        self.assertEqual(self.ask("plain", "/", ip)[:2], (200, []))
        self.assertEqual(self.ask("plain", "/closed", ip)[:2], (403, []))
        self.assertEqual(self.ask("plain", "/app/no", ip)[:2], (403, ["public, max-age=60"]))
        dry = fresh_ip()
        for path in ("/trap", "/?q=jndi", "/"):
            self.assertEqual(self.ask("dry", path, dry)[1], [], path)

    def test_a_trap_looks_like_a_missing_page(self):
        trap, missing = self.ask("plain", "/trap", fresh_ip()), self.ask("plain", "/none", fresh_ip())
        self.assertEqual(trap, missing)
        self.assertEqual(trap[:2], (404, []))

    def test_a_cache_in_front(self):
        front = self.PORT + 1
        for host in ("plain", "page", "home", "app", "away", "auth"):
            with self.subTest(host=host):
                ip, other = self.banned(), fresh_ip()
                refused = self.ask(host, "/", ip, front)
                self.assertEqual(refused[3], "MISS")
                self.assertIn("no-store", refused[1])
                self.assertEqual((self.ask(host, "/", other, front)[0::3]), (200, "MISS"))
                # what is not about one client is kept as before
                # (the answer is with the client a moment before it is in the cache)
                deadline = time.time() + 5
                while self.ask(host, "/", fresh_ip(), front)[0::3] != (200, "HIT"):
                    self.assertLess(time.time(), deadline)
                    time.sleep(0.05)


class Zones(unittest.TestCase):
    """Bans in a zone that is full, tarpits of clients that left, and what a
    reload may change.  Each case has an nginx of its own."""

    HEAD = """
load_module %s;
daemon off; worker_processes 1; error_log logs/error.log info; pid logs/z.pid;
events { worker_connections 1024; }
http { access_log off; keepalive_timeout 3s; set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;
%s
}
"""

    def write(self, http):
        with open(os.path.join(self.prefix, "conf/z.conf"), "w") as f:
            f.write(self.HEAD % (MODULE, http))

    @contextlib.contextmanager
    def nginx(self, http):
        self.prefix = make_prefix()
        self.proc = None
        try:
            self.start(http)
            yield
        finally:
            if self.proc:
                self.stop()
            shutil.rmtree(self.prefix, True)

    def start(self, http, port=18994):
        self.write(http)
        with open(os.path.join(self.prefix, "logs/stderr.log"), "wb") as err:
            self.proc = subprocess.Popen([NGINX, "-p", self.prefix, "-c", "conf/z.conf"], stderr=err)
        deadline = time.time() + 30
        while True:
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                return
            except OSError:
                self.assertLess(time.time(), deadline)
                self.assertIsNone(self.proc.poll(), slurp(os.path.join(self.prefix, "logs/stderr.log")))
                time.sleep(0.1)

    def stop(self):
        self.proc.send_signal(signal.SIGQUIT)
        try:
            self.proc.wait(15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        logs = slurp(os.path.join(self.prefix, "logs/stderr.log")) + slurp(os.path.join(self.prefix, "logs/error.log"))
        logs = "\n".join(l for l in logs.split("\n") if "has ipv6_prefix=" not in l)
        self.assertEqual(log_problems(logs), [], [l for l in logs.split("\n") if "[emerg]" in l])

    def workers(self):
        with open("/proc/%d/task/%d/children" % (self.proc.pid, self.proc.pid)) as f:
            return set(f.read().split())

    def reload(self, http, works=True):
        before = self.workers()
        self.write(http)
        self.proc.send_signal(signal.SIGHUP)
        if not works:
            time.sleep(1.5)
            self.assertEqual(self.workers(), before)
            return
        deadline = time.time() + 15
        while self.workers() & before or not self.workers():
            self.assertLess(time.time(), deadline)
            time.sleep(0.1)

    def many(self, path, addresses):
        conn = http.client.HTTPConnection("127.0.0.1", 18994, timeout=20)
        for ip in addresses:
            conn.request("GET", path, headers={"X-Forwarded-For": ip})
            conn.getresponse().read()
        conn.close()

    FULL = """
    mir4ge_zone zone=z:64k threshold=10 ban=%s window=10m;
    server { listen 127.0.0.1:18994;
        location / { mir4ge zone=z; mir4ge_action deny; mir4ge_trap /.git/; mir4ge_trap /five score=5;
                     mir4ge_notfound 50/10s score=1; root html; try_files /none =404; } }
    server { listen 127.0.0.1:18995; mir4ge zone=z; mir4ge_action deny; root html; try_files /plainfile =404; }
"""

    def banned(self, addresses):
        return sum(request(18995, "/", ip)[0] == 403 for ip in addresses)

    @staticmethod
    def net(n, count):
        return ["10.%d.%d.%d" % (n, i >> 8, i & 255) for i in range(count)]

    def test_a_crowd_does_not_push_bans_out(self):
        bans = self.net(1, 150)
        for path in ("/none", "/five"):
            with self.subTest(path=path):
                with self.nginx(self.FULL % "1h"):
                    self.many("/.git/x", bans)
                    self.assertEqual(self.banned(bans), 150)
                    self.many(path, self.net(2, 3000))
                    self.assertEqual(self.banned(bans), 150)

    def test_bans_of_two_lengths(self):
        """after a reload with another "ban=": those that are over go, wherever
        they are"""
        long, short = self.net(1, 150), self.net(3, 200)
        for first, second in (("1h", "1s"), ("1s", "1h")):
            with self.subTest(first=first):
                with self.nginx(self.FULL % first):
                    self.many("/.git/x", long if first == "1h" else short)
                    self.reload(self.FULL % second)
                    self.many("/.git/x", short if first == "1h" else long)
                    time.sleep(2.1)
                    self.many("/.git/x", self.net(4, 100))
                    self.assertEqual(self.banned(long), 150)

    def test_a_zone_full_of_bans_takes_new_ones(self):
        with self.nginx(self.FULL % "1h"):
            self.many("/.git/x", self.net(1, 3000))
            last = self.net(5, 20)
            self.many("/.git/x", last)
            self.assertEqual(self.banned(last), 20)

    def test_error_pages_with_another_status(self):
        """refused is refused, and the application does not see it"""
        # what "error_page 404 ... @app" makes of a missing page and of a trap,
        # and whether the application is asked about the trap
        want = {"=200": (200, 200, True), "=302": (302, 302, True), "": (404, 404, True), "=": (200, 404, False)}
        for status, protocol in itertools.product(want, ("1.1", "2") if HTTP2 else ("1.1",)):
            with self.subTest(status=status, protocol=protocol):
                missing, trap, asked = want[status]
                with self.nginx("""
    log_format app '$request_uri';
    mir4ge_zone zone=z:64k;
    server { listen 127.0.0.1:18994; %s mir4ge zone=z; mir4ge_action deny; mir4ge_trap /.git/; mir4ge_sig jndi;
        error_page 404 %s @app; location @app { proxy_pass http://127.0.0.1:18995; }
        location ~ /\\. { return 404; } location / { root html; } }
    server { listen 127.0.0.1:18995; access_log logs/app.log app; root html; try_files /plainfile =404; }
""" % ("http2 on;" if protocol == "2" else "", status)):
                    def ask(path, ip):
                        if protocol == "1.1":
                            r = request(18994, path, ip)
                        else:
                            with H2(18994) as c:
                                r = c.get(path, ip)
                        self.assertGreater(len(r[2]), 0, path)          # never without an answer
                        return r[0]
                    self.assertEqual(ask("/.none", "10.9.0.1"), missing)
                    self.assertEqual(ask("/.git/a", "10.9.0.2"), trap)
                    self.assertEqual(ask("/.git/a?x=jndi", "10.9.0.3"), 404)
                    self.assertEqual(ask("/.last", "10.9.0.4"), missing)
                    # the requests before and after are in the log: it is no accident
                    # that the refused one is not
                    log, deadline = os.path.join(self.prefix, "logs/app.log"), time.time() + 5
                    while "/.last" not in slurp(log) and time.time() < deadline:
                        time.sleep(0.05)
                    self.assertEqual(slurp(log).split(), ["/.none"] + ["/.git/a"] * asked + ["/.last"])

    def test_a_client_that_left_holds_no_place_in_the_tarpit(self):
        for listen, wait in (("127.0.0.1:18994", 0), ("127.0.0.1:18994", 0.05), ("127.0.0.1:18994 deferred", 0.05)):
            with self.subTest(listen=listen, wait=wait):
                with self.nginx("""
    mir4ge_zone zone=z:64k; mir4ge_tarpit delay=60s max=5 overflow=deny;
    server { listen %s; mir4ge zone=z; mir4ge_action tarpit; mir4ge_trap /.git/; root html; }
""" % listen):
                    request(18994, "/.git/x", "10.9.0.1")
                    for _ in range(20):
                        s = socket.create_connection(("127.0.0.1", 18994))
                        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 10.9.0.1\r\n\r\n")
                        time.sleep(wait)
                        s.close()
                    time.sleep(0.5)                         # much less than the delay
                    held = []
                    for _ in range(5):                      # all five places are free
                        s = socket.create_connection(("127.0.0.1", 18994))
                        s.settimeout(0.3)
                        s.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 10.9.0.1\r\n\r\n")
                        with self.assertRaises(socket.timeout):
                            s.recv(1)
                        held.append(s)
                    self.assertEqual(request(18994, "/", "10.9.0.1")[0], 403)          # and the sixth is not
                    for s in held:
                        s.close()

    def test_another_ipv6_prefix_needs_another_zone(self):
        conf = """
    mir4ge_zone zone=%s:64k ban=1h ipv6_prefix=%d;
    server { listen 127.0.0.1:18994; mir4ge zone=%s; mir4ge_action deny; mir4ge_trap /.git/; root html;
             try_files /plainfile =404; }
"""
        bad, other, free = "2001:db8:5::1", "2001:db8:6:9::1", "2001:db8:5:77::1"
        look = lambda: [request(18994, "/", ip)[0] for ip in (bad, other, free)]
        with self.nginx(conf % ("z", 64, "z")):
            for ip in (bad, other):
                request(18994, "/.git/x", ip)
            self.assertEqual(look(), [403, 403, 200])
            self.reload(conf % ("z", 64, "z"))
            self.assertEqual(look(), [403, 403, 200])
            self.reload(conf % ("z", 48, "z"), works=False)
            self.assertEqual(look(), [403, 403, 200])
            self.assertIn("has ipv6_prefix=48 while previously it had 64", slurp(os.path.join(self.prefix, "logs/error.log")))
            self.reload(conf % ("y", 48, "y"))              # a new name: a new start
            self.assertEqual(look(), [200, 200, 200])
            request(18994, "/.git/x", bad)
            self.assertEqual(look(), [403, 200, 403])       # one /48 now


class Modes(unittest.TestCase):
    """conf/modes.conf with detect.conf and block.conf, on what mir4ge-init
    wrote.  An nginx of its own, with one worker."""

    DETECT, BLOCK, OFF, OLD, APP = 18981, 18982, 18983, 18984, 18985
    SITE = """
        root html;
        location / { try_files $uri $uri/ =404; }
        location /app/ { proxy_pass http://127.0.0.1:18985; }
        location /front/ { try_files $uri /app/front; }
        location /page/ { ssi on; default_type text/html; alias html/ssi/; }
        # not a word of mir4ge-init: a secret trap could be in it
        location /members/ { auth_basic x; auth_basic_user_file none; }
        location ~ /\\.(?!well-known/) { deny all; }
        error_page 404 /404.html;
    """
    CONF = """
load_module %s;
daemon off; worker_processes 1; error_log logs/error.log info; pid logs/m.pid;
events {}
http {
    include mir4ge/modes.conf;
    set_real_ip_from 127.0.0.1; real_ip_header X-Forwarded-For;
    log_format state '$remote_addr "$request" $status $mir4ge_status '
                     '$mir4ge_score $mir4ge_ban_state $mir4ge_canary_hit $mir4ge_rule';
    access_log logs/state.log state;
    include mir4ge/hits.conf;
    access_log logs/hits.log mir4ge_hits if=$mir4ge_hit;
    server { listen 127.0.0.1:18981; include mir4ge/%s.conf; %s }
    server { listen 127.0.0.1:18982; include mir4ge/block.conf; %s }
    server { listen 127.0.0.1:18983; %s }
    server { listen 127.0.0.1:18984; include mir4ge/server.conf; %s }
    server { listen 127.0.0.1:18986; include mir4ge/detect.conf; root html;
             auth_basic x; auth_basic_user_file none; }
    server { listen 127.0.0.1:18987; include mir4ge/detect.conf; root html;
             location /admin/ { include mir4ge/block.conf; try_files /index.html =404; } }
    server { listen 127.0.0.1:18989; include mir4ge/block-docker.conf; root html;
             location / { try_files /index.html =404; }
             location /own/ { mir4ge_allow 198.51.100.91; try_files /index.html =404; }
             location /both/ { mir4ge_allow 198.51.100.91; include mir4ge/allow-private.conf; try_files /index.html =404; } }
    server { listen 127.0.0.1:18985; access_log off; location / { root html; try_files /index.html =404; } }
}
"""

    @classmethod
    def setUpClass(cls):
        cls.prefix = make_prefix()
        cls.addClassCleanup(shutil.rmtree, cls.prefix, True)
        d = cls.dir = os.path.join(cls.prefix, "conf/mir4ge")
        before_0_2_0(d)
        subprocess.run(["sh", os.path.join(ROOT, "tools/mir4ge-init"), d],
                       check=True, capture_output=True)
        with open(os.path.join(d, "detect.conf")) as f:
            conf = f.read()
        with open(os.path.join(d, "detect.conf"), "w") as f:
            f.write(conf.replace("/etc/nginx/mir4ge", d))
        shutil.copy(os.path.join(ROOT, "contrib/fail2ban/hits.conf"), d)
        cls.write("detect")
        with open(os.path.join(cls.prefix, "logs/stderr.log"), "wb") as err:
            cls.proc = subprocess.Popen([NGINX, "-p", cls.prefix, "-c", "conf/m.conf"],
                                        stderr=err)
        cls.addClassCleanup(cls.stop)
        deadline = time.time() + 30
        while True:
            try:
                socket.create_connection(("127.0.0.1", cls.DETECT), 1).close()
                break
            except OSError:
                if time.time() > deadline or cls.proc.poll() is not None:
                    raise RuntimeError(slurp(os.path.join(cls.prefix, "logs/stderr.log")))
                time.sleep(0.1)
        cls.breadcrumb = re.search(r"^mir4ge_trap (/\S+) ", slurp(
            os.path.join(d, "local/breadcrumbs.conf")), re.M).group(1)
        cls.secret = re.search(r"^mir4ge_trap (/\S+) ", slurp(
            os.path.join(d, "local/secret-traps.conf")), re.M).group(1)
        cls.token = re.search(r"INTERNAL_API_(?:TOKEN|KEY)=(\w+)", slurp(
            os.path.join(d, "fake/env.txt"))).group(1)

    @classmethod
    def write(cls, first):
        with open(os.path.join(cls.prefix, "conf/m.conf"), "w") as f:
            f.write(cls.CONF % ((MODULE, first) + (cls.SITE,) * 4))

    @classmethod
    def stop(cls):
        cls.proc.send_signal(signal.SIGQUIT)
        try:
            cls.proc.wait(15)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
            cls.proc.wait()

    def log(self, ip, last=0):
        """what the access log has for IP, once every request is in"""
        deadline = time.time() + 5
        while True:
            with open(os.path.join(self.prefix, "logs/state.log")) as f:
                lines = [state_of(l) for l in f if l.startswith(ip + " ")]
            if len(lines) >= _sent[ip] or time.time() > deadline:
                return lines[-last:]
            time.sleep(0.02)

    def warned(self, ip):
        with open(os.path.join(self.prefix, "logs/error.log")) as f:
            return [l for l in f if "[warn]" in l and "mir4ge: " in l and "key=%s " % ip in l]

    def everything(self):
        """(path, headers, user agent): each mechanism, on every kind of
        location"""
        paths = ["/", "/plainfile", "/app/x", "/front/x", "/page/page.html", "/missing",
                 "/members/x", "/.env", "/.git/config", "/.git/HEAD", "/.git/index",
                 "/.env.production", "/app/.env", "/backup.zip", "/HNAP1/",
                 "/front/.git/config", "/page/.env", self.secret + "/a", self.breadcrumb,
                 self.breadcrumb + "/login"]
        for path in paths:
            yield path, {}, "Mozilla/5.0"
            yield path, {}, "sqlmap/1.8"
            yield path, {"Authorization": "Bearer " + self.token}, "Mozilla/5.0"
            yield path + "?x=%24%7Bjndi:ldap://a/%7D", {}, "Mozilla/5.0"

    def test_detect_answers_as_if_mir4ge_were_off(self):
        decoys = {"/.env": "env.txt", "/.git/config": "git-config.txt",
                  "/.git/HEAD": "git-HEAD.txt"}
        ip = fresh_ip()
        for _ in range(3):
            for path, headers, ua in self.everything():
                got = request(self.DETECT, path, ip, headers=headers, ua=ua)
                fake = decoys.get(path.split("?")[0])
                with self.subTest(path=path, headers=headers, ua=ua):
                    if fake:
                        self.assertEqual((got[0], got[2].decode()), (200, slurp(
                            os.path.join(self.dir, "fake", fake))))
                    else:
                        off = request(self.OFF, path, ip, headers=headers, ua=ua)
                        self.assertEqual(got[::2], off[::2])

    def test_detect_refuses_nobody_beyond_the_threshold(self):
        # Points add up: 100 hits on a secret trap reach any threshold there
        # is.  What happens then is a simulated ban.
        ip = fresh_ip()
        for n in range(130):
            self.assertEqual(request(self.DETECT, self.secret + "/x", ip)[0], 404)
            self.assertEqual(request(self.DETECT, "/", ip)[0], 200)
        states = {l[1] for l in self.log(ip)}
        self.assertIn("dry_ban", states)
        self.assertFalse(states & {"ban", "trap"})
        # so "new" alone does not mean that nginx refuses anybody
        self.assertIn(("dry_trap", "new"), {(l[1], l[3]) for l in self.log(ip)})
        self.assertEqual(request(self.DETECT, "/app/x", ip)[0], 200)
        # that ban is short: on a slow machine it was over before the loop was, and
        # points add up again.  Begin with one that has just started
        for n in range(1000):
            if self.log(ip)[-1][1] == "dry_ban":
                break
            request(self.DETECT, self.secret + "/x", ip)
        # a second later hits have their names again
        time.sleep(2.1)
        request(self.DETECT, self.breadcrumb, ip)
        self.assertEqual(self.log(ip, 1)[0][1:6],
                         ["dry_trap", "1000", "none", "0", "trap:breadcrumb"])
        # nor do missing pages ban
        ip = fresh_ip()
        for n in range(400):
            self.assertEqual(request(self.DETECT, "/nothing-%d" % n, ip)[0], 404)
        self.assertEqual(request(self.DETECT, "/", ip)[0], 200)
        self.assertTrue(any("mir4ge: notfound" in l for l in self.warned(ip)))

    def test_detect_names_every_hit(self):
        ip = fresh_ip()
        for path in ("/.env", "/.git/config", "/backup.zip", self.breadcrumb, self.secret):
            request(self.DETECT, path, ip)
        request(self.DETECT, "/", ip, headers={"Authorization": "Bearer " + self.token})
        self.assertEqual([l[5] for l in self.log(ip)][:2] + [l[5] for l in self.log(ip)][3:],
                         ["trap:/.env", "trap:/.git/config", "trap:breadcrumb", "trap:secret",
                          "sig:canary"])
        lines = self.warned(ip)
        self.assertEqual(len(lines), 6)
        self.assertIn("canary=yes", lines[-1])
        self.assertTrue(all("banned=no dry_run=on" in l for l in lines), lines)

    def test_what_a_program_may_act_on(self):
        """Plain locations, each with one mode for the whole request (no internal
        redirect, no "mir4ge_dry_run" of their own): "trap" and "ban" are written by
        block only, "scored" by both.  The start of a ban is "trap" or "ban" with
        the state "new"; later refusals are "ban" too, but "active".  "refused" is
        block only as well, and no ban."""
        hits = (("/.env", {}), ("/.git/x", {}), (self.breadcrumb, {}), (self.secret, {}),
                ("/", {"ua": "sqlmap/1.7"}), ("/?id=../../../etc/passwd", {}),
                ("/?q=%3Cscript%3E", {}), ("/", {"headers": {"Authorization": "Bearer " + self.token}}))
        seen = {}
        for port in (self.DETECT, self.BLOCK):
            for path, more in hits:
                ip = fresh_ip()
                request(port, path, ip, **more)
                request(port, "/", ip)
                first, later = self.log(ip)
                seen.setdefault(port, []).append(first[1])
                banned = first[3] == "new"
                self.assertEqual(banned, port == self.BLOCK and first[5] in (
                    "trap:breadcrumb", "trap:secret", "sig:canary"), first)
                self.assertEqual((later[1], later[3]),
                                 ("ban", "active") if banned else ("pass", "none"))
        self.assertEqual(seen[self.DETECT], ["dry_trap"] * 4 + ["scored"] * 4)
        self.assertEqual(seen[self.BLOCK], ["trap"] * 4 + ["scored", "refused", "scored", "ban"])

    def test_decoys_look_the_same_in_both_modes(self):
        # one file, whether the module or nginx sends it
        for path in ("/.env", "/.git/config", "/.git/HEAD"):
            for method, headers in (("GET", {}), ("HEAD", {}), ("POST", {}),
                                    ("GET", {"Range": "bytes=0-9"}),
                                    ("GET", {"If-Modified-Since": "Fri, 01 Jan 2100 00:00:00 GMT"})):
                with self.subTest(path=path, method=method, headers=headers):
                    a = request(self.DETECT, path, fresh_ip(), method=method, headers=headers)
                    b = request(self.BLOCK, path, fresh_ip(), method=method, headers=headers)
                    a[1].pop("date", None), b[1].pop("date", None)
                    self.assertEqual(a, b)
        self.assertEqual(request(self.DETECT, "/.ENV", fresh_ip())[0], 403)   # the site's deny

    def test_detect_opens_nothing_behind_a_password(self):
        ip = fresh_ip()
        for path in ("/", "/.env", "/.git/config"):
            for method in ("GET", "PUT", "POST"):
                self.assertEqual(request(18986, path, ip, method=method)[0], 401)
        self.assertIn("trap:/.env", [l[5] for l in self.log(ip)])      # but it is noted

    def test_block_in_one_location_of_a_server_in_detect(self):
        ip, other = fresh_ip(), fresh_ip()
        self.assertEqual(request(18987, "/admin/", ip)[0], 200)
        self.assertEqual(request(18987, "/admin/?file=/etc/passwd", ip)[0], 403)
        self.assertEqual(request(18987, "/admin/", ip)[0], 200)         # that request, not the address
        request(18987, "/admin/?x=%24%7Bjndi:ldap://x/%7D", ip)
        self.assertEqual(request(18987, "/admin/", ip)[0], 403)
        self.assertEqual(request(18987, "/", ip)[0], 200)               # the rest is in detect
        self.assertEqual(request(18987, "/admin/", other)[0], 200)
        # hits elsewhere on the server do not count there
        for _ in range(5):
            request(18987, "/.env", other)
        self.assertEqual(request(18987, "/admin/", other)[0], 200)

    def test_log_of_hits(self):
        """what fail2ban reads: every hit, nothing else, and the one address
        that asked, never a network: part of what mir4ge counts as one client"""
        def hits():
            with open(os.path.join(self.prefix, "logs/hits.log")) as f:
                return f.read().splitlines()
        rnd = random.Random(5)
        addresses = ["203.0.113.77", "::ffff:203.0.113.78", "2001:db8:1:2:3:4:5:6", "2001:db8::5",
                     "2001:db8:1:2::", "2a00::1:2:3:4", "fe80::1", "2001:0:0:7:1:2:3:4", "2001:db8:1:2:0:0:0:9"]
        for _ in range(100):
            addresses.append("2" + ":".join("%x" % rnd.choice((0, 0, rnd.randrange(4096))) for _ in range(8)))
        for ip in addresses:
            before = len(hits())
            for path in ("/", "/nothing", "/.env"):
                request(self.DETECT, path, ip)
            deadline = time.time() + 5
            while len(hits()) == before and time.time() < deadline:
                time.sleep(0.01)
            new = hits()[before:]
            self.assertEqual(len(new), 1, (ip, new))
            noted = re.fullmatch(r"\S+ mir4ge (\S+) dry_trap ban=none canary=0 rule=trap:/\.env", new[0]).group(1)
            real = ipaddress.ip_address(ip)
            real = getattr(real, "ipv4_mapped", None) or real
            self.assertEqual(ipaddress.ip_address(noted), real)          # no network: ip_address() takes none
            with open(os.path.join(self.prefix, "logs/error.log")) as f:
                key = re.findall(r"mir4ge: trap key=(\S+)", f.read())[-1]
            self.assertIn(real, ipaddress.ip_network(key))

    def test_block(self):
        ip, other = fresh_ip(), fresh_ip()
        for _ in range(5):                                              # one thing, seen five times
            self.assertEqual(request(self.BLOCK, "/.env", ip)[0], 200)
            self.assertEqual(request(self.BLOCK, "/", ip)[0], 200)
        self.assertEqual(request(self.BLOCK, "/.git/config", ip)[0], 200)
        for path in ("/", "/app/x", "/plainfile"):
            self.assertEqual(request(self.BLOCK, path, ip)[0], 403)
            self.assertEqual(request(self.BLOCK, path, other)[0], 200)
        # its own zone: the other modes on this nginx go on
        self.assertEqual(request(self.DETECT, "/", ip)[0], 200)
        self.assertEqual(request(self.OLD, "/", ip)[0], 200)
        # missing pages do not ban
        for n in range(400):
            request(self.BLOCK, "/nothing-%d" % n, other)
        self.assertEqual(request(self.BLOCK, "/", other)[0], 200)
        self.assertRegex(slurp(os.path.join(self.dir, "modes.conf")),
                         r"zone=mir4ge_block:10m threshold=20 ban=10m window=10m repeat=1;")

    def test_server_conf_is_what_it_was(self):
        ip = fresh_ip()
        self.assertEqual(request(self.OLD, "/.env", ip)[0], 200)
        self.assertEqual(self.log(ip)[0][1:4], ["trap", "10", "new"])
        self.assertEqual(request(self.OLD, "/", fresh_ip())[0], 200)
        conn = http.client.HTTPConnection("127.0.0.1", self.OLD, timeout=1.5)
        self.addCleanup(conn.close)
        conn.request("GET", "/", headers={"X-Forwarded-For": ip})
        with self.assertRaises(TimeoutError):                           # the tarpit
            conn.getresponse()

    def test_block_docker_where_all_visitors_share_an_address(self):
        """a private one: nobody is refused, whoever trips a trap; visitors with an
        address of their own are judged as ever"""
        ask = lambda path, ip: request(18989, path, ip)[0]
        for shared in ("172.18.0.1", "10.213.83.1", "192.168.65.1", "fd00:1::1", "fe80::1"):
            for path in ("/.git/x", "/both/?x=%24%7Bjndi:ldap://x/%7D"):
                ask(path, shared)
            self.assertEqual((ask("/", shared), ask("/both/", shared)), (200, 200), shared)
            self.assertEqual(ask("/own/", shared), 200)
        visitor, other = "203.0.113.201", "2001:db8:201::1"
        ask("/.git/x", visitor), ask("/.env", visitor)
        self.assertEqual([ask(p, visitor) for p in ("/", "/own/", "/both/")], [403] * 3)
        self.assertEqual(ask("/", other), 200)
        # as the guide warns: a list of its own replaces that of the server
        ask("/own/?x=%24%7Bjndi:ldap://x/%7D", "172.18.0.9"), ask("/own/.env", "172.18.0.9"), ask("/own/?f=/etc/passwd", "172.18.0.9")
        self.assertEqual((ask("/own/", "172.18.0.9"), ask("/", "172.18.0.9"), ask("/both/", "172.18.0.9")), (403, 200, 200))

    def switch(self, mode):
        """one word in the configuration and a reload"""
        self.write(mode)
        self.proc.send_signal(signal.SIGHUP)
        deadline = time.time() + 10
        while True:
            probe = fresh_ip()
            request(self.DETECT, "/.env", probe), request(self.DETECT, "/.git/config", probe)
            if request(self.DETECT, "/", probe)[0] == {"block": 403, "detect": 200}[mode]:
                break
            self.assertLess(time.time(), deadline)
            time.sleep(0.2)
        time.sleep(0.5)                                 # the old worker is gone

    def test_z_detect_block_detect_block(self):
        ip, other = fresh_ip(), fresh_ip()
        for _ in range(3):
            request(self.DETECT, "/.env", ip)
        self.switch("block")
        self.assertEqual(request(self.DETECT, "/", ip)[0], 200)        # nothing carried over
        for path in ("/.env", "/.git/config"):
            self.assertEqual(request(self.DETECT, path, ip)[0], 200)
        self.assertEqual(request(self.DETECT, "/", ip)[0], 403)
        self.switch("detect")
        # banned a moment ago, and free: this is the way out in a hurry
        for path in ("/", "/app/x", "/.env", self.secret, self.breadcrumb):
            self.assertIn(request(self.DETECT, path, ip)[0], (200, 404))
        self.assertEqual(self.log(ip, 1)[0][5], "trap:breadcrumb")
        # hits in detect add nothing to what block knows
        for _ in range(3):
            request(self.DETECT, "/.git/config", other)
        self.switch("block")
        self.assertEqual(request(self.DETECT, "/", other)[0], 200)
        # as the README says: who was banned in block less than ten minutes ago still is
        self.assertEqual(request(self.DETECT, "/", ip)[0], 403)
        self.switch("detect")

    def test_zz_sanitizers(self):
        logs = "".join(slurp(os.path.join(self.prefix, "logs", n)) for n in ("error.log", "stderr.log"))
        self.assertEqual(log_problems(logs), [])


class LogProblems(unittest.TestCase):
    """What counts as a sanitizer report of mir4ge's."""

    MINE = "src/ngx_http_mir4ge_module.c:120:12: runtime error: synthetic marker"
    NULL = ("src/http/modules/ngx_http_proxy_module.c:1401:23: runtime error: null "
            "pointer passed as argument 2, which is declared to never be null")
    SHIFT = ("src/core/ngx_inet.c:510:28: runtime error: left shift of 203 by 24 "
             "places cannot be represented in type 'int'")
    LOG = '\n2026/12/22 00:00:00 [warn] 7#0: *1 mir4ge: trap key=192.0.2.1\n'
    CORE = "\n    #0 0x1 in ngx_http_proxy_create_request src/x.c:1"
    CIDR = "\n    #0 0x1 in ngx_cidr_match src/core/ngx_inet.c:510"
    MODULE = "\n    #1 0x2  (/opt/nginx/modules/ngx_http_mir4ge_module.so+0x30588)"

    def count(self, logs, old=False):
        return len(log_problems(logs, old))

    def test_a_report_counts_wherever_it_is_in_the_log(self):
        for logs in (self.MINE, self.MINE + self.LOG, self.LOG + self.MINE,
                     self.LOG + self.MINE + self.LOG):
            self.assertEqual(log_problems(logs, False), [self.MINE])
        self.assertEqual(self.count(self.MINE + "\n" + self.MINE), 2)

    def test_reports_of_nginx_without_mir4ge_do_not(self):
        self.assertEqual(self.count(self.NULL + self.LOG), 0)
        self.assertEqual(self.count(self.NULL + self.CORE + self.LOG), 0)
        self.assertEqual(self.count(
            "src/x.c:1:1: runtime error: any" + self.CORE + self.LOG), 0)

    def test_nginx_called_by_mir4ge_does(self):
        self.assertEqual(self.count(self.NULL + self.CORE + self.MODULE + self.LOG), 1)

    def test_without_a_stack_only_known_reports_are_let_through(self):
        self.assertEqual(self.count("src/core/ngx_string.c:9:1: runtime error: index 9 out of bounds" + self.LOG), 1)
        self.assertEqual(self.count("src/core/ngx_rbtree.c:9:1: runtime error: null pointer passed "
                                    "as argument 2, which is declared to never be null"), 1)
        self.assertEqual(self.count(self.NULL + " and more"), 1)

    def test_the_shift_of_old_nginx_is_that_one_only(self):
        whole = self.SHIFT + self.CIDR + self.MODULE + self.LOG
        self.assertEqual(self.count(whole, old=True), 0)
        self.assertEqual(self.count(whole), 1)                     # newer nginx has it fixed
        self.assertEqual(self.count(self.SHIFT + self.LOG, old=True), 1)      # no stack: not sure
        self.assertEqual(self.count(self.SHIFT.replace("24", "32") + self.CIDR + self.MODULE, old=True), 1)
        self.assertEqual(self.count(self.SHIFT + self.CORE + self.MODULE, old=True), 1)
        self.assertEqual(self.count(self.MINE.replace("synthetic marker", "left shift of 203 by 24 places"), old=True), 1)

    def test_crashes(self):
        for bad in ("==1==ERROR: AddressSanitizer: heap-use-after-free", "worker process 7 exited on signal 11",
                    "[alert] x", "[emerg] x"):
            self.assertEqual(self.count(bad), 1)


class ZzSanitizers(unittest.TestCase):
    """Runs last: stops nginx and checks that nothing went wrong inside."""

    def test_no_memory_errors_or_crashes(self):
        stop_nginx()
        self.assertEqual(log_problems(read("error.log") + read("stderr.log")),
                         [])


class Remove(unittest.TestCase):
    """tools/mir4ge-remove on configurations as people write them"""

    HEAD = "load_module %s;\nevents {}\nhttp {\n    include mir4ge/http.conf;\n"

    def setUp(self):
        self.prefix = make_prefix()
        self.addCleanup(shutil.rmtree, self.prefix, True)
        self.dir = os.path.realpath(os.path.join(self.prefix, "conf"))
        os.remove(os.path.join(self.dir, "nginx.conf"))
        subprocess.run(["sh", os.path.join(ROOT, "tools/mir4ge-init"), self.dir + "/mir4ge"],
                       check=True, capture_output=True)
        self.backups = os.path.join(self.prefix, "backups")

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def tree(self):
        out = {}
        for top, _, names in os.walk(self.dir):
            for n in names:
                p = os.path.join(top, n)
                out[os.path.relpath(p, self.dir)] = os.readlink(p) if os.path.islink(p) else slurp(p)
        return out

    def tool(self, *args, path="", **more):
        """the real nginx, told nothing: which configuration to check is for the
        tool to say"""
        return subprocess.run(["sh", os.path.join(ROOT, "tools/mir4ge-remove"), *args], capture_output=True, text=True,
                              errors="replace", env=dict(os.environ, NGINX_BIN=NGINX, MIR4GE_BACKUPS=self.backups,
                                       PATH=path + os.environ["PATH"]), **more)

    def run_tool(self, *args, status=0, **more):
        p = self.tool(*args, "-p", self.prefix, self.dir, **more)
        self.assertEqual(p.returncode, status, p.stdout + p.stderr)
        return p.stdout + p.stderr

    def nginx_t(self, conf=None):
        return subprocess.run([NGINX, "-t", "-p", self.prefix, "-c", conf or self.dir + "/nginx.conf"],
                              capture_output=True, text=True)

    def good(self, conf=None):
        p = self.nginx_t(conf)
        self.assertEqual(p.returncode, 0, p.stderr)

    def gone(self, body, want, **files):
        """BODY inside http { }; what is left of it"""
        self.write("nginx.conf", self.HEAD % MODULE + body + "}\n")
        for name, text in files.items():
            self.write(name.replace("__", "/"), text)
        before = self.tree()
        self.good()
        self.run_tool()
        self.assertEqual(self.tree(), before)                       # only shown
        self.run_tool("--apply")
        self.good()
        left = slurp(self.dir + "/nginx.conf")
        self.assertEqual(re.sub(r"\s+", " ", left).strip(),
                         re.sub(r"\s+", " ", "events {} http { " + want + "}").strip())
        after = self.tree()
        self.assertIn("no mir4ge in", self.run_tool("--apply"))      # a second time: nothing
        self.assertEqual(self.tree(), after)
        self.run_tool("--restore")
        self.assertEqual(self.tree(), before)
        return after

    def test_one_line_locations_keep_the_rest(self):
        self.gone("""
    server { listen 18990; root html; include mir4ge/server.conf; mir4ge_allow 192.0.2.7;
        location ~ \\.php$ { mir4ge_notfound off; deny all; }
        location / { mir4ge_notfound off; try_files $uri $uri/ /index.html; } # mir4ge_notfound off; }
        location = /x { try_files /plainfile =404; mir4ge_trap "/a;b{c}"; }
    }
""", r"""
    server { listen 18990; root html;
        location ~ \.php$ { deny all; }
        location / { try_files $uri $uri/ /index.html; } # mir4ge_notfound off; }
        location = /x { try_files /plainfile =404; }
    }
""")

    def test_what_uses_mir4ge_goes_with_it(self):
        self.gone("""
    map $mir4ge_status $event { ""  0; default 1; }
    map $mir4ge_status
        $no_store {
        ban     no-store;     # }
        default "";
    }
    map $event $second { default 0; }
    map $status $mir4ge_of_my_own { default 0; }
    log_format mine '$remote_addr "$request" '
                    '${mir4ge_rule}';
    log_format other '$remote_addr';
    access_log logs/a.log mir4ge;
    access_log "logs/b b.log" 'mine' buffer=32k if=$status;
    map $mir4ge_status $mir4ge_hit { "" 0; pass 0; default 1; }
    log_format hits '$mir4ge_rule';
    access_log logs/c.log hits if=$mir4ge_hit;
    map $mir4ge_status $mir4ge_event { "" 0; pass 0; default 1; }
    log_format mir4ge_json escape=json '{"mir4ge":"$mir4ge_status"}';
    access_log logs/j.json mir4ge_json if=$mir4ge_event;
    access_log logs/d.log other;
    server { listen 18990; include mir4ge/server.conf; mir4ge_dry_run on; add_header Cache-Control $no_store always;
        add_header X-A "$eventful"; set $eventful 1;
        if ($mir4ge_of_my_own) { return 405; }
        location / { root html; } }
""", """
    map $status $mir4ge_of_my_own { default 0; }
    log_format other '$remote_addr';
    access_log logs/a.log combined;
    access_log "logs/b b.log" combined buffer=32k if=$status;
    access_log logs/d.log other;
    server { listen 18990;
        add_header X-A "$eventful"; set $eventful 1;
        if ($mir4ge_of_my_own) { return 405; }
        location / { root html; } }
""")

    def test_headers_that_only_say_what_mir4ge_says(self):
        self.gone("""
    map $mir4ge_status $a { ban no-store; default ""; }
    map $mir4ge_status $b { ban no-store; }
    map "$mir4ge_status $uri" $mir4ge_no_store { "~^ban " no-store; "" ""; default ''; }
    server { listen 18990; add_header Strict-Transport-Security max-age=1 always;
        add_header Cache-Control $a always; add_header X-B ${b}; add_header Cache-Control $mir4ge_no_store always;
        add_header X-Mir4ge $mir4ge_status; location / { root html; } }
""", """
    server { listen 18990; add_header Strict-Transport-Security max-age=1 always;
        location / { root html; } }
""")

    def test_a_level_without_its_own_is_named(self):
        """it takes the headers and logs of the level above from now on"""
        self.write("nginx.conf", self.HEAD % MODULE + """
    access_log logs/all.log;
    map $mir4ge_status $mir4ge_hit { "" 0; pass 0; default 1; }
    log_format hits '$mir4ge_rule';
    server { listen 18990; add_header X-Frame-Options DENY;
        location /a { add_header X-S $mir4ge_status; root html; }
        location /b { add_header X-S $mir4ge_status; add_header X-B b; root html; }
        location /c { access_log logs/hits.log hits if=$mir4ge_hit; root html; }
        location /d { access_log logs/hits.log hits if=$mir4ge_hit; access_log logs/d.log; root html; }
    }
}
""")
        self.good()
        out = self.run_tool()
        self.assertEqual(re.findall(r"only (\w+) goes.*\n    .*nginx\.conf:(\d+)\n(?!    )", out),
                         [("add_header", "10"), ("access_log", "12")])
        # and nothing is said where there is nothing above
        self.write("nginx.conf", self.HEAD % MODULE
                   + " server { listen 18990; add_header X-S $mir4ge_status; root html; } }\n")
        self.assertNotIn("goes, so", self.run_tool())

    def test_names_of_your_own_stay(self):
        body = """
    upstream mir4ge { server 127.0.0.1:1; }
    server { listen 18990; server_name mir4ge.example.org; root /srv/mir4ge; %s
        access_log logs/mir4ge.log; error_log logs/mir4ge/../e.log warn;
        location /mir4ge/ { proxy_pass http://mir4ge; }
        location = /a { return 200 "mir4ge_dry_run on;"; }
        location = /b { return 200 'it\\'s; { mir4ge zone=x; }'; }
        location ~ "^/c{2}$" { add_header X-T don't; return 204; }
        location = /d { return 302 ${scheme}://mir4ge.example.org/; } }
    map $uri $who { default 0; mir4ge 1; mir4ge_trap 2; include names/mir4ge; }
    types { text/plain mir4ge; }
"""
        self.write("names/mir4ge", "mir4ge_x 3;\n")
        os.makedirs(self.prefix + "/logs/mir4ge")
        after = self.gone(body % "include mir4ge/server.conf; mir4ge_dry_run on;", body % "")
        self.assertEqual(after["names/mir4ge"], "mir4ge_x 3;\n")
        self.write("names/mir4ge", "mir4ge_x $mir4ge_score;\n")
        self.write("nginx.conf", self.HEAD % MODULE + body % "include mir4ge/server.conf; mir4ge_dry_run on;" + "}\n")
        self.assertRegex(self.run_tool("--apply", status=1), r"names/mir4ge:1: mir4ge_x")

    def test_files_links_owners_and_backups(self):
        site = "server { listen %d; %s location / { root html; } }"
        self.write("sites-available/a", site % (18990, "include mir4ge/server.conf;") + "\n")
        self.write("sites-enabled/b", site % (18991, "include mir4ge/server.conf;"))    # no newline
        os.chmod(self.dir + "/sites-enabled/b", 0o640)
        os.symlink("../sites-available/a", self.dir + "/sites-enabled/a")
        after = self.gone("    include sites-enabled/*;\n", " include sites-enabled/*; ")
        self.assertEqual(after["sites-enabled/a"], "../sites-available/a")
        self.assertNotIn("mir4ge", after["sites-available/a"] + after["sites-enabled/b"])
        self.assertEqual(sorted(n for n in after if n.startswith("sites")),
                         ["sites-available/a", "sites-enabled/a", "sites-enabled/b"])
        self.assertEqual(os.stat(self.dir + "/sites-enabled/b").st_mode & 0o777, 0o640)
        self.assertEqual(os.stat(self.backups).st_mode & 0o777, 0o700)

    def test_what_depends_on_mir4ge_is_for_the_owner_to_say(self):
        """without these lines a site might let in whom it kept out"""
        for body, where in (
                ("server { listen 18990; location /p/ { if ($mir4ge_status = ban) { return 403; } root html; } }", "if"),
                ("map $mir4ge_score $x { default 1; } server { listen 18990; if ($x) { return 403; } }", "if"),
                ("map $mir4ge_status $key { default $binary_remote_addr; }"
                 " limit_req_zone $key zone=mine:1m rate=1r/s;", "limit_req_zone"),
                ("server { listen 18990; location / { proxy_set_header X-S $mir4ge_score; proxy_pass http://127.0.0.1:1; } }",
                 "proxy_set_header"),
                ("server { listen 18990; set $s $mir4ge_status; }", "set"),
                ("map $uri $y { default 0; /a $mir4ge_score; }", "/a"),
                # a header of the owner's with something of mir4ge in it
                ('server { listen 18990; add_header Cache-Control "no-store, state=$mir4ge_status" always; }', "add_header"),
                ('map $mir4ge_status $cc { ban no-store; default "private, no-store"; }'
                 " server { listen 18990; add_header Cache-Control $cc always; }", "add_header"),
                ('map $mir4ge_status $cc { "" private; default no-store; }'
                 " server { listen 18990; add_header Cache-Control $cc always; }", "add_header"),
                ("map $mir4ge_status $csp { ban x; include csp.map; }"
                 " server { listen 18990; add_header Content-Security-Policy $csp; }", "add_header"),
                ('server { listen 18990; add_header X-A "$mir4ge_status$uri"; }', "add_header"),
                # it might be the only log of that site
                ("map $mir4ge_status $human { default 1; ban 0; } access_log logs/a.log combined if=$human;", "access_log"),
                ("server { listen 18990; access_log logs/$mir4ge_status.log; }", "access_log")):
            with self.subTest(body=body):
                self.write("csp.map", "default x;\n")
                self.write("nginx.conf", self.HEAD % MODULE + "    # x\n" + body + "\n}\n")
                self.good()
                before = self.tree()
                out = self.run_tool("--apply", status=1)
                self.assertRegex(out, r"nginx\.conf:6: " + re.escape(where))
                self.assertEqual(self.tree(), before)
                self.assertFalse(os.path.exists(self.backups))

    def test_what_nginx_refuses_is_undone(self):
        self.write("nginx.conf", self.HEAD % MODULE + """
    server { listen 18990; include mir4ge/server.conf; mir4ge_dry_run on; ssl_certificate /nowhere; listen 18991 ssl; }
}
""")
        before = self.tree()
        out = self.run_tool("--apply", status=1)
        self.assertIn("everything is as it was", out)
        self.assertEqual(self.tree(), before)
        self.assertIn("nothing to put back", self.run_tool("--restore", status=1))
        self.assertEqual(os.listdir(self.backups), ["lock"] if shutil.which("flock") else [])

    def test_only_what_nginx_reads(self):
        outside = os.path.join(self.prefix, "elsewhere.conf")
        with open(outside, "w") as f:
            f.write("server { listen 18991; include mir4ge/server.conf; }\n")
        broken = "server { mir4ge_notfound off; {{ \"\n"
        self.write("nginx.conf.bak", broken)
        self.write("sites-available/unused", broken)
        after = self.gone("    include %s;\n" % outside, " include %s; " % outside)
        self.assertEqual((after["nginx.conf.bak"], after["sites-available/unused"]), (broken, broken))
        self.assertIn("server.conf", slurp(outside))                 # restored, too

    def test_real_files_are_named(self):
        www = os.path.join(self.prefix, "www")
        os.makedirs(www + "/.git")
        with open(www + "/.env", "w") as f:
            f.write("DB_PASSWORD=x")
        self.write("nginx.conf", self.HEAD % MODULE
                   + " server { listen 18990; root %s; include mir4ge/server.conf; } }\n" % www)
        out = self.run_tool()
        self.assertIn("WARNING", out)
        self.assertIn(www + "/.env\n", out)
        self.assertIn(www + "/.git\n", out)
        self.assertNotIn(".svn", out)
        # where the rules have traps, too, and what cannot be looked into is said
        for name in ("app/.env", "server.key", "storage/logs/laravel.log", "config.php.bak", "api/v1/.git/config", "a.html"):
            os.makedirs(os.path.dirname(os.path.join(www, name)), exist_ok=True)
            open(os.path.join(www, name), "w").close()
        self.write("nginx.conf", self.HEAD % MODULE + " server { listen 18990; root %s; include mir4ge/server.conf;"
                   " location /h/ { root /srv/h/$host; } } }\n" % www)
        out = self.run_tool()
        for name in ("app/.env", "server.key", "storage/logs/laravel.log", "config.php.bak", "api/v1/.git"):
            self.assertIn("%s/%s\n" % (www, name), out)
        self.assertNotIn("a.html", out)
        self.assertIn("root /srv/h/$host\n", out)

    def test_traps_of_the_owners(self):
        """mir4ge refused these, whatever they are called"""
        www = os.path.join(self.prefix, "www")
        os.makedirs(www + "/plans")
        for name in ("private-notes.txt", "plans/x", "other.txt"):
            open(os.path.join(www, name), "w").close()
        with open(self.dir + "/mir4ge/local/mine.conf", "w") as f:
            f.write("mir4ge_trap = /plans/x;\n")
        self.write("nginx.conf", self.HEAD % MODULE + " server { listen 18990; root %s; include mir4ge/server.conf;"
                   " mir4ge_trap /private-notes.txt; mir4ge_trap ~ /other; } }\n" % www)
        self.good()
        out = self.run_tool()
        self.assertIn(www + "/private-notes.txt\n", out)
        self.assertIn(www + "/plans/x\n", out)
        self.assertIn("mir4ge_trap ~ /other\n", out)
        self.assertNotIn("(?:admin|", out)                      # those of rules/ are known
        # the beginning of a name is enough, small letters or capitals
        os.makedirs(self.dir + "/mir4ge/rules", exist_ok=True)
        with open(self.dir + "/mir4ge/local/mine.conf", "a") as f:
            f.write("mir4ge_trap = /report.pdf;\n")
        for name in ("wp-config.txt", "wp-config.php", "WP-Config.old", "Private-Notes.txt.1", "Report.PDF"):
            open(os.path.join(www, name), "w").close()
        out = self.run_tool()
        for name in ("wp-config.txt", "WP-Config.old", "Private-Notes.txt.1", "Report.PDF"):
            self.assertIn("%s/%s\n" % (www, name), out)
        self.assertNotIn("wp-config.php\n", out)

    def test_where_others_can_write(self):
        """somebody else could put a link or a backup there, and root would
        write where it points"""
        if os.getuid():
            self.skipTest("needs root")
        before, _ = self.three()
        for make in (lambda: os.chmod(self.backups, 0o777), lambda: os.chown(self.backups, 1234, -1)):
            shutil.rmtree(self.backups, True)
            os.makedirs(self.backups)
            make()
            for args in (["--apply"], ["--restore"], []):
                self.assertIn("others can write to " + self.backups, self.run_tool(*args, status=1))
        shutil.rmtree(self.backups)
        for mode, uid in ((0o777, 0), (0o755, 1234)):
            os.chmod(self.dir + "/sites", mode)
            os.chown(self.dir + "/sites", uid, -1)
            self.assertIn("others can write to the directory of " + self.dir + "/sites/a.conf",
                          self.run_tool("--apply", status=1))
        self.assertEqual(self.tree(), before)
        # nor through a link somebody else can turn: safe where it points now, and
        # another place when it is written to
        os.chmod(self.dir + "/sites", 0o755)
        os.chown(self.dir + "/sites", 0, -1)
        top = "/tmp/mir4ge-link-%d" % os.getpid()
        os.makedirs(top + "/home")
        self.addCleanup(shutil.rmtree, top, True)
        shutil.copytree(self.dir + "/sites", top + "/real")
        os.symlink("../real", top + "/home/sites")
        os.chown(top + "/home", 1234, -1)
        lister = "%s/list" % top
        with open(lister, "w") as f:
            f.write("1 %s/home/sites/a.conf\n" % top)
        text = slurp(os.path.join(ROOT, "tools/mir4ge-remove"))
        parts = [re.search(r"^%s\(\) \{.*?^\}\n" % n, text, re.M | re.S)[0] for n in ("safe_path", "only_ours")]
        p = subprocess.run(["sh", "-c", "say() { echo \"$*\"; }\n" + "".join(parts) + 'only_ours "$1"', "x", lister],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)
        # nor on the way back, when the directory was given away again meanwhile
        os.chmod(self.dir + "/sites", 0o755)
        os.chown(self.dir + "/sites", 0, -1)
        self.run_tool("--apply")
        after = self.tree()
        os.chown(self.dir + "/sites", 1234, -1)
        self.assertIn("others can write to the directory of", self.run_tool("--restore", status=1))
        self.assertEqual(self.tree(), after)
        os.chown(self.dir + "/sites", 0, -1)
        # a backup somebody planted before the directory was ours
        planted = self.backups + "/29990101-000000"
        shutil.copytree(glob.glob(self.backups + "/*/dir")[0].rsplit("/", 1)[0], planted)
        with open(planted + "/1.before", "w") as f:
            f.write("planted;")
        os.chown(planted, 1234, -1)
        self.run_tool("--restore")
        self.assertEqual(self.tree(), before)

    def test_the_way_back_can_be_pasted(self):
        """also with a blank or a quote in a name"""
        before, _ = self.three()
        self.backups = self.prefix + "/my back'ups"
        os.makedirs(self.backups)
        number = 0
        while not glob.glob(self.backups + "/*/journal"):
            number += 1
            self.assertLess(number, 500)
            shutil.rmtree(self.backups)
            os.makedirs(self.backups)
            if not self.tool("--apply", "-p", self.prefix, self.dir, path=self.shims("late", number),
                             start_new_session=True).returncode:
                self.run_tool("--restore")      # two programs of one pipe counted at once: not killed
        line = re.search(r"Put it back with: (.*)", self.run_tool(status=1))[1]
        tool = "sh " + os.path.join(ROOT, "tools/mir4ge-remove")
        env = dict(os.environ, NGINX_BIN=NGINX)
        p = subprocess.run(["sh", "-c", line.replace("mir4ge-remove", tool, 1)], env=env, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(self.tree(), before)
        self.assertIn("nothing to put back", self.run_tool("--restore", status=1))

    def test_backups(self):
        """a half change is found whichever backup it is, a lost list is made
        again, and an older backup is named"""
        before, after = self.three()
        number, now = 0, before
        while now in (before, after):
            number += 1
            self.assertLess(number, 500)
            if glob.glob(self.backups + "/*/journal") or now == after:
                self.run_tool("--restore")
            shutil.rmtree(self.backups, True)
            self.tool("--apply", "-p", self.prefix, self.dir, path=self.shims("late", number), start_new_session=True)
            now = {n: x for n, x in self.tree().items() if "mir4ge-remove" not in n}
        half = glob.glob(self.backups + "/*/journal")[0].rsplit("/", 1)[0]
        os.remove(half + "/todo")
        newer = self.backups + "/29990101-000000"                       # a clock that was wrong
        shutil.copytree(half, newer)
        os.remove(newer + "/journal")
        self.assertIn("interrupted", self.run_tool("--apply", status=1))
        self.run_tool("--restore")
        self.assertEqual(self.tree(), before)
        shutil.rmtree(self.backups)
        # taken out, one site more with mir4ge, taken out again
        self.run_tool("--apply")
        first = glob.glob(self.backups + "/*/dir")[0].rsplit("/", 1)[0]
        self.write("sites/c.conf", "server { listen 18992; mir4ge_notfound off; }\n")
        time.sleep(1.1)
        self.run_tool("--apply")
        out = self.run_tool("--restore", status=1)
        self.assertIn("older backup too, " + first, out)
        self.assertIn("everything is as it was", out)
        self.good()
        second = [b for b in glob.glob(self.backups + "/2*") if b != first][0]
        kept = {n: slurp(self.dir + "/" + n) for n in ("nginx.conf", "sites/c.conf")}
        self.write("sites/c.conf", kept["sites/c.conf"] + "# edited\n")
        self.assertIn("older backup too, " + first, self.run_tool("--restore", status=1))
        self.write("sites/c.conf", kept["sites/c.conf"])
        # killed while it is taken out a second time, and undone: the first is next
        os.rename(second, self.prefix + "/second")
        self.run_tool("--restore")
        self.assertIn("nothing to put back", self.run_tool("--restore", status=1))
        self.assertIn("mir4ge", slurp(self.dir + "/nginx.conf"))
        self.good()

    def test_a_long_list(self):
        self.write("geo.conf", "geo $far { default 0;\n%s}\n" % "".join(
            "10.%d.%d.0/24 mir4ge;\n" % (n >> 8, n & 255) for n in range(60000)))
        self.write("nginx.conf", self.HEAD % MODULE + " include geo.conf; server { listen 18990; } }\n")
        start = time.time()
        self.run_tool()
        self.assertLess(time.time() - start, 60)

    def test_edited_meanwhile(self):
        self.write("nginx.conf", self.HEAD % MODULE + "    include s.conf;\n}\n")
        self.write("s.conf", "server { listen 18990; include mir4ge/server.conf; mir4ge_dry_run on; }\n")
        self.run_tool("--apply")
        self.write("s.conf", "server { listen 18990; server_name new; }\n")
        out = self.run_tool("--restore", status=1)
        self.assertIn("s.conf was edited since", out)
        self.assertIn("server_name new", slurp(self.dir + "/s.conf"))
        self.assertIn("http.conf", slurp(self.dir + "/nginx.conf"))

    def test_what_it_cannot_read_it_leaves(self):
        for text in ("content_by_lua_block { -- don't\n ngx.say('x') }", 'return 200 "open;', "location / {",
                     "} }", "return 200"):
            with self.subTest(text=text):
                self.write("nginx.conf", self.HEAD % MODULE + " server { mir4ge_notfound off; %s } }\n" % text)
                before = self.tree()
                self.assertIn("take mir4ge out by hand", self.run_tool("--apply", status=1))
                self.assertEqual(self.tree(), before)

    def test_a_module_that_does_not_fit(self):
        self.write("nginx.conf", self.HEAD % "/nowhere/ngx_http_mir4ge_module.so"
                   + " server { listen 18990; include mir4ge/server.conf; } }\n")
        self.assertNotEqual(self.nginx_t().returncode, 0)
        self.run_tool("--apply")
        self.good()

    def test_the_configuration_it_changed_is_the_one_it_checks(self):
        """not the one nginx takes when it is told nothing"""
        subprocess.run([NGINX, "-t"], check=True, capture_output=True)     # that one is fine
        broken = " server { listen 18990; include mir4ge/server.conf; ssl_certificate /nowhere; listen 18991 ssl; } }\n"
        self.write("nginx.conf", self.HEAD % MODULE + broken)
        before = self.tree()
        for args in (["-p", self.prefix, self.dir], [self.dir]):
            p = self.tool("--apply", *args)
            self.assertEqual(p.returncode, 1, p.stderr)
            self.assertIn(self.dir + "/nginx.conf test failed", p.stderr)
            self.assertIn("everything is as it was", p.stderr)
            self.assertNotIn("done", p.stderr)
            self.assertEqual(self.tree(), before)
        # and back: with a mir4ge that is not whole
        self.write("nginx.conf", self.HEAD % MODULE + " server { listen 18990; include mir4ge/server.conf; } }\n")
        self.run_tool("--apply")
        os.rename(self.dir + "/mir4ge/server.conf", self.dir + "/mir4ge/gone")
        after = self.tree()
        out = self.run_tool("--restore", status=1)
        self.assertIn("nginx -t fails with mir4ge back in", out)
        self.assertEqual(self.tree(), after)
        self.good()
        os.rename(self.dir + "/mir4ge/gone", self.dir + "/mir4ge/server.conf")
        self.run_tool("--restore")
        self.assertIn("server.conf", slurp(self.dir + "/nginx.conf"))

    def test_relative_paths_and_a_prefix(self):
        """load_module, logs and roots go by the prefix, includes and
        certificates by the directory of nginx.conf"""
        os.makedirs(self.prefix + "/modules/here")
        shutil.copy(MODULE, self.prefix + "/modules/here/ngx_http_mir4ge_module.so")
        other = os.path.join(self.prefix, "etc", "my nginx")
        shutil.copytree(self.dir, other)
        self.dir = other
        with open(self.prefix + "/html/.env", "w") as f:
            f.write("X=1")
        self.write("sites/a.conf", "server { listen 18990; root html; include mir4ge/server.conf;"
                                   " auth_basic x; auth_basic_user_file users; }\n")
        self.write("nginx.conf", self.HEAD % "modules/here/ngx_http_mir4ge_module.so" + "    include sites/*.conf;\n"
                   "    access_log logs/of-mine.log;\n}\n")
        self.good()
        before = self.tree()
        # from another directory, with both relative
        run = functools.partial(self.tool, cwd=self.prefix + "/etc")
        p = run("--apply", "-p", "..", "my nginx")
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn(self.prefix + "/html/.env\n", p.stderr)
        self.good()
        self.assertNotIn("mir4ge", slurp(other + "/nginx.conf") + slurp(other + "/sites/a.conf"))
        # without the prefix nginx does not find its module: nothing is claimed
        after = self.tree()
        self.assertEqual(run("--restore", "my nginx").returncode, 1)
        self.assertEqual(self.tree(), after)
        self.assertEqual(run("--restore", "-p", "..", "my nginx").returncode, 0)
        self.assertEqual(self.tree(), before)

    def three(self):
        self.write("sites/a.conf", "server { listen 18990; include mir4ge/server.conf; }\n")
        self.write("sites/b.conf", "server { listen 18991; include mir4ge/server.conf; mir4ge_dry_run on; }\n")
        os.chmod(self.dir + "/sites/b.conf", 0o640)
        self.write("nginx.conf", self.HEAD % MODULE + "    include sites/*.conf;\n}\n")
        self.good()
        before = self.tree()
        self.run_tool("--apply")
        after = self.tree()
        self.run_tool("--restore")
        self.assertEqual(self.tree(), before)
        shutil.rmtree(self.backups)
        return before, after

    TOOLS = ("mv", "cp", "ln", "cat", "rm", "cmp", "sync", "mkdir", "sed", "head")

    def shims(self, what, number):
        """the NUMBERth program the tool starts fails, writes half, or is where
        the tool is stopped"""
        top = self.prefix + "/shims"
        shutil.rmtree(top, True)
        os.makedirs(top)
        # 2, as "cmp" says when it cannot read: 1 would be an answer
        do = {"fail": "exit 2", "half": '"$REAL" "$@" | dd bs=1 count=9 2>/dev/null; exit 2',
              "term": 'kill -TERM $PPID; exec "$REAL" "$@"', "hup": 'kill -HUP $PPID; exec "$REAL" "$@"',
              "kill": "kill -9 0", "late": '"$REAL" "$@"; kill -9 0'}[what]
        for name in self.TOOLS:
            with open("%s/%s" % (top, name), "w") as f:
                f.write("#!/bin/sh\nREAL=%s\necho '%s' >> %s/n\n"
                        "[ \"$(wc -l < %s/n)\" -ne %d ] || { %s; }\nexec \"$REAL\" \"$@\"\n"
                        % (shutil.which(name), name, top, top, number, do))
            os.chmod("%s/%s" % (top, name), 0o755)
        return top + ":"

    def calls(self):
        return slurp(self.prefix + "/shims/n").split()

    def left_over(self):
        return [n for n in self.tree() if "mir4ge-remove" in n]

    def everywhere(self, mode, what):
        """MODE, broken at every step from the one before the first that writes
        anything but temporary files"""
        before, after = self.three()
        start, end = (before, after) if mode == "--apply" else (after, before)
        seen = set()

        def go(number):
            for name in self.left_over():
                os.remove(os.path.join(self.dir, name))
            if self.tree() != before:
                self.run_tool("--restore")
            shutil.rmtree(self.backups, True)
            if mode == "--restore":
                self.run_tool("--apply")
            self.assertEqual(self.tree(), start)
            return self.tool(mode, "-p", self.prefix, self.dir, path=self.shims(what, number), start_new_session=True)
        self.assertEqual(go(0).returncode, 0)
        calls = self.calls()
        first = calls.index("mkdir" if mode == "--apply" else "mv")
        self.assertGreater(len(calls) - first, 25)
        for number in range(first, len(calls) + 1):
            p = go(number)
            at = "%s, %s at %d of %d, %s\n%s" % (mode, what, number, len(calls), calls[number - 1], p.stderr[-1500:])
            now = {n: x for n, x in self.tree().items() if "mir4ge-remove" not in n}
            journal = glob.glob(self.backups + "/*/journal")
            if now not in (before, after):
                self.good()                                         # nginx would start even so
            if what in ("kill", "late"):
                seen.add("before" if now == before else "after" if now == after else "between")
                if journal:
                    self.assertIn("interrupted", self.run_tool("--apply", status=1), at)
                    self.assertIn("interrupted", self.run_tool(status=1), at)
                else:
                    self.assertIn(now, (before, after), at)
                if now != before or journal:
                    self.run_tool("--restore")
                self.assertEqual(self.tree(), before, at)           # and nothing beside it
                self.assertFalse(glob.glob(self.backups + "/*/journal"), at)
            else:
                seen.add("done" if p.returncode == 0 else "undone")
                self.assertEqual(now, end if p.returncode == 0 else start, at)
                self.assertNotIn("NOT everything", p.stderr, at)
                if self.left_over() or journal:                     # when "rm" itself failed
                    self.assertIn(what, ("fail", "half"), at)
                    self.assertEqual(calls[number - 1], "rm", at)
                    self.assertIn("yourself", p.stderr, at)
        return seen

    def test_broken_at_any_step(self):
        """a program fails or writes half, the terminal is closed, the power
        goes: all or nothing, or a way back"""
        def one(work):
            case = Remove("everywhere")
            case.setUp()
            try:
                return case.everywhere(*work)
            finally:
                case.doCleanups()
        works = [(m, w) for m in ("--apply", "--restore") for w in ("fail", "half", "term", "hup", "kill", "late")]
        with ThreadPoolExecutor(os.cpu_count()) as pool:
            for work, seen in zip(works, pool.map(one, works)):
                with self.subTest(work=work):
                    self.assertEqual(seen, {"before", "between", "after"} if work[1] in ("kill", "late")
                                     else {"undone", "done"})

    def test_after_an_interruption_and_an_edit(self):
        """what somebody mended by hand meanwhile is theirs, and the way is free
        again"""
        self.three()
        number = 0
        while True:
            number += 1
            self.assertLess(number, 500)
            if glob.glob(self.backups + "/*/journal"):
                self.run_tool("--restore")
            shutil.rmtree(self.backups, True)
            self.tool("--apply", "-p", self.prefix, self.dir, path=self.shims("late", number), start_new_session=True)
            if "mir4ge" not in slurp(self.dir + "/sites/a.conf"):
                break
        mended = "server { listen 18990; server_name mended; }\n"
        self.write("sites/a.conf", mended)
        out = self.run_tool("--restore", status=1)
        self.assertIn("a.conf was edited since", out)
        self.assertEqual(slurp(self.dir + "/sites/a.conf"), mended)
        self.assertFalse(self.left_over())
        self.good()
        self.run_tool("--apply")
        self.assertNotIn("mir4ge", slurp(self.dir + "/sites/b.conf"))

    def test_one_at_a_time(self):
        if not shutil.which("flock"):
            self.skipTest("no flock")
        before, _ = self.three()
        os.makedirs(self.backups)
        with open(self.backups + "/lock", "w") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            self.assertIn("another mir4ge-remove is at work", self.run_tool("--apply", status=1))
        self.assertEqual(self.tree(), before)

    def test_bytes_that_are_not_ours_stay(self):
        """no last newline, Windows lines, Latin-1: and a file without mir4ge is
        not touched at all"""
        for name, text in (("plain.conf", b"# caf\xe9\r\nserver { listen 18991; }"),
                           ("ours.conf", b"# caf\xe9 \xc5\x82\r\nserver { listen 18990; mir4ge_notfound off; }  ")):
            with open(os.path.join(self.dir, name), "wb") as f:
                f.write(text)
        self.write("nginx.conf", self.HEAD % MODULE + "    include plain.conf; include ours.conf;\n}\n")
        self.good()
        inode = os.stat(self.dir + "/plain.conf").st_ino
        self.run_tool("--apply")
        with open(self.dir + "/ours.conf", "rb") as f:
            self.assertEqual(f.read(), b"# caf\xe9 \xc5\x82\r\nserver { listen 18990;  }  ")
        self.assertEqual(os.stat(self.dir + "/plain.conf").st_ino, inode)
        self.assertEqual(sorted(line.split("/")[-1] for line in slurp(glob.glob(self.backups + "/*/files")[0]).split("\n")
                                if line), ["nginx.conf", "ours.conf"])

    def test_the_modes(self):
        """detect.conf brings locations of its own, and they go with it"""
        for mode in ("detect", "block", "block-docker"):
            with self.subTest(mode=mode):
                self.write("nginx.conf", "load_module %s;\nevents {}\nhttp {\n    include mir4ge/modes.conf;\n"
                           "    server { listen 18990; root html; include mir4ge/%s.conf; }\n}\n" % (MODULE, mode))
                self.good()
                before = self.tree()
                self.run_tool("--apply")
                self.good()
                self.assertEqual(re.sub(r"\s+", " ", slurp(self.dir + "/nginx.conf")).strip(),
                                 "events {} http { server { listen 18990; root html; } }")
                self.run_tool("--restore")
                self.assertEqual(self.tree(), before)
        # but not what the owner wrote there
        shipped = slurp(self.dir + "/mir4ge/detect.conf")
        for text, where in (("location = /.env.local { alias /etc/nginx/mir4ge/fake/env.txt; }", "location ="),
                            ("location = /x { alias /srv/x.txt; }", "location ="),
                            ("location ^~ /.git/config { deny all; }", "location"),
                            ("location ~ \\.bak$ { deny all; }", "location ~")):
            with self.subTest(text=text):
                self.write("mir4ge/detect.conf", shipped + "\n" + text + "\n")
                self.write("nginx.conf", "load_module %s;\nevents {}\nhttp { include mir4ge/modes.conf;"
                           " server { listen 18990; include mir4ge/detect.conf; } }\n" % MODULE)
                self.good()
                before = self.tree()
                self.assertRegex(self.run_tool("--apply", status=1), r"mir4ge/detect\.conf:\d+: " + where)
                self.assertEqual(self.tree(), before)

    def test_the_log_for_fail2ban(self):
        """contrib/fail2ban/hits.conf and the lines its guide adds"""
        shutil.copy(os.path.join(ROOT, "contrib/fail2ban/hits.conf"), self.dir + "/mir4ge")
        log = "access_log logs/hits.log mir4ge_hits if=$mir4ge_hit;"
        self.gone("""
    include mir4ge/hits.conf;
    access_log logs/access.log;
    %s
    server { listen 18990; root html; include mir4ge/server.conf;
        location /own/ { access_log logs/own.log; %s }
    }
""" % (log, log), """
    access_log logs/access.log;
    server { listen 18990; root html;
        location /own/ { access_log logs/own.log; }
    }
""")
        # never empty, so nginx sends it without mir4ge too: for the owner to say
        self.write("nginx.conf", self.HEAD % MODULE + " include mir4ge/hits.conf; server { listen 18990;"
                   " include mir4ge/server.conf; add_header X-Who $mir4ge_client; } }\n")
        self.good()
        before = self.tree()
        self.assertIn("X-Who", self.run_tool("--apply", status=1))
        self.assertEqual(self.tree(), before)

    def test_a_rule_of_the_owners_in_a_file_of_mir4ge(self):
        """it would go with the include, and what it kept closed would be open"""
        shipped = slurp(self.dir + "/mir4ge/server.conf")
        for text, where in (("location ~ \\.bak$ { deny all; }", "deny all"), ("auth_basic x;", "auth_basic x"),
                            ("location /x { return 404; }", "return 404"),
                            ("add_header X-Frame-Options DENY;", "add_header X-Frame-Options"),
                            ("location /up/ { alias /srv/up/; }", "location /up/"),
                            ("location = /.env { root html; }", "root html"),
                            ("access_log logs/mine.log combined;", "access_log logs/mine.log"),
                            ("include /dev/null;", "include /dev/null")):
            with self.subTest(text=text):
                self.write("mir4ge/server.conf", shipped + "\n" + text + "\n")
                self.write("nginx.conf", self.HEAD % MODULE + " server { listen 18990; include mir4ge/server.conf; } }\n")
                self.good()
                before = self.tree()
                self.assertRegex(self.run_tool("--apply", status=1), r"mir4ge/server\.conf:\d+: " + where)
                self.assertEqual(self.tree(), before)
        # a project of that name, with the owner's sites in it
        self.write("mir4ge/server.conf", shipped)
        self.write("srv/mir4ge/shop.conf", "server { listen 18990; }\n")
        self.write("nginx.conf", self.HEAD % MODULE + " include srv/mir4ge/*.conf; }\n")
        self.assertRegex(self.run_tool("--apply", status=1), r"shop\.conf:1: server")


if __name__ == "__main__":
    unittest.main()
