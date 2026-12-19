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

import http.client
import itertools
import os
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

MAIN, DRY, SHORT, REWRITE, TINY, RULES, BEHAVE = range(18080, 18087)
PORTS = (MAIN, DRY, SHORT, REWRITE, TINY, RULES, BEHAVE)

CLOSED = "closed"          # the server dropped the connection (444)
RESET = "reset"            # the server reset the HTTP/2 stream

PREFIX = None
PROC = None

_ips = itertools.count(1)
_ips_lock = threading.Lock()
_sent = {}                  # client address -> requests sent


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


def wait_error_log(pattern, timeout=5):
    """Events counted in the log phase come after the answer too."""
    deadline = time.time() + timeout
    while not re.search(pattern, read("error.log")):
        if time.time() > deadline:
            return False
        time.sleep(0.02)
    return True


def log_problems(logs):
    """Sanitizer reports, crashes, alerts and emergencies in nginx logs.
    UBSan also reports a few harmless spots in the nginx core
    (memcpy(dst, NULL, 0) in ngx_pstrdup): only reports naming mir4ge
    count."""
    problems = [bad for bad in ("AddressSanitizer", "exited on signal",
                                "[alert]", "[emerg]") if bad in logs]
    for report in re.split(r"\n(?=\S+: runtime error: )", logs)[1:]:
        report = report.split("\n\n")[0]
        if "mir4ge" in report:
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
    for d in ("conf", "logs", "html/off", "html/deny"):
        os.makedirs(os.path.join(prefix, d))

    shutil.copytree(os.path.join(ROOT, "fake"),
                    os.path.join(prefix, "conf/mir4ge/fake"))
    shutil.copytree(os.path.join(ROOT, "rules"),
                    os.path.join(prefix, "conf/mir4ge/rules"))
    for name in ("http.conf", "server.conf"):
        shutil.copy(os.path.join(ROOT, "conf", name),
                    os.path.join(prefix, "conf/mir4ge", name))
    open(os.path.join(prefix, "conf/mir4ge/fake/empty.txt"), "wb").close()

    for path, text in (("html/index.html", "ok\n"),
                       ("html/404.html", "custom 404\n"),
                       ("html/off/index.html", "off\n"),
                       ("html/deny/index.html", "deny\n"),
                       ("html/plainfile", "a real file\n")):
        with open(os.path.join(prefix, path), "w") as f:
            f.write(text)

    with open(os.path.join(ROOT, "tests", "nginx.conf")) as f:
        conf = f.read()
    with open(os.path.join(prefix, "conf", "nginx.conf"), "w") as f:
        f.write("load_module %s;\n\n%s" % (MODULE, conf))

    return prefix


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
                   "https://nmap.org/book/nse.html)"):
            with self.subTest(ua=ua):
                self.assertEqual(self.verdict(ua=ua), "dry_ban")

    def test_browsers_and_bots_pass(self):
        for ua in ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/"
                   "537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
                   "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 "
                   "Firefox/133.0",
                   "Mozilla/5.0 (compatible; Googlebot/2.1; "
                   "+http://www.google.com/bot.html)",
                   "curl/8.7.1", "python-requests/2.32.3"):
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
                     "/terraform.tfstate", "/id_rsa", "/storage/logs/laravel.log",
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
                     "/data.json", "/old/", "/env", "/.well-known/"):
            with self.subTest(path=path):
                self.assertEqual(self.verdict(path), "pass")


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

        # logged once a minute per worker, never as an alert
        self.assertTrue(wait_error_log(r"counted as no match"))
        log = read("error.log")
        self.assertLessEqual(log.count("counted as no match"), 2)
        self.assertNotRegex(log, r"\[alert\].*mir4ge")

    def test_no_false_positives(self):
        for path in ("/?q=hello+world", "/?q=union+station", "/?q=select",
                     "/?q=%24%7Bname%7D", "/?" + "a=b&" * 2000):
            with self.subTest(path=path[:40]):
                self.check(path, 200, headers={"Cookie": "a=b; c=d"})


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
            f.write("load_module %s;\n%s" % (MODULE, self.CONF % self.PORT))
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

    def test_bad_regex(self):
        self.refused("pcre2_compile() failed", server='mir4ge_trap ~ "(";')
        self.refused("pcre2_compile() failed", server='mir4ge_ua "[";')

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
        self.refused("pcre2_compile() failed", server='mir4ge_sig "(";')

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
    """tools/mir4ge-init: every installation unique, still valid."""

    def init(self, d, force=False, robots=None):
        env = dict(os.environ, MIR4GE_FORCE="1" if force else "0")
        args = ["--robots", robots] if robots else []
        p = subprocess.run(["sh", os.path.join(ROOT, "tools", "mir4ge-init")]
                           + args + [d], capture_output=True, text=True,
                           env=env, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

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

        traps = re.findall(r"mir4ge_trap (/[a-z-]+-[a-z0-9]{6}/) score=1000;",
                           second[2])
        self.assertEqual(len(traps), 3)

        # .git/HEAD names the branch of .git/config
        branch = re.search(r'\[branch "(\w+)"\]', second[1]).group(1)
        self.assertEqual(slurp(os.path.join(d, "fake/git-HEAD.txt")),
                         "ref: refs/heads/%s\n" % branch)

        # every random secret of the decoy is a canary, nothing else is
        canaries = slurp(os.path.join(d, "local/canaries.conf"))
        pattern = re.search(r'mir4ge_sig "([^"]+)" name=canary score=1000;',
                            canaries).group(1)
        secrets = {t for t in re.findall(r"[A-Za-z0-9]{16,}", second[0])
                   if re.search(r"\d", t) and re.search(r"[A-Za-z]", t)}
        self.assertGreaterEqual(len(secrets), 4)
        self.assertEqual(set(pattern.split("|")), secrets)
        robots = slurp(os.path.join(d, "local/robots.txt"))
        for t in traps:
            self.assertIn("Disallow: %s\n" % t, robots)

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

        # what an older mir4ge-init left behind
        traps_file = os.path.join(d, "local/secret-traps.conf")
        old = slurp(traps_file).replace(" score=1000;", ";")
        with open(traps_file, "w") as f:
            f.write(old)
        for f in ("local/canaries.conf", "fake/git-HEAD.txt"):
            os.remove(os.path.join(d, f))
        env, robots_before = slurp(os.path.join(d, "fake/env.txt")), slurp(robots)

        out = self.init(d, robots=robots)
        self.assertIn("secret traps now ban at once", out)
        self.assertEqual(slurp(traps_file),
                         old.replace(";\n", " score=1000;\n"))
        self.assertTrue(os.path.exists(os.path.join(d, "fake/git-HEAD.txt")))
        self.assertIn("name=canary", slurp(os.path.join(d, "local/canaries.conf")))
        # same decoys, same trap paths, robots.txt untouched
        self.assertEqual(slurp(os.path.join(d, "fake/env.txt")), env)
        self.assertEqual(slurp(robots), robots_before)
        self.assertIn("already initialized", self.init(d))

    def test_secret_traps_and_canaries_ban_whatever_the_threshold(self):
        prefix = make_prefix()
        self.addCleanup(shutil.rmtree, prefix, True)
        d = os.path.join(prefix, "conf/mir4ge")
        self.init(d)

        # a threshold no ordinary trap reaches alone
        http_conf = os.path.join(d, "http.conf")
        conf = slurp(http_conf)
        self.assertIn("threshold=10 ", conf)
        with open(http_conf, "w") as f:
            f.write(conf.replace("threshold=10 ", "threshold=500 "))

        port = 18998
        with open(os.path.join(prefix, "conf", "i.conf"), "w") as f:
            f.write("load_module %s;\ndaemon off;\nworker_processes 1;\n"
                    "error_log logs/error.log info;\npid logs/i.pid;\n"
                    "events {}\nhttp {\ninclude mir4ge/http.conf;\n"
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
            secret = re.findall(r"mir4ge_trap (/\S+/) ",
                                slurp(os.path.join(d, "local/secret-traps.conf")))[0]
            branch = re.search(r'\[branch "(\w+)"\]', slurp(
                os.path.join(d, "fake/git-config.txt"))).group(1)

            # the decoy HEAD; an ordinary trap does not ban at 500
            ip = fresh_ip()
            self.assertEqual(request(port, "/.git/HEAD", ip)[::2],
                             (200, ("ref: refs/heads/%s\n" % branch).encode()))
            self.assertEqual(request(port, "/", ip)[0], 200)

            # one hit on a secret trap bans
            ip = fresh_ip()
            request(port, secret, ip)
            self.assertEqual(request(port, "/", ip)[0], 403)

            # so does a stolen secret, in a header or in the query string
            ip = fresh_ip()
            self.assertEqual(request(port, "/api/me", ip, headers={
                "Authorization": "Bearer " + token})[0], 403)
            self.assertEqual(request(port, "/", ip)[0], 403)
            ip = fresh_ip()
            self.assertEqual(request(port, "/?api_key=" + token.lower(), ip)[0],
                             403)

            # an unknown token is nobody's business
            ip = fresh_ip()
            self.assertEqual(request(port, "/", ip, headers={
                "Authorization": "Bearer " + "a1" * 20})[0], 200)
        finally:
            proc.send_signal(signal.SIGQUIT)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

        logs = slurp(os.path.join(prefix, "logs/error.log"))
        self.assertIn('rule="canary"', logs)
        self.assertEqual(log_problems(logs), [])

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
            return re.findall(r"mir4ge_trap (/\S+/)[ ;]", conf)

        def expected(paths):
            lines = "".join("Disallow: %s\n" % p for p in paths)
            return original.replace("Googlebot\n", "Googlebot\n" + lines) \
                           .replace("Bingbot\n", "Bingbot\n" + lines)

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
        self.assertEqual(slurp(robots),
                         "Sitemap: /s.xml\n\nUser-agent: *\n"
                         + "".join("Disallow: %s\n" % p for p in traps()))


class ZzSanitizers(unittest.TestCase):
    """Runs last: stops nginx and checks that nothing went wrong inside."""

    def test_no_memory_errors_or_crashes(self):
        stop_nginx()
        self.assertEqual(log_problems(read("error.log") + read("stderr.log")),
                         [])


if __name__ == "__main__":
    unittest.main()
