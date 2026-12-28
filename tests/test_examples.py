#!/usr/bin/env python3
"""The directories of examples/, started as a user would after a clone.

    MIR4GE_IMAGE=mir4ge python3 tests/test_examples.py [Compose ...]

Needs Docker with Compose, and only Python's standard library.  Each class
copies one example, puts secrets where people leave them, starts it, switches
from detect to block with a reload, restarts and replaces the containers.

Every run has a project name, a port and a network of its own, so runs can go
on side by side, next to examples somebody uses.  Only what a run created is
removed.
"""

import base64
import contextlib
import html
import http.cookiejar
import ipaddress
import json
import os
import random
import re
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
SECRET = "REAL-SECRET-DO-NOT-SERVE"
# two rules: "block" bans at the second, however often the first is hit
PROBES = ("/.git/index", "/.env")
DECOYS = ("/.env", "/.git/config", "/%2eenv", "//.env", "/x/../.env")


class Network:
    """A /24 for one run, from its choice to release().  Docker refuses a network
    that overlaps another one, so none is taken that Docker has.  And some are
    made long after they were chosen: until then a port of the loopback address,
    one for each, tells other runs on this machine.  It is free again however the
    run ends."""

    PORTS, NUMBERS = 21000, range(1, 255)

    def __init__(self, prefix):
        ids = subprocess.run(["docker", "network", "ls", "-q"], capture_output=True, text=True, check=True).stdout.split()
        # one of them may be gone by now: that is no error
        there = [ipaddress.ip_network(n) for n in subprocess.run(
            ["docker", "network", "inspect", "--format", "{{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids],
            capture_output=True, text=True).stdout.split()]
        for n in random.sample(self.NUMBERS, len(self.NUMBERS)):
            net = ipaddress.ip_network("%s.%d.0/24" % (prefix, n))
            if any(net.version == t.version and net.overlaps(t) for t in there):
                continue
            self.held = socket.socket()
            try:
                self.held.bind(("127.0.0.1", self.PORTS + n))
            except OSError:
                self.held.close()
                continue
            self.start = "%s.%d." % (prefix, n)
            return
        raise AssertionError("no network left in %s.0.0/16" % prefix)

    def release(self):
        self.held.close()


class Site:
    """One example, running.  Clients are the loopback addresses of the
    container the visitors come to: one address each."""

    def __init__(self, name, entry="nginx", env=None, service="nginx"):
        self.name, self.entry, self.service = name, entry, service
        self.host = None                # the Host header; default: our address
        self.tmp = tempfile.mkdtemp(prefix="mir4ge-ex-")
        self.dir = os.path.join(self.tmp, name)
        shutil.copytree(os.path.join(ROOT, "examples", name), self.dir)
        self.env = dict(os.environ, **(env or {}),
                        COMPOSE_PROJECT_NAME="mir4ge-test-%s-%s" % (name, uuid.uuid4().hex[:12]))
        self.net = "10.213.84." if name == "nginx-proxy-manager" else "10.213.83."
        self.held = None
        self.choose()

    def choose(self):
        """A free port and, where the example fixes one, another network"""
        with contextlib.ExitStack() as held:
            for name in ("TLS_PORT", "ADMIN_PORT", "PORT"):
                s = held.enter_context(socket.socket())
                s.bind(("127.0.0.1", 0))
                self.port = s.getsockname()[1]
                self.env[name] = str(self.port)
        self.base = "http://127.0.0.1:%d" % self.port
        if self.held:
            self.held.release()
        self.held = Network("10.213")
        net = self.held.start
        for path in ("compose.yaml", "conf.d/site.conf", "add-to-existing.yaml"):
            path = os.path.join(self.dir, path)
            if not os.path.exists(path):
                continue
            with open(path) as f:
                text = f.read()
            with open(path, "w") as f:
                f.write(text.replace(self.net, net))
        self.net = net

    def start(self):
        """The first start: somebody else may take the port, or a network that is
        none of a test, between our choice and this"""
        for left in range(9, -1, -1):
            try:
                self.compose("up", "-d")
                break
            except AssertionError as e:
                if not left or not re.search(
                        "port is already allocated|address already in use|Pool overlaps", str(e)):
                    raise
                self.compose("down", "-v", check=False)
                self.choose()
        self.ready()

    def compose(self, *args, check=True):
        p = subprocess.run(["docker", "compose", *args], cwd=self.dir, env=self.env,
                           capture_output=True, text=True)
        if check and p.returncode:
            raise AssertionError("docker compose %s:\n%s%s\n%s" % (
                " ".join(args), p.stdout, p.stderr,
                self.compose("logs", "--tail", "40", check=False)))
        return p.stdout + p.stderr

    def up(self, *args):
        self.compose("up", "-d", *args)
        self.ready()

    def ready(self, timeout=180):
        end = time.time() + timeout
        while True:
            try:
                with urllib.request.urlopen(self.base + "/", timeout=10) as r:
                    if r.status == 200:
                        return
            except urllib.error.HTTPError as e:
                e.close()
            except OSError:
                pass
            if time.time() > end:
                raise AssertionError("%s does not answer\n%s" % (
                    self.name, self.compose("logs", "--tail", "60", check=False)))
            time.sleep(1)

    def get(self, client, path, *args):
        """(status, body) for the visitor 127.0.0.CLIENT; 0: no answer"""
        out = self.compose("exec", "-T", self.entry, "curl", "-s", "-m", "3", "-A", UA,
                           "--path-as-is", "--interface", "127.0.0.%d" % client,
                           "-g", "-H", "Host: " + (self.host or "127.0.0.1:%d" % self.port),
                           "-w", "\n%{http_code}", *args,
                           "http://127.0.0.1" + path, check=False)
        body, _, status = out.rpartition("\n")
        return int(status), body

    def log(self, pattern, timeout=5):
        end = time.time() + timeout
        while True:
            found = re.findall(pattern, self.compose("logs", "--no-log-prefix", self.service))
            if found or time.time() > end:
                return found
            time.sleep(.3)

    def block(self, mode="block-docker"):
        """what the README says: edit the line, test, reload"""
        path = os.path.join(self.dir, "conf.d", "site.conf")
        with open(path) as f:
            conf = f.read()
        conf, n = re.subn(r"include mir4ge/(detect|block|block-docker)\.conf;", "include mir4ge/%s.conf;" % mode, conf)
        assert n == 1
        # an editor may well write a new file in place of the old one
        with open(path + ".new", "w") as f:
            f.write(conf)
        os.replace(path + ".new", path)
        end = time.time() + 10
        while self.compose("exec", "-T", self.service, "cat", "/etc/nginx/conf.d/site.conf") != conf:
            assert time.time() < end, "the container does not see the edited file"
            time.sleep(.2)
        self.compose("exec", "-T", self.service, "nginx", "-t")
        self.compose("exec", "-T", self.service, "nginx", "-s", "reload")
        time.sleep(1.5)

    def decoy(self):
        return self.compose("exec", "-T", self.service, "cat", "/etc/nginx/mir4ge/fake/env.txt")

    def close(self):
        self.compose("--profile", "*", "down", "-v", "--remove-orphans", check=False)
        # and what a file named that is gone, when a test failed half way
        for kind in ("network", "volume"):
            left = subprocess.run(["docker", kind, "ls", "-q", "--filter", "label=com.docker.compose.project="
                                   + self.env["COMPOSE_PROJECT_NAME"]], capture_output=True, text=True).stdout.split()
            if left:
                subprocess.run(["docker", kind, "rm", *left], capture_output=True)
        self.held.release()
        shutil.rmtree(self.tmp, ignore_errors=True)


class Networks(unittest.TestCase):
    """runs side by side do not get in each other's way"""

    def test(self):
        a, b = Network("10.213"), Network("10.213")
        self.addCleanup(a.release)
        self.addCleanup(b.release)
        self.assertNotEqual(a.start, b.start)

        def only(net):
            """the choice of a run for which no other number is left"""
            return type("Only", (Network,), {"NUMBERS": [int(net.start.split(".")[2])]})("10.213")
        with self.assertRaisesRegex(AssertionError, "no network left"):         # b is held, Docker does not know it
            only(b)
        name = "mir4ge-test-net-" + uuid.uuid4().hex[:12]
        subprocess.run(["docker", "network", "create", "--subnet", a.start + "0/25", name], check=True, capture_output=True)
        self.addCleanup(subprocess.run, ["docker", "network", "rm", name], capture_output=True)
        a.release()
        with self.assertRaisesRegex(AssertionError, "no network left"):         # not held, but Docker has it
            only(a)
        b.release()
        again = only(b)
        self.addCleanup(again.release)
        self.assertEqual(again.start, b.start)


class Example:
    """What holds for every example.  Tests run in the order of their
    names, on one running site."""

    NAME = None
    ENTRY, ENV, SERVICE = "nginx", {}, "nginx"
    PAGES = ["/"]
    REAL = ["/.env", "/.git/config", "/sub/.env", "/backup.sql", "/old/site.conf",
            "/index.html.bak", "/index.html~", "/compose.yaml", "/docker-compose.yml",
            "/Dockerfile", "/composer.json", "/db.sql.gz", "/mine.sqlite", "/id_rsa", "/secret.p12",
            "/%2eenv", "//.env", "/x/../.env"]

    @classmethod
    def setUpClass(cls):
        cls.site = Site(cls.NAME, cls.ENTRY, cls.ENV, cls.SERVICE)
        cls.addClassCleanup(cls.site.close)
        cls.prepare()
        cls.site.start()

    @classmethod
    def prepare(cls):
        pass

    def pages(self, client):
        for path in self.PAGES:
            with self.subTest(path=path, client=client):
                self.assertEqual(self.site.get(client, path)[0], 200)

    def real_files(self, first_client):
        for n, path in enumerate(self.REAL):
            with self.subTest(path=path):
                status, body = self.site.get(first_client + n, path)
                self.assertNotIn(SECRET, body)
                if path not in DECOYS:
                    self.assertIn(status, (403, 404))

    def test_1_detect_notes_and_refuses_nobody(self):
        self.pages(10)
        for _ in range(3):
            status, body = self.site.get(11, "/.env")
            self.assertEqual((status, body), (200, self.site.decoy()))
            self.site.get(11, "/.git/config")
            self.pages(11)
        self.assertTrue(self.site.log(
            r'mir4ge: trap key=127\.0\.0\.11 .*banned=no dry_run=on rule="/\.env"'))
        self.assertTrue(self.site.log(r"127\.0\.0\.11 .* mir4ge=dry_trap "))
        self.assertFalse(self.site.log(r"mir4ge=(?:ban|dry_ban) ", 0))

    def test_2_real_files_are_safe_in_detect(self):
        self.real_files(30)

    def test_3_block_starts_without_what_detect_saw(self):
        self.site.block()
        self.assertEqual(self.site.get(11, "/")[0], 200)
        status, body = self.site.get(12, "/.env")
        self.assertEqual((status, body), (200, self.site.decoy()))
        self.site.get(12, "/.env")
        self.assertEqual(self.site.get(12, "/")[0], 200)                 # one rule, one mistake
        self.site.get(12, "/.git/index")
        self.assertEqual(self.site.get(12, "/")[0], 403)
        self.assertTrue(self.site.log(r"mir4ge: trap key=127\.0\.0\.12 .*banned=yes rule="))
        self.pages(11)                       # the others get in
        self.pages(13)

    def test_3b_nobody_closes_the_site_where_docker_hides_addresses(self):
        """from this machine, through the published port: one of Docker's own
        addresses, as everybody has with Docker Desktop"""
        self.site.block()
        def ask(path):
            req = urllib.request.Request(self.site.base + path)
            if self.site.host:
                req.add_header("Host", self.site.host)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                e.close()
                return e.code
        for path in ("/.env", "/.git/index", "/?x=%24%7Bjndi:ldap://x/%7D"):
            ask(path)
        self.assertEqual(ask("/"), 200)

    def test_4_real_files_are_safe_in_block(self):
        self.real_files(60)

    def test_5_a_reload_keeps_bans(self):
        self.site.compose("exec", "-T", self.SERVICE, "nginx", "-s", "reload")
        time.sleep(1.5)
        self.assertEqual(self.site.get(12, "/")[0], 403)

    def test_6_restart(self):
        decoy = self.site.decoy()
        self.site.compose("restart")
        self.site.ready()
        self.assertEqual(self.site.decoy(), decoy)
        self.pages(12)                       # bans are in memory only
        for path in PROBES:
            self.site.get(14, path)
        self.assertEqual(self.site.get(14, "/")[0], 403)

    def test_7_new_containers(self):
        decoy = self.site.decoy()
        def unnamed():
            # volumes of these containers without a name: "down" leaves them behind
            out = subprocess.run(["docker", "inspect", "--format",
                                  '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}',
                                  *self.site.compose("ps", "-aq").split()],
                                 capture_output=True, text=True, check=True).stdout.split()
            return [v for v in out if not v.startswith(self.site.env["COMPOSE_PROJECT_NAME"])]
        self.assertEqual(unnamed(), [])
        self.site.compose("down")
        self.site.up()
        self.assertEqual(self.site.decoy(), decoy)
        self.pages(15)
        for path in PROBES:
            self.site.get(15, path)
        self.assertEqual(self.site.get(15, "/")[0], 403)

    def test_8_only_this_machine(self):
        for line in self.site.compose("ps", "--format", "{{.Ports}}").splitlines():
            for bound in re.findall(r"(\S+):\d+->", line):
                self.assertEqual(bound, "127.0.0.1")


class Compose(Example, unittest.TestCase):
    NAME = "compose"
    PAGES = ["/", "/index.html", "/.well-known/security.txt", "/style.css"]

    @classmethod
    def prepare(cls):
        site = os.path.join(cls.site.dir, "site")
        for name in ("style.css", ".well-known/security.txt"):
            os.makedirs(os.path.dirname(os.path.join(site, name)), exist_ok=True)
            with open(os.path.join(site, name), "w") as f:
                f.write("fine")
        for name in (".env", ".git/config", "sub/.env", "backup.sql", "old/site.conf",
                     "db.sql.gz", "mine.sqlite", "id_rsa", "secret.p12",
                     "index.html.bak", "index.html~", "compose.yaml",
                     "docker-compose.yml", "Dockerfile", "composer.json"):
            os.makedirs(os.path.dirname(os.path.join(site, name)), exist_ok=True)
            with open(os.path.join(site, name), "w") as f:
                f.write(SECRET)


class ReverseProxy(Example, unittest.TestCase):
    # the application answers every path with 200: what is refused is nginx's
    NAME, APP = "reverse-proxy", "app"
    PAGES = ["/", "/api/items?id=1", "/.well-known/acme-challenge/x"]
    REAL = ["/.env", "/.git/config", "/.git/index", "/.env.local", "/backup.sql", "/config.php.bak",
            "/mine.sql.gz", "/mine.sqlite3", "/id_ed25519", "/secret.p12",
            "/index.html~", "/%2eenv", "//.env", "/x/../.env"]

    def own_files(self, client):
        """what people keep in Gitea or Nextcloud goes through, unnoticed"""
        for path in ("/anna/shop/src/branch/main/.env.example",
                     "/anna/shop/raw/branch/main/docker-compose.yml.dist",
                     "/remote.php/dav/files/anna/shop/.git/config",
                     "/remote.php/dav/files/anna/router.conf",
                     "/remote.php/dav/files/anna/compose.yaml",
                     "/remote.php/dav/files/anna/notes/config.php.bak"):
            with self.subTest(path=path):
                status, body = self.site.get(client, path)
                self.assertEqual(status, 200)
                self.assertIn("GET " + path, body)                  # the application's answer
        self.assertEqual(self.site.get(client, "/")[0], 200)
        self.assertFalse(self.site.log(r"key=127\.0\.0\.%d " % client, 0))

    def test_2b_own_files_in_detect(self):
        self.own_files(28)

    def test_4b_own_files_in_block(self):
        self.own_files(29)

    def test_9_websocket(self):
        head = self.site.get(24, "/echo", "-N", "-D", "-", "-o", "/dev/null", "-H", "Connection: Upgrade",
                             "-H", "Upgrade: websocket", "-H", "Sec-WebSocket-Version: 13",
                             "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==")[1]
        self.assertIn(" 101 Switching Protocols", head)
        self.assertIn("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", head)

    def test_9_no_other_upgrade(self):
        """h2c would be a tunnel past mir4ge"""
        for value in ("h2c", "websocket, h2c", "h2c,websocket", "TLS/1.0"):
            body = self.site.get(24, "/", "-H", "Connection: Upgrade, HTTP2-Settings", "-H", "Upgrade: " + value,
                                 "-H", "HTTP2-Settings: AAMAAABkAAQAAP__")[1]
            self.assertIn("GET / HTTP/1.1", body)
            self.assertNotRegex(body, r"(?mi)^(upgrade|connection):", value)

    def test_9_uploads_do_not_fill_the_disk(self):
        """20 MB sent, the rest never comes"""
        self.site.compose("exec", "-T", self.ENTRY, "sh", "-c",
                          "(printf 'PUT /up HTTP/1.1\\r\\nHost: %s\\r\\nContent-Length: 90000000\\r\\n\\r\\n';"
                          " head -c 20000000 /dev/zero; sleep 6) | timeout 8 bash -c"
                          " 'exec 3<>/dev/tcp/127.0.0.1/80; cat >&3' >/dev/null 2>&1 &"
                          % (self.site.host or "x"))
        time.sleep(4)
        for service in {self.site.service, self.ENTRY} - {"npm"}:
            used = self.site.compose("exec", "-T", service, "sh", "-c",
                                     "for p in /proc/[0-9]*/fd/*; do [ -f $p ] && readlink $p; done 2>/dev/null |"
                                     " grep _temp/ || true; du -sk /var/cache/nginx | cut -f1")
            self.assertLess(int(used.split()[-1]), 1000, (service, used))
            self.assertNotIn("_temp/", used)

    def test_9_slow_uploads_of_one_visitor_have_a_limit(self):
        if self.NAME == "nginx-proxy-manager":
            self.skipTest("Nginx Proxy Manager takes the whole upload first")
        slow = ("for i in $(seq 25); do curl -s -o /dev/null --interface 127.0.0.%d -A '%s' -T - -m 9 --limit-rate 600"
                " http://127.0.0.1/up < /dev/zero & done; sleep 8" % (77, UA))
        p = subprocess.Popen(["docker", "compose", "exec", "-T", self.ENTRY, "bash", "-c", slow], cwd=self.site.dir,
                             env=self.site.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(4)
        self.assertEqual(self.site.get(77, "/up", "-X", "POST", "-d", "x=1")[0], 429)
        self.assertEqual(self.site.get(77, "/")[0], 200)                 # only uploads
        self.assertEqual(self.site.get(78, "/up", "-X", "POST", "-d", "x=1")[0], 200)
        p.wait()
        time.sleep(3)
        self.assertEqual(self.site.get(77, "/up", "-X", "POST", "-d", "x=1")[0], 200)

    def test_9_large_upload(self):
        self.site.compose("exec", "-T", self.ENTRY, "sh", "-c", "head -c 30000000 /dev/zero > /tmp/big")
        self.assertEqual(self.site.get(24, "/upload", "-X", "PUT", "-T", "/tmp/big", "-m", "20")[0], 200)

    def test_9_application_is_told_the_client(self):
        body = self.site.get(20, "/", "-H", "X-Forwarded-For: 203.0.113.9")[1]
        self.assertRegex(body.replace("\r", ""), r"X-Real-Ip: 127\.0\.0\.20\n")
        self.assertIn("X-Forwarded-For: 127.0.0.20\n", body.replace("\r", ""))
        self.assertNotIn("203.0.113.9", body)

    def test_2c_no_cache_may_keep_a_decoy(self):
        out = self.site.get(31, "/.env", "-D", "-", "-o", "/dev/null")[1]
        self.assertEqual(re.findall(r"(?mi)^cache-control: *(.*?)\r?$", out), ["no-store"])
        # the breadcrumb looks like any other path: a header would tell them apart
        secret = re.search(r"mir4ge_trap [^/\n]*(/[^ ;\"\n]+)", self.site.compose(
            "exec", "-T", self.site.service, "cat", "/etc/nginx/mir4ge/local/breadcrumbs.conf"))[1]
        heads = []
        for path in ("/", secret, "/nothing/there"):
            out = self.site.get(31, path, "-D", "-", "-o", "/dev/null")[1]
            self.assertEqual(re.findall(r"(?mi)^cache-control: *(.*?)\r?$", out), [], path)
            heads.append(re.findall(r"(?m)^([\w-]+):", out))
        self.assertEqual(heads[1], heads[2])

    def test_9_no_cache_may_keep_a_ban(self):
        def header(client, path):
            out = self.site.get(client, path, "-D", "-", "-o", "/dev/null")[1]
            # a newer module says it for a ban too: the same line twice means the same
            return sorted(set(re.findall(r"(?mi)^cache-control: *(.*?)\r?$", out)))
        self.assertEqual(header(25, "/"), [])                # the application's own
        self.assertEqual(header(25, "/.git/x"), ["no-store"])            # a trap
        self.assertEqual(self.site.get(25, "/")[0], 200)
        self.site.get(25, "/.env")
        self.assertEqual(self.site.get(25, "/")[0], 403)
        self.assertEqual(header(25, "/"), ["no-store"])                  # a ban
        self.assertEqual(header(26, "/?x=%24%7Bjndi:ldap://x/%7D"), ["no-store"])
        self.assertEqual(header(27, "/"), [])

    def test_9_a_new_application_container_is_found(self):
        self.site.compose("up", "-d", "--force-recreate", self.APP)
        end = time.time() + 30
        while self.site.get(21, "/")[0] != 200:
            self.assertLess(time.time(), end)
            time.sleep(1)


class BehindProxy(ReverseProxy):
    NAME, ENTRY = "behind-proxy", "front"

    def test_9_nobody_gets_somebody_else_banned(self):
        for path in PROBES:
            self.site.get(22, path, "-H", "X-Forwarded-For: 127.0.0.23")
        self.assertEqual(self.site.get(22, "/")[0], 403)
        self.assertEqual(self.site.get(22, "/", "-H", "X-Forwarded-For: 127.0.0.24")[0], 403)
        self.pages(23)

    def test_9_the_proxy_itself_is_never_the_client(self):
        self.assertFalse(self.site.log("key=" + re.escape(self.site.net), 0))

    def test_9_no_way_past_the_proxy(self):
        self.assertEqual(self.site.compose("port", self.SERVICE, "80", check=False)
                         .strip().removeprefix(":0"), "")


class BehindCDN(unittest.TestCase):
    """client -> CDN -> load balancer -> nginx with mir4ge -> application, set up
    as the guide says.  "cdn" and "front" are nginx, each adding the address it
    sees to X-Forwarded-For; clients are the loopback addresses of either."""

    V6 = "2001:db8:cd::"

    @classmethod
    def setUpClass(cls):
        outer = Network("198.18")                                       # not private: nothing lets it in by itself
        cls.addClassCleanup(outer.release)                              # after the site is gone
        cls.outer = outer.start
        cls.site = site = Site("behind-proxy", "cdn")
        cls.addClassCleanup(site.close)
        shutil.copytree(site.dir + "/front", site.dir + "/cdn")
        with open(site.dir + "/cdn/default.conf") as f:
            conf = f.read()
        with open(site.dir + "/cdn/default.conf", "w") as f:
            f.write(conf.replace("http://nginx;", "http://front;"))
        with open(site.dir + "/compose.override.yaml", "w") as f:
            f.write("""
services:
  cdn:
    image: nginx:1.30
    volumes: ["./cdn:/etc/nginx/conf.d:ro"]
    depends_on: [front]
    networks: {outer: {ipv4_address: %s2}}
  front:
    networks: {outer: {ipv4_address: %s3}}
networks: {outer: {ipam: {config: [{subnet: %s0/24}]}}}
""" % ((cls.outer,) * 3))
        site.start()

    def edit(self, change):
        path = self.site.dir + "/conf.d/site.conf"
        with open(path) as f:
            text = f.read()
        new = change(text)
        self.assertNotEqual(new, text)
        with open(path, "w") as f:
            f.write(new)

    def fresh(self):
        self.site.compose("restart", "nginx")
        end = time.time() + 30
        while self.site.get(9, "/")[0] != 200:
            self.assertLess(time.time(), end)
            time.sleep(.5)

    def through(self, name, client, path, *args, to="127.0.0.1"):
        """STATUS for a client that comes to NAME"""
        return int(self.site.compose("exec", "-T", name, "curl", "-g", "-s", "-m", "3", "-o", "/dev/null", "-A", UA,
                                     *(["--interface", "127.0.0.%d" % client] if client else []), *args,
                                     "-w", "%{http_code}", "http://%s%s" % (to, path), check=False)[-3:])

    def as_front(self, forwarded, path):
        """what the load balancer sends for a client far away"""
        return self.through("front", 0, path, "-H", "X-Forwarded-For: " + forwarded, to="nginx")

    def test_1_without_the_ranges_all_are_the_cdn(self):
        """what the guide warns of, and how its command shows it"""
        self.site.block()
        for path in PROBES:
            self.site.get(20, path)
        self.assertEqual(self.site.get(21, "/")[0], 403)
        with open(os.path.join(ROOT, "examples", "README.md")) as f:
            command = re.search(r"docker compose logs --no-log-prefix nginx \| grep .*", f.read()).group(0)
        out = subprocess.run(["sh", "-c", command], cwd=self.site.dir, env=self.site.env, capture_output=True,
                             text=True).stdout
        self.assertRegex(out, r"(?m)^ *\d+ %s2 mir4ge=" % re.escape(self.outer))

    def test_2_the_ranges(self):
        def ranges(text):
            text, n = re.subn(r"(?m)^( *)#((?:set_real_ip_from|mir4ge_allow) (?:198\.18\.0\.0/24|%s/48);)$" % self.V6,
                              r"\1\2", text)
            self.assertEqual(n, 4)
            return text.replace("198.18.0.0/24", self.outer + "0/24")
        self.edit(ranges)
        self.site.compose("exec", "-T", "nginx", "nginx", "-t")
        self.fresh()
        self.assertEqual([self.site.get(30, path)[0] for path in PROBES], [404, 200])
        self.assertEqual(self.site.get(30, "/")[0], 403)
        self.assertEqual(self.site.get(31, "/")[0], 200)

    def test_3_nobody_writes_an_address(self):
        """through the CDN, and past it"""
        for name, client in (("cdn", 40), ("front", 42)):
            with self.subTest(way=name):
                for forged in ("127.0.0.77", "127.0.0.77, %s2" % self.outer, "%s2, 127.0.0.77" % self.outer,
                               "unknown", "127.0.0.77, x", ", ,", "2001:db8:1:2::77"):
                    for path in PROBES:
                        self.through(name, client, path, "-H", "X-Forwarded-For: " + forged)
                self.assertEqual(self.through(name, client, "/"), 403)
                self.assertEqual(self.through(name, client, "/", "-H", "X-Forwarded-For: 127.0.0.78"), 403)
                self.assertEqual(self.through(name, client + 1, "/"), 200)
        self.assertEqual(self.through("cdn", 77, "/"), 200)
        self.assertFalse(self.site.log(r"key=(?:127\.0\.0\.77|2001:db8:1:2::)", 0))

    def test_4_from_the_addresses_of_the_cdn(self):
        """the exception the guide names"""
        for path in PROBES:
            self.through("cdn", 0, path, "-H", "X-Forwarded-For: 127.0.0.88", to="front")
        self.assertEqual(self.through("cdn", 88, "/"), 403)

    def test_5_without_the_header(self):
        """a health check of the load balancer: it is let in, and stays in"""
        for path in PROBES * 2:
            self.through("front", 0, path, to="nginx")
        self.assertEqual(self.through("front", 0, "/", to="nginx"), 200)
        for path in PROBES:
            self.as_front(self.outer + "2", path)                       # nor the CDN itself
        self.assertEqual(self.as_front(self.outer + "2", "/"), 200)
        self.assertEqual(self.site.get(50, "/")[0], 200)

    def test_6_ipv6(self):
        cdn = self.V6 + "7"
        self.assertEqual(self.as_front("2001:db8:1:2::5, " + cdn, "/"), 200)
        for path in PROBES:
            self.as_front("2001:db8:1:2::5, " + cdn, path)
        self.assertEqual(self.as_front("2001:db8:1:2::9, " + cdn, "/"), 403)    # the same /64
        self.assertEqual(self.as_front("2001:db8:1:2::5, %s2" % self.outer, "/"), 403)
        self.assertEqual(self.as_front("2001:db8:1:3::5, " + cdn, "/"), 200)
        for path in PROBES:
            self.as_front("192.0.2.9, " + cdn, path)
        self.assertEqual(self.as_front("192.0.2.9, %s2" % self.outer, "/"), 403)
        self.assertEqual(self.as_front("192.0.2.10, " + cdn, "/"), 200)
        self.assertFalse(self.site.log(r"key=" + self.V6, 0))


class NginxProxyManager(BehindProxy):
    """With the real thing, set up through its interface's own API."""

    NAME, ENTRY, SERVICE, APP = "nginx-proxy-manager", "npm", "mir4ge", "cloud"
    HOSTS = ("cloud.example.com", "git.example.com")

    @classmethod
    def prepare(cls):
        with open(os.path.join(cls.site.dir, "compose.override.yaml"), "w") as f:
            f.write("services: {npm: {environment: {INITIAL_ADMIN_EMAIL: a@example.org,"
                    " INITIAL_ADMIN_PASSWORD: %s}}}\n" % SECRET)
        cls.site.host = cls.HOSTS[0]
        ready, cls.site.ready = cls.site.ready, lambda: None
        cls.site.start()
        cls.site.start, cls.site.ready = lambda: None, cls.up
        end = time.time() + 120
        while '"setup":true' not in cls.api("", check=False):
            assert time.time() < end, cls.site.compose("logs", "--tail", "40", "npm")
            time.sleep(1)
        token = json.loads(cls.api("tokens", {"identity": "a@example.org", "secret": SECRET}))["token"]
        for host in cls.HOSTS:
            out = json.loads(cls.api("nginx/proxy-hosts", {
                "domain_names": [host], "forward_scheme": "http", "forward_host": cls.site.net + "3",
                "forward_port": 80, "allow_websocket_upgrade": True, "access_list_id": 0,
                "certificate_id": 0, "ssl_forced": False, "caching_enabled": False,
                "block_exploits": True, "advanced_config": "", "meta": {}, "http2_support": False,
                "hsts_enabled": False, "hsts_subdomains": False, "locations": []}, token))
            assert out.get("id"), out
        cls.up()

    @classmethod
    def api(cls, path, data=None, token="", check=True):
        args = ["-H", "Content-Type: application/json", "-d", json.dumps(data)] if data else []
        return cls.site.compose("exec", "-T", "npm", "curl", "-s", "-H", "Authorization: Bearer " + token,
                                *args, "http://127.0.0.1:81/api/" + path, check=check)

    @classmethod
    def up(cls, timeout=120):
        end = time.time() + timeout
        while cls.site.get(9, "/")[0] != 200:
            assert time.time() < end, cls.site.compose("logs", "--tail", "40")
            time.sleep(1)

    def test_9_each_name_has_its_service_and_a_ban_covers_both(self):
        names = {}
        for host in self.HOSTS:
            self.site.host = host
            body = self.site.get(46, "/")[1]
            self.assertIn("Host: %s\n" % host, body.replace("\r", ""))
            names[host] = re.search(r"Hostname: (\S+)", body).group(1)
        self.assertEqual(len(set(names.values())), 2, names)
        self.assertEqual([self.site.get(46, path)[0] for path in PROBES], [404, 200])
        for self.site.host in reversed(self.HOSTS):
            self.assertEqual(self.site.get(46, "/")[0], 403)
            self.assertEqual(self.site.get(47, "/")[0], 200)

    def test_9_ipv6_visitors_are_banned_by_network(self):
        """what Nginx Proxy Manager sends for them, from its address"""
        def visit(address, path):
            return self.site.compose("exec", "-T", "npm", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H",
                                     "Host: " + self.HOSTS[0], "-H", "X-Real-IP: " + address,
                                     "http://%s3%s" % (self.site.net, path))[-3:]
        self.assertEqual(visit("2001:db8:1:2::5", "/"), "200")
        for path in PROBES:
            visit("2001:db8:1:2::5", path)
        self.assertEqual(visit("2001:db8:1:2:a:b:c:d", "/"), "403")         # the same network
        self.assertEqual(visit("2001:db8:1:3::5", "/"), "200")
        self.assertEqual(visit("192.0.2.200", "/"), "200")

    def test_9_hidden_addresses_ban_nobody(self):
        # from the machine itself, as Docker Desktop shows every visitor: the
        # gateway of the network, or whatever address Docker puts there
        def host(path):
            req = urllib.request.Request(self.site.base + path, headers={"Host": self.HOSTS[0]})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                e.close()
                return e.code
        for path in PROBES * 2:
            host(path)
        self.assertEqual(host("/"), 200)
        seen = set(self.site.log(r"(?m)^(\S+) - .* mir4ge=allow "))
        self.assertEqual(seen, {self.site.net + "1"})

    def test_a_nobody_claims_an_address_where_docker_hides_them(self):
        """from the machine itself, so through the gateway of the network"""
        def claim(address, path):
            req = urllib.request.Request(self.site.base + path, headers={
                "Host": self.HOSTS[0], "X-Real-IP": address, "X-Forwarded-For": address})
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                e.close()
                return e.code
        for path in PROBES:
            claim("198.51.100.7", path)
        self.assertEqual(claim("198.51.100.7", "/"), 200)
        self.assertFalse(self.site.log(r"key=198\.51\.100\.7 ", 2))
        # and from a private address in the same network, with any header there is
        for header in ("X-Real-IP", "X-Forwarded-For", "X-None", "CF-Connecting-IP", "Forwarded"):
            for path in PROBES + ("/",):
                self.site.compose("exec", "-T", "mir4ge", "curl", "-s", "-o", "/dev/null", "-H", "Host: " + self.HOSTS[0],
                                  "-H", header + ": 198.51.100.9", "http://%s2%s" % (self.site.net, path))
        self.assertFalse(self.site.log(r"key=198\.51\.100\.9 ", 2))
        # without the file it believes them: what the guide warns of
        with open(self.site.dir + "/npm/server_proxy.conf") as f:
            self.assertEqual(re.findall(r"(?m)^[^#\n].*", f.read()), ["set_real_ip_from 255.255.255.255;"])
        # npm has made root the owner of the file, not of the directory
        os.rename(self.site.dir + "/npm/server_proxy.conf", self.site.dir + "/npm/off")
        open(self.site.dir + "/npm/server_proxy.conf", "w").close()
        self.site.compose("restart", "npm")
        self.up()
        for path in PROBES:
            claim("198.51.100.8", path)
        self.assertTrue(self.site.log(r"key=198\.51\.100\.8 .*banned=yes"))
        os.replace(self.site.dir + "/npm/off", self.site.dir + "/npm/server_proxy.conf")
        self.site.compose("restart", "npm")
        self.up()

    def test_b_everything_is_down(self):
        """the commands of the guide, with a mir4ge that does not start"""
        with open(os.path.join(ROOT, "examples", "README.md")) as f:
            section = f.read().split("### Everything is down\n")[1].split("\n## ")[0]
        around, why, back = re.findall(r"```sh\n(.*?)```", section, re.S)

        def run(command):
            p = subprocess.run(["bash", "-c", command], cwd=self.site.dir, env=self.site.env, capture_output=True, text=True)
            return p.returncode, p.stdout + p.stderr
        path = self.site.dir + "/conf.d/site.conf"
        with open(path) as f:
            good = f.read()
        with open(path, "w") as f:
            f.write(good.replace("server {", "server {{", 1))
        self.site.compose("restart", "mir4ge")
        time.sleep(3)
        for self.site.host in self.HOSTS:
            self.assertIn(self.site.get(60, "/")[0], (0, 502, 504))
        start = time.time()
        code, out = run("set -e\n" + around)
        self.assertEqual(code, 0, out)
        names = set()
        for self.site.host in self.HOSTS:
            while self.site.get(60, "/")[0] != 200:
                self.assertLess(time.time(), start + 60)
                time.sleep(.5)
            body = self.site.get(60, "/")[1]
            self.assertIn("X-Real-Ip: 127.0.0.60", body)
            names.add(re.search(r"Hostname: (\S+)", body).group(1))
            self.assertEqual(self.site.get(60, "/.env")[0], 403)         # still closed, and nobody is banned
            self.assertEqual(self.site.get(60, "/")[0], 200)
        self.assertEqual(len(names), 2)
        self.site.host = self.HOSTS[0]
        self.test_9_websocket()
        code, out = run(why)
        self.assertNotEqual(code, 0)
        self.assertEqual(len(re.findall(r"\[emerg\].*site\.conf", out)) > 1, True, out)
        with open(path, "w") as f:
            f.write(good)
        code, out = run(why)
        self.assertEqual(code, 0, out)
        self.assertIn("test is successful", out)
        self.assertEqual(self.site.get(61, "/")[0], 200)                 # all that time
        code, out = run("set -e\n" + back)
        self.assertEqual(code, 0, out)
        self.up()
        self.assertEqual(self.site.get(62, "/.env")[1], self.site.decoy())
        self.assertNotIn("bypass", self.site.compose("--profile", "bypass", "ps", "-a", "--format", "{{.Service}}"))

    def test_9_the_command_of_the_readme_shows_who_is_seen(self):
        with open(os.path.join(ROOT, "examples", "README.md")) as f:
            command = re.search(r"docker compose logs --no-log-prefix nginx \| grep .*", f.read()).group(0)
        command = command.replace(" nginx |", " mir4ge |")
        out = subprocess.run(["sh", "-c", command],
                             cwd=self.site.dir, env=self.site.env, capture_output=True, text=True).stdout
        self.assertRegex(out, r"(?m)^ *\d+ 127\.0\.0\.\d+ mir4ge=pass$")


class ExistingNginxProxyManager(unittest.TestCase):
    """Somebody runs Nginx Proxy Manager with two services and adds mir4ge as
    the guide says, moves one service, and goes back."""

    COMPOSE = """
services:
  proxy-manager:
    image: jc21/nginx-proxy-manager:2
    ports: ["127.0.0.1:${PORT}:80"]
    environment: {INITIAL_ADMIN_EMAIL: a@example.org, INITIAL_ADMIN_PASSWORD: %s}
    volumes: ["data:/data", "certs:/etc/letsencrypt"]
  photos: {image: "traefik/whoami:v1.11"}
  music: {image: "traefik/whoami:v1.11"}
  diary: {image: "traefik/whoami:v1.11"}
volumes: {data: , certs: }
""" % SECRET

    LINE = "set_real_ip_from 255.255.255.255;\n"

    def test(self):
        self.there_and_back(None)

    # what they may have, with the names mir4ge uses too, blank lines and comments
    THEIRS = {
        "docker-compose.override.yml": "# mine\n\nservices:\n  proxy-manager:\n    environment:\n\n"
                                       "      OWNER_SETTING: keep me   # mine\n    networks: [default, edge]\n"
                                       "networks:\n  edge: {}\n\n",
        ".env": "# mine\n\nOWNER_ENV=1\n",
        "nginx.conf": "mine\n\n", "bypass.conf": "mine\n", "compose.override.yaml.old": "\n",
        "conf.d/site.conf": "mine\n", "conf.d/services.conf": "", "npm/server_proxy.conf": "\nmine",
    }

    def test_with_files_of_their_own(self):
        """an override, a server_proxy.conf, an .env and our names, all at once"""
        self.there_and_back("# theirs\n\nadd_header X-Theirs yes always;\n\n")

    def there_and_back(self, own):
        """own: what their server_proxy.conf says, if they have one"""
        site = Site("nginx-proxy-manager", "proxy-manager", service="mir4ge")
        self.addCleanup(site.close)
        mine = os.path.join(site.tmp, "mine")
        os.mkdir(mine)
        main = "docker-compose.yml" if own else "compose.yaml"
        for path, text in ({main: self.COMPOSE, **self.THEIRS} if own else {main: self.COMPOSE}).items():
            os.makedirs(os.path.dirname(os.path.join(mine, path)), exist_ok=True)
            with open(os.path.join(mine, path), "w") as f:
                f.write(text)

        def files():
            """everything in their directory, to the byte"""
            found = {}
            for where, _, names in os.walk(mine):
                for name in names:
                    with open(os.path.join(where, name), "rb") as f:
                        found[os.path.relpath(os.path.join(where, name), mine)] = f.read()
            return found
        before_files = files()
        example, site.dir = site.dir, mine
        site.compose("up", "-d")
        npm = type("Npm", (), {"site": site, "api": NginxProxyManager.__dict__["api"]})
        run, site.compose = site.compose, lambda *a, check=True: run(
            *["proxy-manager" if x == "npm" else x for x in a], check=check)
        end = time.time() + 120
        while '"setup":true' not in npm.api("", check=False):
            self.assertLess(time.time(), end)
            time.sleep(1)
        token = json.loads(npm.api("tokens", {"identity": "a@example.org", "secret": SECRET}))["token"]

        def api(path, data, *more):
            """POST, or PUT with "-X", "PUT"; what is not a dict goes as a form"""
            args = (["-H", "Content-Type: application/json", "-d", json.dumps(data)]
                    if isinstance(data, dict) else data)
            out = json.loads(site.compose("exec", "-T", "npm", "curl", "-s", "-H", "Authorization: Bearer " + token,
                                          *more, *args, "http://127.0.0.1:81/api/nginx/" + path))
            self.assertNotIn("error", out, path)
            return out

        # what they have already: a certificate of their own, HTTPS forced, and a password
        site.compose("exec", "-T", "npm", "sh", "-c", "openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout"
                     " /tmp/k.pem -out /tmp/c.pem -subj /CN=music.example.net 2>/dev/null")
        mark = site.compose("exec", "-T", "npm", "openssl", "x509", "-in", "/tmp/c.pem", "-noout", "-fingerprint",
                            "-sha256")
        self.assertIn("ingerprint=", mark)
        certificate = api("certificates", {"provider": "other", "nice_name": "mine"})["id"]
        api("certificates/%d/upload" % certificate, ["-F", "certificate=@/tmp/c.pem", "-F", "certificate_key=@/tmp/k.pem"])
        access = api("access-lists", {"name": "family", "satisfy_any": False, "pass_auth": False, "clients": [],
                                      "items": [{"username": "anna", "password": "pw"}]})["id"]
        extra = {"music": {"certificate_id": certificate, "ssl_forced": True}, "diary": {"access_list_id": access}}

        def forward(name, to, number=None):
            data = {"domain_names": [name + ".example.net"], "forward_scheme": "http", "forward_host": to,
                    "forward_port": 80, "allow_websocket_upgrade": True, **extra.get(name, {})}
            return api("proxy-hosts" + ("/%d" % number if number else ""), data, *(["-X", "PUT"] if number else []))["id"]

        def rest(client):
            """the certificate, the way to HTTPS and the password, as they were"""
            site.host = "music.example.net"
            status, head = site.get(client, "/", "-D", "-", "-o", "/dev/null")
            self.assertEqual(status, 301)
            self.assertIn("ocation: https://music.example.net/", head)
            out = site.compose("exec", "-T", "npm", "curl", "-sk", "--interface", "127.0.0.%d" % client, "--resolve",
                               "music.example.net:443:127.0.0.1", "-w", "\\n%{http_code}", "https://music.example.net/x")
            self.assertTrue(out.endswith("200"), out)
            self.assertIn("X-Forwarded-Proto: https", out)
            self.assertEqual(site.compose(
                "exec", "-T", "npm", "sh", "-c", "echo | openssl s_client -connect 127.0.0.1:443 -servername"
                " music.example.net 2>/dev/null | openssl x509 -noout -fingerprint -sha256"), mark)
            site.host = "diary.example.net"
            self.assertEqual(site.get(client, "/")[0], 401)
            self.assertEqual(site.get(client, "/", "-u", "anna:pw")[0], 200)

        clients = iter(range(100, 250))

        def works(name, by_mir4ge):
            """the service answers, told by the right one who the client is; a
            new client each time, as a changed proxy host takes a moment"""
            site.host, end = name + ".example.net", time.time() + 60
            while True:
                client = next(clients)
                status, body = site.get(client, "/")
                logged = bool(site.log(r"(?m)^127\.0\.0\.%d - .*mir4ge=pass" % client, 1))
                if status == 200 and "X-Real-Ip: 127.0.0.%d" % client in body and logged == by_mir4ge:
                    return
                self.assertLess(time.time(), end, (name, status, body, logged))
                time.sleep(1)

        photos, music, diary = (forward(n, n) for n in ("photos", "music", "diary"))
        works("photos", False)
        rest(20)

        def custom():
            """the files in there, to the byte"""
            out = site.compose("exec", "-T", "npm", "sh", "-c",
                               "cd /data/nginx/custom && for f in *; do echo \"$f $(base64 -w0 < \"$f\")\"; done")
            return {n: base64.b64decode(b).decode() for n, _, b in (l.partition(" ") for l in out.splitlines())}

        def settings():
            """their own ones hold: in the container, and in what nginx answers"""
            self.assertEqual(site.compose("exec", "-T", "npm", "printenv", "OWNER_SETTING", check=bool(own)).strip(),
                             "keep me" if own else "")
            site.host = "music.example.net"
            self.assertEqual("X-Theirs: yes" in site.get(29, "/", "-D", "-", "-o", "/dev/null")[1], bool(own))
            networks = json.loads(subprocess.run(
                ["docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}",
                 site.compose("ps", "-q", "npm").strip()], capture_output=True, text=True, check=True).stdout)
            mir4ge = {n: v["IPAddress"] for n, v in networks.items() if v["IPAddress"].startswith(site.net)}
            self.assertEqual({n.split("_", 1)[1] for n in networks} - {"mir4ge-edge"},
                             {"default", "edge"} if own else {"default"})
            return mir4ge
        site.compose("exec", "-T", "npm", "sh", "-c",
                     "mkdir -p /data/nginx/custom && echo '# mine' > /data/nginx/custom/http_top.conf")

        def write_own(text):
            site.compose("exec", "-T", "npm", "sh", "-c",
                         "printf %s \"$1\" > /data/nginx/custom/server_proxy.conf", "sh", text)

        def running():
            """the configuration as nginx reads it, and that it is a good one"""
            return site.compose("exec", "-T", "npm", "nginx", "-T")
        if own:
            write_own(own)
            site.compose("exec", "-T", "npm", "nginx", "-s", "reload")
            time.sleep(1.5)
        before = custom()
        self.assertEqual(settings(), {})

        # 1 to 5, with the commands of the guide
        with open(os.path.join(ROOT, "examples", "README.md")) as f:
            guide = f.read().split("### You run Nginx Proxy Manager already?\n")[1].split("\n### ")[0]
        copy = re.search(r"(?m)^ *E=\S+ .*\n.*\n", guide)[0]
        copy = re.sub(r"E=\S+", "E=" + shlex.quote(example), copy, count=1)
        os.mkdir(mine + "/mir4ge")
        self.assertNotEqual(subprocess.run(["bash", "-c", copy], cwd=mine, capture_output=True).returncode, 0)
        self.assertEqual(files(), before_files)                 # stopped, and nothing written
        os.rmdir(mine + "/mir4ge")
        subprocess.run(["bash", "-c", copy], cwd=mine, check=True)
        line = re.findall(r"(?m)^ *(COMPOSE_FILE=.*\n)", guide)[bool(own)]
        self.assertTrue(line.startswith("COMPOSE_FILE=%s:" % main))
        with open(mine + "/.env", "a") as f:
            f.write(line)
        added = mine + "/mir4ge/add-to-existing.yaml"
        for path, a, b in ((added, "\n  npm: ", "\n  proxy-manager: "),
                           (mine + "/mir4ge/conf.d/services.conf", "cloud.example.com   cloud:80", "photos.example.net photos:80")):
            with open(path) as f:
                text = f.read()
            self.assertEqual(text.count(a), 1)
            with open(path, "w") as f:
                f.write(text.replace(a, b))
        if own:             # no "volumes" for this service, and our line in their file
            with open(added) as f:
                text = f.read()
            text, n = re.subn(r"(?ms)^    volumes: .*?server_proxy\.conf\n", "", text, count=1)
            self.assertEqual(n, 1)
            with open(added, "w") as f:
                f.write(text)
            with open(example + "/npm/server_proxy.conf") as f:
                self.assertEqual(f.readlines()[-1], self.LINE)
            write_own(own + self.LINE)
        site.compose("config", "--quiet")
        site.compose("up", "-d")
        works("photos", False)
        rest(21)
        self.assertEqual(custom()["http_top.conf"], "# mine\n")          # theirs is not hidden
        self.assertTrue(custom()["server_proxy.conf"].endswith(self.LINE))
        self.assertEqual(custom()["server_proxy.conf"].startswith(own or "\0"), bool(own))
        self.assertEqual(len(settings()), 1)
        self.assertIn(self.LINE, running())
        self.assertFalse(site.log(r"photos|music", 0))

        # 4: one service through mir4ge, the other as before
        forward("photos", site.net + "3", photos)
        works("photos", True)
        rest(22)
        site.host = "photos.example.net"
        self.assertEqual(site.get(7, "/.env")[1], site.decoy())
        self.assertTrue(site.log(r"mir4ge: trap key=127\.0\.0\.7 "))
        # a name that is not in the list
        forward("diary", site.net + "3", diary)
        time.sleep(2)
        site.host = "diary.example.net"
        self.assertEqual(site.get(7, "/", "-u", "anna:pw")[0], 404)
        # the two with HTTPS and with a password, through mir4ge as well
        with open(mine + "/mir4ge/conf.d/services.conf") as f:
            text = f.read()
        with open(mine + "/mir4ge/conf.d/services.conf", "w") as f:
            f.write(text.replace("photos.example.net photos:80;", "photos.example.net photos:80;"
                                 " music.example.net music:80; diary.example.net diary:80;"))
        site.compose("exec", "-T", "mir4ge", "nginx", "-s", "reload")
        forward("music", site.net + "3", music)
        time.sleep(2)
        rest(23)
        self.assertTrue(site.log(r"(?m)^127\.0\.0\.23 - .*mir4ge=pass"))
        # the password comes first: a stranger gets no decoy there, nor to the diary
        self.assertEqual(site.get(24, "/.env")[0], 401)
        self.assertEqual(site.get(24, "/.env", "-u", "anna:pw")[1], site.decoy())

        # the way around: the two others do not notice
        site.compose("stop", "mir4ge")
        site.compose("--profile", "bypass", "up", "-d", "--no-deps", "mir4ge-bypass")
        works("photos", False)
        rest(27)
        site.compose("--profile", "bypass", "rm", "-sf", "mir4ge-bypass")
        site.compose("up", "-d", "mir4ge")
        works("photos", True)
        site.compose("up", "-d")            # as they do for every update
        self.assertEqual(len(settings()), 1)
        works("photos", True)

        # back, and out
        forward("music", "music", music)
        forward("photos", "photos", photos)
        forward("diary", "diary", diary)
        works("photos", False)
        rest(25)
        remove = re.search(r"`docker compose (--profile bypass rm [^`]*)`", guide)[1]
        site.compose(*remove.split())
        with open(mine + "/.env") as f:
            text = f.read()
        self.assertEqual(text.count(line), 1)
        if own:
            with open(mine + "/.env", "w") as f:
                f.write(text.replace(line, ""))
            write_own(own)
        else:
            os.remove(mine + "/.env")
        site.compose("up", "-d")
        shutil.rmtree(mine + "/mir4ge")
        # what the guide says stays, by its own name
        left = ["%s_mir4ge-%s" % (site.env["COMPOSE_PROJECT_NAME"], n) for n in ("fake", "local")]
        subprocess.run(["docker", "volume", "rm", *left], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["docker", "network", "rm", site.env["COMPOSE_PROJECT_NAME"] + "_mir4ge-edge"], check=True,
                       stdout=subprocess.DEVNULL)
        site.host, end = "photos.example.net", time.time() + 60
        while site.get(10, "/")[0] != 200:
            self.assertLess(time.time(), end)
            time.sleep(1)
        rest(26)
        self.assertEqual(custom(), before if own else {**before, "server_proxy.conf": ""})
        self.assertEqual(files(), before_files)
        self.assertEqual(settings(), {})
        self.assertNotIn(self.LINE, running())
        self.assertNotIn("mir4ge", site.compose("ps", "--format", "{{.Service}}"))


class Browser:
    """A person at the site, from the host: cookies, forms, redirects."""

    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar))

    def open(self, path, data=None, headers=None):
        if isinstance(data, dict):
            data = urllib.parse.urlencode(data).encode()
        url = path if path.startswith("http") else self.base + path
        req = urllib.request.Request(url, data, dict(headers or {}, **{"User-Agent": UA}))
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, r.read().decode("utf-8", "replace"), r.url
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode("utf-8", "replace"), e.url


class WordPress(Example, unittest.TestCase):
    NAME = "wordpress"
    ENV = {"CRON_INTERVAL": "5"}
    PAGES = ["/", "/wp-login.php", "/robots.txt", "/feed/"]
    REAL = Example.REAL + ["/wp-config.php", "/wp-config.php/x", "/wp-config.php.bak",
                           "/wp-config.txt", "/wp-content/uploads/shell.php",
                           "/wp-content/debug.log", "/mysite.tar.gz", "/wp-content/site.zip", "/wp-content/x.php7", "/wp-includes/x.phar"]
    PASSWORD = uuid.uuid4().hex

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.me = Browser(cls.site.base)
        status, body, _ = cls.me.open("/wp-admin/install.php?step=2", {
            "weblog_title": "Test", "user_name": "editor", "admin_password": cls.PASSWORD,
            "admin_password2": cls.PASSWORD, "pw_weak": "1",
            "admin_email": "editor@example.org", "blog_public": "0", "language": ""})
        assert status == 200 and "wp-login.php" in body, body[-2000:]
        cls.site.compose("exec", "-T", "-u", "www-data", "wordpress", "sh", "-c",
                         "cd /var/www/html && mkdir -p .git old sub wp-content/uploads &&"
                         " echo '<?php echo \"%s\";' > wp-content/uploads/shell.php &&"
                         " for f in .env .git/config sub/.env backup.sql old/site.conf db.sql.gz mine.sqlite id_rsa"
                         " secret.p12 mysite.tar.gz wp-content/site.zip wp-content/x.php7 wp-includes/x.phar"
                         " index.html.bak index.html~ compose.yaml docker-compose.yml"
                         " Dockerfile composer.json wp-config.php.bak wp-config.txt"
                         " wp-content/debug.log; do echo %s > $f; done" % (SECRET, SECRET))
        cls.log_in()

    @classmethod
    def log_in(cls):
        cls.me.open("/wp-login.php")
        status, body, url = cls.me.open("/wp-login.php", {
            "log": "editor", "pwd": cls.PASSWORD, "testcookie": "1",
            "redirect_to": cls.site.base + "/wp-admin/"})
        assert status == 200 and url.endswith("/wp-admin/"), (status, url, body[-1500:])

    def ok(self, path, data=None, headers=None):
        status, body, url = self.me.open(path, data, headers)
        self.assertEqual(status, 200, (path, url, body[:500]))
        self.assertNotIn("wp-login.php", url)
        return body

    def created(self, what, data, headers):
        status, body, _ = self.me.open("/wp-json/wp/v2/" + what, data, headers)
        self.assertEqual(status, 201, body[:800])
        return json.loads(body)

    def everyday_work(self, n):
        """Settings, a post, an upload, a comment form, the pages and files a
        browser loads with them"""
        body = self.ok("/wp-admin/options-permalink.php")
        nonce = re.search(r'name="_wpnonce" value="(\w+)"', body).group(1)
        self.ok("/wp-admin/options-permalink.php", {
            "_wpnonce": nonce, "selection": "/%postname%/",
            "permalink_structure": "/%postname%/", "submit": "Save"})
        for page in ("index.php", "edit.php", "post-new.php", "upload.php", "plugins.php",
                     "themes.php", "users.php", "options-general.php", "site-health.php",
                     "edit.php?s=select+from+menu&post_type=post"):
            with self.subTest(admin=page):
                self.ok("/wp-admin/" + page)
        editor = self.ok("/wp-admin/post-new.php")
        nonce = re.search(r'createNonceMiddleware\(\s*"(\w+)"', editor).group(1)
        title = "How to block a scan %d" % n
        self.ok("/wp-json/wp/v2/posts/", None, {"X-WP-Nonce": nonce})
        post = self.created("posts", json.dumps({
            "title": title, "status": "publish",
            "content": "<script>alert(1)</script> union select ../../etc/passwd"}).encode(),
            {"X-WP-Nonce": nonce, "Content-Type": "application/json"})
        self.assertIn("/how-to-block-a-scan-%d/" % n, post["link"])
        self.assertIn(title, self.ok(post["link"]))                       # permalink
        self.assertIn("rest_no_route", self.me.open("/wp-json/nothing")[1])
        png = bytes.fromhex("89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de"
                            "0000000c4944415408d763f8cfc000000301010018dd8db00000000049454e44ae426082")
        photo = self.created("media", png, {
            "X-WP-Nonce": nonce, "Content-Type": "image/png",
            "Content-Disposition": 'attachment; filename="photo-%d.png"' % n})
        self.ok(photo["source_url"])                                      # the upload
        # admin-ajax: the heartbeat of every open admin page
        nonce = re.search(r'heartbeatSettings = \{[^}]*"nonce":"(\w+)"',
                          self.ok("/wp-admin/index.php")).group(1)
        self.assertIn("server_time", self.ok("/wp-admin/admin-ajax.php", {
            "action": "heartbeat", "_nonce": nonce, "interval": "60", "screen_id": "dashboard"}))
        self.ok("/wp-cron.php?doing_wp_cron=%.6f" % time.time())
        assets = set()
        for page in ("/", post["link"], "/wp-admin/index.php", "/wp-admin/post-new.php"):
            for url in re.findall(r'(?:src|href)=["\']([^"\']+\.(?:js|css|png|svg|woff2)[^"\']*)',
                                  self.ok(page)):
                url = urllib.parse.urljoin(self.site.base + "/", html.unescape(url))
                if url.startswith(self.site.base):
                    assets.add(url)
        self.assertGreater(len(assets), 20)
        for url in sorted(assets):
            with self.subTest(asset=url):
                self.assertEqual(self.me.open(url)[0], 200)
        for path in ("/?s=select+shoes", "/no-such-page/", "/wp-sitemap.xml", "/feed/"):
            self.assertIn(self.me.open(path)[0], (200, 404))
        self.assertIn(title, self.ok("/wp-admin/edit.php"))

    def no_points(self):
        # every request of this visitor came through the published port, so
        # from an address outside 127/8
        lines = [l for l in self.site.compose("logs", "--no-log-prefix", "nginx").splitlines()
                 if "mir4ge=" in l and not l.startswith("127.")]
        self.assertGreater(len(lines), 50)
        self.assertEqual([l for l in lines if "mir4ge=pass score=0" not in l], [])
        self.assertFalse(self.site.log(r"mir4ge: \w+ key=(?!127\.)\S+", 0))

    def test_0_everyday_work_costs_no_points(self):
        self.everyday_work(1)
        self.no_points()

    def test_3b_everyday_work_when_enforcing(self):
        self.site.block("block")            # judged, and not let in as private addresses
        self.everyday_work(2)
        self.no_points()

    def test_7b_content_and_login_survive_new_containers(self):
        self.log_in()
        self.assertIn("How to block a scan 2", self.ok("/wp-admin/edit.php"))
        self.ok("/how-to-block-a-scan-1/")

    def test_9_scheduled_work_runs(self):
        run = ("exec", "-T", "-u", "www-data", "wordpress", "php", "-r")
        load = "require '/var/www/html/wp-load.php'; "
        self.site.compose(*run, load + "wp_schedule_single_event(time() - 1, 'mir4ge_test');"
                          " echo count(_get_cron_array());")
        end = time.time() + 40
        while "PENDING" in self.site.compose(
                *run, load + "echo wp_next_scheduled('mir4ge_test') ? 'PENDING' : 'RAN';"):
            self.assertLess(time.time(), end)
            time.sleep(1)

    def test_9_new_php_container_is_found(self):
        self.site.compose("up", "-d", "--force-recreate", "wordpress")
        self.site.ready(60)

    def test_9_login_limit_of_the_readme(self):
        with open(os.path.join(ROOT, "examples", "README.md")) as f:
            block = re.search(r"```nginx\n(.*?)```", f.read(), re.S).group(1)
        outside, inside = block.split("# inside \"server\"")
        path = os.path.join(self.site.dir, "conf.d", "site.conf")
        with open(path) as f:
            conf = f.read()
        with open(path, "w") as f:
            f.write(conf.replace("\nserver {\n", outside + "\nserver {\n" + inside, 1))
        self.site.block()
        # in one go: the limit lets another one through every three seconds
        out = self.site.compose(
            "exec", "-T", "nginx", "sh", "-c",
            "for i in $(seq 40); do curl -s -o /dev/null -w '%%{http_code}\\n'"
            " --interface 127.0.0.40 -A '%s' -H 'Host: 127.0.0.1:%d'"
            " -d 'log=editor&pwd=wrong' http://127.0.0.1/wp-login.php & done; wait" % (UA, self.site.port))
        self.assertEqual(set(out.split()), {"200", "429"})
        self.assertLessEqual(out.split().count("200"), 30)
        self.assertGreaterEqual(out.split().count("200"), 21)
        self.assertEqual(self.site.get(40, "/wp-login.php")[0], 200)     # the form
        self.assertEqual(self.site.get(41, "/wp-login.php", "-d", "log=a&pwd=b")[0], 200)

    def test_9_the_password_is_in_no_file_of_the_example(self):
        password = self.site.compose("exec", "-T", "wordpress", "cat", "/run/db/password").strip()
        self.assertRegex(password, r"^[0-9a-f]{48}$")
        self.assertNotIn(password, self.site.compose("config"))
        self.assertNotIn(password, self.site.compose("logs"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
