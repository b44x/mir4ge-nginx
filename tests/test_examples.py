#!/usr/bin/env python3
"""The directories of examples/, started as a user would after a clone.

    MIR4GE_IMAGE=mir4ge python3 tests/test_examples.py [Compose ...]

Needs Docker with Compose, and only Python's standard library.  Each class
copies one example, puts secrets where people leave them, starts it, switches
the dry run off with a reload, restarts and replaces the containers.

Every run has a project name, a port and a network of its own, so runs can go
on side by side, next to examples somebody uses.  Only what a run created is
removed.
"""

import html
import http.cookiejar
import json
import os
import random
import re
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


class Site:
    """One example, running.  Clients are the loopback addresses of the
    container the visitors come to: one address each."""

    def __init__(self, name, entry="nginx", env=None):
        self.name, self.entry = name, entry
        self.tmp = tempfile.mkdtemp(prefix="mir4ge-ex-")
        self.dir = os.path.join(self.tmp, name)
        shutil.copytree(os.path.join(ROOT, "examples", name), self.dir)
        self.env = dict(os.environ, **(env or {}),
                        COMPOSE_PROJECT_NAME="mir4ge-test-%s-%s" % (name, uuid.uuid4().hex[:12]))
        self.net = "10.213.83."
        self.choose()

    def choose(self):
        """A free port and, where the example fixes one, another network"""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.env["PORT"] = str(self.port)
        self.base = "http://127.0.0.1:%d" % self.port
        net = "10.213.%d." % random.randrange(1, 255)
        for path in ("compose.yaml", "conf.d/site.conf"):
            path = os.path.join(self.dir, path)
            with open(path) as f:
                text = f.read()
            with open(path, "w") as f:
                f.write(text.replace(self.net, net))
        self.net = net

    def start(self):
        """The first start: somebody else may take the port or the network
        between our choice and this"""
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
                           "-H", "Host: 127.0.0.1:%d" % self.port,
                           "-w", "\n%{http_code}", *args,
                           "http://127.0.0.1" + path, check=False)
        body, _, status = out.rpartition("\n")
        return int(status), body

    def log(self, pattern, timeout=5):
        end = time.time() + timeout
        while True:
            found = re.findall(pattern, self.compose("logs", "--no-log-prefix", "nginx"))
            if found or time.time() > end:
                return found
            time.sleep(.3)

    def dry_run(self, value):
        """what the README says: edit the line, test, reload"""
        path = os.path.join(self.dir, "conf.d", "site.conf")
        with open(path) as f:
            conf = f.read()
        conf, n = re.subn(r"mir4ge_dry_run \w+;", "mir4ge_dry_run %s;" % value, conf)
        assert n == 1
        # an editor may well write a new file in place of the old one
        with open(path + ".new", "w") as f:
            f.write(conf)
        os.replace(path + ".new", path)
        end = time.time() + 10
        while "mir4ge_dry_run %s;" % value not in self.compose(
                "exec", "-T", "nginx", "cat", "/etc/nginx/conf.d/site.conf"):
            assert time.time() < end, "the container does not see the edited file"
            time.sleep(.2)
        self.compose("exec", "-T", "nginx", "nginx", "-t")
        self.compose("exec", "-T", "nginx", "nginx", "-s", "reload")
        time.sleep(1.5)

    def decoy(self):
        return self.compose("exec", "-T", "nginx", "cat", "/etc/nginx/mir4ge/fake/env.txt")

    def close(self):
        self.compose("down", "-v", "--remove-orphans", check=False)
        shutil.rmtree(self.tmp, ignore_errors=True)


class Example:
    """What holds for every example.  Tests run in the order of their
    names, on one running site."""

    NAME = None
    ENTRY, ENV = "nginx", {}
    BANNED = 403
    PAGES = ["/"]
    REAL = ["/.env", "/.git/config", "/sub/.env", "/backup.sql", "/old/site.conf",
            "/index.html.bak", "/index.html~", "/compose.yaml", "/docker-compose.yml",
            "/Dockerfile", "/composer.json", "/%2eenv", "//.env", "/x/../.env"]

    @classmethod
    def setUpClass(cls):
        cls.site = Site(cls.NAME, cls.ENTRY, cls.ENV)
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

    def real_files(self, first_client, enforcing=False):
        for n, path in enumerate(self.REAL):
            with self.subTest(path=path):
                status, body = self.site.get(first_client + n, path)
                self.assertNotIn(SECRET, body)
                if not enforcing:
                    self.assertEqual(status, 403)

    def test_1_dry_run_records_and_refuses_nobody(self):
        self.pages(10)
        self.site.get(11, "/.env")
        self.pages(11)                       # would be banned, is not
        self.assertTrue(self.site.log(
            r"mir4ge: trap key=127\.0\.0\.11 .*banned=yes dry_run=on"))
        self.assertTrue(self.site.log(r"127\.0\.0\.11 .* mir4ge=dry_ban .*ban=active"))
        self.assertFalse(self.site.log(r"mir4ge=ban ", 0))

    def test_2_real_files_are_safe_in_a_dry_run(self):
        self.real_files(30)

    def test_3_enforcement_starts_without_the_simulated_bans(self):
        self.site.get(12, "/.git/config")
        self.site.dry_run("off")
        for client in (11, 12):
            self.assertEqual(self.site.get(client, "/")[0], 200)
        status, body = self.site.get(12, "/.env")
        self.assertEqual(status, 200)
        self.assertEqual(body, self.site.decoy())
        self.assertEqual(self.site.get(12, "/")[0], self.BANNED)
        self.assertTrue(self.site.log(r"mir4ge: trap key=127\.0\.0\.12 .*banned=yes rule="))
        self.pages(11)                       # the others get in
        self.pages(13)

    def test_4_real_files_are_safe_when_enforcing(self):
        self.real_files(60, enforcing=True)

    def test_5_a_reload_keeps_bans(self):
        self.site.compose("exec", "-T", "nginx", "nginx", "-s", "reload")
        time.sleep(1.5)
        self.assertEqual(self.site.get(12, "/")[0], self.BANNED)

    def test_6_restart(self):
        decoy = self.site.decoy()
        self.site.compose("restart")
        self.site.ready()
        self.assertEqual(self.site.decoy(), decoy)
        self.pages(12)                       # bans are in memory only
        self.site.get(14, "/.env")
        self.assertEqual(self.site.get(14, "/")[0], self.BANNED)

    def test_7_new_containers(self):
        decoy = self.site.decoy()
        self.site.compose("down")
        self.site.up()
        self.assertEqual(self.site.decoy(), decoy)
        self.pages(15)
        self.site.get(15, "/.env")
        self.assertEqual(self.site.get(15, "/")[0], self.BANNED)

    def test_8_only_this_machine(self):
        for line in self.site.compose("ps", "--format", "{{.Ports}}").splitlines():
            for bound in re.findall(r"(\S+):\d+->", line):
                self.assertEqual(bound, "127.0.0.1")


class Compose(Example, unittest.TestCase):
    NAME, BANNED = "compose", 0         # the tarpit
    PAGES = ["/", "/index.html", "/.well-known/security.txt", "/style.css"]

    @classmethod
    def prepare(cls):
        site = os.path.join(cls.site.dir, "site")
        for name in ("style.css", ".well-known/security.txt"):
            os.makedirs(os.path.dirname(os.path.join(site, name)), exist_ok=True)
            with open(os.path.join(site, name), "w") as f:
                f.write("fine")
        for name in (".env", ".git/config", "sub/.env", "backup.sql", "old/site.conf",
                     "index.html.bak", "index.html~", "compose.yaml",
                     "docker-compose.yml", "Dockerfile", "composer.json"):
            os.makedirs(os.path.dirname(os.path.join(site, name)), exist_ok=True)
            with open(os.path.join(site, name), "w") as f:
                f.write(SECRET)


class ReverseProxy(Example, unittest.TestCase):
    # the application answers every path with 200: what is refused is nginx's
    NAME = "reverse-proxy"
    PAGES = ["/", "/api/items?id=1", "/.well-known/acme-challenge/x"]

    def test_9_application_is_told_the_client(self):
        body = self.site.get(20, "/", "-H", "X-Forwarded-For: 203.0.113.9")[1]
        self.assertIn("X-Forwarded-For: 127.0.0.20\n", body.replace("\r", ""))
        self.assertNotIn("203.0.113.9", body)

    def test_9_no_cache_may_keep_a_ban(self):
        def header(client, path):
            out = self.site.get(client, path, "-D", "-", "-o", "/dev/null")[1]
            # a newer module says it for a ban too: the same line twice means the same
            return sorted(set(re.findall(r"(?mi)^cache-control: *(.*?)\r?$", out)))
        self.assertEqual(header(25, "/"), [])                # the application's own
        self.assertEqual(header(25, "/.git/x"), ["no-store"])            # a trap
        self.assertEqual(self.site.get(25, "/")[0], 403)
        self.assertEqual(header(25, "/"), ["no-store"])                  # a ban
        self.assertEqual(header(26, "/?x=%24%7Bjndi:ldap://x/%7D"), ["no-store"])
        self.assertEqual(header(27, "/"), [])

    def test_9_a_new_application_container_is_found(self):
        self.site.compose("up", "-d", "--force-recreate", "app")
        end = time.time() + 30
        while self.site.get(21, "/")[0] != 200:
            self.assertLess(time.time(), end)
            time.sleep(1)


class BehindProxy(ReverseProxy):
    NAME, ENTRY = "behind-proxy", "front"

    def test_9_nobody_gets_somebody_else_banned(self):
        self.site.get(22, "/.env", "-H", "X-Forwarded-For: 127.0.0.23")
        self.assertEqual(self.site.get(22, "/")[0], 403)
        self.assertEqual(self.site.get(22, "/", "-H", "X-Forwarded-For: 127.0.0.24")[0], 403)
        self.pages(23)

    def test_9_the_proxy_itself_is_never_the_client(self):
        self.assertFalse(self.site.log("key=" + re.escape(self.site.net), 0))

    def test_9_no_way_past_the_proxy(self):
        self.assertEqual(self.site.compose("port", "nginx", "80", check=False)
                         .strip().removeprefix(":0"), "")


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
    NAME, BANNED = "wordpress", 0
    ENV = {"CRON_INTERVAL": "5"}
    PAGES = ["/", "/wp-login.php", "/robots.txt", "/feed/"]
    REAL = Example.REAL + ["/wp-config.php", "/wp-config.php/x", "/wp-config.php.bak",
                           "/wp-config.txt", "/wp-content/uploads/shell.php",
                           "/wp-content/debug.log"]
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
                         " for f in .env .git/config sub/.env backup.sql old/site.conf"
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
        self.site.dry_run("off")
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
