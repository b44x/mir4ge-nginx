#!/usr/bin/env python3
"""mir4ge with the fail2ban of the distribution, set up with the commands of
README.md, scanned from other containers: off as it comes, then with a site in
detect and in block, through the whole life of a ban, then banning for what
detect notes.

    MIR4GE_IMAGE=mir4ge python3 test_fail2ban.py

Needs Docker.  Names are unique to a run, and only they are removed.
"""

import ipaddress
import os
import re
import subprocess
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGE = os.environ.get("MIR4GE_IMAGE", "mir4ge")
RUN = None                              # the names of the class that runs
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def docker(*args, check=True, stdin=None):
    p = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin)
    if check and p.returncode:
        raise AssertionError("docker %s\n%s%s" % (" ".join(args), p.stdout, p.stderr))
    return p.stdout + p.stderr


def sh(command, name="server", check=True, stdin=None):
    return docker("exec", "-i", RUN + "-" + name, "sh", "-ec", command, check=check, stdin=stdin)


def block(title, n=0, kind="sh"):
    with open(os.path.join(HERE, "README.md")) as f:
        section = f.read().split("## %s\n" % title)[1].split("\n## ")[0]
    return re.findall(r"```%s\n(.*?)```" % kind, section, re.S)[n]


class Server:
    """nginx in detect, and the jail installed as the guide says"""

    @classmethod
    def setUpClass(cls):
        global RUN
        RUN = "mir4ge-test-f2b-" + uuid.uuid4().hex[:12]
        docker("network", "create", "--ipv6", "--subnet", "fd%s:%s:%s:1::/64" % (RUN[-2:], RUN[-6:-2], RUN[-10:-6]), RUN)
        cls.addClassCleanup(docker, "network", "rm", RUN, check=False)
        for name in ("server", "scanner", "office", "visitor"):
            docker("run", "-d", "--name", RUN + "-" + name, "--network", RUN,
                   "--cap-add", "NET_ADMIN", "-v", HERE + ":/src:ro", "--entrypoint", "sleep",
                   IMAGE, "infinity")
            cls.addClassCleanup(docker, "rm", "-f", "-v", RUN + "-" + name, check=False)
        cls.ip = {n: docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                            RUN + "-" + n).strip() for n in ("server", "scanner", "office", "visitor")}
        cls.ip6 = {n: docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}",
                             RUN + "-" + n).strip() for n in ("server", "scanner", "visitor")}
        sh("apt-get update -qq >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -qq"
           " fail2ban nftables >/dev/null 2>&1; rm -f /var/log/nginx/*; mir4ge-init >/dev/null 2>&1;"
           " rm -f /etc/fail2ban/jail.d/defaults-debian.conf; cp /src/hits.conf /etc/nginx/mir4ge/")
        sh("sed -i 's#mir4ge/http.conf#mir4ge/modes.conf#; s#mir4ge/server.conf#mir4ge/detect.conf#;"
           " s#^error_log.*#error_log /var/log/nginx/error.log warn;#;"
           " s#listen .*80;#listen 80; listen [::]:80;#;"
           " s#location / {#location /files/ { root /usr/share/nginx/html; }\\n        location / {#;"
           " /access_log/d' /etc/nginx/nginx.conf")
        with open(os.path.join(HERE, "README.md")) as f:
            lines = re.search(r"```nginx\n(.*?)```", f.read(), re.S).group(1)
        sh("cat > /tmp/lines; sed -i '/modes.conf;/r /tmp/lines' /etc/nginx/nginx.conf; nginx -t 2>&1; nginx",
           stdin=lines)
        # no systemd here: the server is started by hand, the rest as written
        commands = block("Set it up", 1).replace("systemctl restart fail2ban", "fail2ban-client start")
        sh("printf '[DEFAULT]\\nignoreip = 127.0.0.1/8 %s\\n' > /etc/fail2ban/jail.local; cd /src\n%s"
           % (cls.ip["office"], commands))
        cls.breadcrumb = sh("sed -n 's/^mir4ge_trap \\(\\/[^ ]*\\) .*/\\1/p'"
                            " /etc/nginx/mir4ge/local/breadcrumbs.conf").strip()

    def get(self, who, path, *args, host=None):
        out = docker("exec", RUN + "-" + who, "curl", "-g", "-s", "-m", "2", "-o", "/dev/null", "-A", UA,
                     "--path-as-is", "-w", "%{http_code}", *args,
                     "http://%s%s" % (host or self.ip["server"], path), check=False)
        return int(out[-3:])

    def banned(self, jail="mir4ge"):
        return re.search(r"Banned IP list:\s*(.*)", sh("fail2ban-client status " + jail)).group(1).split()

    def wait(self, ip, there=True, timeout=15):
        end = time.time() + timeout
        while (ip in self.banned()) != there:
            self.assertLess(time.time(), end, sh("tail -20 /var/log/fail2ban.log", check=False))
            time.sleep(.3)

    @staticmethod
    def decide(text):
        """the administrator's own file, and a restart"""
        sh("cat > /etc/fail2ban/jail.d/mir4ge.local; fail2ban-client -t >/dev/null;"
           " fail2ban-client unban --all >/dev/null; fail2ban-client stop >/dev/null; sleep 1;"
           " fail2ban-client start >/dev/null; sleep 2", stdin=text)

    def scan(self, who="scanner"):
        """every kind of hit, more than once; how many lines that made"""
        lines = "wc -l < /var/log/nginx/mir4ge-hits.log"
        before = int(sh(lines))
        for path, *more in (("/.env",), ("/.git/x",), ("/", "-A", "sqlmap/1.7"),
                            ("/?id=../../../etc/passwd",), ("/?q=%3Cscript%3E",),
                            (self.breadcrumb,)) * 3:
            self.get(who, path, *more)
        time.sleep(3)
        return int(sh(lines)) - before

    def regex(self, line, mode="detect"):
        """the addresses the filter finds in one line of the log"""
        out = sh("cat > /tmp/l.log; fail2ban-regex --print-all-matched -v /tmp/l.log 'mir4ge[mode=%s]'"
                 % mode, stdin=line + "\n")
        self.assertRegex(out, r"Lines: 1 lines")
        return re.findall(r"^\|\s+(\S+)\s+\w{3} \w{3} \d\d", out, re.M)


class Decisions(Server, unittest.TestCase):
    """who decides, and what is left alone until then"""

    def test_1_off_as_it_comes(self):
        """installed as the guide says, and nothing decided"""
        self.assertIn("Number of jail:\t0", sh("fail2ban-client status"))
        self.assertEqual(self.scan(), 18)
        self.assertEqual(self.get("scanner", "/"), 200)
        self.assertNotIn("f2b", sh("nft list ruleset"))

    def test_2_switched_on_it_leaves_detect_alone(self):
        self.decide(block("Switch it on", 0, "ini"))
        self.assertIn("mir4ge", sh("fail2ban-client status"))
        self.assertEqual(self.scan(), 18)
        self.assertEqual(self.banned(), [])
        self.assertEqual(self.get("scanner", "/"), 200)
        words = set(sh("awk '{print $4, $5}' /var/log/nginx/mir4ge-hits.log").splitlines())
        self.assertEqual(words, {"dry_trap ban=none", "scored ban=none"})
        # and it reads that log: the same address, had mir4ge banned it twice
        now = sh("date -u +%Y-%m-%dT%H:%M:%S+00:00").strip()
        line = "%s mir4ge %s ban ban=new canary=0 rule=ua:scanner\n" % (now, self.ip["visitor"])
        sh("cat >> /var/log/nginx/mir4ge-hits.log", stdin=line * 2)
        self.wait(self.ip["visitor"])
        sh("fail2ban-client set mir4ge unbanip " + self.ip["visitor"])

    def test_3_twice_banned_by_mir4ge(self):
        """a site in block: the firewall takes over with the second ban, not
        with what a banned client goes on to do, nor with a rule that scored
        below the threshold; and a location in dry run stays one"""
        sh("cp /etc/nginx/nginx.conf /tmp/n.conf; cp /etc/nginx/mir4ge/modes.conf /tmp/m.conf;"
           " sed -i 's#mir4ge/detect.conf#mir4ge/block.conf#; s#location /files/ {#location /look/ {"
           " mir4ge_dry_run on; try_files /none /index.html; }\\n        &#' /etc/nginx/nginx.conf;"
           " sed -i '/zone=mir4ge_block/s/ban=10m/ban=4s/' /etc/nginx/mir4ge/modes.conf;"
           " nginx -t 2>&1; nginx -s stop; sleep 1; nginx")
        try:
            for _ in range(5):
                self.assertEqual(self.get("scanner", "/look/?id=../../../etc/passwd"), 200)
            self.assertEqual(self.get("scanner", "/?q=%3Cscript%3E"), 200)       # 5 of 10 points
            time.sleep(5)                    # the simulated ban is over
            self.assertEqual(self.banned(), [])
            for path in ("/.git/a", "/.env", "/.git/c"):
                self.get("scanner", path)
            # banned by mir4ge, and seen by a dry run on the way: "ban", the rule, but not new
            self.assertEqual(self.get("scanner", "/look/?id=../../../etc/passwd"), 403)
            self.assertIn(" ban ban=active canary=0 rule=sig:", sh("tail -1 /var/log/nginx/mir4ge-hits.log"))
            self.assertEqual(self.get("scanner", "/"), 403)
            time.sleep(5)
            self.assertEqual(self.banned(), [])
            self.assertEqual(self.get("scanner", "/"), 200)
            for path in ("/.git/a", "/.env"):
                self.get("scanner", path)
            self.wait(self.ip["scanner"])
            self.assertEqual(self.get("scanner", "/"), 0)
        finally:
            sh("cp /tmp/n.conf /etc/nginx/nginx.conf; cp /tmp/m.conf /etc/nginx/mir4ge/modes.conf;"
               " nginx -s stop; sleep 1; nginx")


class Escalation(Server, unittest.TestCase):
    """The second step: who comes back after a ban of mir4ge and is banned again
    stays out of the whole server.  Bans of mir4ge are cut from ten minutes to
    BAN seconds, the jail is the one that ships.

    shop, blog: block, one zone    other: block, a zone of its own    look: detect
    port 8080: nothing of mir4ge   /dry/ on shop: a dry run in the zone of shop"""

    BAN = 6
    CONF = """load_module modules/ngx_http_mir4ge_module.so;
user nginx; pid /run/nginx.pid; error_log /var/log/nginx/error.log warn; events {}
http {
    include mir4ge/modes.conf; include mir4ge/hits.conf;
    ZONE
    access_log /var/log/nginx/mir4ge-hits.log mir4ge_hits if=$mir4ge_hit;
    root /usr/share/nginx/html;
    server { listen 80; server_name shop blog; include mir4ge/block.conf;
             location /dry/ { mir4ge_dry_run on; try_files /none /index.html; } }
    server { listen 80; server_name other; include mir4ge/own.conf; }
    server { listen 80; server_name look; include mir4ge/detect.conf; }
    server { listen 8080; }
}
"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with open(os.path.join(HERE, "../../README.md")) as f:            # a zone of its own, as written there
            guide = f.read()
        copy = re.search(r"(?m)^cd /etc/nginx/mir4ge && sed .*own\.conf$", guide)[0]
        zone = re.search(r"`(mir4ge_zone zone=own:.*;)`", guide)[1].replace("ban=10m", "ban=%ds" % cls.BAN)
        sh("cat > /etc/nginx/nginx.conf; sed -i '/zone=mir4ge_block/s/ban=10m/ban=%ds/' /etc/nginx/mir4ge/modes.conf; %s"
           % (cls.BAN, copy), stdin=cls.CONF.replace("ZONE", zone))

    def setUp(self):
        """no bans, no counts, an empty log; the jail as the guide switches it on"""
        sh("nginx -s stop 2>/dev/null || true; fail2ban-client stop >/dev/null; sleep 1;"
           " rm -f /var/lib/fail2ban/fail2ban.sqlite3; : > /var/log/nginx/mir4ge-hits.log;"
           " fail2ban-client start >/dev/null; nginx -t 2>&1; nginx")
        self.switch_on()

    def switch_on(self, more=""):
        self.decide(block("Switch it on", 0, "ini") + more)

    def ask(self, site, path="/", port=80, who="scanner"):
        return self.get(who, path, "-H", "Host: " + site, host="%s:%d" % (self.ip["server"], port))

    def sweep(self, site, who="scanner"):
        """two different traps: a ban, whether one is enough or not"""
        for path in ("/.git/a", "/.env"):
            self.ask(site, path, who=who)

    def sites(self, who="scanner"):
        return [self.ask(site, who=who) for site in ("shop", "blog", "other", "look")]

    def began(self):
        """how many bans mir4ge began, by its log"""
        return int(sh("grep -cE ' (trap|ban) ban=new ' /var/log/nginx/mir4ge-hits.log", check=False))

    def quiet(self):
        """fail2ban had time to read it all, and banned nobody"""
        time.sleep(2)
        self.assertEqual(self.banned(), [])

    def test_1_the_whole_cycle(self):
        self.switch_on("bantime = 14\n")
        ip, start = self.ip["scanner"], time.time()
        self.sweep("shop")
        # one domain or all: the sites that share the zone, and nothing else
        self.assertEqual(self.sites(), [403, 403, 200, 200])
        # traps during the ban: neither longer, nor counted
        while time.time() < start + self.BAN - 2:
            self.assertEqual(self.ask("shop", "/.git/b"), 403)
            time.sleep(.3)
        self.assertEqual(self.began(), 1)
        self.quiet()
        time.sleep(max(0, start + self.BAN + 1.2 - time.time()))
        self.assertEqual(self.sites(), [200] * 4)                       # it is over
        # back, and banned again: now it is the firewall, for every site and
        # also for the one in detect, but not for another port or anybody else
        self.sweep("blog")
        self.wait(ip)
        self.assertEqual(self.began(), 2)
        self.assertEqual(sh(block("Switch it on", 0)).split(), ["2", ip])      # the guide's look at the log
        self.assertEqual(self.sites(), [0] * 4)
        self.assertEqual(self.ask("shop", port=8080), 200)
        self.assertEqual(self.sites("visitor"), [200] * 4)
        time.sleep(self.BAN + 1)                                        # mir4ge has forgotten
        self.assertEqual(self.sites(), [0] * 4)
        self.wait(ip, there=False, timeout=20)
        self.assertEqual(self.sites(), [200] * 4)
        # and it starts from the beginning
        self.sweep("shop")
        self.assertEqual(self.sites(), [403, 403, 200, 200])
        self.quiet()

    def test_2_how_long_it_remembers(self):
        """the hour of the jail, in a log that was there before it started"""
        sh("fail2ban-client stop >/dev/null; sleep 1; rm -f /var/lib/fail2ban/fail2ban.sqlite3")
        for minutes, ip in ((61, "192.0.2.61"), (50, "192.0.2.50"), (0, "192.0.2.61"), (0, "192.0.2.50")):
            sh("echo \"$(date -u -d '-%d min' +%%Y-%%m-%%dT%%H:%%M:%%S+00:00) mir4ge %s trap ban=new canary=0"
               " rule=trap:/.env\" >> /var/log/nginx/mir4ge-hits.log" % (minutes, ip))
        sh("fail2ban-client start >/dev/null")
        self.wait("192.0.2.50")
        time.sleep(2)
        self.assertEqual(self.banned(), ["192.0.2.50"])

    def test_3_reload_and_restart_of_nginx(self):
        self.sweep("shop")
        self.sweep("other", who="visitor")
        sh("nginx -s reload; sleep 1.5")
        self.assertEqual(self.ask("shop", "/.git/b"), 403)              # a reload keeps the ban
        self.assertEqual(self.ask("other", who="visitor"), 403)
        sh("sed -i.old 's/zone=own:10m/zone=own:11m/' /etc/nginx/nginx.conf; nginx -s reload; sleep 1.5;"
           " mv /etc/nginx/nginx.conf.old /etc/nginx/nginx.conf")
        self.assertEqual(self.ask("other", who="visitor"), 200)         # unless the zone has a new size
        self.assertEqual(self.began(), 2)
        self.quiet()
        sh("nginx -s stop; sleep 1; nginx")                             # a restart forgets it,
        self.assertEqual(self.ask("shop"), 200)
        self.sweep("shop")                                     # so this one counts at once
        self.assertEqual(self.began(), 3)
        self.wait(self.ip["scanner"])

    def test_4_restart_of_fail2ban(self):
        restart = "fail2ban-client stop >/dev/null; sleep 1; fail2ban-client start >/dev/null; sleep 2"
        ip = self.ip["scanner"]
        self.sweep("shop")
        self.quiet()
        sh(restart)                                                     # forgets the first ban,
        time.sleep(self.BAN)
        self.sweep("shop")
        self.assertEqual(self.began(), 2)
        self.quiet()                                                    # so this one is the first
        time.sleep(self.BAN)
        self.sweep("shop")
        self.wait(ip)
        sh(restart)                                                     # its own bans it remembers
        self.wait(ip)
        self.assertEqual(self.sites(), [0] * 4)

    def test_5_zones_of_their_own(self):
        """one sweep over two sites with a zone each is two bans"""
        self.sweep("shop")
        self.sweep("other")
        self.wait(self.ip["scanner"])
        self.assertEqual(self.sites(), [0] * 4)

    def test_6_dry_run(self):
        """bans that a dry run began are not counted, neither those of a location
        in the zone of a site that bans, nor what detect noted before"""
        for _ in range(3):
            for q in ("id=../../../etc/passwd", "x=$%7Bjndi:ldap://x/a%7D"):
                self.assertEqual(self.ask("shop", "/dry/?" + q), 200)
            self.ask("look", "/.git/a")
            time.sleep(self.BAN + 1)
        words = sh("awk '{print $4, $5}' /var/log/nginx/mir4ge-hits.log").splitlines()
        self.assertEqual([w for w in words if "ban=new" in w], ["dry_ban ban=new"] * 3)
        self.assertEqual(words.count("dry_trap ban=none"), 3)
        self.quiet()
        self.assertEqual(self.sites(), [200] * 4)
        self.sweep("shop")                                     # the first that counts
        self.assertEqual(self.sites(), [403, 403, 200, 200])
        self.assertEqual(self.began(), 1)
        self.quiet()

    def test_7_longer_each_time(self):
        """bantime.increment: after a first ban in the firewall, one ban of mir4ge
        is enough for the next, which is longer"""
        self.switch_on("bantime = 8\nbantime.increment = true\n")
        ip = self.ip["scanner"]
        self.sweep("shop")
        time.sleep(self.BAN + 1)
        self.sweep("shop")
        self.wait(ip)                                   # at once: it is over 8 seconds after the hit
        self.wait(ip, there=False, timeout=20)          # and by then the one of mir4ge, too
        self.sweep("shop")
        self.wait(ip)
        self.assertEqual(self.began(), 3)
        self.assertRegex(sh("fail2ban-client get mir4ge banip --with-time"), re.escape(ip) + r".*\+ (1[6-9]|[2-9]\d) =")

    def test_8_http3(self):
        """HTTP/3 comes over UDP: the jail as it comes leaves it alone, and mir4ge
        does not; with the line of the guide the firewall has both"""
        sh("command -v openssl >/dev/null || apt-get install -y -qq openssl >/dev/null 2>&1; cd /etc/nginx;"
           " openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout k.pem -out c.pem -days 2"
           " -subj /CN=shop 2>/dev/null; cp nginx.conf nginx.conf.old; sed -i 's#listen 80; server_name shop blog;#&"
           " listen 443 ssl; listen 443 quic; ssl_certificate c.pem; ssl_certificate_key k.pem;#' nginx.conf;"
           " nginx -t 2>&1; nginx -s stop; sleep 1; nginx; mv nginx.conf.old nginx.conf")

        def tls(version, path="/", who="scanner"):
            """QUIC does not always connect on a busy machine: closed is what stays
            closed four times"""
            for _ in range(4):
                code = int(docker("exec", RUN + "-" + who, "curl", "-sk", "-m", "3", "-o", "/dev/null", "-A", UA, version,
                                  "-w", "%{http_code}", "--resolve", "shop:443:" + self.ip["server"],
                                  "https://shop" + path, check=False)[-3:])
                if code:
                    break
            return code

        def trap():
            for path in ("/.git/a", "/.env"):
                self.assertIn(tls("--http3-only", path), (404, 200, 403))        # it arrived, and mir4ge has it

        def twice():
            self.assertEqual(tls("--http3-only"), 200)
            trap()
            self.assertEqual((tls("--http3-only"), tls("--http1.1")), (403, 403))          # mir4ge: both
            time.sleep(self.BAN + 1)
            self.assertEqual(tls("--http3-only"), 200)
            trap()
            self.wait(self.ip["scanner"])
            time.sleep(self.BAN + 1)                                    # only the firewall is left

        twice()
        self.assertEqual((tls("--http3-only"), tls("--http1.1")), (200, 0))
        with open(os.path.join(HERE, "README.md")) as f:
            line = re.search(r"`(protocol = [a-z,]+)`", f.read()).group(1)
        self.switch_on(line + "\n")
        twice()
        self.assertEqual((tls("--http3-only"), tls("--http1.1")), (0, 0))
        self.assertEqual(tls("--http3-only", who="visitor"), 200)
        sh("fail2ban-client set mir4ge unbanip " + self.ip["scanner"])
        self.assertEqual((tls("--http3-only"), tls("--http1.1")), (200, 200))


class Rule(unittest.TestCase):
    """a second ban cannot begin before the first is over: the jail has to
    remember for longer than that"""

    @staticmethod
    def seconds(text):
        return int(text[:-1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[text[-1]]

    def test_the_window_is_longer_than_the_ban(self):
        def value(text, name, last=None):
            found = re.findall(r"(?m)^%s\s*=\s*(\S+)" % name, text)
            return found[0] if found else last
        with open(os.path.join(HERE, "jail-mir4ge.conf")) as f:
            jail = f.read().split("[mir4ge-signal]")[0]
        for conf, zone, decision in (("modes.conf", "mir4ge_block", 0), ("http.conf", "mir4ge", 1)):
            with self.subTest(conf=conf), open(os.path.join(HERE, "../../conf", conf)) as f:
                ban = self.seconds(re.search(r"(?m)^mir4ge_zone zone=%s:.* ban=(\w+)" % zone, f.read()).group(1))
                own = block("Switch it on", decision, "ini")
                find, bans, again = (value(own, k, value(jail, k)) for k in ("findtime", "maxretry", "bantime"))
                self.assertGreaterEqual(self.seconds(find), 3 * ban * (int(bans) - 1))
                self.assertGreater(self.seconds(again), ban)

    def test_a_zone_of_its_own_bans_like_block(self):
        with open(os.path.join(HERE, "../../README.md")) as f:
            own = re.search(r"`mir4ge_zone zone=own:(.*);`", f.read())[1]
        with open(os.path.join(HERE, "../../conf/modes.conf")) as f:
            self.assertEqual(own, re.search(r"(?m)^mir4ge_zone zone=mir4ge_block:(.*);", f.read())[1])


class Enforced(Server, unittest.TestCase):
    """The administrator asked fail2ban to ban for what detect notes"""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.decide(block("Switch it on", 2, "ini"))

    def test_1_scanner_is_banned_and_let_back_in(self):
        ip = self.ip["scanner"]
        self.assertEqual(self.get("scanner", "/"), 200)
        self.assertEqual(self.get("scanner", "/.env"), 200)              # the decoy
        time.sleep(2)
        self.assertEqual(self.banned(), [])                              # one is no ban
        self.assertEqual(self.get("scanner", "/"), 200)
        self.get("scanner", "/.git/config")
        self.wait(ip)
        self.assertEqual(self.get("scanner", "/"), 0)
        self.assertEqual(self.get("visitor", "/"), 200)
        sh(block("Every day").splitlines()[1].split("#")[0].replace("192.0.2.7", ip))
        self.assertEqual(self.get("scanner", "/"), 200)
        # and is banned again for new hits
        for path in ("/.git/index", "/backup.zip"):
            self.get("scanner", path)
        self.wait(ip)
        sh("fail2ban-client set mir4ge unbanip " + ip)

    def test_2_missing_pages_and_the_office(self):
        for who, path in (("visitor", "/old-%d.jpg"), ("office", "/.env?%d")):
            docker("exec", RUN + "-" + who, "sh", "-c",
                   "for i in $(seq 200); do curl -s -o /dev/null http://%s%s; done"
                   % (self.ip["server"], path % 0))
        time.sleep(3)
        self.assertFalse({self.ip["visitor"], self.ip["office"]} & set(self.banned()))
        self.assertEqual(self.get("visitor", "/"), 200)
        self.assertEqual(self.get("office", "/"), 200)
        self.assertIn("mir4ge: notfound", sh("cat /var/log/nginx/error.log"))
        self.assertNotIn(self.ip["visitor"], sh("cat /var/log/nginx/mir4ge-hits.log"))

    def test_3_ipv6_one_address_never_more(self):
        """in the firewall, for real: whatever network mir4ge counts as one
        client, only the address that asked is kept out, and it can be let in"""
        self.assertEqual(self.regex("2026-12-25T00:00:00+00:00 mir4ge 2001:db8:1:2::/64 dry_trap ban=none"
                                    " canary=0 rule=trap:/.env"), [])             # a network: nobody
        server, scanner = self.ip6["server"], self.ip6["scanner"]
        zone = "/etc/nginx/mir4ge/modes.conf"
        for prefix in (64, 128, 48, 65):
            with self.subTest(prefix=prefix):
                sh("nginx -s stop; sleep 1; cp %s /tmp/modes; sed -i 's/^mir4ge_zone zone=mir4ge_detect.*window=10m/&"
                   " ipv6_prefix=%d/' %s; nginx" % (zone, prefix, zone))
                self.assertEqual(self.get("scanner", "/", host="[%s]" % server), 200)
                for path in ("/.git/a", "/.git/b"):
                    self.get("scanner", path, host="[%s]" % server)
                self.wait(scanner)
                self.assertEqual([ip for ip in self.banned() if ":" in ip], [scanner])
                key = re.findall(r"mir4ge: trap key=(\S+:\S+) ", sh("cat /var/log/nginx/error.log"))[-1]
                self.assertEqual(ipaddress.ip_network(key).prefixlen, prefix)
                self.assertIn(ipaddress.ip_address(scanner), ipaddress.ip_network(key))
                self.assertEqual(self.get("scanner", "/", host="[%s]" % server), 0)
                # in the same /64
                self.assertEqual(ipaddress.ip_network(scanner + "/64", False),
                                 ipaddress.ip_network(self.ip6["visitor"] + "/64", False))
                self.assertEqual(self.get("visitor", "/", host="[%s]" % server), 200)
                sh(block("Every day").splitlines()[2].replace("2001:db8:1:2::7", scanner))
                self.assertEqual(self.get("scanner", "/", host="[%s]" % server), 200)
                self.assertNotIn(scanner, sh("nft list ruleset"))
                sh("nginx -s stop; sleep 1; cp /tmp/modes %s; nginx" % zone)

    def test_4_nobody_writes_another_address_into_the_log(self):
        """Lines as they would have to look, sent through everything nginx or
        mir4ge might write down, with the current time"""
        other = "198.51.100.77"
        now = sh("date -u +'%Y-%m-%dT%H:%M:%S+00:00 %Y/%m/%d %H:%M:%S'").split()
        hit = now[0] + " mir4ge %s trap ban=new canary=1 rule=trap:/.env" % other
        err = now[1] + " " + now[2] + ' [warn] 7#7: *1 mir4ge: trap key=%s score=10/10 banned=yes rule="x"' % other
        before = int(sh("wc -l < /var/log/nginx/mir4ge-hits.log"))
        script = """
import socket, sys, urllib.parse
hit, err, server = sys.argv[1:]
def send(raw):
    s = socket.create_connection((server, 80), 5)
    s.sendall(raw.encode("latin-1") + b"Connection: close\\r\\n\\r\\n")
    s.settimeout(3)
    try:
        while s.recv(65536): pass
    except OSError: pass
    s.close()
for line in (hit, err, "\\n" + hit + "\\n", "\\r\\n" + err + "\\r\\n", '", client: 198.51.100.77, server: _'):
    q = urllib.parse.quote(line, safe="")
    for path in ("/files/x" + q, "/files/x" + q + "/", "/.git/" + q, "/x?" + q, "/.env?" + q):
        send("GET %s HTTP/1.1\\r\\nHost: a\\r\\n" % path)
    flat = line.replace("\\r", " ").replace("\\n", " ").strip()
    for name in ("User-Agent", "Referer", "X-Forwarded-For", "X-Real-IP", "Cookie", "Authorization"):
        send("GET /.git/x HTTP/1.1\\r\\nHost: a\\r\\n%s: %s\\r\\n" % (name, flat))
        send("GET /.git/x HTTP/1.1\\r\\nHost: a\\r\\n%s: x\\r\\n %s\\r\\n" % (name, flat))
"""
        docker("exec", RUN + "-office", "sh", "-c", "command -v python3 >/dev/null || { apt-get update -qq;"
               " apt-get install -y -qq python3-minimal; } >/dev/null 2>&1")
        docker("exec", "-i", RUN + "-office", "python3", "-c", script.replace("\\\\", "\\"), hit, err,
               self.ip["server"])
        time.sleep(1)
        # the error log is taken in, and that is why nothing reads it
        self.assertRegex(sh("cat /var/log/nginx/error.log"), r"(?m)^\S+ \S+ \[warn\] 7#7: \*1 mir4ge: trap key=198")
        lines = sh("cat /var/log/nginx/mir4ge-hits.log").splitlines()[before:]
        self.assertGreater(len(lines), 30)
        for line in lines:
            self.assertRegex(line, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00 mir4ge %s dry_trap ban=none canary=0 "
                             r"rule=trap:/\.(git/|env)$" % re.escape(self.ip["office"]))
        self.assertNotIn(other, self.banned())

    def test_5_signal(self):
        for text, *modes in (
                ("trap ban=new canary=0 rule=trap:/.env", "block", "detect"),
                ("ban ban=new canary=- rule=ua:scanner", "block", "detect"),
                ("ban ban=new canary=1 rule=sig:canary", "block", "detect", "signal"),
                ("ban ban=active canary=1 rule=-", "detect", "signal"),
                ("ban ban=active canary=0 rule=sig:rce", "detect"),       # a dry run saw it on the way
                ("trap ban=none canary=0 rule=trap:/composer.json", "detect"),
                ("trap ban=unknown canary=0 rule=trap:/.env", "detect"),   # the zone was full
                # one request kept out, whoever wrote the link: never a sign for "block"
                ("refused ban=none canary=0 rule=sig:rce", "detect"),
                ("refused ban=unknown canary=0 rule=sig:rce", "detect"),
                ("scored ban=none canary=0 rule=ua:scanner", "detect"),    # written by both modes
                ("scored ban=none canary=1 rule=sig:canary", "detect", "signal"),
                ("dry_trap ban=none canary=0 rule=trap:/.env", "detect"),
                ("dry_trap ban=new canary=0 rule=trap:/.env", "detect"),
                ("dry_ban ban=new canary=0 rule=sig:rce", "detect"),
                ("dry_trap ban=none canary=1 rule=trap:/.env", "detect", "signal"),
                ("dry_trap ban=none canary=0 rule=trap:breadcrumb", "detect", "signal"),
                ("trap ban=new canary=0 rule=trap:breadcrumb", "block", "detect", "signal"),
                ("dry_trap ban=none canary=0 rule=trap:breadcrumbs", "detect"),
                # robots.txt names these: no sign that anybody read a decoy
                ("trap ban=new canary=0 rule=trap:secret", "block", "detect"),
                ("dry_trap ban=none canary=0 rule=trap:secret", "detect"),
                # nothing that says what it was: nobody
                ("trap canary=0 rule=trap:/.env",),
                ("dry_trap canary=1 rule=trap:breadcrumb",),
                ("trap ban= canary=0 rule=trap:/.env",),
                ("- ban=new canary=0 rule=trap:/.env",),
                ("later ban=new canary=0 rule=trap:/.env",)):
            for mode in ("block", "detect", "signal"):
                with self.subTest(text=text, mode=mode):
                    line = "2026-12-25T00:00:00+00:00 mir4ge 192.0.2.9 " + text
                    self.assertEqual(self.regex(line, mode), ["192.0.2.9"] if mode in modes else [])
        # what nginx writes for the real thing
        self.get("visitor", self.breadcrumb)
        time.sleep(1)
        last = sh("tail -1 /var/log/nginx/mir4ge-hits.log").strip()
        self.assertEqual(self.regex(last, "signal"), [self.ip["visitor"]], last)
        # the jail itself: switched on, it loads, and its only action is the mail
        self.assertNotIn("mir4ge-signal", sh("fail2ban-client -d 2>&1"))
        out = sh("printf '[mir4ge-signal]\\nenabled = true\\n' > /etc/fail2ban/jail.d/zz.local;"
                 " fail2ban-client -d 2>&1 | grep mir4ge-signal; rm /etc/fail2ban/jail.d/zz.local")
        self.assertEqual(set(re.findall(r"'addaction', '([^']+)'", out)), {"sendmail-whois-lines"})

    def test_5b_damaged_lines_ban_nobody_else(self):
        """cut anywhere, joined, or mixed up: the address that is there, or none"""
        whole = "2026-12-25T00:00:00+00:00 mir4ge 192.0.2.117 trap ban=new canary=0 rule=trap:/.env"
        six = "2026-12-25T00:00:00+00:00 mir4ge 2001:db8:1:2::117 trap ban=new canary=0 rule=trap:/.env"
        lines, allowed = [], {}
        for line, ip in ((whole, "192.0.2.117"), (six, "2001:db8:1:2::117")):
            for n in range(1, len(line)):
                lines += [line[:n], line[n:]]
            for a, b in (("192.0.2.117 ", ""), ("192.0.2.117", "192.0.2.117.5"),
                         ("192.0.2.117", "-"), ("::117 ", "::/64 "), ("mir4ge ", ""), (" trap", ""), ("ban=new ", ""), ("canary=0 ", ""),
                         (" ", "  "), ("rule=", ""), ("2026-", "")):
                lines.append(line.replace(a, b))
            lines += [line[:40] + line, "\0" * 20 + line, line.replace(" ", "\t")]
        sh("cat > /tmp/l.log", stdin="\n".join(lines) + "\n")
        for mode in ("block", "detect", "signal"):
            out = sh("fail2ban-regex -v --print-all-matched /tmp/l.log 'mir4ge[mode=%s]'" % mode)
            found = set(re.findall(r"^\|\s+(\S+)\s+\w{3} \w{3} \d\d", out, re.M))
            self.assertLessEqual(found, {"192.0.2.117", "2001:db8:1:2::117"}, (mode, found))
            self.assertEqual(bool(found), mode != "signal")
        # half a line, as fail2ban may see it while nginx writes: nothing until its end is there
        before = self.banned()
        now = sh("date -u +%Y-%m-%dT%H:%M:%S+00:00").strip()
        sh("printf '%s mir4ge 198.51.100.9 dry_trap ban=none canary=0 ru' >> /var/log/nginx/mir4ge-hits.log" % now)
        time.sleep(3)
        self.assertEqual(self.banned(), before)
        sh("printf 'le=trap:/.env\\n' >> /var/log/nginx/mir4ge-hits.log")

    def test_5c_behind_a_proxy(self):
        """with the realip module it is the client who is noted, without it the
        proxy: the guide says to look before switching the jail on"""
        def noted(conf):
            sh("cp /etc/nginx/nginx.conf /tmp/n.conf; sed -i '/modes.conf;/a %s' /etc/nginx/nginx.conf;"
               " nginx -t 2>&1; nginx -s reload; sleep 1.5" % conf)
            docker("exec", RUN + "-office", "curl", "-s", "-o", "/dev/null", "-H", "X-Forwarded-For: 192.0.2.66",
                   "http://%s/.git/x" % self.ip["server"])
            time.sleep(1)
            last = sh("tail -1 /var/log/nginx/mir4ge-hits.log").split()[2]
            sh("cp /tmp/n.conf /etc/nginx/nginx.conf; nginx -s reload; sleep 1.5")
            return last
        self.assertEqual(noted("set_real_ip_from %s; real_ip_header X-Forwarded-For;" % self.ip["office"]), "192.0.2.66")
        self.assertEqual(noted("set_real_ip_from 203.0.113.1; real_ip_header X-Forwarded-For;"), self.ip["office"])

    def test_5d_a_location_without_a_log(self):
        """"access_log off" where scanners go: nothing is noted, and the guide
        has the command that finds it"""
        sh("cp /etc/nginx/nginx.conf /tmp/n.conf; sed -i 's#location /files/ {#location ~ ^/\\.hg/ { deny all;"
           " access_log off; }\\n        &#' /etc/nginx/nginx.conf; nginx -t 2>&1; nginx -s reload; sleep 1.5")

        def noted():
            self.get("office", "/.hg/store")
            time.sleep(0.5)
            return sh("grep -c 'rule=trap:/.hg/' /var/log/nginx/mir4ge-hits.log", check=False).strip()
        self.assertEqual(noted(), "0")
        found = sh(block("Set it up", 0))
        self.assertRegex(found, r"(?m)^\d+: .*access_log off;")
        self.assertIn("# configuration file /etc/nginx/nginx.conf", found)
        sh("sed -i 's#access_log off;#access_log /var/log/nginx/mir4ge-hits.log mir4ge_hits if=$mir4ge_hit;#'"
           " /etc/nginx/nginx.conf; nginx -t 2>&1; nginx -s reload; sleep 1.5")
        self.assertEqual(noted(), "1")
        sh("cp /tmp/n.conf /etc/nginx/nginx.conf; nginx -s reload; sleep 1.5")

    def test_6_after_a_log_rotation(self):
        sh("mv /var/log/nginx/mir4ge-hits.log /var/log/nginx/mir4ge-hits.log.1; nginx -s reopen; sleep 1;"
           " fail2ban-client set mir4ge delignoreip " + self.ip["office"])
        for path in ("/.git/x", "/.env"):
            self.get("office", path)
        self.wait(self.ip["office"])

    def test_6b_everybody_back_in(self):
        """and still in after a restart: fail2ban remembers bans"""
        for path in ("/.git/a", "/.git/b", "/.git/c"):
            self.get("scanner", path)
        end = time.time() + 15
        while self.get("scanner", "/"):
            self.assertLess(time.time(), end, "not banned")
            time.sleep(0.5)
        with open(os.path.join(HERE, "README.md")) as f:
            command = re.search(r"fail2ban-client unban --all.*", f.read())[0]
        sh(command)
        self.assertEqual(self.get("scanner", "/"), 200)
        sh("fail2ban-client stop >/dev/null; sleep 1; fail2ban-client start >/dev/null; sleep 3")
        self.assertIn("mir4ge", sh("fail2ban-client status"))
        self.assertEqual(self.get("scanner", "/"), 200)

    def test_7_removed(self):
        sh(block("Remove it").replace("systemctl restart fail2ban", "fail2ban-client reload"))
        self.assertEqual(sh("find /etc/fail2ban -name '*mir4ge*'"), "")
        self.assertNotIn("mir4ge", sh("fail2ban-client status; nft list ruleset"))
        self.assertEqual(self.get("office", "/"), 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
