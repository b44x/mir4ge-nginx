#!/usr/bin/env python3
"""mir4ge in detect mode with the fail2ban of the distribution, set up with the
commands of README.md, scanned from other containers.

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
RUN = "mir4ge-test-f2b-" + uuid.uuid4().hex[:12]
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def docker(*args, check=True, stdin=None):
    p = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin)
    if check and p.returncode:
        raise AssertionError("docker %s\n%s%s" % (" ".join(args), p.stdout, p.stderr))
    return p.stdout + p.stderr


def sh(command, name="server", check=True, stdin=None):
    return docker("exec", "-i", RUN + "-" + name, "sh", "-ec", command, check=check, stdin=stdin)


def block(title, n=0):
    with open(os.path.join(HERE, "README.md")) as f:
        section = f.read().split("## %s\n" % title)[1].split("\n## ")[0]
    return re.findall(r"```sh\n(.*?)```", section, re.S)[n]


class Fail2ban(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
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

    def regex(self, line, mode="normal"):
        """the addresses the filter finds in one line of the log"""
        out = sh("cat > /tmp/l.log; fail2ban-regex --print-all-matched -v /tmp/l.log 'mir4ge[mode=%s]'"
                 % mode, stdin=line + "\n")
        self.assertRegex(out, r"Lines: 1 lines")
        return re.findall(r"^\|\s+(\S+)\s+\w{3} \w{3} \d\d", out, re.M)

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
        self.assertEqual(self.regex("2026-12-25T00:00:00+00:00 mir4ge 2001:db8:1:2::/64 dry_trap canary=0"
                                    " rule=trap:/.env"), [])             # a network: nobody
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
        hit = now[0] + " mir4ge %s dry_trap canary=1 rule=trap:secret" % other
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
            self.assertRegex(line, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00 mir4ge %s dry_trap canary=0 "
                             r"rule=trap:/\.(git/|env)$" % re.escape(self.ip["office"]))
        self.assertNotIn(other, self.banned())

    def test_5_signal(self):
        for text, normal, signal in (
                ("dry_trap canary=0 rule=trap:/.env", True, False),
                ("dry_trap canary=0 rule=trap:breadcrumb", True, True),
                ("trap canary=- rule=trap:secret", True, True),
                ("scored canary=1 rule=sig:canary", True, True),
                ("dry_trap canary=1 rule=trap:/.env", True, True),
                ("ban canary=1 rule=-", True, True),
                ("scored canary=0 rule=ua:scanner", True, False),
                ("dry_trap canary=0 rule=trap:breadcrumbs", True, False)):
            with self.subTest(text=text):
                line = "2026-12-25T00:00:00+00:00 mir4ge 192.0.2.9 " + text
                self.assertEqual(self.regex(line), ["192.0.2.9"] if normal else [])
                self.assertEqual(self.regex(line, "signal"), ["192.0.2.9"] if signal else [])
        # what nginx writes for the real thing
        self.get("visitor", self.breadcrumb)
        time.sleep(1)
        last = sh("tail -1 /var/log/nginx/mir4ge-hits.log").strip()
        self.assertEqual(self.regex(last, "signal"), [self.ip["visitor"]], last)
        # the jail itself: switched on, it loads, and its only action is the mail
        out = sh("sed -i 's/^enabled  = false/enabled  = true/' /etc/fail2ban/jail.d/mir4ge.conf;"
                 " fail2ban-client -d 2>&1 | grep mir4ge-signal")
        self.assertEqual(set(re.findall(r"'addaction', '([^']+)'", out)), {"sendmail-whois-lines"})

    def test_5b_damaged_lines_ban_nobody_else(self):
        """cut anywhere, joined, or mixed up: the address that is there, or none"""
        whole = "2026-12-25T00:00:00+00:00 mir4ge 192.0.2.117 dry_trap canary=0 rule=trap:/.env"
        six = "2026-12-25T00:00:00+00:00 mir4ge 2001:db8:1:2::117 dry_trap canary=0 rule=trap:/.env"
        lines, allowed = [], {}
        for line, ip in ((whole, "192.0.2.117"), (six, "2001:db8:1:2::117")):
            for n in range(1, len(line)):
                lines += [line[:n], line[n:]]
            for a, b in (("192.0.2.117 ", ""), ("192.0.2.117", "192.0.2.117.5"),
                         ("192.0.2.117", "-"), ("::117 ", "::/64 "), ("mir4ge ", ""), (" dry_trap", ""), ("canary=0 ", ""),
                         (" ", "  "), ("rule=", ""), ("2026-", "")):
                lines.append(line.replace(a, b))
            lines += [line[:40] + line, "\0" * 20 + line, line.replace(" ", "\t")]
        sh("cat > /tmp/l.log", stdin="\n".join(lines) + "\n")
        out = sh("fail2ban-regex -v --print-all-matched /tmp/l.log mir4ge")
        found = set(re.findall(r"^\|\s+(\S+)\s+\w{3} \w{3} \d\d", out, re.M))
        self.assertLessEqual(found, {"192.0.2.117", "2001:db8:1:2::117"}, found)
        # half a line, as fail2ban may see it while nginx writes: nothing until its end is there
        before = self.banned()
        now = sh("date -u +%Y-%m-%dT%H:%M:%S+00:00").strip()
        sh("printf '%s mir4ge 198.51.100.9 dry_trap canary=0 ru' >> /var/log/nginx/mir4ge-hits.log" % now)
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
