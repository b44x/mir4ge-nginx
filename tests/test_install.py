#!/usr/bin/env python3
"""The commands of README.md ("With the nginx you have") and TROUBLESHOOTING.md,
taken from the text and run on a clean Debian with its own nginx.

    python3 tests/test_install.py [IMAGE]      default: debian:trixie-slim

Needs Docker.  The container has a name of its own, and only it is removed.
"""

import itertools
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = "debian:trixie-slim"
NAME = "mir4ge-test-install-" + uuid.uuid4().hex[:12]
OLD = "1.26.3-3+deb13u10"


def sh(command, check=True, stdin=None):
    p = subprocess.run(["docker", "exec", "-i", NAME, "bash", "-ec", command], input=stdin,
                       capture_output=True, text=True)
    if check and p.returncode:
        raise AssertionError("%s\n%s%s" % (command, p.stdout, p.stderr))
    return p.stdout + p.stderr


def blocks(name, title):
    with open(os.path.join(ROOT, name)) as f:
        section = re.split(r"^#+ %s\n" % re.escape(title), f.read(), flags=re.M)[1]
    section = re.split(r"^#+ ", re.sub(r"^```.*?^```", lambda m: m[0].replace("\n#", "\n\0"), section,
                                       flags=re.M | re.S), flags=re.M)[0].replace("\0", "#")
    return re.findall(r"```sh\n(.*?)```", section, re.S)


def get(path, client=2, site="one"):
    return sh("curl -s -m 3 -o /dev/null -w '%%{http_code}' --interface 127.0.0.%d -H 'Host: %s'"
              " http://127.0.0.1%s" % (client, site, path), check=False)[-3:]


def reload():
    sh("nginx -t && nginx -s reload")
    time.sleep(1.5)


BOUND = "server { listen 8099; include mir4ge/block.conf; }\n"
SITE = """server {
    listen 80;
    server_name %s;
    root /var/www/html;
    include mir4ge/detect.conf;
    mir4ge_allow 192.0.2.99;
%s
    location / { try_files $uri $uri/ =404; }
}
"""


class Install(unittest.TestCase):
    """one machine, the tests in the order of their names"""

    @classmethod
    def setUpClass(cls):
        bound = tempfile.mkdtemp(prefix="mir4ge-test-")
        cls.addClassCleanup(shutil.rmtree, bound, True)
        with open(bound + "/site.conf", "w") as f:
            f.write(BOUND)
        subprocess.run(["docker", "run", "-d", "--name", NAME, "-v", ROOT + ":/src:ro", "--tmpfs", "/small:size=2m",
                        "-v", bound + "/site.conf:/srv/bound/site.conf", IMAGE,
                        "sleep", "infinity"], check=True, stdout=subprocess.DEVNULL)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", "-v", NAME], capture_output=True)
        sh("apt-get update -qq >/dev/null; export DEBIAN_FRONTEND=noninteractive;"
           " apt-get install -y -qq curl python3-minimal >/dev/null 2>&1;"
           " apt-get install -y -qq nginx=%s nginx-common=%s >/dev/null 2>&1"
           " || apt-get install -y -qq nginx >/dev/null 2>&1; echo hello > /var/www/html/index.html" % (OLD, OLD))

    def test_1_install(self):
        commands = blocks("README.md", "With the nginx you have")[0]
        clone = re.search(r"git clone .*\n.*checkout.*\n", commands)
        sh(commands.replace(clone[0], "cp -r /src mir4ge\n"))
        # as the README shows it: load_module first, the level, one line in http, one in the site
        sh("sed -i '1i load_module modules/ngx_http_mir4ge_module.so;\\npcre_jit on;' /etc/nginx/nginx.conf;"
           " sed -i 's#^error_log .*#error_log /var/log/nginx/error.log warn;#;"
           " s#^http {#http {\\n\\tinclude mir4ge/modes.conf;#;"
           " s#access_log .*#access_log /var/log/nginx/access.log mir4ge;#' /etc/nginx/nginx.conf;"
           " rm /etc/nginx/sites-enabled/default")
        for name, more in (("one", ""), ("two", "    error_log /var/log/nginx/two.error.log warn;")):
            sh("cat > /etc/nginx/sites-available/%s; ln -s ../sites-available/%s /etc/nginx/sites-enabled/"
               % (name, name), stdin=SITE % (name, more))
        out = sh("nginx -t 2>&1; nginx")
        self.assertEqual(re.findall(r"\[(?:warn|emerg)\] .*", out),
                         [m for m in re.findall(r"\[warn\] .*", out) if "mir4ge_detect" in m])
        for site in ("one", "two"):
            self.assertEqual(get("/.env", site=site), "200")
            self.assertEqual(get("/", site=site), "200")

    def test_2_who_was_noted(self):
        # what is really there, before anything else
        sh("mkdir -p /var/www/html/api; touch /var/www/html/api/.env /var/www/html/old.sql.gz")
        self.assertEqual(sorted(sh(blocks("README.md", "Detect, then block")[0]).split()),
                         ["/var/www/html/api/.env", "/var/www/html/old.sql.gz"])
        self.assertEqual(get("/api/.env", 9), "200")                     # as the README says
        sh("rm -r /var/www/html/api /var/www/html/old.sql.gz")
        found = sh(blocks("README.md", "Detect, then block")[1].splitlines()[0])
        self.assertIn('rule="/.env"', found)
        found = sh(blocks("TROUBLESHOOTING.md", "Everybody is banned")[0])
        self.assertRegex(found, r"\d+ mir4ge: trap key=127\.0\.0\.2")
        sh("cp /var/log/nginx/error.log /var/log/nginx/error.log.2; gzip /var/log/nginx/error.log.2;"
           " cp /var/log/nginx/error.log /var/log/nginx/error.log.1")
        old = sh(blocks("README.md", "Detect, then block")[1].splitlines()[1])
        self.assertGreaterEqual(old.count('rule="/.env"'), 4)            # two.error.log too

    def test_3_block_and_back_in(self):
        sh("sed -i 's#mir4ge/detect.conf#mir4ge/block.conf#' /etc/nginx/sites-available/*")
        reload()
        # one trap is a mistake, two are a scan
        self.assertEqual([get(path, 3) for path in ("/.git/config", "/", "/.env", "/")], ["200", "200", "200", "403"])
        self.assertEqual(get("/", 4), "200")
        command = blocks("TROUBLESHOOTING.md", "Somebody cannot get in")[0].replace("192.0.2.7", "127.0.0.3")
        self.assertRegex(sh(command), r'banned=yes rule="/\.env"')
        sh("sed -i 's#mir4ge_allow .*#& mir4ge_allow 127.0.0.3;#' /etc/nginx/sites-available/one")
        reload()
        self.assertEqual(get("/", 3), "200")
        # less than out
        sh("sed -i 's#mir4ge/block.conf#mir4ge/detect.conf#; s# mir4ge_allow 127.0.0.3;##'"
           " /etc/nginx/sites-available/*")
        reload()
        self.assertEqual((get("/.env", 3), get("/", 3)), ("200", "200"))

    def test_4_security_update_of_the_distribution(self):
        before = sh("dpkg-query -W -f '${Version}' nginx")
        if before != OLD:
            self.skipTest("only one version to be had: " + before)
        sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nginx 2>&1")
        self.assertNotEqual(sh("dpkg-query -W -f '${Version}' nginx"), before)
        sh("nginx -t; nginx -s stop || true; sleep 1; nginx")
        self.assertEqual((get("/.env", 5), get("/", 5)), ("200", "200"))

    def test_5_module_of_another_version(self):
        # what a module for another nginx looks like: its version number, changed
        sh("cp /usr/lib/nginx/modules/ngx_http_mir4ge_module.so /root/good.so; python3 -", stdin="""
import os, struct, subprocess
path = "/usr/lib/nginx/modules/ngx_http_mir4ge_module.so"
said = subprocess.run(["nginx", "-v"], capture_output=True, text=True).stderr
a, b, c = map(int, said.split("/")[1].split()[0].split("."))
mine, module = struct.pack("<Q", a * 1000000 + b * 1000 + c), open(path, "rb").read()
assert mine in module
os.unlink(path)
open(path, "wb").write(module.replace(mine, struct.pack("<Q", 1099099)))
""")
        self.assertRegex(sh("nginx -t 2>&1", check=False), r'mir4ge_module.so" version 1099099 instead of 10\d+')
        self.assertEqual(get("/"), "200")                                # the running one goes on

        show, _, back, _ = blocks("TROUBLESHOOTING.md", "Take mir4ge out")
        before = sh("find /etc/nginx -type f | sort | xargs sha256sum")
        out = sh(show)
        self.assertIn("test is successful", out)
        self.assertNotIn("mir4ge", re.sub(r"(?m)^\s*#.*", "", sh("nginx -T 2>/dev/null")))
        self.assertEqual(sh("readlink /etc/nginx/sites-enabled/one").strip(), "../sites-available/one")
        sh("nginx -s stop; sleep 1; nginx")
        self.assertEqual((get("/"), get("/", site="two")), ("200", "200"))
        self.assertEqual(get("/.env"), "404")

        # the module once more, for the version nginx has now
        commands = blocks("TROUBLESHOOTING.md", "Build the module again")[0]
        sh("rm /usr/lib/nginx/modules/ngx_http_mir4ge_module.so; rm -rf /usr/local/src/nginx-*")
        self.assertIn("test is successful", sh(commands))
        self.assertIn("test is successful", sh(back))
        self.assertEqual(sh("find /etc/nginx -type f | sort | xargs sha256sum"), before)
        sh("nginx -s stop; sleep 1; nginx")
        self.assertEqual(get("/.env"), "200")
        # over the module in use: nginx goes on
        sh(commands)
        self.assertEqual({get("/", c) for c in range(20, 30)}, {"200"})
        self.assertNotIn("exited on signal", sh("cat /var/log/nginx/error.log"))

    SHOP = r"""server {
    listen 80; server_name shop; root /srv/shop; index index.php;
    include mir4ge/block.conf; mir4ge_allow 192.0.2.99;
    location / { mir4ge_notfound off; try_files $uri $uri/ /index.php?$args; }
    location ~ \.php$ { mir4ge_notfound off; include fastcgi_params; fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name; fastcgi_pass unix:/run/php/fpm.sock; }  # one line
    location /intern/ { deny all; mir4ge_notfound off; }
    location /private/ { mir4ge off; auth_basic "x"; auth_basic_user_file /etc/nginx/htpasswd; }
    location /api/ { mir4ge_notfound off; proxy_pass http://127.0.0.1:9000/; proxy_set_header X-Kind "a;b{c}"; }
    location ~ /\. { deny all; }
}
server { listen 127.0.0.1:9000; location / { return 200 "app:$http_x_kind"; } }
"""

    def test_5b_the_site_works_the_same_without_it(self):
        """PHP is run and not shown, what was closed stays closed: nginx -t
        would not notice either"""
        sh("DEBIAN_FRONTEND=noninteractive apt-get install -y -qq php-fpm >/dev/null 2>&1; mkdir -p /run/php"
           " /srv/shop/intern /srv/shop/private /srv/shop/.git; cd /srv/shop;"
           " echo '<?php echo \"home \", $_SERVER[\"REQUEST_URI\"];' > index.php;"
           " echo '<?php $password = \"TOP-SECRET\"; echo \"config\";' > connect.php;"
           " echo TOP-SECRET | tee intern/x private/x .env .git/config > /dev/null; echo plain > a.txt;"
           " printf 'anna:{PLAIN}pw\\n' > /etc/nginx/htpasswd;"
           " sed -i 's#^listen = .*#listen = /run/php/fpm.sock#' /etc/php/*/fpm/pool.d/www.conf; $(ls /usr/sbin/php-fpm*) -D")
        sh("cat > /etc/nginx/sites-available/shop; ln -s ../sites-available/shop /etc/nginx/sites-enabled/",
           stdin=self.SHOP)
        reload()

        def answers(client):
            out = {}
            for path, more in (("/", ""), ("/index.php?x=1", ""), ("/connect.php", ""), ("/a.txt", ""),
                               ("/no/such/page", ""), ("/intern/x", ""), ("/private/x", ""),
                               ("/private/x", "-u anna:pw"), ("/api/y", ""), ("/.hidden", "")):
                out[path + more] = sh("curl -s -m 5 -w ' %%{http_code}' --interface 127.0.0.%d -H 'Host: shop' %s"
                                      " 'http://127.0.0.1%s'" % (client, more, path))
                if "anna" not in more:
                    self.assertNotIn("TOP-SECRET", out[path + more], path)
            return out
        before = answers(40)
        self.assertEqual(before["/index.php?x=1"], "home /index.php?x=1 200")
        self.assertEqual(before["/connect.php"], "config 200")
        self.assertEqual(before["/api/y"], "app:a;b{c} 200")
        self.assertEqual((before["/intern/x"][-3:], before["/private/x"][-3:], before["/private/x-u anna:pw"][-3:]),
                         ("403", "401", "200"))
        self.assertEqual(get("/.env", 41, "shop"), "200")                 # the decoy
        out = sh(blocks("TROUBLESHOOTING.md", "Take mir4ge out")[0])
        self.assertIn("/srv/shop/.env", out)                             # named, as it exists
        self.assertIn("/srv/shop/.git", out)
        sh("nginx -s stop; sleep 1; nginx")
        self.assertEqual(answers(42), before)
        for path in ("/.env", "/.git/config", "/.htaccess"):
            self.assertEqual(get(path, 43, "shop"), "403")                # by the site's own deny
        sh(blocks("TROUBLESHOOTING.md", "Take mir4ge out")[2])
        sh("nginx -s stop; sleep 1; nginx")
        self.assertEqual(answers(44), before)
        self.assertEqual([get(path, 45, "shop") for path in ("/.git/config", "/.env", "/")], ["200", "200", "403"])

    def test_5c_a_new_module_and_back(self):
        """UPGRADING.md: whatever fails, the module that worked is still there,
        and going back works.  systemctl is a stand-in, nginx is not"""
        put, back = blocks("UPGRADING.md", "Put a new module in place")
        self.assertNotRegex(put + back, r"(?m)\bcp\b")                  # never into the file in use
        module, old = "/usr/lib/nginx/modules/ngx_http_mir4ge_module.so", "/root/mir4ge_module.old"
        sh("cat > /usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl", stdin="""#!/bin/sh
[ "$1 $2" = "restart nginx" ] || exit 2
nginx -s stop; sleep 1
[ ! -e /tmp/restart-fails ] || { rm /tmp/restart-fails; echo "Job for nginx.service failed" >&2; exit 1; }
nginx
""")
        self.addCleanup(sh, "rm -f /usr/local/bin/systemctl /usr/local/bin/install /tmp/restart-fails")
        sh("cp /usr/local/src/nginx-*/objs/ngx_http_mir4ge_module.so /root/good.so; echo broken > /root/bad.so;"
           " cp /root/good.so /root/new.so; echo >> /root/new.so")

        def update(source, command=put):
            """as pasted into a shell: no "set -e", and the shell goes on"""
            return sh("set +e; cd /usr/local/src/nginx-*/; rm -f objs/ngx_http_mir4ge_module.so;"
                      " cp %s objs/ngx_http_mir4ge_module.so\n%s\ntrue" % (source, command))

        def same(a, b):
            return sh("cmp -s %s %s && echo same" % (a, b), check=False) == "same\n"

        fresh = itertools.count(100)

        def works():
            self.assertEqual({get("/", c) for c in range(50, 60)}, {"200"})
            self.assertEqual(get("/.env", next(fresh)), "200")
        sh("rm -f %s; install -m 644 /root/good.so %s" % (old, module))
        sh("nginx -t && systemctl restart nginx")

        # the module does not fit: not restarted, nginx goes on, and back
        out = update("/root/bad.so")
        self.assertIn("[emerg]", out)
        self.assertNotIn("DONE", out)
        works()
        sh("nginx -s reload", check=False)
        works()
        # once more, before going back: the good copy is not written over
        out = update("/root/bad.so")
        self.assertIn("STOP", out)
        self.assertNotIn("DONE", out)
        self.assertTrue(same(old, "/root/good.so"))
        self.assertIn("BACK", update("/root/bad.so", back))
        self.assertTrue(same(module, "/root/good.so"))
        works()

        # no room for the copy, for real: nothing changes, and there is no half of one
        sh("rm " + old)
        small = put.replace("OLD=/root/", "OLD=/small/")
        sh("dd if=/dev/zero of=/small/full bs=1k count=2040 2>/dev/null", check=False)
        out = update("/root/new.so", small)
        self.assertIn("No space left", out)
        self.assertNotIn("DONE", out)
        self.assertNotIn("mir4ge_module.old\n", sh("ls /small"))
        self.assertTrue(same(module, "/root/good.so"))
        out = update("/root/new.so", back.replace("OLD=/root/", "OLD=/small/"))
        self.assertIn("cannot stat", out)
        self.assertNotIn("BACK", out)
        self.assertTrue(same(module, "/root/good.so"))
        works()
        sh("rm /small/*")

        # the installation stops in the middle
        sh("cat > /usr/local/bin/install; chmod +x /usr/local/bin/install", stdin="""#!/bin/sh
case $4 in *.new) head -c 999 "$3" > "$4"; echo "install: No space left on device" >&2; exit 1 ;; esac
exec /usr/bin/install "$@"
""")
        out = update("/root/new.so")
        self.assertNotIn("DONE", out)
        self.assertTrue(same(module, "/root/good.so"))
        works()
        sh("rm /usr/local/bin/install")
        self.assertIn("BACK", update("/root/new.so", back))
        works()

        # the restart fails: the sites are down, and back they are up
        sh("rm %s; touch /tmp/restart-fails" % old)
        out = update("/root/new.so")
        self.assertIn("failed", out)
        self.assertNotIn("DONE", out)
        self.assertEqual(get("/", 62), "000")
        self.assertIn("BACK", update("/root/new.so", back))
        works()

        # and when nothing fails
        sh("rm " + old)
        self.assertIn("DONE", update("/root/new.so"))
        self.assertTrue(same(module, "/root/new.so"))
        self.assertTrue(same(old, "/root/good.so"))
        works()
        sh("rm " + old)
        self.assertNotIn("exited on signal", sh("cat /var/log/nginx/error.log"))

    def test_5d_no_room_to_take_it_out(self):
        """a full disk, for real: where the configuration is, the copies, the backups"""
        sh("rm -rf /small/*; mkdir -p /small/ngx/sites; cp -r /etc/nginx/mir4ge /small/ngx/; for n in 1 2 3; do"
           " echo \"server { listen 81$n; include mir4ge/block.conf; }\" > /small/ngx/sites/$n.conf; done;"
           " cat > /small/ngx/nginx.conf; nginx -t -c /small/ngx/nginx.conf", stdin="""
load_module /usr/lib/nginx/modules/ngx_http_mir4ge_module.so;
events {}
http { include mir4ge/modes.conf; include sites/*.conf; }
""")
        state = "cd /small/ngx; find . -type f -exec sha256sum {} + | sort"
        before = sh(state)
        sh("dd if=/dev/zero of=/small/full bs=1k count=4000 2>/dev/null", check=False)
        for where in ("", "TMPDIR=/small", "MIR4GE_BACKUPS=/small/b"):
            with self.subTest(where=where):
                out = sh("mkdir -p /small/b; %s mir4ge-remove --apply /small/ngx && echo exit 0 || echo exit $?" % where)
                self.assertIn("\nexit 1\n", "\n" + out)
                self.assertNotIn("done", out)
                self.assertEqual(sh(state), before)
        sh("rm /small/full; mir4ge-remove --apply /small/ngx")
        # full now: the way back needs room as well, and says so
        after = sh(state)
        sh("dd if=/dev/zero of=/small/full bs=1k count=4000 2>/dev/null", check=False)
        self.assertIn("exit 1\n", sh("mir4ge-remove --restore /small/ngx && echo exit 0 || echo exit $?"))
        self.assertEqual(sh(state), after)
        sh("rm /small/full; mir4ge-remove --restore /small/ngx")
        self.assertEqual(sh(state), before)

    def test_5e_a_file_that_cannot_be_replaced(self):
        """mounted into a container by itself, as compose files do"""
        sh("cp -r /etc/nginx/mir4ge /srv/bound/; cat > /srv/bound/nginx.conf", stdin="""
load_module /usr/lib/nginx/modules/ngx_http_mir4ge_module.so;
events {}
http { include mir4ge/modes.conf; server { listen 8098; include mir4ge/detect.conf; } include site.conf; }
""")
        state = "cd /srv/bound; find . -type f -exec sha256sum {} + | sort"
        before = sh(state)
        out = sh("mir4ge-remove --apply /srv/bound && echo exit 0 || echo exit $?")
        self.assertIn("cannot replace /srv/bound/site.conf", out)
        self.assertIn("everything is as it was\n", out)
        self.assertIn("\nexit 1\n", out)
        self.assertEqual(sh(state), before)
        sh("rm -r /srv/bound/mir4ge /srv/bound/nginx.conf")

    def test_6_messages(self):
        """what the table says nginx says"""
        for change, message in (
                ("sed -i '/load_module.*mir4ge/d' nginx.conf", 'unknown directive "mir4ge_'),
                ("sed -i 's#include mir4ge/modes.conf;#& include mir4ge/http.conf;#' nginx.conf",
                 'duplicate zone "mir4ge"'),
                ("sed -i 's#include mir4ge/detect.conf;#& include mir4ge/block.conf;#' sites-available/one",
                 "is duplicate"),
                ("sed -i 's#include mir4ge/detect.conf;#& location = /.env { return 404; }#' sites-available/one",
                 'duplicate location "/.env"'),
                ("rm mir4ge/ruleset.conf", 'mir4ge/ruleset.conf" failed')):
            with self.subTest(message=message):
                out = sh("cp -a /etc/nginx /root/keep; cd /etc/nginx; %s; nginx -t 2>&1 || true;"
                         " cd /; rm -rf /etc/nginx; mv /root/keep /etc/nginx" % change)
                self.assertIn("[emerg]", out)
                self.assertIn(message, out)
                with open(os.path.join(ROOT, "TROUBLESHOOTING.md")) as f:
                    self.assertIn(re.split(r'_$|"[^"]*" |ruleset', message)[0], f.read())

    def test_6b_what_cp_does(self):
        """why the text says install: the README had cp until 0.1.8"""
        sh("cp /root/good.so /usr/lib/nginx/modules/ngx_http_mir4ge_module.so")
        self.assertEqual({get("/", c) for c in range(70, 74)}, {"000"})
        self.assertIn("exited on signal", sh("cat /var/log/nginx/error.log"))
        sh("nginx -s stop; sleep 1; nginx")

    def test_7_out_for_good(self):
        show, _, _, remove = blocks("TROUBLESHOOTING.md", "Take mir4ge out")
        sh(show)
        sh("nginx -s stop; sleep 1; nginx")
        for block in remove.split("\n\n"):
            sh(block)
        self.assertIn("test is successful", sh("nginx -t 2>&1"))
        self.assertEqual(sh("find / -xdev -name '*mir4ge*' -not -path '/usr/local/src/*' -not -path '/proc/*'"
                            " -not -path '/root/*' -not -path '/src*'"), "/var/backups/mir4ge\n")
        self.assertEqual(get("/"), "200")


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        IMAGE = sys.argv.pop(1)
    unittest.main(verbosity=2)
