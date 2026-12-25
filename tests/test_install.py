#!/usr/bin/env python3
"""The commands of README.md ("With the nginx you have") and UPGRADING.md, taken
from the text and run on a clean Debian with its own nginx.

    python3 tests/test_install.py [IMAGE]      default: debian:trixie-slim

Needs Docker.  The container has a name of its own, and only it is removed.
"""

import itertools
import os
import re
import subprocess
import sys
import time
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = "debian:trixie-slim"
NAME = "mir4ge-test-install-" + uuid.uuid4().hex[:12]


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


class Install(unittest.TestCase):
    """one machine, the tests in the order of their names"""

    @classmethod
    def setUpClass(cls):
        subprocess.run(["docker", "run", "-d", "--name", NAME, "-v", ROOT + ":/src:ro", "--tmpfs", "/small:size=2m",
                        IMAGE, "sleep", "infinity"], check=True, stdout=subprocess.DEVNULL)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", "-v", NAME], capture_output=True)
        sh("apt-get update -qq >/dev/null; export DEBIAN_FRONTEND=noninteractive;"
           " apt-get install -y -qq curl nginx >/dev/null 2>&1; echo hello > /var/www/html/index.html")

    def test_1_install(self):
        commands = blocks("README.md", "With the nginx you have")[0]
        clone = re.search(r"git clone .*\n.*checkout.*\n", commands)
        sh(commands.replace(clone[0], "cp -r /src mir4ge\n"))
        sh("sed -i '1i load_module modules/ngx_http_mir4ge_module.so;' /etc/nginx/nginx.conf;"
           " sed -i 's#^error_log .*#error_log /var/log/nginx/error.log warn;#;"
           " s#^http {#http {\\n\\tinclude mir4ge/http.conf;#' /etc/nginx/nginx.conf;"
           " rm /etc/nginx/sites-enabled/default; cat > /etc/nginx/sites-enabled/one",
           stdin="server { listen 80; server_name one; root /var/www/html; include mir4ge/server.conf; }\n")
        sh("nginx -t && nginx")
        self.assertEqual((get("/"), get("/.env", 3), get("/", 3), get("/", 4)), ("200", "200", "000", "200"))

    def test_2_a_new_module_and_back(self):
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

    def test_3_what_cp_does(self):
        """why the text says install: the README had cp until 0.1.8"""
        sh("cp /root/good.so /usr/lib/nginx/modules/ngx_http_mir4ge_module.so")
        self.assertEqual({get("/", c) for c in range(70, 74)}, {"000"})
        self.assertIn("exited on signal", sh("cat /var/log/nginx/error.log"))


if __name__ == "__main__":
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        IMAGE = sys.argv.pop(1)
    unittest.main(verbosity=2)
