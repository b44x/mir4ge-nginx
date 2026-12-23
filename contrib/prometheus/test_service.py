#!/usr/bin/env python3
"""The exporter as a systemd service, installed and removed with the commands
of the README, in a container that boots systemd.

    python3 test_service.py [IMAGE ...]     default: debian:trixie-slim

Needs Docker and a privileged container.  nginx and logrotate are the
distribution's; the lines in the log have the fields of mir4ge, their values
come from the test.  Container and image have a name of their own in every
run, and only those are removed.
"""

import os
import re
import subprocess
import sys
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
IMAGES = [a for a in sys.argv[1:] if not a.startswith("-")] or ["debian:trixie-slim"]
NAME = "mir4ge-test-service-" + uuid.uuid4().hex[:12]
DOCKERFILE = """FROM %s
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
 systemd systemd-sysv nginx-light logrotate python3 curl iproute2 >/dev/null
RUN systemctl mask systemd-logind getty.target console-getty.service systemd-resolved 2>/dev/null; true
CMD ["/sbin/init"]
"""
NGINX = r"""
log_format mir4ge_json escape=json '{"time":"$time_iso8601","ip":"$remote_addr","status":444,'
    '"mir4ge":"$arg_m","score":"10","ban":"$arg_b","canary":"0","upstream":0}';
server { listen 127.0.0.1:8000; access_log /var/log/nginx/mir4ge.json mir4ge_json; return 204; }
"""


def blocks(title):
    with open(os.path.join(HERE, "README.md")) as f:
        section = f.read().split("## %s\n" % title)[1].split("\n## ")[0]
    return re.findall(r"```sh\n(.*?)```", section, re.S)


def sh(command, check=True, stdin=None):
    p = subprocess.run(["docker", "exec", "-i", NAME, "bash", "-ec", command], input=stdin,
                       capture_output=True, text=True)
    if check and p.returncode:
        raise AssertionError("%s\n%s%s" % (command, p.stdout, p.stderr))
    return p.stdout + p.stderr


def booted():
    for _ in range(120):
        if re.search("running|degraded", sh("systemctl is-system-running", check=False)):
            return
        time.sleep(.5)
    raise AssertionError("systemd did not come up: " + sh("systemctl list-jobs", check=False))


def metrics():
    return sh("curl -s -m 5 http://127.0.0.1:9842/metrics", check=False)


def value(name, text=None):
    """sum of the series that start with NAME"""
    found = [float(l.rsplit(" ", 1)[1]) for l in (text or metrics()).splitlines()
             if l.startswith(name)]
    return sum(found) if found else None


def wait(name, want, timeout=30):
    end = time.time() + timeout
    while value(name) != want:
        if time.time() > end:
            raise AssertionError("%s is %s, not %s\n%s" % (
                name, value(name), want, sh("journalctl -u mir4ge-exporter -n 30 --no-pager", False)))
        time.sleep(.3)


REFUSED = 'mir4ge_refusals_total{'
STATE = "/var/lib/private/mir4ge-exporter"


class Service(unittest.TestCase):
    """one machine, the tests in the order of their names"""
    image = None
    sent = 0

    @classmethod
    def setUpClass(cls):
        subprocess.run(["docker", "build", "-q", "-t", NAME, "-"], check=True, text=True,
                       input=DOCKERFILE % cls.image, stdout=subprocess.DEVNULL)
        cls.addClassCleanup(subprocess.run, ["docker", "rmi", NAME], capture_output=True)
        cls.addClassCleanup(subprocess.run, ["docker", "rm", "-f", "-v", NAME], capture_output=True)
        subprocess.run(["docker", "run", "-d", "--name", NAME, "--privileged", "--cgroupns=private",
                        "--tmpfs", "/run", "--tmpfs", "/tmp", "-v", HERE + ":/src:ro", NAME],
                       check=True, stdout=subprocess.DEVNULL)
        booted()
        sh("cat > /etc/nginx/conf.d/t.conf", stdin=NGINX)
        sh("sed -i 's/^error_log.*/error_log \\/var\\/log\\/nginx\\/error.log warn;/' /etc/nginx/nginx.conf;"
           " nginx -t && systemctl restart nginx")
        cls.before = cls.files()
        install, rights, start = blocks("Run it as a service")[:3]
        sh("cd /src\n" + install + rights)
        sh(start.replace("| grep source_up", ">/dev/null || true"))

    @staticmethod
    def files():
        return sh("find /etc /usr/local /var/lib -xdev \\( -path '*mir4ge*' -o -path '*/nginx.log*' \\)"
                  " | sort")

    def hit(self, n):
        sh("for i in $(seq %d); do curl -s 'http://127.0.0.1:8000/?m=ban&b=active'; done" % n)
        type(self).sent += n

    def pid(self):
        return sh("systemctl show -p MainPID --value mir4ge-exporter").strip()

    def test_01_counts_and_reads_both_logs(self):
        wait("mir4ge_exporter_source_up{", 2)
        self.hit(5)
        wait(REFUSED, self.sent)
        self.assertEqual(value("mir4ge_exporter_state_saved"), 1)

    def test_02_unit_is_clean(self):
        self.assertEqual(sh("systemd-analyze verify /etc/systemd/system/mir4ge-exporter.service"), "")
        exposure = sh("systemd-analyze security --no-pager mir4ge-exporter | tail -1")
        self.assertLess(float(re.search(r"(\d+\.\d+)", exposure).group(1)), 2.0, exposure)

    def test_03_only_this_machine(self):
        listening = sh("ss -Hltn 'sport = :9842'").split()
        self.assertEqual(listening[3], "127.0.0.1:9842")
        # even when somebody makes it listen everywhere, systemd refuses others
        sh("cp /etc/default/mir4ge-exporter /root/default; sed -i 's/=\"--log/=\"--listen 0.0.0.0:9842 --log/'"
           " /etc/default/mir4ge-exporter; systemctl restart mir4ge-exporter")
        wait(REFUSED, self.sent)
        self.assertEqual(sh("ss -Hltn 'sport = :9842'").split()[3], "0.0.0.0:9842")
        sh("cp /root/default /etc/default/mir4ge-exporter")
        ip = sh("hostname -I").split()[0]
        other = subprocess.run(["docker", "run", "--rm", "--entrypoint", "curl", NAME, "-s", "-m", "3",
                                "http://%s:9842/metrics" % ip], capture_output=True, text=True)
        self.assertEqual((other.returncode, other.stdout), (28, ""))
        sh("systemctl restart mir4ge-exporter")
        wait(REFUSED, self.sent)

    def test_04_can_only_read(self):
        status = sh("cat /proc/%s/status" % self.pid())
        self.assertNotIn("\nUid:\t0\t", status)
        self.assertRegex(status, r"CapEff:\t0+\n")
        self.assertRegex(status, r"NoNewPrivs:\t1")
        for path in ("/var/log/nginx/mir4ge.json", "/etc/x", "/usr/local/lib/mir4ge/x"):
            self.assertIn("Read-only file system", sh(
                "nsenter -t %s -m touch %s" % (self.pid(), path), check=False))
        self.assertEqual(sh("stat -c %%a %s %s/state.json" % (STATE, STATE)).split(), ["700", "600"])

    def test_05_restart_and_crash(self):
        sh("systemctl stop mir4ge-exporter")
        self.hit(4)                              # nobody is reading
        sh("systemctl start mir4ge-exporter")
        wait(REFUSED, self.sent)
        old = self.pid()
        sh("kill -9 " + old)
        self.hit(3)
        wait(REFUSED, self.sent)
        self.assertNotEqual(self.pid(), old)
        self.assertEqual(value("mir4ge_exporter_source_gaps_total"), 0)

    def test_06_reboot(self):
        self.hit(2)
        subprocess.run(["docker", "restart", "-t", "30", NAME], check=True, stdout=subprocess.DEVNULL)
        booted()
        wait(REFUSED, self.sent)                 # started by itself
        self.hit(2)
        wait(REFUSED, self.sent)
        self.assertEqual(value("mir4ge_exporter_source_gaps_total"), 0)

    def test_07_rotation_under_traffic(self):
        self.assertNotIn("error:", sh("logrotate --debug /etc/logrotate.conf"))
        sh("nohup sh -c 'for i in $(seq 600); do curl -s \"http://127.0.0.1:8000/?m=ban&b=active\";"
           " sleep .01; done; touch /root/done' >/dev/null 2>&1 &")
        type(self).sent += 600
        for _ in range(3):                       # all logs, the distribution's rules too
            sh("logrotate --force /etc/logrotate.conf")
            time.sleep(1.2)
        sh("while [ ! -e /root/done ]; do sleep .1; done")
        self.assertEqual(int(sh("cat /var/log/nginx/mir4ge.json /var/log/nginx/mir4ge.json.1 | wc -l;"
                                " true").split()[0])
                         + int(sh("zcat /var/log/nginx/mir4ge.json.*.gz | wc -l")), self.sent)
        wait(REFUSED, self.sent)
        # counted like everything else: shown once saved
        rotated = int(sh("ls /var/log/nginx/mir4ge.json.* | wc -l"))
        self.assertEqual(rotated, 3)
        wait('mir4ge_exporter_source_rotations_total{kind="access"', rotated)
        text = metrics()
        self.assertEqual(value("mir4ge_exporter_source_gaps_total", text), 0)
        self.assertEqual(value("mir4ge_exporter_source_up{", text), 2)
        self.assertEqual(sh("stat -c '%a %U:%G' /var/log/nginx/mir4ge.json"), "640 www-data:adm\n")

    def test_08_state_directory_out_of_reach(self):
        shown = self.sent
        sh("chmod 0 " + STATE)
        self.hit(3)
        wait("mir4ge_exporter_state_saved", 0, 60)
        self.assertEqual(value(REFUSED), shown)          # the last saved, not zero
        self.assertEqual(value("mir4ge_exporter_source_up{"), 2)
        sh("chmod 700 " + STATE)
        self.hit(1)
        wait("mir4ge_exporter_state_saved", 1, 60)
        wait(REFUSED, self.sent)

    def test_09_unreadable_state_is_not_replaced(self):
        sh("systemctl stop mir4ge-exporter; mv %s/state.json /root/s; mkdir %s/state.json" % (STATE, STATE))
        sh("systemctl start mir4ge-exporter", check=False)
        time.sleep(3)
        self.assertEqual(metrics(), "")
        self.assertRegex(sh("journalctl -u mir4ge-exporter -n 20 --no-pager"), "state")
        sh("rmdir %s/state.json; mv /root/s %s/state.json" % (STATE, STATE))
        self.hit(1)
        wait(REFUSED, self.sent)                 # systemd keeps trying

    def test_10_a_group_of_its_own_is_enough(self):
        # as the README says: without "adm" it reads the logs of that group, no others
        sh("groupadd m4logs; chgrp m4logs /var/log/nginx/*.json /var/log/nginx/error.log;"
           " install -m 640 -g adm /dev/null /var/log/other.log;"
           " mkdir -p /etc/systemd/system/mir4ge-exporter.service.d;"
           " printf '[Service]\\nSupplementaryGroups=\\nSupplementaryGroups=m4logs\\n'"
           " > /etc/systemd/system/mir4ge-exporter.service.d/override.conf;"
           " systemctl daemon-reload; systemctl restart mir4ge-exporter")
        self.hit(1)
        wait(REFUSED, self.sent)
        wait("mir4ge_exporter_source_up{", 2)
        groups = sh("grep Groups: /proc/%s/status" % self.pid()).split()[1:]
        self.assertIn(sh("getent group m4logs | cut -d: -f3").strip(), groups)
        self.assertNotIn(sh("getent group adm | cut -d: -f3").strip(), groups)
        sh("rm -r /etc/systemd/system/mir4ge-exporter.service.d")

    def test_11_removal_takes_only_what_was_installed(self):
        sh("echo mine > /usr/local/lib/mir4ge/notes.txt")
        sh(blocks("Run it as a service")[3])
        self.assertEqual(sh("ls -A /usr/local/lib/mir4ge; cat /usr/local/lib/mir4ge/notes.txt"),
                         "notes.txt\nmine\n")
        sh("rm /usr/local/lib/mir4ge/notes.txt; rmdir /usr/local/lib/mir4ge")

    def test_12_removed_without_a_trace(self):
        # once more, without a file of the administrator's
        install, _, start, remove = blocks("Run it as a service")
        sh("cd /src\n" + install)
        sh(start.replace("| grep source_up", ">/dev/null || true"))
        sh(remove)
        sh("rm /etc/logrotate.d/mir4ge")
        self.assertEqual(self.files(), self.before)
        self.assertEqual(sh("ss -Hltn 'sport = :9842'"), "")
        self.assertIn("could not be found", sh("systemctl status mir4ge-exporter", check=False))


if __name__ == "__main__":
    failed = False
    for image in IMAGES:
        print("== " + image, flush=True)
        Service.image, Service.sent = image, 0
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Service)
        failed |= not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful()
    sys.exit(failed)
