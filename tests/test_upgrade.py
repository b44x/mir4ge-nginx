#!/usr/bin/env python3
"""From the image people have to the new one: containers of 0.1.10, then new
ones in their place, with the volumes for fake/ and local/, with one of them,
and with none.  What was a trap stays one, or ceases to be one, as UPGRADING.md
says, and never without a word.

    MIR4GE_IMAGE=mir4ge python3 tests/test_upgrade.py

Needs Docker.  Names are unique to a run, and only they are removed.
"""

import os
import re
import subprocess
import time
import unittest
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD, NEW = "ghcr.io/b44x/mir4ge-nginx:0.1.10", os.environ.get("MIR4GE_IMAGE", "mir4ge")
DIR, ROBOTS = "/etc/nginx/mir4ge", "/srv/site/robots.txt"
OWN = "User-agent: *\nDisallow: /own/\n\nUser-agent: Googlebot\nDisallow: /cart/\n"
UA = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"


def docker(*args, check=True, stdin=None):
    p = subprocess.run(["docker", *args], capture_output=True, text=True, input=stdin)
    if check and p.returncode:
        raise AssertionError("docker %s\n%s%s" % (" ".join(args), p.stdout, p.stderr))
    return p.stdout + p.stderr


class Installation:
    """One server: containers come and go, robots.txt stays, as it does in the
    directory of a site, and of fake/ and local/ what is KEPT in volumes."""

    def __init__(self, case, kept, robots):
        self.name, self.robots, self.client = "mir4ge-test-up-" + uuid.uuid4().hex[:12], robots, 0
        self.volumes = {self.name + "-" + k: DIR + "/" + k for k in kept}
        self.volumes[self.name + "-site"] = os.path.dirname(ROBOTS)
        case.addCleanup(lambda: [docker("volume", "rm", v, check=False) for v in self.volumes])
        case.addCleanup(docker, "rm", "-f", "-v", self.name, check=False)
        self.run(OLD, first=True)

    def run(self, image, first=False, **env):
        """a new container in place of the last one; what it said when it started"""
        if self.robots:
            env["MIR4GE_ROBOTS"] = ROBOTS
        docker("rm", "-f", "-v", self.name, check=False)
        args = [a for v, path in self.volumes.items() for a in ("-v", v + ":" + path)]
        if first:                                # the site was there before mir4ge
            docker("run", "--rm", "-i", *args[-2:], "--entrypoint", "sh", image, "-c", "cat > " + ROBOTS, stdin=OWN)
        docker("run", "-d", "--name", self.name, *args, *(a for k, v in env.items() for a in ("-e", k + "=" + v)), image)
        self.ready()
        return docker("logs", self.name)

    def ready(self):
        end = time.time() + 30
        while self.ask("/", 250) != 200:
            if time.time() > end:
                raise AssertionError("does not answer\n" + docker("logs", self.name))
            time.sleep(.2)

    def sh(self, command):
        return docker("exec", self.name, "sh", "-ec", command)

    def ask(self, path, client):
        return int(docker("exec", self.name, "curl", "-s", "-m", "2", "-o", "/dev/null", "-A", UA, "-w", "%{http_code}",
                          "--interface", "127.0.0.%d" % client, "http://127.0.0.1" + path, check=False)[-3:])

    def bans(self, path):
        """does one request for this path close the site for who sent it?"""
        self.client += 1
        self.ask(path, self.client)
        return self.ask("/", self.client) != 200

    def files(self):
        """name -> content, but for what comes with the image"""
        out = self.sh("cd %s; for f in fake/* local/* local/.initialized; do [ ! -f $f ] || { echo \"=== $f\"; cat $f; }; done"
                      % DIR)
        return dict(re.findall(r"(?ms)^=== (\S+)\n(.*?)(?=^=== |\Z)", out))

    def text(self):
        return self.sh("cat " + ROBOTS)

    def secret(self):
        """the paths that are traps"""
        return re.findall(r"(?m)^mir4ge_trap (/\S+) ", self.files().get("local/secret-traps.conf", ""))

    def listed(self):
        return ["/" + p for p in re.findall(r'(?m)^    "~\^/\+(\S+)\(', self.files().get("local/listed.http", ""))]


class Upgrade(unittest.TestCase):

    def in_robots(self, i, paths):
        """these are in every group, and what the owner wrote as well"""
        text = i.text()
        groups = text.split("\n\n")
        self.assertEqual(len(groups), 3, text)               # one for AdsBot is ours
        for group in groups:
            self.assertEqual(set(re.findall(r"(?m)^Disallow: (\S+)/$", group)) - {"/own", "/cart"}, set(paths), text)
        self.assertEqual("".join(l for l in text.splitlines(True) if l in OWN and l != "\n").replace("\n", ""),
                         OWN.replace("\n", ""))

    def test_with_both_volumes_nothing_changes(self):
        for robots in (False, True):
            with self.subTest(robots=robots):
                i = Installation(self, ("fake", "local"), robots)
                files, text, secret = i.files(), i.text(), i.secret()
                self.assertTrue(secret)
                self.assertTrue(i.bans(secret[0]))
                self.assertEqual(text == OWN, not robots)
                for _ in range(2):
                    said = i.run(NEW)
                    self.assertEqual((i.files(), i.text()), (files, text))
                    self.assertTrue(i.bans(secret[0]))
                    self.assertNotIn("listed", said)
                docker("restart", i.name)
                i.ready()
                self.assertEqual((i.files(), i.text()), (files, text))
                # and back
                i.run(OLD)
                self.assertEqual((i.files(), i.text()), (files, text))
                self.assertTrue(i.bans(secret[-1]))

    def test_new_secrets_are_secret_traps_as_well(self):
        """MIR4GE_FORCE=1, and a first run that was cut short"""
        i = Installation(self, ("fake", "local"), True)
        for how in ("force", "cut short"):
            with self.subTest(how):
                before = i.files(), i.secret()
                if how != "force":
                    i.sh("rm %s/local/.initialized" % DIR)
                i.run(NEW, MIR4GE_FORCE="1" if how == "force" else "0")
                self.assertNotEqual(i.files()["fake/env.txt"], before[0]["fake/env.txt"])
                self.assertTrue(i.secret())
                self.assertFalse(set(i.secret()) & set(before[1]))
                self.assertTrue(i.bans(i.secret()[0]))
                self.assertFalse(i.bans(before[1][0]))
                self.assertEqual(i.listed(), [])
                self.in_robots(i, i.secret())

    def test_without_volumes_the_secret_traps_end(self):
        """Every container is the first one.  None bans for a path in robots.txt,
        neither an old one nor its own"""
        i = Installation(self, (), True)
        old = i.secret()
        self.assertTrue(i.bans(old[0]))
        paths = list(old)
        for _ in range(3):
            said = i.run(NEW)
            self.assertIn("cannot take these out again", said)
            self.assertEqual(i.secret(), [])
            self.assertTrue(i.listed())
            self.assertFalse(set(i.listed()) & set(paths))
            paths += i.listed()
            self.in_robots(i, paths)
            for path in paths:
                self.assertFalse(i.bans(path + "/"), path)
        self.assertTrue(i.bans("/.env"))                     # the others are what they were

    def test_without_volumes_and_without_robots(self):
        i = Installation(self, (), False)
        old = i.secret()
        for _ in range(2):
            said = i.run(NEW)
            self.assertEqual((i.secret(), i.listed(), i.text()), ([], [], OWN))
            self.assertNotIn("local/robots.txt", i.files())
            self.assertNotIn("cannot take", said)
            self.assertFalse(i.bans(old[0]))
        self.assertTrue(i.bans("/.env"))

    def test_with_one_volume_it_is_local_that_says(self):
        for kept in ("local", "fake"):
            with self.subTest(kept=kept):
                i = Installation(self, (kept,), True)
                old, files, text = i.secret(), i.files(), i.text()
                i.run(NEW)
                if kept == "local":
                    self.assertEqual(i.files()["local/secret-traps.conf"], files["local/secret-traps.conf"])
                    self.assertEqual(i.text(), text)
                else:
                    self.assertEqual(i.secret(), [])
                    self.in_robots(i, old + i.listed())
                self.assertEqual(i.bans(old[0]), kept == "local")

    def test_giving_them_up(self):
        """the steps of UPGRADING.md, in their order"""
        with open(os.path.join(ROOT, "UPGRADING.md")) as f:
            steps = re.search(r"To give them up, in this order:\n\n(.*?)\n\n", f.read(), re.S).group(1)
        self.assertRegex(steps, r"(?s)hidden-links.*delete `local/secret-traps.conf` and `local/hidden-links.html`.*"
                                r"nginx -t.*--robots")
        i = Installation(self, ("fake", "local"), True)
        old = i.secret()
        i.run(NEW)
        i.sh("cd %s/local; rm secret-traps.conf hidden-links.html; nginx -t 2>&1; nginx -s reload; sleep 1" % DIR)
        self.assertFalse(i.bans(old[0]))
        self.in_robots(i, old)                               # crawlers are still told: nothing was banned meanwhile
        i.run(NEW)
        listed, files, text = i.listed(), i.files(), i.text()
        self.assertTrue(listed)
        self.in_robots(i, listed)                            # the old ones are gone, known from the history
        self.assertFalse(i.bans(listed[0]))
        i.run(NEW)
        self.assertEqual((i.files(), i.text()), (files, text))

    def test_back_to_the_old_image_and_up_again(self):
        """an installation that began with the new one"""
        i = Installation(self, ("fake", "local"), True)
        i.sh("rm -r %s/local/* %s/local/.initialized; printf '%s' > %s" % (DIR, DIR, OWN.replace("\n", "\\n"), ROBOTS))
        i.run(NEW)
        listed, files = i.listed(), i.files()
        self.in_robots(i, listed)
        i.run(OLD)
        self.assertEqual(i.secret(), [])
        self.assertFalse(i.bans(listed[0]))
        self.assertTrue(i.bans("/.env"))
        i.run(NEW)
        self.assertEqual(i.listed(), listed)
        self.assertEqual(i.files()["fake/env.txt"], files["fake/env.txt"])
        self.in_robots(i, listed)

    def test_edited_by_hand(self):
        """traps taken out of the file are not put back, traps written otherwise
        are still seen"""
        i = Installation(self, ("fake", "local"), False)
        old, conf = i.secret(), DIR + "/local/secret-traps.conf"
        i.sh("sed -i 's/^mir4ge_trap/  mir4ge_trap/' " + conf)
        files = i.files()
        i.run(NEW)
        self.assertEqual(i.files(), files)
        self.assertTrue(i.bans(old[0]))
        i.robots = True
        for _ in range(2):
            i.run(NEW)
            self.assertEqual(i.listed(), [])                 # no second kind beside the first
            self.in_robots(i, old)                           # and crawlers are told of those that ban
            self.assertTrue(i.bans(old[0]))
        i.robots = False
        i.sh("sed -i 's/^ *mir4ge_trap/#mir4ge_trap/' " + conf)
        files = i.files()
        i.run(NEW)
        self.assertEqual(i.files(), files)
        self.assertFalse(i.bans(old[0]))
        i.robots = True                                      # the file is there, but has no trap
        i.run(NEW)
        self.assertTrue(i.listed())
        self.in_robots(i, i.listed())


if __name__ == "__main__":
    unittest.main(verbosity=2)
