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
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid

import test_examples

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

    @staticmethod
    def back():
        """"Back to 0.1.10": the blocks of commands, in their order"""
        with open(os.path.join(ROOT, "UPGRADING.md")) as f:
            text = f.read()
        part = re.search(r"(?ms)^### Back to 0\.1\.10\n(.*?)^## ", text)[1]
        blocks = [re.sub(r"(?m)^   ", "", b) if b.startswith("   ") else b
                  for b in re.findall(r"(?ms)^ *```sh\n(.*?)^ *```$", part)]
        place = re.search(r"(?ms)^## Put a new module in place\n(.*?)^## ", text)[1]
        return blocks, re.findall(r"(?ms)^```sh\n(.*?)^```$", place)[1]

    def test_back_with_a_module_of_your_own(self):
        """all modes, and zones of one's own as the README makes them: they stay
        what they are, and each site keeps its bans to itself"""
        (words, look, attempt, *_), place = self.back()
        with open(os.path.join(ROOT, "README.md")) as f:
            readme = f.read()
        copy = re.search(r"(?m)^cd /etc/nginx/mir4ge && sed .*own\.conf$", readme)[0]
        mode = re.search(r"(?ms)^mir4ge zone=customer1;\n.*?(?=^```)", readme)[0]
        zone = re.search(r"(?m)^mir4ge_zone zone=customer1:.*;$", readme)[0]
        self.assertIn("repeat=", zone)
        module = "/usr/lib/nginx/modules/ngx_http_mir4ge_module.so"
        i = Installation(self, ("fake", "local"), False)
        with tempfile.TemporaryDirectory() as tmp:
            docker("cp", "%s:%s" % (i.name, module), tmp + "/old")
            i.run(NEW)
            docker("cp", tmp + "/old", i.name + ":/root/mir4ge_module.old")
        i.sh(copy + "; echo 'mir4ge_trap /mine/;' >> own.conf; echo 'mir4ge_trap /shop-old/;' >> ruleset.conf;"
             " printf '#!/bin/sh\\n' > /usr/local/bin/systemctl; chmod +x /usr/local/bin/systemctl")
        conf = ["load_module modules/ngx_http_mir4ge_module.so;", "pcre_jit on; events {}", "error_log stderr warn;",
                "http {", "root /usr/share/nginx/html;", "include mir4ge/modes.conf;",
                zone.replace("customer1", "own"), zone,
                "server { listen 80; include mir4ge/detect.conf; }",
                "server { listen 81; include mir4ge/block.conf; }",
                "server { listen 82; include mir4ge/own.conf; }",
                "server { listen 83; include mir4ge/block-docker.conf; }",
                "server { listen 84; " + mode.replace("\n", " "),
                'mir4ge_sig "evil-one" name=mine refuse;', "}", "}"]

        def write():
            docker("exec", "-i", i.name, "sh", "-c", "cat > /etc/nginx/nginx.conf", stdin="\n".join(conf) + "\n")
        write()
        i.sh("nginx -t 2>&1; nginx -s reload; sleep 1")
        # the old module does not take it, and nginx goes on
        i.sh("echo mine > /etc/nginx/nginx.conf.try")            # a file of the owner's
        there = i.sh("ls -l /etc/nginx")
        said = i.sh("{ " + attempt.strip() + "; } 2>&1 || echo code=$?")
        self.assertIn("load_module /root/mir4ge_module.old;", said)
        self.assertIn('invalid parameter "repeat=1"', said)
        self.assertRegex(said, r"code=[1-9]")                    # it says so, not only in words
        self.assertEqual((i.sh("ls -l /etc/nginx"), i.sh("cat /etc/nginx/nginx.conf.try")), (there, "mine\n"))
        self.assertEqual(i.ask("/", 99), 200)
        i.sh(words)
        self.assertRegex(docker("exec", i.name, "sh", "-c", words + "echo again", check=False), "File exists")
        found = i.sh("{ " + look.strip() + "; } 2>/dev/null")
        self.assertEqual([l.split(":")[0] for l in found.splitlines()], ["/etc/nginx/nginx.conf"] * 3, found)
        for line in range(len(conf)):
            conf[line] = conf[line].replace(" repeat=1", "").replace(" refuse", "")
        write()
        self.assertEqual(i.sh("{ " + look.strip() + "; } 2>/dev/null"), "")
        self.assertIn("successful", i.sh("{ " + attempt.strip() + "; } 2>&1"))
        self.assertEqual(i.sh("ls /etc/nginx/nginx.conf.try*; cat /etc/nginx/nginx.conf.try"),
                         "/etc/nginx/nginx.conf.try\nmine\n")
        self.assertIn("BACK", i.sh("{ " + place.strip() + "; } 2>&1"))
        docker("restart", i.name)                                # what systemctl would do
        i.ready()
        self.assertEqual(i.sh("cmp %s /root/mir4ge_module.old && echo same" % module).strip(), "same")

        def codes(port, client, *paths):
            return [i.ask(":%d%s" % (port, path), client) for path in paths]
        trap, sites = "/.git/x", (80, 81, 82, 83, 84)
        for n, port in enumerate(sites):
            with self.subTest(port=port):
                client = 100 + n
                self.assertEqual(codes(port, client, "/", trap, "/"), [200, 404, 200])       # one hit is no ban
                self.assertEqual(codes(port, client, trap, "/"), [404, 200 if port == 80 else 403])
                shut = {80: set(), 81: {81, 83}, 82: {82}, 83: {81, 83}, 84: {84}}[port]
                self.assertEqual({p for p in sites if codes(p, client, "/") == [403]}, shut)
        for path in ("/mine/", "/shop-old/"):                    # what the owner added is still there
            self.assertEqual(codes(82, 120, path), [404])
        self.assertEqual(codes(82, 120, "/"), [403])
        # everybody has Docker's address: block-docker lets it in, block does not
        shared = i.sh("a=$(hostname -i | cut -d' ' -f1); for p in 83 83 83 81 81 81; do"
                      " curl -s -o /dev/null http://$a:$p%s; curl -s -o /dev/null -w '%%{http_code} ' http://$a:$p/; done" % trap)
        self.assertEqual(shared.split(), ["200", "200", "200", "200", "403", "403"])

    def back_with_compose(self, name, entry):
        """Two files of the owner's have a word 0.1.10 does not know, and only
        compose.override.yaml says that one of them is there"""
        blocks, _ = self.back()
        make, up = blocks[3:]
        tag = "mir4ge-test-back:" + uuid.uuid4().hex[:12]
        self.addCleanup(docker, "rmi", tag, check=False)
        self.assertIn("mir4ge:back", up)
        s = test_examples.Site(name, entry, {"MIR4GE_IMAGE": NEW})
        self.addCleanup(s.close)

        def run(commands):
            p = subprocess.run(["sh", "-c", commands.replace("mir4ge:back", tag)], cwd=s.dir, env=s.env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            return p.returncode, p.stdout
        own, other = os.path.join(s.dir, "conf.d", "own.conf"), os.path.join(s.dir, "other.conf")
        texts = {own: "mir4ge_zone zone=own:1m threshold=20 ban=5m window=10m repeat=1;\n"
                      "server { listen 81; root /usr/share/nginx/html; mir4ge zone=own; include mir4ge/ruleset.conf; }\n",
                 other: 'server { listen 82; mir4ge zone=own; mir4ge_sig "evil-one" name=mine refuse; }\n',
                 os.path.join(s.dir, "compose.override.yaml"):
                     'services: {nginx: {volumes: ["./other.conf:/etc/nginx/other/other.conf:ro"]}}\n'}
        for path, text in texts.items():
            with open(path, "w") as f:
                f.write(text)
        with open(os.path.join(s.dir, "nginx.conf"), "r+") as f:
            text = f.read()
            self.assertEqual(text.count("    include conf.d/*.conf;"), 1)
            f.seek(0)
            f.write(text.replace("    include conf.d/*.conf;", "    include conf.d/*.conf; include other/*.conf;"))
        s.start()
        decoy, running = s.get(40, "/.env"), s.compose("ps", "-q")
        address = "{{range .NetworkSettings.Networks}}{{.IPAMConfig}}{{end}}"
        fixed = docker("inspect", "-f", address, s.compose("ps", "-q", "nginx").strip())

        state = "cd %s && ls -lR fake local && cat fake/* local/*" % DIR
        before = s.compose("exec", "-T", "nginx", "sh", "-c", state)
        attempt = re.search(r"(?ms)^C=.*", make)[0]
        code, said = run(make)
        for path, word, line in (own, " repeat=1", "conf.d/own.conf:1"), (other, " refuse", "other/other.conf:1"):
            self.assertNotEqual(code, 0, said)
            self.assertRegex(said, r'invalid parameter "%s" in /etc/nginx/%s' % (word.strip(), re.escape(line)))
            with open(path + ".new", "w") as f:                  # as many editors do: a new file in its place
                f.write(texts[path].replace(word, ""))
            os.replace(path + ".new", path)
            code, said = run(attempt)
        self.assertEqual(code, 0, said)
        self.assertIn("successful", said)
        self.assertEqual(s.compose("ps", "-q"), running)         # what runs was not touched, nor what it keeps
        self.assertEqual(s.compose("exec", "-T", "nginx", "sh", "-c", state), before)
        self.assertEqual(s.get(40, "/")[0], 200)
        code, said = run(make)                                   # a second time: the first one's image is there
        self.assertNotEqual(code, 0)
        self.assertNotIn("successful", said)

        self.assertEqual(run(up)[0], 0)
        s.ready()
        self.assertIn(tag, s.compose("ps", "--format", "{{.Image}}"))
        self.assertEqual(docker("inspect", "-f", address, s.compose("ps", "-q", "nginx").strip()), fixed)
        self.assertEqual(s.get(40, "/.env"), decoy)              # the decoys of this installation
        for _ in range(4):
            s.get(41, "/.git/config")
        self.assertEqual(s.get(41, "/")[0], 200)                 # still detect
        s.env["MIR4GE_IMAGE"] = tag
        s.block("block")
        for _ in range(2):
            s.get(42, "/.git/config")
        self.assertEqual(s.get(42, "/")[0], 403)

    def test_back_with_compose_stops_at_the_first_error(self):
        """An image of the same name may be there from last time: it is not looked
        at when the new one was not made"""
        make = self.back()[0][3]
        steps = ["mkdir"] + ["cat .*/%s.conf" % f for f in ("modes", "detect", "block", "block-docker",
                                                            "allow-private", "ruleset")] + ["sed", "docker build", "docker compose ps"]
        fake = """#!/bin/sh
echo "$(basename "$0") $*" >> "$CALLS"
if echo "$(basename "$0") $*" | grep -qE "$FAIL"; then echo "no: $FAIL" >&2; exit 1; fi
case "$(basename "$0") $*" in mkdir*|sed*) exec "$REAL/$(basename "$0")" "$@" ;; "docker build"*) cat > /dev/null ;; *) echo x ;; esac
"""
        for shell in ("sh", "bash"):
            for n, fail in enumerate(steps + ["nothing at all"]):
                with self.subTest(shell=shell, fail=fail), tempfile.TemporaryDirectory() as tmp:
                    os.mkdir(tmp + "/bin")
                    os.mkdir(tmp + "/real")
                    os.mkdir(tmp + "/site")
                    for name in ("docker", "mkdir", "sed"):
                        with open(tmp + "/bin/" + name, "w") as f:
                            f.write(fake)
                        os.chmod(tmp + "/bin/" + name, 0o755)
                        if name != "docker":
                            os.symlink(shutil.which(name), tmp + "/real/" + name)
                    p = subprocess.run([shell, "-c", make], cwd=tmp + "/site", capture_output=True, text=True,
                                       env=dict(os.environ, PATH=tmp + "/bin:" + os.environ["PATH"], CALLS=tmp + "/calls",
                                                REAL=tmp + "/real", FAIL=fail))
                    with open(tmp + "/calls") as f:
                        calls = f.read().splitlines()
                    if n == len(steps):
                        self.assertEqual((p.returncode, len(calls)), (0, len(steps) + 1), calls)
                        self.assertRegex(calls[-1], "^docker run ")
                    else:
                        self.assertNotEqual(p.returncode, 0)
                        self.assertEqual(len(calls), n + 1, calls)       # nothing after the one that failed
                        self.assertRegex(calls[-1], fail)

    def test_back_with_compose(self):
        self.back_with_compose("compose", "nginx")

    def test_back_behind_a_proxy(self):
        """nginx has an address of its own there, and no second one can have it"""
        self.back_with_compose("behind-proxy", "front")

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
