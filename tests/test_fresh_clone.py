#!/usr/bin/env python3
"""What somebody gets who clones this repository now and types
"docker compose up -d": the examples of this commit with the image they name
themselves, the published one.

    python3 tests/test_fresh_clone.py [compose wordpress ...]

"make examples" cannot see this, it names the image it has just built.  Here
nothing names one, so this fails when an example needs an image that is not
published yet.  main must never be in that state: the image comes first.

Needs Docker with Compose, git, and the network.  It clones the last commit, not
your changes.  An image you have already is used as it is, as "up" does.
"""

import concurrent.futures
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVICE = {"nginx-proxy-manager": "mir4ge"}         # the others call it nginx


def run(*args, cwd=None, env=None):
    p = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return str(s.getsockname()[1])


def answer(url):
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            return r.status
    except urllib.error.HTTPError as e:
        e.close()
        return e.code
    except OSError as e:
        return e


def check(examples, name):
    """None, or what went wrong"""
    where = os.path.join(examples, name)
    service = SERVICE.get(name, "nginx")
    env = {k: v for k, v in os.environ.items() if not k.startswith("MIR4GE_")}
    env.update(COMPOSE_PROJECT_NAME="mir4ge-clone-%s-%s" % (name, uuid.uuid4().hex[:12]),
               PORT=free_port(), TLS_PORT=free_port(), ADMIN_PORT=free_port())

    def compose(*args):
        return run("docker", "compose", *args, cwd=where, env=env)

    try:
        code, out = compose("up", "-d")
        if code:
            return out
        image = re.findall(r"^\S*mir4ge\S*$", compose("config", "--images")[1], re.M)
        print("%s: %s" % (name, ", ".join(sorted(set(image)))), flush=True)
        end = time.time() + 150
        while True:
            # the site answers, and mir4ge has seen a request for one of its traps
            compose("exec", "-T", service, "curl", "-s", "-m", "5", "-o", "/dev/null",
                    "-H", "Host: cloud.example.com", "http://127.0.0.1/.env")
            log = compose("logs", "--no-log-prefix", service)[1]
            if "[emerg]" in log:
                return log[-1500:]
            status = answer("http://127.0.0.1:%s/" % env["PORT"])
            if status == 200 and re.search(r'mir4ge: trap .* rule="/\.env"', log):
                break
            if time.time() > end:
                return "the site answers %s\n%s" % (status, compose("logs", "--tail", "15")[1])
            time.sleep(1)
        code, out = compose("exec", "-T", service, "nginx", "-t")
        return out if code else None
    finally:
        compose("down", "-v", "--remove-orphans")


def main():
    with tempfile.TemporaryDirectory(prefix="mir4ge-clone-") as tmp:
        clone = os.path.join(tmp, "mir4ge-nginx")
        code, out = run("git", "clone", "-q", "--no-local", ROOT, clone)
        if code:
            sys.exit(out)
        examples = os.path.join(clone, "examples")
        names = sys.argv[1:] or sorted(n for n in os.listdir(examples)
                                       if os.path.exists(os.path.join(examples, n, "compose.yaml")))
        with concurrent.futures.ThreadPoolExecutor() as pool:
            results = list(pool.map(lambda n: check(examples, n), names))
    for name, wrong in zip(names, results):
        print("%s: %s" % (name, "FAILED\n" + wrong if wrong else "ok"))
    sys.exit(any(results) or not names)


if __name__ == "__main__":
    main()
