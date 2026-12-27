#!/usr/bin/env python3
"""Acceptance tests of the P2 exporter prototype (stdlib unittest)."""
import io
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mir4ge_exporter as ex  # noqa: E402

ROOT = hasattr(os, "geteuid") and os.geteuid() == 0


def line(**kw):
    rec = {"time": "2026-12-21T12:00:00+00:00", "ip": "192.0.2.1", "status": 404,
           "mir4ge": "pass", "score": "0", "ban": "none", "canary": "-", "upstream": 0}
    rec.update(kw)
    return json.dumps(rec) + "\n"


def uniq(i, **kw):
    """Lines that differ from their first bytes on, as real logs do."""
    return line(time=f"2026-12-21T12:{i // 60 % 60:02d}:{i % 60:02d}+00:00", n=i, **kw)


def parse_metrics(text):
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^(\w+)(?:\{(.*)\})? (\d+)$", ln)
        if m:
            out[(m.group(1), m.group(2) or "")] = int(m.group(3))
    return out


def run(args):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = ex.main(args + ["--once"])
    return code, parse_metrics(buf.getvalue()), buf.getvalue()


def metrics(args):
    return run(args)[1]


def get(m, name, **labels):
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    return m.get((name, want), 0)


def cget(c, name, **labels):
    return c.c.get((name, tuple(sorted(labels.items()))), 0)


class Both:
    """Live values and counts, for tests that look inside."""

    def __init__(self):
        self.live, self.ledger = ex.Counters(), ex.Ledger(False)

    @property
    def c(self):
        return {**self.live.copy(), **self.ledger.visible()}

    def source(self, kind, site, path, *a, **kw):
        return ex.Source(kind, site, path, self.live, self.ledger, *a, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


ERR_LINE = ('2026/12/21 12:00:00 [warn] 1#1: *5 mir4ge: notfound key=192.0.2.1 '
            'score=10/10 banned=yes rule="50/10s" uri="/x" ua="-"\n')


class Exporter(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.log = os.path.join(self.d, "mir4ge.json")
        self.state = os.path.join(self.d, "state.json")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def write(self, text, mode="a", path=None):
        with open(path or self.log, mode) as f:
            f.write(text)

    def test_one_new_ban_and_100_refusals(self):
        self.write(line(mirage="x", mir4ge="trap", score="5", ban="none"))
        self.write(line(mir4ge="trap", score="10", ban="new"))
        for _ in range(100):
            self.write(line(mir4ge="ban", ban="active", status=444))
        m = metrics(["--log", f"site1={self.log}"])
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="site1",
                             mode="enforce", source="access_log"), 1)
        self.assertEqual(get(m, "mir4ge_refusals_total", site="site1", outcome="444"), 100)
        self.assertEqual(get(m, "mir4ge_events_total", site="site1", mode="enforce", event="trap"), 2)
        self.assertEqual(get(m, "mir4ge_events_total", site="site1", mode="enforce", event="ban"), 100)

    def test_notfound_bans_come_from_the_error_log_only(self):
        err = os.path.join(self.d, "error.log")
        with open(err, "w") as f:
            f.write(ERR_LINE)
            f.write('2026/12/21 12:00:00 [warn] 1#1: *6 mir4ge: notfound key=192.0.2.2 score=5/10 banned=no rule="50/10s" uri="/y" ua="-"\n')
            f.write('2026/12/21 12:00:00 [warn] 1#1: *7 mir4ge: trap key=192.0.2.3 score=10/10 banned=yes rule="/.env" uri="/.env" ua="-"\n')
            f.write('2026/12/21 12:00:00 [warn] 1#1: *8 mir4ge: notfound key=192.0.2.4 score=10/10 banned=yes dry_run=on rule="x" uri="/z" ua="mir4ge: notfound key=1 score=1/1 banned=yes"\n')
        self.write(line(mir4ge="trap", ban="new"))
        m = metrics(["--log", f"s={self.log}", "--errorlog", f"s={err}"])
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="s", mode="enforce", source="error_log"), 1)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="s", mode="dry", source="error_log"), 1)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="s", mode="enforce", source="access_log"), 1)

    def test_partial_line_waits_for_its_end(self):
        full = line(mir4ge="trap")
        self.write(full[:20])
        m1 = metrics(["--log", f"s={self.log}", "--state", self.state])
        self.write(full[20:])
        m2 = metrics(["--log", f"s={self.log}", "--state", self.state])
        self.assertEqual(get(m1, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 0)
        self.assertEqual(get(m2, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)
        self.assertEqual(get(m2, "mir4ge_exporter_parse_errors_total", site="s"), 0)

    def test_garbage_and_overlong_lines_are_counted_not_fatal(self):
        self.write("not json\n[1,2]\n\x00\xff\n")
        self.write('{"mir4ge":"trap","pad":"' + "A" * 40000 + '"}\n')
        self.write(line(mir4ge="trap"))
        m = metrics(["--log", f"s={self.log}", "--max-line", "16384"])
        self.assertEqual(get(m, "mir4ge_exporter_parse_errors_total", site="s"), 3)
        self.assertEqual(get(m, "mir4ge_exporter_overlong_lines_total", site="s"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)

    def test_same_file_twice_is_refused(self):
        self.write(line())
        with self.assertRaises(SystemExit):
            metrics(["--log", f"a={self.log}", "--log", f"b={self.log}"])
        with self.assertRaises(SystemExit):
            metrics(["--log", f"a={self.log}", "--errorlog", f"a={self.log}"])

    def test_http_serves_only_get_metrics_and_names_no_versions(self):
        self.write(line(mir4ge="trap"))
        port = free_port()
        p = subprocess.Popen([sys.executable, "-I", ex.__file__, "--log", f"s={self.log}",
                              "--listen", f"127.0.0.1:{port}", "--interval", "0.2"])
        try:
            body, server = None, None
            for _ in range(50):
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=2) as r:
                        body, server = r.read().decode(), r.headers.get("Server")
                    if "event=\"trap\"" in body:
                        break
                except OSError:
                    pass
                time.sleep(0.1)
            self.assertIn('mir4ge_events_total{event="trap",mode="enforce",site="s"} 1', body)
            self.assertEqual(server.strip(), "mir4ge-exporter")
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2)
            e.exception.close()
            self.assertEqual(e.exception.code, 404)
            req = urllib.request.Request(f"http://127.0.0.1:{port}/metrics", data=b"x", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as e:
                urllib.request.urlopen(req, timeout=2)
            e.exception.close()
            self.assertEqual(e.exception.code, 501)
        finally:
            p.terminate()
            self.assertEqual(p.wait(timeout=10), 0)


class Sources(unittest.TestCase):
    """What the operator is told about each file, and when."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.acc = os.path.join(self.d, "mir4ge.json")
        self.err = os.path.join(self.d, "error.log")
        self.state = os.path.join(self.d, "state.json")
        with open(self.acc, "w") as f:
            f.write(line(mir4ge="trap"))

    def tearDown(self):
        for root, dirs, files in os.walk(self.d):
            for n in dirs + files:
                try:
                    os.chmod(os.path.join(root, n), 0o700)
                except OSError:
                    pass
        shutil.rmtree(self.d, ignore_errors=True)

    def source(self, path=None, saved=None, rotate_wait=0.2, kind="error", max_line=262144):
        c, got = Both(), []
        s = c.source(kind, "s", path or self.err, saved, 0, max_line, rotate_wait=rotate_wait)
        self.addCleanup(s.close)
        return s, c, got

    def write(self, path, text, mode="a"):
        with open(path, mode) as f:
            f.write(text)

    def flags(self, m, kind="error"):
        return (get(m, "mir4ge_exporter_source_up", site="s", kind=kind),
                get(m, "mir4ge_exporter_source_complete", site="s", kind=kind))

    # -- the declaration is not the measurement ------------------------------
    def test_a_missing_error_log_is_not_complete(self):
        code, m, _ = run(["--log", f"s={self.acc}", "--errorlog", f"s={self.d}/missing",
                          "--errorlog-level", "s=warn"])
        self.assertEqual(get(m, "mir4ge_notfound_ban_starts_complete", site="s"), 0)
        self.assertEqual(get(m, "mir4ge_exporter_errorlog_declared_info", site="s", level="warn"), 1)
        self.assertEqual(self.flags(m), (0, 0))
        self.assertGreaterEqual(get(m, "mir4ge_exporter_source_errors_total", site="s",
                                    kind="error", reason="missing"), 1)
        self.assertEqual(self.flags(m, "access"), (1, 1))
        self.assertEqual(code, 1)

    def test_completeness_needs_both_the_level_and_a_readable_file(self):
        self.write(self.err, ERR_LINE + "2026/12/21 12:00:01 [error] 1#1: open() failed\n")
        flag = lambda args: get(metrics(["--log", f"s={self.acc}"] + args),
                                "mir4ge_notfound_ban_starts_complete", site="s")
        self.assertEqual(flag([]), 0)
        self.assertEqual(flag(["--errorlog-level", "s=warn"]), 0)
        self.assertEqual(flag(["--errorlog", f"s={self.err}"]), 0)
        self.assertEqual(flag(["--errorlog", f"s={self.err}", "--errorlog-level", "s=error"]), 0)
        self.assertEqual(flag(["--errorlog", f"s={self.err}", "--errorlog-level", "s=warn"]), 1)
        m = metrics(["--log", f"s={self.acc}", "--errorlog", f"s={self.err}", "--errorlog-level", "s=notice"])
        self.assertEqual(get(m, "mir4ge_exporter_errorlog_lines_total", site="s", level="warn"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_errorlog_lines_total", site="s", level="error"), 1)

    @unittest.skipIf(ROOT, "root reads any file")
    def test_unreadable_error_log_is_not_complete(self):
        self.write(self.err, ERR_LINE)
        os.chmod(self.err, 0)
        code, m, _ = run(["--log", f"s={self.acc}", "--errorlog", f"s={self.err}",
                          "--errorlog-level", "s=warn"])
        self.assertEqual(get(m, "mir4ge_notfound_ban_starts_complete", site="s"), 0)
        self.assertEqual(self.flags(m), (0, 0))
        self.assertGreaterEqual(get(m, "mir4ge_exporter_source_errors_total", site="s",
                                    kind="error", reason="permission"), 1)
        self.assertEqual(code, 1)

    # -- appearing, access, rotation, truncation ------------------------------
    def test_a_file_appearing_later_is_read_from_its_start(self):
        s, c, got = self.source()
        s.poll(got.append)
        self.assertEqual((s.up, s.complete()), (False, False))
        self.write(self.err, uniq(1) + uniq(2) + uniq(3))
        s.poll(got.append)
        self.assertEqual(len(got), 3)
        self.assertEqual((s.up, s.complete(), s.gaps), (True, True, 0))

    @unittest.skipIf(ROOT, "root reads any file")
    def test_access_regained_on_the_same_file_loses_nothing(self):
        self.write(self.err, uniq(1) + uniq(2))
        os.chmod(self.err, 0)
        s, c, got = self.source()
        s.poll(got.append)
        self.assertFalse(s.up)
        self.assertEqual(cget(c, "mir4ge_exporter_source_errors_total", site="s", kind="error",
                              reason="permission"), 1)
        os.chmod(self.err, 0o644)
        self.write(self.err, uniq(3))
        s.poll(got.append)
        self.assertEqual(len(got), 3)
        self.assertEqual((s.up, s.complete(), s.gaps), (True, True, 0))

    @unittest.skipIf(ROOT, "root reads any file")
    def test_an_unreadable_file_replaced_by_another_is_a_gap(self):
        self.write(self.err, uniq(1))
        os.chmod(self.err, 0)
        s, c, got = self.source()
        s.poll(got.append)
        self.write(self.err + ".new", uniq(2))     # exists before the old one goes:
        os.replace(self.err + ".new", self.err)    # it cannot reuse its inode number
        s.poll(got.append)
        self.assertEqual(len(got), 1)              # only the new file's line
        self.assertEqual(cget(c, "mir4ge_exporter_source_gaps_total", site="s", kind="error",
                              reason="replaced_while_unreadable"), 1)
        self.assertEqual((s.up, s.complete()), (True, False))

    @unittest.skipIf(ROOT, "root reads any file")
    def test_a_rotated_in_file_that_cannot_be_read_is_down_and_the_old_one_still_read(self):
        self.write(self.err, uniq(1))
        s, c, got = self.source(rotate_wait=5)
        s.poll(got.append)
        os.rename(self.err, self.err + ".1")
        self.write(self.err, "")
        os.chmod(self.err, 0)
        self.write(self.err + ".1", uniq(2))       # nginx has not reopened yet
        s.poll(got.append)
        self.assertEqual(len(got), 2)
        self.assertFalse(s.up)
        os.chmod(self.err, 0o644)
        self.write(self.err, uniq(3))
        s.poll(got.append)
        self.assertEqual(len(got), 3)
        self.assertEqual((s.up, s.gaps), (True, 0))

    def test_rotation_keeps_reading_the_old_file_until_it_is_quiet(self):
        self.write(self.err, uniq(1))
        s, c, got = self.source(rotate_wait=0.3)
        s.poll(got.append)
        os.rename(self.err, self.err + ".1")
        self.write(self.err, "")
        s.poll(got.append)
        self.assertEqual(len(s.retired), 1)
        for i in range(2, 6):                      # nginx still writes the old file
            self.write(self.err + ".1", uniq(i))
            time.sleep(0.1)
            s.poll(got.append)
        self.assertEqual(len(s.retired), 1)
        self.write(self.err, uniq(6))              # it reopened
        time.sleep(0.4)
        s.poll(got.append)
        self.assertEqual(len(got), 6)
        self.assertEqual(len(s.retired), 0)
        self.assertEqual(cget(c, "mir4ge_exporter_source_rotations_total", site="s", kind="error"), 1)
        self.assertEqual(cget(c, "mir4ge_exporter_source_retired_files", site="s", kind="error"), 0)
        self.assertEqual((s.complete(), s.gaps), (True, 0))

    def test_a_removed_file_nginx_still_writes_is_read(self):
        self.write(self.err, uniq(1))
        s, c, got = self.source()
        s.poll(got.append)
        with open(self.err, "a") as nginx:
            os.unlink(self.err)
            nginx.write(uniq(2))
            nginx.flush()
            s.poll(got.append)
        self.assertEqual(len(got), 2)
        self.assertTrue(s.up)
        self.write(self.err, uniq(3))
        s.poll(got.append)
        self.assertEqual(len(got), 3)
        self.assertEqual(s.gaps, 0)

    def test_truncation_is_a_gap_and_reading_starts_over(self):
        self.write(self.err, uniq(1) + uniq(2) + uniq(3))
        s, c, got = self.source()
        s.poll(got.append)
        with open(self.err, "r+") as f:
            f.truncate(0)
        s.poll(got.append)
        self.write(self.err, uniq(4))
        s.poll(got.append)
        self.assertEqual(len(got), 4)
        self.assertEqual(cget(c, "mir4ge_exporter_source_gaps_total", site="s", kind="error",
                              reason="truncated"), 1)
        self.assertEqual((s.up, s.complete()), (True, False))

    def test_truncation_and_regrowth_between_two_polls_is_noticed(self):
        self.write(self.err, uniq(1) + uniq(2))
        s, c, got = self.source()
        s.poll(got.append)
        with open(self.err, "r+") as f:            # same inode, longer new content
            f.truncate(0)
            f.write("".join(uniq(100 + i) for i in range(5)))
        s.poll(got.append)
        self.assertEqual(len(got), 7)
        self.assertTrue(all(json.loads(g)["n"] in (1, 2, 100, 101, 102, 103, 104) for g in got))
        self.assertEqual(cget(c, "mir4ge_exporter_source_gaps_total", site="s", kind="error",
                              reason="truncated"), 1)

    COMMON = "constant\n" * 800                      # 7200 bytes: the same beginning

    def test_a_truncation_behind_the_same_beginning_is_noticed(self):
        self.write(self.err, self.COMMON + uniq(1) + uniq(2))
        s, c, got = self.source()
        s.poll(got.append)
        self.write(self.err, self.COMMON + uniq(3) * 5, mode="w")
        s.poll(got.append)
        self.assertEqual((len(got), s.gaps, s.complete()), (802 + 805, 1, False))

    def test_a_truncation_that_repeats_all_that_was_read_goes_unseen(self):
        # a limit README states, not a wish: nothing in the file tells
        self.write(self.err, uniq(1) * 4)
        s, c, got = self.source()
        s.poll(got.append)
        self.write(self.err, uniq(1) * 4 + uniq(3) * 2, mode="w")
        s.poll(got.append)
        self.assertEqual((len(got), s.gaps, s.complete()), (6, 0, True))

    def test_a_truncation_that_changes_only_the_middle_goes_unseen(self):
        # the same limit: both pieces are the same, what lies between is not
        ends = "a" * 299 + "\n", "b" * 299 + "\n"
        self.write(self.err, ends[0] + uniq(1) + ends[1])
        s, c, got = self.source()
        s.poll(got.append)
        self.write(self.err, ends[0] + uniq(2) + ends[1] + uniq(3), mode="w")
        s.poll(got.append)
        self.assertEqual((len(got), s.gaps, s.complete()), (4, 0, True))

    def test_appending_is_never_taken_for_truncation(self):
        rng = random.Random(3)
        s, c, got = self.source(max_line=1024)
        for i in range(3000):                      # whole, partial, empty and overlong lines
            self.write(self.err, rng.choice((uniq(i), "x" * rng.randrange(3000), "\n", "y" * rng.randrange(40))))
            s.poll(got.append)
        self.assertEqual((s.gaps, s.up), (0, True))

    # -- restarts ------------------------------------------------------------
    def restarts(self, between):
        for i in range(3):
            self.write(self.acc, uniq(i, mir4ge="trap"))
        run(["--log", f"s={self.acc}", "--state", self.state])
        between()
        return run(["--log", f"s={self.acc}", "--state", self.state])

    def test_restart_resumes_where_it_stopped(self):
        code, m, _ = self.restarts(lambda: self.write(self.acc, uniq(50, mir4ge="trap") + uniq(51, mir4ge="trap")))
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 4 + 2)
        self.assertEqual(self.flags(m, "access"), (1, 1))
        self.assertEqual(code, 0)

    def test_restart_after_a_rotation_while_stopped_is_a_gap(self):
        def rotate():
            os.rename(self.acc, self.acc + ".1")
            self.write(self.acc, uniq(60, mir4ge="trap") + uniq(61, mir4ge="trap"))
        code, m, _ = self.restarts(rotate)
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 4 + 2)
        self.assertEqual(get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                             reason="rotated_while_stopped"), 1)
        self.assertEqual(self.flags(m, "access"), (1, 0))

    def test_restart_after_a_rewrite_in_place_is_a_gap(self):
        def rewrite():
            with open(self.acc, "r+") as f:
                f.truncate(0)
                f.write("".join(uniq(200 + i, mir4ge="trap") for i in range(6)))
        code, m, _ = self.restarts(rewrite)
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 4 + 6)
        self.assertEqual(get(m, "mir4ge_exporter_parse_errors_total", site="s"), 0)
        self.assertEqual(get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                             reason="changed_while_stopped"), 1)

    def test_a_corrupt_state_file_starts_over_and_says_so(self):
        self.write(self.state, '{"version": 3, "data": ')
        code, m, _ = run(["--log", f"s={self.acc}", "--state", self.state])
        self.assertEqual(get(m, "mir4ge_exporter_state_errors_total", op="load"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                             reason="state_lost"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)
        self.assertEqual(code, 0)
        self.assertTrue(os.path.exists(self.state + ".bad"))
        with open(self.state) as f:                 # and it is repaired
            self.assertEqual(json.load(f)["version"], ex.STATE_VERSION)

    def test_counts_that_cannot_be_saved_are_not_shown(self):
        code, m, _ = run(["--log", f"s={self.acc}", "--state", f"{self.d}/no/such/dir/state.json"])
        self.assertGreaterEqual(get(m, "mir4ge_exporter_state_errors_total", op="save"), 1)
        self.assertFalse([k for k in m if k[0] == "mir4ge_events_total"])   # absent, not zero
        self.assertEqual(self.flags(m, "access")[0], 1)                     # health still is
        self.assertEqual(code, 1)

    def test_the_position_of_a_missing_file_survives_a_restart(self):
        run(["--log", f"s={self.acc}", "--state", self.state])
        os.rename(self.acc, self.acc + ".away")
        code, m, _ = run(["--log", f"s={self.acc}", "--state", self.state])
        self.assertEqual(code, 1)
        os.rename(self.acc + ".away", self.acc)
        self.write(self.acc, uniq(9, mir4ge="trap"))
        code, m, _ = run(["--log", f"s={self.acc}", "--state", self.state])
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 2)
        self.assertEqual(self.flags(m, "access"), (1, 1))

    # -- one file never stops the others ----------------------------------------
    def test_fifos_are_refused_without_blocking(self):
        fifo = os.path.join(self.d, "fifo")
        os.mkfifo(fifo)
        p = subprocess.run([sys.executable, "-I", ex.__file__, "--once", "--log", f"s={self.acc}",
                            "--errorlog", f"s={fifo}"], capture_output=True, text=True, timeout=20)
        m = parse_metrics(p.stdout)
        self.assertEqual(p.returncode, 1)
        self.assertGreaterEqual(get(m, "mir4ge_exporter_source_errors_total", site="s", kind="error",
                                    reason="not_regular"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)

    def test_a_hung_file_does_not_stop_the_others(self):
        c, release, stop = Both(), threading.Event(), threading.Event()
        hung = c.source("access", "hung", self.err)
        hung._poll = lambda handle: release.wait(30)
        ok = c.source("access", "ok", self.acc)
        handle_of = {hung: lambda l: None,
                     ok: lambda l: ex.parse_access("ok", l, ex.DEFAULT_FIELDS, ok.count)}
        threads = ex.follow([hung, ok], handle_of, {}, c.live, stop, 0.05)
        try:
            for i in range(5):
                self.write(self.acc, uniq(i, mir4ge="trap"))
            deadline = time.time() + 10
            while time.time() < deadline and cget(c, "mir4ge_events_total", site="ok",
                                                   mode="enforce", event="trap") < 6:
                time.sleep(0.05)
            self.assertEqual(cget(c, "mir4ge_events_total", site="ok", mode="enforce", event="trap"), 6)
            self.assertTrue(threads[0].is_alive())
        finally:
            stop.set()
            release.set()
            for th in threads:
                th.join(timeout=5)
            hung.close()
            ok.close()

    def test_a_file_that_hangs_after_it_was_read_is_down(self):
        self.write(self.err, ERR_LINE)
        s, c, got = self.source()
        s.poll(got.append)
        ex.publish_notfound([s], {"s": "warn"}, c.live)
        self.assertEqual(cget(c, "mir4ge_notfound_ban_starts_complete", site="s"), 1)
        s.last_round -= ex.STALL + 1               # its thread has not come back
        s.publish()
        ex.publish_notfound([s], {"s": "warn"}, c.live)
        self.assertEqual(cget(c, "mir4ge_exporter_source_up", site="s", kind="error"), 0)
        self.assertEqual(cget(c, "mir4ge_notfound_ban_starts_complete", site="s"), 0)
        s.poll(got.append)                         # it did: up again, nothing missed
        self.assertEqual((s.reading(), s.complete()), (True, True))

    def test_a_file_that_opens_but_cannot_be_read_is_down_and_loses_nothing(self):
        import errno
        self.write(self.err, uniq(1))
        s, c, got = self.source()
        s.poll(got.append)
        self.write(self.err, uniq(2))
        real = os.read

        def broken(fd, n):
            if fd == s.cur.fd:
                raise OSError(errno.EIO, "Input/output error")
            return real(fd, n)
        os.read = broken
        try:
            s.poll(got.append)
        finally:
            os.read = real
        self.assertEqual((s.up, s.complete()), (False, False))
        self.assertEqual(cget(c, "mir4ge_exporter_source_errors_total", site="s", kind="error",
                              reason="read_error"), 1)
        s.poll(got.append)
        self.assertEqual((len(got), s.up, s.complete()), (2, True, True))

    def test_a_quiet_log_that_nginx_did_not_reopen(self):
        """the next line comes long after the rotation, and to the old file"""
        self.write(self.err, uniq(1))
        s, c, got = self.source(rotate_wait=0.1)
        retired = lambda: cget(c, "mir4ge_exporter_source_retired_files", site="s", kind="error")
        s.poll(got.append)
        os.rename(self.err, self.err + ".1")
        self.write(self.err, "")
        s.poll(got.append)
        time.sleep(0.3)
        s.poll(got.append)
        # nothing says that nginx did not reopen it: no alert for a quiet night
        self.assertEqual((len(s.retired), retired(), s.complete()), (1, 0, True))
        for i in range(2, 5):
            self.write(self.err + ".1", uniq(i))
            s.poll(got.append)
            self.assertEqual((len(got), retired()), (i, 1))
            time.sleep(0.3)
            s.poll(got.append)
            self.assertEqual(retired(), 1)         # now it is known, and stays so
        self.write(self.err, uniq(5))              # reopened at last
        s.poll(got.append)
        s.poll(got.append)
        self.assertEqual((len(got), len(s.retired), retired()), (5, 0, 0))

    def test_empty_logs_rotated_again_and_again(self):
        self.write(self.err, uniq(1))
        s, c, got = self.source(rotate_wait=0)
        s.poll(got.append)
        for i in range(30):
            os.rename(self.err, "%s.%d" % (self.err, i))
            self.write(self.err, "")
            s.poll(got.append)
        s.poll(got.append)
        self.assertLessEqual(len(s.retired), ex.MAX_RETIRED)
        self.write(self.err, uniq(2))
        s.poll(got.append)
        s.poll(got.append)
        self.assertEqual((len(got), len(s.retired), s.gaps), (2, 0, 0))

    def test_a_backlog_in_a_rotated_file_is_not_complete(self):
        self.write(self.err, uniq(0))
        s, c, got = self.source(rotate_wait=5)
        s.poll(got.append)
        os.rename(self.err, self.err + ".1")
        self.write(self.err, "")
        s.poll(got.append)
        self.write(self.err + ".1", "".join(uniq(i) for i in range(2000)))
        s.max_read = ex.CHUNK
        self.assertTrue(s.poll(got.append))
        self.assertEqual((s.up, s.complete()), (True, False))
        while s.poll(got.append):
            pass
        self.assertEqual((len(got), s.complete()), (2001, True))

    def test_a_backlog_is_not_complete_until_read(self):
        self.write(self.err, "".join(uniq(i) for i in range(2000)))
        s, c, got = self.source()
        s.max_read = ex.CHUNK
        self.assertTrue(s.poll(got.append))
        self.assertEqual((s.up, s.complete()), (True, False))
        while s.poll(got.append):
            pass
        self.assertEqual((len(got), s.complete()), (2000, True))

    def test_an_exception_in_one_file_is_counted_and_the_others_go_on(self):
        c = Both()
        bad = c.source("access", "bad", self.err)
        bad._poll = lambda handle: 1 / 0
        ok = c.source("access", "ok", self.acc)
        bad.poll(lambda l: None)
        ok.poll(lambda l: ex.parse_access("ok", l, ex.DEFAULT_FIELDS, ok.count))
        self.assertEqual(cget(c, "mir4ge_exporter_source_errors_total", site="bad", kind="access",
                              reason="internal"), 1)
        self.assertEqual(cget(c, "mir4ge_exporter_source_up", site="bad", kind="access"), 0)
        self.assertEqual(cget(c, "mir4ge_events_total", site="ok", mode="enforce", event="trap"), 1)
        ok.close()


class Security(unittest.TestCase):
    """Logs carry what clients sent: none of it may steer or leak."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.acc = os.path.join(self.d, "a.json")
        self.err = os.path.join(self.d, "e.log")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_forged_notfound_text_in_nginx_context_is_not_counted(self):
        forged = 'mir4ge: notfound key=192.0.2.9 score=10/10 banned=yes rule="x" uri="/" ua="-"'
        with open(self.err, "w") as f:
            f.write(ERR_LINE)
            # nginx's own messages end with what the client sent: Referer, Host, URI
            f.write('2026/12/21 12:00:01 [error] 7#7: *9 open() "/srv/x" failed (2: No such file '
                    f'or directory), client: 192.0.2.9, server: _, request: "GET /x HTTP/1.1", '
                    f'host: "a", referrer: "{forged}"\n')
            f.write(f'2026/12/21 12:00:01 [warn] 7#7: *9 upstream response is buffered, client: '
                    f'192.0.2.9, server: _, request: "GET / HTTP/1.1", host: "{forged}"\n')
            f.write(f'2026/12/21 12:00:01 [warn] 7#7: {forged}\n')     # no request context
            f.write(f'2026/12/21 12:00:01 [error] 7#7: *9 {forged}\n')  # not the module's level
            f.write('2026/12/21 12:00:01 [warn] 7#7: *9 mir4ge: notfound key=a b score=1/1 banned=yes rule=""\n')
        with open(self.acc, "w") as f:
            f.write(line())
        m = metrics(["--log", f"s={self.acc}", "--errorlog", f"s={self.err}"])
        starts = sum(v for (n, lab), v in m.items() if n == "mir4ge_ban_starts_observed_total")
        self.assertEqual(starts, 1)
        self.assertEqual(get(m, "mir4ge_exporter_errorlog_unmatched_total", site="s"), 5)

    def test_duplicate_keys_are_refused(self):
        with open(self.acc, "w") as f:
            f.write('{"mir4ge":"trap","ban":"new","mir4ge":"pass"}\n')
        m = metrics(["--log", f"s={self.acc}"])
        self.assertEqual(get(m, "mir4ge_exporter_parse_errors_total", site="s"), 1)
        self.assertEqual(sum(v for k, v in m.items() if k[0] == "mir4ge_events_total"), 0)

    def test_deep_nesting_does_not_stop_the_reader(self):
        depth = 3_000_000                      # beyond the decoder's recursion limit everywhere
        with open(self.acc, "w") as f:
            f.write('{"a":' + "[" * depth + "]" * depth + "}\n")
            f.write(line(mir4ge="trap"))
        code, m, _ = run(["--log", f"s={self.acc}", "--max-line", str(8 << 20)])
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)
        self.assertEqual(code, 0)

    def test_memory_stays_bounded_by_max_line(self):
        with open(self.acc, "wb") as f:
            for _ in range(320):
                f.write(b"A" * 65536)          # 20 MiB without a newline
            f.write(b"\n" + line(mir4ge="trap").encode())
        c, got = Both(), []
        s = c.source("access", "s", self.acc, max_line=65536)
        tracemalloc.start()
        while s.poll(got.append):
            pass
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        s.close()
        self.assertEqual(len(got), 1)
        self.assertEqual(cget(c, "mir4ge_exporter_overlong_lines_total", site="s"), 1)
        self.assertLess(peak, 2 << 20)

    def test_long_lines_of_custom_formats_are_read_by_default(self):
        with open(self.acc, "w") as f:         # escape=json turns a control byte into 6 bytes
            f.write(line(mir4ge="trap", ua="\\u0001" * 20000))
        m = metrics(["--log", f"s={self.acc}"])
        self.assertEqual(get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_overlong_lines_total", site="s"), 0)

    def test_nothing_a_client_sent_reaches_the_output(self):
        secrets = ["203.0.113.77", "EvilBot/1.0", "/secret-path-xyz", "a-decoy-token-value",
                   "canary-7f3a9c", "victim.example"]
        with open(self.acc, "w") as f:
            for s in secrets:
                f.write(line(ip=s, mir4ge="ban", ban="active", ua=s, uri=s, rule=s, fetch_site=s,
                             status=s, mode=s, host=s))
        with open(self.err, "w") as f:
            for s in secrets:
                f.write(f'2026/12/21 12:00:00 [warn] 1#1: *1 mir4ge: notfound key=192.0.2.1 '
                        f'score=10/10 banned=yes rule="{s}" uri="{s}" ua="{s}", client: {s}\n')
        code, m, text = run(["--log", f"s={self.acc}", "--errorlog", f"s={self.err}"])
        for s in secrets:
            self.assertNotIn(s, text)
        self.assertEqual(code, 0)

    def test_every_label_value_comes_from_a_closed_list(self):
        rng = random.Random(11)
        junk = ["trap", "ban", "<script>", "a" * 300, "dry_ban", "x\"y", "", "-", "1e9", "\u202e",
                "cross-site", "none", "new", "observe", "403", "444"]
        with open(self.acc, "w") as f:
            for _ in range(3000):
                kind = rng.random()
                if kind < 0.1:
                    f.write("".join(chr(rng.randrange(1, 0x2fff)) for _ in range(rng.randrange(80))) + "\n")
                else:
                    f.write(line(mir4ge=rng.choice(junk), fetch_site=rng.choice(junk), ban=rng.choice(junk),
                                 status=rng.choice(junk + [200, 403]), mode=rng.choice(junk),
                                 canary=rng.choice(junk + ["1"])))
        with open(self.err, "wb") as f:
            for _ in range(2000):
                lv = rng.choice(["warn", "error", "info", "bogus", "<x>"])
                f.write(f"2026/12/21 12:00:00 [{lv}] 1#1: *1 mir4ge: notfound key={rng.choice(junk)} "
                        f"score=1/1 banned={rng.choice(['yes', 'no', 'x'])} rule=\"\"\n".encode())
                f.write(bytes(rng.randrange(256) for _ in range(rng.randrange(120))) + b"\n")
        m = metrics(["--log", f"s={self.acc}", "--errorlog", f"s={self.err}", "--errorlog-level", "s=info"])
        allowed = {"site": {"s"}, "mode": set(ex.MODES), "event": ex.EVENTS | {"other"},
                   "source": {"access_log", "error_log"},
                   "outcome": {"403", "444", "499", "other"}, "level": set(ex.LEVELS) | {"other"},
                   "kind": {"access", "error"}, "reason": set(ex.ERROR_REASONS + ex.GAP_REASONS),
                   "mechanism": set(ex.MECHANISMS), "ban_started": {"yes", "no"},
                   "op": {"load", "save"}}
        for name, labels in m:
            for kv in filter(None, labels.split(",")):
                k, v = kv.split("=", 1)
                self.assertIn(v.strip('"'), allowed[k], (name, k, v))
        self.assertLessEqual(len(m), 150)


class Saving(unittest.TestCase):
    """Counts and places are one state: on disk, and as shown."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.acc, self.err = self.d + "/a.json", self.d + "/e.log"
        self.state = self.d + "/state.json"
        open(self.err, "w").close()

    def tearDown(self):
        os.chmod(self.d, 0o700)
        shutil.rmtree(self.d, ignore_errors=True)

    def add(self, n, path=None, **kw):
        with open(path or self.acc, "a") as f:
            f.writelines(uniq(i, **dict(dict(mir4ge="trap"), **kw)) for i in range(n))

    def args(self, *more):
        return ["--log", f"s={self.acc}", "--errorlog", f"s={self.err}", "--errorlog-level", "s=warn",
                "--mode", "s=enforce", "--state", self.state, *more]

    def traps(self, m):
        return get(m, "mir4ge_events_total", site="s", mode="enforce", event="trap")

    def start(self, *more):
        port = free_port()
        p = subprocess.Popen([sys.executable, "-I", ex.__file__, *self.args(
            "--listen", f"127.0.0.1:{port}", "--interval", "0.05", "--save-interval", "0.1", *more)],
            stderr=subprocess.PIPE, text=True)
        self.addCleanup(p.stderr.close)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)

        def scrape():
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=5) as r:
                return parse_metrics(r.read().decode())
        self.until(scrape)
        return p, scrape

    def until(self, f, seconds=15):
        end = time.time() + seconds
        while True:
            try:
                v = f()
                if v:
                    return v
            except OSError:
                pass
            self.assertLess(time.time(), end, "timed out")
            time.sleep(0.02)

    def test_a_count_goes_on_over_restarts(self):
        self.add(1, ban="new")
        self.assertEqual(self.traps(run(self.args())[1]), 1)
        self.add(1, ban="new")                   # 1, then 1 again: invisible to increase()
        m = run(self.args())[1]
        self.assertEqual(self.traps(m), 2)
        self.assertEqual(get(m, "mir4ge_exporter_state_saved"), 1)

    def test_kill_9_never_shows_a_count_going_back_nor_loses_or_doubles_a_line(self):
        rng, shown, written, kills = random.Random(5), 0, 0, 12
        self.add(1)
        written += 1
        for _ in range(kills):
            p, scrape = self.start()
            end = time.time() + rng.uniform(0.1, 0.5)
            while time.time() < end:
                self.add(20)
                written += 20
                n = self.traps(scrape())
                self.assertGreaterEqual(n, shown)
                self.assertLessEqual(n, written)
                shown = n
            p.kill()
            p.wait()
        p, scrape = self.start()
        self.until(lambda: self.traps(scrape()) >= written)
        m = scrape()
        self.assertEqual(self.traps(m), written)
        self.assertEqual(sum(v for k, v in m.items() if k[0] == "mir4ge_exporter_source_gaps_total"), 0)

    def test_every_saved_state_is_of_one_moment(self):
        # places and counts taken while two threads count: they always agree
        led, stop = ex.Ledger(True), threading.Event()

        def work(key):
            n = 0
            while not stop.is_set():
                n += 3
                led.apply({("x", (("site", key),)): 3}, key, {"off": n})
        ts = [threading.Thread(target=work, args=(k,)) for k in "ab"]
        [th.start() for th in ts]
        try:
            for _ in range(300):
                _, counts, places = led.snapshot()
                for k in places:
                    self.assertEqual(counts[("x", (("site", k),))], places[k]["off"])
        finally:
            stop.set()
            [th.join() for th in ts]

    def test_a_full_disk_keeps_the_last_saved_counts_and_recovers(self):
        import errno
        real, full = os.fsync, [False]

        def fsync(fd):
            if full[0]:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real(fd)
        self.addCleanup(setattr, os, "fsync", real)
        os.fsync = fsync
        self.add(3)
        live = ex.Counters()
        a = ex.parse_args(self.args())
        fields, declared, levels, sources, ledger, state = ex.build(a, live)
        self.addCleanup(lambda: [s.close() for s in sources] + [os.close(state.lockfd)])
        h = {s: ex.handler(s, fields, declared, live) for s in sources}

        def round_():
            for s in sources:
                while s.poll(h[s]):
                    pass
            state.save(ledger)
            return parse_metrics(ex.page(sources, levels, ledger, state, live))
        self.assertEqual(self.traps(round_()), 3)
        full[0] = True
        self.add(2, canary="1")
        m = round_()
        self.assertEqual(self.traps(m), 3)                     # as saved
        self.assertEqual(get(m, "mir4ge_exporter_state_saved"), 0)
        self.assertEqual(get(m, "mir4ge_exporter_state_errors_total", op="save"), 1)
        self.assertGreater(get(m, "mir4ge_canary_last_seen_timestamp_seconds", site="s", mode="enforce"), 0)
        self.assertFalse(os.path.exists(self.state + ".tmp"))
        with open(self.state) as f:
            json.load(f)                                       # the old one is whole
        full[0] = False
        m = round_()
        self.assertEqual((self.traps(m), get(m, "mir4ge_exporter_state_saved")), (5, 1))

    def test_what_a_dashboard_can_tell_about_saving(self):
        def told(m):
            return tuple(m.get((f"mir4ge_exporter_state_{n}", "")) for n in ("enabled", "saved")) + (
                ("mir4ge_exporter_state_last_save_timestamp_seconds", "") in m,)
        self.add(5)
        plain = ["--log", f"s={self.acc}", "--mode", "s=enforce"]
        m = metrics(plain)                                     # no --state: counts in memory, no alarm
        self.assertEqual((told(m), self.traps(m)), ((0, None, False), 5))
        self.add(1)
        self.assertEqual(self.traps(metrics(plain)), 6)
        nowhere = metrics(plain + ["--state", self.d + "/no/dir/st"])
        self.assertEqual(told(nowhere), (1, 0, False))         # never saved
        self.assertEqual(told(run(self.args())[1]), (1, 1, True))
        if not ROOT:
            self.add(1)
            os.chmod(self.d, 0o500)                            # saved before, failing now
            m = run(self.args())[1]
            self.assertEqual((told(m), self.traps(m)), ((1, 0, True), 6))
            os.chmod(self.d, 0o700)                            # and back
            m = run(self.args())[1]
            self.assertEqual((told(m), self.traps(m)), ((1, 1, True), 7))

    def test_before_the_first_save_nothing_claims_to_be_saved(self):
        self.add(1)
        live = ex.Counters()
        _, _, levels, sources, ledger, state = ex.build(ex.parse_args(self.args()), live)
        self.addCleanup(os.close, state.lockfd)
        m = parse_metrics(ex.page(sources, levels, ledger, state, live))
        self.assertEqual(get(m, "mir4ge_exporter_state_saved"), 0)
        state.save(ledger)
        m = parse_metrics(ex.page(sources, levels, ledger, state, live))
        self.assertEqual(get(m, "mir4ge_exporter_state_saved"), 1)

    def test_a_write_that_hangs_is_reported(self):
        led = ex.Ledger(True)
        led.saved(0, {})
        led.apply({("x", ()): 1})
        self.assertLess(led.unsaved_for(), ex.STALL)
        led.dirty_since -= ex.STALL + 1
        self.assertGreater(led.unsaved_for(), ex.STALL)

    @unittest.skipIf(ROOT, "root writes anywhere")
    def test_a_directory_that_becomes_read_only(self):
        self.add(1)
        run(self.args())
        self.add(1)
        os.chmod(self.d, 0o500)
        code, m, _ = run(self.args())
        self.assertEqual((code, self.traps(m), get(m, "mir4ge_exporter_state_saved")), (1, 1, 0))
        os.chmod(self.d, 0o700)
        self.assertEqual(self.traps(run(self.args())[1]), 2)

    @unittest.skipIf(ROOT, "root reads any file")
    def test_an_unreadable_state_is_not_replaced(self):
        self.add(1)
        run(self.args())
        os.chmod(self.state, 0)
        with self.assertRaises(SystemExit):
            run(self.args())
        os.chmod(self.state, 0o600)
        self.assertEqual(self.traps(run(self.args())[1]), 1)

    def test_damaged_states(self):
        self.add(2)
        run(self.args())
        with open(self.state) as f:
            good = f.read()
        box = json.loads(good)
        bad = [good[:len(good) // 2], "", "[]", good.replace('"off": ', '"off": 1', 1), "{" * 200000,
               json.dumps(dict(box, sha256="0" * 64)), "x" * (ex.STATE_MAX + 5)]
        for change in ([["mir4ge_events_total", {"site": "s", "mode": "<b>", "event": "trap"}, 1]],
                       [["mir4ge_events_total", {"site": "s"}, -1]], [["evil", {}, 1]],
                       [["mir4ge_exporter_source_up", {}, 1]], 7):
            data = dict(box["data"], counts=change)
            bad.append(json.dumps(dict(box, data=data, sha256=ex.digest(data))))
        for text in bad:
            with open(self.state, "w") as f:
                f.write(text)
            code, m, _ = run(self.args())
            self.assertEqual((code, self.traps(m)), (0, 2), text[:40])
            self.assertEqual(get(m, "mir4ge_exporter_state_errors_total", op="load"), 1)
            self.assertEqual(get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                                 reason="state_lost"), 1)

    def test_a_deleted_state_is_a_first_start_and_a_damaged_one_is_not(self):
        # what README promises: only the damaged one can be told from a first start
        def told(m):
            return (self.traps(m), sum(v for k, v in m.items() if k[0] == "mir4ge_exporter_source_gaps_total"),
                    get(m, "mir4ge_exporter_source_complete", site="s", kind="access"),
                    get(m, "mir4ge_exporter_state_errors_total", op="load"))
        self.add(3)
        first = told(run(self.args())[1])
        self.assertEqual(first, (3, 0, 1, 0))
        os.rename(self.acc, self.acc + ".1")         # these three are in a rotated file now
        self.add(2)
        os.unlink(self.state)
        self.assertEqual(told(run(self.args())[1]), (2, 0, 1, 0))
        with open(self.state, "w") as f:
            f.write("damaged")
        self.assertEqual(told(run(self.args())[1]), (2, 2, 0, 1))   # one gap for each log

    def test_another_format_is_left_alone(self):
        self.add(1)
        for v in (2, 99):
            with open(self.state, "w") as f:
                json.dump({"version": v, "sources": {}}, f)
            with self.assertRaises(SystemExit):
                run(self.args())
            with open(self.state) as f:
                self.assertEqual(json.load(f)["version"], v)

    def test_one_process_at_a_time(self):
        self.add(1)
        p, scrape = self.start()
        q = subprocess.run([sys.executable, "-I", ex.__file__, *self.args("--once")], capture_output=True, text=True)
        self.assertEqual(q.returncode, 1)
        self.assertIn("in use by another exporter", q.stderr)
        p.kill()                                 # the lock goes with the process
        p.wait()
        self.assertEqual(self.traps(run(self.args())[1]), 1)

    def test_a_late_lock_does_not_overwrite_a_newer_state(self):
        self.add(1)
        run(self.args())
        live = ex.Counters()
        late = ex.State(self.state, live)
        late.load({"s"})                         # could not lock at its start
        self.add(1)
        run(self.args())                         # another exporter went on
        led = ex.Ledger(True)
        led.apply({}, "k", {})
        with open(self.state) as f:
            newer = f.read()
        led.rev = 5
        self.assertFalse(late.save(led))
        with open(self.state) as f:
            self.assertEqual(f.read(), newer)
        self.assertEqual(self.traps(run(self.args())[1]), 2)

    def test_a_failed_lock_leaves_the_other_exporter_s_file_alone(self):
        self.add(1)
        run(self.args())
        holder, late, stale = (ex.State(self.state, ex.Counters()) for _ in range(3))
        for s in (holder, late, stale):
            s.load({"s"})
        led = ex.Ledger(True)
        led.apply({}, "k", {})
        real, tries = os.replace, []

        def replace(a, b):                       # the holder is between writing and renaming
            if a == self.state + ".tmp" and not tries:
                tries.append(late.save(led))
            return real(a, b)
        self.addCleanup(setattr, os, "replace", real)
        os.replace = replace
        self.assertTrue(holder.save(led))
        self.assertEqual(tries, [False])         # refused: the lock is taken
        os.close(holder.lockfd)
        with open(self.state + ".tmp", "w") as f:
            f.write("somebody's")
        self.assertFalse(stale.save(led.__class__(True)))   # refused: the state has changed
        with open(self.state + ".tmp") as f:
            self.assertEqual(f.read(), "somebody's")

    def test_a_planted_temporary_file_is_not_used(self):
        self.add(1)
        victim = self.d + "/victim"
        with open(victim, "w") as f:
            f.write("keep")
        for plant in (lambda p: os.symlink(victim, p), lambda p: os.link(victim, p)):
            plant(self.state + ".tmp")
            self.add(1)
            self.assertEqual(run(self.args())[0], 0)
            with open(victim) as f:
                self.assertEqual(f.read(), "keep")
            self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o600)
            self.assertNotEqual(os.stat(self.state).st_ino, os.stat(victim).st_ino)

    def test_sigterm_saves_what_was_read(self):
        self.add(1)
        p, scrape = self.start("--save-interval", "300")
        self.add(5)
        time.sleep(0.5)
        p.terminate()
        self.assertEqual(p.wait(timeout=10), 0)
        with open(self.state) as f:
            d = json.load(f)["data"]
        n = [v for name, lab, v in d["counts"] if name == "mir4ge_events_total" and lab["event"] == "trap"]
        self.assertEqual(n, [6])

    def test_the_file_is_private_small_and_holds_nothing_clients_sent(self):
        with open(self.acc, "w") as f:
            f.write(line(mir4ge="trap", ip="203.0.113.77", ua="EvilBot", uri="/secret-xyz", canary="1", rule="tok3n"))
        run(self.args())
        for f in (self.state, self.state + ".lock"):
            self.assertEqual(os.stat(f).st_mode & 0o777, 0o600)
        with open(self.state) as f:
            text = f.read()
        for x in ("203.0.113.77", "EvilBot", "secret-xyz", "tok3n"):
            self.assertNotIn(x, text)
        self.assertLess(len(text), 32768)

    def test_a_state_deleted_while_running_comes_back_with_the_next_line(self):
        self.add(3)
        p, scrape = self.start()
        self.until(lambda: self.traps(scrape()) == 3)
        os.unlink(self.state)
        self.add(1)
        self.until(lambda: self.traps(scrape()) == 4)
        p.kill()
        p.wait()
        self.assertEqual(self.traps(run(self.args())[1]), 4)

    def test_nothing_new_nothing_written(self):
        self.add(1)
        p, scrape = self.start()
        self.until(lambda: self.traps(scrape()) == 1)
        time.sleep(0.4)
        n = get(scrape(), "mir4ge_exporter_state_writes_total")
        time.sleep(1)
        self.assertEqual(get(scrape(), "mir4ge_exporter_state_writes_total"), n)

    def test_a_rewrite_behind_the_same_beginning_while_stopped(self):
        with open(self.acc, "w") as f:
            f.write(Sources.COMMON + uniq(1, mir4ge="trap"))
        run(self.args())
        with open(self.acc, "r+") as f:
            f.truncate(0)
            f.write(Sources.COMMON + uniq(2, mir4ge="trap") * 3)
        m = run(self.args())[1]
        self.assertEqual((self.traps(m), get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                                             reason="changed_while_stopped")), (1 + 3, 1))

    def test_a_state_without_the_second_piece_is_still_good(self):
        self.add(3)
        run(self.args())
        with open(self.state) as f:
            data = json.load(f)["data"]
        for p in data["places"].values():
            del p["tail_k"], p["tail"]
        with open(self.state, "w") as f:
            json.dump({"version": ex.STATE_VERSION, "sha256": ex.digest(data), "data": data}, f)
        self.add(1)
        code, m, _ = run(self.args())
        self.assertEqual((code, self.traps(m), get(m, "mir4ge_exporter_source_complete", site="s", kind="access"),
                          get(m, "mir4ge_exporter_state_errors_total", op="load")), (0, 4, 1, 0))

    def test_a_state_without_the_second_piece_gets_it_without_new_lines(self):
        with open(self.acc, "w") as f:
            f.write(Sources.COMMON + uniq(1, mir4ge="trap") * 8)
        run(self.args())
        with open(self.state) as f:
            data = json.load(f)["data"]
        for p in data["places"].values():
            del p["tail_k"], p["tail"]
        with open(self.state, "w") as f:
            json.dump({"version": ex.STATE_VERSION, "sha256": ex.digest(data), "data": data}, f)
        for _ in range(2):                         # two starts on a quiet log
            self.assertEqual(self.traps(run(self.args())[1]), 8)
        with open(self.acc, "r+") as f:
            f.truncate(0)
            f.write(Sources.COMMON + uniq(2, mir4ge="trap") * 12)
        m = run(self.args())[1]
        self.assertEqual((self.traps(m), get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                                             reason="changed_while_stopped")), (8 + 12, 1))

    def test_an_overlong_line_over_a_restart(self):
        with open(self.acc, "w") as f:
            f.write("A" * 3000)
        run(self.args("--max-line", "1024"))
        with open(self.acc, "a") as f:
            f.write("A" * 300 + "\n" + line(mir4ge="trap"))
        m = run(self.args("--max-line", "1024"))[1]
        self.assertEqual((self.traps(m), get(m, "mir4ge_exporter_overlong_lines_total", site="s"),
                          get(m, "mir4ge_exporter_parse_errors_total", site="s")), (1, 1, 0))

    def test_a_log_moved_to_another_path_is_uncertain(self):
        self.add(2)
        run(self.args())
        os.rename(self.acc, self.acc + "2")
        self.acc += "2"
        m = run(self.args())[1]
        self.assertEqual(get(m, "mir4ge_exporter_source_gaps_total", site="s", kind="access",
                             reason="unverifiable"), 1)

    def test_a_backlog_after_a_kill(self):
        self.add(10)
        p, scrape = self.start()
        self.until(lambda: self.traps(scrape()) == 10)
        p.kill()
        p.wait()
        self.add(20000)
        p, scrape = self.start()
        self.assertGreaterEqual(self.traps(scrape()), 10)      # never from zero
        self.until(lambda: self.traps(scrape()) == 20010)


class Detections(unittest.TestCase):
    """Counted from the access log, where no client can add a line"""

    # what nginx writes for the path "/files/x<newline>...": two lines, the
    # second is the client's
    FORGED = ('2026/12/25 01:20:50 [error] 8#8: *1 "/srv/files/x\n'
              '2026/12/25 01:20:50 [warn] 7#7: *1 mir4ge: %s key=198.51.100.7 score=10/10 banned=yes '
              'rule="x" uri="/index.html" is not found (2: No such file or directory), client: 192.0.2.9\n')
    HITS = (("trap", "trap", "new"), ("trap", "trap", "none"), ("ban", "sig", "new"), ("scored", "ua", "none"),
            ("ban", "", "active"), ("pass", "", "none"))

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.log, self.err = os.path.join(self.d, "a.json"), os.path.join(self.d, "e.log")
        with open(self.log, "w") as f:
            f.writelines(line(mir4ge=ev, mechanism=mech, ban=ban) for ev, mech, ban in self.HITS)
        with open(self.err, "w") as f:
            for ev, mech, ban in self.HITS:
                if mech:
                    f.write('2026/12/21 12:00:00 [warn] 1#1: *5 mir4ge: %s key=192.0.2.1 score=5/10 banned=%s '
                            'rule="x" uri="/x" ua="-", client: 192.0.2.1\n' % (mech, "yes" if ban == "new" else "no"))
            f.write(ERR_LINE)
        self.args = ["--log", "s=" + self.log, "--errorlog", "s=" + self.err, "--mode", "s=enforce",
                     "--errorlog-level", "s=warn"]

    def detections(self, m):
        return {k: v for k, v in m.items() if k[0] in ("mir4ge_detections_total", "mir4ge_ban_starts_observed_total") and v}

    def test_both_sources_agree(self):
        old, new = metrics(self.args), metrics(self.args + ["--detections", "s=access"])
        self.assertEqual(self.detections(old), self.detections(new))
        self.assertEqual(sum(v for k, v in new.items() if k[0] == "mir4ge_detections_total"), 5)
        self.assertEqual({k for k in old if "exporter" not in k[0]}, {k for k in new if "exporter" not in k[0]})
        self.assertEqual((get(old, "mir4ge_exporter_detections_verified", site="s"),
                          get(new, "mir4ge_exporter_detections_verified", site="s")), (0, 1))
        self.assertIn(("mir4ge_exporter_detections_verified", 'site="s"'), old)

    def test_a_forged_line_counts_only_for_missing_pages(self):
        before = self.detections(metrics(self.args + ["--detections", "s=access"]))
        with open(self.err, "a") as f:
            for mechanism in ("trap", "ua", "sig"):
                f.write(self.FORGED % mechanism)
        self.assertEqual(self.detections(metrics(self.args + ["--detections", "s=access"])), before)
        self.assertNotEqual(self.detections(metrics(self.args)), before)        # as documented
        with open(self.err, "a") as f:
            f.write(self.FORGED % "notfound")
        after = self.detections(metrics(self.args + ["--detections", "s=access"]))
        changed = {k: after[k] - before.get(k, 0) for k in after if after[k] != before.get(k)}
        self.assertEqual({k[0] for k in changed}, {"mir4ge_detections_total", "mir4ge_ban_starts_observed_total"})
        for name, labels in changed:
            self.assertRegex(labels, 'mechanism="notfound"|source="error_log"')

    def test_a_log_without_the_field_is_noticed(self):
        with open(self.log, "w") as f:
            f.write(line(mir4ge="trap", ban="new") + line(mir4ge="scored") + line(mir4ge="ban", ban="active")
                    + line(mir4ge="trap", mechanism="nonsense"))
        m = metrics(self.args + ["--detections", "s=access"])
        self.assertEqual(get(m, "mir4ge_exporter_events_without_mechanism_total", site="s"), 3)
        self.assertEqual(sum(v for k, v in m.items() if k[0] == "mir4ge_detections_total"), 1)    # notfound
        self.assertNotIn("nonsense", str(m))

    def test_without_an_error_log(self):
        args = ["--log", "s=" + self.log, "--detections", "s=access"]
        m = metrics(args)
        self.assertEqual(sum(v for k, v in m.items() if k[0] == "mir4ge_detections_total"), 4)
        self.assertNotIn('mechanism="notfound"', str(m))                         # not known, not zero
        self.assertEqual(get(m, "mir4ge_detections_total", site="s", mode="unknown", mechanism="ua", ban_started="no"), 1)
        with self.assertRaises(SystemExit):
            metrics(args + ["--detections", "other=access"])

    def test_switching_over_keeps_nothing_unverified(self):
        """what strangers may have raised is not called verified afterwards"""
        path = os.path.join(self.d, "state.json")
        with open(os.path.join(self.d, "other.log"), "w") as f:
            f.write(ERR_LINE.replace("notfound", "trap"))
        args = self.args + ["--state", path, "--log", "t=" + os.path.join(self.d, "t.json"),
                            "--errorlog", "t=" + os.path.join(self.d, "other.log"), "--mode", "t=enforce"]
        with open(os.path.join(self.d, "t.json"), "w") as f:
            f.write(line(mir4ge="trap", ban="new", canary="1"))
        with open(self.log, "a") as f:
            f.write(line(mir4ge="trap", mechanism="trap", ban="new", canary="1", time="2026-12-25T01:02:03+00:00"))
        with open(self.err, "a") as f:
            f.write(self.FORGED % "trap")
        caught = lambda m, site="s": sum(v for k, v in m.items() if k[0] == "mir4ge_detections_total"
                                         and 'site="%s"' % site in k[1] and "notfound" not in k[1])
        rest = lambda m: {k: v for k, v in m.items() if k[0].startswith("mir4ge_") and "exporter" not in k[0] and v and not (
            k[0] == "mir4ge_detections_total" and 'site="s"' in k[1] and "notfound" not in k[1])}
        verified = lambda m, site="s": get(m, "mir4ge_exporter_detections_verified", site=site)
        first = metrics(args)
        self.assertEqual((caught(first), verified(first), caught(first, "t") > 0), (5, 0, True))
        with open(path) as f:
            places = json.load(f)["data"]["places"]
        access = args + ["--detections", "s=access"]
        second = metrics(access)
        self.assertEqual((caught(second), verified(second)), (0, 1))
        # places, bans, refusals, canaries, bursts of 404s and the other site stay
        self.assertEqual(rest(second), rest(first))
        self.assertGreater(len(rest(first)), 8)
        with open(path) as f:
            self.assertEqual(json.load(f)["data"]["places"], places)
        # from here on it counts, and a restart keeps it
        with open(self.log, "a") as f:
            f.write(line(mir4ge="trap", mechanism="trap", ban="new"))
        with open(self.err, "a") as f:
            f.write(self.FORGED % "trap")
        for _ in range(2):
            self.assertEqual(caught(metrics(access)), 1)
        # back to the error log: right so far, and no more from now on
        third = metrics(args)
        self.assertEqual((caught(third), verified(third)), (1, 0))
        with open(self.err, "a") as f:
            f.write(self.FORGED % "ua")
        self.assertEqual(caught(metrics(args)), 2)
        # and over again: what was mixed is dropped again
        last = metrics(access)
        self.assertEqual((caught(last), verified(last)), (0, 1))

    def test_a_state_file_that_does_not_say_where_counts_come_from(self):
        """an earlier version wrote it, or read and wrote it in between"""
        path = os.path.join(self.d, "state.json")
        access = self.args + ["--state", path, "--detections", "s=access"]
        count = lambda m: sum(v for k, v in m.items() if k[0] == "mir4ge_detections_total" and "notfound" not in k[1])
        self.assertEqual(count(metrics(access)), 4)
        with open(path) as f:
            box = json.load(f)
        self.assertEqual(box["data"].pop("verified"), ["s"])
        box["sha256"] = ex.digest(box["data"])
        with open(path, "w") as f:
            json.dump(box, f)
        m = metrics(access)
        self.assertEqual((count(m), get(m, "mir4ge_exporter_detections_verified", site="s")), (0, 1))
        self.assertFalse(os.path.exists(path + ".bad"))


class Contract(unittest.TestCase):
    """Names, types and labels are what dashboards are built on."""

    SHAPE = {
        "mir4ge_refusals_total": "site outcome", "mir4ge_ban_starts_observed_total": "site mode source",
        "mir4ge_events_total": "site mode event", "mir4ge_canary_matches_total": "site mode",
        "mir4ge_canary_last_seen_timestamp_seconds": "site mode",
        "mir4ge_detections_total": "site mode mechanism ban_started",
        "mir4ge_ban_state_unknown_total": "site", "mir4ge_notfound_ban_starts_complete": "site",
        "mir4ge_exporter_events_without_time_total": "site",
        "mir4ge_exporter_detections_verified": "site", "mir4ge_exporter_events_without_mechanism_total": "site",
        "mir4ge_exporter_source_up": "site kind", "mir4ge_exporter_source_complete": "site kind",
        "mir4ge_exporter_source_behind": "site kind", "mir4ge_exporter_source_gaps_total": "site kind reason",
        "mir4ge_exporter_source_last_gap_timestamp_seconds": "site kind",
        "mir4ge_exporter_source_errors_total": "site kind reason",
        "mir4ge_exporter_source_last_read_timestamp_seconds": "site kind",
        "mir4ge_exporter_source_retired_files": "site kind", "mir4ge_exporter_source_rotations_total": "site kind",
        "mir4ge_exporter_errorlog_declared_info": "site level", "mir4ge_exporter_site_mode_declared_info": "site mode",
        "mir4ge_exporter_lines_total": "site", "mir4ge_exporter_parse_errors_total": "site",
        "mir4ge_exporter_overlong_lines_total": "site", "mir4ge_exporter_mode_conflicts_total": "site",
        "mir4ge_exporter_mode_values_unrecognized_total": "site",
        "mir4ge_exporter_errorlog_lines_total": "site level", "mir4ge_exporter_errorlog_unmatched_total": "site",
        "mir4ge_exporter_state_enabled": "", "mir4ge_exporter_state_saved": "",
        "mir4ge_exporter_state_last_save_timestamp_seconds": "",
        "mir4ge_exporter_state_errors_total": "op", "mir4ge_exporter_state_writes_total": ""}

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d)

    def file(self, name, text):
        with open(os.path.join(self.d, name), "w") as f:
            f.write(text)
        return os.path.join(self.d, name)

    def test_names_types_and_labels(self):
        self.assertEqual(set(self.SHAPE), set(ex.METRICS))
        a = self.file("a", line(mir4ge="trap", canary="1", ban="new"))
        code, m, text = run(["--log", f"s={a}", "--errorlog", f"s={self.d}/none", "--errorlog-level", "s=warn",
                             "--mode", "s=enforce", "--detections", "s=access", "--state", self.d + "/st"])
        self.file("st", "broken")
        text2 = run(["--log", f"s={a}", "--mode", "s=enforce", "--state", self.d + "/st"])[2]
        types = dict(re.findall(r"^# TYPE (\S+) (\S+)$", text + text2, re.M))
        self.assertEqual(set(types), set(self.SHAPE))
        for name, kind in types.items():
            self.assertEqual(kind, ex.METRICS[name][0])
            self.assertEqual(kind == "counter", name.endswith("_total"), name)
        for name, labels in parse_metrics(text + text2):
            self.assertEqual({x.split("=")[0] for x in labels.split(",") if x}, set(self.SHAPE[name].split()), name)
        for t in (text, text2):                                # one HELP and TYPE, before the samples
            seen = [ln.split()[2] for ln in t.splitlines() if ln.startswith("# TYPE")]
            self.assertEqual(len(seen), len(set(seen)))

    def test_expected_series_start_at_zero_and_unknown_ones_are_absent(self):
        m = metrics(["--log", f"s={self.file('a', '')}"])
        for labels in ({"mode": "enforce"}, {"mode": "dry"}):
            self.assertIn(("mir4ge_canary_matches_total", f'mode="{labels["mode"]}",site="s"'), m)
        names = {n for n, _ in m}
        self.assertNotIn("mir4ge_detections_total", names)     # no error log: not known
        self.assertNotIn(("mir4ge_ban_starts_observed_total", 'mode="enforce",site="s",source="error_log"'), m)
        self.assertNotIn("mir4ge_canary_last_seen_timestamp_seconds", names)

    def test_detections_by_mechanism(self):
        L = '2026/12/21 12:00:00 [warn] 1#1: *5 mir4ge: %s key=192.0.2.1 score=10/10 banned=%s%s rule="r" uri="/" ua="-"\n'
        e = self.file("e", L % ("trap", "yes", "") + L % ("trap", "no", "") + L % ("ua", "yes", " dry_run=on")
                      + L % ("sig", "yes", " canary=yes") + L % ("notfound", "yes", "") + L % ("blocked", "yes", " canary=yes")
                      + '2026/12/21 12:00:00 [error] 1#1: *5 open() failed, referrer: "mir4ge: sig key=1.1.1.1 score=1/1 banned=yes rule=""\n')
        m = metrics(["--log", f"s={self.file('a', '')}", "--errorlog", f"s={e}"])
        d = lambda mech, ban, mode="enforce": get(m, "mir4ge_detections_total", site="s", mode=mode, mechanism=mech, ban_started=ban)
        self.assertEqual((d("trap", "yes"), d("trap", "no"), d("ua", "yes", "dry"), d("sig", "yes"), d("notfound", "yes")), (1,) * 5)
        self.assertEqual(sum(v for k, v in m.items() if k[0] == "mir4ge_detections_total"), 5)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="s", mode="enforce", source="error_log"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_errorlog_unmatched_total", site="s"), 1)

    def test_the_time_of_a_canary_is_the_log_s(self):
        now = int(time.time())
        iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(t))
        a = self.file("a", "".join(line(mir4ge="trap", canary="1", time=x) for x in
                      (iso(now - 9000), iso(now - 5000), "nonsense", iso(now + 9999), "2026-12-21T12:00:00", None)))
        m = metrics(["--log", f"s={a}", "--mode", "s=enforce"])
        self.assertEqual(get(m, "mir4ge_canary_last_seen_timestamp_seconds", site="s", mode="enforce"), now - 5000)
        self.assertEqual(get(m, "mir4ge_canary_matches_total", site="s", mode="enforce"), 6)
        self.assertEqual(get(m, "mir4ge_exporter_events_without_time_total", site="s"), 4)
        self.assertEqual(ex.log_time(f"{now}.123"), now)

    def test_a_trap_with_a_canary_is_one_ban_and_one_match(self):
        m = metrics(["--log", f"s={self.file('a', line(mir4ge='trap', ban='new', canary='1'))}"])
        total = lambda n: sum(v for k, v in m.items() if k[0] == n)
        self.assertEqual((total("mir4ge_ban_starts_observed_total"), total("mir4ge_canary_matches_total")), (1, 1))

    def test_series_per_site(self):
        n = []
        for sites in (1, 2):
            args = []
            for i in range(sites):
                args += ["--log", f"s{i}={self.file(f'a{i}', '')}", "--errorlog", f"s{i}={self.file(f'e{i}', '')}",
                         "--errorlog-level", f"s{i}=warn"]
            n.append(len(metrics(args)))
        print(f"\nseries per site: {n[1] - n[0]}")
        self.assertLessEqual(n[1] - n[0], 130)


def readme_line(status, ban="none", http=404, canary="-", upstream=0):
    """Exactly the fields of the README's mir4ge_json log_format."""
    return json.dumps({"time": "2026-12-21T12:00:00+00:00", "ip": "192.0.2.1",
                       "status": http, "mir4ge": status, "score": "10", "ban": ban,
                       "canary": canary, "upstream": upstream}) + "\n"


def full_line(status, rule="", **more):
    """The same with the fields it has since 0.1.10."""
    rec = json.loads(readme_line(status, **more))
    rec.update(mechanism=rule.split(":")[0], request_id="%032x" % random.getrandbits(128),
               server_name="shop.example", rule=rule, upstream_status="502, 200" if rec["upstream"] else "")
    return json.dumps(rec) + "\n"


# What the module writes for each kind of request in each mode (from the
# status table of ngx_http_mir4ge_module.c): the profile, not the parser, is
# the ground truth of the mode.
WRITES = {"enforce": ["pass", "allow", "scored", "refused", "trap", "ban"],
          "dry": ["pass", "allow", "scored", "dry_trap", "dry_ban"]}


class Modes(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def log(self, name, lines):
        path = os.path.join(self.d, name)
        with open(path, "w") as f:
            f.writelines(lines)
        return path

    def test_profile_is_the_ground_truth_of_the_mode(self):
        rng = random.Random(3)
        sites = {"dryprof": "dry", "enfprof": "enforce"}
        paths, truth = {}, {}
        for site, mode in sites.items():
            lines = [line(mir4ge=rng.choice(WRITES[mode])) for _ in range(500)]
            truth[site] = len(lines)
            paths[site] = self.log(site, lines)
        args = sum((["--log", f"{s}={p}"] for s, p in paths.items()), [])

        def by_mode(m, site):
            out = {k: 0 for k in ex.MODES}
            for (name, labels), v in m.items():
                if name == "mir4ge_events_total" and f'site="{site}"' in labels:
                    out[re.search(r'mode="(\w+)"', labels).group(1)] += v
            return out
        # nothing declared: never the wrong mode, ambiguous lines unknown
        m = metrics(args)
        for site, mode in sites.items():
            other = "enforce" if mode == "dry" else "dry"
            got = by_mode(m, site)
            self.assertEqual(got[other], 0, (site, got))
            self.assertEqual(got[mode] + got["unknown"], truth[site])
            self.assertGreater(got["unknown"], 0)
        # declared from the configuration: every line in its profile's mode
        m = metrics(args + ["--mode", "dryprof=dry", "--mode", "enfprof=enforce"])
        for site, mode in sites.items():
            got = by_mode(m, site)
            self.assertEqual(got, {**{k: 0 for k in ex.MODES}, mode: truth[site]}, site)
            self.assertEqual(get(m, "mir4ge_exporter_mode_conflicts_total", site=site), 0)

    def test_refused_is_a_refusal_and_no_ban(self):
        p = self.log("x", [line(mir4ge="refused", ban="none", status=403, mechanism="sig"),
                           line(mir4ge="refused", ban="none", status=403),
                           line(mir4ge="ban", ban="active", status=403)])
        m = metrics(["--log", f"x={p}", "--mode", "x=dry", "--detections", "x=access"])
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="enforce", event="refused"), 2)
        self.assertEqual(get(m, "mir4ge_refusals_total", site="x", outcome="403"), 3)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="x", mode="enforce", source="access_log"), 0)
        self.assertEqual(get(m, "mir4ge_detections_total", site="x", mode="enforce", mechanism="sig", ban_started="no"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_events_without_mechanism_total", site="x"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_mode_conflicts_total", site="x"), 3)       # block, declared dry

    def test_a_wrong_declaration_loses_to_the_status_and_is_counted(self):
        p = self.log("x", [line(mir4ge="dry_trap"), line(mir4ge="dry_ban"), line(mir4ge="pass")])
        m = metrics(["--log", f"x={p}", "--mode", "x=enforce"])
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="dry", event="dry_trap"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="dry", event="dry_ban"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="enforce", event="pass"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_mode_conflicts_total", site="x"), 2)

    def test_a_logged_mode_field_settles_ambiguous_lines(self):
        p = self.log("x", [line(mir4ge="pass", mode="observe"), line(mir4ge="scored", mode="observe"),
                           line(mir4ge="scored", mode="enforce"), line(mir4ge="trap", mode="observe"),
                           line(mir4ge="pass", mode="banana")])
        m = metrics(["--log", f"x={p}", "--mode", "x=enforce"])
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="dry", event="pass"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="dry", event="scored"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="enforce", event="scored"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="enforce", event="trap"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_mode_conflicts_total", site="x"), 1)
        # an unrecognised value counts as no value: the declaration applies
        self.assertEqual(get(m, "mir4ge_events_total", site="x", mode="enforce", event="pass"), 1)
        self.assertEqual(get(m, "mir4ge_exporter_mode_values_unrecognized_total", site="x"), 1)

    def test_readme_json_format(self):
        # pass and allow never reach this log (if=$mir4ge_event)
        lines = [readme_line("scored", canary="1"), readme_line("trap", ban="new"),
                 readme_line("ban", ban="active", http=403), readme_line("ban", ban="active", http=444),
                 readme_line("dry_trap", ban="new", http=200, upstream=1), readme_line("dry_ban", http=200, upstream=1)]
        p = self.log("readme.json", lines)
        m = metrics(["--log", f"r={p}"])
        self.assertEqual(get(m, "mir4ge_events_total", site="r", mode="unknown", event="scored"), 1)
        self.assertEqual(get(m, "mir4ge_canary_matches_total", site="r", mode="unknown"), 1)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="r", mode="enforce", source="access_log"), 1)
        self.assertEqual(get(m, "mir4ge_ban_starts_observed_total", site="r", mode="dry", source="access_log"), 1)
        self.assertEqual(get(m, "mir4ge_refusals_total", site="r", outcome="403"), 1)
        self.assertEqual(get(m, "mir4ge_refusals_total", site="r", outcome="444"), 1)
        self.assertEqual(get(m, "mir4ge_notfound_ban_starts_complete", site="r"), 0)
        m = metrics(["--log", f"r={p}", "--mode", "r=enforce"])
        self.assertEqual(get(m, "mir4ge_events_total", site="r", mode="enforce", event="scored"), 1)

    def test_the_fields_are_those_of_the_readme(self):
        """what is copied, what the module's tests log with, what is read here"""
        root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

        def written(name):
            with open(os.path.join(root, name)) as f:
                text = re.search(r"log_format mir4ge_json escape=json(.*?);\n", f.read(), re.S)[1]
            return "".join(re.findall(r"'(.*)'", text))
        self.assertEqual(written("README.md"), written("tests/nginx.conf"))
        fields = re.findall(r'"(\w+)":', written("README.md"))
        self.assertEqual(sorted(json.loads(full_line("trap", "trap:/.env"))), sorted(fields))
        # the new ones are at the end: whoever reads by place finds the others where they were
        self.assertEqual(fields[-4:], ["request_id", "server_name", "rule", "upstream_status"])

    def test_the_fields_of_0_1_10_change_no_count(self):
        """old lines, new lines, and one file with both, as after an update"""
        kinds = [("trap", dict(ban="new"), "trap:/.env"), ("ban", dict(ban="active", http=403), ""),
                 ("scored", dict(canary="1"), "sig:canary"), ("dry_trap", dict(http=200, upstream=1), 'trap:^/a(b|\\"c)$'),
                 ("scored", {}, "ua:mode"), ("dry_ban", dict(http=200, upstream=1), "")]
        new = [full_line(s, rule, **k) for s, k, rule in kinds * 5]
        old = []
        for text in new:                            # as 0.1.9 writes them
            rec = json.loads(text)
            for name in ("request_id", "server_name", "rule", "upstream_status"):
                del rec[name]
            old.append(json.dumps(rec) + "\n")

        def counts(lines):
            m = metrics(["--log", "s=" + self.log("s.json", lines), "--detections", "s=access"])
            return {k: v for k, v in m.items() if not re.search("seconds|bytes|_time|timestamp", k[0])}
        want = counts(old)
        self.assertEqual(get(want, "mir4ge_detections_total", site="s", mode="enforce", mechanism="trap",
                             ban_started="yes"), 5)
        self.assertEqual(counts(new), want)
        self.assertEqual(counts(old[:11] + new[11:]), want)
        # and none of them becomes a label
        self.assertNotRegex(" ".join(labels for _, labels in counts(new)),
                            "request_id|server_name|rule=|upstream|shop.example|[0-9a-f]{32}")

    def test_own_field_mapping(self):
        lab = [json.dumps({"m4": "dry_ban", "ban": "active", "st": 200, "fs": "cross-site", "canary": "0"}) + "\n",
               json.dumps({"m4": "pass", "ban": "none", "st": 404, "fs": "absent", "canary": "-"}) + "\n"]
        p = self.log("lab.json", lab)
        m = metrics(["--log", f"l={p}", "--field", "event=m4", "--field", "status=st", "--mode", "l=dry"])
        self.assertEqual(get(m, "mir4ge_events_total", site="l", mode="dry", event="dry_ban"), 1)
        self.assertEqual(get(m, "mir4ge_events_total", site="l", mode="dry", event="pass"), 1)

    def test_bad_options_are_refused(self):
        acc = self.log("a.json", [line()])
        for bad in (["--mode", "s=observe"], ["--mode", "S!=dry"], ["--errorlog-level", "s=loud"],
                    ["--max-line", "10"], ["--interval", "0"], ["--log", f"s={acc}2"]):
            with self.assertRaises(SystemExit):
                metrics(["--log", f"s={acc}"] + bad)


if __name__ == "__main__":
    unittest.main(verbosity=1)
