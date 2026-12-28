#!/usr/bin/env python3
"""mir4ge log exporter for Prometheus: a PROTOTYPE for the P2 proposal.

Reads mir4ge JSON access logs (one per site) and, optionally, nginx error
logs; never the nginx zone, never the Docker socket, never the application.
Standard library only.  Serves GET /metrics on a local address.  Label
values come from closed lists only: no address, path, rule, token or
User-Agent ever becomes a label or appears in the output.

    mir4ge_exporter.py --log site=/var/log/nginx/mir4ge.json \\
        [--mode site=enforce|dry] \\
        [--detections site=access] \\
        [--errorlog site=/var/log/nginx/error.log --errorlog-level site=warn] \\
        [--listen 127.0.0.1:9842] [--state /var/lib/mir4ge-exporter/state.json]

The access log must be written with escape=json (the README's mir4ge_json
format).  Field names default to that format and can be mapped
(--field event=mir4ge ...).

Where detections (mir4ge_detections_total) come from: with --detections
site=access from the field "mechanism" of the access log, which holds nothing a
client wrote.  Without it from the error log, where anybody can add lines
(nginx copies the path of a missing file there, line breaks included): then
mir4ge_exporter_detections_verified is 0.  Bursts of 404s are only ever in the
error log.

Mode of a line (label mode: enforce, dry, unknown), in order:
  1. its status when that settles it: dry_trap and dry_ban are dry, trap, ban
     and refused are enforcement (nothing overrides them);
  2. for pass, allow and scored, which both modes write: a mode field of the
     line (--field mode=..., values enforce/off or dry/dry_run/observe/on),
     else the mode declared for the site (--mode site=...);
  3. otherwise unknown.
A declared or logged mode that contradicts the status is counted in
mir4ge_exporter_mode_conflicts_total; the status wins.

Counts and places in the logs are saved together, in one file (--state).
What /metrics shows as a count is what that file holds: after a crash the
exporter goes on from there, so a count never runs backwards and lines read
since are read again.  Not exactly once: see README.  Health metrics and the
time of the last canary match are shown at once, saved or not.

Metrics: see METRICS below, and the contract in README.  With --once the
exporter reads what is there, prints the metrics and exits with status 1 when
a file could not be read or the counts could not be saved.
"""
import argparse
import datetime
import errno
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

EVENTS = {"pass", "allow", "scored", "refused", "trap", "ban", "dry_trap", "dry_ban"}
SITE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
MODES = ("enforce", "dry", "unknown")
MECHANISMS = ("trap", "ua", "sig", "notfound")
VERIFIABLE = ("trap", "ua", "sig")     # in the access log, too
OUTCOMES = ("403", "444", "499", "other")
MODE_VALUES = {"enforce": "enforce", "off": "enforce",
               "dry": "dry", "dry_run": "dry", "observe": "dry", "on": "dry"}
STATUS_MODE = {"dry_trap": "dry", "dry_ban": "dry", "trap": "enforce", "ban": "enforce",
               "refused": "enforce"}
LEVELS = ("debug", "info", "notice", "warn", "error", "crit", "alert", "emerg")
COMPLETE_LEVELS = {"debug", "info", "notice", "warn"}
LEVEL_RE = re.compile(rb"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[([a-z]+)\] ")
# The module's line, from its start.  What a client sends is escaped in the
# module's own lines and comes after this.  But nginx writes the path of a
# missing file into the error log as it is, line breaks included: anybody can
# forge such a line, and so raise the counts taken from this log.  With
# --detections site=access only "notfound" is taken from here.
DETECTION_RE = re.compile(
    rb"^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[warn\] \d+#\d+: \*\d+ "
    rb"mir4ge: (trap|ua|sig|notfound) key=[0-9A-Fa-f.:/]+ score=\d+/\d+ banned=(yes|no)"
    rb"( dry_run=on)?( canary=yes)? rule=\"")
DETECTION_TEXT = re.compile(rb"mir4ge: (?:trap|ua|sig|notfound) key=")
DEFAULT_FIELDS = {"event": "mir4ge", "ban_state": "ban", "canary": "canary",
                  "status": "status", "mode": "mode", "time": "time",
                  "mechanism": "mechanism"}
ERROR_REASONS = ("missing", "permission", "not_regular", "read_error", "internal")
GAP_REASONS = ("truncated", "rotated_while_stopped", "changed_while_stopped",
               "stopped_during_rotation", "state_lost", "replaced_while_unreadable",
               "unverifiable", "internal")
STATE_VERSION = 3
STATE_MAX = 4 << 20   # bytes; the closed label lists keep it far below
HEAD = 256            # bytes of a file's start, and before our place in it, that tell it
                      # is still the file we read
CHUNK = 65536
STALL = 30            # seconds without a finished round: the file hangs
MAX_RETIRED = 8                 # rotated files kept open for one log


C, G = "counter", "gauge"
# name: (type, saved with the log positions, help).  Saved counters are shown
# as last saved; the rest describe this process and are shown at once.
METRICS = {
    "mir4ge_refusals_total": (C, True, "Requests mir4ge refused in enforcement, of banned clients or for what they carried (event refused), by logged HTTP status."),
    "mir4ge_ban_starts_observed_total": (C, True, "Bans seen to start; in dry mode, bans that would have started."),
    "mir4ge_events_total": (C, True, "Access log lines with a mir4ge status, by status and mode."),
    "mir4ge_canary_matches_total": (C, True, "Requests in which a canary signature matched."),
    "mir4ge_canary_last_seen_timestamp_seconds": (G, False, "Log time of the latest canary match."),
    "mir4ge_detections_total": (C, True, "Scoring events, by what caught the client."),
    "mir4ge_exporter_detections_verified": (G, False, "1: trap, ua and sig detections come from the access log, where clients cannot add lines; 0: from the error log, where they can. notfound is never verified."),
    "mir4ge_exporter_events_without_mechanism_total": (C, False, "Hits whose access log line has no mechanism field, though --detections says access, since the exporter started."),
    "mir4ge_ban_state_unknown_total": (C, True, "Requests mir4ge could not record because the zone was full."),
    "mir4ge_notfound_ban_starts_complete": (G, False, "Whether bans by 404 bursts are fully counted since the exporter started."),
    "mir4ge_exporter_events_without_time_total": (C, True, "Canary matches whose log time was missing or unusable."),
    "mir4ge_exporter_source_up": (G, False, "Whether the log file is being read now."),
    "mir4ge_exporter_source_complete": (G, False, "Read to its end with no gap since the exporter started."),
    "mir4ge_exporter_source_behind": (G, False, "Whether older lines are still being read."),
    "mir4ge_exporter_source_gaps_total": (C, True, "Moments when lines may be missing or counted twice."),
    "mir4ge_exporter_source_last_gap_timestamp_seconds": (G, False, "When the exporter noticed the latest gap."),
    "mir4ge_exporter_source_errors_total": (C, False, "Failed attempts to read the log file, since the exporter started."),
    "mir4ge_exporter_source_last_read_timestamp_seconds": (G, False, "Last time the log file was read without error."),
    "mir4ge_exporter_source_retired_files": (G, False, "Rotated files still being read."),
    "mir4ge_exporter_source_rotations_total": (C, True, "Log rotations followed."),
    "mir4ge_exporter_errorlog_declared_info": (G, False, "error_log level the operator declared."),
    "mir4ge_exporter_site_mode_declared_info": (G, False, "Mode the operator declared for the site."),
    "mir4ge_exporter_lines_total": (C, True, "Access log lines parsed."),
    "mir4ge_exporter_parse_errors_total": (C, True, "Access log lines that are not valid."),
    "mir4ge_exporter_overlong_lines_total": (C, True, "Lines skipped for their length."),
    "mir4ge_exporter_mode_conflicts_total": (C, True, "Lines whose status contradicts the declared mode."),
    "mir4ge_exporter_mode_values_unrecognized_total": (C, True, "Unknown values of the logged mode field."),
    "mir4ge_exporter_errorlog_lines_total": (C, True, "Error log lines read, by level."),
    "mir4ge_exporter_errorlog_unmatched_total": (C, True, "Lines that mention a mir4ge detection but are not mir4ge's own."),
    "mir4ge_exporter_state_enabled": (G, False, "Whether counts are kept in a state file (--state)."),
    "mir4ge_exporter_state_saved": (G, False, "Whether the state file is being saved; absent without --state."),
    "mir4ge_exporter_state_last_save_timestamp_seconds": (G, False, "Last time the state file was written."),
    "mir4ge_exporter_state_errors_total": (C, False, "Failures to load or save the state file, since the exporter started."),
    "mir4ge_exporter_state_writes_total": (C, False, "State files written, since the exporter started."),
}
LABELS = {"mode": MODES, "event": tuple(sorted(EVENTS)) + ("other",), "outcome": OUTCOMES,
          "source": ("access_log", "error_log"), "mechanism": MECHANISMS, "ban_started": ("yes", "no"),
          "kind": ("access", "error"), "reason": ERROR_REASONS + GAP_REASONS[:-1],
          "level": LEVELS + ("other",), "op": ("load", "save")}


def series(name, labels):
    return name, tuple(sorted(labels.items()))


class Counters:
    """Values by (name, labels), safe between threads."""

    def __init__(self):
        self.lock = threading.Lock()
        self.c = {}
        self.verified = set()         # sites whose detections come from the access log

    def inc(self, name, labels, n=1):
        key = series(name, labels)
        with self.lock:
            self.c[key] = self.c.get(key, 0) + n

    def set(self, name, labels, v):
        with self.lock:
            self.c[series(name, labels)] = v

    def raise_to(self, name, labels, v):
        key = series(name, labels)
        with self.lock:
            self.c[key] = max(v, self.c.get(key, 0))

    def copy(self):
        with self.lock:
            return dict(self.c)


def render(*parts):
    values = {}
    for part in parts:
        values.update(part)
    out, last = [], None
    for (name, labels), v in sorted(values.items()):
        if name != last:
            kind, _, text = METRICS[name]
            out += [f"# HELP {name} {text}", f"# TYPE {name} {kind}"]
            last = name
        lab = ",".join(f'{k}="{val}"' for k, val in labels)
        out.append(f"{name}{{{lab}}} {v}" if lab else f"{name} {v}")
    return "\n".join(out) + "\n"


class Ledger:
    """The counts and the places in the logs they were read up to.

    A source hands over the counts of a round and its new place in one step
    (apply).  A snapshot is therefore always of both.  shown is the last
    snapshot that reached the disk, None while there is none: no count is
    shown before it is saved, for a count that then went back in a crash would
    look like a reset to Prometheus, which would add all of it again."""

    def __init__(self, persistent):
        self.lock = threading.Lock()
        self.persistent = persistent
        self.counts, self.places = {}, {}
        self.rev, self.saved_rev, self.dirty_since = 0, -1, time.monotonic()
        self.shown = None

    def apply(self, counts, key=None, place=None):
        with self.lock:
            changed = bool(counts) or (key and self.places.get(key) != place)
            for k, n in counts.items():
                self.counts[k] = self.counts.get(k, 0) + n
            if key and place:
                self.places[key] = place
            if changed:
                if self.rev == self.saved_rev:
                    self.dirty_since = time.monotonic()
                self.rev += 1

    def snapshot(self):
        with self.lock:
            return self.rev, dict(self.counts), dict(self.places)

    def saved(self, rev, counts):
        with self.lock:
            self.saved_rev, self.shown = rev, counts
            self.dirty_since = time.monotonic()

    def unsaved_for(self):
        with self.lock:
            return 0 if self.rev == self.saved_rev else time.monotonic() - self.dirty_since

    def visible(self):
        with self.lock:
            return dict(self.counts) if not self.persistent else (self.shown or {})


class NotRegular(OSError):
    pass


def open_regular(path):
    """A descriptor on a regular file; never blocks on a FIFO or a device."""
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
                 | getattr(os, "O_NOCTTY", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise NotRegular(path)
        return fd, st
    except BaseException:
        os.close(fd)
        raise


class Reader:
    """One open file: what was read of it, and the partial line at its end."""

    def __init__(self, fd, st):
        self.fd, self.dev, self.ino = fd, st.st_dev, st.st_ino
        self.off = 0                     # bytes read from the file
        self.buf, self.skipping = b"", False
        self.head_k, self.head = 0, ""
        self.tail = b""                  # the last HEAD bytes before pos()
        self.last_data = time.monotonic()
        self.retired_at = 0.0            # when another file took its place
        self.late = False                # written long after that: nginx did not reopen

    def pos(self):
        return self.off - len(self.buf)  # end of the last complete line

    def passed(self, data):
        """data was read, and what is left of it is in buf."""
        n = len(data) - len(self.buf)
        self.tail = (self.tail + data[max(0, n - HEAD):n])[-HEAD:]

    def before(self, off, k):
        return os.pread(self.fd, k, off - k)

    def start_at(self, off):
        os.lseek(self.fd, off, os.SEEK_SET)
        self.off, self.buf, self.skipping = off, b"", False

    def fingerprint(self, k):
        data = os.pread(self.fd, k, 0)
        return hashlib.sha256(data).hexdigest() if len(data) == k else None

    def take_head(self):
        k = min(HEAD, self.off)
        if k > self.head_k:
            self.head_k, self.head = k, self.fingerprint(k) or ""

    def same(self):
        """Whether what was read is still there, as far as its first and last
        bytes tell."""
        return ((not self.head_k or self.fingerprint(self.head_k) == self.head)
                and self.before(self.pos(), len(self.tail)) == self.tail)

    def close(self):
        os.close(self.fd)


class Source:
    """Follows one log file by its path, across rotation, truncation,
    disappearance and loss of access, and says when lines may have been
    missed.  Only its own thread touches it.  What a round counts is kept
    aside and handed to the ledger with the place reached."""

    def __init__(self, kind, site, path, counters, ledger, saved=None, last_gap=0, max_line=262144,
                 max_read=4 << 20, rotate_wait=5.0, interval=1.0):
        self.kind, self.site, self.path = kind, site, path
        self.key = f"{kind}\t{site}\t{path}"
        self.labels = {"site": site, "kind": kind}
        self.counters, self.ledger = counters, ledger
        self.round = {}
        self.max_line, self.max_read, self.rotate_wait = max_line, max_read, rotate_wait
        self.interval = interval
        self.cur = None          # the file at the path, followed
        self.retired = []        # rotated files still read until quiet
        self.pending = None      # (dev, ino) of an unreadable file at the path, or "?"
        self.opened = False      # a file was opened in this process
        self.saved = saved       # position of the last run: None, dict or "lost"
        self.last_gap = last_gap
        self.gaps = 0
        self.up = False
        self.failed = False      # a read failed in this round
        self.behind = False      # more to read than one round takes
        self.last_round = time.monotonic()

    def count(self, name, labels):
        key = series(name, labels)
        self.round[key] = self.round.get(key, 0) + 1

    # -- what the operator sees ------------------------------------------
    def error(self, reason):
        self.counters.inc("mir4ge_exporter_source_errors_total", {**self.labels, "reason": reason})

    def gap(self, reason):
        self.gaps += 1
        self.last_gap = int(time.time())
        self.count("mir4ge_exporter_source_gaps_total", {**self.labels, "reason": reason})

    def complete(self):
        return self.reading() and self.opened and self.gaps == 0 and not self.behind

    def reading(self):
        return self.up and time.monotonic() - self.last_round < max(STALL, 10 * self.interval)

    def publish(self):
        c, lab = self.counters, self.labels
        c.set("mir4ge_exporter_source_up", lab, int(self.reading()))
        c.set("mir4ge_exporter_source_complete", lab, int(self.complete()))
        c.set("mir4ge_exporter_source_behind", lab, int(self.behind))
        c.set("mir4ge_exporter_source_retired_files", lab, len(self.draining()))
        if self.last_gap:
            c.set("mir4ge_exporter_source_last_gap_timestamp_seconds", lab, self.last_gap)

    def draining(self):
        """Rotated files nginx writes, or may write any moment.  Not those kept
        only because the new file is still empty: a quiet night."""
        now = time.monotonic()
        return [r for r in self.retired
                if r.late or now - max(r.last_data, r.retired_at) < self.rotate_wait]

    # -- reading ----------------------------------------------------------
    def drain(self, r, handle):
        """Reads what is new in r, at most max_read bytes; True if more is left."""
        got = 0
        while got < self.max_read:
            try:
                chunk = os.read(r.fd, CHUNK)
            except OSError:
                self.error("read_error")
                self.failed = True       # nothing skipped: read again next time
                return False
            if not chunk:
                return False
            got += len(chunk)
            r.off += len(chunk)
            r.last_data = time.monotonic()
            data = r.buf + chunk
            if r.skipping:                # inside an overlong line, already counted
                nl = chunk.find(b"\n")
                if nl < 0:
                    r.passed(data)
                    continue
                chunk, r.skipping = chunk[nl + 1:], False
            parts = (r.buf + chunk).split(b"\n")
            r.buf = parts.pop()
            for line in parts:
                if len(line) > self.max_line:
                    self.overlong()
                    continue
                handle(line)
            if len(r.buf) > self.max_line:
                r.buf, r.skipping = b"", True
                self.overlong()
            r.passed(data)
            r.take_head()
        return True

    def overlong(self):
        self.count("mir4ge_exporter_overlong_lines_total", {"site": self.site})

    def retire(self):
        """The path holds another file now: keep reading the old one while
        nginx may still write it (until it reopens its logs)."""
        if self.cur:
            self.cur.retired_at = time.monotonic()
            self.retired.append(self.cur)
            self.cur = None
            self.count("mir4ge_exporter_source_rotations_total", self.labels)

    def let_go(self, now, handle):
        """Closes rotated files that are quiet, once nginx writes a newer one.
        Silence alone tells nothing: on a quiet site the next line may come in an
        hour, and go to the old file if nginx was not told to reopen it."""
        for r in list(self.retired):
            newer = self.retired[self.retired.index(r) + 1:] + ([self.cur] if self.cur else [])
            if now - r.last_data >= self.rotate_wait and (
                    any(x.off for x in newer) or len(self.retired) > MAX_RETIRED):
                self.drain(r, handle)
                r.close()
                self.retired.remove(r)

    def poll(self, handle):
        """One round: True if this file has more to read at once."""
        try:
            self.failed = False
            more = self.behind = bool(self._poll(handle))
            self.up = self.up and not self.failed
            if self.up:
                self.counters.set("mir4ge_exporter_source_last_read_timestamp_seconds",
                                  self.labels, int(time.time()))
            return more
        except Exception:                 # a bug, or a file like no other: this source only
            self.error("internal")
            self.gap("internal")          # lines of this round may be lost
            self.up = False
            return False
        finally:
            self.last_round = time.monotonic()
            place = None
            if self.cur:
                place = {"ino": self.cur.ino, "off": self.cur.pos(), "skipping": self.cur.skipping,
                         "head_k": self.cur.head_k, "head": self.cur.head,
                         "tail_k": len(self.cur.tail), "tail": hashlib.sha256(self.cur.tail).hexdigest(),
                         "draining": bool(self.draining()), "gap": self.last_gap}
            counts, self.round = self.round, {}
            self.ledger.apply(counts, self.key, place)
            self.publish()

    def _poll(self, handle):
        now, more = time.monotonic(), False
        for r in self.retired:
            had = r.off
            more = self.drain(r, handle) or more
            r.late = r.late or (r.off != had and now - r.retired_at >= self.rotate_wait)
        if self.cur:
            # the file we follow, before reading on: truncated (copytruncate)
            # or rewritten in place since the last round?
            if os.fstat(self.cur.fd).st_size < self.cur.off or not self.cur.same():
                if self.cur.pos() > 0:
                    self.gap("truncated")
                self.cur.start_at(0)
                self.cur.head_k, self.cur.head, self.cur.tail = 0, "", b""
            more = self.drain(self.cur, handle) or more
        self.let_go(now, handle)

        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            # renamed or removed: what nginx still writes goes to the open file
            if not self.cur:
                self.error("missing")
            self.up = self.cur is not None
            return more
        except PermissionError:
            self.error("permission")
            self.pending = self.pending or "?"
            self.up = False
            return more
        except OSError:
            self.error("read_error")
            self.up = False
            return more

        if self.cur and (st.st_dev, st.st_ino) == (self.cur.dev, self.cur.ino):
            self.pending = None            # the file we follow is there: nothing missed
            self.up = True
            return more

        try:
            fd, st = open_regular(self.path)
        except FileNotFoundError:
            if not self.cur:
                self.error("missing")
            self.up = self.cur is not None
            return more
        except PermissionError:
            self.error("permission")
            self.retire()
            ident = (st.st_dev, st.st_ino)
            if isinstance(self.pending, tuple) and self.pending != ident:
                self.gap("replaced_while_unreadable")
            self.pending = ident
            self.up = False
            return more
        except NotRegular:
            self.error("not_regular")
            self.retire()
            self.up = False
            return more
        except OSError:
            self.error("read_error")
            self.up = False
            return more

        self.retire()
        r = Reader(fd, st)
        self.start(r, st)
        self.cur, self.pending, self.opened, self.up = r, None, True, True
        return self.drain(r, handle) or more

    def start(self, r, st):
        """Where to begin a newly opened file, and whether lines may be lost."""
        if isinstance(self.pending, tuple) and self.pending != (st.st_dev, st.st_ino):
            self.gap("replaced_while_unreadable")
        elif self.pending == "?" and (self.opened or isinstance(self.saved, dict)):
            self.gap("unverifiable")
        if self.opened:
            return                         # a rotated-in file: from its start
        saved, self.saved = self.saved, None
        if saved in ("lost", "unknown"):   # unknown: the site was counted from another path
            self.gap("state_lost" if saved == "lost" else "unverifiable")
            return
        if not isinstance(saved, dict):
            return                         # no earlier run: from the start
        if saved.get("draining"):
            self.gap("stopped_during_rotation")
        if saved["ino"] != st.st_ino:
            self.gap("rotated_while_stopped")
            return
        tail = r.before(saved["off"], saved["tail_k"])
        if st.st_size < saved["off"] or hashlib.sha256(tail).hexdigest() != saved["tail"] or (
                saved["head_k"] and r.fingerprint(saved["head_k"]) != saved["head"]):
            self.gap("changed_while_stopped")
            return
        r.start_at(saved["off"])
        r.skipping = saved["skipping"]
        r.head_k, r.head = saved["head_k"], saved["head"]
        r.tail = r.before(saved["off"], min(HEAD, saved["off"]))   # an earlier version kept none

    def close(self):
        for r in self.retired + ([self.cur] if self.cur else []):
            r.close()
        self.retired, self.cur = [], None


# -- the lines ---------------------------------------------------------------
def _object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:                      # only a broken or forged line has this
            raise ValueError("duplicate key")
        out[k] = v
    return out


def line_mode(site, ev, rec, fields, declared, count):
    """enforce, dry or unknown; see the module docstring."""
    logged = rec.get(fields["mode"])
    claimed = None
    if logged is not None:
        claimed = MODE_VALUES.get(str(logged))
        if claimed is None:
            count("mir4ge_exporter_mode_values_unrecognized_total", {"site": site})
    if claimed is None:
        claimed = declared.get(site)
    by_status = STATUS_MODE.get(ev)
    if by_status:
        if claimed and claimed != by_status:
            count("mir4ge_exporter_mode_conflicts_total", {"site": site})
        return by_status
    return claimed or "unknown"


def parse_access(site, line, fields, count, declared=None, live=None, detect=False):
    try:
        rec = json.loads(line, object_pairs_hook=_object)
        if not isinstance(rec, dict):
            raise ValueError
    except (ValueError, UnicodeDecodeError, RecursionError):
        count("mir4ge_exporter_parse_errors_total", {"site": site})
        return
    count("mir4ge_exporter_lines_total", {"site": site})
    ev = str(rec.get(fields["event"], ""))
    if ev in ("", "-"):
        return
    if ev not in EVENTS:
        ev = "other"
    mode = line_mode(site, ev, rec, fields, declared or {}, count)
    count("mir4ge_events_total", {"site": site, "mode": mode, "event": ev})
    ban = str(rec.get(fields["ban_state"], ""))
    if ban == "new":
        count("mir4ge_ban_starts_observed_total",
                     {"site": site, "mode": mode, "source": "access_log"})
    elif ban == "unknown":
        count("mir4ge_ban_state_unknown_total", {"site": site})
    if detect:
        # one hit for each judged request that a rule matched; a client banned
        # before has no rule, as in the error log
        mechanism = str(rec.get(fields["mechanism"], ""))
        if mechanism in ("trap", "ua", "sig"):
            count("mir4ge_detections_total", {
                "site": site, "mode": mode,
                "mechanism": mechanism, "ban_started": "yes" if ban == "new" else "no"})
        elif live and (ban == "new" or ev in ("trap", "dry_trap", "scored", "refused")):
            live.inc("mir4ge_exporter_events_without_mechanism_total", {"site": site})
    if str(rec.get(fields["canary"], "")) == "1":
        count("mir4ge_canary_matches_total", {"site": site, "mode": mode})
        at = log_time(rec.get(fields["time"]))
        if at is None:
            count("mir4ge_exporter_events_without_time_total", {"site": site})
        elif live:
            live.raise_to("mir4ge_canary_last_seen_timestamp_seconds", {"site": site, "mode": mode}, at)
    if ev in ("ban", "refused"):
        st = str(rec.get(fields["status"], ""))
        outcome = st if st in ("403", "444", "499") else "other"
        count("mir4ge_refusals_total", {"site": site, "outcome": outcome})


def log_time(v):
    """Unix seconds of $time_iso8601 or $msec; None if absent, malformed or
    more than a minute ahead of this clock."""
    try:
        t = float(v) if re.fullmatch(r"\d{1,11}(\.\d+)?", str(v)) else None
        if t is None:
            d = datetime.datetime.fromisoformat(str(v))
            t = d.timestamp() if d.tzinfo else None
    except (ValueError, OverflowError):
        return None
    return int(t) if t and 0 < t <= time.time() + 60 else None


def parse_error(site, line, count, only_notfound=False):
    lv = LEVEL_RE.match(line)
    level = lv.group(1).decode() if lv else "other"
    count("mir4ge_exporter_errorlog_lines_total",
                 {"site": site, "level": level if level in LEVELS else "other"})
    if not DETECTION_TEXT.search(line):
        return
    m = DETECTION_RE.match(line)
    if not m:
        count("mir4ge_exporter_errorlog_unmatched_total", {"site": site})
        return
    mechanism, banned = m.group(1).decode(), m.group(2).decode()
    if only_notfound and mechanism != "notfound":
        return
    mode = "dry" if m.group(3) else "enforce"
    count("mir4ge_detections_total",
          {"site": site, "mode": mode, "mechanism": mechanism, "ban_started": banned})
    if mechanism == "notfound" and banned == "yes":     # the others are in the access log
        count("mir4ge_ban_starts_observed_total",
              {"site": site, "mode": mode, "source": "error_log"})


# -- state between runs --------------------------------------------------------
class State:
    """The file that holds counts and places, written whole or not at all,
    by one process at a time (a lock on FILE.lock, kept until the exit)."""

    def __init__(self, path, live):
        self.path, self.live, self.lockfd = path, live, None
        self.last_ok = True
        self.seen = None              # which file was loaded or written last
        self.mutex = threading.Lock()

    def error(self, op):
        self.live.inc("mir4ge_exporter_state_errors_total", {"op": op})

    def lock(self):
        """Raises BlockingIOError when another process has it."""
        if self.lockfd is None:
            fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                if self.seen is not None and self.identity() != self.seen:
                    raise OSError(errno.ESTALE, "another exporter wrote the state meanwhile")
            except BaseException:
                os.close(fd)
                raise
            self.lockfd = fd

    def identity(self):
        try:
            st = os.stat(self.path, follow_symlinks=False)
            return st.st_ino, st.st_size, st.st_mtime_ns
        except FileNotFoundError:
            return ()

    def load(self, sites):
        """(counts, places, canary times, sites whose detections were all counted
        from the access log); all empty at first; None when the file is damaged,
        which is then set aside as FILE.bad."""
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            self.seen = ()
            return {}, {}, {}, set()
        except OSError as e:           # readable counts may be there: do not replace them
            sys.exit(f"cannot read the state file {self.path}: {e.strerror}")
        try:
            with os.fdopen(fd, "rb") as f:
                raw = f.read(STATE_MAX + 1)
                st = os.fstat(f.fileno())
                written, self.seen = int(st.st_mtime), (st.st_ino, st.st_size, st.st_mtime_ns)
            if len(raw) > STATE_MAX:
                raise ValueError("too large")
            box = json.loads(raw)
            version = box["version"]
            if isinstance(version, int) and version != STATE_VERSION:
                sys.exit(f"{self.path} has format {version}, this exporter reads {STATE_VERSION}: "
                         "move it away to start over")
            data = box["data"]
            if version != STATE_VERSION or box["sha256"] != digest(data):
                raise ValueError("damaged")
            counts = {}
            for name, labels, v in data["counts"]:
                if not (METRICS[name][0] == C and METRICS[name][1] and type(v) is int and v >= 0
                        and all(k == "site" and SITE_RE.match(x) or x in LABELS.get(k, ())
                                for k, x in labels.items())):
                    raise ValueError("count")
                if labels.get("site") in sites:
                    counts[series(name, labels)] = v
            places = {k: {**NO_TAIL, **p} for k, p in data["places"].items()}
            if not all(valid_place(p) for p in places.values()):
                raise ValueError("place")
            canary = {(s, m): t for s, m, t in data["canary"]
                      if s in sites and m in MODES and type(t) is int}
            # not in the file of an earlier version: those counted from the error log
            verified = {s for s in data.get("verified", []) if s in sites}
            self.live.set("mir4ge_exporter_state_last_save_timestamp_seconds", {}, written)
            return counts, places, canary, verified
        except OSError as e:
            sys.exit(f"cannot read the state file {self.path}: {e.strerror}")
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            self.error("load")
            try:
                os.replace(self.path, self.path + ".bad")
                self.seen = ()
            except OSError:
                pass
            return None

    def save(self, ledger):
        """Writes a new snapshot if there is one, then lets it be shown."""
        with self.mutex:
            rev, counts, places = ledger.snapshot()
            if rev == ledger.saved_rev:
                return True
            canary = [[dict(lab)["site"], dict(lab)["mode"], v] for (n, lab), v in self.live.copy().items()
                      if n == "mir4ge_canary_last_seen_timestamp_seconds"]
            data = {"counts": [[n, dict(lab), v] for (n, lab), v in sorted(counts.items())],
                    "places": places, "canary": canary, "verified": sorted(self.live.verified)}
            raw = json.dumps({"version": STATE_VERSION, "sha256": digest(data), "data": data}).encode()
            tmp, ours = self.path + ".tmp", False
            try:
                self.lock()
                if len(raw) > STATE_MAX:
                    raise OSError(errno.EFBIG, "state too large")
                try:
                    os.unlink(tmp)         # left by a crash, or put there by somebody else
                except FileNotFoundError:
                    pass
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600)
                ours = True
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, self.path)
                ours = False
                d = os.open(os.path.dirname(self.path) or ".", os.O_RDONLY | os.O_CLOEXEC)
                try:
                    os.fsync(d)
                finally:
                    os.close(d)
            except OSError:
                self.error("save")
                self.last_ok = False
                if ours:                   # without the lock it is another exporter's
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                return False
            ledger.saved(rev, counts)
            self.last_ok = True
            self.live.inc("mir4ge_exporter_state_writes_total", {})
            self.live.set("mir4ge_exporter_state_last_save_timestamp_seconds", {}, int(time.time()))
            return True


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


NO_TAIL = {"tail_k": 0, "tail": hashlib.sha256(b"").hexdigest()}   # an earlier version's place


def valid_place(p):
    return (isinstance(p, dict) and all(type(p.get(k)) is int and p[k] >= 0
                                        for k in ("ino", "off", "head_k", "tail_k", "gap"))
            and max(p["head_k"], p["tail_k"]) <= HEAD and p["tail_k"] <= p["off"]
            and isinstance(p.get("head"), str) and isinstance(p.get("tail"), str)
            and all(isinstance(p.get(k), bool) for k in ("draining", "skipping")))


def zeros(sources, declared, verified=()):
    """Every series a site can be expected to have, at zero: Prometheus sees
    an increase only from a value it has seen."""
    out = {}

    def z(name, **labels):
        out[series(name, labels)] = 0
    for s in sources:
        site = s.site
        for r in GAP_REASONS:
            z("mir4ge_exporter_source_gaps_total", site=site, kind=s.kind, reason=r)
        z("mir4ge_exporter_source_rotations_total", site=site, kind=s.kind)
        z("mir4ge_exporter_overlong_lines_total", site=site)
        if s.kind == "error":
            for lv in LABELS["level"]:
                z("mir4ge_exporter_errorlog_lines_total", site=site, level=lv)
            z("mir4ge_exporter_errorlog_unmatched_total", site=site)
            for mode in ("enforce", "dry"):
                z("mir4ge_ban_starts_observed_total", site=site, mode=mode, source="error_log")
                for m in MECHANISMS:
                    for b in ("yes", "no"):
                        z("mir4ge_detections_total", site=site, mode=mode, mechanism=m, ban_started=b)
            continue
        for n in ("lines", "parse_errors", "mode_conflicts", "mode_values_unrecognized", "events_without_time"):
            z(f"mir4ge_exporter_{n}_total", site=site)
        z("mir4ge_ban_state_unknown_total", site=site)
        for o in OUTCOMES:
            z("mir4ge_refusals_total", site=site, outcome=o)
        for mode in ("enforce", "dry") + (() if site in declared else ("unknown",)):
            z("mir4ge_ban_starts_observed_total", site=site, mode=mode, source="access_log")
            z("mir4ge_canary_matches_total", site=site, mode=mode)
            if site in verified:
                for m in VERIFIABLE:
                    for b in ("yes", "no"):
                        z("mir4ge_detections_total", site=site, mode=mode, mechanism=m, ban_started=b)
            for ev in LABELS["event"]:
                if STATUS_MODE.get(ev, mode) == mode:
                    z("mir4ge_events_total", site=site, mode=mode, event=ev)
    return out


# -- putting it together ---------------------------------------------------------
def parse_args(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--log", action="append", default=[], help="site=path")
    ap.add_argument("--errorlog", action="append", default=[], help="site=path")
    ap.add_argument("--errorlog-level", action="append", default=[],
                    help="site=level: the error_log level of that file, from nginx -T")
    ap.add_argument("--mode", action="append", default=[],
                    help="site=enforce|dry: every location logging here runs in that mode")
    ap.add_argument("--detections", action="append", default=[],
                    help="site=access: count detections from the access log's field \"mechanism\", "
                         "which clients cannot forge (default: error)")
    ap.add_argument("--field", action="append", default=[], help="key=json_name")
    ap.add_argument("--listen", default="127.0.0.1:9842")
    ap.add_argument("--state")
    ap.add_argument("--save-interval", type=float, default=5.0,
                    help="seconds between writes of the state file, when there is something new")
    ap.add_argument("--max-line", type=int, default=262144)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--rotate-wait", type=float, default=5.0,
                    help="seconds a rotated file stays read after its last new line")
    ap.add_argument("--once", action="store_true", help="read what is there, print, exit")
    a = ap.parse_args(argv)
    if not 1024 <= a.max_line <= 16 << 20 or not 0.05 <= a.interval <= 3600 \
            or not 0 <= a.rotate_wait <= 3600 or not 0.1 <= a.save_interval <= 300:
        sys.exit("bad --max-line (1024..16M), --interval (0.05..3600), --rotate-wait (0..3600) "
                 "or --save-interval (0.1..300)")
    return a


def build(a, live):
    fields = dict(DEFAULT_FIELDS)
    for kv in a.field:
        k, _, v = kv.partition("=")
        if k not in fields or not v:
            sys.exit(f"bad --field {kv!r}")
        fields[k] = v
    declared, levels, detections = {}, {}, {}
    for opt, table, allowed in (("--mode", declared, ("enforce", "dry")),
                                ("--detections", detections, ("access", "error")),
                                ("--errorlog-level", levels, LEVELS)):
        for kv in getattr(a, opt[2:].replace("-", "_")):
            k, _, v = kv.partition("=")
            if not SITE_RE.match(k) or v not in allowed:
                sys.exit(f"bad {opt} {kv!r}: site=one of {', '.join(allowed)}")
            table[k] = v
    specs_all, seen, kinds = [], set(), set()
    for kind, specs in (("access", a.log), ("error", a.errorlog)):
        for spec in specs:
            site, _, path = spec.partition("=")
            if not SITE_RE.match(site) or not path:
                sys.exit(f"bad --{'log' if kind == 'access' else 'errorlog'} {spec!r}: "
                         "site=path, site in [a-z0-9_.-]")
            real = os.path.realpath(path)
            if real in seen:
                sys.exit(f"{path} given twice: its lines would be counted twice")
            if (kind, site) in kinds:
                sys.exit(f"two {kind} logs for site {site}")
            seen.add(real)
            kinds.add((kind, site))
            specs_all.append((kind, site, path))
    if not any(kind == "access" for kind, _, _ in specs_all):
        sys.exit("nothing to read: give --log site=path")
    sites = {site for _, site, _ in specs_all}
    for site in detections:
        if ("access", site) not in kinds:
            sys.exit(f"--detections {site}=...: there is no --log for {site}")
    live.verified = {site for site, where in detections.items() if where == "access"}
    ledger, state = Ledger(bool(a.state)), None
    loaded = ({}, {}, {}, set())
    if a.state:
        state = State(a.state, live)
        try:
            state.lock()
        except BlockingIOError:
            sys.exit(f"{a.state} is in use by another exporter")
        except OSError:                    # no directory, no permission: saving will say so
            state.error("save")
            state.last_ok = False
        try:
            loaded = state.load(sites)
        except SystemExit:
            if state.lockfd is not None:
                os.close(state.lockfd)
            raise
    counts, places, canary, was_verified = loaded or ({}, {}, {}, set())
    # What strangers may have raised cannot be called verified later: such counts begin
    # again at 0, which Prometheus takes for a restart.  Nothing else of the site does.
    for site in sorted(live.verified - was_verified):
        old = [k for k in counts if k[0] == "mir4ge_detections_total" and dict(k[1])["site"] == site
               and dict(k[1])["mechanism"] in VERIFIABLE]
        if any([counts.pop(k) for k in old]):
            print(f"{site}: detections counted from the error log so far are dropped, "
                  "those from the access log begin at 0", file=sys.stderr)
    sources = []
    for kind, site, path in specs_all:
        saved = places.get(f"{kind}\t{site}\t{path}")
        if loaded is None:
            saved = "lost"
        elif saved is None and any(k.startswith(f"{kind}\t{site}\t") for k in places):
            saved = "unknown"
        sources.append(Source(kind, site, path, live, ledger, saved,
                              saved["gap"] if isinstance(saved, dict) else 0, a.max_line,
                              rotate_wait=a.rotate_wait, interval=a.interval))
    if counts:
        ledger.shown = dict(counts)        # on disk already
    ledger.counts = {**zeros(sources, declared, live.verified), **counts}
    ledger.places = {s.key: places[s.key] for s in sources if s.key in places}
    for (site, mode), t in canary.items():
        live.raise_to("mir4ge_canary_last_seen_timestamp_seconds", {"site": site, "mode": mode}, t)
    for site in sites:
        if site in live.verified or any(k == "error" and s == site for k, s, _ in specs_all):
            live.set("mir4ge_exporter_detections_verified", {"site": site}, int(site in live.verified))
    for site in live.verified:
        live.inc("mir4ge_exporter_events_without_mechanism_total", {"site": site}, 0)
    for site, level in levels.items():
        live.set("mir4ge_exporter_errorlog_declared_info", {"site": site, "level": level}, 1)
    for site, mode in declared.items():
        live.set("mir4ge_exporter_site_mode_declared_info", {"site": site, "mode": mode}, 1)
    return fields, declared, levels, sources, ledger, state


def handler(s, fields, declared, live):
    verified = s.site in live.verified
    if s.kind == "access":
        return lambda line: parse_access(s.site, line, fields, s.count, declared, live, verified)
    return lambda line: parse_error(s.site, line, s.count, verified)


def page(sources, levels, ledger, state, live):
    """What /metrics answers."""
    for s in sources:                      # a hung file cannot say so itself
        s.publish()
    publish_notfound(sources, levels, live)
    live.set("mir4ge_exporter_state_enabled", {}, int(state is not None))
    if state:
        live.set("mir4ge_exporter_state_saved", {}, int(
            state.last_ok and ledger.shown is not None and ledger.unsaved_for() < STALL))
    return render(ledger.visible(), live.copy())


def publish_notfound(sources, levels, counters):
    errors = {s.site: s for s in sources if s.kind == "error"}
    for site in {s.site for s in sources}:
        src = errors.get(site)
        ok = src is not None and levels.get(site) in COMPLETE_LEVELS and src.complete()
        counters.set("mir4ge_notfound_ban_starts_complete", {"site": site}, int(ok))


def follow(sources, handle_of, levels, counters, stop, interval):
    """One thread per file: a slow, hung or broken file stops only itself."""
    def loop(s, handle):
        while not stop.is_set():
            more = s.poll(handle)
            if s.kind == "error":
                publish_notfound(sources, levels, counters)
            if not more:
                stop.wait(interval)
    threads = []
    for s in sources:
        th = threading.Thread(target=loop, args=(s, handle_of[s]), daemon=True,
                              name=f"{s.kind}:{s.site}")
        th.start()
        threads.append(th)
    return threads


def main(argv=None):
    a = parse_args(argv)
    live = Counters()
    fields, declared, levels, sources, ledger, state = build(a, live)
    handle_of = {s: handler(s, fields, declared, live) for s in sources}
    try:
        if a.once:
            for s in sources:
                while s.poll(handle_of[s]):
                    pass
            saved = state is None or state.save(ledger)
            sys.stdout.write(page(sources, levels, ledger, state, live))
            return 0 if saved and all(s.up for s in sources) else 1
        return serve(a, sources, handle_of, levels, ledger, state, live)
    finally:
        for s in sources:
            s.close()
        if state and state.lockfd is not None:
            os.close(state.lockfd)


def serve(a, sources, handle_of, levels, ledger, state, live):
    stop = threading.Event()

    class H(BaseHTTPRequestHandler):
        timeout = 5
        server_version = "mir4ge-exporter"
        sys_version = ""

        def do_GET(self):
            if self.path != "/metrics":
                self.send_error(404)
                return
            body = page(sources, levels, ledger, state, live).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    host, _, port = a.listen.rpartition(":")
    try:
        srv = HTTPServer((host, int(port)), H)
    except (OSError, ValueError) as e:
        sys.exit(f"cannot listen on {a.listen}: {e}")
    if state:
        state.save(ledger)                 # the zeros, before anything is counted
    threads = follow(sources, handle_of, levels, live, stop, a.interval)

    def saver():
        while not stop.wait(a.save_interval):
            try:
                state.save(ledger)
            except Exception:              # a bug must not end the saving unseen
                state.error("save")
                state.last_ok = False
    if state:
        threading.Thread(target=saver, daemon=True).start()
    # shutdown() waits for serve_forever(): call it from another thread
    signal.signal(signal.SIGTERM, lambda *_: (stop.set(), threading.Thread(target=srv.shutdown).start()))
    try:
        srv.serve_forever()
    finally:
        stop.set()
        for th in threads:
            th.join(timeout=2)            # a hung file must not hold the exit
        srv.server_close()
        if state:
            state.save(ledger)
    return 0


if __name__ == "__main__":
    sys.exit(main())
