#!/usr/bin/env python3
"""Tests of the benchmark's own judgement (standard library, no nginx):
when a session counts, when two reports compare, what a regression is."""
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare  # noqa: E402
import efficacy  # noqa: E402

OFFSETS = [0, 30]
LABEL = {"scan": "positive", "agent": "positive", "browse": "negative", "gallery": "negative", "edge": "boundary"}


def session(label, detected, app, refused):
    n = app + refused
    return dict(sent=n, requests=n, client={"200": n}, application_calls=app, upstream_attempts=app,
                answered_by_nginx=0, refused=refused, refused_but_reached_application=0,
                detected=detected, detected_how=["trap"] if detected else [], first_refusal_s=None,
                application_calls_before_first_refusal=app,
                blocked_visitor={str(o): detected for o in OFFSETS},
                blocked_second={str(o): detected for o in OFFSETS}, invalid=[], label=label, cls="x", concurrent=False,
                family="", bans=int(detected))


def report(run="a", profiles=("p1", "p2"), scenarios=tuple(LABEL), module="1" * 64):
    results = {p: {s: session(LABEL[s], LABEL[s] == "positive", 100, 50 if LABEL[s] == "positive" else 0)
                   for s in scenarios} for p in profiles}
    r = dict(schema=efficacy.SCHEMA, tier="deterministic", label="", run_id=run, date="2026-12-21T00:00:00+00:00",
             status="measured", warnings=[],
             versions=dict(nginx="nginx/1.30.9", module_sha256=module, rules_sha256="2" * 64,
                           harness_sha256="3" * 64, scenarios_sha256="4" * 64, profiles_sha256="5" * 64),
             plan=dict(set="full", profiles=list(profiles), scenarios=list(scenarios),
                       pairs=[[p, s] for p in profiles for s in scenarios], offsets=OFFSETS,
                       timeout=1.0, parallel=48),
             environment=dict(python="3.13", machine="x", cpus=4, backlog=4096, tcp_drops={}),
             results=results, probe_requests=0)
    return total(r)


def total(r):
    """Recomputes what a run would have written about its sessions."""
    x = [s for sc in r["results"].values() for s in sc.values()]
    r["sessions"], r["requests"] = len(x), sum(s["requests"] for s in x)
    r["summary"] = efficacy.summarise(r["results"], OFFSETS)
    return r


class Compare(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.addCleanup(self.d.cleanup)
        self.n = 0

    def file(self, r):
        self.n += 1
        path = os.path.join(self.d.name, f"{self.n}.json")
        with open(path, "w") as f:
            f.write(r if isinstance(r, str) else json.dumps(r))
        return path

    def run_compare(self, base, new, repeat=None, *more):
        args = [self.file(base), self.file(new)] + (["--repeat", self.file(repeat)] if repeat is not None else [])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = compare.main(args + list(more))
        self.assertEqual(out.getvalue().count("VERDICT: "), 1)
        if status in (compare.NOT_COMPARABLE, compare.UNRELIABLE):
            self.assertNotIn("| p1 |", out.getvalue())      # no differences are printed
        return status, out.getvalue()

    def expect(self, status, base, new, repeat=None, text=""):
        got, out = self.run_compare(base, new, repeat)
        self.assertEqual(got, status, out)
        self.assertIn(text, out)

    # -- sound and comparable
    def test_two_runs_with_the_same_outcome_are_ok(self):
        self.expect(compare.OK, report("a"), report("b"), report("c"), "10 pairs compared, 0 change(s)")

    def test_a_scanner_no_longer_detected_is_a_regression(self):
        b = report("b", module="9" * 64)
        b["results"]["p1"]["scan"]["detected"] = False
        self.expect(compare.REGRESSION, report("a"), total(b), text="| p1 | scan | positive | detected | yes | no | worse |")

    def test_a_visitor_newly_blocked_is_a_regression(self):
        b = report("b")
        b["results"]["p2"]["browse"]["blocked_visitor"]["30"] = True
        self.expect(compare.REGRESSION, report("a"), total(b), text="blocked_visitor at 30 s | no | yes | worse")

    def test_one_refused_request_reaching_the_application_is_a_regression(self):
        b = report("b")
        b["results"]["p1"]["agent"]["refused_but_reached_application"] = 1
        self.expect(compare.REGRESSION, report("a"), total(b), text="refused_but_reached_application | 0 | 1 | worse")

    def test_a_loss_does_not_hide_behind_a_gain(self):
        a, b = report("a"), report("b")
        a["results"]["p1"]["agent"]["detected"] = False
        b["results"]["p1"]["scan"]["detected"] = False       # the sums are equal
        self.assertEqual(total(a)["summary"]["p1"]["positive"]["detected"],
                         total(b)["summary"]["p1"]["positive"]["detected"])
        self.expect(compare.REGRESSION, a, b, text="2 change(s), 1 worse")

    def test_request_noise_and_its_measured_spread(self):
        def with_calls(run, n):
            r = report(run)
            r["results"]["p1"]["scan"].update(session("positive", True, n, 50))
            return total(r)
        self.expect(compare.OK, with_calls("a", 100), with_calls("b", 105))
        self.expect(compare.REGRESSION, with_calls("a", 100), with_calls("b", 120), text="application_calls | 100 | 120 | worse")
        self.expect(compare.OK, with_calls("a", 100), with_calls("b", 120), with_calls("c", 110))
        self.expect(compare.REGRESSION, with_calls("a", 100), with_calls("b", 121), with_calls("c", 110))

    def test_requests_in_flight_do_not_decide_but_access_does(self):
        # nat-40-users, three runs of one build: 71, 92 and 91 refused
        def nat(run, refused, blocked=True, reached=0):
            r = report(run)
            x = session("negative", blocked, 240 - refused, refused)
            r["results"]["p1"]["gallery"] = dict(x, concurrent=True, refused_but_reached_application=reached)
            return total(r)
        self.expect(compare.OK, nat("a", 71), nat("b", 92), text="| refused | 71 | 92 | changed |")
        self.expect(compare.REGRESSION, nat("a", 0, False), nat("b", 71), text="detected | no | yes | worse")
        self.expect(compare.REGRESSION, nat("a", 71), nat("b", 71, reached=1), text="1 worse")

    def test_counts_after_a_ban_has_ended_are_descriptive_in_both_directions(self):
        def steady(run, calls, bans=10):
            r = report(run)
            r["results"]["p1"]["scan"] = dict(session("positive", True, calls, 6000 - calls), bans=bans,
                                               application_calls_before_first_refusal=16)
            return total(r)
        a, b = steady("a", 379), steady("b", 405)
        for base, new in ((a, b), (b, a)):
            self.expect(compare.OK, base, new, text="| changed |")
        self.assertIn("request counts are descriptive", self.run_compare(a, b)[1])
        for field in ("detected", "blocked_visitor", "blocked_second", "refused_but_reached_application"):
            c = copy.deepcopy(b)
            x = c["results"]["p1"]["scan"]
            if field.startswith("blocked"):
                x[field]["0"] = False
            else:
                x[field] = field != "detected" and 1
            self.expect(compare.REGRESSION, a, total(c), text="1 worse")
        late = copy.deepcopy(b)                # caught later: no ban had ended yet
        late["results"]["p1"]["scan"]["application_calls_before_first_refusal"] = 30
        self.expect(compare.REGRESSION, a, total(late), text="before_first_refusal | 16 | 30 | worse")
        # one ban that outlasts the scan: the counts repeat, and decide
        one = steady("a", 16, bans=1)
        self.expect(compare.REGRESSION, one, steady("b", 80, bans=1), text="| 16 | 80 | worse |")
        self.expect(compare.REGRESSION, one, steady("b", 80, bans=2), text="| 16 | 80 | worse |")

    def test_boundary_scenarios_are_reported_not_judged(self):
        b = report("b")
        b["results"]["p1"]["edge"]["detected"] = True
        self.expect(compare.OK, report("a"), total(b), text="| p1 | edge | boundary | detected | no | yes | changed |")

    # -- sound, but measured different things
    def test_a_run_of_fewer_profiles_is_not_a_regression(self):
        # 229 sessions against 206, the definitions' hashes equal
        full, part = report("a"), report("b", profiles=("p1",))
        for k in ("scenarios_sha256", "profiles_sha256"):
            self.assertEqual(full["versions"][k], part["versions"][k])
        self.expect(compare.NOT_COMPARABLE, full, part, text="5 pair(s) only in the first: p2/agent")
        self.expect(compare.NOT_COMPARABLE, part, full, text="5 pair(s) only in the second")
        self.expect(compare.NOT_COMPARABLE, full, report("b"), report("c", profiles=("p1",)), "base and --repeat")

    def test_as_many_sessions_of_other_pairs_do_not_compare(self):
        a = report("a", scenarios=("scan", "browse"))
        b = report("b", scenarios=("agent", "gallery"))
        self.assertEqual(a["sessions"], b["sessions"])
        self.expect(compare.NOT_COMPARABLE, a, b)

    def test_every_parameter_that_matters_has_to_be_equal(self):
        for path, value in ((("plan", "timeout"), 5.0), (("plan", "parallel"), 1),
                            (("environment", "backlog"), 256), (("versions", "nginx"), "nginx/1.31.0"),
                            (("versions", "harness_sha256"), "0" * 64), (("versions", "scenarios_sha256"), "0" * 64),
                            (("versions", "profiles_sha256"), "0" * 64), (("tier",), "browser")):
            b = report("b")
            compare.at(b, path[:-1])[path[-1]] = value
            self.expect(compare.NOT_COMPARABLE, report("a"), b, text=".".join(path))

    def test_other_offsets_do_not_compare(self):
        b = report("b")
        b["plan"]["offsets"] = [0, 60]
        for sc in b["results"].values():
            for x in sc.values():
                for who in ("blocked_visitor", "blocked_second"):
                    x[who]["60"] = x[who].pop("30")
        self.expect(compare.NOT_COMPARABLE, report("a"), b, text="plan.offsets")

    def test_the_repeat_is_another_run_of_the_base_build(self):
        self.expect(compare.NOT_COMPARABLE, report("a"), report("b"), report("c", module="8" * 64), "module_sha256")
        self.expect(compare.NOT_COMPARABLE, report("a"), report("b"), report("a"), "the same run given twice")
        self.expect(compare.NOT_COMPARABLE, report("a"), report("b"), report("b"), "--repeat is the new run")
        self.expect(compare.NOT_COMPARABLE, report("a"), report("a"), text="the same run given twice")

    # -- not to be trusted
    def everywhere(self, damage, text=""):
        """The damage is found in the base, the new report and the repeat."""
        for where in range(3):
            three = [report("a"), report("b"), report("c")]
            three[where] = damage(three[where])
            self.expect(compare.UNRELIABLE, *three, text=text)

    def test_a_missing_session_is_not_zero(self):
        def damage(r):
            del r["results"]["p1"]["scan"]
            return total(r)
        self.everywhere(damage, "1 pair(s) planned but not measured: p1/scan")

    def test_a_missing_profile_the_plan_has_is_incomplete(self):
        def damage(r):
            del r["results"]["p2"]
            return total(r)
        self.everywhere(damage, "5 pair(s) planned but not measured")

    def test_a_session_nobody_planned(self):
        def damage(r):
            r["plan"]["pairs"].pop()
            return r
        self.everywhere(damage, "measured but not planned: p2/edge")

    def test_missing_and_damaged_numbers(self):
        for key, value in (("application_calls", None), ("application_calls", -1), ("refused", "50"),
                           ("requests", 1.5), ("detected", 1), ("detected", None), ("blocked_visitor", {}),
                           ("blocked_second", {"0": False}), ("blocked_visitor", {"0": False, "30": None}),
                           ("sent", True), ("label", "other"), ("concurrent", None)):
            def damage(r):
                r["results"]["p1"]["scan"][key] = value
                return r
            self.everywhere(damage, "p1/scan: missing or damaged")
        for key in ("application_calls", "detected", "blocked_visitor", "invalid", "label"):
            def damage(r):
                del r["results"]["p1"]["scan"][key]
                return r
            self.everywhere(damage, "damaged: KeyError")

    def test_a_run_that_says_its_measurement_failed(self):
        def lost(r):
            r["results"]["p1"]["gallery"]["invalid"] = ["3 requests nginx tried to pass on never reached the application"]
            return r
        self.everywhere(lost, "never reached the application")

        def warned(r):
            r["status"], r["warnings"] = "unreliable", ["connections lost to a full accept queue: 15"]
            return r
        self.everywhere(warned, "full accept queue")
        self.everywhere(lambda r: dict(r, status="unreliable"), "status 'unreliable'")

    def test_numbers_that_contradict_each_other(self):
        def damage(r):
            r["results"]["p1"]["scan"]["application_calls"] = 101      # more than nginx passed on
            return r
        self.everywhere(damage, "counts contradict each other")

        def summary(r):
            r["summary"]["p1"]["positive"]["detected"] = 0
            return r
        self.everywhere(summary, "the summary is not the sum")
        self.everywhere(lambda r: dict(r, sessions=9), "9 sessions reported, 10 present")

    def test_files_that_are_no_reports(self):
        whole = json.dumps(report("a"))
        for text in ("", "not json", whole[:len(whole) // 2], "[]", "null", "{}", '{"schema": 2}'):
            self.everywhere(lambda r: text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(compare.main([self.file(report("a")), self.d.name + "/missing.json"]), compare.UNRELIABLE)
            # an empty --repeat (an unset variable in a script) is not "no repeat"
            self.assertEqual(compare.main([self.file(report("a")), self.file(report("b")), "--repeat", ""]),
                             compare.UNRELIABLE)

    def test_a_report_of_the_first_schema_is_not_read(self):
        self.everywhere(lambda r: dict(r, schema=1), "run it again")

    def test_an_unreliable_report_wins_over_an_incomparable_one(self):
        b = report("b", profiles=("p1",))
        b["status"] = "unreliable"
        self.expect(compare.UNRELIABLE, report("a"), b)

    def test_bad_noise_is_a_usage_error(self):
        for noise in ("5", "x,y", "-1,0", "5,2"):
            with self.assertRaises(SystemExit) as e, contextlib.redirect_stderr(io.StringIO()):
                self.run_compare(report("a"), report("b"), None, f"--noise={noise}")
            self.assertEqual(e.exception.code, 2)


class Analyse(unittest.TestCase):
    """What nginx logged, what the client saw and what the application
    received have to agree before a session counts."""

    def go(self, rows, calls, client, probes=((0, 200, 200),), dry=False):
        out = []
        for i, r in enumerate(rows):
            out.append(dict(dict(t=10 + i, rt=0.0, uri=f"/{i}", st=200, m4="pass", ban="none", rule="",
                                 ua="127.0.0.1:1", id=f"id{i}"), **r))
        for o, v, s in probes:
            for who, st in (("visitor", v), ("second", s)):
                m4 = "pass" if isinstance(st, int) and st < 400 else "ban"
                out.append(dict(t=99, rt=0.0, uri=f"/?probe={who}&o={o}", st=st, m4=m4, ban="none",
                                rule="", ua="x", id=f"{who}{o}"))
        sess = dict(client=client, probes=[dict(o=o, visitor=v, second=s) for o, v, s in probes])
        return efficacy.analyse(sess, out, [], calls, dry)

    def test_a_clean_session(self):
        r, lost = self.go([{}, {"st": 404}], {"id0": 1, "id1": 1}, [200, 404])
        self.assertEqual((r["application_calls"], r["upstream_attempts"], r["invalid"], lost), (2, 2, [], []))

    def test_an_upstream_address_does_not_mean_the_application_ran(self):
        # the run 014-b1: status 499, no upstream status, never connected
        r, lost = self.go([{}, {"st": 499, "rt": 1.0}], {"id0": 1}, [200, "timeout"])
        self.assertEqual((r["application_calls"], r["upstream_attempts"]), (1, 2))
        self.assertEqual([x["id"] for x in lost], ["id1"])
        self.assertTrue(any("never reached the application" in w for w in r["invalid"]))

    def test_a_timeout_mir4ge_did_not_cause_is_a_failed_measurement(self):
        r, _ = self.go([{"st": 499}], {"id0": 1}, ["timeout"])
        self.assertTrue(any("had not refused" in w for w in r["invalid"]))
        r, _ = self.go([{"st": 499, "m4": "ban", "ua": ""}], {}, ["timeout"])   # a tarpit
        self.assertEqual(r["invalid"], [])

    def test_a_request_nginx_never_logged(self):
        r, _ = self.go([{}], {"id0": 1}, [200, "closed"])
        self.assertIn("2 requests sent, 1 logged by nginx", r["invalid"])

    def test_a_request_the_application_received_twice(self):
        r, _ = self.go([{}], {"id0": 2}, [200])
        self.assertEqual(r["application_calls"], 1)
        self.assertTrue(any("more than once" in w for w in r["invalid"]))

    def test_a_refused_request_that_reached_the_application_is_a_result(self):
        r, _ = self.go([{"m4": "ban", "st": 403}], {"id0": 1}, [403])
        self.assertEqual((r["refused_but_reached_application"], r["invalid"]), (1, []))

    def test_a_probe_that_failed_without_a_ban_does_not_count_as_blocked(self):
        sess = dict(client=[], probes=[dict(o=0, visitor="timeout", second=200)])
        rows = [dict(t=1, rt=1.0, uri="/?probe=visitor&o=0", st=499, m4="pass", ban="none", rule="", ua="x", id="a"),
                dict(t=2, rt=0.0, uri="/?probe=second&o=0", st=200, m4="pass", ban="none", rule="", ua="x", id="b")]
        r, _ = efficacy.analyse(sess, rows, [], {"b": 1}, False)
        self.assertEqual(len(r["invalid"]), 1)
        self.assertIn("probe visitor@0s", r["invalid"][0])

    def test_access_back(self):
        f = efficacy.access_back
        self.assertEqual(f({"0": False, "5": False}), "never lost")
        self.assertEqual(f({"0": True, "5": True, "30": False}), "5-30 s")
        self.assertEqual(f({"0": True, "5": True}), "after 5 s")

    def test_expected_outcomes(self):
        s = dict(detected=True, detected_how=["trap"], blocked_second={"0": True, "8": False},
                 application_calls=0, concurrent=False)
        res, want = {"p": {"s": s}}, {"detected": True, "blocked": ["0"], "application_calls": 0}
        self.assertEqual(efficacy.differences({"p": {"s": want}}, res), [])
        self.assertEqual(len(efficacy.differences({"p": {"s": dict(want, blocked=[])}}, res)), 1)
        # v0.1.4: banned, blocked, and let in through a trusted location
        self.assertEqual(len(efficacy.differences({"p": {"s": want}}, {"p": {"s": dict(s, application_calls=10)}})), 1)
        for timing in (dict(concurrent=True), dict(detected_how=["notfound"])):
            self.assertNotIn("application_calls", efficacy.outcome(dict(s, **timing)))
        self.assertEqual(len(efficacy.differences({}, res)), 1)                # not expected
        self.assertEqual(len(efficacy.differences({"p": {"s": {}, "t": {}}}, res)), 2)   # not measured


class Definitions(unittest.TestCase):
    def test_seeds_give_different_but_repeatable_path_lists(self):
        sc = efficacy.seeded([{"id": "a"}, {"id": "s", "seeds": 3}])
        self.assertEqual([x["id"] for x in sc], ["a", "s-01", "s-02", "s-03"])
        w = [efficacy.random_wordlist(4000, 40, x["seed"], ["/t"]) for x in sc[1:]]
        self.assertEqual(w[0], efficacy.random_wordlist(4000, 40, 1, ["/t"]))
        self.assertEqual(len({tuple(x) for x in w}), 3)
        for x in w:
            self.assertTrue(60 < x.count("/t") < 140, x.count("/t"))

    def test_sets_name_things_that_exist(self):
        here = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(here, "profiles.json")) as f:
            prof = json.load(f)["profiles"]
        with open(os.path.join(here, "scenarios.json")) as f:
            d = json.load(f)
        ids = [s["id"] for s in d["scenarios"]]
        self.assertEqual(len(ids), len(set(ids)))
        for s in d["sets"].values():
            self.assertLessEqual(set(s.get("profiles", [])), set(prof))
            self.assertLessEqual(set(s.get("scenarios", [])), set(ids))
            self.assertLessEqual(set(s.get("except", [])), set(ids) | set(prof))
            self.assertEqual(s["offsets"], sorted(set(s["offsets"])))


if __name__ == "__main__":
    unittest.main(verbosity=1)
