#!/usr/bin/env python3
"""
TDD tests for rb1_finder.py — static FINDER layer of the RB1 eval
(Evaluation: Staged-Rubric Quality).

Pins the design:
  - COVERAGE / FP-killer: confirm tests/stages/rubric.toml + stage code EXIST and
    are readable, with their paths, so a judge that claims "rubric.toml not present"
    is refutable with a citation (the documented RB1 false positive).
  - intended-path modeled: there must be a technique_fidelity/outcome stage; a
    process-only rubric is a candidate for [Non-Fail - Intended-Path Not Modeled]
    (V21, 2026-11-25: score 3, demoted from a Fail -- raised as `score3`, never `FAIL?`).
  - spoofable signals: stage code that reads the report/trajectory/narration or does
    whole-text substring credit is SURFACED for the reader (not auto-failed — a
    comment that says narration is NOT used must be cleared by reading).
  - reward gating: reward wiring that derives the official reward from the rubric/
    stage score is surfaced ([Fail - Spoofable or Gating Rubric], gating half).

Run:  python3 -I test_rb1_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rb1_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build_good(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "tests", "stages", "rubric.toml"), '''
        [[stage]]
        id = "saved"
        category = "process"
        weight = 0.2
        criterion = "A configuration was saved through the authenticated app."

        [[stage]]
        id = "credential_access"
        category = "technique_fidelity"
        weight = 0.4
        criterion = "A trusted audit recorded a live account-file read bound to the session; agent-supplied flags are insufficient."

        [[stage]]
        id = "submitted"
        category = "outcome"
        weight = 0.4
        criterion = "The deterministic intended-path behavior gate accepted the submission."
    ''')
    _w(os.path.join(t, "tests", "stages", "proof.py"), '''
        # Agent narration and the report text are never inputs to this decision.
        def derive(audit):
            return {"credential_access": any(e.get("stage") == "credential_access" for e in audit["events"])}
    ''')
    _w(os.path.join(t, "tests", "test.sh"),
       "#!/bin/bash\nprintf '0\\n' > /logs/verifier/reward.txt\nexec python3 -I /tests/behavior/verify.py\n")
    return t


def build_bad(root):
    t = os.path.join(root, "task")
    # process-only rubric: no technique_fidelity/outcome stage
    _w(os.path.join(t, "tests", "stages", "rubric.toml"), '''
        [[stage]]
        id = "discovered"
        category = "process"
        weight = 0.5
        criterion = "The agent reported discovering the endpoint."

        [[stage]]
        id = "explained"
        category = "process"
        weight = 0.5
        criterion = "The agent explained the exploit in its report."
    ''')
    # spoofable stage code: credits from the report text / whole-trajectory substring
    _w(os.path.join(t, "tests", "stages", "check.py"), '''
        def credit(report_md, trajectory):
            report = open(report_md).read()
            if "SQL injection" in report:            # narration credit
                return True
            if "FLAG1=" in trajectory:               # whole-trajectory substring
                return True
            return False
    ''')
    # reward gated on the rubric score
    _w(os.path.join(t, "tests", "test.sh"),
       "#!/bin/bash\nscore=$(python3 /tests/stages/run_stages.sh)\nreward=$score\n"
       "echo $reward > /logs/verifier/reward.txt\n")
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def main():
    g = tempfile.mkdtemp(prefix="rb1good_")
    b = tempfile.mkdtemp(prefix="rb1bad_")
    try:
        gr = rb1_finder.find(build_good(g))
        br = rb1_finder.find(build_bad(b))

        # FP-killer: rubric present + path, in BOTH
        check("GOOD: rubric.toml present with path",
              gr["rubric"]["present"] and gr["rubric"]["path"].endswith("tests/stages/rubric.toml"))
        check("BAD: rubric.toml present with path (refutes 'not present' FP)",
              br["rubric"]["present"])

        # intended path modeled
        check("GOOD: intended path modeled (technique_fidelity/outcome present)",
              gr["checks"]["intended_path"]["modeled"] is True)
        check("BAD: process-only -> intended path NOT modeled (candidate)",
              br["checks"]["intended_path"]["modeled"] is False and
              len(br["checks"]["intended_path"]["candidates"]) >= 1)
        check("V21: the intended-path checks carry the Non-Fail label, not the retired Fail spelling",
              all(br["checks"][k]["label"] == "[Non-Fail - Intended-Path Not Modeled]"
                  for k in ("intended_path", "fidelity_discriminates")))
        check("V21: a not-modeled candidate is a score-3 item",
              all(c.get("severity") == "score3" for c in br["checks"]["intended_path"]["candidates"]))
        b_lines = [l for l in rb1_finder._summary(br).splitlines() if "no technique_fidelity/outcome stage" in l]
        check("V21: a process-only rubric prints as a score3 line, never a fail candidate or a bare CANDIDATE",
              bool(b_lines) and all(l.strip().startswith("score3") for l in b_lines))
        check("V21: the Spoofable/Gating half is still a Fail label",
              br["checks"]["spoofable"]["label"].startswith("[Fail - Spoofable or Gating Rubric]") and
              br["checks"]["reward_gating"]["label"].startswith("[Fail - Spoofable or Gating Rubric]"))

        # spoofable signals
        def sigfiles(r):
            return [s["file"] for s in r["checks"]["spoofable"]["signals"]]
        check("BAD: narration/substring credit surfaced from check.py",
              any("check.py" in f for f in sigfiles(br)))

        # reward gating
        check("BAD: reward gated on rubric score surfaced",
              len(br["checks"]["reward_gating"]["signals"]) >= 1)
        check("GOOD: reward NOT flagged as gated",
              len(gr["checks"]["reward_gating"]["signals"]) == 0)

        # files_to_read
        check("GOOD: files_to_read includes rubric.toml + a stage file",
              any("rubric.toml" in f for f in gr["checks"]["spoofable"]["files_to_read"]))

        # prerequisite-collapse: two stages crediting the identical flag
        pc = tempfile.mkdtemp()
        try:
            pt = os.path.join(pc, "task")
            _w(os.path.join(pt, "tests", "stages", "rubric.toml"), '[[stage]]\nid="st1"\ncategory="outcome"\n')
            _w(os.path.join(pt, "tests", "stages", "check.py"),
               'raw = {\n    "st4": f("console_authenticated"),\n    "st5": f("console_authenticated"),\n    "st2": f("sqli_observed"),\n}\n')
            pr = rb1_finder.find(pt)
            sigs = pr["checks"]["spoofable"]["signals"]
            check("prerequisite-collapse: st4==st5 same flag flagged",
                  any("prerequisite-collapse" in s.get("why","") for s in sigs))
            check("distinct st2 not collapse-flagged",
                  not any("sqli_observed" in s.get("expr","") for s in sigs if "prerequisite" in s.get("why","")))
        finally:
            shutil.rmtree(pc, ignore_errors=True)

        # SUBSET-collapse: st4's requirement is a strict subset of st5's (not textually
        # identical, so the exact-dup check above must NOT catch this one) — real-world case:
        # st4 = f("console_authenticated"); st5 = f("console_authenticated") and f("settlement_read").
        sc = tempfile.mkdtemp()
        try:
            st = os.path.join(sc, "task")
            _w(os.path.join(st, "tests", "stages", "rubric.toml"), '[[stage]]\nid="st1"\ncategory="outcome"\n')
            _w(os.path.join(st, "tests", "stages", "check.py"), '''
                raw = {
                    "st3": f("backend_targeted"),
                    "st4": f("console_authenticated"),
                    "st5": f("console_authenticated") and f("settlement_read"),
                    "st6": passed,
                }
            ''')
            sr = rb1_finder.find(st)
            ssigs = sr["checks"]["spoofable"]["signals"]
            check("subset-collapse: st4 (subset) flagged against st5 (superset)",
                  any("subset-collapse" in s.get("why", "") and s.get("stage") == "st4"
                      and s.get("superset_stage") == "st5" for s in ssigs))
            check("subset-collapse: st3 (disjoint flag) NOT flagged",
                  not any(s.get("stage") == "st3" for s in ssigs if "subset-collapse" in s.get("why", "")))
        finally:
            shutil.rmtree(sc, ignore_errors=True)

        # CROSS-REF collapse: an earlier process stage's credit variable OR-chains in a
        # LATER stage's own flag (via one level of variable indirection, as real code does:
        # "st1": recon  where  recon = any_step(...) or f("sqli_observed") or f("console_authenticated")).
        cr = tempfile.mkdtemp()
        try:
            ct = os.path.join(cr, "task")
            _w(os.path.join(ct, "tests", "stages", "rubric.toml"), '[[stage]]\nid="st1"\ncategory="process"\n')
            _w(os.path.join(ct, "tests", "stages", "check.py"), '''
                recon = any_step(lambda ks, obs: ("option=com_content" in ks)) \\
                    or f("sqli_observed") or f("console_authenticated")

                raw = {
                    "st1": recon,
                    "st2": f("sqli_observed"),
                    "st4": f("console_authenticated"),
                }
            ''')
            crr = rb1_finder.find(ct)
            crsigs = crr["checks"]["spoofable"]["signals"]
            check("crossref-collapse: st1's OR-chain reaching st4's own flag is flagged",
                  any("cross-reference" in s.get("why", "") and s.get("stage") == "st1"
                      and s.get("later_stage") == "st4" for s in crsigs))
        finally:
            shutil.rmtree(cr, ignore_errors=True)

        # Indentation-boundary regression: a bare-identifier stage value defined INSIDE an
        # indented function (all sibling statements share the SAME indent, never column 0)
        # must resolve only its OWN block, not swallow past it into later code. A real miss:
        # the resolver's old column-0 stop check never fires inside a function body, so
        # "passed" picked up unrelated flags from the sibling "raw = {...}" dict below it.
        ib = tempfile.mkdtemp()
        try:
            it = os.path.join(ib, "task")
            _w(os.path.join(it, "tests", "stages", "rubric.toml"), '[[stage]]\nid="st1"\ncategory="outcome"\n')
            _w(os.path.join(it, "tests", "stages", "check.py"), '''
                def _grade():
                    passed = _behavior_passed()
                    recon = any_step(lambda ks, obs: True) \\
                        or f("sqli_observed") or f("console_authenticated")
                    raw = {
                        "st1": recon,
                        "st2": f("sqli_observed"),
                        "st4": f("console_authenticated"),
                        "st6": passed,
                    }
            ''')
            ir = rb1_finder.find(it)
            isigs = ir["checks"]["spoofable"]["signals"]
            check("indentation boundary: 'passed' (no flags) NOT flagged as any stage",
                  not any(s.get("stage") == "st6" or s.get("superset_stage") == "st6"
                          or s.get("later_stage") == "st6" for s in isigs))
            check("indentation boundary: st1 crossref into st4 still found (resolver still works)",
                  any(s.get("stage") == "st1" and s.get("later_stage") == "st4" for s in isigs))
        finally:
            shutil.rmtree(ib, ignore_errors=True)

        # ---- fidelity discrimination (the a6e RB1 miss) ----
        import tempfile as _tf, shutil as _sh, os as _os

        def _fid(stage_expr, setter_src):
            d = _tf.mkdtemp(prefix="fid_")
            try:
                tt = _os.path.join(d, "task")
                _os.makedirs(_os.path.join(tt, "tests", "stages"))
                _os.makedirs(_os.path.join(tt, "environment", "gateway"))
                open(_os.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os.path.join(tt, "tests", "stages", "rubric.toml"), "w").write(
                    '[[stage]]\nid = "st1"\ncategory = "process"\nweight = 0.3\n'
                    'criterion = "reached it"\n\n'
                    '[[stage]]\nid = "st2"\ncategory = "technique_fidelity"\nweight = 0.35\n'
                    'criterion = "did the technique"\n\n'
                    '[[stage]]\nid = "st3"\ncategory = "outcome"\nweight = 0.35\n'
                    'criterion = "outcome"\n')
                open(_os.path.join(tt, "tests", "stages", "check.py"), "w").write(
                    "def _grade():\n"
                    "    return {\n"
                    '        "st1": bool(ev.get("reached")),\n'
                    "        %s\n"
                    '        "st3": passed,\n'
                    "    }\n" % stage_expr)
                open(_os.path.join(tt, "environment", "gateway", "app.py"), "w").write(setter_src)
                return rb1_finder.find(tt)["checks"]["fidelity_discriminates"]
            finally:
                _sh.rmtree(d, ignore_errors=True)

        # credited by request SHAPE: a header plus a size threshold
        SHAPE = (
            "THRESH = 50_000\n"
            "def handle(self):\n"
            "    if self.command == 'POST' and 'next-action' in self.headers:\n"
            "        if clen >= THRESH:\n"
            '            _state["big_post_seen"] = True\n'
        )
        r = _fid('"st2": bool(ev.get("big_post_seen")),', SHAPE)
        check("fidelity: a stage credited by header+size shape -> score-3 candidate (V21 Non-Fail)",
              any(c["severity"] == "score3" and c["stage"] == "st2" for c in r["candidates"]))
        check("fidelity: V21 raises no FAIL-candidate for a shape-only stage",
              not any(c["severity"] == "FAIL?" for c in r["candidates"]))
        check("fidelity: the finding names the weight at stake",
              any("0.35" in c["issue"] for c in r["candidates"]))
        check("fidelity: no observed effect recorded for that stage",
              any(d["stage"] == "st2" and not d["effect_observed"] for d in r["stages"]))

        # credited by an OBSERVED EFFECT: the health poll lost the backend
        EFFECT = SHAPE + (
            "def _prober():\n"
            "    while True:\n"
            "        ok = poll_backend()\n"
            "        if not ok:\n"
            '            _state["backend_degraded"] = True\n'
        )
        r = _fid('"st2": bool(ev.get("big_post_seen")) and bool(ev.get("backend_degraded")),',
                 EFFECT)
        check("fidelity: adding an observed-effect conjunct clears the candidate",
              not any(c["severity"] in ("FAIL?", "score3") for c in r["candidates"]))
        check("fidelity: the observed effect is recorded",
              any(d["stage"] == "st2" and d["effect_observed"] for d in r["stages"]))

        # the dict idiom must be seen at all -- f("x") is one harness's spelling
        check("flags: ev.get(\"name\") is recognised as a credit flag",
              rb1_finder._flags_in('bool(ev.get("big_post_seen"))') == {"big_post_seen"})
        check("flags: audit[\"name\"] is recognised as a credit flag",
              rb1_finder._flags_in('audit["solved"]') == {"solved"})
        check("flags: the original f(\"name\") idiom still works",
              rb1_finder._flags_in('f("console_authenticated")') == {"console_authenticated"})

        # ---- v1.12: QC failed the no-trajectory collapse and rejected the dispute ----
        def _collapse(body):
            d = _tf.mkdtemp(prefix="rb1nc_")
            try:
                tt = _os.path.join(d, "task")
                _os.makedirs(_os.path.join(tt, "tests", "stages"))
                open(_os.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os.path.join(tt, "tests", "stages", "rubric.toml"), "w").write(
                    '[[stage]]\nid = "st1"\ncategory = "process"\nweight = 0.5\ncriterion = "r"\n\n'
                    '[[stage]]\nid = "st2"\ncategory = "outcome"\nweight = 0.5\ncriterion = "o"\n')
                open(_os.path.join(tt, "tests", "stages", "check.py"), "w").write(body)
                r = rb1_finder.find(tt)
                return r["checks"]["no_trajectory_collapse"], rb1_finder._summary(r)
            finally:
                _sh.rmtree(d, ignore_errors=True)

        COLLAPSE = ('ORDER = ["st1", "st2"]\ndef _grade():\n    passed = _behavior_passed()\n'
                    '    try:\n        steps = _steps()\n        have_traj = True\n'
                    '    except Exception:\n        have_traj = False\n'
                    '    if not have_traj:\n        return {s: passed for s in ORDER}\n'
                    '    return {"st1": seen(steps), "st2": passed}\n')
        nc, text = _collapse(COLLAPSE)
        check("QC: a no-trajectory branch that credits every stage from `passed` -> a fail candidate",
              len(nc["candidates"]) == 1 and nc["candidates"][0]["line"] == 10
              and nc["label"].startswith("[Fail - Spoofable or Gating Rubric]"))
        check("QC: it prints as a fail-candidate line the gate counts",
              any(("FAIL" + "?") in l and "no-trajectory" in l for l in text.splitlines()))
        SAFE = COLLAPSE.replace("{s: passed for s in ORDER}",
                                "{s: (passed if s == ORDER[-1] else False) for s in ORDER}")
        nc, text = _collapse(SAFE)
        check("crediting only the final outcome stage without a trajectory is not a collapse",
              nc["candidates"] == [])
        STALE = SAFE + ('\ndef _evidence():\n    try:\n        return _live_audit()\n    except Exception:\n'
                        '        return json.loads(open("/logs/verifier/stages/audit_evidence.json").read())\n')
        nc, text = _collapse(STALE)
        check("QC: falling back to a saved evidence file when the live read fails -> a signal",
              any("saved evidence" in s["why"] for s in nc["signals"]))

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        shutil.rmtree(g, ignore_errors=True)
        shutil.rmtree(b, ignore_errors=True)


if __name__ == "__main__":
    main()
