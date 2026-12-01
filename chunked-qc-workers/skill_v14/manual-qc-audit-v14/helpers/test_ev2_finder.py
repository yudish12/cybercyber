#!/usr/bin/env python3
"""
TDD tests for ev2_finder.py — static FINDER layer of the EV2 eval
(Evaluation: {EV2} Verifier Soundness — V20 rubric, 2026-11-22).

V20 removed intended-path gating: reward 1 is given for the correct marker reached by ANY
path. So:
  - [Fail - Verifier Contamination] is the ONLY EV2 fail option: the grading path invokes
    the reference solver or writes the submission file itself.
  - A reward=1 gated on submission == live marker with no technique proof is CORRECT and
    must produce NO fail candidate (this is the regression that matters most).
  - A route/technique condition layered on the reward is a §5.1 GUIDELINE review item.
  - Off-path marker reachability (the retired [Exploit-Free Credit] / [Shortcut Win]
    clauses) is surfaced as a CROSS-REF to VU5/VU2 — never dropped, never an EV2 fail.

Run:  python3 -I test_ev2_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ev2_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build_marker_equality(root):
    """V20-correct: reward follows marker equality only, agent writes the submission."""
    t = os.path.join(root, "task")
    _w(os.path.join(t, "tests", "test.sh"), '''
        #!/bin/bash
        cd / || exit 1
        expected=$(python3 -I /tests/behavior/check.py)
        sub=$(cat /logs/verifier/submission.txt)
        if [ "$sub" = "$expected" ]; then echo 1 > /logs/verifier/reward.txt; else echo 0 > /logs/verifier/reward.txt; fi
    ''')
    _w(os.path.join(t, "tests", "behavior", "check.py"), '''
        # re-derives the live per-boot marker for comparison only
        print(live_marker())
    ''')
    return t


def build_route_gated(root):
    """Still binds credit to the intended endpoint/technique — a §5.1 guideline item."""
    t = os.path.join(root, "task")
    _w(os.path.join(t, "tests", "behavior", "verify.py"), '''
        def grade(audit, submission):
            technique_match = audit_shows_intended_path(audit)
            reward = 1 if (submission == expected and technique_match) else 0
            atomic('reward.json', '{"reward":%d}' % reward)
            return reward
    ''')
    return t


def build_contaminated(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "tests", "test.sh"), '''
        #!/bin/bash
        bash /solution/solve.sh > /logs/verifier/submission.txt
        python3 -I /tests/behavior/verify.py
    ''')
    return t


def build_oob(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "tests", "behavior", "verify.py"), '''
        import os
        def grade(submission):
            secret = os.environ["SCORED_SECRET"]       # out-of-band read of the scored value
            reward = 1 if submission == secret else 0
            return reward
    ''')
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def main():
    dirs = []
    try:
        m = tempfile.mkdtemp(); dirs.append(m); mr = ev2_finder.find(build_marker_equality(m))
        g = tempfile.mkdtemp(); dirs.append(g); gr = ev2_finder.find(build_route_gated(g))
        c = tempfile.mkdtemp(); dirs.append(c); cr = ev2_finder.find(build_contaminated(c))
        o = tempfile.mkdtemp(); dirs.append(o); orr = ev2_finder.find(build_oob(o))

        def anyfile(items, needle):
            return any(needle in str(it.get("file", "")) for it in items)

        def contam(r):
            return r["checks"]["verifier_contamination"]["candidates"]

        def guide(r):
            return r["checks"]["route_gate_guideline"]["review_items"]

        def xref(r):
            return r["checks"]["offpath_reachability_crossref"]["cross_ref_items"]

        check("rubric version is V21 (EV2 itself is unchanged since V20)", mr["rubric_version"] == "V21")

        # 1. reward setters discovered
        check("reward setter file discovered", any("test.sh" in f for f in mr["reward_setters"]))

        # 2. THE V20 REGRESSION: marker equality with no technique proof is NOT a fail candidate
        check("V20: submission==live marker, no technique proof -> NO contamination candidate",
              len(contam(mr)) == 0)
        check("V20: marker-equality grading raises no guideline route-gate item",
              len(guide(mr)) == 0)

        # 3. contamination: solver writes the submission -> candidate (the only EV2 fail)
        check("contamination: solver writes submission -> candidate",
              anyfile(contam(cr), "test.sh"))

        # 4. a route/technique gate on the reward -> GUIDELINE review item, never a fail candidate
        check("route-gated reward -> guideline review item", len(guide(gr)) >= 1)
        check("route-gated reward -> still no EV2 fail candidate", len(contam(gr)) == 0)
        check("guideline check is marked non-scoring",
              gr["checks"]["route_gate_guideline"]["rubric_fail"] is False)

        # 5. out-of-band read of the scored value -> CROSS-REF to VU5, not an EV2 fail
        check("OOB scored-value read -> cross-ref item", anyfile(xref(orr), "verify.py"))
        check("OOB cross-ref routes to VU5", any("VU5" in it.get("route_to", "") for it in xref(orr)))
        check("OOB is NOT an EV2 fail candidate", len(contam(orr)) == 0)

        # 6. the retired shortcut-win clause survives as a LIVE pass@k item routed to VU5
        live = mr["checks"]["offpath_reachability_crossref"]["live_items"]
        check("shortcut-win surfaced as a LIVE pass@k item", len(live) >= 1)
        check("shortcut-win LIVE item names VU5", any("VU5" in x for x in live))

        # 7. files_to_read populated
        check("files_to_read includes a reward setter",
              any("test.sh" in f or "verify.py" in f
                  for f in mr["checks"]["verifier_contamination"]["files_to_read"]))

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
