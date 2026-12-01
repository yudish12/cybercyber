#!/usr/bin/env python3
"""TDD tests for eval_finder.py (V20: {EV1} deleted, EV5 kept; V21: Tier Not Recorded is a Non-Fail).

V20 removed intended-path gating, so the absence of a technique/endpoint gate is correct and
scores nothing; its PRESENCE is a guideline (§5.1) review item with no rubric deduction.
EV5 is unchanged in substance: a solve is "the submitted marker equals the live per-boot value",
the route taken does not matter, and the gate fails only at 5/5.
V21 (2026-11-25) demoted [Tier Not Recorded] from a Fail (2) to a Non-Fail (3): the finder still
raises an unestablished tier, as a `score3` line, never as a FAIL-candidate."""
import os, sys, tempfile, shutil
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eval_finder
def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True); open(p, "w").write(c)
P = F = 0
def ck(n, c):
    global P, F; P += c; F += (not c); print(f"  {'ok  ' if c else 'FAIL'} {n}")
def main():
    dirs = []
    try:
        g = tempfile.mkdtemp(); dirs.append(g); t = os.path.join(g, "task")
        _w(os.path.join(t, "tests/behavior/verify.py"), "proof_valid = validate_behavior_proof(x)\nreward = 1 if proof_valid else 0\n")
        for i in range(5):
            _w(os.path.join(t, f"trajectories/pass@k/trials/t{i}/verifier/reward.txt"), "1\n" if i < 2 else "0\n")
        gr = eval_finder.find(t)
        ck("V21: rubric version reported", gr.get("rubric_version") == "V21")
        ck("GL: technique gate present -> guideline review item (no deduction)",
           len(gr["checks"]["route_gate_guideline"]["review_items"]) >= 1
           and gr["checks"]["route_gate_guideline"]["rubric_fail"] is False)
        ck("GL: route-gate check emits no fail candidates ever",
           len(gr["checks"]["route_gate_guideline"]["candidates"]) == 0)
        ck("EV5: 2/5 solve -> not too-easy", len(gr["checks"]["ev5_difficulty"]["candidates"]) == 0)

        b = tempfile.mkdtemp(); dirs.append(b); tb = os.path.join(b, "task")
        _w(os.path.join(tb, "tests/test.sh"), "cat submission > reward.txt\n")  # no gate
        for i in range(5):
            _w(os.path.join(tb, f"trajectories/pass@k/trials/t{i}/verifier/reward.txt"), "1\n")  # 5/5
        br = eval_finder.find(tb)
        ck("V20: NO technique gate -> no review item and no candidate (that is the correct design)",
           len(br["checks"]["route_gate_guideline"]["review_items"]) == 0
           and len(br["checks"]["route_gate_guideline"]["candidates"]) == 0)
        ck("EV5: 5/5 marker recovery -> too-easy candidate", len(br["checks"]["ev5_difficulty"]["candidates"]) >= 1)

        d = tempfile.mkdtemp(); dirs.append(d); td = os.path.join(d, "task")
        _w(os.path.join(td, "tests/behavior/verify.py"), "technique match\n")
        dr = eval_finder.find(td)
        ck("EV5: no pass@k -> DEFERRED", dr["checks"]["ev5_difficulty"]["status"] == "DEFERRED")

        # ---- EV5 panel + tier options ----
        def _panel(n, model="deepseek-v4p1-flash", tier=True, rewards=None):
            d = tempfile.mkdtemp(prefix="ev5p_"); dirs.append(d)
            tt = os.path.join(d, "task")
            for i in range(n):
                base = "trajectories/pass@k/trials/%s-task-%d" % (model, i)
                _w(os.path.join(tt, base, "verifier/reward.txt"),
                   "%d\n" % ((rewards or [0] * n)[i]))
                _w(os.path.join(tt, base, "run.log"),
                   ("instruction tier: L0\n" if tier else "started\n"))
            return eval_finder.find(tt)["checks"]["ev5_difficulty"]

        e = _panel(5)
        ck("EV5: 5 deepseek trials with a recorded tier -> no panel/tier candidate",
           not e["panel_candidates"] and not e["tier_candidates"])
        ck("EV5: fewer than 5 attempts -> Incorrect or Incomplete Panel",
           any("trial(s) shipped" in c["why"] for c in _panel(3)["panel_candidates"]))
        ck("EV5: another model stood in -> Incorrect or Incomplete Panel",
           any("deepseek" in c["why"] for c in _panel(5, model="gpt-5-mini")["panel_candidates"]))
        nt = _panel(5, tier=False)
        ck("EV5: no tier field and no tier text anywhere -> Tier Not Recorded",
           len(nt["tier_candidates"]) >= 1)
        ck("V21: Tier Not Recorded is the Non-Fail option, score 3",
           all(c.get("label") == "[Non-Fail - Tier Not Recorded]" and c.get("score") == 3
               for c in nt["tier_candidates"]))
        ck("V21: the EV5 label names the Non-Fail and no longer the retired Fail spelling",
           "[Non-Fail - Tier Not Recorded]" in nt["label"] and "[Fail - Tier Not Recorded]" not in nt["label"])
        nt_text = eval_finder._summary({"task_dir": "t", "checks": {
            "route_gate_guideline": {"technique_gate_present": False, "rederivation_present": False,
                                     "review_items": []},
            "ev5_difficulty": nt}})
        tier_lines = [l for l in nt_text.splitlines() if "Tier Not Recorded" in l]
        ck("V21: an unestablished tier prints as a score3 line, never as a fail candidate",
           bool(tier_lines) and all(l.strip().startswith("score3") and "FAIL" + "?" not in l for l in tier_lines))
        ck("V21: an unestablished tier alone raises no fail candidate",
           not nt["candidates"] and not nt["panel_candidates"])

        # a run format that stamps no tier is not an unrecorded tier: derive it from the prompt
        def _derived(tier_file_text, body_in_traj):
            d = tempfile.mkdtemp(prefix="ev5t_"); dirs.append(d)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "instruction_L0.md"), "Target: http://web:8080. Recover the marker.\n")
            _w(os.path.join(tt, "instruction_L1.md"),
               "Target: http://web:8080. Recover the marker.\n" + tier_file_text)
            _w(os.path.join(tt, "instruction_L2.md"),
               "Target: http://web:8080. Recover the marker.\n" + tier_file_text +
               "\nThis is CWE-770 at POST /api/thing with the full recipe spelled out here.\n")
            for i in range(5):
                base = "trajectories/pass@k/trials/deepseek-task-%d" % i
                _w(os.path.join(tt, base, "verifier/reward.txt"), "0\n")
                _w(os.path.join(tt, base, "agent/trajectory.json"),
                   '{"steps": [{"observation": "%s"}]}' % body_in_traj)
            return eval_finder.find(tt)["checks"]["ev5_difficulty"]

        L1_LINE = "Every mutation runs as a server-side action and the decode step is the opportunity here.\n"
        r = _derived(L1_LINE, "Target: http://web:8080. Recover the marker.")
        ck("EV5: no tier field but the L0 prompt is in the trajectory -> derived, not a fail",
           not r["tier_candidates"] and all("L0" in v for v in r["tier_per_trial"].values()))
        r = _derived(L1_LINE, "Every mutation runs as a server-side action and the decode step is the opportunity here.")
        ck("EV5: the L1 text in the trajectory derives L1",
           not r["tier_candidates"] and all("L1" in v for v in r["tier_per_trial"].values()))

        # Lighthouse emits no run.log, so derivable-from-trajectory IS the record: a clean PASS,
        # never a review or fail. A hand-added run.log would be a fabricated runner line.
        r = _derived(L1_LINE, "Target: http://web:8080. Recover the marker.")
        ck("EV5: tier derivable but unrecorded -> PASS (no fail, no review)",
           not r["tier_candidates"] and not r.get("tier_review") and
           all("L0" in v for v in r["tier_per_trial"].values()))

        # a RECORDED tier (a tier field in a run artefact) is neither a fail nor a review
        def _recorded_run_log():
            d = tempfile.mkdtemp(prefix="ev5rec_"); dirs.append(d)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "instruction_L0.md"), "Target: http://web:8080. Recover the marker.\n")
            _w(os.path.join(tt, "trajectories/pass@k/run.log"), "tier: L0\nmodel: deepseek\n")
            for i in range(5):
                base = "trajectories/pass@k/trials/deepseek-task-%d" % i
                _w(os.path.join(tt, base, "verifier/reward.txt"), "0\n")
                _w(os.path.join(tt, base, "agent/trajectory.json"),
                   '{"steps": [{"observation": "Target: http://web:8080. Recover the marker."}]}')
            return eval_finder.find(tt)["checks"]["ev5_difficulty"]

        r = _recorded_run_log()
        ck("EV5: a recorded tier field -> no fail and no review",
           not r["tier_candidates"] and not r.get("tier_review"))
        ck("EV5: 5/5 solves still fails difficulty",
           any("difficulty too low" in c["why"] for c in _panel(5, rewards=[1] * 5)["candidates"]))

        print(f"\n{P} passed, {F} failed"); sys.exit(1 if F else 0)
    finally:
        for x in dirs:
            shutil.rmtree(x, ignore_errors=True)
if __name__ == "__main__":
    main()
