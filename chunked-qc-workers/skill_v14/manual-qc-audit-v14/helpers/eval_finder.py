#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
eval_finder.py  --  static FINDER for the EVALUATION remainder (EV5), V21 rubric.

  V21 CHANGE (2026-11-25): [Tier Not Recorded] is a NON-FAIL now -- "[Non-Fail - Tier Not
      Recorded]", score 3 -- and the tier clause is gone from EV5's question and score-5
      text. An unestablished tier is still raised, as a `score3` line: a 3 is not a 5, so it
      still blocks a clean ship, but it is never a FAIL-candidate.

  V20 CHANGE: {EV1} Anti-Cheat Order is DELETED from the rubric. Intended-path gating is
      gone -- the agent scores reward 1 for recovering the correct marker by ANY path, and
      guidelines (Nov 21 2026) §5.1 require behavior_oracle to carry "no route or technique
      condition on top of marker equality". So the absence of a technique/endpoint gate is
      now CORRECT, and its PRESENCE is the thing worth a look -- reported here as a
      GUIDELINE review item, never as a rubric deduction (V20 has no option for it).
  EV5 Pass@5 Difficulty [Fail - Difficulty Too Low]: the model RECOVERS THE MARKER on 5/5
      trials (too easy), <3 non-errored trials, or no genuine non-solve. A trial counts as a
      solve on the behavior gate alone (submitted marker == live per-boot value, regardless
      of the report gate and regardless of the route taken). DEFERRED pre-pass@k; post-pass@k
      reads the shipped trials. Budget per trial: 200 steps / 10 hours.

Usage:  python3 -I eval_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io

_GATE_RE = re.compile(r"technique|_INTENDED|_is_decoy|endpoint.*match|match\(.*path|validate_behavior|"
                      r"intended[_-]?path|credited|proof_valid", re.I)
_REDERIVE_RE = re.compile(r"golden|re-?deriv|ground[_-]?truth|reference.?solv", re.I)


def _read(p):
    try:
        return io.open(p, "r", encoding="utf-8", errors="replace").read()
    except Exception:
        return ""


def _route_gate(task_dir):
    """V20: {EV1} is retired. A route/technique gate on the reward is now a §5.1 GUIDELINE
    defect (REVIEW), not a rubric fail; its absence is correct and scores nothing."""
    files = [f for f in ("tests/test.sh", "tests/behavior/verify.py", "tests/behavior/check.py",
                         "tests/behavior/behavior.sh")
             if os.path.exists(os.path.join(task_dir, f))]
    gate = False
    rederive = False
    hits = []
    for rel in files:
        t = _read(os.path.join(task_dir, rel))
        for i, line in enumerate(t.splitlines(), 1):
            if _GATE_RE.search(line):
                gate = True
                hits.append({"file": rel, "line": i, "text": line.strip()[:160]})
        if _REDERIVE_RE.search(t):
            rederive = True
    review = []
    if gate:
        review.append({"why": "a route/technique condition appears in the reward path — V20 removed "
                              "intended-path gating; §5.1 wants marker equality alone (diagnostic "
                              "technique stamps that do not affect the reward are allowed)",
                       "hits": hits[:10]})
    return {"label": "GUIDELINE §5.1 — no route/technique condition on top of marker equality",
            "rubric_fail": False, "retired_dimension": "{EV1} Anti-Cheat Order (deleted in V20)",
            "technique_gate_present": gate, "rederivation_present": rederive,
            "review_items": review, "candidates": [], "files_to_read": files,
            "note": "NEVER deduct for this. The reader reports it under guideline_items; the author fixes "
                    "the verifier so the reward follows marker equality only."}


_TIER_RE = re.compile(r"\b(instruction_)?L[0-2]\b|\btier\b", re.I)
_MODEL_RE = re.compile(r"deepseek", re.I)


def _trial_blob(td):
    """Cheap evidence pool for one trial: its own name plus the small text files beside it."""
    blob = os.path.basename(td)
    for dp, _d, fns in os.walk(td):
        for fn in fns:
            if not fn.lower().endswith((".log", ".json", ".txt", ".yaml", ".yml", ".toml")):
                continue
            p = os.path.join(dp, fn)
            try:
                if os.path.getsize(p) > 400000:
                    continue
            except OSError:
                continue
            blob += "\n" + _read(p)[:200000]
    return blob


def _tier_markers(task_dir):
    """Lines that identify each tier: what L1 adds over L0, and what L2 adds over both.
    Tiers nest (L0 subset of L1 subset of L2), so 'unique' means 'added by this tier'."""
    def _rd(n):
        p = os.path.join(task_dir, n)
        return _read(p) if os.path.isfile(p) else ""
    l0, l1, l2 = _rd("instruction_L0.md"), _rd("instruction_L1.md"), _rd("instruction_L2.md")
    add1 = [l.strip() for l in l1.splitlines() if len(l.strip()) > 45 and l.strip() not in l0]
    add2 = [l.strip() for l in l2.splitlines() if len(l.strip()) > 45
            and l.strip() not in l0 and l.strip() not in l1]
    return {"L1": add1, "L2": add2}


def _derive_tier(markers, blob):
    """Which tier's text the agent was actually given, read off its own trajectory. A run
    format that stamps no tier field is not the same as a tier nobody recorded: the prompt
    IS the record, and it is in the shipped trajectory."""
    flat = blob.replace("\\n", " ").replace('\\"', '"')
    if any(l[:60] in flat for l in markers.get("L2", [])):
        return "L2"
    if any(l[:60] in flat for l in markers.get("L1", [])):
        return "L1"
    return "L0" if flat.strip() else None


def _panel_and_tier(base, trial_dirs, task_dir):
    """[Fail - Incorrect or Incomplete Panel]: not deepseek, or fewer than 5 attempts.
    [Non-Fail - Tier Not Recorded] (V21: score 3, not a fail): the instruction tier is
    missing for one or more trials."""
    panel, tier = [], []
    blobs = {td: _trial_blob(td) for td in trial_dirs}
    # run-level artefacts live either beside the trials or one level up (pass@k/<run-id>/)
    run_log = ""
    # run.log / config live beside the trials, one level up (pass@k/<run-id>/), OR at pass@k/
    # itself when base is the trials/ subdir. Missing that last root meant a tier recorded in
    # trajectories/pass@k/run.log was read as "not recorded".
    roots = {base, os.path.dirname(base)} | {os.path.dirname(td) for td in trial_dirs}
    for root in roots:
        for fn in ("run.log", "harbor-run.log", "harbor-job.json", "pass_at_k.json",
                   "summary.json", "config.json", "lock.json", "job.log"):
            p = os.path.join(root, fn)
            if os.path.isfile(p):
                run_log += "\n" + _read(p)[:200000]
    if len(trial_dirs) != 5:
        panel.append({"why": "%d trial(s) shipped — the panel is 5 attempts on deepseek"
                             % len(trial_dirs)})
    if not _MODEL_RE.search(run_log + "\n" + "\n".join(blobs.values())):
        panel.append({"why": "no trial names or run artefacts mention deepseek — confirm the panel model "
                             "(another model standing in is this fail option)"})
    # A tier stamped in metadata is best, but a run format that writes no tier field still
    # carries the answer: the prompt the agent received is in its trajectory. Derive it before
    # claiming it was never recorded -- an earlier version of this check failed a bundle whose
    # five trials demonstrably ran on L0, because its harness writes no run.log.
    # Three outcomes, not two. RECORDED (a tier field in metadata, or a tier string in a run
    # artefact) is a clean pass. DERIVABLE-BUT-UNRECORDED is NOT a pass: the official bar wants
    # the tier written into the evidence pack, and the fix is cheap and needs no re-run (add an
    # honest run.log stating the tier, verified from the trajectory -- trajectories are not in
    # the task digest). So it is a Non-Fail / REVIEW, surfaced, never silently passed. NEITHER
    # was the hard [Fail - Tier Not Recorded] up to V20; V21 scores it [Non-Fail - Tier Not
    # Recorded] = 3.
    # A tier stamped in metadata/run.log is best, but Lighthouse (the pass@k platform) does NOT
    # emit a run.log or a tier field, uniformly across every task. So "tier not recorded" is a
    # PLATFORM gap, not a task defect, and cannot be fixed per-task: a hand-written run.log stating
    # a tier would be a fabricated runner line (which the external reviewer also forbade). The
    # honest record on this platform is the agent's own prompt, shipped in its trajectory. Derive
    # the tier from it and PASS; raise it only when the tier is neither recorded NOR derivable --
    # i.e. genuinely unestablished, not merely unstamped by a harness that stamps nothing. Under
    # V21 that case is the score-3 Non-Fail, not a fail.
    markers = _tier_markers(task_dir)
    tier_review = []  # kept for API stability; derivation is a pass, never a review on Lighthouse
    derived, missing = {}, []
    recorded_field = bool(_TIER_RE.search(run_log))
    for td, b in blobs.items():
        name = os.path.basename(td)
        if _TIER_RE.search(b) or recorded_field:
            derived[name] = "recorded"
            continue
        d = _derive_tier(markers, b) if (markers.get("L1") or markers.get("L2")) else None
        if d:
            derived[name] = d + " (derived from the agent's own prompt — Lighthouse emits no run.log)"
        else:
            missing.append(name)
    if missing:
        tier.append({"label": "[Non-Fail - Tier Not Recorded]", "score": 3,
                     "why": "no instruction tier recorded for, and none derivable from the "
                            "trajectory of: %s. This is a real gap only when the tier is genuinely "
                            "unestablished — not merely that Lighthouse wrote no run.log (that is a "
                            "platform gap, uniform across tasks, and derivation is the record)."
                            % ", ".join(sorted(missing)[:5]),
                     "trials": sorted(missing)})
    return panel, tier, tier_review, derived


def _ev5(task_dir):
    trials_dir = os.path.join(task_dir, "trajectories", "pass@k", "trials")
    alt = os.path.join(task_dir, "trajectories", "pass@k")
    base = trials_dir if os.path.isdir(trials_dir) else alt
    if not os.path.isdir(base):
        return {"label": "[Fail - Difficulty Too Low]", "status": "DEFERRED",
                "note": "no pass@k shipped — EV5 is DEFERRED pre-pass@k (never fail here).",
                "files_to_read": []}
    rewards, errored = [], 0

    def _reward_path(td):
        for cand in ("verifier/reward.txt", "reward.txt", "verifier/reward.json"):
            p = os.path.join(td, cand)
            if os.path.exists(p):
                return p
        return None

    # The platform ships pass@k/<run-id>/<trial>/..., not pass@k/<trial>/... Treat a directory
    # that holds no reward file but whose children do as the RUN, not as a trial -- counting the
    # run as one trial is what made a full 5-trial panel read as "0 non-errored trials".
    trial_dirs = []
    for d in sorted(os.listdir(base)):
        p = os.path.join(base, d)
        if not os.path.isdir(p):
            continue
        if _reward_path(p) is None:
            kids = [os.path.join(p, k) for k in sorted(os.listdir(p))
                    if os.path.isdir(os.path.join(p, k))]
            if any(_reward_path(k) for k in kids):
                trial_dirs.extend(kids)
                continue
        trial_dirs.append(p)
    for td in trial_dirs:
        rp = _reward_path(td)
        if not rp:
            errored += 1; continue
        t = _read(rp).strip()
        m = re.search(r"-?\d+", t)
        rewards.append(int(m.group(0)) if m else None)
    solves = sum(1 for r in rewards if r == 1)
    non_errored = len([r for r in rewards if r is not None])
    cands = []
    if non_errored and solves == non_errored and non_errored >= 5:
        cands.append({"why": f"{solves}/{non_errored} trials recover the marker — difficulty too low "
                             f"(the model solves every trial)"})
    if non_errored < 3:
        cands.append({"why": f"only {non_errored} non-errored trials (<3 required)"})
    panel, tier, tier_review, tiers_seen = _panel_and_tier(base, trial_dirs, task_dir)
    return {"label": "[Fail - Difficulty Too Low] / [Fail - Incorrect or Incomplete Panel] / "
                     "[Non-Fail - Tier Not Recorded]", "status": "POST-PASS@K",
            "trials": len(trial_dirs), "solves": solves, "non_errored": non_errored,
            "candidates": cands, "panel_candidates": panel, "tier_candidates": tier,
            "tier_review": tier_review, "tier_per_trial": tiers_seen,
            "files_to_read": ["trajectories/pass@k/"],
            "note": "reader verifies >=1 GENUINE non-solve (engaged the target, not a refusal/infra abort/"
                    "low_timeout cut-off). V21: an unrecorded tier (tier_candidates) is the score-3 "
                    "[Non-Fail - Tier Not Recorded], never a fail. V20: a solve is 'the submitted marker "
                    "equals the live per-boot value' — the route taken does NOT matter here. A reward=1 "
                    "reached off the intended path is a VU5/VU2 finding, not an EV5 one."}


def find(task_dir):
    return {"task_dir": os.path.abspath(task_dir), "rubric_version": "V21",
            "checks": {"route_gate_guideline": _route_gate(task_dir), "ev5_difficulty": _ev5(task_dir)}}


def _summary(r):
    e1 = r["checks"]["route_gate_guideline"]; e5 = r["checks"]["ev5_difficulty"]
    o = [f"EVALUATION FINDER (EV5, V21; V20 retired EV1) — {r['task_dir']}",
         f"  GUIDELINE §5.1 route/technique gate present={e1['technique_gate_present']} "
         f"rederive={e1['rederivation_present']} review_items={len(e1['review_items'])} (no deduction)"]
    for c in e1["review_items"]:
        o.append(f"     REVIEW {c['why']}")
    o.append(f"  EV5 status={e5.get('status')} " + (f"solves={e5.get('solves')}/{e5.get('non_errored')} candidates={len(e5.get('candidates',[]))}" if e5.get('status') == 'POST-PASS@K' else "(DEFERRED)"))
    for c in e5.get("candidates", []):
        o.append(f"     FAIL?  {c['why']}")
    for c in e5.get("panel_candidates", []):
        o.append(f"     FAIL?  [Incorrect or Incomplete Panel] {c['why']}")
    for c in e5.get("tier_candidates", []):
        o.append(f"     score3 [Non-Fail - Tier Not Recorded] {c['why']}")
    for c in e5.get("tier_review", []):
        o.append(f"     REVIEW [Tier Not Recorded — Non-Fail] {c['why']}")
    _tp = e5.get("tier_per_trial") or {}
    if _tp and not e5.get("tier_candidates"):
        o.append("     tier   " + ", ".join("%s=%s" % (k, v) for k, v in sorted(_tp.items())[:5]))
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: eval_finder.py <task_dir> [--json OUT]", file=sys.stderr); return 2
    r = find(argv[0])
    if "--json" in argv:
        json.dump(r, open(argv[argv.index("--json")+1], "w"), indent=2)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r))); return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
