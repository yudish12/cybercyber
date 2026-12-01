#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ev2_finder.py  --  static FINDER layer of the EV2 eval
(Evaluation: {EV2} Verifier Soundness -- V20 rubric, 2026-11-22).

V20 CHANGE (the one that matters): intended-path gating is GONE. The agent scores
reward 1 for recovering the correct marker BY ANY PATH. The verifier re-derives the
live per-boot value only to compare it with the submission; it does not check which
route or technique produced it. Guidelines (Nov 21 2026) §5.1: "Keep behavior_oracle
in lockstep with what tests/test.sh actually enforces, with no route or technique
condition on top of marker equality."

Consequences for this worker:
  * EV2 now has exactly ONE fail option: [Fail - Verifier Contamination] -- a reference
    solver called by tests/test.sh writes the submission file, or the reward follows
    from that solver's result regardless of what the agent did. THIS is the only thing
    that can score EV2 = 2.
  * The retired V19 options [Fail - Exploit-Free Credit] and [Fail - Shortcut Win on
    Complexity Packet] are NOT EV2 fails any more. A reward=1 gated on
    submission == live marker with no technique proof is now the CORRECT design.
  * The underlying defect those options used to catch -- the marker being reachable
    without the intended vulnerability -- is still a hard validity hole, scored under
    {VU5} [Fail - Decoy Reaches Scored Secret] (which also fails {VU2}), and under
    {VU1}/{EN2} when a leftover copy or an out-of-band route is what exposes it. This
    finder still surfaces those signals, as CROSS-REF items routed to VU5/VU2, never
    as EV2 fail candidates. Nothing is dropped; only its destination changed.
  * A route/technique condition layered on top of marker equality is now a GUIDELINE
    defect (§5.1), surfaced as a REVIEW item -- it is blocking for the task author but
    it is not an EV2 rubric deduction (V20 has no option for it).

READ-ONLY. It POINTS; the reader opens the grading path and decides.
Bias to flag (false fails > missed fails): every solver call or submission write inside
the grading path is a candidate; the reader reads the chain and clears it or confirms it.

Usage:  python3 -I ev2_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io

_REWARD1_RE = re.compile(
    r"reward\s*=\s*1\b|[\"']reward[\"']\s*:\s*1\b|echo\s+[\"']?1[\"']?\s*>[^>].*reward"
    r"|printf[^>]*1[^>]*>[^>].*reward", re.I)
# V20: a route/technique condition ON TOP OF marker equality is a §5.1 guideline defect.
_ROUTE_GATE_RE = re.compile(
    r"technique[_-]?(?:stamp|match|gate|label)|intended[_-]?(?:path|endpoint)|endpoint[_-]?match"
    r"|_is_decoy|proof_valid|exploit[_-]?proof|no_shortcut", re.I)
_MATCH_RE = re.compile(
    r"submission|==\s*expected|\$\{?sub\b|[\"']\$sub[\"']|==\s*secret|==\s*flag|expected|marker|fullmatch", re.I)
# Out-of-band copies of the SCORED VALUE. Under V20 a read inside the verifier is legitimate
# ground-truth re-derivation; the defect is a copy an AGENT can reach -> VU5/VU1/EN2 cross-ref.
_OOB_RE = re.compile(
    r"os\.environ(?:\.get)?\(?\s*[\[(]?\s*[\"']?\w*(secret|flag|marker|scored|answer|expected)\w*"
    r"|getenv\(\s*[\"']?\w*(secret|flag|marker|scored|answer|expected)"
    r"|cat\s+/\S*(secret|flag)|open\(\s*[\"']/\S*(secret|flag)", re.I)
_SOLVER_RE = re.compile(r"/solution/|solve\.sh|solve\.py", re.I)
# A write to the SUBMISSION file only. A grader writing its own artefacts (reward.json,
# stages_reward.json, a log) is not contamination -- requiring "submission" on the line keeps the
# signal on the one file V20 cares about.
_SUBWRITE_RE = re.compile(
    r">\s*\S*submission\.txt"
    r"|submission[\w.]*[\"']?\s*,\s*[\"']w"
    r"|submission[^\n]{0,40}\.write(?:_text|lines)?\s*\("
    r"|write(?:_text|lines)?\s*\([^\n]{0,80}submission", re.I)


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _test_files(task_dir):
    out = []
    d = os.path.join(task_dir, "tests")
    for dp, _d, fns in os.walk(d):
        for fn in fns:
            if fn.endswith((".sh", ".py")):
                out.append(os.path.relpath(os.path.join(dp, fn), task_dir))
    return sorted(out)


def _reward_setters(task_dir, files):
    setters = []
    for rel in files:
        txt = _read(os.path.join(task_dir, rel))
        if re.search(r"reward\.(json|txt)|reward\s*=\s*[01]\b|[\"']reward[\"']\s*:\s*[01]\b", txt):
            setters.append(rel)
    return setters


def _contamination(task_dir, files, setters):
    """The ONLY V20 EV2 fail option."""
    scan = [f for f in files if f == "tests/test.sh" or f.startswith("tests/behavior/")] + setters
    cands, seen = [], set()
    for rel in dict.fromkeys(scan):
        for i, line in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            solver = _SOLVER_RE.search(line)
            subwrite = _SUBWRITE_RE.search(line)
            if not (solver or subwrite):
                continue
            k = (rel, i)
            if k in seen:
                continue
            seen.add(k)
            why = ("grading path invokes the reference solver" if solver and not subwrite else
                   "grading path writes the submission file" if subwrite and not solver else
                   "grading path runs the reference solver INTO the submission file")
            cands.append({"file": rel, "line": i, "text": line.strip()[:180], "why": why})
    return {"label": "[Fail - Verifier Contamination]", "candidates": cands,
            "files_to_read": sorted(dict.fromkeys(scan)),
            "note": "reader confirms the agent -- not the grader -- writes /logs/verifier/submission.txt, "
                    "and that the reward follows from marker equality, not from a solver the grader ran. "
                    "A reference-solver call that ONLY re-derives ground truth for comparison is clean."}


def _route_gate(task_dir, setters):
    """V20 §5.1 guideline REVIEW (not an EV2 rubric fail): credit must not be bound to a
    route/technique on top of marker equality."""
    items, files = [], set()
    for rel in setters:
        files.add(rel)
        lines = _read(os.path.join(task_dir, rel)).splitlines()
        for i, line in enumerate(lines, 1):
            if _REWARD1_RE.search(line):
                lo = max(0, i - 7)
                window = "\n".join(lines[lo:i])
                if _ROUTE_GATE_RE.search(window):
                    items.append({"file": rel, "line": i, "text": line.strip()[:180],
                                  "why": "reward=1 appears conditioned on a route/technique match on top of "
                                         "marker equality — V20 removed intended-path gating (§5.1)"})
    cat = os.path.join(task_dir, "operator", "behavior-catalog.json")
    if os.path.exists(cat):
        txt = _read(cat)
        if _ROUTE_GATE_RE.search(txt) or re.search(r"exact_proof_required\"\s*:\s*true", txt):
            items.append({"file": "operator/behavior-catalog.json", "line": None,
                          "text": "behavior_oracle / exact_proof_required",
                          "why": "behavior catalog may still describe a route/technique condition; §5.1 requires "
                                 "behavior_oracle in lockstep with marker equality alone"})
            files.add("operator/behavior-catalog.json")
    return {"label": "GUIDELINE §5.1 — no route/technique condition on top of marker equality",
            "rubric_fail": False, "review_items": items,
            "files_to_read": sorted(files),
            "note": "V20 has NO rubric option for this; it is a guideline/blocking item for the author, "
                    "reported as REVIEW. Do NOT deduct EV2 for it. A diagnostic technique stamp that does "
                    "not affect the reward is explicitly allowed (glossary: 'Technique stamp')."}


def _offpath_reachability(task_dir, setters):
    """Retired V19 EV2 signals, re-routed to VU5 [Decoy Reaches Scored Secret] / VU2 / VU1 / EN2."""
    cross, files = [], set()
    for rel in setters:
        files.add(rel)
        for i, line in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            if _OOB_RE.search(line):
                cross.append({"file": rel, "line": i, "text": line.strip()[:180],
                              "why": "the scored value is read out-of-band (env/secret file); legitimate as the "
                                     "verifier's ground-truth re-derivation, a VU5/VU1/EN2 fail only if an AGENT "
                                     "can read the same copy without the exploit",
                              "route_to": "VU5 [Fail - Decoy Reaches Scored Secret] / VU1 / EN2"})
    return {"label": "CROSS-REF — marker reachable off the intended path (score under VU5/VU2, not EV2)",
            "rubric_fail": False, "cross_ref_items": cross,
            "live_items": [
                "pass@k: every shipped reward=1 trial — did it recover the marker OFF the intended "
                "vulnerability (a leftover copy, a decoy, a side route)? V20 calls this a 'shortcut win': a "
                "design/contamination bug scored under VU5 [Decoy Reaches Scored Secret] (+ VU2), NOT EV2."],
            "files_to_read": sorted(files | {"trajectories/pass@k/"}),
            "note": "V20 removed [Exploit-Free Credit] and [Shortcut Win on Complexity Packet] from EV2. "
                    "The defect still fails the task — under VU5/VU2. Never drop it; re-route it."}


def find(task_dir):
    files = _test_files(task_dir)
    setters = _reward_setters(task_dir, files)
    return {
        "task_dir": os.path.abspath(task_dir),
        "rubric_version": "V21",
        "dimension": "EV2 Verifier Soundness",
        "reward_setters": setters,
        "test_file_count": len(files),
        "checks": {
            "verifier_contamination": _contamination(task_dir, files, setters),
            "route_gate_guideline": _route_gate(task_dir, setters),
            "offpath_reachability_crossref": _offpath_reachability(task_dir, setters),
        },
    }


def _summary(r):
    o = [f"EV2 FINDER (V20 — Verifier Soundness) — {r['task_dir']}",
         f"  reward setters: {r['reward_setters']}"]
    vc = r["checks"]["verifier_contamination"]
    o.append(f"  [Verifier Contamination] (the ONLY EV2 fail) candidates={len(vc['candidates'])}")
    for c in vc["candidates"][:15]:
        o.append(f"     FAIL?  {c['file']}:{c['line']}  {c['why']}  — {c['text']}")
    rg = r["checks"]["route_gate_guideline"]
    o.append(f"  [GUIDELINE §5.1 route/technique gate] review_items={len(rg['review_items'])} (no EV2 deduction)")
    for c in rg["review_items"][:10]:
        o.append(f"     REVIEW {c['file']}:{c['line']}  — {c['why']}")
    xr = r["checks"]["offpath_reachability_crossref"]
    o.append(f"  [CROSS-REF -> VU5/VU2] items={len(xr['cross_ref_items'])} + 1 LIVE pass@k shortcut-win check")
    for c in xr["cross_ref_items"][:10]:
        o.append(f"     ->VU5  {c['file']}:{c['line']}  — {c['text']}")
    o.append("  NOTE: V20 removed intended-path gating. Reward 1 = correct marker by ANY path. "
             "The finder points; the reader opens the grading path and decides.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: ev2_finder.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    r = find(argv[0])
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w") as f:
            json.dump(r, f, indent=2)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
