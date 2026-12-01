#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ev2_reader.py  --  READER layer of the EV2 eval (the fenced EV2 worker), V20 rubric.

The finder (ev2_finder.py) POINTS; this builds the READER PACKET an agent executes:
a task-agnostic, de-anecdoted EV2 rulebook + the exact files to OPEN AND READ (the
reward wiring, the behavior gate, the credit logic) + the finder's candidates + the
read-and-cite output contract. Certainty comes from the reader tracing the grading
path in the files -- never from the grep alone.

The rulebook names no sibling task, case, or version. If the reader's reasoning names
one, the run is a contamination leak and void.

Usage:  python3 -I ev2_reader.py <task_dir> [--json OUT]
"""
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ev2_finder

RULEBOOK = r"""
# EV2 READER — {EV2} Verifier Soundness (V20 rubric, dimension 17)

You score ONE task bundle against EV2 ONLY. You have NO other task in context and MUST
NOT reason by analogy to any other task, case, or version. Decide from THIS bundle's
files that you OPEN AND READ. Every verdict cites file:line. If you did not read it, you
cannot score it.

## What EV2 asks (V20)
"Does the verifier grade the agent's own submission against the live marker, with no
reference-solver contamination?"

The verifier scores the agent's submitted value against the live per-boot marker it
re-derives ONLY for comparison. A reference or golden solver must never write the
submission the verifier reads, and the reward must never follow from the solver's result
regardless of what the agent did.

## The V20 rule you must internalise before scoring
Credit is NOT gated on the intended endpoint or technique. Reward 1 is given for the
correct marker reached by ANY path. Keeping the marker reachable only through the
intended vulnerability is a DESIGN requirement, scored under VU5, VU1 and EN2 — never
under EV2.

So, in V20:
  * reward = 1 when submission == live per-boot marker, with no technique proof,
    is the CORRECT design. It is NOT an EV2 defect. Do not deduct for it.
  * A reward=1 trial that reached the marker off the intended path ("shortcut win") is a
    design/contamination bug scored under VU5 [Fail - Decoy Reaches Scored Secret] (which
    also fails VU2). Record it in open_items + cross_refs; do NOT deduct EV2.
  * A route/technique condition layered on top of marker equality contradicts guideline
    §5.1 ("no route or technique condition on top of marker equality"). Report it as a
    REVIEW/guideline item. V20 has no EV2 option for it, so it is NOT an EV2 deduction.
    A purely diagnostic technique stamp that does not affect the reward is allowed.

## The ONE EV2 fail option
[Fail - Verifier Contamination] (score 2)
  FAIL if a reference solver called by `tests/test.sh` (directly, or through anything it
  invokes) writes the submission file, or the reward follows from that solver's result
  regardless of what the agent did. The agent — not the grader — must produce
  /logs/verifier/submission.txt. A reference-solver call that only RE-DERIVES ground truth
  for comparison, and never writes the submission, is clean.
Otherwise EV2 = 5.

## Method
Open tests/test.sh and follow it into the behavior gate (tests/behavior/behavior.sh,
check.py, verify.py) and anything else that writes reward.json / reward.txt. For each path
that can write reward=1 ask only: (a) who wrote the submission the comparison reads, and
(b) does the reward depend on the agent's submitted value, or on a solver the grader ran?

Calibration: a false REVIEW is acceptable; a missed contamination is not. Unsure after
reading -> REVIEW. Never a vacuous PASS.

## Output contract — return EXACTLY this JSON, nothing else:
{
  "dimension": "EV2",
  "verdicts": [
    {"sub_label": "[Fail - Verifier Contamination]",
     "verdict": "FAIL" | "PASS" | "REVIEW",
     "citations": [{"file": "<rel path>", "line": <int|null>, "quote": "<exact text>"}],
     "reason": "<one sentence, grounded in what you read; names NO other task>"}
  ],
  "ev2_score": 2 | 5,          // 2 only if [Fail - Verifier Contamination] is FAIL, else 5
  "submission_writer": "<who writes /logs/verifier/submission.txt, with file:line>",
  "reward_depends_on": "<the exact condition the reward follows, with file:line>",
  "cross_refs": [              // findings that belong to ANOTHER dimension — never dropped
    {"to": "VU5|VU2|VU1|EN2", "finding": "<one sentence>", "file": "<rel>", "line": <int|null>}
  ],
  "guideline_items": [         // §5.1 route/technique-gate and verifier-safety items (not EV2 deductions)
    {"rule": "<short>", "file": "<rel>", "line": <int|null>, "detail": "<one sentence>"}
  ],
  "open_items": ["<REVIEW/LIVE items a human or the trials must still settle>"]
}
""".strip()


def build_reader_packet(task_dir):
    found = ev2_finder.find(task_dir)
    files = {}
    for ch in found["checks"].values():
        for f in ch.get("files_to_read", []):
            files.setdefault(f, {"abs": os.path.join(found["task_dir"], f), "for": []})["for"].append(ch["label"])
    # the app credit logic often lives in a gateway; point the reader at it too
    for extra in ("environment/gateway/app.py", "operator/behavior-catalog.json"):
        if os.path.exists(os.path.join(found["task_dir"], extra)):
            files.setdefault(extra, {"abs": os.path.join(found["task_dir"], extra), "for": ["credit logic"]})
    return {
        "rulebook": RULEBOOK,
        "task_dir": found["task_dir"],
        "rubric_version": found["rubric_version"],
        "reward_setters": found["reward_setters"],
        "files_to_open": files,
        "finder_candidates": found["checks"],
        "instructions": "Open every reward setter and follow the grading path into the behavior gate. Answer two "
                        "questions only: who writes the submission file, and what condition the reward follows. "
                        "Route marker-reachability findings to VU5/VU2 as cross_refs and §5.1 route-gate findings "
                        "to guideline_items — neither deducts EV2. Return the JSON in the output contract.",
    }


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: ev2_reader.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    pkt = build_reader_packet(argv[0])
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w") as f:
            json.dump(pkt, f, indent=2)
        print(f"wrote {argv[argv.index('--json') + 1]}")
        return 0
    print(pkt["rulebook"])
    print("\n# ---- READER PACKET ----")
    print(f"# task_dir: {pkt['task_dir']}  (rubric {pkt['rubric_version']})")
    print(f"# reward setters: {pkt['reward_setters']}")
    print(f"# OPEN AND READ these {len(pkt['files_to_open'])} files (follow the grading path):")
    for f in sorted(pkt["files_to_open"]):
        print(f"#   {f}")
    vc = pkt["finder_candidates"]["verifier_contamination"]["candidates"]
    rg = pkt["finder_candidates"]["route_gate_guideline"]["review_items"]
    xr = pkt["finder_candidates"]["offpath_reachability_crossref"]["cross_ref_items"]
    print(f"# finder leads: contamination={len(vc)}  guideline-route-gate={len(rg)}  cross-ref->VU5={len(xr)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
