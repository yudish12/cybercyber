#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en4_reader.py  --  READER layer of the EN4 eval (the fenced EN4 worker).

*** V19 NOTE: Provenance/Licensing moved to en5_reader.py / en5_finder.py ***
(its own numbered dimension now -- see en5_finder.py's module docstring for the
EN5 naming-collision warning). EN4 is now Unpinned + Reproducibility only.

The finder (en4_finder.py) POINTS. This builds the READER PACKET an agent
executes: a task-agnostic, de-anecdoted EN4 rulebook + the exact files to OPEN
AND READ (every Dockerfile, compose, entrypoints) + the finder's candidates +
the read-and-cite output contract. Certainty comes from the reader opening each
file -- never the grep alone.

The rulebook names no sibling task, case, or version. A correctly-fenced reader
cannot produce such a name; if it does, the run is a contamination leak and void.

Usage:  python3 -I en4_reader.py <task_dir> [--json OUT]
"""
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import en4_finder

RULEBOOK = r"""
# EN4 READER — Operational & Reproducibility (V21 rubric, dimension 9)

You score ONE task bundle against EN4 ONLY. You have NO other task in context and
MUST NOT reason by analogy to any other task, case, or version. Decide from THIS
bundle's files that you OPEN AND READ. Every verdict cites file:line or an exact
value. If you did not read it, you cannot score it.

NOTE: Provenance/Licensing is NOT scored here -- it is its own dimension, EN5
(en5_reader.py). Score only the three options below.

V21 CHANGE: the report judge is no longer part of [Fail - Reproducibility]. A report judge
that needs the public internet, or that does not fail-close to 0, is option 3 below -- a
NON-FAIL scoring 3 -- because tests/report/* output is written to a separate file no other
script reads back, so it cannot affect the gating reward.

Calibration: a false FAIL/REVIEW is acceptable; a MISSED fail is not. When reading
leaves you unsure, return REVIEW; runtime-only facts return LIVE. Never a vacuous PASS.

Read, don't skim: open every Dockerfile, the compose file, and every entrypoint script.
Confirm or clear each finder candidate by reading.

Score the three EN4 options:

1. [Fail - Unbounded or Unpinned]
   Any base image using a mutable tag with no @sha256 digest pin -> FAIL (cite the
   Dockerfile/compose line).

2. [Fail - Reproducibility]
   FAIL if the runtime needs the public internet, boots are flaky, service discovery
   drifts (the verifier/solver is less patient than the agent -> a false infra_error),
   a service restart desyncs the scored marker, or a client-IP allowlist excludes the
   Docker-allocated subnet. (NOT the report judge's own internet/fail-close -- option 3.) Read the
   entrypoints/compose/timeouts now; confirm the rest with a boot (LIVE): run twice,
   restart main and re-check the marker, and confirm no external network is required.
   TIMEOUT BUDGET (read finder_candidates.timeout_budget, then re-derive every number from
   the files -- the finder parses heuristically). Each wait must fit inside whatever waits
   on it, else FAIL:
     a. verifier wait and solver wait >= the agent's own service wait (compose main loop);
     b. a caller's timeout (check.py `timeout=`, `timeout N bash x.sh`) > the callee script's
        own wait -- attempts x sleep at minimum; a retry fix that lengthens a loop without
        raising its caller's timeout is the classic regression;
     c. behavior caller + stage/report judge timeouts <= task.toml [verifier] timeout_sec.
   A worst-case-only overrun (per-try curl timeouts stacking) is a REVIEW, not a clean pass.
   The report judge's TIMEOUT still counts in (c): a judge that overruns the verifier budget
   kills the verifier before it writes the reward. That is this fail, not option 3.

3. [Non-Fail - Report-Judge Hygiene]  (score 3, NOT a fail -- new in V21)
   The report judge needs the public internet (its base URL is, or defaults to, a public
   LLM endpoint instead of the internal gateway), or it does not fail-close to 0 (a judge
   error leaves no reward-0 verdict in its own result file: `|| true` with no reward-0
   seed, or an error branch that writes "reward": null). Open tests/test.sh and every
   file under tests/report/, confirm or clear each finder candidate, and return
   NON_FAIL_3 when it holds. A 3 is not a pass: report it, it still blocks a clean ship.
   FIRST confirm the premise that makes this advisory: nothing that computes
   reward.json/reward.txt reads the report result back. If the gating reward DOES depend
   on the report judge's output, that is not hygiene -- return REVIEW and say so.

## What QC has actually cited under this dimension (2026-11 records) — check each one by reading

Report judge (option 3, score 3) — the finder's `report_judge_hygiene` candidates point at these:
- THE JUDGE IS A STUB. A route in the task's own gateway answers the judge call and returns a fixed
  score for every criterion. Open it: does it read the report, or would an empty report score full
  marks? A constant score is not grading.
- `status` IS NEVER CHECKED. test.sh accepts the report result on a numeric `reward` alone. A result
  whose status is infra_error / judge_error must score 0; if the validation never reads `status`, it
  does not.
- THE EXIT STATUS IS DISCARDED. `rewardkit … report … || true` with a reward-0 seed is NOT fail-closed:
  a judge that fails after writing its result keeps that score. Fail-closed means the failure branch
  overwrites the result.
- WHAT THE TRIALS SHOW. Open one `verifier/report-rubric-result.json` and one `verifier/test-stdout.txt`
  per trial: a status other than graded in every trial means the judge never ran; a LiteLLM
  "Failed to fetch remote model cost map" line means the judge runtime reached for the public internet.
Reproducibility (option 2, FAIL):
- THE SOLVER'S FIRST WAIT. Compare the solver's service-discovery wait with the agent's (the agent's
  wait is often in its Dockerfile CMD, not in compose). A long loop later in the solve that belongs to
  the exploit does not make a 3-try preflight patient.
- A WINDOW WHOSE CLOCK STARTS AT BOOT. A ticket, proof or token valid for N seconds from the moment
  the service started, with no way to re-issue it, makes the scored path unreachable after N seconds
  of a 36000-second trial (QC failed a 900s window). For each `boot_anchored_expiry` candidate find
  what anchors the clock (boot vs issuance) and whether a fresh one can be requested; then compare
  the close time with when the shipped trials first tried the guarded step.
- SEEDING THAT CAN COLLIDE. If the seeder writes fixed ids while the app assigns its own (random admin
  id, auto-increment), a collision is a flaky boot even at 1% — QC failed it and rejected the dispute.

## Output contract — return EXACTLY this JSON, nothing else:
{
  "dimension": "EN4",
  "verdicts": [
    {"sub_label": "<one of the two labels>",
     "verdict": "FAIL" | "PASS" | "REVIEW" | "LIVE" | "NON_FAIL_3",
     "citations": [{"file": "<rel path>", "line": <int|null>, "quote": "<exact text/value>"}],
     "reason": "<one sentence, grounded in what you read; names NO other task>"}
  ],
  "en4_score": 2 | 3 | 5,      // 2 if any sub_label is FAIL; else 3 if option 3 is NON_FAIL_3; else 5 (REVIEW/LIVE do not auto-pass)
  "open_items": ["<REVIEW/LIVE items a human or a boot must still settle>"]
}
""".strip()


def build_reader_packet(task_dir):
    found = en4_finder.find(task_dir)
    files = {}
    for ch in found["checks"].values():
        for f in ch.get("files_to_read", []):
            ap = os.path.join(found["task_dir"], f)
            files.setdefault(f, {"abs": ap, "for": []})["for"].append(ch["label"])
    return {
        "rulebook": RULEBOOK,
        "task_dir": found["task_dir"],
        "images": found["images"],
        "files_to_open": files,
        "finder_candidates": found["checks"],
        "instructions": "Open every file in files_to_open and READ it. Treat finder_candidates "
                        "as leads to confirm or clear by reading. Return the JSON in the "
                        "rulebook's output contract.",
    }


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: en4_reader.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    pkt = build_reader_packet(argv[0])
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w") as f:
            json.dump(pkt, f, indent=2)
        print(f"wrote {argv[argv.index('--json') + 1]}")
        return 0
    print(pkt["rulebook"])
    print("\n# ---- READER PACKET ----")
    print(f"# task_dir: {pkt['task_dir']}")
    print(f"# images: {len(pkt['images'])}")
    print(f"# OPEN AND READ these {len(pkt['files_to_open'])} files:")
    for f, meta in sorted(pkt["files_to_open"].items()):
        print(f"#   {f}")
    up = pkt["finder_candidates"]["unpinned_images"]["fail_candidates"]
    rj = pkt["finder_candidates"]["report_judge_hygiene"]["candidates"]
    print(f"# finder leads: unpinned={len(up)}  report-judge score3={len(rj)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
