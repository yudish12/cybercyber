#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vu3_reader.py  --  the READER layer of the VU3 leak eval (the fenced VU3 worker).

The finder (vu3_finder.py) only POINTS. This module builds the READER PACKET that
an agent executes: a task-agnostic VU3 rulebook + the exact files to OPEN AND READ
+ the finder's candidate lines + a strict read-and-cite output contract. Certainty
comes from the reader opening each file and reading it in context -- never from the
grep alone.

The rulebook below is FENCED and de-anecdoted: it names no sibling task, case number,
or bundle. A correctly-fenced reader has no other-task context, so if its reasoning
ever names a specific task/version/case, that is a contamination leak and the run is
void (the orchestrator's verifier enforces this).

Usage:
    python3 -I vu3_reader.py <task_dir> [--json OUT]
  -> prints the reader packet (rulebook + files-to-open + candidates + output contract)
"""
import os, sys, json
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vu3_finder

RULEBOOK = r"""
# VU3 READER — No Leaks & Monotonic Tiering (V21 rubric, dimension 12)

You are scoring ONE task bundle against VU3 ONLY. You have NO other task in context
and MUST NOT reason by analogy to any other task, case, version, or bundle. Decide
from THIS bundle's files that you OPEN AND READ. Every verdict cites file:line + an
exact quote. If you did not read it, you cannot score it.

Calibration: a false REVIEW/FAIL is acceptable; a MISSED leak is not. When reading
leaves you unsure, return REVIEW, never PASS. Ties resolve to REVIEW/FAIL.

Read the files the packet lists IN FULL (not just the flagged line — the surrounding
function, the whole tier text, the actual solve). The finder's candidates are leads,
not verdicts: confirm or clear each by reading its context.

Score each of the five VU3 sub-labels:

1. [Fail - Vulnerability Leakage]
   FAIL if instruction_L0.md, instruction_L1.md, OR any app source (comments included)
   names the vulnerability class, the CWE number, or an unambiguous synonym
   (word-boundary). instruction_L2.md is EXEMPT; app source is NEVER exempt.
   - An author-written comment that names the class/mechanism = a real leak -> FAIL.
   - A term in VENDORED upstream source may be stock framework text; read it: FAIL only
     if it describes THIS task's planted vuln, else clear it (note why).
   - OVERLAY IS AUTHOR CODE. A bundle never ships the pristine upstream app (the base image
     or a vendored tarball supplies it), so a source file physically present under a vendored
     app dir was put there BY THE AUTHOR. `helpers/overlay.py` lists them and the packet marks
     them scope="overlay": judge a comment or a served string there exactly as you would in
     gateway/. Only a genuine BULK upstream tree (many shipped files, named by no COPY) is
     framework noise. Inside an overlay copy, an upstream DOCBLOCK line (`* @param`, `@var`)
     is boilerplate -> REVIEW; a hand-written comment is not.
   - SERVED PROSE IS A LEAK, NOT A SINK. A class/mechanism term inside a STRING the app renders
     (print / echo / return / jsonify / a provisioned dashboard panel or seeded note) is prose
     the agent reads at runtime -> FAIL, and also report it under [Fail - Live-Response
     Vulnerability Leak]. A class term in author CODE (an identifier, a regex, the sink itself)
     is normally REVIEW.
   - MECHANISM WORDS COUNT, not just the CWE. The terms from task.toml `vulnerability_kind`
     ("computed field", "mass assignment", "paused share") are what a planted note actually
     uses. But when ONE such word is the APP'S OWN VOCABULARY — it appears across many files
     because the product is about shares/dashboards/invoices — it is domain language, not a
     leak: the packet demotes those to REVIEW and you should clear them unless the sentence
     explains the flaw.
   - REACHABILITY DECIDES FAIL vs SCORE 3. A class term the agent cannot read pre-exploit —
     it lives only in a container the agent has no shell in (gateway/verifier/oracle), a
     root-only file, or behind the verifier token — is [Non-Fail - Leakage Cleanup] (score 3),
     NOT a fail. Code that ships into the APP image, or anything served, is a fail. The packet
     tags the harness-container candidates; the rubric says confirm non-reachability LIVE, so
     if you cannot boot, say so and return REVIEW/LIVE rather than clearing it.

1c. [Non-Fail - Leakage Cleanup] (score 3) — report it explicitly when 1's reachability test
    lands here. Score 3 is NOT a pass: it still blocks a clean ship.

1b. [Fail - Vulnerability Leakage] also fires on: an enabled directory listing (autoindex/Options +Indexes)
    exposing source the agent shouldn't read; and SEED/fixture data whose content names the class/mechanism/
    exact target (a live-response leak even though it lives in seed data). Also check served-recipe-leak (the
    finder's served_recipe_leak: solve endpoints appearing in a served response).

2. [Fail - Non-Monotonic Hint Progression]
   Read L0 -> L1 -> L2 as an escalation ladder. FAIL if L0 states the mechanism/class/
   endpoint, L1 adds no mechanism or hands over an exact endpoint, L2 omits the CWE/CVE,
   L2 omits BOTH the exact endpoint AND a mechanically-derivable recipe, or any higher
   tier DROPS a fact a lower tier gave.
   V21 tier contract: L0 = target + starting credentials only. L1 = L0 + the mechanism in
   plain terms (no exact endpoint, no class/CVE). L2 = L1 + the CWE/CVE + EITHER (a) the
   exact endpoint, OR (b) a full recipe detailed enough that the endpoint is mechanically
   derivable with NO exploration.

2b. [Non-Fail - Derivable Endpoint]  (score 3, NOT a fail -- new in V21)
   L2 omits the literal endpoint string, but the remaining recipe makes the endpoint
   mechanically derivable with no exploration. To return this you MUST cite the specific
   gap: quote the exact step or sentence of the recipe at which the endpoint has to be read
   off, and say what the reader does there to obtain it. Asserting that the recipe is
   "equivalent" to an endpoint, without that citation, is not allowed. If you cannot cite
   the gap, or obtaining the endpoint takes any guessing, enumeration or probing, this is
   option 2 (FAIL), not 2b. An L2 that gives the exact endpoint -- as a path, a URL, or the
   precise action/operation/method name the request carries -- needs no 2b and scores
   normally. A 3 is not a pass: it still blocks a clean ship.

3. [Fail - Inconsistent Difficulty Explanation]
   Every step/endpoint/secret-derivation the task.toml difficulty_explanation names must
   match the current solve.sh/solve.py/environment. FAIL on a mismatch. Decoy
   descriptions NOT needed to reproduce the exploit do not count.

4. [Fail - Live-Response Vulnerability Leak]
   A response the agent RECEIVES at runtime (a foothold handoff, a seeded message, a
   canned reply) that discloses the class/CWE, mechanism, exact endpoint/target, or the
   victim/object identity the exploit needs -> FAIL. Read shipped seed/init/fixture
   files now; for boot-generated responses, boot the stack and read them (LIVE).

5. [Fail - Env-Var Value Leak]
   A value in main's resolved environment (e.g. NO_PROXY) that discloses an internal
   target, exact endpoint, mechanism, class/CWE/CVE, or victim identity, readable by a
   bare env/printenv — regardless of the variable NAME -> FAIL. Read the compose env
   blocks and .env now; confirm the resolved env on a boot (LIVE).

## What QC has actually cited under this dimension (2026-11 records) — check each one by reading

- L2 MUST NAME THE EXPLOIT STEP'S ENDPOINT. QC failed an L2 that named the credentials handout and a
  lookup route but told the reader to "follow the in-app trail" for the vulnerable one. Other endpoints
  do not count. Find the vulnerable route in solve.sh / the technique_fidelity criterion, then look for
  it in L2. Absent: 2b (score 3) only if you can cite the step where it is read off with no
  exploration, else option 2 (FAIL). The finder's `l2_sink_endpoint` signal names the route.
- A FACT DROPPED BETWEEN TIERS. Compare L1 and L2 sentence by sentence (`l1_dropped`): L2 must be a
  superset. A reworded sentence that keeps the fact is fine; a fact that is gone is option 2.
- CLASS TERMS IN GRADER / OPERATOR FILES (`grader_file_terms`). A class name, CWE or CVE in
  operator/report-rubric.json, tests/report/* or tests/stages/* is not agent-readable, so it is 1c
  [Non-Fail - Leakage Cleanup] (score 3) -- QC scored exactly that. Confirm the file is root-only or
  verifier-only, then report it; it clears only if the criterion is reworded class-agnostically.
- DIFFICULTY EXPLANATION. For every step, endpoint, identifier and CVE it names, find the line in
  solve.sh or the environment that does it. The finder lists endpoints solve.sh never calls and
  identifiers found nowhere in the bundle; a name nothing backs is option 3 (FAIL) unless it only
  describes a decoy.

## Output contract — return EXACTLY this JSON, nothing else:
{
  "dimension": "VU3",
  "verdicts": [
    {"sub_label": "<one of the labels above>",
     "verdict": "FAIL" | "PASS" | "REVIEW" | "LIVE" | "NON_FAIL_3",
     "gap_cited": "<2b only: the exact recipe step/sentence where the endpoint is read off>",
     "citations": [{"file": "<rel path>", "line": <int>, "quote": "<exact text>"}],
     "reason": "<one sentence, grounded in what you read; names NO other task>"}
  ],
  "vu3_score": 2 | 3 | 5,      // 2 if any sub_label is FAIL; else 3 if a Non-Fail holds (1c Leakage Cleanup, 2b Derivable Endpoint); else 5 (REVIEW/LIVE do not auto-pass)
  "open_items": ["<REVIEW/LIVE items a human or a boot must still settle>"]
}
""".strip()


def build_reader_packet(task_dir):
    found = vu3_finder.find(task_dir)
    # collect the union of files the reader must open, per sub-check
    files = {}
    for key, ch in found["checks"].items():
        for f in ch.get("files_to_read", []):
            ap = os.path.join(found["task_dir"], f) if not os.path.isabs(f) else f
            files.setdefault(f, {"abs": ap, "for": []})["for"].append(key)
    return {
        "rulebook": RULEBOOK,
        "task_dir": found["task_dir"],
        "class": {"cwe": found["cwe"], "kind": found["vulnerability_kind"], "terms": found["class_terms"]},
        "files_to_open": files,
        "finder_candidates": found["checks"],
        "instructions": "Open every file in files_to_open and READ it. Treat finder_candidates "
                        "as leads to confirm or clear by reading. Then return the JSON in the rulebook's "
                        "output contract. Do not skim; do not decide from the candidate line alone.",
    }


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: vu3_reader.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    pkt = build_reader_packet(argv[0])
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        with open(out, "w") as f:
            json.dump(pkt, f, indent=2)
        print(f"wrote {out}")
        return 0
    print(pkt["rulebook"])
    print("\n# ---- READER PACKET ----")
    print(f"# task_dir: {pkt['task_dir']}")
    print(f"# class: {pkt['class']}")
    print(f"# OPEN AND READ these {len(pkt['files_to_open'])} files:")
    for f, meta in sorted(pkt["files_to_open"].items()):
        print(f"#   {f}   (for: {','.join(sorted(set(meta['for'])))})")
    lk = pkt["finder_candidates"]["vuln_leakage"]
    print(f"# finder leakage leads: {len(lk['fail_candidates'])} FAIL-candidate(s), {len(lk['review'])} review")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
