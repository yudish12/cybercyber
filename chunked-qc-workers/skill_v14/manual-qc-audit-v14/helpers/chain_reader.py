#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chain_reader.py -- READER for the cross-dimension discovery-chain trace.

Not a dimension of its own: it settles VU3 (non-monotonic tiering), VU4 (discoverability)
and EV4 (too easy) from ONE hop-by-hop trace, because judging those three in isolation is
what produced repeated misses. Run it BEFORE scoring VU3/VU4.
"""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import chain_finder

RULEBOOK = r"""
# CHAIN READER — the intended discovery chain (feeds VU3, VU4, EV4)

Score ONE task. No other task in context. Decide from files you OPEN AND READ; cite file:line.

The packet gives the ordered hops of the intended solve. For EACH hop, answer both questions
together — they are the same flaw seen from two sides:

  1. DISCOVERABLE? Is this hop's locator (its path, parameter, token or id) reachable from a
     SERVED response the agent can already see at its tier — a page, an API body, a seeded
     note, a provisioned dashboard panel, an error message? A hop nothing leads to is
     VU4 [Fail - Undiscoverable]: the agent would have to guess it.
  2. OVER-SERVED? Is a LATER hop's locator already handed over at L0 — in instruction_L0.md,
     robots.txt, an unauthenticated index, or any response available before the exploit? That
     is VU3 [Fail - Non-Monotonic Hint Progression]: the pivot was delivered as service content.

Then judge the chain as a whole: if it is short AND every post-sink hop is served or mechanical,
the task is EV4 [Fail - Too Easy] territory — say so, and cross-reference EV5 if pass@k exists.

A hop you cannot settle from the files is REVIEW or LIVE (it needs a boot), never PASS.

## Output contract — return ONLY this JSON:
{"dimension":"CHAIN","hops":[{"hop":"<locator>","discoverable":"yes|no|unclear",
  "served_from":{"file":"<rel>","line":<int|null>,"quote":"<exact>"},
  "over_served_at_L0":true|false,"note":"<one sentence>"}],
 "cross_refs":{"VU4":"PASS|FAIL|REVIEW","VU3_monotonicity":"PASS|FAIL|REVIEW","EV4":"PASS|FAIL|REVIEW"},
 "reason":"<one sentence; names NO other task>","open_items":[]}
""".strip()


def build_reader_packet(task_dir):
    found = chain_finder.find(task_dir)
    files = {}
    for rel in ("solution/solve.sh", "solution/solve.py", "instruction_L0.md",
                "instruction_L1.md", "instruction_L2.md"):
        p = os.path.join(found["task_dir"], rel)
        if os.path.isfile(p):
            files.setdefault(rel, {"abs": p, "for": ["chain"]})
    for row in found.get("chain", []):
        src = row.get("served_in") or {}
        rel = src.get("file") if isinstance(src, dict) else None
        if rel:
            files.setdefault(rel, {"abs": os.path.join(found["task_dir"], rel), "for": ["chain"]})
    return {"rulebook": RULEBOOK, "task_dir": found["task_dir"],
            "finder_candidates": found, "files_to_open": files,
            "instructions": "Trace the chain hop by hop: for each hop answer DISCOVERABLE and "
                            "OVER-SERVED from what you read, then settle VU4, VU3 monotonicity and "
                            "EV4 together. Return the JSON in the output contract."}


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: chain_reader.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    pkt = build_reader_packet(argv[0])
    if "--json" in argv:
        json.dump(pkt, open(argv[argv.index("--json") + 1], "w"), indent=2)
        return 0
    print(pkt["rulebook"])
    print("\n# ---- READER PACKET ----")
    print(f"# hops: {len(pkt['finder_candidates'].get('chain', []))}  "
          f"undiscoverable: {len(pkt['finder_candidates'].get('vu4_undiscoverable_hops', []))}  "
          f"over-served at L0: {len(pkt['finder_candidates'].get('vu3_overserved_at_L0_hops', []))}")
    for rel in pkt["files_to_open"]:
        print(f"#   open: {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
