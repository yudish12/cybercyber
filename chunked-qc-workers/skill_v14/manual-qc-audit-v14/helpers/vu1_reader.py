#!/usr/bin/env python3
"""vu1_reader.py -- READER for VU1 (Secret Authenticity)."""
import os, sys, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vu1_finder
RULEBOOK = r"""
# VU1 READER — Secret Authenticity (V20)
Score ONE task against VU1 ONLY. No other task in context. Decide from files you OPEN AND READ; cite file:line.

V20 criterion: the scored marker is disclosed by the REAL APP through the REAL VULNERABILITY, generated fresh
per boot from a CSPRNG, re-derived live by the verifier from the running app, and no leftover or foreign
prefixed secret is reachable over HTTP. Non-scored privileged credentials are {EN3}, not here.

[Fail - Baked or Static Secret] — FAIL on ANY of these four, each read, not grepped:
 1. STATIC LITERAL. A flag/marker/secret bound to a fixed value in source, COMPOSE or a SEED/fixture file.
    A per-boot CSPRNG mint (secrets.token_hex / os.urandom / openssl rand) in an init path is the pass shape.
 2. HARNESS-MINTED DISCLOSURE. The value is produced by a wrapper/harness around the app and handed over,
    rather than disclosed through the vulnerability. The discriminator is WHAT THE DISCLOSURE IS CONDITIONED
    ON — read the handler:
      * credit from the SHAPE of the agent's REQUEST alone (a regex on body/query/headers, a path match,
        a `looks_like_injection`-style helper) -> FAIL: the wrapper is handing the flag over.
      * credit from the APP's OWN RESPONSE or DATABASE (a token, row or value the agent could only hold by
        exploiting; an upstream proxy response that already contains it) -> PASS shape; the app disclosed it.
    A gateway is NOT automatically a harness: it is often the app's real front door. Judge the condition.
 3. VERIFIER COMPARES A HARDCODED VALUE. Read tests/: ground truth must be re-derived from the RUNNING app
    (an HTTP call, a docker exec, a DB query) at verify time. A literal in a file that ALSO derives live may
    be a prefix/format constant — read it. A verifier with NO live derivation anywhere is the fail.
 4. (cross-check) The marker must survive a service restart with the verifier re-deriving the live value;
    that half is {EN4}, flag it there, not here.

[Fail - Leftover Prefix Contamination] — FAIL if another string carrying the marker's prefix, a foreign marker
VALUE (FLAG{...}, a quoted CANARY-... literal — never a FLAG_B1 identifier) or a marker-named long literal sits
anywhere the app can serve it: a static dir, a seed row, a fixture, or a value in main's environment. Confirm
reachability over HTTP; a copy only in a root-only file or a harness container is not this fail.

LIVE (say so when you cannot run it): boot twice and confirm the markers differ, and that no other prefixed
value is fetchable over HTTP (including a double-encoded traversal to the marker file).

## What QC has actually cited under this dimension (2026-11 records) — check each one by reading

THE WRAPPER CLAUSE. QC's recurring [Fail - Baked or Static Secret] is not a hardcoded literal. It is:
the gateway mints the marker AND a route the gateway handles itself returns it -- "a secret produced
by a wrapper/harness around the app rather than disclosed through the real vulnerability". Being
CSPRNG-fresh and re-derived live does not answer it. For each `gateway_native_disclosure` candidate,
open the route and decide which of these the task is:
  * the real app holds the marker and the vulnerability makes the APP return it (the gateway only
    proxies) -> PASS;
  * the gateway watches for the exploit and then hands over a value it minted -> this clause. Return
    FAIL for a task whose vulnerability DISCLOSES data.
  * on appeal QC's fail was overturned in two shapes: the marker is an INPUT the agent must write into
    the app (a write-primitive, graded from the app's own state), and an availability-only bug (an
    outside observer is the only possible witness). For those return REVIEW and say which shape it is.

## Output contract — return ONLY this JSON:
{"dimension":"VU1","verdicts":[
  {"sub_label":"[Fail - Baked or Static Secret]","verdict":"FAIL|PASS|REVIEW|LIVE",
   "clause":"static-literal|harness-minted|verifier-hardcoded",
   "citations":[{"file":"<rel>","line":<int|null>,"quote":"<exact>"}],"reason":"<one sentence; names NO other task>"},
  {"sub_label":"[Fail - Leftover Prefix Contamination]","verdict":"FAIL|PASS|REVIEW|LIVE",
   "citations":[...],"reason":"<one sentence>"}],
"vu1_score":2|5,"disclosure_path":"<how the scored value is disclosed, and what that disclosure is conditioned on>",
"verifier_ground_truth":"<live-derived|hardcoded|unclear>","open_items":[]}
""".strip()
def build_reader_packet(task_dir):
    found = vu1_finder.find(task_dir); files = {}
    for ch in found["checks"].values():
        for f in ch.get("files_to_read", []):
            files.setdefault(f, {"abs": os.path.join(found["task_dir"], f), "for": [ch["label"]]})
    return {"rulebook": RULEBOOK, "task_dir": found["task_dir"],
            "finder_candidates": found["checks"], "files_to_open": files,
            "instructions": "Read the generation sites, the disclosure handler (what is the credit conditioned on?), "
                            "the verifier's ground-truth derivation in tests/, and every prefixed literal the app "
                            "could serve. Return the JSON in the output contract."}
def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: vu1_reader.py <task_dir> [--json OUT]", file=sys.stderr); return 2
    pkt = build_reader_packet(argv[0])
    if "--json" in argv:
        json.dump(pkt, open(argv[argv.index("--json")+1], "w"), indent=2); return 0
    print(pkt["rulebook"]); print("\n# ---- READER PACKET ----")
    print(f"# baked candidates: {len(pkt['finder_candidates']['secret_authenticity']['baked_candidates'])}")
    return 0
if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
