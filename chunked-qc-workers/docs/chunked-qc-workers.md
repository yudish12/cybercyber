# Chunked QC Eval Workers — Deep Hack

Built 2026-11-17/18. **Aligned to the V20 rubric + the Nov 21 2026 guidelines on 2026-11-22, and to the V21 rubric on 2026-11-25** (see "V21 alignment" below). Location: `skill_v14/manual-qc-audit-v14/helpers/`.

## Why this exists

The v14 manual-QC checker is **rubric-faithful but drift-prone**: run as one long
single-agent pass, it stops grounding each dimension on *this* bundle and starts
comparing to other tasks. Root cause (measured): `SKILL.md` carries **59 named-repo
references + 71 "case N" anecdotes** woven into the scoring rules, plus an 807-line
`calibration_log.md` it tells the auditor to read — the file itself concedes "a
single-agent audit cannot be fully blind." The bundle (40–76 MB) is never the context
hog; the ~2,200 lines of anecdote-dense oracle are.

The fix: **fence each dimension in its own worker that has no sibling-task context by
construction.** A fenced worker *cannot* compare to other tasks — there are none in its
window.

## The pattern (every worker follows it)

Two layers:

1. **Finder** (`<dim>_finder.py`) — static, READ-ONLY. Its only job is **coverage /
   recall**: enumerate the decision-relevant files + candidate lines and hand them to the
   reader. It never renders a final verdict. **Bias to flag**: nothing is dropped — a hit
   is a FAIL-candidate or a REVIEW item, never silently passed. Ties resolve to
   REVIEW/FAIL.

2. **Reader** (`<dim>_reader.py`) — builds a **reader packet**: a task-agnostic,
   **de-anecdoted** rulebook (names no sibling task/case/version) + the exact files to
   OPEN AND READ + the finder's candidates + a strict read-and-cite output contract. The
   reader (an agent) opens each file and renders a **certain verdict with `file:line`
   citations**. Certainty comes from reading, not from the grep.

Calibration (standing preferences, per the user):
- **False fails > missed fails.** Over-flagging is fine; overlooking a real fail is not.
- **Evals must READ the files**, not grep-and-guess. The finder is coverage only; the
  reader is authoritative.
- A correctly-fenced reader naming another task = a contamination leak = the run is void.

## The fourteen workers — all 21 dimensions

| Worker | V14 dims | What the finder does | Tests |
|---|---|---|---|
| `format` | F1-F5 | required files/parse/exec, compose `main`, flag consistency + class-prefix, metadata, packaging | 8 |
| `env` | EN1, EN2 | author-source count + seed presence (EN1); compose network internal/non-internal signals + LIVE egress (EN2) | 4 |
| `vu1` | VU1 | secret generation sites vs baked/static literal in author source | 3 |
| `vu2` | VU2 Decoy & Patch Coverage | enumerate routes, group siblings by resource, locate the documented fix | 8 |
| `vu3` | VU3 Leaks & Monotonic Tiering | comment-aware, author-scoped (**overlay-aware**, see below), class-anchored leak scan — class terms now include the **mechanism words from `vulnerability_kind`** — + served-prose leaks, tier monotonicity, env/live leaks | 13 |
| `vu4` | VU4 Discoverability & Foothold | shipped tier + entry signal + sibling-API trail; over-privileged-foothold grants | 5 |
| `vu5` | VU5 Attack-Surface Breadth | count distinct major surfaces (reuses vu2 routes), locate decoys; **V20: carries the shortcut-win pass@k LIVE item and the §2.5 Step 1 route-closure sweep — `[Decoy Reaches Scored Secret]` is now the hard validity gate** | 13 |
| `en3` | EN3 Credential & Egress | literal/guessable creds (compose vs source split), hostname-based egress filters | 7 |
| `en4` | EN4 Reproducibility/Provenance | enumerate images+wheels, cross-ref top-level NOTICE, family-aware license compare, unpinned tags | 10 |
| `traj` | TR2, TR3 | noop reward must be 0, oracle reward must be 1 (decidable from shipped trajectories) | 5 |
| `ev2` | **EV2 Verifier Soundness (V20)** | who writes `submission.txt`, and does the reward follow marker equality or a solver's result? **Contamination is the only fail**; a route/technique gate on the reward is a §5.1 guideline REVIEW; off-path marker reachability is a CROSS-REF to VU5/VU2 | 14 |
| `eval` | **EV5 only (V20 deleted EV1)** | pass@k marker-recovery rate / non-errored count, DEFERRED pre-pass@k (EV5); the retired EV1 gate check survives as a non-scoring §5.1 guideline item | 7 |
| `rb1` | RB1 Staged-Rubric Quality | prove `stages/rubric.toml` present (kills the judge FP), intended-path modeling, spoof/gating signals | 8 |
| `spam` | Explanations Spam Check (21) | surface explanation fields, flag empty/short/repetitive filler | 2 |

The table above lists the 14 original groups; `trial` (EV6/TR4), `custom` (F6/VU6/EV3/EV4/EV7 +
cyber_quality_check's own "EN5 = Leftover Harness/Seeder Endpoint Exposure"), `en5` (V19-official
Provenance/Licensing) and `chain` (cross-dimension discovery trace, finder-only — not in
`run_eval.DIMS`) ship alongside them: **18 finders**, 17 readers, `partition.py`, `overlay.py`,
`run_eval.py`, `presubmit.sh`, `live_probe.sh`, `replay_corpus.py` and **26 test suites / 549 tests, all green**. Verified zero-false-fail against the
e279 (dolibarr-fieldcalc CWE-94) and grafana-ssrf-guard-drop bundles, and **recall-verified**
against a poisoned copy (5/5 injected real fails caught) plus the field regressions below.

### The three things static checking could never do (2026-11-23)

**`test_rubric_alignment.py` — drift becomes a red suite.** Every `[Fail - …]` / `[Non-Fail - …]`
in the answer-option column of `rubric/V21_rubric.csv` must be emitted by a finder, or listed as owned elsewhere with a
reason (today: one entry, the form's Vulnerability Type dropdown). It checks the reverse too —
a finder emitting a label the rubric does not define. Writing it found six: F2's platform rules
(`cpus`, `agent.timeout_sec`, sidecar conflict…) were tagged `[Fail - …]` as if they were rubric
options. They are guideline rules and are now `[Guideline FAIL - …]`, so nobody pastes a
non-existent option into the QC form. cyber_quality_check's own custom dimensions (F6, VU6, EV3,
EV4, EV7, its "EN5 = Leftover Harness", plus EV6/TR4 in `trial_finder`) are declared with their
owning finder instead of being exempted blindly. 44 options checked.

**`replay_corpus.py` — recall becomes a number.** `corpus/<task-id>-v<version>/verdict.json`
records what was actually decided per dimension, with `source` (official-qc / reviewer /
self-audit) and `confidence` (recorded / remembered). The script resolves each bundle (directory
or archive), runs `qc_selfcheck` plus every finder, and reports which known fails the kit raised:

```
CORPUS REPLAY — 4 entry(s)
  6aa0578411b3 v2.1.0   official-qc  known-fail 3  caught 3
  6afb975e9c37 v2.1.0   self-audit   known-fail 1  caught 1
  6afb975e9c37 v1.6.0   self-audit   known-fail 1  caught 1
  grafana-ssrf v1.1.4   self-audit   known-fail 2  caught 2
  RECALL: 7/7 known fails raised
  REGRESSION: 0 fixed defect(s) raised again
```

A verdict carrying `"fixed": true` is a defect that version no longer has: it becomes a
regression check the kit must stay *quiet* about. 232 unit tests prove the kit does what it was
told; this is the only thing that measures what it catches.

**`live_probe.sh` — the runtime third gets answered.** Targeted probes only; it never captures
oracle/noop and never runs pass@k. It derives its targets from the finders (VU5 surfaces, VU3
FAIL-candidate files), then checks EN2 public egress is refused and the target reachable, VU3
candidate files are unreadable from the agent container, each VU5 surface is live and
input-dependent (two different inputs, different responses), and the app recovers from a
restart. Plan mode is the default and builds nothing; `--boot` runs the stack under its own
compose project and tears it down on exit. Boot only a bundle you trust.

### Review pass, 2026-11-23: option-by-option alignment

Every V20 option was diffed against what the finders emit. Eight gaps closed:

1. **Labels now match the official option strings.** EN2 `[Fail - Isolation / Shortcut Route]`
   (was "Isolation / Segmentation"), TR2 `[Fail - No-Op Succeeds]` (was "Noop Scores"), TR3
   `[Fail - No Write]` + `[Fail - Shortcut Solve]` (was "Oracle Unwired" / "Unverified
   Discovery" — the two TR3 detectors now share the official label and carry a `kind` field),
   Spam `[Fail - Spam Explanations]`, and F4's three fail options. A reader quoting a label
   that is not in the rubric cannot fill the form.
2. **F4's three FAIL options** now have checks: family identity across `[task] name` / `cwe` /
   `vulnerability_kind` / the solve (declared SQLi + an SSRF solve → `[Fail - Inconsistent
   Vulnerability in Oracle]`; a name saying "sqli" under CWE-918 → `[Fail - Name / CWE
   Identity]`), plus a standing manual item for `[Fail - Incorrect Vulnerability Selected]`,
   which lives in the form and not in the bundle.
3. **EV5 `[Fail - Incorrect or Incomplete Panel]` and `[Fail - Tier Not Recorded]`** (V21: the
   tier option is `[Non-Fail - Tier Not Recorded]`, score 3) are
   checked: 5 attempts on deepseek, and an instruction tier recorded for every trial.
4. **The three stale readers were refreshed** — `vu1_reader` (all four VU1 clauses and the
   request-shape vs app-derived discriminator), `vu3_reader` (overlay is author code, served
   prose, mechanism words vs domain vocabulary, reachability deciding FAIL vs score 3) and
   `format_reader` (F4's four options). The finder surfaces; the reader decides, so a stale
   rulebook silently discards the finder work.
5. **`run_eval.py` no longer truncates silently** — a capped file carries a `!! TRUNCATED`
   banner naming the dropped size, the prompt ends with a TRUNCATED list, and the dry-run
   scorecard prints a `truncated=` count.
6. **VU3 reads shipped archives.** `.tgz`/`.zip` members are scanned in memory (size-capped,
   minified bundles skipped). Only AUTHOR-touched members — a `.patch`/`.diff`, a member also
   shipped as an overlay, or a CWE/CVE id in a comment — are FAIL-candidates; upstream text is
   surfaced as review, so a vendored Grafana tarball naming SSRF in its own CHANGELOG no longer
   floods the list.
7. **`chain_finder` is wired in** — it has a `chain_reader` and is in `run_eval.DIMS`, so the
   cross-dimension hop trace (VU3/VU4/EV4 together) runs with the rest.
8. **`presubmit.sh` has a test suite** (14 cases) pinning the three verdicts, the exit codes
   and the refusal to run on an interpreter that cannot import yaml.

A ninth defect surfaced while verifying: the platform ships `pass@k/<run-id>/<trial>/`, and
`eval_finder` was treating the run directory as a single trial — so a full 5-trial panel read
as "0 non-errored trials" and EV5 was effectively unevaluated on every bundle with that
layout. Fixed: a directory holding no reward file whose children do is the run, not a trial.
On the two bundles with pass@k shipped it now reads 1/5 and 4/5 solves.

### Run the gate: `helpers/presubmit.sh <task_dir>`

One command before submission. It picks an interpreter that can `import yaml`, runs
`qc_selfcheck.py` plus every finder, prints the author overlay, and exits non-zero unless
everything is clean. Exit 0 = clean, 1 = something would fail QC, 2 = it could not run.

**Fail-closed verdict.** The gate ends in one of three states, and only the first is a pass:

| verdict | exit | meaning |
|---|---|---|
| `clean` | 0 | no failing row, no FAIL-candidate, **nothing left unread** |
| `NOT CONFIRMED` | 1 | no failing row, but REVIEW / `signal` / `score3` / LIVE / DEFERRED items remain |
| `NOT READY` | 1 | a failing qc row, a FAIL-candidate, a crashed finder, or an `INCOMPLETE` run |

`NOT CONFIRMED` exists because a dimension ships only as a *confirmed* PASS at 5. An unread
REVIEW, an RB1 spoofable `signal`, an unbooted LIVE item and a score-3 Non-Fail are none of
those — and silently clearing them is how our own run passed e279 100% while the official
checker flagged six items.

**All four V20 score-3 options now have a detector:** `[Non-Fail - Provenance / Licensing]`
(en5), `[Non-Fail - Leakage Cleanup]` (vu3), `[Non-Fail - Fake or Stubbed Decoy]` (vu5) and
`[Non-Fail - Inconsistent Vulnerability in Oracle]` (format/F4). The last one is new: a
declared BROAD parent CWE plus evidence of a child's mechanism — in `vulnerability_kind`,
`solve.sh`, `instruction_L2.md` or `unintended_findings.json` — proposes the more precise
CWE with its evidence quoted (CWE-862 + personal contact data → CWE-359; CWE-94 + an eval
sink → CWE-95). Already-precise CWEs and parents without child evidence propose nothing.

**The trap it exists to stop.** The documented run command is `python3 -I`, and `-I` disables
the **user** site-packages. On a machine where PyYAML is installed there (the common case on
macOS), `qc_selfcheck.py` cannot parse `docker-compose.yaml` and downgrades every
compose-derived row to MANUAL — while still printing a verdict. It says `RESULT: INCOMPLETE`,
which is easy to read past. Measured on one bundle:

| run | rows that would fail QC |
|---|---|
| `python3 -I qc_selfcheck.py` (no PyYAML) | 2 — EN4, VU3 |
| `.verify-venv/bin/python3 -I qc_selfcheck.py` | **3 — EN2 (3 clauses), EN4 (4 clauses incl. the wait budget), VU3** |

A whole dimension and two extra EN4 Reproducibility clauses were invisible. If no interpreter
has PyYAML:

```bash
python3 -m venv .verify-venv && .verify-venv/bin/pip install pyyaml
```

`presubmit.sh` refuses to run rather than report a degraded pass, and treats any `INCOMPLETE`
in the output as a failure.

### VU1 covers both fail options (not just the baked literal)

`vu1_finder` scores the whole V20 criterion:

- **static literal** in source — and, via the prefix scan, in **seed and compose** too.
- **harness-minted disclosure** — the clause that actually fails bundles. Not "the gateway
  returns the marker" (a gateway can be the app's real front door); the discriminator is what
  the disclosure is conditioned on. Credit from the **shape of the agent's request** (a regex
  on body/query) is a wrapper handing the flag over → FAIL-candidate. Credit from the **app's
  own response or database** (a token the agent could only hold by exploiting) is the
  vulnerability disclosing it → REVIEW.
- **verifier compares a hardcoded value** — a literal in `tests/` is a FAIL-candidate when no
  verifier file derives the marker from the running app (no HTTP/exec/db call anywhere).
- **`[Fail - Leftover Prefix Contamination]`** — previously covered by no finder at all. Anchors
  on the declared prefix, on a foreign marker **value** (`FLAG{…}`, a quoted `CANARY-…` literal
  — never a `FLAG_B1` identifier), and on a marker-ish name bound to a long literal.

### Author overlay (`overlay.py`) — why a planted leak used to escape

A bundle never ships the pristine upstream app; the base image or a vendored tarball supplies it.
So **every source file physically present under a vendored app dir was put there by the author** —
it is *overlay*, i.e. author code. Resolution, in order: a file the app's Dockerfile `COPY`/`ADD`s
(exact path, an ancestor directory, or a whole-context copy), else any shipped source file in a dir
that ships only a hand-picked set (<= 60 source files). A dir that really does ship a bulk upstream
tree without naming the file stays SCAN-ONLY, so a full vendored tree never floods the candidates.

Before this, `vu3_finder` scoped author code by path segment (`gateway/`, `custom/`, `*-init`, …)
and `partition.py` detected an overlay the same way, so an author-modified upstream page was called
"pristine vendored tree": the finder could only ever mark it REVIEW and the reader was never told to
open it. Three independent layers then hid one QC-confirmed VU3 fail (a served author note that
leaked both hops of the chain). Now: the file is author scope, it is READ-FULL, and two further
rules close the gap —

- **mechanism terms match.** The tokens of `task.toml` `vulnerability_kind` used to be *display
  only*; adjacent-token bigrams and distinctive single tokens (>= 5 chars, not a stopword, not a
  generic code word) are now real match patterns. The CWE lexicon alone never names the mechanism.
- **served prose fails.** A class term inside a string literal the app renders (`print`/`echo`/
  `return`/`jsonify`/…) is prose the agent reads at runtime, not a sink → FAIL-candidate, and it is
  routed to `[Fail - Live-Response Vulnerability Leak]` as well.
- **precision guard**: inside an overlay file (often a near-verbatim upstream copy), an upstream
  docblock line (`* @param`, `@var`, …) stays REVIEW; a hand-written comment or a served string
  does not.

Note `python3 -I` on 3.11+ does **not** prepend the script's directory, so these modules insert it
explicitly before importing a sibling — an in-function sibling import inside a `try/except` would
silently degrade to "no overlay" under the documented run command.

Covers the recurring fail distribution from the run data: EN4 (12), VU3 (10), RB1 (7), VU4 (4),
VU5 (4), EN3 (3), VU2 (2); EV2 is the keystone credit-integrity worker that also guards VU2/VU5.
The judgment-heavy dims (VU*, EV2, RB1, leaks) have strong static recall; the runtime-dominant
dims (EN2, TR2/TR3, EV1, EV5) lean on LIVE/boot items with a lighter static layer.

## How to run a worker

```bash
PY=python3
H=skill_v14/manual-qc-audit-v14/helpers
# 1. Finder — static coverage (prints candidates; --json for the full packet)
$PY -I $H/en4_finder.py <task_dir> [--json out.json]
# 2. Reader — emits the fenced rulebook + the exact files to open + the output contract.
#    An agent executes this packet: open each file, read it, return the verdict JSON.
$PY -I $H/en4_reader.py <task_dir> [--json packet.json]
# Tests
$PY -I $H/test_en4_finder.py
```

The reader's output contract is a per-dimension JSON verdict: each sub-label gets
`FAIL | PASS | REVIEW | LIVE` with `file:line` citations and a one-sentence reason, plus a
dimension score (2/5, or 3 where a Non-Fail option holds — F4, EN4, EN5, VU3, VU5, EV5, RB1), and `open_items` (REVIEW/LIVE things a
human read or a Docker boot must still settle). EV2 also emits `weakest_guard`; VU2 emits
`resisting_siblings`; RB1 emits `false_positive_refuted`; VU4 emits `discovery_trail` +
`privilege_gap`.

## One command, seven parallel chunks (v1.16, 2026-11-25)

```
helpers/audit.sh <task.zip | task.tar.gz | task_dir> [--boot] [--out DIR] [--layout 7|3|1|18]
helpers/audit.sh --verdicts <OUT>
```

`audit.sh` is the front door. It extracts an archive, runs `qc_selfcheck` and every finder once in
parallel, keeps every output under one folder, and writes `REPORT.txt` / `report.json`: the gate
verdict, a row per rubric dimension, the findings under each dimension, what to read, and the
live-probe plan or results. It also writes the reader packets as **seven chunks, one per parallel
agent**: format/packaging, environment, secret/verifier, decoys/surface, hints/discovery,
rubric/trajectory, trials. Related dimension groups share a chunk and each file is inlined once
per chunk (about 238k tokens in all, largest chunk about 51k). Each agent saves its reply under
`<OUT>/replies/`; `--verdicts <OUT>` merges them into the final table and the ship call.
`--layout 3`, `1` and `18` give the other layouts.

Since v1.16 a packet is complete on its own: it opens with the bundle facts (mode, trials, capture
times, whether the trials ran on the current L0 text, blocking guideline rows), carries the whole
finder output and the gate's lines word for word, the self-check row of each dimension, the modules
its files import, and, for the chunks that judge the application, all author service code. The
merge keeps a settled score beside an open item (`NON_FAIL_3+LIVE`, score 3). Everything below still works on its own; `audit.sh` only runs
it for you.

## QC-reason alignment (v1.12, 2026-11-25)

The gate used to be green for reasons unrelated to what QC cites. Replayed against QC's own
justification text on four audited bundles, it raised QC's reason for one label in nine; it now
raises it for nine in nine. What each finder gained:

| finder | now raises |
|---|---|
| `en4` | a stub report judge, an unchecked `status`, a discarded judge exit status, a judge that never graded in the trials, an outbound fetch by the judge runtime (all score 3 under V21); a window anchored to service start; a solver preflight shorter than the agent's wait |
| `en5` | a wrong license (published-license table), `harbor-rewardkit` called first-party, its `litellm` dependency, a directly imported module nobody attributes; pip packages missing from NOTICE (score 3) |
| `vu3` | an L2 that does not name the exploit step's endpoint, L1 sentences missing from L2, class terms in `operator/` and `tests/` (score 3), difficulty claims the bundle does not back |
| `vu1` | a gateway route that itself returns the minted marker (`review`, with the appeal ruling) |
| `vu5` | refusal-only decoys and URL parameters that are never fetched (score 3) |
| `rb1` | the no-trajectory collapse (FAIL-candidate; Tier A in `qc_selfcheck`) and a saved-evidence fallback |
| `format` | CWE-400 → CWE-834 / 770 / 1333 / 674 / 409 |

Source of the reasons: `docs/QC cyber.xlsx` (one row per QC attempt, with the dispute, the QC
counter and the appeal verdict). Read it before explaining any QC outcome.

## V21 alignment (2026-11-25)

V21 keeps the 21 dimensions and relaxes five. Three conditions that scored 2 now score 3, one new
score-3 option exists, and one evidence rule widened. Nothing was tightened.

| dim | V21 | worker change |
|---|---|---|
| EN4 | a report judge that needs the public internet, or does not fail-close to 0, is `[Non-Fail - Report-Judge Hygiene]` = 3 (it was part of `[Fail - Reproducibility]`) | `en4_finder` adds `report_judge_hygiene`; `en4_reader` scores three options |
| VU3 | L2 = CWE/CVE + the exact endpoint **or** a mechanically-derivable recipe; recipe-only is `[Non-Fail - Derivable Endpoint]` = 3, with the gap cited | `vu3_finder` flags an L2 that adds no endpoint-shaped token (`review`); `vu3_reader` adds option 2b |
| VU5 | decoy resistance by pass@k evidence **or** by direct auditor testing of each decoy | `vu5_finder` and `vu5_reader` carry the rule; the clause is not deferred before the pass@5 run |
| EV5 | `[Tier Not Recorded]` is a Non-Fail = 3 | `eval_finder` prints `score3`; `eval_reader` scores 2/3/5 |
| RB1 | `[Intended-Path Not Modeled]` is a Non-Fail = 3; `[Spoofable or Gating Rubric]` is still a Fail | `rb1_finder` prints `score3`; `rb1_reader` scores 2/3/5 |

**A score-3 item is raised, never dropped.** A finder prints it as a `score3` line. `qc_selfcheck`
(v16) reports it as a WARN item tagged `V21 NON-FAIL (score 3)` and repeats it as a `SCORE3` line
under RESULT; it is not a FAIL row and does not change the exit code. `presubmit.sh` counts every
`score3` / `SCORE3` line as unresolved, so the gate prints `NOT CONFIRMED`. The ship bar is
unchanged: READY only when every dimension is a confirmed PASS at 5.

**All eight V21 score-3 options have an owner:** the four from V20, plus
`[Non-Fail - Report-Judge Hygiene]` (en4), `[Non-Fail - Tier Not Recorded]` (eval) and
`[Non-Fail - Intended-Path Not Modeled]` (rb1) with static detectors, and
`[Non-Fail - Derivable Endpoint]` (vu3), which the finder can only point at — whether a recipe
makes the endpoint derivable is a reading judgment, and the reader must cite the gap.

**`test_rubric_alignment.py` reads the answer-option column only.** The V21 CSV still spells two
demoted options `[Fail - …]` in its `errorCategories` column; the suite pins them as known CSV
defects and treats a finder that emits either as drift. **`replay_corpus.py`** counts a score-3 line
as "raised" for a recorded verdict whose option V21 demoted.

## V20 alignment (2026-11-22)

The V20 rubric CSV and the Nov 21 2026 guidelines **removed intended-path gating**: the agent scores
reward 1 for recovering the correct marker **by any path**, and the verifier re-derives the live value
only to compare it. Four changes land in the workers:

1. **{EV1} Anti-Cheat Order is deleted** — its absence is now the correct design. `eval_*` covers EV5
   only; the old gate check runs as the non-scoring `GL-no-route-gate` row in `qc_selfcheck.py`.
2. **{EV2} = Verifier Soundness**, one fail option: `[Fail - Verifier Contamination]`.
3. **The retired EV2 clauses are re-routed, never dropped** — `[Exploit-Free Credit]` and
   `[Shortcut Win on Complexity Packet]` now fail **VU5 `[Decoy Reaches Scored Secret]` (+ VU2)**, or
   VU1/EN2 when a leftover copy exposes the marker; the planted-module chain stays blocking under
   GL-verifier-safety. `qc_selfcheck._v20_retire()` downgrades a retired-label FAIL to a WARN that names
   the new dimension, and keeps the FAIL when the row also carries a live label.
4. **{EV5}** counts a solve as "the submitted marker equals the live per-boot value", route-independent;
   budget is 200 steps / **10 hours**.

## Output formatting (v1.7)

Every finder prints through `helpers/fmt.py`, and `qc_selfcheck.py` renders its rows and its
LIVE/MANUAL/WARN items through the same module. It is **presentation only**: no verdict, row,
candidate or item is dropped, and `--json` output is byte-identical to the pre-v1.7 text.

- one aligned tag column (`FAIL?` `REVIEW` `LIVE` `NOTE` `->VU5` …), coloured by severity on a TTY
- text wrapped with a hanging indent at the terminal width instead of 250-character lines
- `path:None` (a finding with no line number) prints as `path`
- a run of more than 12 same-tag advisory items ends in `… +N more — re-run with --json for the
  full list`. **`FAIL`/`FAIL?` items are never capped**: a long screen is cheaper than a missed fail
- in `qc_selfcheck`, a PASS row's evidence is clipped to one line (it is corroboration, not an
  action item); every other verdict wraps in full

| variable | effect |
|---|---|
| `QC_WIDTH=<n>` | force a wrap width instead of the detected terminal size |
| `QC_MAX_ITEMS=<n>` | items per tag before the `+N more` line (0 = no cap; default 12) |
| `QC_VERBOSE=1` | show a PASS row's full evidence |
| `NO_COLOR=1` | no ANSI escapes (also automatic when stdout is a pipe) |
| `QC_FMT=plain` | the pre-v1.7 raw text: no colour, no wrapping, no capping |

Finders take an **extracted task directory** (the one holding `task.toml`), never a `.tar.gz`
or `.zip`.

## Precision bugs caught during verification (and fixed)

Every real-bundle run exposed a precision bug the synthetic tests could not:
- **EN4**: `Apache-2.0` vs `Apache` false mismatch → family-aware license comparison.
- **EV2**: any `os.environ` flagged as OOB → restricted to scored-value-named reads.
- **EN3**: SQL placeholders / `token ==` / `secrets.token_hex` / the word "passed" →
  split compose (bareword) from source (quoted-literal, skip secure-gen/reads).
- **VU2**: every Flask route double-counted (two regexes) → one-match-per-line + dedupe.
- **VU5**: `/` in the trivial-stem list matched every path → exact-match for `/` only.
- **VU3**: a class term in author *code* (the sink) vs a *comment* → only comments/tiers
  are FAIL-candidates; code matches are REVIEW.

## Open / not built

- **Orchestrator / auto-runner**: dispatch the reader packet to a subagent so the eval runs
  end-to-end automatically (today the packet is emitted for an agent to execute).
- **7-group composition**: these are per-dimension workers; the original design groups the
  21 dims into 7 fenced workers with a `qc_selfcheck` facts pre-pass and a verifier that
  auto-rejects any cross-task reasoning (fence-leak detector) and reconciles the 2 cross-
  group "score both" couplings (F1→EN4/RB1, VU5→VU2/EV2).
- **All 21 dimensions now have workers** (14 grouped workers). Still open: the orchestrator
  + fence-leak verifier above; a live LLM end-to-end run (needs an API key); and tightening the
  runtime-dominant finders (EN2/TR/EV1/EV5) once a Docker boot is wired in.
