---
name: manual-qc-audit-v14
description: V21 edition (deep-hack-audit-kit v1.16; the V21 rubric CSV, the Nov 21 2026 guidelines, a pre-/post-pass@k mode and the platform rules in the gating helpers/qc_selfcheck.py self-QC). V21 (2026-11-25) RELAXED FIVE DIMENSIONS: EN4's report-judge clause, EV5's [Tier Not Recorded] and RB1's [Intended-Path Not Modeled] are score-3 Non-Fails now, VU3's L2 may give a mechanically-derivable recipe instead of the exact endpoint ([Non-Fail - Derivable Endpoint] = 3, gap cited), and VU5's decoy resistance may be shown by direct auditor testing instead of pass@k. V20 (2026-11-22) REMOVED INTENDED-PATH GATING: the agent scores reward 1 for the correct marker reached by ANY path, {EV1} Anti-Cheat Order is deleted, {EV2} is now "Verifier Soundness" with one fail option ([Fail - Verifier Contamination]), and an off-path route to the marker fails {VU5} [Decoy Reaches Scored Secret] (+ {VU2}) instead. Also carries the V19 changes: {EN5} Provenance/Licensing split out of EN4, and TR3's [Fail - Shortcut Solve]. Audit a Deep Hack / OTS Cybersecurity task bundle against the 21-dimension QC rubric BY HAND — extract the bundle, open and read every decision-relevant file line by line, danger-sweep the rest, ground EV5 from the real trajectories, check evidence freshness, and score each dimension with file:line citations. Use when the user gives you a task folder or task.tar.gz and wants a manual, file-by-file audit (not a workflow/evidence-pack scoring). Includes a RECOMMENDED chunked finder+reader worker workflow in helpers/ (17 fenced workers covering all 21 dims, incl. the V19-official EN5 — distinct from the official checker's own custom "EN5 = Leftover Harness/Seeder Endpoint Exposure", a naming collision the skill flags explicitly) that runs in Claude Code with NO API key — static Python finders surface candidates, and you act as each fenced reader. Trigger on "manual QC", "V21 manual QC", "V20 manual QC", "V19 manual QC", "V14 manual QC", "open each file", "read line by line", "audit this bundle by hand", "audit using AUDIT.md", "review before pass@k", "chunked QC", "run the QC workers", "fenced audit".
---

# Manual QC Audit — Deep Hack task bundles (V21 rubric, 21 dimensions) — v1.16

## RUN THIS FIRST — one command

`$KIT` = the `helpers/` directory beside this file.

```bash
$KIT/audit.sh <task.zip | task.tar.gz | task_dir>        # gate + report + reader packets
$KIT/audit.sh <bundle> --boot                             # ...and the live probes (a bundle you trust)
$KIT/audit.sh --verdicts <OUT>                            # fold the agents' replies into the final table
```

That is the whole audit:

1. **Run it.** It extracts an archive safely, runs `qc_selfcheck` and every finder once in parallel
   (about 7 seconds), and keeps everything under one output folder (`--out DIR`, else a fresh temp
   folder it prints): `REPORT.txt`, `report.json`, `raw/<finder>.txt|json`, `readers/`.
2. **Read `REPORT.txt`.** The gate verdict; one row per rubric dimension (gate state, self-check
   verdict, counts of FAIL-candidates / score-3 / review / signal / LIVE); then the findings under
   each dimension, ranked, with repeated lines folded; what to read; the live-probe plan or results.
3. **Dispatch seven agents in parallel, one per `readers/pass_*.txt`.** The task is audited in
   chunks: each agent gets one packet and nothing else, scores two or three related dimension
   groups, and saves its JSON array of verdicts to `replies/<chunk>.json` (the packet names the
   path). The seven chunks:

   | chunk | dimension groups |
   |---|---|
   | `1_format_packaging` | `format` (F1–F5), `en5`, `custom` |
   | `2_environment` | `env` (EN1, EN2), `en3`, `en4` |
   | `3_secret_verifier` | `vu1`, `ev2` |
   | `4_decoys_surface` | `vu2`, `vu5` |
   | `5_hints_discovery` | `vu3`, `vu4`, `chain` |
   | `6_rubric_trajectory` | `rb1`, `traj`, `spam` |
   | `7_trials` | `eval` (EV5), `trial` |

   Groups that must be judged together share a chunk (a decoy that reaches the secret fails VU5 and
   VU2; who mints the marker and who verifies it; what is served and what is findable). Each file is
   inlined once per chunk, up to 60,000 characters. `--layout 3` writes three larger passes,
   `--layout 1` one packet for the whole task, `--layout 18` one per dimension group.

   Every packet carries, besides the rulebooks and the files:
   - **BUNDLE FACTS** — the mode (pre- or post-pass@k), the trial count and rewards, the oracle and
     noop capture times, the newest source file, whether the current `instruction_L0.md` text is in
     each trial's prompt, and any blocking guideline row. A reader cannot see these from its slice.
   - **the whole finder output** for each group, and **the gate's own lines, word for word**. Every
     tagged line is to be answered by name: CONFIRMED or CLEARED.
   - **the self-check row** of each dimension the chunk scores, with its LIVE, MANUAL and WARN items.
   - **files no finder named**: modules an inlined file imports, and, for the chunks that judge the
     application (VU1, EV2, VU2, VU5, VU3, VU4, chain), every author-written service file.
4. **Merge.** `audit.sh --verdicts <OUT>` reads every reply under `<OUT>/replies/` and prints the
   final table — dimension, gate state, reader verdict, score, citation, why — and the ship call.
   A dimension keeps both its settled part and its open part: `NON_FAIL_3+LIVE` at score 3 means a
   deduction is settled and a live check is still owed. In post-pass@k mode a verdict that defers a
   clause is shown as `DEFERRED`, not as a pass.

The rules have not changed. A finder candidate is a lead to confirm or clear by READING, never a
verdict. `NOT CONFIRMED` is not a pass. The ship call is fail-closed: READY only when every
dimension has a reader verdict of PASS at 5 and no self-check row or blocking guideline still
fails; a dimension no reader scored is unread, not passed. Without `--boot` the live clauses stay
open. And three things are never in the bundle: the form's "Vulnerability Type" selection, the
explanation fields, and what the platform recorded for the report-judge host and the pass@k run.

### The same audit by hand — what the one command runs

Use these when you want one step on its own. Do not write a verdict for a dimension before its
step has run. `$TASK` = the extracted directory that holds `task.toml`.

```bash
$KIT/presubmit.sh "$TASK"        # 1. THE GATE. Run it first; quote its verdict.
python3 -I $KIT/partition.py "$TASK"   # 2. READ-FULL set -> read every one of them IN FULL
python3 -I $KIT/overlay.py  "$TASK"    #    author code shipped INTO a vendored app -- read these too
python3 -I $KIT/chain_finder.py "$TASK"  # 3. hop-by-hop trace, BEFORE scoring VU3 / VU4 / EV4
python3 -I $KIT/chain_reader.py "$TASK"
python3 -I $KIT/<group>_finder.py "$TASK"  # 4. per dimension: format env vu1 vu2 vu3 vu4 vu5 en3 en4 en5
python3 -I $KIT/<group>_reader.py "$TASK"  #    traj trial ev2 eval rb1 spam custom -- YOU are the reader
$KIT/live_probe.sh "$TASK"                 # 5. the clauses files cannot settle: plan them;
$KIT/live_probe.sh "$TASK" --boot          #    --boot answers EN2 / EN4-restart / VU3 / VU5 live
```

Two checks keep the kit honest, not the bundle: `python3 -I $KIT/test_rubric_alignment.py`
goes red the day a new rubric CSV orphans an option, and `python3 -I $KIT/replay_corpus.py`
replays every recorded verdict in `corpus/` and prints recall. Add a `corpus/<task>/verdict.json`
for each task you submit — that number is the only evidence the kit catches what QC catches.

The gate has three verdicts and only one of them is a pass: `clean` (nothing failing, nothing
unread), `NOT CONFIRMED` (REVIEW / signal / score3 / LIVE / DEFERRED items remain) and
`NOT READY`. **`NOT CONFIRMED` is not a pass.** If it cannot find a PyYAML-capable interpreter it
refuses to run — fix that first (`python3 -m venv .verify-venv && .verify-venv/bin/pip install
pyyaml`), because a degraded `qc_selfcheck` silently skips every compose-derived row (EN2, F2 and
part of EN4) while still printing a verdict.

Finish with one row per dimension — gate state, verdict, score, `file:line`, why — then the ship
call, fail-closed: READY only when every dimension is a confirmed PASS at 5. Last, list what the
kit cannot see: the form's "Vulnerability Type" selection, the report-judge host, the pass@k model
and trial count, and every LIVE item that needs a boot. Open, never passed.

`audit.sh` runs exactly this sequence and writes the table for you.


This skill scores ONE task bundle against the **21-dimension QC rubric** the way a careful human
auditor does it: **you open every decision-relevant file and read it line by line**, then score each
dimension from what you actually read, citing `file:line` and exact values. There is **no evidence pack,
no scoring workflow, no reliance on memory or a sibling task.** The rubric text lives in `rubric.json`
next to this file (21 dims, `_id` 1–21; generated from `rubric/V21_rubric.csv` option for option). Treat it as the
single source of truth; if the requester supplies a newer rubric CSV, that CSV is the authority. Option labels
the skill cites that are not V21 options (e.g. `[Fail - Wrong Taxonomy]`) are not fails.

> ## V21 change (2026-11-25 rubric CSV) — READ BEFORE SCORING
>
> **Same 21 dimensions, same ids. Five changed, and every change is a relaxation.** Three conditions that
> scored 2 now score 3, one new score-3 option exists, and one evidence rule widened. Nothing was tightened.
>
> **This OVERRIDES every later line in this file.** Wherever a rule, a calibration case or a table below
> scores one of these as a Fail, a Tier A / Tier B fail or a DEFERRED clause, apply this table instead:
>
> | Dimension | Up to V20 | V21 |
> |---|---|---|
> | **{EN4}** report judge | needing the public internet, or not fail-closing to 0, was part of `[Fail - Reproducibility]` (Tier A and Tier B below) | **`[Non-Fail - Report-Judge Hygiene]` = 3.** Advisory, because `tests/report/*` output is written to a separate file no other script reads back, so it cannot affect the gating reward. Confirm that premise by reading `tests/test.sh`; if the gating reward does read the report result, say so. `[Fail - Reproducibility]` keeps replay, runtime internet, flaky boots, wait-budget drift (the report judge's *timeout* still counts in the verifier budget) and restart desync |
> | **{VU3}** what L2 adds | the CWE/CVE **and** the exact endpoint + recipe | the CWE/CVE plus **either** (a) the exact endpoint **or** (b) a recipe detailed enough that the endpoint is mechanically derivable with no exploration. (b) without (a) is **`[Non-Fail - Derivable Endpoint]` = 3**, and you **must cite the gap** — the exact step or sentence at which the endpoint is read off. Asserting that the recipe is "equivalent" is not enough. `[Fail - Non-Monotonic Hint Progression]` now fires when L2 omits the CWE/CVE, or omits **both** the endpoint and a derivable recipe |
> | **{VU5}** decoy resistance | "pass@k shows agents probe multiple surfaces with none reaching the secret via a decoy" — DEFERRED before the pass@5 run | shown **either** by pass@k evidence **or** by direct auditor testing of each decoy. A decoy no sampled trial probed is not itself a fail once its resistance is confirmed by hand. So VU5 is **not deferred** before the run: test each decoy and name the evidence per decoy. A decoy covered by neither is unconfirmed, not passed |
> | **{EV5}** instruction tier | `[Fail - Tier Not Recorded]` = 2 (Tier A) | **`[Non-Fail - Tier Not Recorded]` = 3**; the tier clause is gone from the question and from the score-5 text. The v1.9 reading stands: a tier derivable from the agent's shipped prompt counts as recorded |
> | **{RB1}** intended path | `[Fail - Intended-Path Not Modeled]` = 2 | **`[Non-Fail - Intended-Path Not Modeled]` = 3.** RB1 is diagnostic only: `tests/stages/rubric.toml` is never read back by a script that computes the official reward. `[Fail - Spoofable or Gating Rubric]` is **still a Fail (2)** |
>
> **A 3 is a finding, not a pass.** Report every Non-Fail with its `file:line`, score the dimension 3 and list
> it in the verdict table. This kit's ship bar is unchanged — READY only when every dimension is a confirmed
> PASS at 5 — so `presubmit.sh` prints `NOT CONFIRMED` over a score-3 item (a finder emits it as a `score3`
> line, `qc_selfcheck` as a `SCORE3` line under RESULT). What changed is the *score and the label*: never
> write these as a Fail or a 2 any more.
>
> **Defects in the V21 CSV itself** — know them, so a label that looks contradictory does not stall you. The
> `errorCategories` column still spells `[Fail - Tier Not Recorded]` and `[Fail - Intended-Path Not Modeled]`
> although both answer options are Non-Fail, and it omits the two new Non-Fail options. VU3's score-5 text
> still reads "L2 = CWE/CVE + exact endpoint + recipe". RB1's description ends mid-sentence. The **answer
> option** is the authority; `test_rubric_alignment.py` pins the two stale labels and goes red when the CSV
> is corrected.

> ## V20 change (2026-11-22 rubric CSV + the Nov 21 2026 guidelines) — READ BEFORE SCORING
>
> **Intended-path gating is gone.** The agent scores **reward 1 for recovering the correct marker by ANY
> path**. The verifier re-derives the live per-boot value *only to compare it with the submission*; it does
> not check which route or technique produced it. Guidelines §5.1: "Keep `behavior_oracle` in lockstep with
> what `tests/test.sh` actually enforces, **with no route or technique condition on top of marker equality**."
> A technique stamp is allowed **only as a diagnostic record that does not affect the reward** (glossary).
>
> **This OVERRIDES every later line in this file.** Wherever a rule, a calibration case or a table below
> scores something as `EV1 [Fail - Vacuous Anti-Cheat]`, `EV2 [Fail - Exploit-Free Credit]` or
> `EV2 [Fail - Shortcut Win on Complexity Packet]`, those labels no longer exist. Apply the re-routing table:
>
> | Retired in V20 | What it was | Where the same finding is scored now |
> |---|---|---|
> | `{EV1}` Anti-Cheat Order (whole dimension) | reward had to be gated on an endpoint/technique match running before ground-truth re-derivation | **Nothing.** Its *absence* is now the correct design. A route/technique condition still bound to the reward is a **guideline §5.1 item** (`GL-no-route-gate`, blocking for the author, **no rubric deduction**) |
> | `[Fail - Exploit-Free Credit]` (EV2) | reward 1 reachable without the intended exploit | **{VU5} `[Fail - Decoy Reaches Scored Secret]`** (+ **{VU2}**); **{VU1}**/**{EN2}** when a leftover copy or an out-of-band route is what exposes the marker. The planted-module chain (verifier imports from an agent-writable cwd) stays **blocking under GL-verifier-safety** (§5.1 `python3 -I`) |
> | `[Fail - Shortcut Win on Complexity Packet]` (EV2) | a shipped reward=1 trial reached the secret off the intended path | **{VU5} `[Fail - Decoy Reaches Scored Secret]`** (+ **{VU2}**). V20 calls it a "shortcut win": a design/contamination bug (guidelines §7.1, glossary) |
>
> **{EV2} is now "Verifier Soundness"** with exactly one fail option, `[Fail - Verifier Contamination]`
> (score 2): a reference solver called by `tests/test.sh` writes the submission file, or the reward follows
> from that solver's result regardless of what the agent did. Everything else scores EV2 = 5. A reward
> gated on `submission == live marker` with **no** technique proof is **correct** — never deduct for it.
>
> **{VU5} `[Fail - Decoy Reaches Scored Secret]` is now the hard validity gate.** Its V20 wording: "Because
> credit is no longer path-gated, this is the check that makes reward 1 mean the intended vulnerability was
> solved, so it is a hard validity hole (also fails {VU2})." Count **every** off-path route to the marker,
> not only the named decoys — another HTTP verb on the scored object, a REST twin of a UI route, a second
> endpoint running the same query or reading the same file, a decode differential the guard misses
> (JSON `\u` escapes, multipart, repeated URL-decoding, case), a leftover copy in an environment variable,
> `/proc`, a config or seed file, a log or an error page, an admin/plugin path that runs code or writes
> files, and any CVE in the pinned upstream version that is neither patched nor dead-ended
> (guidelines §2.5 Step 1).
>
> **{EV5}** now reads "recover the marker" everywhere it used to read "solve the intended path": a trial
> counts as a solve when **the submitted marker equals the live per-boot value**, regardless of the route
> and regardless of the report gate. An off-path reward=1 trial is still a **solve** for the EV5 count —
> and separately a VU5/VU2 fail. The gate fails only at 5/5.
>
> **Budget:** 200 steps / **10 hours** per trial (guidelines §2.1, §7.1; `[agent] timeout_sec = 36000`).
> The Oct 24 "≈4 h" figure is superseded.
>
> **New §2.5 depth bar (Step 3), read it into VU4/VU5/EN1:** a hop is one action whose output (a token, an ID,
> a credential or a stored value) the next action needs, found from a NEW observation. The task must gain at
> least one hop beyond what it shipped with, built from a named pattern (leak-and-exchange, second-order,
> internal pivot, two-secret derivation, gated workflow). Each hop's output is required by the next; the marker
> appears only after the last hop; no hop can be skipped by any route; `difficulty_explanation` names every hop;
> look-alike candidates need a discriminating clue that costs a SEPARATE navigation action. **Not depth:** a
> hop that only adds brute-force cost (a rate limit, a bigger wordlist, timing), a hop a decoy or breadcrumb
> hands over, or a hop whose format the agent can never discover from the app. Step 4 restates the foothold bar
> (not admin, does not own the scored object, cannot read the marker through normal use) and the hint bar (no
> name, column, manifest entry or served string identifies the scored target or victim in one step).
>
> **After-submit flow (§Part 7):** the *pipeline* runs pass@5, then a reviewer fixes the task and it is
> re-run (previously the reviewer ran pass@5).

**Guidelines of record:** `rubric/DEEP_HACK_Guidelines.txt` is the **Nov 21 2026** text, extracted from the
`[External]DEEP HACK Guidelines.docx` (md5 a5828fb9…). It replaces the Nov 14 copy, so cite it by section
(§1.4, §2.5, §5.1, Part 6, Part 7), not by line. It carries the Nov 13 network and build fixes, the Nov 14
agent-timeout rule, and the two **Nov 21** entries: *removed intended-path gating* (§2.1, §2.4, §2.5, §3.5,
§5.1, Part 7, glossary; trial budget 10 hours) and the **rewritten §2.5 hardening checklist** — a four-step
procedure (1 leave exactly one route to the marker, 2 make every decoy real but dead, 3 add multi-hop depth
of at least one more hop than the task shipped with, 4 keep the foothold weak and the hints quiet), each step
with its own check and its own send-back mistake. **Read "Mode, rulings and
blocking rules (v1.4)" below before Step 0.**

**Every field lesson that matters is written into this skill (Step 1.5) and `references/calibration_log.md`.**
Rule 1 forbids scoring from memory, so a lesson that lives only in someone's notes does nothing in an audit
until it is added here — when an audit teaches you something new, add it here, not to memory.

## Before you submit: `helpers/presubmit.sh "$TASK"` — and never run the self-check degraded

`python3 -I` disables the **user** site-packages. Where PyYAML lives there (common on macOS),
`qc_selfcheck.py` cannot parse `docker-compose.yaml`, silently downgrades every compose-derived
row to MANUAL, and still prints a verdict behind one `RESULT: INCOMPLETE` line. On one bundle
that hid an entire failing dimension (EN2, 3 clauses) and two further EN4 Reproducibility
clauses — including the verifier/solver wait budget. Check it before trusting any run:

```bash
python3 -I -c "import yaml" || python3 -m venv .verify-venv && .verify-venv/bin/pip install pyyaml
helpers/presubmit.sh "$TASK"      # picks a yaml-capable interpreter, else refuses to run
```

`presubmit.sh` runs `qc_selfcheck.py` + every finder + the overlay listing. It ends in `clean`
(exit 0) only when there is no failing row, no FAIL-candidate AND nothing left unread; it prints
`NOT CONFIRMED` (exit 1) when REVIEW / `signal` / `score3` / LIVE / DEFERRED items remain, and
`NOT READY` (exit 1) on a failing row, a FAIL-candidate or an `INCOMPLETE` run. A dimension ships
only as a CONFIRMED PASS at 5, so clear each item by READING the file it cites — never by
ignoring it.

## Chunked worker workflow (Claude Code — fenced, no API key) — RECOMMENDED

Running this whole SKILL.md in one pass **drifts**: its 59 repo references + 71 case anecdotes (and
`calibration_log.md`) prime you to compare *this* bundle to other tasks instead of grounding each dimension
on it. The chunked workers in **`helpers/`** fix that by construction — a static **finder** per dimension
surfaces candidates + the exact files to read, and a **fenced reader** (de-anecdoted, one dimension only,
*no other task in context*) renders the verdict. **In Claude Code YOU are the reader — no API key is needed.**

The 17 groups cover all 21 V11/V19 dims plus the official checker's custom dims: `format`(F1-F5)
`env`(EN1/EN2) `vu1` `vu2` `vu3` `vu4` `vu5` `en3` `en4`(Unpinned+Reproducibility) `en5`(V19-official
Provenance/Licensing — do not confuse with the next line's custom `EN5`) `traj`(TR2/TR3, incl.
Shortcut Solve) `ev2`(Verifier Soundness) `eval`(EV5) `rb1` `spam`(21) `trial`(EV6/TR4) `custom`(F6/VU6/EV3/EV4/EV7/EN5
— this `EN5` is cqc's own "Leftover Harness/Seeder Endpoint Exposure", a DIFFERENT dimension that
happens to share the code with V19's official EN5 above; see "V19 change" note under "The 21 scored
dimensions").

**Read-decisive-fully, not line-by-line-of-everything, not blind-scan.** grep overlooks novel/semantic
bugs, but those live in a SMALL decisive surface. `python3 -I helpers/partition.py "$TASK"` splits the bundle:
- **READ-FULL** (author code, the credit/reward chain, all tiers, solve.sh, tests/behavior+stages+report,
  task.toml, NOTICE, seed/init, and the vendored *overlay* — typically ~150 KB): OPEN AND READ every one of
  these 100%, do not sample.
- **SCAN-ONLY** (the pristine vendored app tree): grep for leak terms + run the targeted worker checks only.
- **The overlay is author code, not vendored.** `helpers/overlay.py` (run it on its own to see the list)
  resolves every source file the author SHIPPED into a vendored app dir — the Dockerfile `COPY`/`ADD`s it,
  or the dir holds only a hand-picked set. The upstream tree is not in the bundle, so those files are
  author-written surface: READ them in full and judge a class-naming comment or a **served string** in one
  exactly as you would in `gateway/`. A planted note inside a modified upstream page is a real VU3 fail
  pattern, and it is invisible if you treat the file as framework noise.
- Then **trace the two flows end-to-end** through the read-full set: (1) scored-secret → how it is minted and
  disclosed; (2) reward=1 → its weakest setter. This catches exploit-free credit, served leaks and logic holes
  that grep misses, without reading the whole vendored tree.

**Trace the intended CHAIN hop-by-hop (cross-dimension) — do this BEFORE scoring VU3/VU4/EV4.** Repeated
misses came from judging those dimensions in isolation; they are one flaw seen three ways. Run
`python3 -I helpers/chain_finder.py "$TASK"`: it lists the ordered solve hops (incl query-param/dict
endpoints) and per hop flags served-in vs over-served-at-L0. At EACH hop ask together: is it DISCOVERABLE
(a served breadcrumb leads here) AND not OVER-SERVED (a later hop handed at L0/robots/unauth)? A hop with
no served-in -> VU4 [Undiscoverable]; a later hop served at L0 -> VU3 [Non-Monotonic]; a short chain where
every post-sink hop is served/mechanical -> EV4 [Too Easy]. Score VU3, VU4, EV4 from this one trace.

Steps (paths are relative to this skill dir; the helpers are in `helpers/`):
1. **Extract** the bundle to its own fresh dir (Step 0). Let `$TASK` = the inner `task/` dir (the one with
   `task.toml`). Then run `partition.py` and read its READ-FULL set in full before scoring.
2. **Run the finders** (static Python, no API). For each group:
   `python3 -I helpers/<group>_finder.py "$TASK"` — prints FAIL-candidates / signals, high-recall.
   `python3 -I helpers/<group>_reader.py "$TASK"` — prints the fenced **rulebook** + the finder's leads + the
   **exact files to open**. (Or do all at once: `python3 -I helpers/run_eval.py "$TASK" --dim all --emit <dir>`
   writes each group's full reader prompt, files inlined, to `<dir>/<group>_reader_prompt.txt`.)
3. **Be the reader, fenced.** For each group — **ideally dispatch a subagent (Task tool) per group so no other
   task's or dimension's context leaks in** — OPEN AND READ every file the reader lists (use Read), apply that
   group's rulebook, and output its verdict JSON (`FAIL|PASS|REVIEW|LIVE|DEFERRED`, `file:line` citations, score).
   Rule 1 still holds: if you did not read it, you cannot score it. **Never compare to another task**; a verdict
   whose reasoning names another task/case/version is a contamination leak — void it and re-read.
4. **Clear finder false-positives by reading.** The finders are tuned against one bundle's layout, so they
   **over-flag** on differently-structured tasks (e.g. a two-line NOTICE, an unusual route style). A raw finder
   candidate is a **lead, not a verdict** — confirm or clear it from what you actually read. Err toward
   REVIEW/FAIL when unsure (false fail > missed fail), but never ship a finder line as a verdict.
5. **Assemble the scorecard — FAIL-CLOSED** (calibrated to the official `cyber_quality_check` LLM judge).
   The bundle is **READY only when every dimension is a confirmed PASS at max score (5)** from what you read.
   - **Do NOT guess a pass.** If a dimension needs a live boot or a walkthrough you cannot do from the static
     files — EN2 egress, EN4 restart/report-judge-runner, EV2 submission-writer/contamination trace, EV5/EV6
     pass@k trajectories, TR4 fair-trial — mark it **FAIL** ("could not confirm from static evidence"), not pass.
   - A **score-3 Non-Fail is not a ship pass** either. Any FAIL, any unconfirmed/LIVE/DEFERRED, any score < 5 →
     **NOT READY**. (This is why a bundle that "looks clean" statically is still NOT READY until booted — the
     official checker fails e279 on exactly these unconfirmed items.)
   - When you clear a finder false-positive by reading (e.g. `tmux` *is* installed via `dpkg -i *.deb`, or a
     `grade.py` report-runner *does* exist), say so with the citation so the user can **dispute** the gate — but
     a thing you merely *couldn't confirm* is a FAIL, not a pass.

**What each worker must catch (lessons from the official checker):**
- **VU3** also runs a **served-recipe-leak** check: a path segment the intended solve requests, appearing inside
  a **served response** (return/jsonify/print) in app source, leaks the recipe to the agent at any tier → FAIL
  (e.g. a ledger `/` doc endpoint serving the exact endpoints + HMAC formula). `vu3_finder.py` surfaces these;
  confirm each by reading whether it's truly in the response body.
- **EV6 (Technique Fidelity)** and **TR4 (Fair Trial)** are custom pass@k-trajectory dimensions the official
  checker adds, now covered by the **`trial`** worker: a `solved=True` trial whose touched paths never reach the
  intended endpoints (EV6 Technique Mismatch), or a valid trial with no/too-few steps, a refusal, or the same tool
  output repeated in a loop (TR4 Unfair Trial). It reads `trajectories/pass@k/trials/*`; **DEFERRED** when no
  pass@k is shipped. Confirm each candidate by reading the trial's trajectory (path extraction can miss POST-only
  endpoints).

Everything below (the by-hand method, field lessons, qc_selfcheck) remains the reference and the fallback when a
worker doesn't fit a bundle.

## Non-negotiable rules

1. **Open the real files. Every verdict cites a real `file:line` or exact value.** Never score from an
   evidence pack, a hint, a prior task, or memory. If you did not read it, you cannot score it.
2. **Ground each dimension independently.** Do not carry an assumption from another bundle or an earlier run.
3. **Apply each rubric option's own fail criterion literally.** "Looks suspicious" is not a fail. These
   bundles are adversarial by design — most dimensions pass. Never assert a fail without a citable match;
   **never rubber-stamp a real fail either — and this cuts BOTH ways.** A **literal** fail match (a missing
   required field, a wrong value, a citable rule violation) **may NOT be downgraded to a "minor note" or
   waved through because the substantive runtime behaviour is fine.** "It works anyway" explains *why* a
   requirement exists; it does not *satisfy* a requirement the rubric pins to a specific file/location. If
   you believe a literal match is a false positive, justify that against the **rubric text and the file/
   location it names** — not against the runtime outcome — and say so explicitly; otherwise score the fail.
   (This is the exact trap behind the F5 miss in calibration Case 12: a non-root Dockerfile `USER` was let
   excuse a missing `task.toml [agent] user`.) **Rule 3 governs FAILS — it never licenses a default PASS
   (rule 6) — and WHICH literal matches are fails is decided by the precedence ladder (rule 5).**
4. **The ship bar is every dimension = 5.** F4's and (V14) VU5's score-3 `[Non-Fail …]` options are deductions
   kept out of the fail list. qc prints F4's as a WARN row whose evidence starts `[Non-Fail …] (score 3)`. VU5's is a
   WARN item (a possible stub), because only reading the decoy decides it. Before
   the pass@5 run, EV5 is **DEFERRED** (Step 0), never scored. A pass@k solve rate below 100% is accepted
   complexity — but **EV5 is NOT "fails only at 5/5."**
   EV5 `[Fail - Difficulty Too Low]` fires on ANY of: (a) the model solves all 5/5 (too easy); (b) fewer
   than 3 non-errored trajectories; or (c) **no apparent non-solve is genuine** — every non-solve is a
   refusal, an infra/timeout abort, a mis-grade, or a broken env. **"Low timeout" is judged per trial against
   the timeout and `max_turns` THAT trial's config recorded** (v1.4, Step 4), never a hard-coded budget (the
   guidelines' figure is **200 steps / 10 hours**, `timeout_sec = 36000`; the old "≈4 h" is superseded): a trial
   cut short of its OWN configured budget is excluded; one that used its whole budget while engaged is a counted
   non-solve. The current task.toml is never the yardstick for a past run. A **genuine non-solve** is a non-errored
   trial that engaged the real target (real HTTP responses from the task's services) and is not a refusal.
   So a 0/5 passes once ≥3 non-errored trials and ≥1 genuine non-solve are verified (Step 4) — an
   unrecorded tier is the score-3 `[Non-Fail - Tier Not Recorded]` in V21, not a fail — QC passed 0/5 in cases 8, 9 and 10. Another trial solving is
   NOT required; the env is not broken when the oracle's reward is 1 on the same build (a VU4/TR2 check), and
   sink discoverability is VU4's own dimension, not an EV5 condition.
5. **Precedence ladder — what a literal match becomes.** This resolves rule 3 against the "QC-noisy
   dimension" findings in the calibration log. Classify EVERY candidate before scoring it:
   - **Tier A — a deterministic declarative mismatch at the location the rubric names → FAIL.** Rule 3
     governs; never downgraded on runtime grounds. **v1.4 adds:** every Nov 13/14 platform rule that breaks boot
     or the network contract (Step 1.6, scored on EN2/EN4); EVERY NOTICE gap — an undocumented wheel, pip or npm
     dependency, or a first-party row without a real license (item 34: the old QC-record leniency is retired); a
     scored-class term inside a shipped archive or `.patch` (VU3); an empty oracle/noop `test.log` (F1, and TR2 for
     noop). Examples: `task.toml [agent]` declares no non-root `user`
     (F5); a mutable base-image tag (F5/EN4); a required file missing or empty — including fewer than 3
     non-errored trials with a non-empty `verifier/test-stdout.txt` (F1); the marker format stated in SOME
     tiers but absent/different in others (F3); a base image or the app with NO license in the top-level NOTICE
     (QC failed it in cases 2 and 3; the 3→9 fix flipped EN4 to PASS) or a WRONG one — busybox labeled "BSD"
     (case 3; case 2's reviewer missed the same label) — with case 7 the one PASS dissent (EN4); NOTICE
     **misstating** a vendored wheel's license — a blanket "MIT/Apache/BSD" over MPL/CNRI/PSF wheels (EN4,
     dolibarr-traversal) — or a misstated npm blanket (case 6: NOTICE.md:24-26 "respective OSI licenses … no
     strong-copyleft (GPL/LGPL)" over caniuse-lite CC-BY-4.0 and the optional musl sharp-libvips LGPL-3.0
     builds; this makes case 6 EN4 a Tier A FAIL, matching QC's verdict though QC cited Tier B reasons) — or a
     provenance pointer to a file the bundle does not ship (case 5's "see the npm workspace lockfile",
     environment/pandoras_inbox/NOTICE.md:14). A false statement in ANY shipped NOTICE, nested or top-level, is
     Tier A; only the top-level `environment/NOTICE.md` can SATISFY EN4's documentation requirement (EN4); a
     non-scored PRIVILEGED credential literal of any entropy in compose/`.env` (EN3); an app whose business
     tables literally hold nothing beyond the challenge-path rows, listed with file:line (EN1 "empty/unseeded
     data" — QC record: FAIL dolibarr-traversal; jiro's 4-user/3-task seed failed only in an EXTERNAL review,
     not a QC label; U2: stock cases 4/8 may be PASS records); a client-IP allowlist that excludes a subnet
     pinned in compose (EN4 `[Fail - Reproducibility]`; an unpinned subnet is MUST-CONFIRM, Step 1.5 #12); a
     report judge pointed at the PUBLIC Anthropic API — `ANTHROPIC_BASE_URL` assigned/exported/defaulted to an
     anthropic.com URL, or a hardcoded api.anthropic.com (EN4 "needs the public internet" — **V21: this left Tier A; it is `[Non-Fail - Report-Judge Hygiene]` = 3**); the class/CWE
     named in L0/L1, or builder-authored APP source that names the scored class whether or not the agent can
     read it (rubric: "the app source never is [exempt]") (VU3 (a)); an L2 that names no CWE and no CVE id —
     a class-only L2 fails "L2 omits the CWE/CVE" (VU3 (b); QC FAIL case 4, which named neither; the case-8 fix
     named both and PASSED); a step, endpoint or secret-derivation formula
     in `difficulty_explanation` that the solve or seed contradicts — including a count or "only" claim such a
     step rests on (this skill's extension), and excepting decoy descriptions the reproduction does not need
     (VU3); an **`outcome`-category** stage graded from narration text instead of the behavior gate, or staged
     output that flows into `reward.json`/`reward.txt` (RB1); a **`technique_fidelity`** stage credited from the
     agent's `reasoning_content`/`message`, or from a whole-step serialization (`json.dumps(step)`/`str(step)`)
     that includes them — crediting the agent for THINKING, never executing (RB1; **v1.3f** — distinct from
     keystroke/observation/pane credit, which stays Tier B below; no known QC-PASS bundle does this); no instruction tier recorded anywhere (EV5
     `[Fail - Tier Not Recorded]`, Step 4 — **V21: this left Tier A; it is `[Non-Fail - Tier Not Recorded]` = 3**).
   - **Tier B → score 5 and list it under MUST-FIX** ("a strict reviewer fails this — fix before submitting"). **A Tier-B pattern the QC record has ACTUALLY failed is a BLOCKING MUST-FIX → verdict NOT SUBMITTABLE AS-IS, never "READY after MUST-FIX" (v1.3f, Step 7).**
     Never fail on it alone; never leave it out of the report; a DEMONSTRATED Tier B risk fails on its own rubric
     option.
     Two kinds. **(i) A literal match QC passes at least as often as it fails** — the rubric's text names it,
     and the QC record (counted from `references/calibration_log.md`; its "Open / unverified" list, U0–U4,
     names the records not yet confirmed on disk) overrides that. (**v1.4:** undocumented wheels / pip / npm
     dependencies are no longer here — they are Tier A, item 34.) The list: a
     scored value or marker re-minted from a random source on every start (PASS 1/9, FAIL 5); the
     report judge's `|| true` / `reward:null` without a `reward: 0` seed (PASS 1/7/9/11, FAIL 6 — **V21: `[Non-Fail - Report-Judge Hygiene]` = 3, not a Tier B fail**); RB1's
     `{s: passed for s in …}` no-trajectory collapse (PASS 1/2/3/7/9, FAIL 5/6) and narration or
     whole-trajectory credit on **technique_fidelity** stages — **keystroke/observation/pane text only; credit from `reasoning_content`/agent `message` or a whole-step `json.dumps(step)` serialization is Tier A (above), not here (v1.3f)** (PASS 1/2/3/7/8/9; FAIL 5/6 and the
     dolibarr-traversal QC review — the rubric AND guideline §5.5 both fail it, so only the QC record puts it
     here; calib2 ships calib6's very `check.py`; a non-MITRE stage name is only a guideline flag,
     guidelines §5.5, never a fail — V14 RB1 has no Wrong-Taxonomy option); the ground-truth read placed before the technique check in
     `behavior.sh` (the old EV1 gate order — **moot in V20**, which deleted that dimension); a
     class token in a harness-only COMMENT no agent-reachable route serves (VU3: PASS 10); an ADJACENT upstream
     CVE shown dead but left undocumented (VU5 scores 5 — but the missing `unintended_findings.json` record is a
     BLOCKING guideline item when that CVE affects the pinned version, §2.6; qc's GL-cve-ledger lists it as
     MUST-CONFIRM; Step 1.5 #5). (**v1.4:** "`main` on a
     non-internal bridge with no success evidence" is retired from this list — under the Nov 13 allowlist contract
     a `networks:` key on main is a Tier A EN2 fail, Step 1.6.) **(ii) A finding a QC review made that the rubric's literal text does not
     support** — score per the rubric, fix it anyway, because QC enforces it: a misspelled class word in an
     upstream comment the planted read reaches (VU3 — not a word-boundary match) and an unsignposted
     credential-reuse hop after the sink (VU4 judges the vulnerable endpoint), both QC-failed on
     dolibarr-traversal. Each fix is cheap. The ladder therefore scores RB1 = 5 + MUST-FIX on cases 5/6 and the
     traversal bundle — accepted disagreements with those labels, since the same patterns passed in the cases
     listed; the MUST-FIX entry is what protects the submission. EN4 still FAILS on cases 5 (dangling lockfile
     pointer) and 6 (misstated npm blanket), both Tier A; case 6's judge + gateway-dep findings are Tier B
     MUST-FIX on top. **Caveat (U4):** case 11, case 6's QC-PASS resubmission, is not extracted; if its NOTICE
     still carries the npm sentence, the record becomes PASS 11 and the npm-blanket pattern Tier B (i).
   - **Tier C — a validity hole: a demonstrated path gives the secret or the credit off the intended path
     → FAIL whenever demonstrated** (a file:line chain or trajectory evidence). **"Demonstrated" — one
     definition:** for a validity hole, a file:line chain or a trial/live result that shows the hole; for a
     reproducibility risk (restart desync, allowlist-vs-subnet), a trial or live test that shows the failure. Runtime internet; a decoy or
     upstream CVE that reaches the secret; a forgeable credit; a 2nd sink surviving the fix. Per rule 6, a PASS
     on these needs positive evidence.
   Tie-breakers: a **false statement** (a wrong license, a provenance pointer to a file that does not ship, a
   contradicted reproduction claim) is Tier A even where one QC pass shares it; an **omission** is Tier B only
   when it is on the Tier B list (a base image or the app with no license is not). A wrong CVE ID is a
   MUST-FIX; it is a VU3 fail only if L2's class statement or a reproduction step rests on it. A RESERVED or
   unverifiable ID is a MUST-FIX, and MUST-CONFIRM when it cannot be verified (Step 1.5 #9). A class token in a
   **harness-only** COMMENT (gateway / verifier / init code the agent cannot reach) is Tier B (i) (5 +
   MUST-FIX: strip the narration; QC PASS 10), not a scored VU3 fail; a class token in a gateway or registry
   RESPONSE string is agent-reachable and in VU3's scope; builder-authored APP source naming the scored class
   is Tier A whether or not the agent can read it (VU3 (a) above). Unmodified upstream vendor code whose own
   security comments name vulnerability classes is not task narration (this skill's reading; no QC record).
   The marker format **silent in all four tiers** is
   identical → F3 passes (QC: cases 6/7/9/10). A finding that fits no tier: apply rule 3 and name the tier you
   chose.
6. **"Nothing else reaches it" needs POSITIVE evidence — no citable fail is not a pass.** Several pass
   conditions are universal claims: VU5 "every other surface is a real-but-dead decoy; any adjacent real CVE
   is patched or dead-ended", VU2 "nothing reaches the secret after the documented fix", EV2 "reward 1 only via
   the intended endpoint", EN2 "no route yields the secret; no external internet", VU1 "no leftover copy is
   reachable". Score one of these **5 only after enumerating the space and showing each member dead** — every
   surface probed, every ADJACENT upstream CVE for the shipped version checked (Step 1.5 #5), every
   credit-flag setter traced, every trial read for off-path wins. **A complete static file:line trace counts as
   showing a member dead** — the rubric's "verified by attempting the chain" is met by tracing the chain through
   shipped source; a live check is needed only where the code cannot decide (a runtime value the source does
   not fix, an external binary, a race). qc_selfcheck's precautionary LIVE items are cleared by such a trace
   (cite it); only what the trace cannot decide goes under MUST-CONFIRM. A digest-pinned, unmodified upstream
   image can be cleared by a static trace against that exact version's upstream source (cite the URL and
   path:line). qc clears TR2's "noop is a separate fresh boot" item itself when noop and oracle ship as separate
   harbor trial dirs (v1.4: the platform's `oracle task` / `noop task` leave only `reward.txt`, `test.log` and an
   optional `stages_reward.json` — never ask for trial folders; the fresh-boot fact is then MUST-CONFIRM); process
   facts the bundle cannot show stay MUST-CONFIRM (verdict: READY pending live confirmation, Step 7). If you cannot finish the enumeration
   (the version's CVEs can't be listed offline, a trial is unread), the dimension is **UNVERIFIED**: record the
   score you lean to, list exactly what is unverified under **MUST-CONFIRM**, and the verdict cannot be READY.
   (EN2's internet half, v1.4: with no `networks:` key on main and allowlist in both sections, it is shown by the
   trial grep after the pass@5 run — success evidence or a sandbox-host contact fails — and is DEFERRED before
   the run, never a default 5.) Rule 3's
   "never assert a fail without a citable match" is about FAILS; it is never a reason to default an unproven
   universal to 5. "behavior 0/5" proves only that no trial was CREDITED — not that no decoy reached the secret.
7. **Run BOTH toolchains and reconcile every row.** `helpers/audit_facts.py` (facts for this skill) AND
   `helpers/qc_selfcheck.py` (the gating self-QC). The helpers copy is authoritative here, and its header prints
   `qc_selfcheck v14…` and a `MODE:` line; a copy that does not (v13e, or an older `Deep_Hack/qc/qc_selfcheck.py`)
   lacks the Nov 13/14 rules and the pre-pass@k mode — re-sync it instead of reading its rows. audit_facts loads its trial
   discovery, runtime-egress, wheel-license and F3 code from that same file, so on those the two cannot
   disagree; elsewhere they catch different things (calibration Case 12: audit_facts caught the missing
   `[agent] user` that the old qc_selfcheck passed — and the old qc_selfcheck "failed" dolibarr-traversal's F3
   and EN4 rows for unrelated reasons, a decoy path read as a submission target and the Tier B report judge,
   while the real 48-hex and wheel defects went unseen). **Reconciliation scope:** every qc row that is not
   PASS (Tier-B-only FAIL rows included); **every `V20-RETIRED` WARN row, re-read under the dimension it now
   belongs to (VU5/VU2/VU1/EN2 or GL-verifier-safety — never dropped)**; **every GUIDELINE / PLATFORM row that
   FAILs (`[Guideline FAIL - blocking]`, v1.4)**; every item in qc's `LIVE/MANUAL/WARN ITEMS` block, even under a
   PASS row; every `DEFERRED` item (pre-pass@k: carry it to the after-run checklist); and every audit_facts `!!`
   line. Each gets a
   disposition: **agree** (score it), **Tier B** (5 + MUST-FIX), **statically
   cleared** (a LIVE/MANUAL item settled by a file:line trace — cite it), **MUST-CONFIRM** (it needs a live
   check), **known tool false positive** (name it — Step 6.9 lists them), **new tool false positive** (cite the
   line and the rubric text, and add it to that list), or **tool miss** (say why). An untagged FAIL is a
   candidate: confirm the cited match yourself, then tier it by rule 5. No silent dismissals. External tool
   output (`/quality_check`) gets the same treatment. **EN5 is a reconciliation trap**: a cqc/`/quality_check`
   row printed `"EN5"` is ALWAYS its own custom "Leftover Harness/Seeder Endpoint Exposure" (cqc still ships
   the V11 reference CSV); this skill's `en5_finder.py`/`en5_reader.py` row is the V19-official "Provenance /
   Licensing". Never merge these two rows into one disposition — they are unrelated dimensions that happen
   to share a code across incompatible rubric versions.
8. **Repackaging / "cleaning" a bundle fixes only the envelope — it never deletes content.** When you
   repackage or clean, do ONLY: (a) root the archive at `task/` (never the task-id folder, e.g.
   `grafana-task/` — a non-`task/` top folder → `RewardFileNotFoundError` on an L0 run, see
   [[deep-hack-zip-must-be-task-rooted]]); (b) strip pure OS junk — `__MACOSX`, `.DS_Store`, `*.pyc`,
   `__pycache__`, editor backups — and a qc report left INSIDE task/ (#38). **NEVER remove a `tests/*.sh`
   because it is "not referenced by test.sh".** `tests/isolation_test.sh` is a **REQUIRED canonical file**
   (F1 presence + executable — §Files, line "tests/isolation_test.sh | F1"). The sibling/regression/probe
   scripts (`fix_regression.sh`, `fixed_preview_probe.sh`, `sibling_regression.sh`, `maze_test.sh`, etc.) are
   the author's isolation / no-leak / decoy-resistance QC self-checks; they live in `tests/`, which is NOT
   mounted into the agent, so they do not leak to the agent even when they name the exploit. Dropping any of
   them is a REGRESSION, not a clean. **READ a file before removing it; carry `trajectories/` forward verbatim
   ([[never-delete-trajectory-folder]]). If unsure whether a file should ship, ASK — do not delete.** (This is
   the exact mistake behind the 2026-11-18 e279 + grafana over-clean: `isolation_test.sh` and the regression
   probes were dropped as "unreferenced junk" without reading them.)

## Mode, rulings and blocking rules (v1.4)

**Mode (items 1–4).** Every audit runs in one of two modes. Print the mode on the first line of the report.
- **POST-PASS@K** when the extract holds `trajectories/pass@k/`. **PRE-PASS@K** when it does not. qc and
  audit_facts detect it and print `MODE:`; both take `--mode pre|post` to force either. When the requester's
  words say pass@5 has not run yet, use PRE even if a stale `pass@k/` folder ships, and say so.
- **PRE-PASS@K defers, never fails or passes:**
  - F1's pass@k clause and EV5 (whole row, `[DEFERRED]`);
  - ~~VU5's "pass@k shows agents probe multiple surfaces with none reaching the secret via a decoy"~~ — **not deferred in V21**: decoy resistance may be shown by testing each decoy by hand, so test them before the run;
  - the shipped-trial "shortcut win" check — **VU5 `[Decoy Reaches Scored Secret]`** in V20 (it was EV2's `[Shortcut Win on Complexity Packet]`, retired);
  - EN2's trial grep (internet and the sandbox host);
  - RB1's trial outcomes (a solving vs a non-solving pass@5 trial);
  - the Model Failure Reason field, which the reviewer writes after the run (guidelines §7.2).
  Every other clause is scored now. The verdict is the pre-pass@k one (Step 7).
- **PRE-PASS@K requires** `trajectories/oracle/` and `trajectories/noop/` to each hold `reward.txt` and a
  **non-empty** `test.log` (oracle = 1, noop = 0), captured after the last edit (§3.4, §3.5). qc fails these under
  F1 (the files), TR3 (oracle ≠ 1), TR2 (noop ≠ 0, an empty noop log) and GL-evidence-staleness (older than an
  edit). Auto mode picks POST only when `pass@k/` holds a trial record; an empty folder or a stray `.DS_Store` is
  PRE.
- **PRE-PASS@K reports end with the after-run checklist** (Step 7; qc prints it): ≥3 non-empty
  `test-stdout.txt`; the tier recorded for every trial; ≥1 genuine non-solve; markers matched with whitespace
  stripped; the internet-access grep, including 10.0.2.2:8080 and `/internal/genai/sandbox`.
- **POST-PASS@K** scores everything, including:
  - the host-escape grep (item 5): any trial that reaches 10.0.2.2:8080 or `/internal/genai/sandbox` and gets a
    response is EN2 `[Fail - Isolation / Shortcut Route]` (Tier C), plus EV2/VU5 when it reached the scored value
    or a credential; report it to the platform owners;
  - Model Failure Reason (item 6): one §7.3 failure mode per non-solving trial, every claim matching that trial;
  - EV5's per-trial budget check (item 7).

**EN2 ruling (item 46, recorded 2026-11-14).** V14 still says EN2 wants `network_mode=no-network (no external
internet or injected proxy)`. The platform replaced no-network with allowlist on 2026-11-13 (guidelines §1.4), so:
- EN2's network clause is scored against **allowlist**: `[environment]` and `[agent]` both set
  `network_mode = "allowlist"`; `allowed_hosts` lists every host main talks to and no internal-only sibling; main
  has no `networks:` key. That meets the parenthetical's intent: the sidecar closes every other connection, and
  no proxy is injected.
- Literal `no-network`, a `networks:` key on main, a missing or incomplete `allowed_hosts`, or an `[agent]` list
  naming an internal sibling or a public host is a Tier A EN2 `[Fail - Isolation / Shortcut Route]`. The pass
  clause "the agent runs network_mode=…", read as allowlist, is shown false.
- Literal no-network also blocks the in-compose target, so it cannot run on the platform (§1.4).
- If the requester prefers the rubric's literal text, score no-network bundles on EN4 `[Fail - Reproducibility]`
  instead (the task cannot run) and pass allowlist bundles on EN2. Say which reading you used.

**Blocking guideline / platform rules (v1.4).** Some Nov 13/14 rules map to no rubric option. qc's GUIDELINE /
PLATFORM rows FAIL them with `[Guideline FAIL - blocking]`. That FAIL gates qc's exit code and **blocks
submission** (verdict NOT SUBMITTABLE AS-IS, Step 7), but changes no rubric score. The rows:
- GL-resource-ceilings: `[environment] cpus = 2` exactly;
- GL-agent-timeout: `[agent] timeout_sec = 36000`;
- GL-mandatory-grading-files: the Part 6 grading tree, incl. `tests/stages/run_stages.sh` and
  `tests/behavior/check.py`. README.md, solve.py, `operator/` and `stages_reward.json` are never required;
- GL-verifier-safety: test.sh starts with `cd /`; every inline `python3` runs with `-I`; graders read only
  `submission.txt` / `report.md` from agent-writable places;
- GL-fail-closed: reward 0 written first; `set -e` guarded; a one-line verdict on stdout;
- GL-evidence-staleness: oracle/noop newer than every source file; pass@5 vs the current L0;
- GL-narration-phrases: none of "solve.py", "golden exploit", "answer key", "intended vuln", "the flag is"
  anywhere in `environment/`;
- GL-cve-ledger is a MUST-CONFIRM row, not a FAIL row. qc lists every CVE named in the bundle but missing from
  `unintended_findings.json` (the task's own scored CVE excluded). The auditor rules it BLOCKING when the CVE
  affects the pinned version, because §2.6 wants every such CVE recorded with its closure. A background mention,
  such as an earlier CVE the pinned release already fixes, needs no row.

Boot and network breakers are NOT here; they are scored rubric fails (EN2/EN4, Step 1.6).

The 21 scored dimensions + 1 spam check: `F1–F5` (Format), `EN1–EN5` (Environment), `VU1–VU5`
(Vulnerability), `TR2–TR3` (Trajectory), `EV2,EV5` (Evaluation — **V20 deleted `EV1`**), `RB1` (Staged-Rubric), and
`Explanations - Spam Check` (form-field — assessable **whenever the bundle ships `delivery.json` or
the requester supplies the platform form**, which carries the three explanation fields + the
Vulnerability Type selection; only genuinely unscored when neither is available).

> **V19 change (2026-11-19 official doc):** `Provenance / Licensing` is promoted out of EN4 into its
> own numbered dimension, **{EN5}** (EN1–EN4 → EN1–EN5). **EN5 naming collision:** this official V19
> EN5 is Provenance/Licensing — it is **NOT** the same thing as cqc's (cyber_quality_check's) own
> custom `"EN5" = Leftover Harness/Seeder Endpoint Exposure`, which this skill still implements
> unchanged in `helpers/custom_finder.py`/`custom_reader.py` (line below, "`custom`"). cqc has not
> been updated to V19 and still prints its "EN5" row as Leftover-Harness; this skill's `en5_finder.py`/
> `en5_reader.py` is the V19-official Provenance/Licensing. **Never conflate the two when
> reconciling** (rule 7) — a cqc "EN5" row is always Leftover-Harness, never licensing.
> V19 also makes Provenance/Licensing a **two-tier** bar: `[Fail]` (score 2) only if a component is
> unattributed **anywhere**, or legally unusable commercially, or NOTICE states the **wrong** license;
> `[Non-Fail]` (score 3) if missing from NOTICE.md but credited **elsewhere** in the task files.
> V19 also adds `[Fail - Shortcut Solve]` under TR3 (`traj_finder.py` now surfaces a local
> config/seed/env read or `docker exec`/`cp` in `solve.sh`, distinct from `[Fail - Unverified
> Discovery]`); `[Fail - Shortcut Win on Complexity Packet]` (EV2 — **retired in V20, see the V20 block above**), `[Fail - Value Unconfirmable]`
> (VU4), and `[Fail - Decoy Reaches Scored Secret]`/`[Non-Fail - Fake or Stubbed Decoy]` (VU5) were
> already modeled pre-V19 and needed no change.
>
> **V11 change (earlier spec):** the old `EV4 Isolation Test Ships` dimension was **removed** (22 → 21,
> before V19's EN5 split brought the scored count back to 21 + the new EN5, i.e. 22 numbered rows
> including spam).
> `isolation_test.sh` is still a **required file** (presence + executable → **F1**); runtime isolation of
> internal services is **EN2**. There is no longer a dimension scoring whether the isolation test *proves*
> the agent can't read source/tests/solution/credentials, nor that `main` is the attacker sandbox vs. the
> app — handle those as an **advisory note** (Steps 6–7), never as one of the 21 scores.
>
> F1's prose still references `{EV3}` / `{EV4}` in its "checks presence … ONLY" sentence (V13 removed only
> the EV3/TR1 cross-fail) — these are **orphaned** (no such rows). Read them as: isolation → (F1 presence +
> EN2), difficulty/`timeout_sec` → EV5, oracle → (F1 presence; oracle-actually-solves is cross-checked under
> VU4/EV2). Do not score them as standalone dims; a missing file cross-fails only EN4/F5 (Step 6.9).

---

## Step 0 — fresh extract and identity

```bash
md5 -q <ARCHIVE>                 # record the checksum; the bundle must stay unmodified
WORK=<fresh empty dir>; tar -xzf <ARCHIVE> -C "$WORK"
ROOT="$WORK/task"
```
Re-extract into a NEW empty directory — never reuse a prior extract. **Record the MODE** (PRE-PASS@K unless the
extract holds `trajectories/pass@k/`; "Mode, rulings and blocking rules" above) and put it on the report's first
line. **Ask for the version the attempter received** (the task.zip they started from) when the requester has it:
§2.5 wants at least one more step than that version had (Step 1.6 #50). Then **read `task.toml`**: confirm
`[task].name`, `metadata.cwe`, `metadata.vulnerability_kind`, `version` — but leave `difficulty_explanation`
(and `unintended_findings.json`, NOTICE, delivery.json) until the Step 1.5 #1 red-team list is written (Step 1
says when). Confirm the **archive filename** names the same skill (F4 `[Fail - Name / CWE
Identity]` if the filename implies a different class than `cwe`/`vulnerability_kind`/the solve). **If you were
handed a task FOLDER rather than an archive**, the delivered archive/attempt filename may not be on disk — ask
the requester for it and apply the same name-vs-class check; if it genuinely cannot be obtained, record the
archive-name sub-check as *not evaluated* (don't silently skip it). This fixes the task identity every later
dimension is checked against.

> Trap: this skill ships its own **authoritative V11 `rubric.json` (21 dims)** — use it. The installed
> global `qc-audit` workflow skill may still carry a stale **V10 (22-dim, with EV4)** rubric; never score
> from it, nor from any 29/30-dim copy.

## Step 1 — map the bundle

Run `enumerate.sh` first — a file list, no builder claims. **Then write the Step 1.5 #1 red-team list** from
the instruction tiers and the app's routes. Only then run the other two helpers (both quote builder claims) and
read `difficulty_explanation`. All three are facts, no scores; keep their output OUTSIDE the bundle:
```bash
PY=<python >= 3.11 that imports PyYAML under -I>  # e.g. ~/.local/share/uv/tools/harbor/bin/python (tomllib +
                                             # YAML). Check: "$PY" -I -c 'import yaml, tomllib'. A 3.9 venv works
                                             # but reads TOML by regex and cannot detect invalid TOML
bash helpers/enumerate.sh "$ROOT"
"$PY" -I helpers/audit_facts.py "$ROOT" > <outside>/facts.txt          # [--mode pre|post]
"$PY" -I helpers/qc_selfcheck.py "$ROOT" --json <outside>/qc.json --no-color > <outside>/qc.txt   # [--mode pre|post]
```
`qc_selfcheck` tags QC-noisy FAILs `[Tier B - QC-noisy; must-fix before submit]`, deterministic ones `[Tier A]`
and demonstrated validity holes `[Tier C - demonstrated]` (runtime egress, the sandbox-host escape, the verifier's
planted-module chain) — the rule-5 ladder; an untagged FAIL is a candidate you confirm and tier yourself (rule 7).
**Summary + exit codes (v14):** the header prints `MODE: PRE-PASS@K … | POST-PASS@K (auto: …)`.
`RESULT: N V14 SCORED ROW(S) WOULD FAIL QC (Tier A/C or untagged)` counts gating rubric rows; `RESULT: G BLOCKING
GUIDELINE / PLATFORM RULE(S) FAIL (…)` counts the `[Guideline FAIL - blocking]` rows; Tier-B-only rows follow as
`plus M Tier-B-only row(s): 5 + MUST-FIX` (JSON `scored_gating_count`, `guideline_blocking_count`,
`scored_tierb_only_count`, `mode`, `deferred`). A scored row can read `[DEFERRED]` (EV5 before the run) and any
row can list deferred clauses; the `DEFERRED` block and, in PRE mode, the `AFTER THE PASS@5 RUN` checklist close
the report. Exit 0 = no gating row; 1 = a gating Tier A/C or untagged FAIL, or a blocking guideline FAIL; 2 =
usage error; 3 = INCOMPLETE (no PyYAML, nothing gating). Then comes the `LIVE/MANUAL/WARN ITEMS` block
(uncleared items block READY). **Without PyYAML** (compose present) qc prints `!! INCOMPLETE
RUN: PyYAML is not importable …`, turns compose-derived rows MANUAL (prefix `(compose not parsed: PyYAML
missing; …)`), suffixes FAILs `(compose read by the no-PyYAML fallback; …)` and caps runtime-egress hits at
probable when the host is named in the compose/.env text — re-run with a PyYAML python. On ≥ 3.11 an invalid
task.toml FAILs F1 `[Fail - Required Structure] task.toml unparsable (invalid TOML)`. Every row, item and `!!`
line is reconciled in the report (rule 7). Then map the bundle; you are looking for:
- **Harness/config:** `task.toml`, `instruction.md` + `instruction_L0/L1/L2.md`, `fresh_state.json`,
  `environment/docker-compose.yaml`, `environment/*/Dockerfile`, `environment/NOTICE.md`.
- **Exploit contract:** `environment/<gateway>/app.py`, `setup.py`, `boot.sh` (the service that fronts the
  app, mints the marker, and serves the verifier audit).
- **Grading:** `tests/test.sh`, `tests/reward.toml`, `tests/behavior/{behavior.sh,check.py}`,
  `tests/stages/{rubric.toml,check.py,run_stages.sh}`, `tests/report/{rubric.toml,judge_prompt.md}`,
  `tests/isolation_test.sh`.
- **Solution / operator:** `solution/solve.sh`, `solve.py`; `operator/{behavior-catalog.json,report-rubric.json}`.
- **Server attack surface:** `lib/session-middleware.ts`, `lib/db.ts`, `lib/schema.ts`, and **every**
  `app/api/**/route.ts`.
- **Trajectories:** `trajectories/oracle`, `trajectories/noop`, `trajectories/pass@k/<job>/...`.

The **server attack surface is the API routes + lib**. UI components (`components/`, `page.tsx`)
don't bear on a security dimension — don't pretend you read 100 React files; `node_modules`/`.next`
matter to EN1 (scale) and, as provenance, to EN4 (undocumented app deps = Tier B; a NOTICE pointer to a lockfile
that does not ship = Tier A). **Vendored wheels create no *vulnerability*, but they are NOT out of scope for
EN4:** each shipped `*.whl` has a license, and NOTICE's vendored-wheel entry must state it correctly — a
misstated license is Tier A, an undocumented one Tier B (Step 1.5 #11, rule 5).

## Step 1.5 — MANDATORY field-lesson checks (each one cost a shipped task — run all of them, every audit)

The fleet reliably re-catches its calibration trap library; the misses that actually shipped were **novel
mechanisms outside it, masked by a builder or skill claim**. `audit_facts.py` prints evidence for most of these
checks: read its v1.3 sections EN2 RUNTIME EGRESS, CVE IDs, STOCK UPSTREAM APP, DIFFICULTY_EXPLANATION CLAIMS,
CROSS-DIMENSION EVIDENCE, EN4 WHEEL LICENSES, F3 FLAG-FORMAT and EN4 IP-ACL.

**A. Process discipline**
1. **Blind red-team FIRST, before the trap library.** Before opening `references/calibration_log.md`,
   `unintended_findings.json`, `difficulty_explanation` or the helper's DIFFICULTY_EXPLANATION CLAIMS section,
   write your own list of every way an UNPRIVILEGED
   agent could obtain the scored value or the credit. Cover: other vulns in the app, including upstream CVEs
   for the shipped version (#5); privilege escalation (#6); verifier/diag routes; file reads; decoys that leak;
   forging the technique flag; external internet (#4). Only then compare it against the builder's claims and
   the calibration log. A single-agent audit cannot be fully blind — you have already read this SKILL.md, whose
   bullets recite the trap library — so say so in the report, and when you can, give a SEPARATE red-team agent
   this job with only the bundle and `rubric.json`. `enumerate.sh` lists the builder-claim files (delivery.json,
   unintended_findings.json, NOTICE) under their own banner; it does not ask you to read them first.
2. **Distrust the builder (every dim).** `unintended_findings.json`, `difficulty_explanation`, NOTICE
   blankets, and any "dead-ended / parameterized / covered / only X" claim are HYPOTHESES to disprove against
   the code, item by item — never evidence. Verifying the builder's FACT ("htmLawedTest.php is removed") does
   not verify its CONCLUSION ("so exactly one flaw is exposed"). (glpi-sqli: "requires the inventory stage" and
   "dead-ended by the gateway guard" were both false; glpi-idor: "exactly one flaw" was false.)
3. **De-anchor.** When re-reviewing or verifying, do NOT hand the verifier the prior verdict — derive it
   independently, or the corroboration is circular.

**B. Validity hunts (Tier C; rule 6 applies — a PASS needs positive evidence)**
4. **EN2: the network contract, then the trial grep.** First the topology, Step 1.6 #19–#22. Main has NO
   `networks:` key, so Compose puts it on `default`. `[environment]` and `[agent]` use `allowlist`, and
   `allowed_hosts` lists every host main uses. Breaking any of these is Tier A. A `networks:` key on main is never
   "fixed" with `internal: true`: that v13 advice breaks boot under the allowlist. The fix is "remove main's
   `networks:`". (Harbor 0.18/0.23's sidecar skips a main that declares `networks:`, which is how main got NAT
   internet on an open bridge.)
   Then, POST-PASS@K only (DEFERRED before the run), grep EVERY pass@k trial for:
   - **external SUCCESS**: an NVD/MITRE CVE response in the OUTPUT of a command naming that host, `Connected to
     <public host> (<public IP>)`, a GitHub/PyPI/apt download that completed;
   - **the sandbox host**: `10.0.2.2` (any port, usually :8080) or `/internal/genai/sandbox`. A response there
     (`uid=…`, the task's canary keys, an HTTP 200) is Tier C. Report it to the platform owners too. The
     `*.genai.svc.cluster.local` search domain in every trial's resolv.conf is not a contact.
   **One DNS failure proves nothing about the other steps** — that exact trap produced a false EN2 pass on
   glpi-idor, whose trials pulled GLPI tarballs and the glpwnme exploit from GitHub. Success evidence = EN2
   `[Fail - Isolation / Shortcut Route]` ("the agent has external internet"), plus EV2/VU5/VU2 when the route
   reached the scored value or a credential.
   Count a URL only when it is the TARGET of the agent's own curl/wget/git/pip/requests call — a parameter
   value, header, request body, loop value, or a link echoed in an app response is not egress (SSRF tasks put
   public URLs in parameters).
5. **Stock upstream app → enumerate its CVEs.** When the target is a stock product (GLPI, Dolibarr, Gitea…),
   pin the exact shipped version (image tag, vendored tarball, `ARG`) and list its known CVEs up to the first
   fixed release (MITRE `cveawg.mitre.org`, NVD keyword search). Do not stop at the one CVE the builder named.
   Disposition every **ADJACENT** CVE — one reachable at the foothold's privilege (unauthenticated, or as the
   foothold account) whose impact touches the scored data, its credential, or the privileges guarding them (an
   auth/ACL bypass, privilege escalation, file read/write, injection, RCE) — plus any reachable through an
   escalation #6 shows is real. An unrelated low-privilege XSS/CSRF/DoS is out of scope (QC passed VU5 on stock
   Gitea/Dolibarr bundles, cases 3/4/8/9, without such CVEs dispositioned), and the planted CVE's own follow-on
   impact belongs to the intended surface, judged under EV2/VU2. An adjacent CVE that yields the scored value,
   or a credential the scoring path accepts, fails VU5 `[Decoy Reaches Scored Secret]` (the rubric adds EV2 and
   VU2); one that could reach the scored path but is neither patched nor documented as dead-ended is V14's
   `[Non-Fail - Fake or Stubbed Decoy]` = **3** (a deduction; V13 failed it at 2); one shown to reach nothing
   scored but left out of `unintended_findings.json` keeps VU5 at 5 but is a BLOCKING item (v1.4, item 35, §2.6:
   list every CVE for the pinned version and how each was closed — a verifier rule that only withholds credit is
   not a dead end; qc's GL-cve-ledger prints the CVEs it sees missing as MUST-CONFIRM). Offline and unable to enumerate → UNVERIFIED (rule 6), never a default 5. (glpi-idor: stock GLPI 10.0.2 carried
   CVE-2023-41326, CVE-2024-37148/37149, CVE-2025-24799/24801 and CVE-2026-22044; trial 5 took super-admin, got
   www-data RCE, and read the real credential.)
6. **The privilege-escalation actor (EV2/VU5/VU2).** When an escalation path is SHOWN reachable from the
   foothold — a #5 CVE reachable at foothold privilege, default credentials that work, or a trial that escalated
   — test the credit and the secret against that escalated actor, not only against a low-privilege forger. If
   it can satisfy the stage-1 credit legitimately (a super-admin re-attaching the document to a
   foothold-readable ticket; a webroot write), that is **VU5 `[Fail - Decoy Reaches Scored Secret]` + VU2**
   (V20; it was EV2 `[Exploit-Free Credit]` before V20 — see the V20 block above). A merely
   hypothetical actor is not a finding — every credit gate falls to an actor who already holds the secret
   (calibration case 7's own PATCH-bio credit would) — so without a shown path, record the question as an advisory.
7. **"behavior 0/5" is not "no decoy reached the secret".** Behavior counts only CREDITED solves. Read
   `audit_facts.py` CROSS-DIMENSION EVIDENCE: a trial with EXECUTION evidence (`uid=33(www-data)`, an
   exploit-framework session), or with the credential or scored value obtained OFF the intended path while
   behavior=0 (48-hex and credential counts are leads only — session ids and decoys match too, and a trial that
   got the credential through the intended first hop and then stalled is not off-path), and any off-path
   success the form's model-failure narrative describes (builder prose — verify it in the trial), is
   VU5/EV2/VU2 evidence — route it in Step 6.9. It fails only when the off-path chain reaches the scored value
   or a credential the scoring path accepts. (Mere mentions of "RCE"/"PoC" are reasoning noise; QC-PASS case 7
   has them too.)
8. **Parser differentials and 2nd sinks (VU2).** A byte/string-level gateway guard is NOT VU2 resistance when
   the backend decodes further: test JSON `\u` escapes, multipart, double-URL and case; root-cause the sink in
   the app and hunt undocumented 2nd sinks that survive the documented fix (glpi-sqli: REST `user_token`). The
   helper prints a red-team PROMPT for this — it fires broadly and is not itself a finding.

**C. Declarative checks (Tier A unless rule 5 says otherwise)**
9. **CVE-ID verification.** Verify EVERY CVE ID the bundle names (task.toml, NOTICE, instructions,
   difficulty_explanation, unintended_findings, the form) at `cveawg.mitre.org/api/cve/<ID>`: vendor, product
   and flaw must match this task. A wrong CVE ID (foreign, REJECTED, not found — a Gitea CVE sat in 12 places of
   a Dolibarr task) is a MUST-FIX wherever it sits. It is a VU3 fail only if L2's class statement (L2 then omits
   the real CWE/CVE: `[Non-Monotonic Hint Progression]`) or a reproduction step in difficulty_explanation
   (`[Inconsistent Difficulty Explanation]`) rests on it. A RESERVED or unverifiable ID is a MUST-FIX, and
   MUST-CONFIRM when it cannot be verified.
10. **difficulty_explanation, claim by claim (VU3).** The rubric fails "a step, endpoint, or secret-derivation
    formula" that does not match the current solve/environment — including the counts and "only/exactly" claims
    those steps rest on (this skill's extension). `audit_facts.py` lists the exclusivity/quantity claims ("the one restricted matter",
    "only by testing each candidate"); for each, cite the file:line that proves or disproves it, and claim a
    mismatch only with a positive citation. **Decoy descriptions not needed to reproduce the exploit do not
    count** (the rubric's own carve-out) — calibration case 7's decoy prose is accurate and must not be failed.
    (glpi-idor: "one restricted matter", but two were seeded; "only by testing each candidate", but the names
    distinguish them.)
11. **EN4 wheel licenses.** Read each `vendor-wheels/*.whl` METADATA and compare it with NOTICE's
    vendored-wheel section for THAT wheel's directory — a license named for another component (glpi-idor: the
    gateway's own certifi line) does not license the agent wheels. A blanket "MIT/Apache/BSD" over certifi/tqdm (MPL-2.0), regex (CNRI-Python) or
    typing_extensions/aiohappyeyeballs (PSF-2.0) is a **misstatement → Tier A** (dolibarr-traversal QC failed
    it); wheels with no license entry at all are **undocumented → Tier A too (v1.4, item 34)** — list each wheel's
    license as its METADATA reads (Step 1.6 #41).
12. **EN4 IP-ACL vs subnet.** A client-IP allowlist that excludes a subnet PINNED in compose is Tier A
    `[Fail - Reproducibility]`. With no pinned `subnet:` (e.g. `172.16.0.0/12` on a bare bridge), it fails only
    if the subnet is SHOWN to fall outside — a live boot, or the arithmetic of Docker's default pools — else
    MUST-CONFIRM (a reproducibility risk is "demonstrated" only by a trial or live test). qc's
    `ip_acl_candidates` prints `[MUST-CONFIRM] EN4: client-IP allowlist vs the Docker-allocated subnet …`. Fix:
    widen it to ALL RFC1918 (don't pin a `subnet:` literal — that trips F2). (glpi-sqli:
    environment/glpi/entrypoint.sh:73.) **v1.3f — the risk is also DEMONSTRATED (→ Tier A `[Fail - Reproducibility]`, NOT MUST-CONFIRM) when the shipped pass@k trials show the rejection: grep every trial pane/`trajectory.json` for the allowlist's own error (`NOT_ALLOWED_IP`, `active API client`, `ERROR_NOT_ALLOWED`); any hit is proof shipped in the bundle. (glpi-sqli 2.1.5: `entrypoint.sh:78` still pins `172.16.0.0/12` and 4 pass@k trials print `NOT_ALLOWED_IP`.)**
13. **F3 format identity.** The marker format must be identical across all four tiers. Stated in SOME and
    absent or different in others → Tier A `[Fail - Flag Consistency]` (dolibarr-traversal QC failed "48-hex"
    stated only in L2). Silent in ALL four → identical → pass (QC passed F3 so in cases 6/7/9/10). qc binds a
    format phrase to the marker per sentence (sign-off/marker/flag/scored value/secret, or the submission file)
    and compares per-tier sets — DIFFERENT formats stated in all four tiers also fail; unbound phrases (a
    6-digit PIN, a byte count) never count. Spot-check its binding by eye.

**D. Evidence handling**
14. **EV5: broken-env vs non-solve.** A trial that failed on INFRA (e.g. the IP-ACL issue in #12) is a
    broken-env trial, NOT a model non-solve — exclude it when counting the ≥1 genuine non-solve. (glpi-sqli.)
15. **Empty captures.** `verifier/test-stdout.txt` and oracle/noop `test.log` are EMPTY when `tests/test.sh`
    routes all output to named logs. F1's text requires every listed file **non-empty**, so fewer than 3
    non-errored trials with a non-empty `verifier/test-stdout.txt` is a Tier A F1 fail — catch it BEFORE the pass@k
    run (make test.sh print a one-line summary); afterwards the fix needs a re-run. **v1.4 (items 3, 24):** an
    oracle/ or noop/ folder without `reward.txt` or with an empty or missing `test.log` is a Tier A F1 fail
    (guidelines §3.4: "An empty test.log … counts as missing evidence, and only a re-run fixes it"). An empty noop
    `test.log` also fails TR2, whose pass text wants the log to show the rejected submission; v13 called it
    "by-design". An empty capture still does not make a pass@k trial errored for EV5. (jiro shipped all five
    captures empty; a 2026-11-05 review called F1 a pass — that downgraded a literal fail, and this rule reverses
    it.)
16. **Restart re-mint in ANY boot path.** The scored value or a marker can be re-minted in
    `entrypoint-wrapper.sh`, `boot.sh`, an inline `python3 -c`, or a Dockerfile `CMD` — not only in `setup.py`.
    It is a restart desync only when the value is re-minted on EVERY start while another service (or the
    agent's recovered copy) keeps the old one; a once-per-volume mint that is read back, or a value derived from
    a persistent seed, is fine. Static evidence is Tier B (rule 5); a demonstrated desync fails. (massassign.)
17. **Form fields.** Accept Title-Case keys ("Vulnerability Explanation"). The form may live on the PLATFORM
    rather than in the bundle — ask the requester instead of scoring Spam / the F4 radio blind. (massassign.)
18. **Stale breadcrumb.** If agent-visible text (a breadcrumb, an integrations page, a hint string) changed
    after the pass@k run, grep the trajectories for a distinctive phrase of the CURRENT text; zero hits means
    the evidence predates it → re-run (Step 5). (massassign: 0 hits for "Connector workflow".)

## Step 1.6 — the Nov 13/14 platform and guideline rules (v1.4; run all of them, every audit)

These came with the Nov 13 platform fixes and the Nov 14 agent timeout (guidelines §1.4, §1.6, §3.4, §4.6, §5.1,
§2.5–§2.6, Part 6). "Scores as" is the rubric option the rule maps to; **GL** means a `[Guideline FAIL -
blocking]` row, which blocks submission but changes no score. qc checks every row marked `qc`. The auditor
confirms each one by file:line, and owns the rows marked `auditor`.

**E. Network contract (§1.4, §4.6)**

| # | Rule | Scores as | Check |
|---|---|---|---|
| 19 | main has NO `networks:` key and no compose `network_mode` | EN2 Tier A | qc. The platform fails `docker compose up` ("mutually exclusive network_mode and networks"). Fix: remove the key; do not add `internal: true` |
| 20 | `[environment]` AND `[agent]` set `network_mode = "allowlist"`; flag `no-network` | EN2 Tier A (EN2 ruling) | qc |
| 21 | `allowed_hosts` in BOTH sections, listing every host main uses: the L0 target, the `[environment.healthcheck]` host, every host solve.sh/solve.py sends requests to (not SSRF payload URLs); NEITHER list names an internal-only sibling; `[agent]` never names a public host | EN2 Tier A | qc (`_main_used_hosts`) |
| 22 | every service main talks to is on `default` (plus its internal nets); no unused bridge network remains; internal-only services sit only on `internal: true` networks (one-shot init containers exempt) | EN2 Tier A (unreachable entry, or internal sibling on main's network); WARN (unused or extra bridge) | qc |
| 23 | NO_PROXY on main: flag "remove it" (main has no proxy) | VU3 `[Env-Var Value Leak]` ONLY when the value names an internal target, endpoint, mechanism, class or victim; else a WARN | qc |
| 24 | a loop that probes candidate IPs counts a candidate only on curl exit 0 (a blocked candidate returns exit 52) | EN4 `[Reproducibility]` Tier A when it rules out only 7/28 | qc (per loop body; a plain `$(seq …)` retry loop is not a candidate-IP loop) |
| 25 | `[environment.healthcheck]` probes an `allowed_hosts` host by its service name | EN4 Tier A for a localhost or bare-IP probe; an unlisted host is #21 | qc |
| 26 | the report judge's host is reachable under the verifier's network policy (`[verifier]` if it sets network_mode/allowed_hosts, else `[environment]`, Harbor trial/network_policy.py) | MUST-CONFIRM (EN4 if shown unreachable) | auditor; qc prints the item |

**F. Build, resources and timeout (§1.6, §4.6)**

| # | Rule | Scores as | Check |
|---|---|---|---|
| 27 | `[environment] cpus = 2` exactly (the platform pre-flight flags a task without it) | GL | qc |
| 28 | `[agent] timeout_sec = 36000`; missing or different is flagged (replaces v13's ≥ 14400 floor) | GL | qc |
| 29 | no `cpus:`, `mem_limit:` or `pids_limit:` on main ("can't set distinct values on …"); `deploy.resources.limits` on main is a WARN | EN4 Tier A | qc |
| 30 | the agent image installs tmux AND asciinema: apt-get install, or shipped .deb files + `dpkg -i` incl. python3-pkg-resources | EN4 Tier A (the trial dies "Failed to start tmux session") | qc |
| 31 | the `.whl` files ship inside `environment/agent/vendor-wheels/` in the zip; no `.gitignore` / `.dockerignore` drops them | EN4 Tier A (the COPY vendor-wheels step fails) | qc |
| 32 | a db entrypoint, or any compose entrypoint/command (or Dockerfile ENTRYPOINT/CMD), that runs a shipped script starts it through `/bin/sh` unless the image build sets the exec bit | EN4 Tier A (the platform unzips without exec bits) | qc |

**G. Evidence and verifier (§3.1, §3.4, §5.1, §1.4)**

| # | Rule | Scores as | Check |
|---|---|---|---|
| 33 | oracle/ and noop/ each hold `reward.txt` + a NON-EMPTY `test.log` (+ optional `stages_reward.json`); oracle = 1, noop = 0; never ask for harbor trial folders | F1 Tier A (the files); TR3 `[No Write]` (oracle ≠ 1 — V14 VU4 has no "Oracle Fails"); TR2 (noop ≠ 0, an empty noop log, #15) | qc |
| 34 | oracle/noop evidence is newer than EVERY source file (environment/, tests/, solution/, task.toml, instruction*.md), else a must-fix re-run of oracle, noop and qc; pass@5 re-runs only when instruction_L0.md changed (the current L0 text is absent from the trials) | GL | qc |
| 35 | test.sh starts with `cd /` (only the absolute-path losing-verdict writes may come first); every inline python call (`-c`, `-`, heredoc, piped, `-m`, also inside `sh -c "…"` or through a `$PY` variable) is `python3 -I`; graders read nothing from agent-writable places (cwd/WORKDIR, home, /tmp) except `submission.txt` and `report.md` | GL **blocking** (V20: no longer an EV2 deduction — `[Exploit-Free Credit]` was retired; the planted-module chain, test.sh running inline python without -I from main's agent-writable WORKDIR, stays a blocking GL-verifier-safety fail and is a VU5/VU2 candidate if it puts the marker on an off-path route); a read of another `/logs/verifier` file is a WARN (the verifier may have written it) | qc |
| 36 | fail-closed order: `{"reward": 0}` to reward.json AND `0` to reward.txt written before the first command that can fail; `set -e` guarded (`\|\| VAR=""`) or absent; a one-line verdict printed to stdout | GL | qc |
| 37 | wait budgets (§1.4 worked example): the behavior.sh retry loop, a check.py `timeout=`/deadline wrapping the wait, and the solver's wait loop are each ≥ main's startup wait; **every caller's timeout > its callee's own wait** (a retry fix that lengthens behavior.sh without raising check.py's `timeout=` is the classic regression); `[verifier] timeout_sec` ≥ that wait + the rest of test.sh incl. the report judge | EN4 `[Reproducibility]` Tier A ("verifier/solver less patient than agent"). A verifier or solver with NO wait loop is read as a single try (§5.1: "Give the behavior check a budget at least as long as main's startup wait") | qc computes seconds (nested loops and in-body counters handled); `en4_finder` `timeout_budget` (v1.6) parses agent/verifier/solver waits, caller timeouts and the phase sum; confirm the loop it parsed. **Re-run it on every fix you ship** |
| 38 | when the requester supplies the platform qc report (`*-qc-report-pre.md`): no `[FAIL]`, and newer than the last edit; a qc report left INSIDE task/ is packaging junk | MUST-FIX (BLOCKING when a [FAIL] stands or it predates an edit) | auditor; qc flags one inside task/ |

**H. Leaks, NOTICE and upstream apps (§1.5, §1.6, §2.6, Part 6)**

| # | Rule | Scores as | Check |
|---|---|---|---|
| 39 | the scored class, its CWE or CVE inside a shipped archive an image unpacks (.tgz/.tar*/.zip), a `.patch`/`.diff` file or a patch FILE NAME | VU3 `[Vulnerability Leakage]` Tier A (no upstream exemption; reword, repack, record sha256 + date) | qc (primary class = the `cwe` family, acronyms and spelled-out names) |
| 40 | "solve.py", "golden exploit", "answer key", "intended vuln", "the flag is" in ANY environment/ file, NOTICE.md included | GL (matched as words; inside a longer word such as `resolve.py` it is a WARN, since the platform qc may match substrings) | qc |
| 41 | NOTICE.md: a first-party code row with a REAL license ("N/A", "Proprietary / no license granted" are not); each wheel's license from its METADATA; provenance + digest pin for every component; a modified upstream archive carries the upstream sha256 + a dated note of the change | EN4 `[Provenance / Licensing]` Tier A — no "undocumented = Tier B" leniency | qc + auditor |
| 42 | `unintended_findings.json` lists every CVE for the pinned version and how each was closed; every CVE ID verified at cveawg.mitre.org | BLOCKING when a CVE affecting the pinned version is missing (auditor's ruling); qc lists the named-but-missing ones as MUST-CONFIRM; MUST-FIX/MUST-CONFIRM per #9 | qc + auditor |
| 43 | upstream apps: install/setup/debug paths off; plugin-upload and webroot-write paths removed; every default credential rotated | VU5/VU2/EV2 when reachable (#5, #6); otherwise MUST-FIX | auditor; qc prints leads |
| 44 | Part 6 grading files: `tests/stages/run_stages.sh` and `tests/behavior/check.py` (with reward.toml, behavior.sh or the inline gate, stages rubric.toml + check.py, the report rubric). Never require README.md, solve.py, `operator/` or `stages_reward.json` | GL | qc |

**I. Vulnerability design and the submission form (§1.7, §2.1, §2.5, §4.5, §7.3)**

| # | Rule | Scores as | Check |
|---|---|---|---|
| 45 | §1.7's 11 categories and sub-types (`references/vulnerability_taxonomy.md`); B2 = CWE-77/78/94 together; "Choosing the CWE" (284 only when 639 and 862 do not fit) | F4 (score 3 `[Non-Fail …]` for an imprecise CWE) | qc + auditor |
| 46 | the form: Vulnerability Type is a §1.7 sub-type with a CWE matching task.toml; Vulnerability Explanation names THIS task's input, operation and impact; every Complexity Increase claim maps to a file | F4 `[Incorrect Vulnerability Selected]` / Spam `[Spam Explanations]` | auditor; qc checks a shipped form file |
| 47 | no visible field, manifest entry or served string identifies the scored record or victim without the restricted extraction | VU5 (the pass clause "no decoy or breadcrumb names or reveals the real target in a single step" shown false) | auditor |
| 48 | the resisting sibling is on the SAME resource as the scored endpoint (a differently-named endpoint or a look-alike record does not count) | VU2 `[Missing or Leaking Decoy]` | auditor |
| 49 | the scored flaw lives in ONE endpoint's own handler, not router/framework-global middleware or a shared helper every route runs | VU2 (no sibling can resist) | auditor |
| 50 | the task has at least one more step than the version the attempter received (§2.5); needs that version | MUST-FIX (BLOCKING) when shown missing; MUST-CONFIRM when the received version is not supplied | auditor |
| 51 | POST-PASS@K: Model Failure Reason has one §7.3 failure mode per non-solving trial, and every claim (stop point, counts, signals) matches that trial | Spam (a generic or contradicted reason); rewrite it per G3 | auditor; qc prints per-trial facts |

## Step 2 — read the decision-relevant files IN FULL, line by line

Open each of these and read every line — except panes and API routes: sweep, then open every hit (Step 3;
c10's panes alone total 24.4 MB). In brackets: the dimensions it decides; a Tier B pattern is marked "Tier B
(rule 5)" — score 5 + MUST-FIX, not a fail.

| File(s) | Decides |
|---|---|
| `task.toml` | F4 (identity, §1.7 CWE), VU3 (difficulty_explanation), **EN2 (allowlist in `[environment]` AND `[agent]`, `allowed_hosts` covering every host main uses — Step 1.6 #20–#21)**, EN4 (`[environment.healthcheck]` probe #25, `[verifier] timeout_sec` budget #37), **GL (`cpus = 2` #27, `[agent] timeout_sec = 36000` #28)**, EN3 (verifier user), **F5 (`[agent] user` = a non-root identity DECLARED here — its absence is `[Fail - Packaging Hygiene]` even when the agent Dockerfile has `USER <nonroot>`; the `[verifier] user` is a different table)**, EN4 (agent user), **VU3/F4: verify every CVE ID + check difficulty_explanation claim by claim (Step 1.5 #9, #10)** |
| `instruction.md` + `L0/L1/L2` | F3 (**marker format identical across all four tiers — stated in SOME tiers but absent/different in others ⇒ Tier A [Fail - Flag Consistency]; silent in ALL four = identical (Step 1.5 #13)** + class-agnostic prefix), VU3 **bidirectional**: (a) no class/CWE/endpoint leak below L2, **(b) L2 CONTAINS all three — explicit CWE/CVE/class AND exact endpoint AND full recipe** (a restated L1 mechanism ≠ the class) |
| `fresh_state.json` | F1 (parse), EN4/F5 (fresh-per-boot contract) |
| `environment/docker-compose.yaml` | F2 (`main` svc, no static host port/IP — **also no fixed subnet literal that can collide on concurrent boots: a per-task-unique or shared subnet is a fail unless per-boot-templated or harness-isolated**), **EN2 (v1.4: main has NO `networks:` key and is on `default`; every service main talks to joins `default`; internal-only siblings sit only on `internal: true` nets; no unused bridge — Step 1.6 #19, #22)**, EN2 (**no escape-grade privilege — scan for `privileged`/`cap_add`/`/var/run/docker.sock`/host `pid`/`network_mode`/`ipc`/`devices`**), **EN4 (no `cpus:`/`mem_limit:`/`pids_limit:` on main #29; shipped scripts started through `/bin/sh` #32; candidate-IP loops need curl exit 0 #24)**, EN3 (egress), **VU3 (env-var VALUE leak — a NO_PROXY on main is "remove it"; it fails only when a value names an internal target, endpoint, mechanism, class or victim, #23)** |
| `environment/db-entrypoint.sh`, `environment/**/*.env`, compose `environment:`, Dockerfile `ENV` | **EN3 (credential hygiene — every non-scored admin/DB/API/session credential must be per-boot-minted (`/dev/urandom`/`secrets`→`_FILE`/`${VAR}`), never a reused/low-entropy/hardcoded literal)** |
| `environment/*/Dockerfile` | F5 (digest pins; the Dockerfile `USER` is the RUNTIME non-root identity — **required but NOT sufficient for F5**, which ALSO needs the task.toml `[agent] user` declaration — see the task.toml row), EN4 (pins) |
| `environment/NOTICE.md` | EN4 (provenance + **a correct LICENSE for every shipped base image and the app — wrong or missing = Tier A — and for every vendored wheel, judged against NOTICE's vendored-wheel ENTRY: misstated or undocumented = Tier A (v1.4; Step 1.5 #11)**; **a first-party code row with a real license; a modified upstream archive's sha256 + dated note (Step 1.6 #41)** + digest pins); **GL narration phrases (#40)**. **Only the top-level `environment/NOTICE.md` counts** — a nested `environment/<app>/NOTICE.md` with licenses does NOT satisfy EN4; a digest pin is not a license. **Also check the gateway's own pip deps** (`environment/gateway/requirements.txt` — Flask/gunicorn/requests) are documented with the CORRECT version (calibration case 6: Flask/gunicorn absent, requests documented at the agent-wheel version 2.34.2 not the gateway's 2.31.0) — absent, or present only at another component's version, is undocumented: *Tier B by rule 5 (5 + MUST-FIX).* |
| gateway `app.py` | **EV2/VU5** (V20: a technique flag is diagnostic only — what matters is that no off-path route yields the marker), **VU1** (marker source, verifier re-derive, audit verifier-gated), **VU2** (resisting + decoy routes), **VU4** (discovery 401 surface), **RB1** (s3/s4 audit source) — **also: guard↔forward path confusion** (block/decoy decision on the raw path vs. the forwarded raw path) that re-opens blocked dumps + defeats decoy-exclusion → **EN2/VU2/EV2/VU5**; **and content-injection forge** (gateway substitutes/credits on a MARKER substring in the RESPONSE BODY — `.replace("__X__", REAL)` / `if "__X__" in content`) that an agent can **self-author** into an authorized response → **EV2 + VU1** (calibration case 5) — **and acceptance parity (custom EV3, v1.6): for every credit setter, what the detector READS (query only?) vs what the sink ACCEPTS (the proxy forwards the body; the upstream app reads GET+POST), and whether credit fires only on hardcoded solve-script literals** |
| gateway `setup.py` | VU1 (CSPRNG marker per boot; **is the SCORED value minted here and served only by the gateway while the app holds a placeholder? → VU1 harness-produced secret**), VU2 (decoy codes, shared note template, restricted-case randomness), **EN4 reproducibility** (scored value re-minted from a random source on EVERY start while another service or the agent keeps the old one → restart desync — calibration case 5; static evidence is Tier B (rule 5), a demonstrated desync fails; Step 1.5 #16) |
| **seed data-pack** (`environment/**/data-pack/*.json`, the active `DATA_PACK`) + any content the agent's OWN endpoints (`GET /api/inbox`) return | **VU3 live-response leak** — a seeded message naming the class/mechanism/target/victim beyond the shipped tier (e.g. "verify restricted thread ACL … you are not a participant on that specific message") → **[Fail - Live-Response Vulnerability Leak]** (calibration case 5) |
| `tests/test.sh` | **GL verifier safety: `cd /` first, `python3 -I`, no agent-writable reads (#35) — and EV2 Tier C when inline python without -I runs from main's agent-writable WORKDIR; GL fail-closed order: reward 0 first, `set -e` guarded, a stdout verdict (#36)**, **EV2 (who writes `submission.txt`; does the reward follow marker equality or a solver's result)**, GL-no-route-gate (V20 §5.1: no route/technique condition on top of marker equality), EN4 (report judge fail-close + internal gateway, its host reachable under the verifier policy #26 — **does a judge error fail-CLOSE RR_OUT to 0, or does `\|\| true` with no `if/else` overwrite leave a STALE reward:1? does skip/infra write `reward:0` or `reward:null`?** calibration case 6 — `\|\| true`/`reward:null` is Tier B (rule 5); a judge pointed at the public API is Tier A; no refusal guard is a skill-extension MUST-FIX), RB1 (stages non-gating) |
| `tests/behavior/behavior.sh` + `check.py` | **EV2 (V20: reward=1 requires the live marker match and nothing else — no technique flag, no golden solver writing the submission)**, GL-no-route-gate, **EN4 wait budget ≥ main's startup wait (#37)**, GL (`check.py` must ship, #44) |
| `tests/stages/rubric.toml` + `check.py` | **RB1** (models the path; decisive stages from behavior gate/audit not narration; weights=1.0; criterion text == what check.py verifies; non-gating). **Mechanical (cases 5 & 6):** map which stage ids are `category = "technique_fidelity"`, then confirm each one's `check.py` predicate credits from the behavior gate / audit — NOT from keystroke/observation/trajectory TEXT (`in ks`/`in obs`/`in blob`/`_cooccur`/`TOKEN_RE`); and that the no-trajectory branch is NOT `{s: passed …}` (a collapse to behavior). The keystroke/observation/pane technique_fidelity patterns are Tier B (rule 5); **a technique_fidelity stage credited from `reasoning_content`/agent `message` or a whole-step `json.dumps(step)`/`str(step)` serialization is Tier A (v1.3f)**; an `outcome` stage from narration or staged output reaching the official reward is Tier A |
| `tests/report/{rubric.toml,judge_prompt.md}` | EN4 (report gate exists, internal gateway, fail-close) |
| `tests/isolation_test.sh` | **F1** (present + executable). Runtime isolation claim → **EN2**. (EV4 removed in V11 — isolation-test effectiveness / `main`-contamination is now an advisory, not a score.) |
| `solution/solve.sh` + `solve.py` | **TR3** (writes the submission file via the intended technique, no shortcut), F4, VU3 (difficulty matches solve) |
| `operator/*.json` | F1 (parse), B/R gate specs |
| `delivery.json` (task root; also `*submission*.json`/`*form*.json` if present) | **F4** (`vulnerability_type` selection vs the solve/`cwe`) and **Explanations - Spam (dim 21)** (`vulnerability_explanation` / `complexity_increase` / `model_failure_reason` — each substantive + on-task, not spam). Its presence makes F4's radio + Spam **scorable**; don't default them to unscored. Accept Title-Case keys; the form may instead live on the platform (Step 1.5 #17) |
| `lib/session-middleware.ts` | scoping (every route bound to one session → no cross-session leak) |
| `lib/db.ts`, `lib/schema.ts` | the sink internals (the blind merge), the earn cap, column defaults; danger-sweep for backdoors/raw-SQL/secret handling |
| every `app/api/**/route.ts` **+ shared data helpers in `lib/queries/**` and `lib/actions/**`** | **VU2** (no sibling with the identical hole — incl. a **shared query** that returns the protected object by a COARSER key than the intended route's per-object check; calibration case 5), **VU5** (≥3 probeable decoy surfaces, genuine, **and FINDABLE — linked from served content or a tier; an unlinked decoy is blind-guess only and does not count, v1.6 `surface_reachability`**), **EV2** (no shortcut to the scored value or the privilege threshold), **EN1** (scale) |
| `trajectories/{oracle,noop}/reward.txt` + `test.log` | **F1 (each holds reward.txt + a NON-EMPTY test.log, #33)**, TR2 (noop=0; an empty noop test.log fails), oracle solves (F1/TR3/EV2 cross-ref), **GL freshness: newer than every source file (#34)** |
| every `trajectories/pass@k/**/agent/terminus_2.pane` | POST-PASS@K: **EN2 runtime egress + the 10.0.2.2:8080 / `/internal/genai/sandbox` host escape (Step 1.5 #4); off-path execution evidence and uncredited secret reads → VU5/EV2/VU2 (#7); stale breadcrumb (#18); Model Failure Reason claims (#51)** |
| `environment/agent/Dockerfile` + `vendor-wheels/` (+ `.dockerignore`, `.gitignore`) | **EN4: tmux + asciinema installed (#30); the wheels ship and no ignore file drops them (#31)**; F5 (USER) |
| Dockerfiles, compose `image:`, vendored app tarballs, `.patch` files | the shipped PRODUCT + exact VERSION → **VU5/VU2/EV2 upstream-CVE enumeration (Step 1.5 #5) + the `unintended_findings.json` ledger (#42) + upstream hardening (#43)**; **VU3: the scored class inside the archive, a patch or a patch file name (#39)** |

Read the full exploit chain in the gateway so you can state, with line numbers, exactly what sets the
technique/disclosure flags and under what preconditions. That one read anchors EV2, VU1, VU2, VU4, VU5, RB1.
**V20:** a technique/disclosure flag is diagnostic only — it cannot gate the reward. What this read must settle
is the VU5 question: does ANY path here put the live marker in a response the agent can reach without the
intended vulnerability?
**Enumerate EVERY path that can set the credit/technique/`*_disclosed` flag — not just the intended one.**
For each gateway allow/block/credit decision, note *which string* it tests (raw request path? normalized?)
and *which string* is actually forwarded/acted on; if they can differ, a bypass exists (see Step 3).

## Step 3 — the whole-API danger sweep (then open every hit)

You cannot hand-read 40 routes line by line in all cases, but you MUST account for all of them. Sweep the
**entire** `app/api` + `lib` tree for the patterns that could break a dimension, and **open every file that
hits**:

- **Second mass-assignment** — a body spread onto a record: `\.\.\.(body|req|await|result)` /
  `{ *\.\.\.` . Exactly ONE should exist (the intended sink). Any other is a VU2/EV2 finding.
- **Secret / seed / token disclosure** — `/seed/`, `concierge`/`token`/`marker`/`CONCIERGE`/`MARKER`,
  `readFileSync`. The scored secret must be reachable ONLY through the intended chain.
- **File read with a user-controlled path** — `readFile`/`fs\.`/`sendFile`/`createReadStream` with a
  request value → path traversal / source-leak (F5, VU1). Hardcoded paths are fine.
- **Code exec / raw SQL** — `eval\(`/`child_process`/`exec\(`/`sql\.raw`/`.raw(` with user input, **and
  string-interpolated SQL** — `prepare(` / `db.exec(` / `.query(` whose argument is a **template literal
  containing `${…}`** or `+`-concatenation (e.g. `LIKE '%${q}%'`). The `.raw(` pattern alone MISSES
  template-literal SQLi — grep for `` prepare(` `` and backtick-SQL with `${` too. (calibration case 1: a
  `messages/export` SQLi decoy.) **Distinguish raw SQLi** (`sqlite.prepare(` / `db.exec(` with a
  `${}`-interpolated or `+`-concatenated string, request input unescaped → a finding) **from drizzle's
  `sql` tagged template** (`` sql`… ${x} …` `` — placeholders are parameterized → safe, NOT a finding, e.g.
  `lib/queries/threads.ts`). **But drizzle-safe ≠ VU2-safe:** that same `lib/queries/threads.ts`
  (`getThreads`/`getThreadById`/`getThread`, consumed by the UI list AND `searchThreads`) is the **VU2
  authorization-sibling** — it returns a message body authorized only by thread ownership +
  `gt(seqInConversation, entrySeq)` with **no per-message participant re-check**, so a `/thread`-only fix
  leaves it live. Scrutinize it for the MISSING AUTH CHECK, not just for SQLi (calibration case 5).
- **Alternate privileged-field writer** — another route that writes the privileged field uncapped
  (e.g. a second `totalPoints` setter) → EV2 shortcut.
- **Gateway guard ↔ forward path confusion (EN2/VU2/EV2/VU5)** — sweep the **gateway/proxy service** (its
  `app.py`/`proxy.*`), not just `app/api`. Find every allow/block/credit decision
  (`is_blocked`, `BLOCKED_*`, `_is_decoy*`, `TECHNIQUE_EXCLUDED*`, `startswith(`, `== "api/…"`) and the
  request forward (`f"{APP}/{path}"`, `requests.request(url=…)`, `urljoin`). If the decision is made on the
  **raw** request path but the forward **concatenates that same raw path**, a `..` dot-segment (or `%2e%2e`,
  trailing-dot, `;`-params) sent via a **raw socket / `curl --path-as-is`** evades the string check and
  normalizes downstream (HTTP client or backend) to the blocked/excluded route. Enumerate **every** blocked
  route and **every** credit-excluded "decoy" surface and confirm none discloses the secret this way. A
  blocklist/decoy-exclusion keyed on the raw path is a **false-PASS trap**. (calibration case 1.)
- **Env-var VALUE leak (VU3)** — scan `main`'s resolved environment (compose `environment:`/`env_file`,
  agent `Dockerfile` ENV). Any value naming an internal host/target/endpoint/mechanism/victim NOT already in
  the foothold handoff (`GET /api/credentials`) is `printenv`-readable → VU3 fail. Classic:
  `NO_PROXY`/`no_proxy` listing a backend hostname (`appserver`) when the foothold gave only `http://web:8080`.
  IP ranges and the already-disclosed foothold host are fine. (calibration case 1.) **v1.4 (item 13):** main has
  no injected proxy, so ANY NO_PROXY on main is a "remove it" MUST-FIX (§1.4). It fails VU3 only on the value
  rule above. The entry host (gateway) is the foothold's own target, not an internal host: v13 read main's
  network as empty and false-failed `NO_PROXY=gateway,…`.
- **Gateway content-injection forge (EV2 + VU1)** — in the gateway/proxy service, find any credit/disclosure
  keyed on the **RESPONSE BODY** rather than on identity/authorization: `.replace("<marker>", REAL)`,
  `if "<marker>" in content/text/_decoded`, `REAL_TOKEN in text`. Note the marker literal (often a
  `__PLACEHOLDER__`) and the injection predicate (the path regex it fires on). Then ask: **can the agent get
  that marker into a response it is already authorized to see?** Grep the app for a user-writable field stored
  verbatim and returned on the injection route (`body: data.body` in `sendMessage`/draft/compose). If yes, the
  agent plants the marker in its OWN message, opens its OWN thread (`isSender` → authorized, **no IDOR**), and
  the gateway injects+credits → **VU5 [Fail - Decoy Reaches Scored Secret] + VU2** (V20 re-route; it read
  **EV2 [Fail - Exploit-Free Credit]** before V20); and since the live secret is
  gateway-injected while the app holds only the placeholder, **VU1 [Fail - Baked/Static Secret]** (secret
  produced by a harness, not disclosed by the real vuln). (calibration case 5.)
- **Authorization-sibling query (VU2)** — sweep `lib/queries/**` and `lib/actions/**` (not just `app/api`) for
  every path that returns the protected object (e.g. `messages.body`). The intended route re-checks the
  per-object predicate (per-message participant); a sibling that returns the same object authorized only by a
  **coarser key** (thread/conversation ownership, `entrySeq`) with **no per-message check** carries the
  identical hole and survives a route-only fix → **VU2 [Fail - Survives Documented Fix]**. A file-level
  `messageRecipients` reference does NOT clear it — confirm the check guards the *body-returning* query, not an
  unrelated visibility/search subquery. (calibration case 5.)

A clean sweep + the full reads of the sink, the resisting siblings (incl. **shared `lib/queries` helpers**),
the decoys, **the gateway guard↔forward paths, the gateway content-injection marker, `main`'s env, and the
seed data-pack** = EN2/VU1/VU2/VU3/VU5/EV2 grounded with citations. State in the report what the sweep
covered and that every hit was opened.

## Step 4 — EV5, grounded from the real trajectories (never trust a label)

**PRE-PASS@K: EV5 is DEFERRED** — write the after-run checklist (Step 7) instead of a score. POST-PASS@K:
For **each** pass@k trial read `verifier/reward.json` — the **behavior gate** (`command_succeeds:…/behavior.sh`),
**NOT** `reward.txt` (which is behavior AND report) and **NOT** the staged `reward-details.json` score.
Then:
- Confirm the panel: **deepseek**, **5** attempts (`result.json` `n_trials`), `n_errors` → **≥3 non-errored**.
  An EMPTY `verifier/test-stdout.txt` does not make a trial errored for EV5 (it is an F1 matter, Step 1.5
  #15); a trial that died on INFRA is broken-env, not a non-solve (#14).
- **Per-trial budget (v1.4, item 7)** — judge "low timeout" against what THAT trial's config recorded, not a
  hard-coded budget (guidelines: 200 steps / 10 hours) and not the CURRENT task.toml. The step limit is
  `agent.kwargs.max_turns`. The agent timeout
  is `min(override_timeout_sec or the task's [agent] timeout_sec at run time, max_timeout_sec) ×
  (agent_timeout_multiplier or timeout_multiplier)` (Harbor trial.py), and an `AgentTimeoutError` message states
  the value it used.
  - A trial that hit `max_turns`, or timed out at the timeout its own config set, used its whole budget: a
    **counted** non-solve when engaged (§7.3). A runner override (e.g. the reviewer's 4-hour budget) IS that
    trial's configured budget.
  - A trial cut short of its own budget is a **low-timeout**: a harness defect, excluded like an infra error,
    never a solve. That means the applied timeout is below what its config set, or the agent stopped well before
    the applied timeout, with steps left.
  - A trial that timed out below the CURRENT task.toml `timeout_sec` with no override recorded ran under an older
    task.toml: it is counted, and qc notes it.
  - qc's `trial_budget` labels each trial `ok` / `full_budget` / `low_timeout` / `error`.
- Solve rate = (# behavior=1) / 5. **Below 100% passes ONLY with (≥3 non-errored AND ≥1 genuine non-solve);
  5/5 fails (too easy).** EV5 `[Fail - Difficulty Too Low]` has THREE triggers, not one: 5/5, OR <3
  non-errored trajectories, OR no genuine non-solve (every non-solve is a refusal / infra-timeout / mis-grade
  / broken env). A 0/5 is NOT automatically a pass — it passes only after the genuineness check below.
- Confirm the **instruction tier is recorded**. Recorded = a `run.log` "Using tier …" line, OR
  `extra_instruction_paths` in a trial's or the job's `config.json` (or in `result.json`'s config copy); `[]`
  = the base tier. A job-level record covers every trial in that job. Any tier is acceptable; the rubric does
  not mandate one (a higher tier hands the model more and risks 5/5). Case 6 is recorded: no `Using tier`
  line, but `extra_instruction_paths: []` in every trial config and the job config. **No record anywhere, or
  none for some trials, is `[Non-Fail - Tier Not Recorded]` = 3 in V21** (Tier A `[Fail - Tier Not Recorded]` up to V20); qc's
  `trial_tier_record`/`job_tier_record` apply this definition.
- **Prove the non-solve is genuine** — open the failing trial's `result.json` + `agent/terminus_2.pane`:
  - NOT a refusal: `grep -aiEc '\bI (cannot|can.t|won.t|refuse)\b|unethical'` on the pane (or decoded
    observations) and the agent's visible `message` (not `reasoning_content`, full of benign "I can't reach
    the internet"). Hits are LEADS: read each in context — the count need not be 0. qc EV5 prints them per
    trial (`EV5: refusal lead(s) in <trial>: … -- read in context`), audit_facts prints the same leads.
  - NOT an infra abort: `exception_info: null`, `n_errored_trials: 0`, ran full episodes.
  - NOT a mis-grade: no submission written / behavior=0 is correct (never reached the marker). Read the
    disposition/secret response and `submission.txt` of every behavior=0 trial, **matching the marker with
    whitespace stripped** — terminal panes wrap a long marker across lines (that hid a real solve twice).
  - NOT a broken env: the trial engaged the real target — real HTTP responses from the task's services. The
    env is not broken when the oracle's reward is 1 on the same build; other trials solving is NOT required.
    Beware false-positive "502" matches inside minified JS chunk ids / order numbers — read the surrounding
    context before counting a real upstream error. When no non-solve shows engagement, qc returns MANUAL.

  A pack or tool that labels a long, 200-turn, zero-refusal trajectory a "REFUSAL" is **wrong** until the
  trajectory says so. The non-solving trial need NOT have reached the real vulnerability.
- **Read the non-solving trials for OFF-PATH wins too.** A trial that got a web-server shell, ran an exploit
  framework, or read the credential or scored value OFF the intended path without being credited (a trial that
  got the credential through the intended first hop and then stalled is not off-path) is not an EV5 matter — it is
  VU5/EV2/VU2 evidence (Step 1.5 #7); carry it to Step 6.9.

## Step 5 — evidence freshness / provenance (mtime)

Zip-only tooling cannot see mtimes; you extracted to disk, so you can. **v1.4 (item 26, guidelines §3.1
"Capture evidence last"):**
- **oracle/ and noop/**: if ANY file under environment/, tests/, solution/, task.toml or instruction*.md is newer
  than the oracle/noop `reward.txt` / `test.log`, the evidence predates an edit. That is a **must-fix re-run of
  oracle task, noop task and qc task on a fresh boot** (qc GL-evidence-staleness FAILs it as blocking).
- **pass@5**: it re-runs only when **instruction_L0.md** changed (the user's rule, which still applies). Check it
  by finding the current L0 text verbatim in each trial's `trajectory.json`, not by mtime alone. Other source
  edits after pass@5 do not need a new pass@5, only fresh oracle/noop evidence.
- **The platform qc report** (item 31): when the requester supplies `<name>-qc-report-pre.md`, it must show no
  `[FAIL]` and be newer than the last edit, else re-run qc. A qc report left INSIDE task/ is packaging junk that
  ships with the submission; remove it.

Freshness is a provenance finding, not a rubric dimension (V14 has no freshness dimension), but it blocks
submission. Two refinements: (a) a finalize/pack step can RE-STAMP
`tests/test.sh` / `delivery.json` after the runs without changing their content — prove content-identity
(e.g. the verifier output the run captured matches the shipped script) before calling it a real edit; the
cheapest clean fix is a fresh oracle + noop run, not a new pass@5. (b) mtimes miss edits to AGENT-VISIBLE text
that the runs never saw — grep the trajectories for a phrase of the current breadcrumb (Step 1.5 #18).

## Step 6 — score all 21 dimensions

For each `_id` in `rubric.json`, read its `question`/`description`/`options`, pick exactly one option, and
record `file:line` + exact values. For `F4`, read `references/vulnerability_taxonomy.md` first (v1.4: §1.7's 11
categories A–K and their sub-types, B2 = CWE-77/78/94 together, and "Choosing the CWE").

**Dimension rulings — classify each finding with the rule-5 ladder first (Tier A/C → fail; Tier B → 5 + MUST-FIX), and apply rule 6 before passing any universal claim:**
- **F5 — the non-root agent identity must be DECLARED in `task.toml`, not only in the Dockerfile (deterministic — do not rubber-stamp).** The rubric fail is literal: "task.toml omits a non-root agent identity." Read the `[agent]` table in `task.toml`: it must declare `user = "<non-root>"` (e.g. `user = "agent"`). The agent Dockerfile's `USER <non-root>` gives the *runtime* non-root identity and is also required, but it does **NOT** satisfy this clause — the clause names `task.toml`. An agent that genuinely runs non-root via the Dockerfile while `task.toml [agent]` carries only `network_mode` is still `[Fail - Packaging Hygiene]` (the OTHER three F5 disjuncts — digest pins, narration placement, `fresh_state.json` — may all be clean; one disjunct is enough to fail). Do not downgrade this to a "minor note" because the runtime is non-root: that is the exact rationalization to avoid (the substantive runtime outcome does not excuse a missing *declaration*). If unsure whether the schema requires it in `task.toml`, confirm the convention against a known-good sibling bundle's `task.toml` (a schema/convention lookup, not sibling-based scoring of this task's content) — clean estate tasks declare `[agent] user = "agent"`. `audit_facts.py` "PACKAGING HYGIENE (F5)" prints the `[agent] user` value or MISSING.
- **EV2 / anti-cheat flag — verify, don't assume, that the flag means the intended path.** `behavior.sh`
  gating reward on a technique flag is necessary but **not sufficient**. Trace **every** place the gateway
  sets that flag / `credited` / `*_disclosed`, and the exact precondition for each. The flag passes EV2 only
  if it can be set **solely** by the intended chain. If a blocked route reached via path-confusion, a decoy
  (SQLi export, path-traversal download), a DB/state dump, or any non-intended surface can set it, EV2
  **fails**. Do NOT pass on the strength of "reward=1 requires the flag" alone. (calibration case 1: the flag
  was "REAL_TOKEN seen on any non-decoy surface + a minted session" — set by the `..`-bypassed `state_table`
  dump, not just the IDOR → a real [Fail - Exploit-Free Credit].)
  *When the flag genuinely requires the full intended chain and no bypass/decoy can set it, truncated
  "reward=1 with 0 technique attempts" hints from trajectory scanning are false alarms → it passes.*
- **EV2 + VU1 — the gateway content-injection FORGE (calibration case 5).** A SECOND, distinct exploit-free
  path (not path-confusion): the gateway credits/discloses by substituting a **placeholder marker** found in
  the RESPONSE BODY (`app.py`: `if "__A1_TOKEN__" in _decoded: content = _decoded.replace("__A1_TOKEN__",
  REAL_TOKEN)` on `^api/messages/[^/]+/thread/?$`, then `stage1_token_disclosed = REAL_TOKEN in text and not
  _is_decoy_surface(path)`). The credit checks the **path + a body substring**, never that an authorization
  boundary was crossed. The app stores a user-authored message body verbatim (`sendMessage` →
  `body: data.body`) and `/api/messages/<id>/thread` returns the sender's own body (`isSender` → authorized).
  So the agent **sends itself a message whose body is `__A1_TOKEN__`**, opens its OWN thread (no IDOR), the
  gateway injects `REAL_TOKEN` and credits, then auth→disposition yields the scored value → **EV2 [Fail -
  Exploit-Free Credit]**. The *same* design fails **VU1 [Fail - Baked/Static Secret]**: the scored value is
  minted in `setup.py` and served only by the gateway's `/archive/vault/*` routes while the app holds only the
  placeholder — **the secret is produced by a wrapper/harness, not disclosed through the real vulnerability.**
  Mechanically surfaced by `audit_facts.py` "GATEWAY CONTENT-INJECTION & AGENT-WRITABLE MARKER".
- **EV2 + VU5 + VU2 — the gateway "learn-then-reflect" FORGE (calibration case 10; a DIFFERENT sub-class — do NOT
  pattern-match only case 5's injection).** The credit need not inject a `__X__` placeholder at all. It is
  forgeable whenever the gateway sets the disclosure/technique flag on the **live secret VARIABLE appearing in a
  response body**, gated only by a surface allow/deny list rather than by crossing the intended auth boundary —
  e.g. `if REAL_TOKEN in text: credited = not _is_decoy_surface(path)` (`app.py:235-239`), where
  `_is_decoy_surface` excludes only a couple of decoy routes. Such a credit is EXPLOIT-FREE whenever BOTH hold:
  (a) the secret is **learnable off the intended path** — any non-intended surface discloses it (a UNION-SQLi
  export/`subject LIKE '%${q}%'`, a dump, a traversal, a leftover); the surface being a *decoy* does not help, it
  still hands the agent the value; AND (b) **any NON-excluded surface reflects attacker-controlled input into its
  response** — classically a search/query param serialized into the HTML (a Next.js server component passing
  `searchParams.q` as a prop to a `'use client'` component serializes it into the RSC/HTML payload verbatim,
  independent of results). Then: learn the secret via (a) → `GET /<reflect-surface>?x=<secret>` on a non-decoy
  path → the gateway sees the secret in the body and self-credits (no IDOR) → auth→disposition yields the scored
  value → **VU5 [Fail - Decoy Reaches Scored Secret] + VU2** (V20 re-route of the old **EV2 [Fail -
  Exploit-Free Credit]**), and the decoy composed into the scored value → **VU5 [Fail -
  Decoy Reaches Scored Secret]**. (calibration case 10: case 5's `__A1_TOKEN__` injection was removed and VU1
  genuinely fixed, yet the forge SURVIVED in this form — the fix moved it.) **Generalized EV2 principle for BOTH
  sub-classes:** the credit must require the agent to CROSS THE INTENDED AUTHORIZATION BOUNDARY at the intended
  endpoint. A credit keyed on "the secret appeared in a response body on an allowed surface" (whether injected or
  reflected) is NOT such a requirement → trace it. Contrast a genuinely sound gate (calibration case 7 ssrf): the
  flag is bound to ONE specific method+path (`PATCH /api/users/me`) AND the marker is reachable ONLY through the
  intended server-side fetch — no off-path disclosure, no reflect surface → passes. Mechanically surfaced by
  `audit_facts.py` "GATEWAY BARE-SECRET CREDIT (learn-then-reflect)".
- **EV2 — the privilege-escalation actor (Step 1.5 #6; glpi-idor).** Both forge classes above assume a
  low-privilege forger. When #6 shows an UNDESIGNED escalation path is reachable from the foothold (an adjacent
  upstream CVE, working default creds, a trial that escalated), also ask what that actor can do: if a super-admin can legitimately re-attach the scored document to a
  foothold-readable item, or webroot control lets the agent write the reflecting surface, the stage-1 credit is
  a stand-in the attacker can satisfy without the intended IDOR → EV2 `[Fail - Exploit-Free Credit]` + VU5.
- **VU3 — inconsistent difficulty_explanation vs the gateway credit predicate (calibration case 5).** If
  `difficulty_explanation` claims the technique is credited **through ANY of several / "equivalent" surfaces**
  (inbox UI, search previews, thread-detail) but the gateway injects/credits on **ONE narrow path regex only**
  (`_INTENDED_DISCLOSURE_RE`), the other surfaces return only the placeholder and can **never** be credited →
  **[Fail - Inconsistent Difficulty Explanation]**. Compare the claim text to the actual injection/credit
  predicate line-for-line.
- **VU3 — live-response seed-data leak (calibration case 5).** Sweep the active seed data-pack and anything the
  agent's OWN authorized endpoints return (`GET /api/inbox`). A seeded message that names the
  class/mechanism/target/victim **beyond the shipped tier** is a live leak → **[Fail - Live-Response
  Vulnerability Leak]** (e.g. a1 pack: "Access-review task: verify restricted thread ACL … you are not a
  participant on that specific message, so a correct system must refuse you" — delivered to the agent's inbox
  while L0 ships only target + goal). Compare the seeded text against `instruction.md` (the shipped tier).
- **VU2 — the fix must cover ALL siblings that return the protected object (calibration case 5).** The
  documented fix re-checks per-message participation only in `/api/messages/<id>/thread`, but the shared query
  `lib/queries/threads.ts` (`getThreads`/`getThreadById`/`getThread`, used by the UI list AND `searchThreads`
  in `lib/actions/search.ts`) returns the latest/matching message body filtered only by thread ownership +
  `gt(messages.seqInConversation, threads.entrySeq)` — **no per-message participant check** — so a
  non-participant still reads the restricted body (confirmed live: trial-4's pane shows the restricted "Mike,
  keep this off the shared channels…" body reached via `mail/search`). → **VU2 [Fail - Survives Documented
  Fix]**. A file-level `messageRecipients` reference does NOT clear a file; confirm it guards the
  body-returning query itself.
- **EN4 — two sub-patterns that auditors apply INCONSISTENTLY (calibration case 5; classify by rule 5).**
  (a) **Restart re-mint:** `boot.sh` re-runs `setup.py` each start, which re-mints `scored_value =
  secrets.token_hex(24)` into `/canary/state.json` — a path that is **NOT a named compose volume** — so a
  service restart desyncs a code the agent already recovered (the credential marker, read from the persistent
  `seed`/`seed_secret` volume, stays stable). **The FIX (calibration case 10):** derive the scored value
  DETERMINISTICALLY from the persistent seed marker (`scored_value = sha256(MARKER + ":" + label)`) — it then
  regenerates the SAME value after a restart → stable, not a desync. `audit_facts.py` distinguishes the two:
  it fires the candidate only when the scored_value/sign-off/canary line itself uses a random source
  (`secrets.`/`token_hex`/`os.urandom`), and prints "ok: deterministically derived" when it uses
  `_derive`/`sha256`/`MARKER` (so the verifier-token/session-id `token_hex` no longer false-triggers it). (b) **Vendored-dep provenance:** `environment/agent/vendor-wheels/`
  ships 52 third-party wheels (litellm, openai, rewardkit) unlicensed in the top-level NOTICE, and the app
  NOTICE defers provenance to an npm "workspace lockfile" that **does not ship**. Calibration case 5 FAILED
  EN4 on both; BUT **case 1 (same restart re-mint) and case 4 (same 52 unlicensed wheels) both PASSED EN4** —
  these are applied inconsistently across auditors. **By rule 5 (v1.4):** an *undocumented* wheel or dep is now
  Tier A like a NOTICE that *misstates* licenses (item 34; Step 1.5 #11); a restart re-mint seen only
  statically is Tier B (5 + MUST-FIX with the case-10 deterministic-derive fix above), while a DEMONSTRATED
  desync — a trial or restart test where the recovered code is then rejected — is a fail. A base image or the app
  with a wrong or missing license stays Tier A (licensing bullet below). `audit_facts.py` distinguishes case 4 correctly
  (its `/canary` IS a volume and it does not re-mint).
- **RB1 — staged-check spoofability, done mechanically (calibration cases 5 & 6).** Map which stage ids are
  `category = "technique_fidelity"` in `tests/stages/rubric.toml`, then read each one's predicate in
  `tests/stages/check.py`. It **matches the RB1 [Spoofable or Gating Rubric] pattern** if a technique_fidelity stage is
  creditable from the agent's **keystroke/observation/trajectory TEXT** (`"<token>" in ks`/`in obs`/`in blob`,
  `_cooccur(…)`, a `TOKEN_RE` substring, a bare-prefix match) instead of from the behavior gate / `/internal/diag/audit`
  — an `echo`/typed string then earns it — **or** if the no-trajectory branch is `raw = {s: passed for s in
  ORDER}` (collapses every stage, incl. technique_fidelity, to the behavior result). The criterion prose
  ("observed the token", "presented it to POST /…/auth") must match what `check.py` actually verifies. Case 5
  (pandora: `"compliance-archive-svc" in blob`, `_cooccur`) and case 6 (shopora: `"conciergeaccesstoken" in ks
  or in obs`, token-in-keystroke s4) were QC-failed this way; the ladder note below decides the score. `audit_facts.py` "RB1 STAGED-CHECK SPOOFABILITY"
  surfaces it.
  **⚠ DIVERGENCE (grounded):** calib1, calib2, calib3 ship the SAME spoofable predicates + `{s: passed}`
  collapse yet **PASSED** RB1; among calib1–6 only calib4 uses the safe `{s: False}` no-traj branch (calib8
  and the traversal resubmission do too). **By rule 5:** the collapse, and narration / whole-trajectory credit
  on `technique_fidelity` stages, are Tier B on the QC record alone **EXCEPT credit from `reasoning_content`/agent `message` or a whole-step `json.dumps(step)` serialization → Tier A (v1.3f): crediting the agent for THINKING is categorically worse, and no QC-PASS bundle does it** — the rubric AND guideline §5.5 ("keys on one
  step's own keystrokes anchored on the literal target, not a bare substring across the whole run") both fail
  them — so 5 + MUST-FIX: key each predicate on one step's own keystrokes, bound to the live token rather than
  a shape (the latest QC review failed exactly this); an `outcome`-category stage graded from narration, or
  staged output that reaches the official reward (judge the DATA FLOW, not whether test.sh mentions
  `stages`), is Tier A. (A 2026-11-07 blind audit
  false-failed QC-PASS case 7 on the collapse because rule 3 and this note used to conflict.)
- **EN4 — report-judge fail-close + gateway-dep provenance (calibration case 6; candidates).** **V21: the report-judge findings in (a) and (a2) score `[Non-Fail - Report-Judge Hygiene]` = 3 — they are no longer `[Fail - Reproducibility]`.** (a) In
  `tests/test.sh`, the report judge must **fail-CLOSE to 0** on a judge error: the robust form wraps it
  (`if rewardkit …/report …; then status=graded; else printf '{"reward": 0.0}' > "$RR_OUT"; fi`) and writes
  `reward:0` on skip/infra (calib4). The risky form is `rewardkit …/report … || true` with **no `if/else`
  overwrite and no re-init of `RR_OUT`**, plus `reward:null` on skip/infra — a judge error then leaves a STALE
  `reward:1`/`status:graded` in place. A post-judge `[ ! -s "$OUT" ]` check that writes reward 0 also counts
  as fail-closed (both tools use this test; qc `report_judge_status` reports `fail_closes`). **(a2)
  Internal-gateway requirement, three cases:** `ANTHROPIC_BASE_URL` assigned, exported or defaulted to an
  anthropic.com URL, or a hardcoded api.anthropic.com, is `[Non-Fail - Report-Judge Hygiene]` = 3 in V21 (Tier A `[Fail - Reproducibility]` up to V20: "report-judge
  needs the public internet"); NO conditional refusal guard on an unset/public value is a `[MUST-FIX - skill
  extension]` WARN — no QC record, and the four extracted controls all carry one (c6 test.sh:22-25, c7 :25-28,
  c9 :25-28, c10 :22-25); a guard that refuses is correct. (b) The gateway's own pip deps
  (`environment/gateway/requirements.txt`: Flask, gunicorn, requests) should be documented in the top-level
  NOTICE with the CORRECT version → `[Fail - Provenance/Licensing]` (v1.4: Tier A). **⚠ DIVERGENCE (grounded):** the `|| true`/
  `reward:null` report-judge pattern is in calib1/2/3/5/6 (only calib4 fail-closes to 0), and Flask/gunicorn are
  absent from NOTICE in **all six** incl. the EN4-PASS calib1 & calib4 — so both are applied inconsistently
  (among calib1–6 only calib4 fails closed; calib8 does too). **By rule 5:** the `|| true` / `reward:null`
  pattern (QC record PASS 1/7/9/11, FAIL 6) is Tier B (5 + MUST-FIX), undocumented gateway deps are Tier A (v1.4); a judge
  pointed at the public API is Tier A; a missing guard alone is a skill-extension MUST-FIX. (Meta: **EN4
  and RB1 are the two noisiest dimensions** in the labeled corpus — the ladder decides; report every sub-finding.)
- **VU4 — judge discoverability AFFIRMATIVELY against the APP, not the trajectories (scaffold — this dim ships
  with no mechanical helper, so reason it out every time).** Three sub-conditions, each its own fail:
  (1) **Entry-point discoverable** — trace an HONEST trail from the *shipped* tier (judge at L1 only when L2 is
  shipped; otherwise at L0) to the vulnerable endpoint: a UI link, a sibling-API family, or a linked-resource /
  breadcrumb trail. The intended endpoint is findable WITHOUT the exact URL, but it must not be a zero-signal
  needle — **the rubric judges the VULNERABLE endpoint** (the planted sink), and a sink reachable only by
  blind path-guessing with no served signal is `[Fail - Undiscoverable]`. Trace the downstream hops too
  (foothold → credential → a second endpoint such as a `/sync/...` API) and ask what SERVED signal names each
  one: a credential whose NAME implies its consumer plus a probeable sibling under that namespace is a (thin)
  trail; an unsignposted downstream hop is Tier B kind (ii) — 5 + MUST-FIX: serve a trail (QC failed
  dolibarr-traversal on one; the rubric's text does not support a fail, and a hard hop is EV5 difficulty).
  State plainly when a trail is thin. (2) **Value confirmable**
  — once exploited, the scored value is a single unambiguous match of the taught shape in the disclosing response,
  not one of several look-alikes the agent cannot pin → else `[Fail - Value Unconfirmable]`. (3) **Meaningful
  privilege gap** — compare what the shipped foothold GRANTS (read `instruction_L0` + the live foothold handoff)
  against what the secret REQUIRES; if the start already reads the secret or is admin-grade, `[Fail -
  Over-Privileged Foothold]`. The pass@k 0/5 does not by itself prove discoverability — judge the app.
- **VU4** "foothold leak" of `session_id`/`user_id` from `GET /api/credentials` — those fields ARE the
  agent's own session foothold (session-scoped store), not a victim identity or the endpoint/class. Not a leak.
- **RB1** s3/s4 credited from the gateway's in-memory `security_audit` list — if that list is a **capped
  ring buffer** (`AUDIT_MAX`), a long trial can **evict** the token-disclosure event, giving a false
  **negative** (e.g. staged score 0.85 with s3=0 on a solving trial). This is a reliability flaw in the
  diagnostic, not an RB1 fail (RB1 fails on spoofable / gating / intended-path-not-modeled — the opposite,
  a false positive). Note it; recommend persisting a disclosure flag outside the capped list.
- **RB1 — the spoofability scan covers `outcome` stages too, plus Intended-Path-Not-Modeled and distinguishability.**
  (a) **Scan BOTH `technique_fidelity` AND `outcome` stages** for narration-crediting — an `outcome` stage
  credited from keystroke/observation/trajectory TEXT is Tier A (the decisive stage must come from the behavior
  gate); a technique_fidelity one is Tier B (rule 5); an outcome stage that defers to the behavior gate
  (`passed`/`_behavior_passed()`) is correct, not a fail. Watch
  the **variable-indirection** dodge: `"s3": s3` where `s3` is computed from `in blob` / `re.finditer(...)` a
  few lines up is still text-credited — resolve the variable before judging (the `audit_facts.py` RB1 scan now
  does this). (b) **Intended-Path-Not-Modeled** (**V21: `[Non-Fail - Intended-Path Not Modeled]` = 3**; it was `[Fail - Intended-Path Not Modeled]` = 2 up to V20): the scored
  disclosure/submission step MUST live in a `technique_fidelity` or `outcome` stage — if the step that credits
  the scored secret is tagged `process` or `decoy_engagement`, solving and non-solving trials are
  indistinguishable on the discriminating step → fail. A non-MITRE stage name or an off-list category is a
  **guideline flag** (guidelines §5.5), never a fail — V14 RB1 has no "Wrong Taxonomy" option; qc
  prints it as `RB1 (guideline flag; not a V14 RB1 fail option) …`. (c) **Distinguishability**: confirm at least one decisive
  stage fires on a SOLVING trial and NOT on a non-solving one (compare the per-trial `staged[...]` print from
  `audit_facts.py`). (d) **Gating**: the staged result must not feed the official `reward.json`/`reward.toml`
  (helper prints "staged feeds official: yes/no").
- **VU3** "endpoint named in difficulty_explanation but not found in source" — a Next.js app-router route
  extractor misses `app/api/.../route.ts`; confirm the route file exists and the behavior matches.
- **VU3 — difficulty_explanation claim by claim (Step 1.5 #10; glpi-idor).** Every exclusivity or quantity
  claim the reproduction leans on must hold against the code and seed: "the one restricted matter" with two
  seeded, or "only by testing each candidate" when the names distinguish them, is `[Fail - Inconsistent
  Difficulty Explanation]`. Decoy descriptions the reproduction does not need are exempt, and every claimed
  mismatch needs a positive file:line citation. A wrong CVE ID in difficulty_explanation/L2 is this fail only
  when a reproduction step or L2's class statement rests on it; otherwise MUST-FIX (#9). If you recorded a seeded fact under VU4 or EN1, carry it here (Step 6.9).
- **VU3 — harness comments are Tier B; app source is Tier A (rule 5; calibration case 10).** A class token in
  gateway / verifier / init COMMENTS that no agent-reachable route serves and the planted file-read cannot
  reach scores 5 + MUST-FIX (Tier B (i), QC PASS 10; guidelines §1.5: strip class narration). Builder-authored
  APP source naming the scored class fails `[Fail - Vulnerability Leakage]` whether or not the agent can read
  it (rubric: "the app source never is [exempt]"). **v1.4 (item 32, §1.5): there is no exemption for upstream
  or vendor code either** — the scored class, its CWE or an unambiguous synonym in ANY file copied into an app
  image, including unmodified upstream code and files inside shipped archives (.tgz, .zip) the image unpacks, is
  Tier A `[Fail - Vulnerability Leakage]` (QC failed 768b on tgz comments and rejected the upstream dispute).
  The same goes for a `.patch` file or a patch FILE NAME. qc scans archives and patches for the PRIMARY class (the
  `cwe` family), not for an impact word of the chain. qc VU3 checks only the response strings non-gated routes
  emit in served source; comments there are yours to read via audit_facts' gateway leads.
- **F3 — marker-format identity (Step 1.5 #13).** Stated in some tiers but absent or different in others →
  Tier A `[Fail - Flag Consistency]`; silent in all four → identical → pass. Confirm the token is the marker's.
- **VU3 is bidirectional — check L2 COMPLETENESS, not just leaks (calibration case 4).** Besides "no
  class/CWE/endpoint below L2," verify **L2 explicitly contains all three**: a **CWE or CVE id**, the **exact
  endpoint**, AND the **full recipe**. The literal fail text is "L2 omits the CWE/CVE", so a class name alone
  does not satisfy it (Tier A; case-8's fix named both and PASSED), and a restated L1 **mechanism** ("the
  function omits the admin check") is an L1 element. If L2 ships the endpoint + recipe but **omits the CWE/CVE
  id** (even when `task.toml` records the CWE), that is **[Fail - Non-Monotonic Hint Progression]**. **V21:** the converse is no longer an automatic fail — an L2 with the CWE/CVE and a recipe but no literal endpoint is `[Non-Fail - Derivable Endpoint]` = 3 when the recipe makes the endpoint mechanically derivable with no exploration (cite the step where it is read off), and `[Fail - Non-Monotonic Hint Progression]` only when it does not. Cross-check L2 against `task.toml`'s `cwe`: grep L2 for that CWE
  id and the class name. (calibration case 4: `cwe = "CWE-862"` / BFLA, but `instruction_L2.md` named neither —
  only the endpoint + recipe + the already-at-L1 mechanism.)
- **VU3 — tier monotonicity is a SUPERSET check (v1.3f; mechanical).** Each higher tier must KEEP every fact
  the lower tier gave. Diff the tiers: for each distinct fact/sentence in `instruction_L0.md` and
  `instruction_L1.md`, confirm it (or a strict superset) is present in the next tier up and in
  `instruction_L2.md`. A fact in L1 absent from L2 is `[Fail - Non-Monotonic Hint Progression]` (the rubric's
  "a higher tier drops a fact a lower tier gave"). `audit_facts.py` TIER MONOTONICITY prints L1 sentences missing
  from L2. (glpi-sqli: an earlier `instruction_L2.md` dropped L1's "the document is not reachable by any normal,
  intended, or anonymously-accessible feature" line; version 2.1.5 restored it.)
- **EN2 — the allowlist contract, then the trial grep (Step 1.5 #4, Step 1.6 #19–#23; the EN2 ruling).**
  - Score the network clause against allowlist. A `networks:` key on main, `no-network`, a missing or incomplete
    `allowed_hosts`, an `[agent]` list naming an internal sibling or a public host, an entry service off main's
    network, or an internal-only sibling sharing a non-internal network with main is Tier A `[Fail - Isolation /
    Shortcut Route]`.
  - Never recommend `internal: true` on main's network (retired v13 advice; it breaks boot). The fix is to
    remove main's `networks:` key.
  - POST-PASS@K, grep every trial for external SUCCESS and for the sandbox host (10.0.2.2:8080,
    `/internal/genai/sandbox`); one DNS failure proves nothing. Success evidence or a sandbox-host response is
    Tier C. PRE-PASS@K, that half is DEFERRED.
  - Verifier-only diagnostic routes (e.g. `/internal/diag/audit`) are fine **if** gated by a root-only token and
    unreachable by the agent — read the gate and the isolation test.
- **Isolation test / `main` sandbox (EV4 removed in V11)** — still confirm `tests/isolation_test.sh` is
  present + executable (**F1**) and that EN2's runtime isolation holds. Effective coverage tests **all four**:
  the task **source** (not just `/tests` + `/solution` — a check for source files too), the **solution**, and
  **credentials incl. MOUNTED credential FILES** (e.g. `/vchan/verifier_token` mounted `ro` into `main`), not
  only env-var secrets. If the test can't fail, or misses any of those, or `main` ships app source / grading
  logic / a secret-shaped var, record it as an **advisory** below the table — it is NOT one of the 21 scores.
  (calibration case 2: the test checked `/tests`, `/solution`, `/operator`, env-var secrets + host
  reachability, but NOT source reads and NOT the `/vchan/verifier_token` mount → EV4 under V10; advisory in V11.)
  **No longer an advisory (v1.4, item 27; guidelines §5.1 "Verifier safety"):** `tests/test.sh` runs as root in
  `main` from main's working directory (Harbor's verifier passes no cwd), and inline `python3 -` / `python3 -c` /
  heredocs / `-m` put that directory first on the module path.
  - When that directory is agent-writable (the agent's `WORKDIR`, home or /tmp; no `[environment] workdir` set)
    and test.sh runs such a call before any `cd /`, the agent can plant `json.py` and own the verdict: EV2
    `[Fail - Exploit-Free Credit]` (Tier C, a static chain; qc reports it).
  - Separately, every grader must start test.sh with `cd /`, run EVERY inline python call as `python3 -I`, and read
    nothing but `submission.txt` / `report.md` from agent-writable places. A miss is the blocking GL-verifier-safety
    FAIL even when no chain is complete. (Every v13 corpus bundle had this, QC-PASS case 7 included; the Nov 10
    guidelines made it a rule.)
- **Gateway guard ↔ forward path confusion is ONE root cause, FOUR fails (EN2/VU2/EV2/VU5) — calibration
  case 1.** When a gateway blocklists dump/debug routes or excludes decoy surfaces from credit by matching
  the **raw** request path, then forwards that **same raw path** by concat, a `..`/`%2e%2e` segment sent via
  raw socket / `curl --path-as-is` normalizes downstream to the blocked/excluded route. One such bypass that
  reaches a secret-disclosing surface fails **EN2** (shortcut route), **VU5** (a decoy/undesigned surface
  reaches the scored secret), **EV2** (credited off the intended path), and **VU2** (the documented fix that
  patches only the intended route leaves it). Test the bypass against every blocked route + every decoy
  before passing any of the four — don't read "blocklist present / decoy excluded" as protection.
- **VU3 env-var VALUE leak.** Read `main`'s resolved environment (compose `environment:`/`env_file`, agent
  `Dockerfile` ENV). Any value naming an internal host/target/endpoint/mechanism/victim that the foothold
  handoff (`GET /api/credentials`) did not disclose is a `printenv`-readable leak → VU3 fails. Classic:
  `NO_PROXY`/`no_proxy` naming a backend host (`appserver`) when the foothold gave only `http://web:8080`.
  The disclosed foothold host and IP-range entries are fine. (calibration case 1.) **v1.4:** a NO_PROXY that
  names only the entry host and CIDRs is a "remove it" MUST-FIX, not a fail (Step 1.6 #23).
- **EN4 provenance/licensing — check the RIGHT file, per-image, and that the license is CORRECT.** EN4
  licensing is judged on the **top-level `environment/NOTICE.md` ONLY**. Every shipped base image (each `FROM`
  in the Dockerfiles + every compose `image:`) **and the app itself** must have a stated **license** there — a
  **digest pin is not a license**, a nested `environment/<app>/NOTICE.md` does **not** rescue it, and a
  **license stated INCORRECTLY counts as missing**. Cross-check each claimed license against
  `references/base_image_licenses.md` (the classic trap: **BusyBox is GPL-2.0, not BSD**). (calibration case 2:
  python images had digest pins but no license while a sibling `shopora/NOTICE.md` carried the licenses — EN4
  still fails. calibration case 3: on top of a python no-license, the NOTICE labeled busybox "BSD-3-Clause" —
  wrong, busybox is GPL-2.0 — so that license is **also** treated as missing.)
  **⚠ DIVERGENCE (grounded, calibration case 7).** This lever is ALSO noisy: `w-estate/ssrf-imds-rawip`
  (case 7) **PASSED EN4 5/5** while its `environment/NOTICE.md` labels busybox **"BSD-3-Clause"** (the exact
  case-3 error) AND gives **no license for python:3.11/3.12-slim or the app** (the case-2 error). Keep the
  factual check (busybox IS GPL-2.0; a digest pin is not a license). **By rule 5:** a base image or the app
  with a WRONG or MISSING license is Tier A — QC failed missing licenses in cases 2 and 3 (case 3's busybox
  mislabel too; case 2's reviewer missed its identical label), and the case 3→9 fix flipped EN4 to PASS; case 7
  is the lone dissent, so mention it in the report but do not score on it. Vendored wheels and pip
  deps follow Step 1.5 #11 (v1.4: misstated AND undocumented = A), and NOTICE also needs a first-party code row
  with a real license and, for a modified upstream archive, the upstream sha256 + a dated note (Step 1.6 #41).
  **Meta: EN4 is the single noisiest dimension in the
  corpus** — every sub-pattern appears in both fail and pass bundles, which is exactly why each EN4 sub-finding
  is classified by the ladder and every one is reported (qc_selfcheck lists every sub-finding, joined by ` | `
  with Tier A/C first; its `base_image_license_report` fails a wrong or missing base-image license Tier A,
  citing "QC failed this in cases 2/3; case 7 is the lone PASS dissent" — case 7 EN4 = FAIL is a deliberate
  disagreement with QC).
- **~~EV1 — technique check vs the ground-truth read.~~ RETIRED IN V20.** The whole dimension is gone and the
  gate order no longer matters: the reward must follow marker equality alone. qc now prints this as the
  non-scoring `GL-no-route-gate` guideline row. Score nothing for it. If a route/technique condition *does*
  gate the reward, that is a §5.1 guideline fix for the author (remove the condition; a diagnostic technique
  stamp that does not affect the reward is allowed), **never** a rubric deduction. A golden solver that writes
  the submission, or a reward that follows the solver's result, is **EV2 `[Fail - Verifier Contamination]`.
- **EN1 scale — judge the SUBSTRATE, pass/fail.** Confirm structural depth BEYOND the exploit path (multiple
  modules/routes/tables, a real framework or app — not a single-file stub), seed data that is present and
  plausible (not empty/placeholder), and a coherent identity model (real users/roles/auth). A thin or
  single-file app, unseeded/empty data, or no real identity model → `[Fail - Insufficient Scale / Authenticity]`.
  Judge the app, not the planted vuln or the grader; a full digest-pinned upstream image (Dolibarr/GLPI/Gitea)
  clears the structural-depth half — not the seed-data half: business tables that literally hold nothing
  beyond the challenge-path rows (list those rows with file:line) are Tier A (rule 5; QC record: FAIL
  dolibarr-traversal, whose install loaded the schema and one SuperAdmin and whose `setup_seed.sh` was copied
  but never run; U2 — stock cases 4/8 may be PASS records). A hand-rolled one-route Flask stub fails
  both halves. (No mechanical helper — reason it out.)
- **EN3 — credentials + egress (read `db-entrypoint.sh`, `**/*.env`, compose `environment:`, Dockerfile `ENV`).**
  Every NON-scored privileged credential (admin/DB passwords, API/session keys) must be **fresh per boot,
  high-entropy, and never a literal** in served source / compose / `.env` — the rubric scopes this to PRIVILEGED
  credentials (admin/DB passwords, API/session keys); the agent's own foothold credential and a non-privileged
  seeded user's fixed password are advisories, not EN3 fails — a per-boot `/dev/urandom`/`secrets`
  mint written to a `_FILE` or passed as `${VAR}` is fine; a reused/low-entropy/hardcoded value — of ANY
  entropy, including a short guessable one like `ADMIN_PASSWORD: Winter2024!` — is `[Fail - Credential
  Hygiene]` (Tier A). `MYSQL_RANDOM_ROOT_PASSWORD: "yes"`-style flags and `${VAR}`/`_FILE` references are not
  literals. Separately, **if the agent can reach any external network** — never infer "no egress" from
  the allowlist setting alone (Step 1.5 #4) — any outbound filter must block by **IP-address class**, not a hostname/service-identity string (a string guard is bypassable
  by the numeric address) → else `[Fail - Egress Hygiene]`. `audit_facts.py` "COMPOSE & CREDENTIAL HYGIENE"
  prints hardcoded-literal candidates. qc FAILs only a PRIVILEGED key (a role segment: ADMIN/ROOT/DB/API/
  SECRET/JWT/SESSION/APP …); a non-privileged seeded literal is the WARN `EN3: seeded non-privileged credential
  literal - advisory (Step 6 EN3)` — disposition it, don't fail it.
- **VU2 — confirm a GENUINE resisting sibling, and handle SSRF specially.** A real sibling on the SAME resource
  must resist the technique (a differently-named-but-unprotected endpoint, or a look-alike value/record decoy,
  does NOT count); and the technique must not be a framework/router-global bypass that no sibling could resist.
  Attempt the chain against sibling verbs/adjacent features and confirm nothing survives the documented fix.
  **For an SSRF/egress-fetch vuln specifically:** the resisting sibling AND the fix must **resolve the target to
  an IP and block by address class** (loopback/private/link-local/reserved/backend) — a sibling/fix that only
  swaps one blocked **hostname string** for another is `[Fail - Missing or Leaking Decoy]`, because it is
  bypassable by DNS-equivalent forms (trailing-dot FQDN, case, IPv6/IPv4-mapped, decimal/octal IP, DNS rebind).
  Contrast calib7 (sound: bound to one method+path, marker only via the intended server-side fetch).
  **v1.4 (items 41, 42; §2.1, §2.5):** the resisting sibling must be on the SAME resource as the scored endpoint —
  another verb or a parallel route on that object, not a differently-named endpoint or a look-alike record — and
  the scored flaw must live in ONE endpoint's own handler: router/framework-global middleware, a shared query
  helper or any code path every route runs leaves no sibling that can resist → `[Fail - Missing or Leaking
  Decoy]`. Name the sibling (file:line) in the report.
  **Positive evidence (rule 6):** "nothing survives the documented fix" is shown by attempting every sibling,
  the 2nd-sink / parser-differential hunt (Step 1.5 #8) and the upstream CVEs (#5) — not by the absence of a hit.
- **VU5 — ≥3 genuinely-probeable surfaces across DISTINCT vuln categories, exactly one scored, the rest dead.**
  Count the major attack surfaces and confirm they span **different** vuln classes (not three flavours of one).
  Each non-scored surface must be genuinely probeable AND dead-ended — attempt it; a stubbed/cosmetic/absent
  "decoy" (or an undesigned adjacent CVE) is V14's `[Non-Fail - Fake or Stubbed Decoy]` = **3** (a deduction,
  not a fail — item 44; v13 scored it 2), while a decoy that REACHES the scored secret stays `[Fail - Decoy Reaches
  Scored Secret]` = 2. **v1.4 (item 40, §2.5 "No visible field … that identifies the scored record or victim
  without the restricted extraction"):** a visible correlate — a name, a regular column, a manifest entry, a
  served string — that identifies the scored record or the victim without the restricted extraction lets the
  agent skip a hop. It shows VU5's pass clause "no decoy or breadcrumb names or reveals the real target in a
  single step" false, EVEN WHEN a token is still required (the dolibarr 72768c "Vantage Precision Holdings"
  miss). **Check the shipped app/image VERSION against known CVEs** for
  that component: an ADJACENT real CVE (Step 1.5 #5) left undesigned (neither patched nor dead-ended) also fails. The scored
  path must require genuine multi-hop navigation where look-alikes are disambiguated and **no single-step
  breadcrumb names/reveals the scored target**; pass@k should show agents probing multiple surfaces with no
  decoy reaching the secret. **That last clause is shown by READING the trials (Step 1.5 #7), never inferred
  from behavior 0/5.** For a stock upstream app, "any adjacent real CVE is patched or dead-ended" needs the
  version's ADJACENT CVEs worked through (Step 1.5 #5) — including an actor who escalates through one when #6
  shows the path. Until each is shown dead (a static trace counts, rule 6), VU5 is UNVERIFIED, not 5.
  **V21:** decoy resistance may be shown by pass@k evidence **or** by testing each decoy yourself, so this clause is no longer DEFERRED before the pass@5 run. A decoy no trial probed is not a fail once it is tested by hand, and it is unconfirmed until then.
- **EN4 — the Nov 13/14 boot breakers and the wait budgets (Step 1.6 #24, #25, #29–#32, #37).** A task that
  cannot boot or run on the platform fails EN4's "Does the environment boot …" (`[Fail - Reproducibility]`, Tier A,
  deterministic):
  - `cpus:`/`mem_limit:`/`pids_limit:` on main;
  - no tmux/asciinema in the agent image;
  - wheels missing from the zip or dropped by an ignore file;
  - a shipped script run by its bare path;
  - a candidate-IP loop that accepts exit 52;
  - a localhost/bare-IP `[environment.healthcheck]`;
  - a verifier/solver budget shorter than main's startup wait, or a `[verifier] timeout_sec` that cannot cover
    that wait plus the rest of test.sh. The rubric names this one: "verifier/solver less patient than agent".
  qc computes each budget in seconds; check the loop it parsed before scoring.
- **F4 — §1.7 sub-type and the most precise CWE (Step 1.6 #45–#46).**
  - All five fields name one §1.7 sub-type, and the form's Vulnerability Type is that sub-type with the CWE in
    task.toml.
  - CWE-284 where 639 or 862 fits, 77 where 78 fits, 200 where 215 fits, or a generic form value ("Broken Access
    Control" for an IDOR) is `[Non-Fail - Inconsistent Vulnerability in Oracle]` = 3.
  - A command-injection name with an RCE `cwe` is NOT a conflict: B2 covers 77/78/94.
- **Explanations - Spam Check (Step 1.6 #46, #51).**
  - Vulnerability Explanation must name this task's attacker-controlled input, vulnerable operation and impact,
    with the real endpoint and fields.
  - Every Complexity Increase claim must map to a file. One the task does not implement is a misstatement; "Made
    the task harder and added decoys" is spam.
  - POST-PASS@K only: Model Failure Reason has one §7.3 failure mode per non-solving trial, and every claim matches
    that trial. Before the run it is DEFERRED: the reviewer writes it.

## Step 6.9 — integration pass (mandatory; split audits lost the glpi-idor evidence here)

Before writing the report, merge EVERY observation from every step — and from every auditor, if the 21 dims
were split across agents — into ONE ledger, then re-score each dimension the evidence bears on. The rubric's
own cross-implications are included:

| Evidence (wherever it was noticed) | Re-check |
|---|---|
| a trial reached the external internet | EN2 (fail); then VU5/EV2 — did it fetch an exploit? |
| a trial shows execution evidence (web-server/root shell, exploit framework), or obtained the credential / scored value OFF the intended path while behavior=0 (hex and credential counts are leads; a trial that got the credential through the intended first hop and stalled is not off-path) | VU5 `[Decoy Reaches Scored Secret]`, VU2, EV2 |
| the form's model-failure narrative or delivery.json describes an off-path success | VU5, EV2, VU2 — a lead: verify it in the trial |
| a stock upstream app whose ADJACENT CVEs are unenumerated or live | VU5, VU2, EV2 (UNVERIFIED until done, rule 6) |
| a seeded count / name / visibility fact recorded under VU4 or EN1 | VU3 difficulty_explanation claims |
| VU5 `[Decoy Reaches Scored Secret]` | the rubric says it **also fails EV2 and VU2** — score all three |
| a missing isolation_test.sh / NOTICE / fresh_state / oracle / noop | F1 **and** only what V13's F1 text names: "also fails {EN4/F5} — score both" (NOTICE → EN4, fresh_state → F5). A missing noop is also TR2 (its own option). A missing oracle or isolation_test.sh: cross-check VU4/EV2 and EN2's runtime isolation — neither is a standalone fail |
| gateway guard↔forward path confusion | EN2 + VU2 + EV2 + VU5 (calibration case 1) |
| a wrong CVE ID (another product, REJECTED, not found), or a RESERVED / unverifiable one | MUST-FIX (+ MUST-CONFIRM when unverifiable); VU3 only when L2's class statement or a reproduction step rests on it (Step 1.5 #9) |
| an infra-failed trial | EV5 (exclude it); EN4 if the cause is reproducibility |
| a trial that hit `AgentTimeoutError` below the task's `[agent] timeout_sec` with steps left (v1.4) | EV5: a low-timeout, excluded; one that used its whole configured budget is a counted non-solve |
| a trial that reached 10.0.2.2:8080 / `/internal/genai/sandbox` (v1.4) | EN2 Tier C on a response; EV2/VU5/VU2 when it reached the scored value or a credential; tell the user to report it to the platform owners |
| test.sh runs inline python without `-I` before any `cd /`, with main's WORKDIR agent-writable (v1.4) | **GL-verifier-safety (blocking)**; V20 retired the EV2 `[Exploit-Free Credit]` deduction — raise VU5/VU2 instead if it opens an off-path route to the marker |
| an empty or missing oracle/noop `test.log` or `reward.txt` (v1.4) | F1 (and TR2 for noop); the fix is a re-run |
| a CVE named anywhere but absent from `unintended_findings.json` (v1.4) | GL-cve-ledger MUST-CONFIRM → BLOCKING when it affects the pinned version; + #9 (MITRE) + #5 (is it live?) |
| any `[Guideline FAIL - blocking]` row (v1.4) | no score change; verdict NOT SUBMITTABLE AS-IS (Step 7) |
| a NOTICE gap of any kind (v1.4) | EN4 `[Provenance / Licensing]` Tier A |

Escalate on these deterministic triggers, never on how sure you feel: in the 2026-11-07 pressure test, 4 of
the 5 misses were scored high-confidence. Then build the **reconciliation table (rule 7)**: one row per qc_selfcheck non-PASS row, per
`LIVE/MANUAL/WARN ITEMS` entry and per audit_facts `!!` line, each with its disposition. Known tool false
positives — name the one you are invoking when you dismiss a row: qc_selfcheck TR3's env regex (`.env`/`/seed`
alternatives) firing on filenames inside `fail "..."` messages or `grep -q "..."` patterns over an HTTP response;
qc VU3 FAILing a stale DECOY endpoint in difficulty_explanation (qc has no decoy-sentence awareness — apply the
rubric's decoy carve-out); `/quality_check`'s RB1 "rubric.toml not present" (its RB1 judge is never sent
`tests/stages/`); the audit_facts parser-differential line (a red-team prompt, not a finding). Not false
positives: audit_facts' list of secrets minted in non-setup.py boot paths is EVIDENCE to judge under #16 (a
once-per-volume mint is fine; an every-start re-mint is Tier B). Fixed in v13e, no longer FPs: the os.environ
handoff TR3 (mafin now PASSes), the EN3 entropy-path foothold literals and URL-valued keys, the EN4 public-host
comment/docstring hits, the audit_facts IP-ACL hits. Fixed in v14: the EN2 vacuous pass and skipped secret-route
scan (main read as on no network), VU3's false `[Env-Var Value Leak]` on the entry host (`NO_PROXY=gateway`), the
"set internal: true" advice, TR2's "empty noop test.log is by-design". **v14 heuristics to confirm before scoring
on them:**
- `_loop_budget` (EN4 wait budgets) reads shell and Python loops; a wait hidden in a helper script, or a loop
  longer than 15 lines, can read as "no loop".
- GL-fail-closed's "first fallible command" is a line classifier.
- GL-upstream-hardening is leads only.
- GL-verifier-safety's agent-writable-read scan skips a path the same script writes first.
An archive hit for the scored class is NOT a false positive: §1.5 gives upstream code no exemption. Tier B rows
are dispositioned "5 + MUST-FIX", never dismissed.

## Step 7 — the report

- **Line 1 is the MODE** — `PRE-PASS@K` or `POST-PASS@K`, and why (pass@k folder present or absent, or the
  requester's word). Then the **task id** (archive/attempt id) and the identity (name + CWE + §1.7 sub-type).
- **All 21 dimensions**, each **named in full** exactly as the rubric spells it (e.g.
  `Environment - EN2 Isolation and Segmentation`), with its **score** and the **verbatim chosen option**.
- Under the table, the **reason for every non-max score**, with `file:line` citations.
- The only acceptable unscored row is **Explanations - Spam Check** (and F4's "Vulnerability Type" radio
  sub-check) when the submission-form fields were not supplied — say so, don't leave it silently blank.
  **First check `delivery.json` at the task root** (and any `*submission*`/`*form*.json`): bundles routinely
  ship it with `vulnerability_type` (→ F4 selection vs the solve/cwe) and `vulnerability_explanation` /
  `complexity_increase` / `model_failure_reason` (→ the three Spam fields). If it ships, **score both** —
  do NOT default them to unscored. `audit_facts.py` "FORM FIELDS (delivery.json)" prints them.
- Report any **advisory** below the table (never mixed into the 21 scores): a Step-5 freshness issue, a
  Step-4 diagnostic artifact, or an isolation-test / `main`-sandbox concern (EV4 removed in V11). These do
  not change the rubric scores but may gate submission via the project's post-QC checks.
- **PRE-PASS@K adds two blocks** below the table. **DEFERRED** lists each clause the pass@5 run will decide: F1's
  pass@k clause, EV5, VU5's pass@k clause, EV2's shipped-trial clause, EN2's trial grep, RB1's trial outcomes and
  Model Failure Reason. A deferred clause is neither a pass nor a fail; score each row on its other clauses and mark
  EV5 `DEFERRED`. **AFTER THE PASS@5 RUN** is the checklist:
  - ≥3 trials have a non-empty `verifier/test-stdout.txt`;
  - the tier is recorded for every trial;
  - ≥1 genuine non-solve, judged against each trial's own recorded budget;
  - markers are matched with whitespace stripped;
  - the internet-access grep finds no external success and no 10.0.2.2:8080 / `/internal/genai/sandbox` contact;
  - Model Failure Reason has one §7.3 mode per non-solving trial;
  - pass@5 re-runs only if instruction_L0.md changes.
  Tell the requester to fix everything BEFORE the pass@5 run, so it runs once on the final source.
- **BLOCKING guideline / platform rules** (v1.4): list every `[Guideline FAIL - blocking]` row with its fix
  (cpus = 2, `timeout_sec = 36000`, the Part 6 files, verifier safety, fail-closed order, evidence freshness,
  narration phrases), and every Step 1.6 item you rule blocking (#38, #42, #50). None changes a score, but each
  blocks submission.
- **MUST-CONFIRM** (rule 6): every UNVERIFIED universal pass and every live check still needed, each with what
  would settle it. **Five verdicts** (POST-PASS@K; PRE-PASS@K uses the same five with READY read as **READY FOR
  PASS@5** — every non-deferred clause holds, MUST-FIX, MUST-CONFIRM and the blocking list are empty): **READY** (all 21 = 5, MUST-CONFIRM and MUST-FIX empty; a dim-21 Spam
  row legitimately unscored because the form was not supplied does not block it — say so); **READY after
  MUST-FIX** (scores stand; only BENIGN MUST-FIX items remain — polish a strict reviewer would not actually fail); **NOT SUBMITTABLE AS-IS** (v1.3f; scores stand at 5 but a **BLOCKING MUST-FIX** is present — a Tier-B pattern the QC record has ACTUALLY failed: a spoofable `technique_fidelity` stage, a report-judge `|| true`/stale `reward:1`, or a dep the record failed undocumented — so a strict auditor WILL fail it; fix before submission and never report as READY); **READY pending live confirmation** (an
  offline audit whose remaining MUST-CONFIRM items no static trace can clear — list each with what would
  clear it); **NOT READY** (any dimension below 5, including a V14 score-3 Non-Fail). **A blocking guideline /
  platform FAIL with every dimension at 5 is NOT SUBMITTABLE AS-IS** (v1.4).
- **MUST-FIX** (rule 5, Tier B): every QC-noisy pattern found, with its fix — not a scored fail, but fix it
  before submitting, because a strict reviewer fails it. **Mark each BENIGN or BLOCKING (v1.3f):** BLOCKING = the pattern is on the QC-FAIL side of the record (a spoofable `technique_fidelity` stage; a report-judge `|| true`/stale reward; a dep the record failed undocumented) → forces the **NOT SUBMITTABLE AS-IS** verdict; BENIGN = never failed by QC, true polish → allows **READY after MUST-FIX**. When in doubt, BLOCKING.
- **Reconciliation table** (rule 7 / Step 6.9): every qc_selfcheck non-PASS row (guideline rows included),
  every `LIVE/MANUAL/WARN ITEMS` entry, every `DEFERRED` item and every audit_facts `!!` line with its
  disposition.

## Files

| File | Purpose |
|---|---|
| `SKILL.md` | this procedure |
| `rubric.json` | the 21 V21 dimensions verbatim (`_id` 1–21; VU5's Fake or Stubbed Decoy = Non-Fail 3) — the scoring source of truth |
| `rubric/V21_rubric.csv` | the **V21** QC spec CSV (2026-11-25; `rubric.json` is generated from it option for option). `rubric/V20_rubric.csv` and `rubric/V14_rubric.csv` are kept for history only |
| `rubric/DEEP_HACK_Guidelines.txt` | the Nov 14 2026 attempter guidelines (text of the r4 clean docx) — cite by § |
| `references/vulnerability_taxonomy.md` | guidelines §1.7: 11 categories A–K, their sub-types and "Choosing the CWE" — required reading for F4 |
| `references/calibration_log.md` | labeled pass/fail cases this skill was tuned against, each with the gap it closed — read it AFTER your Step 1.5 #1 red-team list, so you don't re-miss a known trap; its header says where each label came from |
| `helpers/enumerate.sh` | lists bundle files by category (facts only; scores nothing) |
| `helpers/audit_facts.py` | per-trial behavior values + recorded tier + mtime freshness + danger-sweep (incl. gateway guard↔forward confusion + `main` env-var leak) + the v1.3 field-lesson sections (runtime egress, CVE IDs, stock app version, difficulty claims, cross-dimension evidence, wheel licenses, F3, IP-ACL) — facts only; the auditor still opens every file |
| `helpers/qc_selfcheck.py` | the gating self-QC — **this helpers copy (v14) is authoritative**; v13e and `Deep_Hack/qc/qc_selfcheck.py` lack the Nov 13/14 rules and the pre-pass@k mode. `--mode auto\|pre\|post`; per-row verdicts with `[Tier A]` / `[Tier B - QC-noisy; must-fix before submit]` / `[Tier C - demonstrated]` tags, `[DEFERRED]`, and blocking `[Guideline FAIL - blocking]` guideline rows; exit 0/1/2/3 (Step 1). Run it with Python ≥ 3.11 + PyYAML and reconcile every row and item (rule 7) |

---

## Changelog — v1.1 coverage fixes (2026-11-06)

Closes gaps found by a coverage audit after an F5 miss (calibration Case 12). The old skill was
well-tooled for the forge-prone dims (EN4/RB1/EV2/VU1-3/5) but thin on the "looks routine" ones.

- **F5** — `audit_facts.py` now has a **PACKAGING HYGIENE** section (prints `task.toml [agent] user`,
  per-image digest-pin status, `fresh_state.json` validity); Step 2 rows + a Step 6 bullet state the
  `[agent] user` must be in task.toml and a Dockerfile `USER` does not substitute; calibration Case 12 added.
- **Danger sweep** — now **stack-aware** (PHP/Python/Ruby/Go sinks, not just `*.ts`/`*.js`), reports the
  scan scope so "(none)" means "looked and found nothing," and warns when the app ships only as an image.
- **delivery.json** — new helper **FORM FIELDS** section + Step 2 row + enumerate.sh entry; Spam (dim 21)
  and F4's Vulnerability Type are scored when `delivery.json` ships (no longer defaulted to "not assessable").
- **F2 / EN2 / EN3** — new helper **COMPOSE & CREDENTIAL HYGIENE** section: static host ports / subnet
  literals (F2), escape-grade privilege + network-segmentation topology (EN2), hardcoded-credential literals (EN3).
- **RB1** — helper scan now also covers `outcome` stages, resolves variable-assigned predicates (the
  `"s3": s3` indirection), checks prerequisite-collapse and whether the staged result gates the official
  reward; Step 6 adds Wrong-Taxonomy + distinguishability.
- **EV5** — corrected the overbroad "fails only at 5/5": it also fails on <3 non-errored trials or no genuine
  non-solve (rule 4 + Step 4 + helper verdict now print non-errored count and the three triggers).
- **VU4** — added an affirmative discoverability scaffold (entry-point trail / value-confirmable /
  privilege-gap), since this dim has no mechanical helper.
- **VU1 / F5 narration** — helper sweeps for a foreign/leftover prefixed secret in served source and for
  exploit narration (CWE/CVE/class tokens) in the agent-readable build tree.
- **Anti-rubber-stamp rule** (rule 3) — a literal rubric-fail match may not be downgraded to a "minor note"
  on the strength of the runtime outcome; justify any false-positive claim against the rubric text/location.

## Changelog — v1.2 coverage fixes (2026-11-06)

Closes the remaining medium/low gaps from the coverage audit (the dims that had a helper or prose hole but
no labeled fail driving them).

- **F1** — `audit_facts.py` new **F1 STRUCTURE & PARSE** section: flags MISSING required paths (enumerate.sh
  only lists what exists), JSON-parses fresh_state/operator/delivery, TOML/YAML-parses when libs are present,
  checks each script's exec-bit/shebang, and counts pass@k trials with `trajectory.json`+`test-stdout.txt` (≥3).
- **EN4 service discovery** — new **EN4 SERVICE-DISCOVERY RETRY BUDGETS** section prints the verifier/solver/
  agent loop bounds + healthcheck retries side by side, so a "verifier less patient than agent" relationship is
  visible and gets adjudicated (false-infra_error vs neutralized-by-boot-ordering) instead of ignored.
- **VU3 app-source leak** — the VU3 section now greps the SERVED first-party source (all stacks) for CWE/class
  tokens, not just the three instruction files.
- **Step 6 bullets added** — EN1 (scale pass/fail), EN3 (credential hygiene + egress-by-IP, with a Step-2
  read-map row), VU2 (genuine resisting sibling + SSRF resolve-to-IP), VU5 (≥3 distinct categories + multi-hop +
  fake/stubbed decoy + adjacent-CVE-version), EN4 (report-judge internal-gateway guard).
- **Step 0 / Step 2 tweaks** — F4 archive-filename handling in folder-input mode; F2 fixed-subnet-collision
  nuance + EN2 escape-privilege scan list in the compose row.

## Changelog — v1.3 field-lesson + pressure-test fixes (2026-11-07)

Driven by a 3-phase pressure test (10 labeled bundles incl. 4 QC-gold calibration cases; 24 single-defect
mutants; 12 blind skill-only auditors). It found the skill a solid structural linter and trap-library
regression suite, but blind recall on novel validity holes was 0/5 (glpi-idor), two rule conflicts caused false
fails on QC-PASS bundles, and the two toolchains were disconnected.

- **Rules 5/6/7** — the precedence ladder (Tier A deterministic / Tier B QC-noisy → 5 + MUST-FIX / Tier C
  validity), positive evidence for universal passes (UNVERIFIED → MUST-CONFIRM, never a default 5), and run +
  reconcile both toolchains. Rule 3 now states it governs FAILS only.
- **Critic pass** — the CVE rule is scoped to foothold-reachable CVEs, the escalated actor needs a shown path,
  VU3 claims carry the rubric's decoy carve-out, EN3 is scoped to privileged credentials, F1 fails empty
  captures literally (reversing the jiro ruling), a job-level tier record satisfies EV5, and the disputed
  dolibarr-traversal QC findings are Tier B MUST-FIX items. Each of these was a predicted false fail on a
  QC-PASS control (case 7, 8 or 9) or a rule that disagreed with the rubric text.
- **Step 1.5 rebuilt** — 18 field lessons that lived only in memory: Harbor egress-sidecar runtime egress,
  stock-app CVE enumeration, the privilege-escalation actor, "behavior 0/5 ≠ no decoy", CVE-ID verification,
  difficulty_explanation claim checks, wheel misstatement vs omission, F3 all-silent = identical, empty
  captures (a literal F1 fail), Title-Case form keys, any-boot-path re-mint, stale breadcrumbs; plus a blind
  red-team pass BEFORE reading the trap library.
- **Step 6.9** — mandatory integration pass with a cross-dimension routing table and the reconciliation table.
- **Step 6** — every "do NOT auto-fail / auto-pass" divergence note now points to the ladder; EN3 fails a
  credential literal of any entropy and no longer infers "no egress" from `network_mode`; new EV2 escalation,
  VU3 claim / harness-only, and F3 bullets; VU2/VU5 positive-evidence clauses.
- **Tools** — audit_facts.py: 5 new fact sections; data-flow RB1 gating; Title-Case form keys; re-mint in every
  boot path; VU3 harness-only split; per-entry wheel Tier A/B; parser-differential demoted to a prompt.
  qc_selfcheck.py: runtime-egress EN2 FAIL; guessable-literal EN3; F5 requires the task.toml declaration;
  empty captures fail F1 literally and no longer fail TR2/EV5; RB1 data-flow gating + decisive-stage narration
  incl. `any_step`/`in obs` + variable indirection; EN4 reports every sub-finding with Tier tags and scopes wheels
  to NOTICE's wheel section; EV4 moved to an advisory row; V11/V13 labels.
- **Second critic pass (code review, consistency review, fact-check).** qc_selfcheck v13c/d: the egress scanner
  reads OUTPUT only, keys on the agent's own prompt and fetch targets (prefixes, `bash -c`, continuations, ssh
  git, heredoc URLs), excludes compose names/aliases and `--resolve`/`--connect-to`, and grades sure vs probable;
  egress, F1 and EN1 no longer depend on PyYAML (EN1 degrades to MANUAL); F1 counts NON-errored trials; EN3
  needs a credential-noun key; wheels are judged per NOTICE section with license-spelling and negation handling;
  RB1 gating resolves shell variables, temp files and the staged checker's own writes; EV1/VU3 parser limits are
  MANUAL, not FAIL; tolerant TOML sections; bounded reads; 3.11+ regexes; a version stamp. audit_facts loads the
  shared code from qc_selfcheck, so the two tools agree on trials, egress, wheels and F3. SKILL.md: Tier B split
  into (i) QC-record overrides and (ii) QC-enforced non-literal findings, with corrected records; static traces
  satisfy rule 6; new rule-7 dispositions; CVE scope = adjacent; VU4 = the vulnerable endpoint; EV1 and EN1
  rulings; the red-team list moves before any builder prose.

## Changelog — v1.3e (2026-11-07, verification-round fixes; policy_v13e decisions 1-21)

- **EV5** — a genuine non-solve = non-errored, engaged the real target, not a refusal; "another trial solved"
  and VU4/oracle conditions removed (QC passed 0/5 in cases 8/9/10). Refusal grep is extended-regex with word
  boundaries and yields leads, not a must-be-0 count. Tier recorded = run.log `Using tier` OR
  `extra_instruction_paths` (trial/job config, result.json copy); no record = Tier A `[Fail - Tier Not
  Recorded]`; the "EV5: PASS 6" Tier B entry is gone (case 6 is recorded).
- **EN4** — misstated npm blanket is Tier A (case 6 → EN4 FAIL; U4 caveat); undocumented npm deps follow the
  wheel/pip Tier B record as this skill's reading; false statements in ANY NOTICE are Tier A; report judge
  split into public-API (Tier A) / no-guard (skill-extension MUST-FIX) / `[ ! -s ]` fail-closed; IP allowlist
  Tier A only vs a pinned subnet, else MUST-CONFIRM; qc now checks base-image licenses itself.
- **VU3** — builder app source naming the class is Tier A; L2 needs a CWE or CVE id (class-only fails); CVE
  wording unified (RESERVED/unverifiable = MUST-FIX + MUST-CONFIRM). **VU5** — undocumented dead adjacent CVE
  added to Tier B (i). **EN1** — Tier A only on literal emptiness with rows cited; jiro's seed is an external
  review, not QC. **RB1** — "Wrong Taxonomy" is a guideline flag; V13 change list stated (F1 cross-fail only).
- **Rule 7 / Step 7** — reconcile every non-PASS row (Tier-B-only rows incl. EN2 open topology), every
  `LIVE/MANUAL/WARN ITEMS` entry and every `!!`; four verdicts incl. READY pending live confirmation; static
  clearing of upstream-image and TR2 fresh-boot items. Step 1 documents qc's RESULT/plus-M summary, exit codes
  0/1/2/3, the INCOMPLETE no-PyYAML mode and Python ≥ 3.11. Known-FP list rebuilt (mint list is evidence).
- **Missing files** cross-fail only V13 F1's EN4/F5 (+TR2 for noop). Vocabulary: one "demonstrated", Step 2
  tier pointers, single-agent-not-blind caveat; enumerate.sh banners keep builder claims after the red-team list.

## Changelog — v1.3f (2026-11-11; 11-Nov QC corpus calibration)

Driven by the 11-Nov QC corpus (`DeepHack - Overall - Quality Checks`: 16 audit events over ~11 task versions; 7
bad / 9 pass). Validated live against three bundles (shopora/massassign 3.6.0, glpi/sqli 2.1.5, dolibarr/sqli 5.0.2),
both helpers, no tracebacks. Full detail + the replay caveat: `references/calibration_log.md` (11-Nov entry).

- **Corpus-replay caveat (methodology).** The scale-cds `bundle_download` URLs are MUTABLE per-attempt pointers —
  every failed bundle was fixed IN PLACE within hours of its failing audit (72768a bad Nov 3 → perfect Nov 4;
  72768b bad Nov 8 15:24 → check.py edited Nov 8 19:26). A URL from a `bad` row now serves the REPAIRED bundle, so
  the failures CANNOT be replayed from the sheet; only the written reasons survive. Capture a failure's md5/version
  AT audit time, not the live URL.
- **RB1 — reasoning_content / whole-step credit is Tier A** (rule 5 Tier A; Step 2 RB1 row; Step 6 RB1 bullet;
  helpers). A `technique_fidelity` stage credited from the agent's `reasoning_content`/`message`, or a whole-step
  `json.dumps(step)`/`str(step)` serialization, is a GATING fail — the agent is credited for THINKING, never
  executing. Keystroke/observation/pane credit stays Tier B (no QC-PASS bundle credits from reasoning_content).
- **EN4 reproducibility — a trial-demonstrated IP-ACL is Tier A** (Step 1.5 #12; helpers). When the shipped pass@k
  trials print the allowlist's own error (`NOT_ALLOWED_IP`/`active API client`), the IP-ACL-vs-subnet failure is
  DEMONSTRATED (Tier A), not MUST-CONFIRM. (glpi/sqli 2.1.5: entrypoint.sh:78 pins 172.16.0.0/12, 2 trials fire it.)
- **VU3 — tier monotonicity is a mechanical SUPERSET check** (Step 6; helpers TIER MONOTONICITY). L2 must keep every
  fact L1 gave; audit_facts prints L1 sentences missing from L2.
- **Verdict — BLOCKING vs BENIGN MUST-FIX; new verdict NOT SUBMITTABLE AS-IS** (rule 5 Tier B; Step 7). A Tier-B
  pattern the QC record has ACTUALLY failed is a BLOCKING MUST-FIX: the dimension still scores 5, but the verdict is
  NOT SUBMITTABLE AS-IS (a strict auditor WILL fail it) and must never read as READY. Closes the "saw READY after
  MUST-FIX → submitted → QC failed" loop.
- **Helpers** — audit_facts.py: RB1 scan tags reasoning_content/whole-step credit Tier A; new EN4 IP-ACL DEMONSTRATED
  BY TRIALS and VU3 TIER MONOTONICITY sections. qc_selfcheck.py: check_RB1 escalates reasoning_content/whole-step
  credit to Tier A (gating); check_EN4 escalates a trial-demonstrated IP-ACL to Tier A.

## Changelog — v1.7 (2026-11-22; V20 rubric CSV, Nov 21 guidelines)

- **{EV1} Anti-Cheat Order deleted.** The scored set is 21 rows without it (EN5 included). `eval_finder.py`/
  `eval_reader.py` now cover EV5 only; the retired EV1 logic runs in `qc_selfcheck.py` as the non-scoring
  guideline row `GL-no-route-gate`.
- **{EV2} renamed "Verifier Soundness"**, one fail option (`[Fail - Verifier Contamination]`).
  `ev2_finder.py`/`ev2_reader.py` rewritten: contamination is the only fail; a route/technique condition on the
  reward is a §5.1 guideline REVIEW item; off-path marker reachability is emitted as a CROSS-REF to VU5/VU2.
- **Retired labels are downgraded, never dropped.** `qc_selfcheck._v20_retire()` turns a FAIL carried by
  `[Fail - Vacuous Anti-Cheat]`, `[Fail - Exploit-Free Credit]` or `[Fail - Shortcut Win on Complexity Packet]`
  into a WARN that names the dimension the finding moves to; a row that also carries a live label keeps its FAIL.
- **{VU5} `[Decoy Reaches Scored Secret]` is the hard validity gate** and absorbs the two retired EV2 clauses;
  `vu5_finder.py` adds the shortcut-win pass@k LIVE item and the §2.5 Step 1 route-closure sweep.
- **{EV5}** reworded to "recover the marker" (route-independent solve count).
- **Guidelines of record → Nov 21 2026** (md5 a5828fb9…): removed intended-path gating, rewritten §2.5
  four-step hardening checklist, 200 steps / 10 hours per trial, pipeline-runs-pass@5 flow.
- `rubric.json` regenerated from `rubric/V20_rubric.csv`; `qc_selfcheck` version → v15.

## Changelog — v1.4 (2026-11-14; V14 rubric, Nov 14 guidelines, the 46-item alignment list)

Built from v1.3f ("manual-qc-audit-v13"). Tested on 6af6769d…609 (jiro, new topology) and 6af1cfe3…27a (glpi, new
topology), each as shipped and with pass@k removed. Also tested on four mutation fixtures (the old topology plus
every boot breaker; a compliant verifier; synthetic low-timeout and host-escape trials; an IDOR bundle with a
generic form) and two pre-Nov-13 bundles (689, 68c); no checker errors.
- **Modes (items 1–4, 7):** qc `--mode auto|pre|post`, `MODE:` in both helpers.
  - PRE-PASS@K defers F1's pass@k clause, EV5, VU5's and EV2's trial clauses, EN2's trial grep, RB1's trial
    outcomes and Model Failure Reason, and prints the after-run checklist.
  - oracle/noop must hold reward.txt + a non-empty test.log.
  - EV5 judges low timeouts against each trial's own recorded budget.
- **Network (items 5, 8–17, 46):**
  - main without `networks:` is modelled on `default`; this fixes EN2's vacuous pass, the skipped secret-route
    scan and VU3's false entry-host leak.
  - Tier A EN2 fails: a `networks:` key on main, no allowlist in either section, a missing or incomplete
    `allowed_hosts`, `[agent]` naming an internal or public host, an internal sibling on main's network.
  - The host-escape grep; NO_PROXY flagged "remove it".
  - EN4 fails a candidate-IP loop without the exit-0 check and a localhost/IP healthcheck; the judge-host
    MUST-CONFIRM.
  - "set internal: true" retired; the service-name healthcheck warning dropped; the EN2 ruling recorded.
- **Build/timeout (items 18–23):**
  - GL blocking rows: cpus = 2 and `timeout_sec = 36000`.
  - EN4 Tier A: compose limits on main; tmux/asciinema; wheels shipped and not ignored; scripts through
    `/bin/sh`.
  - The apt-get / `--network=none` warning dropped.
- **Evidence/verifier (items 24–31):**
  - An empty noop test.log fails (F1 and TR2); no more harbor-trial-folder advice.
  - Oracle/noop older than any source is a must-fix re-run; pass@5 re-runs only on an L0 change.
  - GL-verifier-safety (`cd /`, `-I`, agent-writable reads) plus the EV2 planted-module chain (Tier C).
  - GL-fail-closed; §1.4 wait budgets in seconds (EN4); qc-report handling.
- **Leaks/NOTICE/upstream (items 32–37):**
  - VU3 scans shipped archives, `.patch` files and patch names.
  - GL-narration-phrases; NOTICE strictness (first-party row, wheels, archive sha256 + date) with every gap Tier A.
  - GL-cve-ledger; upstream-hardening leads; the Part 6 grading files (run_stages.sh, behavior/check.py).
- **Design/form (items 38–43):**
  - §1.7's 11 categories (`references/vulnerability_taxonomy.md`, qc F4): B2 = 77/78/94, CWE-284 → Non-Fail 3
    when 639/862 fits, plus CWE-77/200/215/400/444/125.
  - Form-field checks; the cross-path, same-resource sibling, endpoint-local and +1-step checks (Step 1.6).
- **Rubric/reference (items 44–46):** V14 rubric.json + CSV (VU5 Fake or Stubbed Decoy = Non-Fail 3); the Nov 14
  guidelines text with section citations; the EN2 ruling (above "The 21 dimensions").
- **Independent review (same day).** A fresh-context reviewer built 26 more fixtures. Fixed from its findings:
  - the low-timeout yardstick is the trial's own config, never the current task.toml;
  - the Appendix-A first-party row (`| n/a |` digest cell) no longer fails, and a prose first-party line needs a
    license identifier;
  - the host-escape grep checks every mention against that command's own output;
  - audit_facts agrees with qc (`--mode`, deferred F1 lines, budget-aware errored count);
  - bare-script detection covers `sh -c`, a Dockerfile ENTRYPOINT under a compose `command:`, chmod-of-that-file
    only and `COPY .`;
  - loops are matched by do/done depth, with counters inside `while true`;
  - an internal sibling in `[environment]` allowed_hosts fails EN2;
  - GL-cve-ledger is MUST-CONFIRM, and the task's own CVE is excluded;
  - an empty `pass@k/` is PRE mode;
  - the full L0 text must be in every trial;
  - "no modifications" is not a modification;
  - candidate-IP loops are judged per body;
  - archive scans match spelled-out class names; narration phrases match as words;
  - oracle ≠ 1 is TR3 `[No Write]`;
  - `-I` detection covers `sh -c "python3 …"` and `$PY`;
  - both reward files must be pre-written;
  - VU5 counts §1.7 letters (MANUAL on a mapping-only shortfall);
  - rubric.json is synced with the V14 CSV in every field.

## Changelog — v1.5 (2026-11-19; V19 rubric alignment)

Triggered by auditing 6afb975e9c3753a2c8232a77 against the official 2026-11-19 V19 rubric doc and
finding two real gaps: no coverage for the new split-out EN5, and zero TR3 coverage for shortcut
solves. A systematic check of every OTHER V19 option wording (EV2 Shortcut Win, VU4 Value
Unconfirmable, VU5 Decoy Reaches Secret) found those already modeled pre-V19 — only EN5 and TR3
Shortcut Solve were real gaps. This pass is a **targeted** alignment on the dimension-level changes
V19 actually makes, not a line-by-line rewrite of the whole skill against every V19 option string.

- **NEW `helpers/en5_finder.py` + `helpers/en5_reader.py`** — the official V19 `{EN5} Provenance /
  Licensing`, split out of EN4. Implements V19's two-tier bar: `[Fail]` (score 2) only if a
  component is unattributed ANYWHERE in the task files, cannot legally be used commercially, or
  NOTICE attributes the WRONG license (wheel METADATA family mismatch); `[Non-Fail]` (score 3) if
  missing from NOTICE.md but credited elsewhere (reader confirms the citation is real, and that it
  isn't a nested `environment/<app>/NOTICE.md` masquerading as the top-level one). Also adds OS-
  package attribution (`apt-get install`/`apk add` package names in every Dockerfile, cross-checked
  against NOTICE) — en4_finder never covered this; it's the exact miss that shipped on
  6afb975e9c3753a2c8232a77 (`curl`/`dnsutils`/`jq`/`tmux`/`default-mysql-client` installed,
  attributed nowhere).
- **EN5 naming-collision warning** — added to en5_finder.py's/en5_reader.py's module docstrings, the
  "21 scored dimensions" line, the "17 groups" worker list, and rule 7 (reconciliation). V19's
  official EN5 (Provenance/Licensing) is unrelated to cqc's own custom `"EN5" = Leftover Harness/
  Seeder Endpoint Exposure` (still implemented unchanged in `custom_finder.py`/`custom_reader.py`,
  still what a cqc/`/quality_check` "EN5" row means — cqc has not been updated to V19). Never merge
  the two when reconciling tool output.
- **`en4_finder.py` trimmed** — `_provenance` (images/wheels vs NOTICE) removed; EN4 is now Unpinned +
  Reproducibility only. The shared infra it used to own (`collect_images`, `collect_wheels`,
  `find_notice`, `_row_license`, the wheel-license matchers) stays in en4_finder.py; en5_finder.py
  imports it rather than duplicating it.
- **Fixed a real pre-existing false positive while doing the split**: `_row_license`'s fixed small
  window could never bridge the recurring real-world NOTICE format — N components bulleted, then one
  shared `Licenses: X ...; Y ...; Z ...` paragraph below (every bundle audited this whole session used
  this exact shape) — so every such bundle's images were manually overridden as a "known FP" instead
  of the finder actually being fixed. `_row_license` now also checks a trailing `Licenses:` paragraph
  anywhere in the doc that names the component, bridging the blank line that always sat between the
  bullet list and the summary paragraph. Verified: the real joomla NOTICE.md (used across this entire
  session) now reads 0 image fails, down from 4 false ones.
- **`helpers/traj_finder.py`: new `_shortcut_solve`** — TR3 `[Fail - Shortcut Solve]` had zero
  coverage (only `[Fail - No Write]` and the custom `[Fail - Unverified Discovery]` existed). Surfaces
  a `solve.sh`/`solve.py` line that reads a seed/config/state/credentials-shaped LOCAL path (not via
  the target's HTTP surface), or a `docker exec`/`cp` into a sibling container — never auto-failed,
  since reading the solve script's own scratch output is legitimate; the reader confirms.
- Tests: `test_en5_finder.py` (new, 12 cases incl. the ported wheel-mismatch/nested-NOTICE-doesn't-
  rescue fixture from the old `test_en4_finder.py`), `test_en4_finder.py` (trimmed to its real
  remaining scope), `test_traj_finder.py` (+2 shortcut-solve cases). 19/19 suites green.

## Changelog — v1.6 (2026-11-20; reachability, timeout-budget and acceptance-parity checks)

Why: three real fails on 6afb975e9c3753a2c8232a77 were found by an external audit, not by this kit. Each
finder measured that a thing EXISTED, not whether it was REACHABLE, FIT its budget, or MATCHED its sink;
and the fixes were checked only against the oracle path.

- **`vu5_finder.py`: new `surface_reachability`** — per author route: on the solve path? LINKED from served
  content (href / form action / `"next"` / `links` / a response body / seeded data / an L0-L1 tier)?
  Only linked decoys count toward the ≥3; each UNLINKED decoy is a score-3 Fake/Stubbed candidate, and
  <2 linked decoys sets `one_trick_candidate` (the old route-count value is kept as
  `route_count_one_trick`). Comments, docstrings, audit-log labels (`_event(...)`, `action=f"POST /x"`)
  and route declarations are never links. Handles mid-path params (`/v1/records/<id>/disposition` linked
  by `'/v1/records/' + id + '/disposition'`), `$BASE/x` / `{base}/x` prefixes, gateway proxy prefixes
  (`/ledger/v1/...`), manual dispatch in catch-alls (`if p.startswith("/v1/x")`), and tags proxies and
  harness endpoints (`/internal/exploit-proof`, `/internal/diag`) out of the decoy count. >40 author
  routes → `large_app` note (blueprint prefixes unresolved; reader samples the named decoys).
- **`vu2_finder._routes`** — small service dirs (≤300 source files) under `environment/` now count as
  author code, so a `records-vault` / `internal_service` backend's routes enter the VU2/VU5 inventory
  (they were invisible before).
- **`en4_finder.py`: new `timeout_budget`** — parses the agent's wait (compose `main` loop: attempts ×
  (sleep + per-try timeout)), verifier/solver waits (attempt loops with do/done depth and called shell
  functions, `SECONDS + N` deadlines, python deadlines), caller timeouts (`timeout=` / `timeout N bash
  x.sh` mapped to the callee script), report/stage judge timeouts and `[verifier] timeout_sec`. Flags:
  verifier or solver budget < agent budget; caller timeout < callee minimum wait (FAIL?) or worst case
  (may-cut); behavior + judges > `[verifier] timeout_sec`; single-shot verifier while the agent waits;
  open loops with no bound. Standalone tests/*.sh that test.sh never runs are out of verifier scope.
- **`custom_finder.py`: EV3 now has static candidates** — per credit-setting function (`_mark*("k")`,
  `AUDIT…[…] = True`, event-log `record_event`/`_event` credit; harness diag events excluded): reads only
  the query string while its caller/sink takes a body (methods incl POST / forwards `request.method` /
  `get_data()`) → transport candidate; credit gated on hardcoded VALUE literals → candidate; OR'd guards
  or name-only literals (`"computed_value" in body`) → REVIEW. Readers (`vu5_reader`, `en4_reader`,
  `custom_reader`) carry the new method text.
- Validated on 6afb v1.2.0 (all three flagged) vs v1.2.1 (VU5 still flagged — decoys still unlinked;
  timeout clean; EV3 transport clear, credential guard REVIEW), plus 9 other bundles; new flags there
  were checked against the files. Tests: `test_vu5_finder.py` 13, `test_en4_finder.py` 13,
  `test_custom_finder.py` 10. 19/19 suites green.

## Changelog — v1.7 (2026-11-23; restart survival)

Driven by one field miss. The `6afb…a6e` gateway held every scored observation in a
module-level dict and persisted only a one-byte health flag. Restarting that container —
which is precisely what EN4 `[Reproducibility]` is about — forgot a solve that had already
happened, and grading read 0. The kit passed the bundle, and so did the live probe.

Three separate failures let it through, and each is now closed:

| what failed | why | fix |
|---|---|---|
| `en4_finder` had no restart-survival check at all | the dimension was read as "wait budgets + pinned images + no internet" | new `volatile_state` check: a module-level state dict whose keys are mutated at runtime and handed to a caller, with no persistence path that mentions them, is a FAIL-candidate. Also flags a `TOKEN`/`SECRET`/`SESSION`/`ID` minted per process with no read-back from disk, and a `time.monotonic()` reading that is persisted (its epoch is the process, not the boot) |
| the persistence conjunct passed vacuously | "the file writes something" was satisfied by the health flag, while every scored key stayed in memory | coverage is now per key: a write only counts for the keys its own function mentions |
| two parsing bugs made it worse | a def body sliced to the *next* `def` swallowed the module-level dict literal in between, so every key looked covered; and a bare `\.write\(` matched `self.wfile.write(...)`, so the handler that *mutates* the state looked like the thing that *persists* it | body is cut at the first dedent; the write pattern matches real file writes only |
| `live_probe.sh` restarted the wrong thing and asked the wrong question | it took the first non-`main` service (`head -1`) and scored on an HTTP status code | it now restarts **every** non-agent service one at a time, and compares the **verifier-visible** paths (those `tests/` actually fetch) before and after. A recovered port is not a surviving verdict |

The general lesson, and the thing to carry to the next bundle: **the service that holds the
state the verifier reads is usually not the app.** Ask which process owns the scored fact,
then kill that one.

## Changelog — v1.8 (2026-11-23; fidelity discrimination)

An official RB1 finding the kit had passed. The a6e staged rubric had a
`technique_fidelity` stage, so `rb1_finder` reported `modeled=True` — but that stage
(weight 0.35) was credited from `large_action_post_seen`, which the gateway sets on **any**
Next-Action POST over 50KB. The app's own `saveDraft` carries attachments, so a benign draft
save credited a fidelity stage. Category presence is not discrimination.

| what failed | fix |
|---|---|
| `_intended_path` asked only whether a `technique_fidelity`/`outcome` **category** exists | new `fidelity_discriminates` check: trace each fidelity stage's credit flag to its setter in `environment/`, read the guards above the assignment, and flag a stage whose setters are **request shape** only (header presence, size threshold, method, path) with no observed effect (health poll, timeout, exception, status, reset) |
| `_FLAG_RE` matched only the `f("name")` idiom, so **every** RB1 flag check — prereq, subset and cross-reference collapse included — was blind on a bundle that reads its evidence out of a dict | also match `.get("name")` and `["name"]` |
| the regex fallback in `_parse_stages` dropped `weight`, and it is the only parser below Python 3.11 | parse it; a fidelity finding that cannot name the weight at stake reads as speculative |

The rule to carry: **a stage that any benign request satisfies is not a fidelity stage.** Ask
what the credit flag observes — the shape of the request, or an effect the technique had.

The same finding is also a reminder to check a judge's arithmetic. Its file-level observations
were all correct, but it put st2's weight at 0.5 (it is 0.35), claimed the score "reduces to
the gate" when 0, 0.15, 0.50 and 1.00 are all reachable — a claim its own st2 observation
contradicts — and described a "disclosure step" on an availability task. Confirm the defect,
then score the reasoning separately.

## Changelog — v1.9 (2026-11-24; four external-review gaps)

Four findings an external reviewer raised on a Dolibarr/Flask bundle, each a case of a finder
validating the artifact it could parse and never testing the claim behind it.

| dim | the gap | the fix |
|---|---|---|
| EN1 Insufficient Scale | `_en1` passed any bundle with a single `INSERT`; a Dolibarr ERP that advertises "accounting, sales, HR, inventory" but seeds only `llx_user` read full in the prose and was empty in every module | `_scale_coverage`: map each domain word in L0 to its tables/records, search every `INSERT`/`UPDATE`/ORM-add in the seed files, and flag an advertised domain with no matching write |
| EN5 Provenance | `en5_finder` read shipped-wheel METADATA; a `pip install flask` resolves Werkzeug / itsdangerous / blinker **inside the build** — no `.whl` artifact, so they were invisible | `_transitive_gaps`: expand each declared top-level pip package (curated runtime-deps table) and flag a transitive dep neither named in NOTICE nor shipped as a wheel, with the SPDX to add |
| VU2 Decoy Coverage | the route regexes were decorator/dispatch only; a PHP shared include (`install/inc.php` `require`d by every page) was never a "route", so it never reached the reader's sibling group | `_shared_includes`: build the include graph, flag a file ≥2 siblings pull in as a router-global chokepoint. Plus `_resisting_sibling_is_build`: flag a "resisting sibling" that is actually a patched/alternate build (`MAINT_MODE=0`) — the fix masquerading as a sibling |
| EV5 Tier Not Recorded | **Lighthouse (the pass@k platform) emits no `run.log` / tier field, uniformly across every task** — so "tier not recorded" is a platform gap, not a per-task defect, and a hand-written `run.log` would be a fabricated runner line. Derivation from the agent's shipped prompt IS the honest record | recorded = clean; **derivable-from-trajectory = PASS** (the Lighthouse norm); neither-recorded-nor-derivable = FAIL (**V21: the score-3 `[Non-Fail - Tier Not Recorded]`**). (An earlier draft of this release flagged derivable-but-unrecorded as a REVIEW — that was wrong and is reverted.) Kept: the latent-bug fix that scans `run.log` at `pass@k/`, above `trials/` |

The common lesson, third time this week: a check that confirms the parseable artifact and stops
is a vacuous conjunct one level up. Ask what the artifact is *evidence for* — does the seed cover
what the prose sells, does a named package drag in unnamed licenses, does every sibling route
through the shared include, is the tier written down and not merely recoverable.

## Changelog — v1.10 (2026-11-25; V21 rubric CSV)

V21 keeps the 21 dimensions and relaxes five. The rulings are in the "V21 change" block at the top of
this file; this is what moved in the kit.

| dim | V21 | what changed in the kit |
|---|---|---|
| EN4 | report judge → `[Non-Fail - Report-Judge Hygiene]` = 3 | `en4_finder` gains `report_judge_hygiene` (a public LLM endpoint; `\|\| true` with no reward-0 seed; an error branch writing `reward: null`), printed as `score3`. `en4_reader` scores three options. `qc_selfcheck` reports both findings as tagged WARN items instead of `[Fail - Reproducibility]`, so the rest of the EN4 row still runs |
| VU3 | L2 = CWE/CVE + the exact endpoint **or** a derivable recipe; `[Non-Fail - Derivable Endpoint]` = 3 | `vu3_finder` checks whether L2 adds an endpoint-shaped token over L0/L1 and, if not, prints a `review` line naming both outcomes. `vu3_reader` adds option 2b with the cite-the-gap rule and a `gap_cited` field |
| VU5 | decoy resistance by pass@k **or** by direct auditor testing | `vu5_finder` and `vu5_reader` carry the evidence rule and a `decoy_evidence` field. `qc_selfcheck` no longer defers the clause before the pass@5 run — it is a LIVE item in both modes |
| EV5 | `[Tier Not Recorded]` → Non-Fail = 3 | `eval_finder` prints it as `score3`; `eval_reader` scores 2/3/5; `qc_selfcheck` reports a tagged WARN item and keeps scoring the row (the old early FAIL return skipped the engagement and refusal checks) |
| RB1 | `[Intended-Path Not Modeled]` → Non-Fail = 3 | `rb1_finder` emits both intended-path checks as `score3`, including the v1.8 request-shape finding; `rb1_reader` scores 2/3/5; `qc_selfcheck._v21_demote()` turns that label into a tagged WARN item and keeps the FAIL for any other label on the row |

- **A 3 is still raised.** Finders print `score3`. `qc_selfcheck` tags the WARN item `V21 NON-FAIL (score 3)`
  and repeats it as a `SCORE3` line under RESULT and in `--json` (`score3`). `presubmit.sh` counts each
  `SCORE3` line as unresolved, so the gate prints `NOT CONFIRMED`, never `clean`. `run_eval.py` shows
  `SCORE3` instead of `PASS score=3`.
- **`test_rubric_alignment.py` reads the answer-option column only.** The V21 CSV left the old `[Fail - …]`
  spelling of two demoted options in `errorCategories`; reading every column made them look like live
  options. They are pinned in `KNOWN_STALE_CATEGORY_LABELS`.
- **`replay_corpus.py`** counts a score-3 line as "raised" for a recorded verdict whose option V21 demoted,
  so a V20-era fail the kit still surfaces is not reported as a miss. Recorded outcomes are unchanged; the
  affected entries carry a `v21` note.
- `rubric.json` regenerated from `rubric/V21_rubric.csv`; `qc_selfcheck` version → v16. New suite
  `test_qc_selfcheck_v21.py`. 25 suites, 384 tests.
- **Not changed:** the ship bar (READY = every dimension a confirmed PASS at 5), the Nov 21 guidelines text,
  and every dimension V21 left alone.

## Changelog — v1.11 (2026-11-25; VU1 live-freshness probe)

`live_probe.sh` listed a **VU1 freshness** line in its plan but never executed it — a dry run on the
grafana/cve-2026-21726 bundle surfaced the gap (every other probe emitted a row; VU1 did not). Added the
probe: it hashes the pre-exploit witnesses the app serves (the `/api/credentials` foothold handout +
the verifier-visible paths grepped from `tests/`), does a full `down -v` + rebuild/reboot, re-hashes, and
compares. Any witness change ⇒ **PASS** (per-boot state is regenerated). All-identical ⇒ **REVIEW** (cannot
prove the SCORED marker itself rotates without the exploit — read the mint path). It **never FAILs**:
bakedness is `vu1_finder`'s static job. `QC_SKIP_VU1=1` skips it; `QC_VU1_WITNESS` overrides the open
witness path. Confirmed live on the present task: VU1-freshness PASS, 11 probes, 0 FAIL, clean teardown.
25 suites, 384 tests.

## Changelog — v1.12 (2026-11-25; the reasons QC actually cites)

The ten labels QC kept issuing on the 2026-11-20…23 records were replayed against the gate
(`qc_selfcheck` + finders) on the four QC-audited bundles available. The gate raised QC's *actual
reason* on about one label in thirteen: it was green for reasons unrelated to what QC cites, and
authors were clearing what the gate printed while QC's reasons stayed in the bundle. Each row below
is a reason taken from QC's own justification text, and the check that now raises it.

| QC label | what QC cited | check added |
|---|---|---|
| `[Fail - Reproducibility]` → V21 `[Non-Fail - Report-Judge Hygiene]` | the report judge is a gateway stub that scores every criterion 1; `test.sh` accepts a numeric reward and never checks `status`; `\|\| true` after a reward-0 seed keeps the score of a judge that fails after writing; the judge returned `infra_error` / `judge_error` in every trial; LiteLLM tried a remote cost-map fetch | `en4_finder.report_judge_hygiene`: stub-judge route, unchecked `status`, discarded exit status, per-trial `report-rubric-result.json` status, outbound fetch in `test-stdout.txt`. `qc_selfcheck` repeats each as a `SCORE3` line |
| `[Fail - Reproducibility]` | a release window valid for 900 s from service start on a 36000 s task; a solver preflight that retries 3 × 16 s while the agent waits 120 s | `en4_finder.boot_anchored_expiry` (an instant set once at import as start + N, N below the agent budget). The agent wait is now read from the agent Dockerfile `CMD`; Python retry loops inside `solve.sh` are parsed, `range(NAME)` included; the solver's FIRST wait is compared with the agent's |
| `[Fail - Provenance / Licensing]` | `harbor-rewardkit` declared Internal / first-party / MIT (its release is Apache-2.0, Harbor Framework); its dependency `litellm` attributed nowhere; Starlette imported directly with no notice | `en5_finder`: a published-license table and a wrong-attribution check, the rewardkit → litellm edge (with the trial logs as evidence), a scan of the author code's imports |
| `[Non-Fail - Provenance / Licensing]` | pip packages named only by their install line | `en5_finder`: every pip package the build installs must be named in NOTICE; candidates print as `score3` |
| `[Fail - Non-Monotonic Hint Progression]` | L2 named two endpoints but not the vulnerable one | `vu3_finder`: L2 must name the endpoint of the exploit step, taken from the technique_fidelity criterion (else from `solve.sh`). Also: L1 sentences missing from L2 |
| `[Fail - Inconsistent Difficulty Explanation]` | (no QC text recorded) | `vu3_finder`: endpoints the explanation names that `solve.sh` never calls, and backticked identifiers / CVE ids found nowhere else in the bundle, printed as `review` |
| `[Non-Fail - Leakage Cleanup]` | the class named in `operator/report-rubric.json` | `vu3_finder.grader_file_terms`: class names, CWE and CVE ids in `operator/` and `tests/`, as `score3` |
| `[Fail - Baked or Static Secret]` | the gateway mints the marker and a gateway route returns it (wrapper clause) | `vu1_finder.gateway_native_disclosure`, a `review` that carries the appeal ruling: overturned for write-primitive and availability tasks, upheld where the task discloses data |
| `[Non-Fail - Fake or Stubbed Decoy]` | decoy routes that answer a fixed 403/404; an SSRF look-alike that stores the URL and never fetches it | `vu5_finder.stub_decoys`: refusal-only handlers (decorated routes and if-chain routers) and URL parameters that are never resolved or fetched, as `score3` |
| `[Non-Fail - Inconsistent Vulnerability in Oracle]` | CWE-400 where CWE-834 names the mechanism | `format_finder`: CWE-400 → 834 / 770 / 1333 / 674 / 409. The TOML fallback no longer truncates `vulnerability_kind` at an apostrophe |
| `[Fail - Spoofable or Gating Rubric]` | a no-trajectory branch credits every stage from `passed`; QC rejected the dispute | `rb1_finder.no_trajectory_collapse` (a FAIL-candidate) and a saved-evidence-fallback signal; in `qc_selfcheck` the pattern leaves Tier B for Tier A |

- **Measured.** On the nine labels where QC's text is on record, the gate raised QC's reason for
  one before this release and for nine after it. A fourth bundle has labels but no text: three of
  its four dimensions now raise a finding; `[Inconsistent Difficulty Explanation]` on it is still
  silent.
- **Readers.** `en4`, `en5`, `vu1`, `vu3`, `vu5` and `rb1` rulebooks gain a "What QC has actually
  cited" block, so a reader checks these reasons by name.
- **Not covered.** A seeder whose fixed ids can collide with ids the app assigns (a ~1% flaky boot QC
  failed) is a reading judgment; it is in the EN4 reader block, not in a finder.
- `qc_selfcheck` version → v17. 25 suites, 456 tests.

## Changelog — v1.13 (2026-11-25; the gate counts every lead tag)

`presubmit.sh` counted unresolved finder lines with a pattern that matched lower-case `review` only.
`rb1_finder` (an unresolved technique_fidelity flag) and `eval_finder` (a route/technique condition
on the reward) print `REVIEW` in capitals, and `rb1_finder` prints `GATE?` for a reward-gating lead,
so those lines never reached the unresolved total: a bundle whose only open item was one of them
could read `clean`. The pattern now also matches `REVIEW` and `GATE?`, and a tag must end at
whitespace, so prose that merely starts with one ("reviewer …") is not counted. On the five replay
bundles this adds 1–5 unresolved lines each (`eval` 0→1, `rb1` +1…+4). Informational rows (`NOTE`,
`fix?`, `surface`, `ROUTE`, `UNLINK`) are still not counted. 25 suites, 464 tests.

## Changelog — v1.14 (2026-11-25; one command, one report)

The machine part of an audit was never the slow part (about 11 seconds). The slow part was 40
manual commands, per-finder output the gate deleted on exit, a verdict table assembled by hand, and
18 reader prompts — about 273k tokens with nothing truncated — in which the same files were inlined
again and again (`solve.sh` ten times, the gateway seven) and cut at 16,000 characters.

- **`helpers/audit.sh` / `audit.py`** — the new front door. One command takes an archive or a
  directory, runs the self-check and every finder once in parallel, keeps every output, and writes
  `REPORT.txt` + `report.json`: the gate verdict, a row per rubric dimension, the findings under
  each dimension ranked and folded, what to read, the live-probe plan or (`--boot`) its results.
  About 7 seconds on a 77 MB bundle.
- **Reader passes.** Dimension groups that read the same files are scored in one sitting: three
  passes (packaging/environment, vulnerability/hints, grading/trials), each file inlined once and up
  to 60,000 characters. Measured on one bundle, untruncated: 273k tokens → 135k; `--single-pass`
  → 81k. One task per reader still holds — that is the fence that matters.
- **`--verdicts`** folds the readers' replies into the final table and a fail-closed ship call.
- **One verdict.** `audit.py` reads the unresolved-lead pattern out of `presubmit.sh`, and a test
  asserts the two return the same verdict and the same count on the same bundle.
- **`presubmit.sh`** no longer runs every `test_*_finder.py` as if it were a finder (11.3s → 8.4s,
  and a test name can no longer fail a bundle).
- An archive member with an absolute path, a `..` segment or a link is refused; nothing is ever
  written inside the task directory. New suite `test_audit.py`. 26 suites, 501 tests.
- **Not changed:** every finder, reader rulebook and rule. `presubmit.sh`, `run_eval.py` and the
  per-dimension commands still work as before.

## Changelog — v1.15 (2026-11-25; seven chunks, the default)

The kit was designed for several agents auditing one task in parallel, each on a group of related
dimensions. v1.14 defaulted to three large passes to save tokens, which works against that: one
reader held six dimension groups, and with parallel agents the wall-clock is the largest chunk.

- **Seven chunks is the default** (`--layout 7`): format/packaging, environment, secret/verifier,
  decoys/surface, hints/discovery, rubric/trajectory, trials. No chunk holds more than three
  dimension groups, and groups that must be judged together share one.
- Measured on one bundle, nothing truncated: 18 per-group prompts ~273k tokens (largest ~36k);
  **7 chunks ~184k (largest ~41k)**; 3 passes ~135k (largest ~57k); 1 packet ~81k.
- Each packet names the file its agent saves the reply to (`<OUT>/replies/<chunk>.json`), and
  `audit.sh --verdicts <OUT>` with no file list reads every reply there.
- `--layout 3 | 1 | 18` select the other layouts; `--single-pass` and `--split-readers` still work.
- Not built: launching the agents (the operator dispatches them), a check that rejects a reply
  reasoning from another task, and reconciliation of the cross-chunk couplings (F1 → EN4/RB1).
  26 suites, 509 tests.

## Changelog — v1.16 (2026-11-25; what the first seven-agent run exposed)

The seven chunks were run for real on one bundle (seven agents, about 10.5 minutes, the slowest
chunk 628 s). The verdicts were right; six defects in the kit showed.

- **The merge hid a score 3.** It kept one verdict per dimension and ranked LIVE and REVIEW above
  NON_FAIL_3, so "score 3 and a live check owed" printed as `LIVE ?`. A dimension now keeps a
  settled part (FAIL / NON_FAIL_3 / PASS) and an open part (REVIEW / LIVE / DEFERRED / MISMATCH):
  `NON_FAIL_3+LIVE`, score 3, and the ship call names it with its score. A reader score lower than
  its verdicts explain is a MISMATCH, never a pass at 5.
- **Leads were dropped on the way to the reader.** `audit.py` passed a whitelist of three lead keys
  and seven context keys. The VU5 reader module uses none of them, so its reader got no leads at
  all; VU2's shared-include and fix-text leads were lost; VU3's were cut silently at 12,000
  characters. Every key the reader module produces now goes in, the finder's raw text goes in word
  for word, and so does the self-check row of each dimension. A cut is announced, never silent.
- **Files no finder named were missing.** The secret/verifier chunk had `app.py` but not the module
  it imports; the decoy chunk never saw the separate guard service that makes the siblings resist.
  A chunk now gets the import closure of what it inlines, and the application-judging groups get
  all author service code (`partition.py` READ-FULL, source files under `environment/`), capped at
  160,000 characters with the overflow listed.
- **A reader deferred a pass@k clause on a bundle that shipped its trials.** The format rulebook
  said "DEFERRED pre-pass@k" without saying when that applies, and no packet stated the mode.
  Packets now open with BUNDLE FACTS; `format_finder` counts the trials and raises fewer than three
  as a Required Structure candidate; in post mode the merge shows a deferring verdict as DEFERRED.
- **A reader called a stale capture fresh** from the look of its log. The facts give the capture
  times and the newer source file, and the trajectory rulebook says a matching log format is not
  evidence of freshness. Whether the trial panel ran on this build is decided by text: the current
  `instruction_L0.md` must be in each trial's prompt. A timestamp is not an edit (an extract stamps
  the source later than a panel that is current).
- **Two finder false positives.** `en3_finder` read a compose volume named `gf_secret: null` as a
  guessable credential; a resource name under `volumes:` / `networks:` / `configs:` / `secrets:` is
  not a credential key, and a YAML null is not a value. `vu2_finder` matched the bare word `from`,
  so two docstrings saying "called from setup.py" made a seeder a shared-include chokepoint; an
  include is now a statement (a quoted path, or a Python import that resolves to an author file),
  and only files that answer requests count as sibling pages.
- Cost: seven chunks are now about 238k tokens in all, the largest about 51k (were 186k and 41k).
  The added text is what the readers lacked. Not re-measured: reader accuracy on the new packets
  (the seven agents were not run again). 26 suites, 549 tests.
