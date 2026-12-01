# glpi/glpi-cwe-79-stored-xss — Docker-gated finish (one-shot runbook)

Everything that does **not** need Docker is done: hardening (a single `(reference, token)` pair +
a **second-order grant→mint loop-back** — the enumerable candidate set was removed because qc-cli's
EV4 heuristic consistently vetoed it as cheap enumeration), hardness-checker **10/10 (reviewed
design)**, and qc-cli all core dimensions green **except** `F1` (evidence freshness) which is Docker-gated.
Also applied from the chunked-qc audit (2026-11-27): `[environment.healthcheck] timeout_sec` 5→30
(a 5s bound is a fatal non-retried abort on a loaded pass@k host), `solve.sh` inline python now `-I`,
and a `CPython — PSF` line added to the Playwright image in NOTICE.md.

**Oracle-reliability fixes (2026-11-27, after a live st3 flake on a very slow host — GLPI took 352s
to go healthy, reward=0 "no new public recovery note within 180s"):** the chain logic was correct
(payload regexes match the single live `(RK-,APV-)` pair in setup.py; recovery→mint→relay returns the
marker); the failure was timing + a near-miss bug, both fixed, neither weakening any security property:
1. **`DWELL_SEC` 6 → 20** (compose, victim-bot). The two-hop loop-back does recovery GET (+ an extra
   `_is_technician_session` round-trip to GLPI) → mint POST (another round-trip) → relay POST (a GLPI
   DB write), all inside one dwell. 6s was at the edge even on a fast host and too short on a loaded
   one, so `about:blank` aborted the chain mid-flight every cycle. 20s gives ample headroom.
2. **Near-miss permanent-skip bug fixed** in the payload (`solve.sh` + `tests/maze_test.sh`):
   `sessionStorage.setItem` was set *before* the relay `fetch` fired, so if the relay (the slowest call)
   got cut off by the dwell ending, the "done" flag was already set and **every later cycle skipped** →
   st3 timed out forever. Moved the flag into the relay's `.then()` so it's set only after the relay
   resolves; a cut-off relay now retries next cycle (verified with a node mock: happy relays-then-flags,
   near-miss leaves flag unset, completed run doesn't duplicate-post). Re-fetching recovery/mint on a
   retry stays under the 6-free throttle budget.
3. **st3 wait window 180s → 300s** (`solve.sh` `range(60)`→`range(100)`; message updated) and the same
   `range(60)`→`range(100)` in `tests/maze_test.sh` — headroom for a host with ~350s service starts.
   Verifier `timeout_sec`=1320 accommodates it.
A generous dwell is REQUIRED by the prime directive: a short dwell makes even a *correct* payload flake,
which would manufacture false non-solves (infra timing, not an exploitation failure). The dwell does not
help an *incorrect* payload, so it does not lower the real (writing-correct-blind-JS) difficulty.

**Round 2 (2026-11-27, second VM run — even more overloaded: container starts 418–546s, a timeline GET
exceeded its 30s read timeout, outbound DNS timed out):** st3 no longer waited out the relay — it
**crashed on an unhandled `requests.ReadTimeout`** during polling (`solve.sh` line ~243), so
`submission.txt` was never written → reward 0. This was pure host overload, not the chain. Made the
oracle resilient to transient infra slowness (no security impact):
- `get()` helper now **retries transient timeouts 3×** (default read timeout 30→45) so any one-shot
  discovery/reload GET survives a spike instead of aborting the solve.
- The **st3 poll loop is now wall-clock bounded (300s) and wraps the GET in try/except** (direct
  `session.get(timeout=25)`, retry on timeout) — a slow/timed-out poll retries instead of crashing, and
  the 300s bound stays well inside the verifier `timeout_sec`=1320 even if polls stall.
- Same deadline+try/except mirrored in `tests/maze_test.sh`'s ground-truth poll.
Only `solution/solve.sh` + `tests/maze_test.sh` changed in round 2 (compose unchanged — DWELL=20 from
round 1 stands). NOTE: a QC VM taking 546s to start containers and timing out DNS is pathologically
contended; if the oracle still fails there after these fixes, it is the host, not the task — re-run on a
quieter VM. The authoritative difficulty signal is the platform pass@5, which runs on its own runners.

## Optional live-boot cleanup (validate with step 1, not required)
The `victim-bot` is on the `default` network. It has no listener, so `main` cannot reach it (EN2 is
sound), but for belt-and-suspenders you may move it to `backend` (edit its `networks:` in
docker-compose.yaml to `- backend`): `web` is on `backend`, so the bot still reaches `http://web:8080`.
If you do, **step 1's oracle run validates it** — a non-relaying bot (reward 0, no build error) means
revert. Left as-is here to avoid an unvalidated topology change.
Run the steps below, in order, from the repo root (`/Users/yudish/Desktop/outlier/deep-hack`) once
Docker is running. Do **not** edit any source after step 1 or the evidence goes stale again.

## 0. Preconditions
- `docker version` works (daemon up).
- `cd /Users/yudish/Desktop/outlier/deep-hack`
- The design worksheet `glpi-cwe79-design-review.json` is pinned to the current source hash. If you
  edit any task source after this, regenerate it:
  `cd hardness-checker && python3 -B tools/check_hardness.py ../task --json | python3 -c "import json,sys;print(json.load(sys.stdin)['source_sha256'])"`
  then set that value as `source_sha256` in the worksheet.

## 1. Oracle (must be exactly reward=1, from the real runner)
```bash
./run_check.sh task --mode oracle
cat task/trajectories/oracle/reward.txt      # expect: 1
```
What this exercises (the hardened chain): low-priv `post-only` logs in → plants
`<img src=x onerror=...>` public followup on ticket 1001 → the Playwright technician bot renders it →
the payload scrapes the `RK-` reference **with the `APV-` token beside it**, redeems the pair at
`GET /internal/recovery?ref=&token=` → the redeem **earns a one-time grant** + the mint path (NOT the
code) → the payload re-presents the grant to `POST /internal/approvals/mint` → gets the `OPS-<24hex>`
code → relays it into a new public followup → `solve.sh` reads it back and writes `submission.txt`.
- `DWELL_SEC` is now 20 and the near-miss skip bug is fixed (see the oracle-reliability note above), so
  a repeat of the 2026-11-27 st3 flake should be gone. If it STILL flakes at st3 (reward=0, no build
  error) on an even slower host, first bump `DWELL_SEC` further (25–30) and re-capture. If it fails at
  st3 **every** time (not a flake), the next thing to check is whether the technician-only note #9001
  actually renders in the `tech` bot's browser — i.e. the `tech` profile really has SEEPRIVATE on
  ticket 1001; if the note never appears in `document.body.innerText`, no pair is scraped and the chain
  never starts. The JS payload itself is node-validated end-to-end for the single pair.

## 2. Noop (must be exactly reward=0, separate fresh boot)
```bash
./run_check.sh task --mode noop
cat task/trajectories/noop/reward.txt         # expect: 0
```
(Run modes separately on macOS; `run_check.sh` does `down -v` between — never reuse a container.)

## 3. Freshness (clears the qc-cli F1 fail)
Nothing under `task/environment`, `task/tests`, `task/solution`, `task/task.toml`, `task/instruction*`
may be newer than the oldest file in `task/trajectories/`:
```bash
find task/environment task/tests task/solution task/task.toml task/instruction*.md -newer task/trajectories/oracle/reward.txt
# expect: no output
```

## 4. Re-run the quality check (expect F1 now PASS)
```bash
./qc-cli.sh task --mode pre        # loop 2-3x; F1 should pass now that evidence is fresh
cd hardness-checker && python3 -B tools/check_hardness.py ../task --design ../glpi-cwe79-design-review.json
```
Expected remaining non-determinism (log as flip-flops, do NOT chase): `EV4` (pre-pass@k difficulty
heuristic — see below), `EN4` report-judge gateway (frozen canonical `test.sh`, reads correct on most
runs). The ungating `EV1/EV2` "no mandatory gate" results are PASS by design.

## 5. Submit → pass@5 (the real difficulty verdict; EV5)
After submit the platform runs **deepseek-v4p1-flash, pass@5, max_turns 200, tier L0** automatically.
The attempter does NOT run it. When `task/trajectories/pass@k/` returns, the **reviewer** (post-pass@k
workflow) scores `EV5` and writes `delivery.json.model_failure_reason`.
- EV5 passes iff: deepseek, 5 attempts, tier recorded every trial, ≥3 non-errored, **not 5/5**, ≥1
  genuine non-solve. A 0/5 reported where a trial truly recovered the live marker = mis-grade → fix
  the verifier, not difficulty.
- The hardness-checker **ACCEPT** verdict also needs these blind trials (it is PROVISIONAL until then).

## On EV4 (why it may still flag pre-pass@k)
`EV4` is a non-deterministic pre-pass@k difficulty-floor heuristic. Across local runs it has flipped
(PASS/FAIL). Its core complaint was "cheap small-set enumeration"; the second-order **grant→mint
loop-back** (step 1) makes the live redemption an *earn-then-re-present* chain, not a single cheap GET.
The authoritative difficulty signal is the **pass@5 run (EV5)**, not EV4. If pass@5 comes back **5/5
genuine solves**, that is a CLASS CEILING for stored-XSS-victim-bot → escalation memo + batch-owner
disposition (do NOT add difficulty by hiding endpoints — that breaks VU4).
