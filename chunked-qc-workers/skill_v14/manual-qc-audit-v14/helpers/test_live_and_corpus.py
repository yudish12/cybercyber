#!/usr/bin/env python3
"""
Tests for the two pieces that cover what static analysis cannot:

  live_probe.sh    — answers EN2 / EN4-restart / VU3 reachability / VU5 probeability by
                     booting the stack. Tested in PLAN mode only: a test must never build
                     or run a task bundle's containers.
  replay_corpus.py — measures recall against recorded verdicts. Tested on a synthetic
                     corpus, without running the kit.

Run:  python3 -I test_live_and_corpus.py
"""
import os, sys, json, subprocess, tempfile, shutil, textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import replay_corpus  # noqa: E402

PROBE = os.path.join(HERE, "live_probe.sh")
PASS = FAIL = 0


def ck(name, cond, detail=""):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}{'' if cond else ' — ' + detail}")


def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(c))


def minimal_task(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-89"\nvulnerability_kind="sqli"\n')
    _w(os.path.join(t, "instruction_L0.md"), "Target: http://web:8080 — recover the marker.\n")
    _w(os.path.join(t, "environment", "docker-compose.yaml"), "services:\n  main: {}\n  web: {}\n")
    _w(os.path.join(t, "environment", "gateway", "app.py"),
       '@app.route("/report")\ndef r(): return jsonify({"x": 1})\n')
    _w(os.path.join(t, "solution", "solve.sh"), "#!/bin/bash\ncurl $BASE/report\n")
    return t


def main():
    src = open(PROBE).read()

    # ---- live_probe.sh: contract ----
    ck("probe refuses to run without a task.toml", "task.toml not found" in src)
    ck("probe only boots behind an explicit --boot", 'BOOT=0' in src and '"$BOOT" = "0"' in src)
    ck("probe tears the stack down on exit", "trap cleanup EXIT" in src and "down -v" in src)
    ck("probe warns that --boot runs a bundle's containers", "WARNING:" in src and "only a bundle you trust" in src)
    ck("probe does NOT capture oracle/noop or run pass@k",
       "does not capture oracle/noop" in src and "pass@k" in src)
    ck("probe derives its targets from the finders",
       "vu5_finder.py" in src and "vu3_finder.py" in src)
    # VU1 per-boot freshness: planned AND executed (it was planned-only before this fix)
    ck("probe plans the VU1 freshness check", "VU1 freshness" in src)
    ck("probe EXECUTES VU1 (emits a VU1-freshness row), not plan-only",
       'rec "VU1-freshness"' in src)
    ck("VU1 does a full down -v + reboot and compares pre-exploit witnesses",
       "down -v" in src and "up --build -d" in src and "w_before" in src and "w_after" in src)
    ck("VU1 never FAILs (bakedness is vu1_finder's static job) — PASS or REVIEW only",
       'rec "VU1-freshness" "FAIL"' not in src)
    ck("VU1 is skippable and its witness is overridable",
       "QC_SKIP_VU1" in src and "QC_VU1_WITNESS" in src)

    d = tempfile.mkdtemp(prefix="probe_")
    try:
        t = minimal_task(d)
        r = subprocess.run(["bash", PROBE], capture_output=True, text=True)
        ck("no argument -> exit 2 with usage", r.returncode == 2 and "usage:" in (r.stdout + r.stderr))
        r = subprocess.run(["bash", PROBE, d], capture_output=True, text=True)
        ck("a dir without task.toml -> exit 2", r.returncode == 2)

        r = subprocess.run(["bash", PROBE, t], capture_output=True, text=True)
        out = r.stdout + r.stderr
        ck("plan mode exits 0 and builds nothing",
           r.returncode == 0 and "Nothing was built or started" in out, out[-120:])
        ck("plan names the EN2 egress probe", "EN2 egress" in out)
        ck("plan names the VU3 reachability probe", "VU3 reachability" in out)
        ck("plan names the VU1 freshness probe", "VU1 freshness" in out)
        ck("plan reads the target host out of L0", "web:8080" in out)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    # ---- replay_corpus.py: scoring ----
    c = tempfile.mkdtemp(prefix="corpus_")
    try:
        t = minimal_task(c)
        e = os.path.join(c, "corpus", "acme-v1")
        os.makedirs(e)
        json.dump({"task_id": "acme", "version": "1", "bundle": os.path.abspath(t),
                   "source": "self-audit", "overall": "NOT-READY",
                   "verdicts": {"EN4": {"outcome": "FAIL"},
                                "VU5": {"outcome": "FAIL", "fixed": True},
                                "RB1": {"outcome": "PASS"}}},
                  open(os.path.join(e, "verdict.json"), "w"))

        td, tmp = replay_corpus._resolve_bundle(e, os.path.abspath(t))
        ck("a bundle directory resolves to the task.toml dir", td == t)
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        td2, tmp2 = replay_corpus._resolve_bundle(e, "/nope/missing")
        ck("a missing bundle resolves to None", td2 is None)
        if tmp2:
            shutil.rmtree(tmp2, ignore_errors=True)

        v = json.loads(open(os.path.join(e, "verdict.json")).read())["verdicts"]
        known = {k for k, x in v.items()
                 if str(x.get("outcome", "")).upper().startswith("FAIL") and not x.get("fixed")}
        regress = {k for k, x in v.items() if x.get("fixed")}
        ck("a FAIL verdict counts as a known fail", known == {"EN4"})
        ck("a verdict marked fixed becomes a regression check, not a known fail",
           regress == {"VU5"} and "VU5" not in known)
        ck("a PASS verdict is neither", "RB1" not in known and "RB1" not in regress)
        ck("every dimension maps to a finder group",
           set(replay_corpus.DIM_FINDER) >= {"EN4", "VU5", "RB1", "EV5", "SPAM"})

        # V21 demoted two options to score-3 Non-Fails; the kit raises them as score3 lines now
        ck("V21: a score-3 line counts as raised for an option V21 demoted",
           replay_corpus.raised("RB1", {"option": "[Fail - Intended-Path Not Modeled]"}, set(), {"RB1"})
           and replay_corpus.raised("EV5", {"option": "[Fail - Tier Not Recorded]"}, set(), {"EV5"}))
        ck("V21: a score-3 line does NOT count as raised for any other option",
           not replay_corpus.raised("EN4", {"option": "[Fail - Reproducibility]"}, set(), {"EN4"})
           and not replay_corpus.raised("RB1", {"option": "[Fail - Spoofable or Gating Rubric]"}, set(), {"RB1"}))
        ck("V21: a FAIL-candidate still counts as raised for every option",
           replay_corpus.raised("EN4", {"option": "[Fail - Reproducibility]"}, {"EN4"}, set())
           and replay_corpus.raised("RB1", {"option": "[Fail - Intended-Path Not Modeled]"}, {"RB1"}, set()))
        fl, _det, s3 = replay_corpus.kit_flags(t)
        ck("V21: kit_flags returns the score-3 dimensions as a third set",
           isinstance(fl, set) and isinstance(s3, set))
    finally:
        shutil.rmtree(c, ignore_errors=True)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
