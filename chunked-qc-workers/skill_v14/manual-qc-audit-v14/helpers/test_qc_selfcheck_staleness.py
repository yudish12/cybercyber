#!/usr/bin/env python3
"""GL-evidence-staleness must not report clean when mtimes carry no signal.

A tree that was copied or extracted lands every file on one timestamp. The comparison
"is any source file newer than the evidence?" then answers no for a reason that has
nothing to do with freshness, and the row goes quiet. That is a false pass.

Run:  python3 -I test_qc_selfcheck_staleness.py
"""
import os, sys, time, tempfile, shutil, textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import qc_selfcheck  # noqa: E402

PASS = FAIL = 0


def ck(name, cond, detail=""):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}{'' if cond else ' — ' + detail}")


def _w(p, c, mtime=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(c))
    if mtime is not None:
        os.utime(p, (mtime, mtime))


def build(root, src_mtime, ev_mtime):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "task.toml"), '[task]\nname="a/x"\n', src_mtime)
    _w(os.path.join(t, "instruction_L0.md"), "Recover the marker.\n", src_mtime)
    _w(os.path.join(t, "environment", "app.py"), "x = 1\n", src_mtime)
    _w(os.path.join(t, "tests", "test.sh"), "#!/bin/bash\n", src_mtime)
    _w(os.path.join(t, "solution", "solve.sh"), "#!/bin/bash\n", src_mtime)
    for d in ("oracle", "noop"):
        _w(os.path.join(t, "trajectories", d, "reward.txt"), "1\n", ev_mtime)
        _w(os.path.join(t, "trajectories", d, "test.log"), "ok\n", ev_mtime)
    # directory mtimes are what an extract resets; the check must not depend on them
    os.utime(os.path.join(t, "trajectories", "oracle"), (time.time(), time.time()))
    return t


def run(task_dir):
    return qc_selfcheck.gl_evidence_staleness(qc_selfcheck.Ctx(task_dir))


def main():
    now = time.time()
    d = tempfile.mkdtemp(prefix="stale_")
    try:
        # 1. flattened: every file on one second -> UNPROVEN, never clean
        r = run(build(os.path.join(d, "flat"), now - 3600, now - 3600))
        ck("flattened mtimes -> not a clean pass",
           r.verdict != qc_selfcheck.PASS, "verdict=%r evidence=%r" % (r.verdict, r.evidence))
        ck("flattened mtimes -> the note says UNPROVEN",
           "UNPROVEN" in r.evidence, r.evidence)
        ck("flattened mtimes -> the warning names copy/extract",
           any("copied or extracted" in w for w in (r.warn or [])), str(r.warn)[:160])

        # 2. genuinely stale: a source file edited after the evidence -> FAIL
        r = run(build(os.path.join(d, "stale"), now - 60, now - 3600))
        ck("source newer than evidence -> FAIL",
           r.verdict == qc_selfcheck.FAIL, "verdict=%r" % (r.verdict,))

        # 3. genuinely fresh: evidence captured after the last edit -> clean
        r = run(build(os.path.join(d, "fresh"), now - 3600, now - 60))
        ck("evidence newer than every source file -> clean",
           r.verdict == qc_selfcheck.PASS and "UNPROVEN" not in r.evidence,
           "verdict=%r evidence=%r" % (r.verdict, r.evidence))
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
