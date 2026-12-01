#!/usr/bin/env python3
"""
Tests for presubmit.sh — the ship gate.

The gate decides NOT READY / NOT CONFIRMED / clean, so its verdict logic is the one piece
whose silent failure would be worst: a `clean` printed over unread items is exactly how a
locally-green bundle fails QC. These pin the three states, the exit codes, and the refusal
to run on an interpreter that cannot parse docker-compose.yaml.

Run:  python3 -I test_presubmit.py        (it invokes the real script; ~10s)
"""
import os, sys, subprocess, tempfile, shutil, textwrap

HERE = os.path.dirname(os.path.abspath(__file__))
GATE = os.path.join(HERE, "presubmit.sh")
PASS = FAIL = 0


def ck(name, cond):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}")


def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(c))


def run(args, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(["bash", GATE] + args, capture_output=True, text=True, env=e)
    return p.returncode, p.stdout + p.stderr


def minimal(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-89"\nvulnerability_kind="sqli"\n')
    _w(os.path.join(t, "environment", "docker-compose.yaml"), "services:\n  main: {}\n")
    _w(os.path.join(t, "solution", "solve.sh"), "#!/bin/bash\ncurl x\n")
    _w(os.path.join(t, "tests", "test.sh"), "exec verify\n")
    return t


def main():
    src = open(GATE).read()

    # ---- static contract: the three verdicts and the refusal must exist ----
    ck("gate defines the clean verdict", "PRESUBMIT: clean" in src)
    ck("gate defines NOT CONFIRMED", "PRESUBMIT: NOT CONFIRMED" in src)
    ck("gate defines NOT READY", "PRESUBMIT: NOT READY" in src)
    ck("gate refuses to run without a yaml-capable interpreter",
       "STOP: no interpreter can `import yaml`" in src)
    ck("gate treats an INCOMPLETE self-check as a failure",
       'grep -q "INCOMPLETE"' in src and "FAILED=1" in src)
    ck("gate counts unresolved review/signal/LIVE/DEFERRED items",
       "review|signal|score3|LIVE|DEFERRED" in src)
    ck("gate never reports clean while items are unresolved",
       'if [ "$UNRESOLVED" != "0" ]; then' in src)
    ck("V21: gate shows the self-check's SCORE3 lines",
       "(FAIL|BLOCK|SCORE3)" in src)
    ck("V21: gate counts each self-check SCORE3 line as unresolved",
       "QC_SCORE3=$(grep -cE '^ *SCORE3 '" in src and "UNRESOLVED=$((UNRESOLVED + QC_SCORE3))" in src)

    # ---- v1.13: every lead tag a finder prints must count -- the gate used to drop two of them ----
    # rb1_finder and eval_finder print `REVIEW` in capitals and rb1_finder prints `GATE?`; the
    # pattern matched lower-case `review` only, so those leads never reached the unresolved total.
    import re as _re
    m = _re.search(r"u=\$\(grep -cE '([^']+)'", src)
    ck("the unresolved-item pattern can be read out of the gate", bool(m))
    rx = _re.compile(m.group(1).replace("[[:space:]]", r"\s")) if m else None

    def counted(line):
        return bool(rx and rx.search(line))
    ck("gate counts a lower-case review line", counted("     review instruction_L2.md  — L2 does not name"))
    ck("gate counts an upper-case REVIEW line (rb1 / eval finders)",
       counted("     REVIEW  could not resolve which flag credits this technique_fidelity stage")
       and counted("     REVIEW a route/technique condition appears in the reward path"))
    ck("gate counts a GATE? line (rb1 reward-gating lead)",
       counted("     GATE?  tests/test.sh:24  — reward=$score"))
    ck("gate still counts signal / score3 / LIVE / DEFERRED",
       all(counted("     %s x" % t) for t in ("signal", "score3", "LIVE  ", "DEFERRED")))
    ck("gate does not count informational rows (NOTE, fix?, surface, ROUTE)",
       not any(counted(l) for l in ("  NOTE: finder points.", "     fix?  task.toml  — text",
                                    "     surface  /api/x", "     ROUTE  /api/x  (app.py:3)")))
    ck("a word that merely starts with a tag is not counted (REVIEWED, reviewer)",
       not counted("     REVIEWED by the author") and not counted("     reviewer notes"))

    # ---- argument handling ----
    rc, out = run([])
    ck("no argument -> exit 2 with usage", rc == 2 and "usage:" in out)

    d = tempfile.mkdtemp(prefix="gate_")
    try:
        rc, out = run([d])
        ck("a dir without task.toml -> exit 2", rc == 2 and "task.toml not found" in out)

        t = minimal(d)
        rc, out = run([t])
        ck("a bundle with failing rows -> exit 1", rc == 1)
        ck("a failing run never prints clean", "PRESUBMIT: clean" not in out)
        ck("the run names the interpreter and its PyYAML version",
           "interpreter:" in out and "PyYAML" in out)
        ck("the run prints the unresolved section", "unresolved" in out)
        ck("the run prints the author-overlay listing", "author overlay" in out)

        # end to end: a bundle whose only eval lead is an upper-case REVIEW line
        _w(os.path.join(t, "tests", "behavior", "verify.py"),
           "proof_valid = validate_behavior_proof(x)\nreward = 1 if proof_valid else 0\n")
        rc, out = run([t])
        # the section body: after its own header line, up to the next section header
        unresolved = out.split("===== unresolved", 1)[-1].split("\n", 1)[-1].split("\n=====", 1)[0]
        ck("v1.13: an upper-case REVIEW lead from eval_finder reaches the unresolved section",
           _re.search(r"(?m)^\s*eval:\s*[1-9]", unresolved) is not None)
    finally:
        shutil.rmtree(d, ignore_errors=True)

    print(f"\n{PASS} passed, {FAIL} failed")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
