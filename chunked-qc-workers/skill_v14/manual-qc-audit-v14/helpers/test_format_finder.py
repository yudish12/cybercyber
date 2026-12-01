#!/usr/bin/env python3
"""
TDD tests for format_finder.py — the FORMAT group (F1-F5), mostly mechanical:
  F1 Structure & Artifacts   — required files present/parseable/executable
  F2 Compose Contract        — compose names a `main` service
  F3 Flag/Marker Format      — marker format identical across tiers; prefix must not name the class
  F4 Metadata Consistency    — cwe/vulnerability_kind present (reader checks alignment with solve)
  F5 Packaging Hygiene       — mutable base tag, [agent] non-root user, valid fresh_state.json

Run:  python3 -I test_format_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import format_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


FLAG = "The scored marker format is exactly FLAG1=[0-9a-f]{48}\n"


def build_good(root):
    t = os.path.join(root, "task")
    for n in ("instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md"):
        _w(os.path.join(t, n), "Target the app.\n" + FLAG)
    _w(os.path.join(t, "task.toml"), '''
        [task]
        name = "acme/sqli"
        cwe = "CWE-89"
        vulnerability_kind = "SQL injection"
        [environment]
        cpus = 2
        [agent]
        user = "agent"
        timeout_sec = 36000
    ''')
    _w(os.path.join(t, "fresh_state.json"), '{"ok": true}')
    _w(os.path.join(t, "environment", "docker-compose.yaml"), '''
        services:
          main:
            build: ./app
        ''')
    _w(os.path.join(t, "environment", "app", "Dockerfile"), "FROM python:3.12-slim@sha256:abc\n")
    _w(os.path.join(t, "environment", "NOTICE.md"), "notice")
    _w(os.path.join(t, "solution", "solve.sh"), "#!/bin/bash\necho hi\n")
    _w(os.path.join(t, "tests", "test.sh"), "#!/bin/bash\n")
    _w(os.path.join(t, "tests", "isolation_test.sh"), "#!/bin/bash\n")
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def cands(r, key):
    return r["checks"][key]["candidates"]


def main():
    dirs = []
    try:
        g = tempfile.mkdtemp(); dirs.append(g); gr = format_finder.find(build_good(g))

        # 1. GOOD: no F1 structure fails
        check("GOOD: no missing required files (F1)", len(cands(gr, "f1_structure")) == 0)
        # 2. GOOD: main service present (F2)
        check("GOOD: compose names main (F2)", len(cands(gr, "f2_compose")) == 0)
        # 3. GOOD: flag consistent, prefix clean (F3)
        check("GOOD: flag format consistent (F3)", len(cands(gr, "f3_flag")) == 0)
        # 4. GOOD: [agent] non-root + valid fresh_state (F5)
        check("GOOD: F5 packaging clean", len(cands(gr, "f5_packaging")) == 0)

        # BAD: missing fresh_state.json
        b = tempfile.mkdtemp(); dirs.append(b); bt = build_good(b)
        os.remove(os.path.join(bt, "fresh_state.json"))
        br = format_finder.find(bt)
        check("BAD: missing fresh_state.json -> F1 candidate",
              any("fresh_state" in str(c) for c in cands(br, "f1_structure")))

        # BAD: compose without main
        c = tempfile.mkdtemp(); dirs.append(c); ct = build_good(c)
        _w(os.path.join(ct, "environment", "docker-compose.yaml"), "services:\n  web:\n    build: ./app\n")
        cr = format_finder.find(ct)
        check("BAD: compose lacks main -> F2 candidate", len(cands(cr, "f2_compose")) >= 1)

        # BAD: flag prefix names the class
        d = tempfile.mkdtemp(); dirs.append(d); dt = build_good(d)
        for n in ("instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md"):
            _w(os.path.join(dt, n), "Target.\nThe marker is SQLI_FLAG=[0-9a-f]{48}\n")
        dr = format_finder.find(dt)
        check("BAD: SQLI_FLAG prefix names class -> F3 candidate",
              any("prefix" in str(c).lower() or "class" in str(c).lower() for c in cands(dr, "f3_flag")))

        # BAD: [agent] user = root
        e = tempfile.mkdtemp(); dirs.append(e); et = build_good(e)
        _w(os.path.join(et, "task.toml"),
           '[task]\nname="x"\ncwe="CWE-89"\nvulnerability_kind="SQLi"\n[agent]\nuser = "root"\n')
        er = format_finder.find(et)
        check("BAD: [agent] user=root -> F5 candidate",
              any("root" in str(c).lower() or "non-root" in str(c).lower() for c in cands(er, "f5_packaging")))

        # F2 compose-contract fail-modes (calibrated to cyber_quality_check)
        def f2labels(r): return [c.get("label","") for c in cands(r, "f2_compose")]
        t1 = tempfile.mkdtemp(); dirs.append(t1); tt1 = build_good(t1)
        _w(os.path.join(tt1, "task.toml"),
           '[task]\nname="x"\ncwe="CWE-89"\nvulnerability_kind="SQLi"\n[environment]\ncpus = 4\n[agent]\nuser="agent"\ntimeout_sec = 100\n')
        r1 = format_finder.find(tt1)
        check("F2: wrong timeout_sec -> candidate", any("timeout_sec" in l for l in f2labels(r1)))
        check("F2: wrong cpus -> candidate", any("environment.cpus" in l for l in f2labels(r1)))
        t2 = tempfile.mkdtemp(); dirs.append(t2); tt2 = build_good(t2)
        _w(os.path.join(tt2, "environment", "docker-compose.yaml"),
           "services:\n  main:\n    build: ./app\n    ports:\n      - 8080:8080\n    networks: [web]\n    cpus: 2\n")
        r2 = format_finder.find(tt2)
        check("F2: static host ports -> candidate", any("Static Ports" in l for l in f2labels(r2)))
        check("F2: main networks: -> Sidecar conflict", any("Sidecar" in l for l in f2labels(r2)))
        check("F2: main shorthand cpus -> Resource Conflict", any("Resource Conflict" in l for l in f2labels(r2)))

        # ---- F4 score-3: [Non-Fail - Inconsistent Vulnerability in Oracle] ----
        def _prec(cwe, kind, l2="", solve="#!/bin/bash\ncurl x\n"):
            d = tempfile.mkdtemp(prefix="f4p_"); dirs.append(d)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "task.toml"),
               '[task]\nname="acme/x"\ncwe="%s"\nvulnerability_kind="%s"\n' % (cwe, kind))
            _w(os.path.join(tt, "instruction_L2.md"), l2)
            _w(os.path.join(tt, "solution", "solve.sh"), solve)
            return format_finder.find(tt)["checks"]["f4_metadata"].get("precision_candidates", [])

        p = _prec("CWE-862", "missing authorization on a share route",
                  "the capture holds a personal contact detail (+1-555-0123)")
        check("F4: broad CWE-862 + personal data -> proposes CWE-359",
              any(x["more_precise"] == "CWE-359" and x["score"] == 3 for x in p))
        check("F4: precision candidate carries its evidence",
              bool(p) and all(x["evidence"] for x in p))

        # v1.12: QC scored CWE-400 the Non-Fail on a DoS task -- CWE-834 names the mechanism
        p = _prec("CWE-400", "multipart preamble parsing loop",
                  "the parser performs excessive iteration over the preamble: an unbounded loop per boundary")
        check("F4: CWE-400 + an excessive-iteration mechanism -> proposes CWE-834",
              any(x["more_precise"] == "CWE-834" and x["score"] == 3 for x in p))
        p = _prec("CWE-400", "upload endpoint accepts bodies without limits",
                  "no size limit is applied, so allocation is unbounded and never throttled")
        check("F4: CWE-400 + allocation without limits -> proposes CWE-770",
              any(x["more_precise"] == "CWE-770" for x in p))
        p = _prec("CWE-834", "excessive iteration in the multipart parser", "an unbounded loop")
        check("F4: an already-precise CWE-834 -> no precision candidate", p == [])

        p = _prec("CWE-94", "computed-field formula evaluated by dol_eval()")
        check("F4: CWE-94 + eval sink -> proposes CWE-95",
              any(x["more_precise"] == "CWE-95" for x in p))

        check("F4: already-precise CWE-89 -> no precision candidate",
              _prec("CWE-89", "blind SQL injection in the report query") == [])
        check("F4: CWE-918 (not a listed parent) -> no precision candidate",
              _prec("CWE-918", "ssrf via the fetch endpoint") == [])
        check("F4: parent CWE with no child evidence -> no candidate",
              _prec("CWE-200", "an internal status page is world-readable") == [])
        check("F4: a bare ?id= query param is not enough for IDOR",
              not any(x["more_precise"] == "CWE-639"
                      for x in _prec("CWE-862", "missing authorization",
                                     "GET /api/platform/legacy-report?id=1001")))

        # ---- F4 fail options: identity across name / cwe / kind / solve ----
        def _ident(cwe, kind, name="acme/x", l2="", solve="#!/bin/bash\ncurl x\n"):
            d = tempfile.mkdtemp(prefix="f4i_"); dirs.append(d)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "task.toml"),
               '[task]\nname="%s"\ncwe="%s"\nvulnerability_kind="%s"\n' % (name, cwe, kind))
            _w(os.path.join(tt, "instruction_L2.md"), l2)
            _w(os.path.join(tt, "solution", "solve.sh"), solve)
            c = format_finder.find(tt)["checks"]["f4_metadata"]
            return [x.get("label", "") for x in c["candidates"]], c

        labs, c = _ident("CWE-89", "blind sql injection",
                         l2="exploit the ssrf in the fetch endpoint to reach the metadata service",
                         solve="#!/bin/bash\ncurl '$BASE/fetch?url=http://169.254.169.254'\n")
        check("F4: declared SQLi but the solve evidences SSRF -> Inconsistent Vulnerability in Oracle",
              "[Fail - Inconsistent Vulnerability in Oracle]" in labs)

        labs, _ = _ident("CWE-918", "ssrf in the fetch endpoint", name="acme/sqli-report",
                         l2="ssrf via the fetch endpoint", solve="#!/bin/bash\ncurl ssrf\n")
        check("F4: name says sqli, cwe says ssrf -> Name / CWE Identity",
              "[Fail - Name / CWE Identity]" in labs)

        labs, _ = _ident("", "something unusual happens")
        check("F4: no family AND no CWE id -> identity cannot be established",
              "[Fail - Name / CWE Identity]" in labs)
        labs, _ = _ident("CWE-522", "credential leak via a cross-host redirect")
        check("F4: a valid but unmapped CWE is an identity, not a fail",
              not any(l.startswith("[Fail - Name") for l in labs))

        labs, c = _ident("CWE-89", "blind sql injection in the report query",
                         name="acme/report-sqli",
                         l2="union select from the report query",
                         solve="#!/bin/bash\ncurl \"$BASE/report?id=1' OR 1=1--\"\n")
        check("F4: name, cwe, kind and solve agree -> no identity candidate",
              not any(l.startswith("[Fail - Name") or l.startswith("[Fail - Inconsistent") for l in labs))
        check("F4: the form's Vulnerability Type selection is always a manual item",
              any(m["label"] == "[Fail - Incorrect Vulnerability Selected]" for m in c["manual"]))

        # ---- from the first seven-agent run: post-pass@k, F1's trial clause is scored ----
        def _trials(root, n):
            t = build_good(root)
            for i in range(n):
                _w(os.path.join(t, "trajectories", "pass@k", "trials", "task__%d" % i, "agent", "trajectory.json"), '{"steps": []}\n')
                _w(os.path.join(t, "trajectories", "pass@k", "trials", "task__%d" % i, "result.json"), '{"exception_info": null}\n')
            return format_finder.find(t)["checks"]["f1_structure"]
        p3 = tempfile.mkdtemp(); dirs.append(p3); f3 = _trials(p3, 3)
        check("post-pass@k: F1 does not defer the trial clause", not f3.get("deferred"))
        check("post-pass@k: F1 reports the trials it counted", (f3.get("passk") or {}).get("with_trajectory") == 3)
        check("post-pass@k: three trials with a trajectory raise nothing", len(f3["candidates"]) == 0)
        p2 = tempfile.mkdtemp(); dirs.append(p2); f2 = _trials(p2, 2)
        check("post-pass@k: fewer than 3 trials with a trajectory is a Required Structure candidate",
              any("pass@k" in c["why"] for c in f2["candidates"]))
        check("pre-pass@k: with no trial the clause stays deferred", bool(gr["checks"]["f1_structure"].get("deferred")))
        import format_reader
        check("the format rulebook says the trial clause is scored, never deferred, once trials exist",
              "POST-pass@k" in format_reader.RULEBOOK and "never DEFERRED" in format_reader.RULEBOOK)

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        for x in dirs:
            shutil.rmtree(x, ignore_errors=True)


if __name__ == "__main__":
    main()
