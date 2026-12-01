#!/usr/bin/env python3
"""
Tests for audit.py / audit.sh — the one-command front door.

What these pin:
  * a bundle may be a directory or an archive, and an archive that tries to write outside
    its folder is refused;
  * every lead tag a finder prints lands under the right rubric dimension;
  * the gate verdict is presubmit.sh's verdict (one pattern, read out of that script);
  * the run keeps its outputs, writes nothing into the task, and reports all 21 dimensions;
  * reader packets cover every dimension group exactly once and inline each file once;
  * reader replies merge into a final table whose ship call is fail-closed;
  * what the first real seven-agent run exposed: a packet carries EVERY finder key and every line
    the gate counted, the gate's own rows, the bundle facts (mode, trials, capture times), and all
    the author code its dimensions judge; and the merge never lets an open item hide a score 3.

Run:  python3 -I test_audit.py        (it runs the real tools on a tiny bundle; ~30s)
"""
import io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import audit  # noqa: E402

PASS = FAIL = 0


def ck(name, cond, detail=""):
    global PASS, FAIL
    PASS += bool(cond); FAIL += (not cond)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}{'' if cond else ' — ' + str(detail)[:300]}")


def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as fh:
        fh.write(c)


def minimal(root, name="task"):
    t = os.path.join(root, name)
    _w(os.path.join(t, "task.toml"), '[task]\nname = "acme/mini"\nversion = "0.1.0"\ncwe = "CWE-89"\nvulnerability_kind = "sqli"\n')
    _w(os.path.join(t, "instruction_L0.md"), "Target: http://web:8080 — recover the marker.\n")
    _w(os.path.join(t, "environment", "docker-compose.yaml"), "services:\n  main: {}\n  web: {}\n")
    _w(os.path.join(t, "environment", "gateway", "app.py"),
       'from flask import Flask, jsonify\napp = Flask(__name__)\n\n@app.route("/report")\ndef r():\n    return jsonify({"x": 1})\n')
    _w(os.path.join(t, "solution", "solve.sh"), '#!/bin/bash\ncurl -s "$BASE/report"\n')
    _w(os.path.join(t, "tests", "test.sh"), "#!/bin/bash\nexec verify\n")
    return t


def rich(root):
    """A bundle shaped like the one the first seven-agent run audited: a gateway whose app imports a
    second module, a separate guard service, a grader with a helper beside it, oracle/noop captures,
    three trials, and one source file edited AFTER the captures were taken."""
    t = minimal(root)
    g = os.path.join(t, "environment", "gateway")
    _w(os.path.join(g, "app.py"),
       'from flask import Flask, jsonify\nimport platform_api\napp = Flask(__name__)\n'
       'app.register_blueprint(platform_api.bp)\n\n@app.route("/report")\ndef r():\n    return jsonify({"x": 1})\n')
    _w(os.path.join(g, "platform_api.py"),
       'from flask import Blueprint\nbp = Blueprint("p", __name__)\n\n@bp.route("/api/platform/catalog")\ndef catalog():\n    return "[]"\n')
    _w(os.path.join(g, "setup.py"), 'import secrets\nSECRET = secrets.token_hex(24)\n')
    _w(os.path.join(t, "environment", "edge-guard", "guard.py"), 'def unsafe(path):\n    return ".." in path\n')
    _w(os.path.join(t, "environment", "edge-guard", "Dockerfile"), "FROM python:3.12\nCOPY guard.py /guard.py\n")
    _w(os.path.join(t, "environment", "NOTICE.md"), "# Notices\n")
    _w(os.path.join(t, "tests", "behavior", "check.py"), 'import gradelib\nprint(gradelib.grade())\n')
    _w(os.path.join(t, "tests", "behavior", "gradelib.py"), 'def grade():\n    return 0\n')
    _w(os.path.join(t, "unintended_findings.json"), json.dumps([
        {"title": "bypass", "disposition": "dead_end", "note": "the patched MAINT_MODE=0 build is the resisting sibling"}]))
    for d, rew in (("oracle", "1"), ("noop", "0")):
        _w(os.path.join(t, "trajectories", d, "reward.txt"), rew + "\n")
        _w(os.path.join(t, "trajectories", d, "test.log"), "verdict: reward=%s\n" % rew)
    for i in range(3):
        td = os.path.join(t, "trajectories", "pass@k", "trials", "task__%d" % i)
        _w(os.path.join(td, "agent", "trajectory.json"), '{"steps": []}\n')
        _w(os.path.join(td, "verifier", "reward.json"), '{"reward": 0.0}\n')
        _w(os.path.join(td, "result.json"), '{"exception_info": null}\n')
    now = time.time()
    for dp, _d, fns in os.walk(t):
        for fn in fns:
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, t).replace(os.sep, "/")
            when = now - 7200                                  # the source: two hours ago
            if rel.startswith("trajectories/pass@k"):
                when = now - 1800
            elif rel.startswith("trajectories/"):
                when = now - 3600                              # oracle/noop captured an hour ago
            elif rel == "environment/NOTICE.md":
                when = now - 600                               # ...and one source file edited after that
            os.utime(p, (when, when))
    return t


def tree(root):
    out = {}
    for dp, _d, fns in os.walk(root):
        for fn in fns:
            p = os.path.join(dp, fn)
            out[os.path.relpath(p, root)] = os.path.getsize(p)
    return out


def run_cli(args):
    p = subprocess.run([sys.executable, "-B", os.path.join(HERE, "audit.py")] + args, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def main():
    tmp = tempfile.mkdtemp(prefix="audit_t_")
    try:
        # ---- 1. the bundle ----
        t = minimal(os.path.join(tmp, "plain"))
        td, ext = audit.resolve_bundle(t, os.path.join(tmp, "o1"))
        ck("a directory holding task.toml is used as it is", td == t and ext is False)
        td, ext = audit.resolve_bundle(os.path.dirname(t), os.path.join(tmp, "o1"))
        ck("a parent directory resolves to the inner task dir", td == t and ext is False)

        z = os.path.join(tmp, "b.zip")
        with zipfile.ZipFile(z, "w") as zf:
            for rel in tree(t):
                zf.write(os.path.join(t, rel), "task/" + rel)
        os.makedirs(os.path.join(tmp, "oz"))
        td, ext = audit.resolve_bundle(z, os.path.join(tmp, "oz"))
        ck("a zip is extracted under <out>/bundle and its task dir found",
           ext is True and td == os.path.join(tmp, "oz", "bundle", "task") and os.path.isfile(os.path.join(td, "task.toml")))

        tg = os.path.join(tmp, "b.zip.tar.gz")        # a tarball named like a zip: sniff, do not trust the name
        with tarfile.open(tg, "w:gz") as tf:
            tf.add(t, arcname="task")
        os.makedirs(os.path.join(tmp, "ot"))
        td, ext = audit.resolve_bundle(tg, os.path.join(tmp, "ot"))
        ck("a gzip tarball is recognised by its bytes, not its name", ext is True and os.path.isfile(os.path.join(td, "task.toml")))

        evil = os.path.join(tmp, "evil.zip")
        with zipfile.ZipFile(evil, "w") as zf:
            zf.writestr("task/task.toml", "[task]\n")
            zf.writestr("../escaped.txt", "x")
        os.makedirs(os.path.join(tmp, "oe"))
        try:
            audit.resolve_bundle(evil, os.path.join(tmp, "oe")); refused = False
        except SystemExit:
            refused = True
        ck("an archive member with a `..` path is refused", refused and not os.path.exists(os.path.join(tmp, "escaped.txt")))

        link = os.path.join(tmp, "link.tar.gz")
        with tarfile.open(link, "w:gz") as tf:
            tf.add(os.path.join(t, "task.toml"), arcname="task/task.toml")
            ti = tarfile.TarInfo("task/leak"); ti.type = tarfile.SYMTYPE; ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        os.makedirs(os.path.join(tmp, "ol"))
        try:
            audit.resolve_bundle(link, os.path.join(tmp, "ol")); refused = False
        except SystemExit:
            refused = True
        ck("an archive holding a symlink is refused", refused)

        # ---- 2. findings land under the right dimension ----
        fs = audit.parse_finder_text("format", "FORMAT FINDER\n  F1 [Fail - Required Structure]: 1 candidate(s)\n"
                                               "     FAIL?  tests/test.sh — missing shebang\n"
                                               "  F4 [Fail - Name / CWE Identity]: 0 candidate(s)\n"
                                               "     score3 task.toml  — CWE-23 is more precise\n")
        ck("format lines follow their F-header", [(f["dim"], f["kind"]) for f in fs] == [("F1", "fail"), ("F4", "score3")], fs)
        fs = audit.parse_finder_text("rb1", "RB1 FINDER\n     REVIEW  could not resolve the flag\n     GATE?  tests/test.sh:24 — x\n"
                                            "     signal a.py:3  references 'trajectory'\n  NOTE: finder points.\n")
        ck("REVIEW and GATE? are leads; NOTE is not", [f["kind"] for f in fs] == ["review", "signal", "signal"], fs)
        fs = audit.parse_finder_text("vu1", "VU1\n  the row says FAIL?  mid-line\n")
        ck("the fail marker counts anywhere on a line, as the gate counts it", [f["kind"] for f in fs] == ["fail"])
        ck("every finder group maps to a dimension row",
           set(audit.finder_groups()) <= set(audit.GROUP_DIMS), set(audit.finder_groups()) - set(audit.GROUP_DIMS))
        ck("the 21 rubric dimensions are all in the report order", len(audit.DIM_ORDER) == 21 == len(set(audit.DIM_ORDER)))

        # ---- 3. folding ----
        g = audit.group_findings([
            {"kind": "review", "source": "vu3_finder", "text": "environment/gateway/app.py:10  «authentication»  return a"},
            {"kind": "review", "source": "vu3_finder", "text": "environment/gateway/app.py:22  «authentication»  return b"},
            {"kind": "signal", "source": "en4_finder", "text": "environment/agent/Dockerfile:7  possible runtime/build internet  — apt-get"},
            {"kind": "signal", "source": "en4_finder", "text": "environment/agent/Dockerfile:9  possible runtime/build internet  — pip"},
            {"kind": "fail", "source": "en5_finder", "text": "harbor-rewardkit  — license MISDECLARED: NOTICE says MIT"},
            {"kind": "fail", "source": "en5_finder", "text": "harbor-rewardkit  — NOTICE.md calls it first-party"},
        ])
        ck("fail candidates rank first", g[0]["kind"] == "fail" and g[1]["kind"] == "fail")
        ck("two different findings about one package stay two lines", sum(1 for x in g if x["kind"] == "fail") == 2)
        ck("the same message in one file folds into one line with its count and lines",
           any(x["n"] == 2 and x["locs"] == ["environment/gateway/app.py:10", "environment/gateway/app.py:22"] for x in g))
        ck("a path without an extension (Dockerfile:7) is still a location",
           any(x["n"] == 2 and "Dockerfile" in x["text"] for x in g))

        # ---- 4. one pattern, the gate's ----
        src = io.open(os.path.join(HERE, "presubmit.sh"), encoding="utf-8").read()
        m = re.search(r"u=\$\(grep -cE '([^']+)'", src)
        ck("the unresolved pattern is read out of presubmit.sh",
           bool(m) and audit.unresolved_pattern().pattern == m.group(1).replace("[[:space:]]", r"\s"))
        ck("the gate does not run test suites as finders", "test_*) continue" in src)

        # ---- 5. end to end ----
        out = os.path.join(tmp, "run1")
        before = tree(t)
        rc, text = run_cli([t, "--out", out])
        ck("a bundle with failing rows exits 1", rc == 1, text[-300:])
        ck("the task directory is untouched", tree(t) == before)
        ck("the report, its JSON, the raw outputs and the reader packets are kept",
           all(os.path.exists(os.path.join(out, p)) for p in ("REPORT.txt", "report.json", "raw/qc.txt", "raw/vu3.json", "readers")))
        rep = io.open(os.path.join(out, "REPORT.txt"), encoding="utf-8").read()
        st = json.load(open(os.path.join(out, "report.json")))
        ck("the report carries a row for each of the 21 rubric dimensions",
           all(re.search(r"(?m)^%s\s+(NOT READY|NOT CONFIRMED|clean)\b" % d, rep) for d in audit.DIM_ORDER),
           [d for d in audit.DIM_ORDER if not re.search(r"(?m)^%s\s" % d, rep)])
        ck("the summary on stdout names the verdict and where the full report is",
           "GATE: " in text and "full report" in text and "REPORT.txt" in text)
        g1 = subprocess.run(["bash", os.path.join(HERE, "presubmit.sh"), t], capture_output=True, text=True)
        gate = re.search(r"PRESUBMIT: (NOT READY|NOT CONFIRMED|clean)", g1.stdout + g1.stderr)
        ck("the verdict is presubmit.sh's verdict", bool(gate) and st["collected"]["verdict"] == gate.group(1),
           (st["collected"]["verdict"], gate.group(1) if gate else None))
        tot = re.search(r"total:\s*(\d+)", g1.stdout)
        ck("and so is the unresolved count", bool(tot) and st["collected"]["unresolved"] == int(tot.group(1)),
           (st["collected"]["unresolved"], tot.group(1) if tot else None))

        packets = sorted(os.listdir(os.path.join(out, "readers")))
        ck("reader packets are written as SEVEN chunks by default — one per parallel agent",
           len(packets) == 7 and all(p.startswith("pass_") for p in packets), packets)
        where = {g: r["pass"] for r in st["readers"] for g in r["groups"]}
        ck("coupled dimensions sit in one chunk (VU2+VU5 decoys, VU1+EV2 secret/verifier, VU3+VU4+chain discovery)",
           where["vu2"] == where["vu5"] and where["vu1"] == where["ev2"] and where["vu3"] == where["vu4"] == where["chain"], where)
        ck("no chunk holds more than three dimension groups", max(len(r["groups"]) for r in st["readers"]) <= 3)
        ck("the report tells the operator to run the chunks in parallel and where each reply goes",
           "IN PARALLEL" in rep and all(os.path.join("replies", r["pass"] + ".json") in rep for r in st["readers"]))
        covered = [g for r in st["readers"] for g in r["groups"]]
        ck("every dimension group is in exactly one pass", sorted(covered) == sorted(audit.GROUP_DIMS), sorted(set(audit.GROUP_DIMS) ^ set(covered)))
        once = True
        for p in packets:
            names = re.findall(r"(?m)^----- FILE: (.+) -----$", io.open(os.path.join(out, "readers", p), encoding="utf-8").read())
            once = once and len(names) == len(set(names))
        ck("each file is inlined once per pass", once)
        body = io.open(os.path.join(out, "readers", packets[1]), encoding="utf-8").read()
        ck("a pass carries each group's own rulebook and tells the reader what to return",
           body.count("DIMENSION GROUP:") == len(st["readers"][1]["groups"]) and "RETURN: a JSON array" in body)

        rc, text = run_cli([t, "--out", os.path.join(t, "inside")])
        ck("--out inside the task directory is refused", rc == 2 and not os.path.exists(os.path.join(t, "inside")), text[-200:])

        o2 = os.path.join(tmp, "run2")
        rc, text = run_cli([z, "--out", o2, "--single-pass"])
        ck("an archive runs end to end, and --single-pass writes one packet",
           rc == 1 and os.listdir(os.path.join(o2, "readers")) == ["pass_ALL.txt"] and os.path.isdir(os.path.join(o2, "bundle")), text[-200:])
        o3 = os.path.join(tmp, "run3")
        rc, text = run_cli([t, "--out", o3, "--split-readers"])
        ck("--split-readers writes one packet per dimension group",
           len(os.listdir(os.path.join(o3, "readers"))) == len(audit.GROUP_DIMS))
        o4 = os.path.join(tmp, "run4")
        rc, text = run_cli([t, "--out", o4, "--layout", "3"])
        ck("--layout 3 writes the three larger passes", len(os.listdir(os.path.join(o4, "readers"))) == 3)
        for name, passes in audit.LAYOUTS.items():
            flat = [g for _n, gs in passes for g in gs]
            ck("layout %s covers every dimension group exactly once" % name, sorted(flat) == sorted(audit.GROUP_DIMS),
               sorted(set(audit.GROUP_DIMS) ^ set(flat)))

        # ---- 6. reader replies -> the final table ----
        r1 = os.path.join(tmp, "reply1.json")
        _w(r1, json.dumps([
            {"group": "FORMAT", "verdicts": [{"dimension": d, "verdict": "PASS", "reason": "read"} for d in ("F1", "F2", "F3", "F4", "F5")]},
            {"dimension": "EN4", "verdicts": [{"sub_label": "[Fail - Reproducibility]", "verdict": "PASS"},
                                              {"sub_label": "[Non-Fail - Report-Judge Hygiene]", "verdict": "NON_FAIL_3",
                                               "citations": [{"file": "tests/test.sh", "line": 62, "quote": "x"}], "reason": "status unchecked"}]},
        ]))
        r2 = os.path.join(tmp, "reply2.txt")
        _w(r2, 'Here is my verdict:\n{"dimension": "VU3", "verdicts": [{"sub_label": "a", "verdict": "PASS"}, '
               '{"sub_label": "b", "verdict": "FAIL", "reason": "L2 omits the endpoint"}], "vu3_score": 2}\nthanks')
        v = audit.merge_verdicts([r1, r2])
        ck("a group reply yields one verdict per dimension", all(v[d]["verdict"] == "PASS" and v[d]["score"] == 5 for d in ("F1", "F5")))
        ck("the worst sub-verdict decides a dimension; NON_FAIL_3 scores 3",
           v["EN4"]["verdict"] == "NON_FAIL_3" and v["EN4"]["score"] == 3 and v["EN4"]["citation"] == "tests/test.sh:62")
        ck("JSON inside prose is read, and a FAIL beats a PASS", v["VU3"]["verdict"] == "FAIL" and v["VU3"]["score"] == 2)

        rc, text = run_cli(["--verdicts", out, r1, r2, "--full"])
        ck("--verdicts prints the final table and a fail-closed ship call",
           "FINAL TABLE" in text and "SHIP CALL: NOT READY" in text and rc == 1, text[-400:])
        ck("a dimension no reader scored is unread, never passed", re.search(r"(?m)^VU1\s.*unread", text) is not None)
        # parallel agents each save one reply under <OUT>/replies/: --verdicts picks them up by itself
        ck("the run creates <OUT>/replies/ for the agents", os.path.isdir(os.path.join(out, "replies")))
        shutil.copy(r1, os.path.join(out, "replies", "1_format_packaging.json"))
        shutil.copy(r2, os.path.join(out, "replies", "5_hints_discovery.json"))
        rc, text = run_cli(["--verdicts", out, "--full"])
        ck("--verdicts with no files reads every reply under <OUT>/replies/",
           "FINAL TABLE" in text and re.search(r"(?m)^VU3\s.*FAIL", text) is not None and re.search(r"(?m)^F1\s.*PASS", text) is not None,
           text[-300:])
        allpass = os.path.join(tmp, "allpass.json")
        _w(allpass, json.dumps([{"dimension": d, "verdicts": [{"sub_label": "x", "verdict": "PASS"}]} for d in audit.DIM_ORDER]))
        rc, text = run_cli(["--verdicts", out, allpass, "--full"])
        ck("readers passing everything cannot ship a bundle the self-check still fails",
           "SHIP CALL: NOT READY" in text and rc == 1, text[-300:])

        # ---- 7. what the first real seven-agent run exposed ----
        rt = rich(os.path.join(tmp, "rich"))
        ro = os.path.join(tmp, "runrich")
        rc, text = run_cli([rt, "--out", ro])
        rs = json.load(open(os.path.join(ro, "report.json")))
        pk = {r["pass"]: io.open(r["path"], encoding="utf-8").read() for r in rs["readers"]}
        of = {g: r["pass"] for r in rs["readers"] for g in r["groups"]}

        def section(g):                       # the part of a packet that belongs to one dimension group
            s = pk[of[g]].split("DIMENSION GROUP: %s\n" % g, 1)[1]
            return re.split(r"\n={20,}\n(?:DIMENSION GROUP: |FILES — )", s, 1)[0]

        def inlined(name):
            return re.findall(r"(?m)^----- FILE: (.+) -----$", pk[name])

        want = (("vu5", ('"reachability"', '"decoys"', '"major_surfaces"')), ("vu2", ('"documented_fix"', '"resource_groups"')),
                ("vu4", ('"foothold_candidates"',)), ("trial", ('"trials"',)))
        lost = [(g, k) for g, ks in want for k in ks if k not in section(g)]
        ck("every key a finder produced reaches its group's section, not a whitelisted few", not lost, lost)

        pat = audit.unresolved_pattern()
        counted, absent = 0, []
        for g in of:
            for line in io.open(os.path.join(ro, "raw", g + ".txt"), encoding="utf-8").read().splitlines():
                if "FAIL?" in line or pat.search(line):
                    counted += 1
                    if line.strip() not in section(g):
                        absent.append((g, line.strip()[:90]))
        ck("the fixture makes the vu2 finder raise a fail candidate (precondition)",
           "FAIL?" in io.open(os.path.join(ro, "raw", "vu2.txt"), encoding="utf-8").read())
        ck("every line the gate counted is in the packet of the chunk that owns it, word for word",
           counted > 0 and not absent, absent[:4])
        ck("each group's section carries the self-check verdict on its own dimensions",
           all(re.search(r"(?m)^\s+%s: self-check " % d, section(g)) for g in of for d in audit.GROUP_DIMS[g] if d in audit.DIM_ORDER),
           [(g, d) for g in of for d in audit.GROUP_DIMS[g] if d in audit.DIM_ORDER and not re.search(r"(?m)^\s+%s: self-check " % d, section(g))])

        ck("every packet opens with the bundle facts: the mode and the trial panel",
           all("BUNDLE FACTS" in b and re.search(r"(?m)^mode\s*: post-pass@k \(3 trial", b) for b in pk.values()))
        ck("the facts name the source file edited after the oracle/noop capture and call the capture STALE",
           all(re.search(r"(?m)^freshness\s*: STALE.*environment/NOTICE\.md", b) for b in pk.values()))
        ck("the fixture trips the gate's staleness row (precondition)",
           any(g["id"] == "GL-evidence-staleness" for g in rs["collected"]["blocking_guidelines"]), rs["collected"]["blocking_guidelines"])
        ck("a blocking guideline row reaches every packet", all("GL-evidence-staleness" in b for b in pk.values()))
        # whether the panel ran on THIS L0 is decided by the text in the trial prompts, never by a timestamp
        fx = "\n".join(audit.bundle_facts(rt))
        ck("the facts say the current L0 text is missing from the trial prompts when it is",
           re.search(r"(?m)^L0 text in trials\s*: MISSING from 3 of 3", fx) is not None, fx[-600:])
        l0 = io.open(os.path.join(rt, "instruction_L0.md"), encoding="utf-8").read()
        for i in range(3):
            _w(os.path.join(rt, "trajectories", "pass@k", "trials", "task__%d" % i, "agent", "trajectory.json"),
               json.dumps({"steps": [{"source": "user", "message": "Task:\n" + l0 + "\nBegin."}]}))
        fx = "\n".join(audit.bundle_facts(rt))
        ck("...and that it is in all of them once the prompts carry it",
           re.search(r"(?m)^L0 text in trials\s*: in 3 of 3", fx) is not None, fx[-600:])
        ck("a newer timestamp on instruction_L0.md is reported as a timestamp, not as an edit",
           "EDITED AFTER" not in fx)
        ck("the trajectory rulebook tells the reader what freshness is", "FRESHNESS" in section("traj"))
        ck("the trial-panel rulebooks ask whether the panel was produced from this build",
           "PANEL FRESHNESS" in section("eval") and "PANEL FRESHNESS" in section("trial"))

        with_app = [n for n in pk if "environment/gateway/app.py" in inlined(n)]
        ck("a module that an inlined file imports is inlined beside it (platform_api.py with app.py)",
           with_app and all("environment/gateway/platform_api.py" in inlined(n) for n in with_app),
           [n for n in with_app if "environment/gateway/platform_api.py" not in inlined(n)])
        with_chk = [n for n in pk if "tests/behavior/check.py" in inlined(n)]
        ck("...and a grader's helper beside the grader",
           with_chk and all("tests/behavior/gradelib.py" in inlined(n) for n in with_chk),
           [n for n in with_chk if "tests/behavior/gradelib.py" not in inlined(n)])
        ck("every chunk that judges the application gets all the author service code, the guard service too",
           all("environment/edge-guard/guard.py" in inlined(of[g]) for g in ("vu1", "ev2", "vu2", "vu5", "vu3", "vu4")),
           [g for g in ("vu1", "ev2", "vu2", "vu5", "vu3", "vu4") if "environment/edge-guard/guard.py" not in inlined(of[g])])
        ck("each file is still inlined once per packet", all(len(inlined(n)) == len(set(inlined(n))) for n in pk))

        m1 = os.path.join(tmp, "m1.json")
        _w(m1, json.dumps([
            {"dimension": "EN4", "en4_score": 3, "verdicts": [
                {"sub_label": "[Fail - Reproducibility]", "verdict": "LIVE", "reason": "boot twice"},
                {"sub_label": "[Non-Fail - Report-Judge Hygiene]", "verdict": "NON_FAIL_3", "reason": "stub judge",
                 "citations": [{"file": "tests/test.sh", "line": 62, "quote": "x"}]}]},
            {"dimension": "VU3", "vu3_score": 3, "verdicts": [
                {"sub_label": "a", "verdict": "NON_FAIL_3", "reason": "gateway comments"},
                {"sub_label": "b", "verdict": "REVIEW", "reason": "L2 has no endpoint"}]},
            {"group": "ENVIRONMENT", "env_score": 5, "verdicts": [{"dimension": "EN1", "verdict": "PASS"},
                                                                   {"dimension": "EN2", "verdict": "LIVE"}]},
            {"dimension": "SPAM", "spam_score": 2, "verdicts": [{"sub_label": "x", "verdict": "PASS"}]},
            {"group": "FORMAT", "format_score": 5, "verdicts": [
                {"dimension": "F1", "verdict": "PASS", "reason": "all present; pass@k trajectory presence is deferred pre-pass@k"},
                {"dimension": "F2", "verdict": "PASS", "reason": "the service is named main"}]},
        ]))
        v = audit.merge_verdicts([m1], mode="post")
        ck("a live item beside a score-3 finding does not hide the score: EN4 is 3 and still open",
           v["EN4"]["score"] == 3 and "NON_FAIL_3" in v["EN4"]["verdict"] and "LIVE" in v["EN4"]["verdict"], v["EN4"])
        ck("the same for a review beside a score-3 finding: VU3 is 3 and still open",
           v["VU3"]["score"] == 3 and "REVIEW" in v["VU3"]["verdict"], v["VU3"])
        ck("a dimension with only a live item has no score yet and is not a pass",
           v["EN2"]["score"] is None and v["EN2"]["verdict"] == "LIVE", v["EN2"])
        ck("a reader score below what its own verdicts say is a mismatch, never a pass at 5",
           v["SPAM"]["verdict"] != "PASS" and v["SPAM"]["score"] != 5, v["SPAM"])
        ck("post-pass@k: a verdict that defers a clause is not a pass", v["F1"]["verdict"] != "PASS", v["F1"])
        ck("...while the same reply in pre-pass@k mode stays a pass", audit.merge_verdicts([m1], mode="pre")["F1"]["verdict"] == "PASS")
        ck("a plain pass is still a pass at 5", v["F2"]["verdict"] == "PASS" and v["F2"]["score"] == 5, v["F2"])
        m2 = os.path.join(tmp, "m2.json")
        _w(m2, json.dumps([{"group": "FORMAT", "verdicts": [
            {"dimension": "F1", "verdict": "PASS", "reason": "five trials with a trajectory; the trial clause is scored here, not deferred"},
            {"dimension": "F3", "verdict": "PASS", "reason": "nothing was deferred"}]}]))
        v2 = audit.merge_verdicts([m2], mode="post")
        ck("post-pass@k: a reason that says the clause was NOT deferred is still a pass",
           v2["F1"]["verdict"] == "PASS" and v2["F3"]["verdict"] == "PASS", (v2["F1"], v2["F3"]))
        rc, text = run_cli(["--verdicts", ro, m1, "--full"])
        final = text.split("FINAL TABLE", 1)[-1]
        row = (re.search(r"(?m)^EN4\s.*$", final) or re.search("$^", "")).group(0) if re.search(r"(?m)^EN4\s.*$", final) else ""
        ck("the final table shows the score 3 on the EN4 row, with the live item still open",
           re.search(r"\s3\s", row) is not None and "LIVE" in row, row)
        ship = (re.search(r"SHIP CALL: .*", text) or [""])[0] if re.search(r"SHIP CALL: .*", text) else ""
        ck("the ship call names each score-3 dimension with its score",
           "EN4" in ship and "VU3" in ship and ship.count("score 3") >= 2, ship)

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
