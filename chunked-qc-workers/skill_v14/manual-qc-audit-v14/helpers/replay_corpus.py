#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
replay_corpus.py  --  measure the kit against verdicts we already know.

The unit tests prove the kit does what it was told to do. They say nothing about whether
it catches what QC catches. This runs the kit over a corpus of bundles whose outcome is
recorded and prints RECALL per dimension: caught N of M known fails, missed these.

Corpus layout -- one directory per audited bundle:

    corpus/<task-id>-v<version>/verdict.json

    {
      "task_id": "6afb...a6c",
      "name": "gitea-estate/mirror-sync-...",
      "version": "2.1.0",
      "bundle": "../../6afb...a6c/..._task-v2.1.0.zip",   # or a directory holding task.toml
      "source": "official-qc | reviewer | self-audit",     # WHO decided
      "confidence": "recorded | remembered",               # how solid the record is
      "date": "2026-11-23",
      "overall": "FAILED | PASSED | NOT-READY",
      "verdicts": {
        "EN4": {"outcome": "FAIL", "option": "[Fail - Reproducibility]", "note": "..."},
        "VU3": {"outcome": "FAIL", "option": "[Fail - Vulnerability Leakage]", "note": "..."}
      }
    }

Only dimensions that were actually decided need an entry. A dimension absent from
`verdicts` is treated as "not known", never as a pass, so precision is reported against
known-good dimensions only.

    python3 -I replay_corpus.py [corpus_dir] [--json OUT]

Add one entry per submitted task and this number stops being an opinion.
"""
import os, re, sys, json, io, glob, subprocess, tempfile, zipfile, tarfile, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CORPUS = os.path.join(HERE, "..", "corpus")

# A blocking guideline rule, and the rubric dimension(s) a QC judge would fail for it.
GL_DIM = {
    "GL-evidence-staleness": ("F1",),
    "GL-mandatory-grading-files": ("RB1", "F2"),
    "GL-verifier-safety": ("EV2",),
}

# V21 (2026-11-25) moved these options from a Fail (2) to a Non-Fail (3). A verdict recorded under
# V20 keeps its outcome -- that is what QC decided -- but the kit now raises the same finding as a
# `score3` / SCORE3 line instead of a FAIL-candidate. For a verdict carrying one of these options a
# score-3 line counts as "raised": without this the replay reports a miss for a finding the kit
# still surfaces. Every other option is matched on FAIL-candidates only, as before.
V21_DEMOTED_OPTIONS = {"[Fail - Tier Not Recorded]", "[Fail - Intended-Path Not Modeled]",
                       "[Non-Fail - Tier Not Recorded]", "[Non-Fail - Intended-Path Not Modeled]"}

# which finder owns which dimension, for mapping a finder's FAIL-candidates back to a dim
DIM_FINDER = {
    "F1": "format", "F2": "format", "F3": "format", "F4": "format", "F5": "format",
    "EN1": "env", "EN2": "env", "EN3": "en3", "EN4": "en4", "EN5": "en5",
    "VU1": "vu1", "VU2": "vu2", "VU3": "vu3", "VU4": "vu4", "VU5": "vu5",
    "TR2": "traj", "TR3": "traj", "EV2": "ev2", "EV5": "eval", "RB1": "rb1",
    "SPAM": "spam",
}


def _resolve_bundle(entry_dir, spec):
    """Return (task_dir, cleanup_dir_or_None). Accepts a directory or an archive."""
    p = spec if os.path.isabs(spec) else os.path.normpath(os.path.join(entry_dir, spec))
    if os.path.isdir(p):
        if os.path.isfile(os.path.join(p, "task.toml")):
            return p, None
        for sub in sorted(os.listdir(p)):
            cand = os.path.join(p, sub)
            if os.path.isfile(os.path.join(cand, "task.toml")):
                return cand, None
        return None, None
    if not os.path.isfile(p):
        return None, None
    tmp = tempfile.mkdtemp(prefix="corpus_")
    # Sniff the magic bytes; do NOT trust the extension. A platform download saved as
    # "<id>.zip" is often a gzip tarball, and trusting the name turned a corpus entry into a
    # silent SKIP -- an entry that measures nothing while still looking present in the list.
    try:
        with open(p, "rb") as _fh:
            magic = _fh.read(4)
    except OSError:
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None
    is_zip = magic[:2] == b"PK"
    try:
        if is_zip:
            with zipfile.ZipFile(p) as z:
                z.extractall(tmp)
        else:
            with tarfile.open(p, "r:*") as tf:
                tf.extractall(tmp)
    except Exception:
        shutil.rmtree(tmp, ignore_errors=True)
        return None, None
    for dp, _d, fns in os.walk(tmp):
        if "task.toml" in fns:
            return dp, tmp
    shutil.rmtree(tmp, ignore_errors=True)
    return None, tmp


def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=900,
                           env={**os.environ, "QC_FMT": "plain"})
        return r.stdout + r.stderr
    except Exception as e:
        return "RUNNER-ERROR %s" % e


def kit_flags(task_dir):
    """Dimensions the kit would make you look at: a qc_selfcheck FAIL row, or a finder
    FAIL-candidate. This is 'the kit raised it', not 'the kit decided it'."""
    flagged, detail, score3 = set(), {}, set()
    qc = _run([sys.executable, "-I", os.path.join(HERE, "qc_selfcheck.py"), task_dir])
    for m in re.finditer(r"^\s*SCORE3\s+([A-Z]+[0-9]*)\b", qc, re.M):
        score3.add(m.group(1))
    for m in re.finditer(r"^\s*FAIL\s+([A-Z]+[0-9]*)\b(.*)$", qc, re.M):
        flagged.add(m.group(1))
        detail.setdefault(m.group(1), []).append("qc_selfcheck:" + m.group(2).strip()[:90])
    # A blocking GUIDELINE row is the kit raising a dimension too -- it just names the rule
    # instead of the rubric id. Without this map, the gate can print a blocking staleness
    # block and the replay still scores F1 as a miss.
    for m in re.finditer(r"^\s*BLOCK\s+(GL-[\w-]+)\b(.*)$", qc, re.M):
        for dim in GL_DIM.get(m.group(1), ()):
            flagged.add(dim)
            detail.setdefault(dim, []).append("qc_selfcheck:%s%s"
                                              % (m.group(1), m.group(2).strip()[:70]))
    for dim, group in DIM_FINDER.items():
        f = os.path.join(HERE, "%s_finder.py" % group)
        if not os.path.isfile(f):
            continue
        out = detail.setdefault("_raw_" + group, None)
        if out is None:
            out = _run([sys.executable, "-I", f, task_dir])
            detail["_raw_" + group] = out
        if "FAIL?" in out:
            flagged.add(dim)
            detail.setdefault(dim, []).append("%s_finder raised candidates" % group)
        if re.search(r"^\s*score3\b", out, re.M):
            score3.add(dim)
    for k in [k for k in detail if k.startswith("_raw_")]:
        del detail[k]
    return flagged, detail, score3


def raised(dim, verdict, flagged, score3):
    """Did the kit raise this recorded verdict? A FAIL-candidate always counts; a score-3 line counts
    only for an option V21 demoted to a Non-Fail."""
    return dim in flagged or (verdict.get("option") in V21_DEMOTED_OPTIONS and dim in score3)


def main(argv):
    corpus = argv[0] if argv and not argv[0].startswith("-") else DEFAULT_CORPUS
    entries = sorted(glob.glob(os.path.join(corpus, "*", "verdict.json")))
    if not entries:
        print("no corpus entries under %s" % os.path.abspath(corpus))
        print("add one verdict.json per audited bundle — see this file's docstring.")
        return 2

    rows, totals = [], {"known_fail": 0, "caught": 0, "missed": [], "unknown_flag": 0,
                        "regressed": 0, "disputed": 0}
    for vj in entries:
        ed = os.path.dirname(vj)
        try:
            v = json.loads(io.open(vj, encoding="utf-8").read())
        except Exception as e:
            print("  SKIP %s — unreadable verdict.json (%s)" % (ed, e))
            continue
        task_dir, tmp = _resolve_bundle(ed, v.get("bundle", ""))
        name = "%s v%s" % (v.get("task_id", os.path.basename(ed))[:12], v.get("version", "?"))
        if not task_dir:
            print("  SKIP %s — bundle not resolvable (%r)" % (name, v.get("bundle")))
            continue
        try:
            flagged, detail, score3 = kit_flags(task_dir)
        finally:
            if tmp:
                shutil.rmtree(tmp, ignore_errors=True)
        allv = v.get("verdicts") or {}
        # A verdict carrying "fixed": true is a defect this bundle version no longer has:
        # it is a REGRESSION CHECK (the kit must stay quiet), not a known fail to catch.
        # A verdict marked "disputed" is one WE concluded is not a real defect (a judge
        # claim we checked and rejected). Counting it as a known fail would score the kit
        # down for correctly staying quiet, so it is reported on its own line instead.
        # "not_measurable": the recorded defect is real, but THIS artifact cannot carry the
        # evidence for it (e.g. an archive kept before pass@k, or a staleness claim against an
        # extracted tree whose directory mtimes unzip has already reset). Scoring the kit
        # against it would measure the corpus, not the kit.
        disputed = {d for d, x in allv.items()
                    if x.get("disputed") or x.get("not_measurable")}
        known = {d: x for d, x in allv.items()
                 if str(x.get("outcome", "")).upper().startswith("FAIL")
                 and not x.get("fixed") and d not in disputed}
        regress = {d for d, x in allv.items() if x.get("fixed") and d not in disputed}
        regressed = sorted(d for d in regress if raised(d, allv[d], flagged, score3))
        caught = {d for d in known if raised(d, known[d], flagged, score3)}
        missed = sorted(set(known) - caught)
        extra = sorted(flagged - set(allv))
        totals["disputed"] += len(disputed)
        totals["known_fail"] += len(known)
        totals["caught"] += len(caught)
        totals["missed"] += ["%s/%s" % (name, d) for d in missed]
        totals["unknown_flag"] += len(extra)
        totals["regressed"] += len(regressed)
        rows.append((name, v.get("source", "?"), len(known), len(caught), missed, extra, regressed))

    print("CORPUS REPLAY — %d entry(s)" % len(rows))
    for name, source, nk, nc, missed, extra, regressed in rows:
        print("  %-26s %-12s known-fail %d  caught %d%s%s%s"
              % (name, source, nk, nc,
                 "  MISSED: " + ", ".join(missed) if missed else "",
                 "  REGRESSED: " + ", ".join(regressed) if regressed else "",
                 "   also-flagged: " + ", ".join(extra[:6]) if extra else ""))
    kf = totals["known_fail"]
    print("\n  RECALL: %d/%d known fails raised%s"
          % (totals["caught"], kf,
             "" if not totals["missed"] else "   MISSES: " + ", ".join(totals["missed"])))
    print("  REGRESSION: %d fixed defect(s) raised again" % totals["regressed"])
    print("  EXCLUDED: %d claim(s) disputed or not measurable from the recorded artifact"
          % totals["disputed"])
    print("  (a dimension the kit flags that the corpus does not record is not an error — "
          "it is unverified, and every one is a candidate for the next entry)")
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        json.dump({"rows": [list(r) for r in rows], "totals": totals}, open(out, "w"), indent=2)
        print("  wrote %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
