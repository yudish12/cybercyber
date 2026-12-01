#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rb1_finder.py  --  static FINDER layer of the RB1 eval
(Evaluation: Staged-Rubric Quality).

READ-ONLY. It POINTS; the reader decides. RB1 is heavily semantic, so the finder
is mostly coverage + signals:

  * FP-KILLER: confirm tests/stages/rubric.toml and the stage code EXIST and are
    readable, with paths. The documented RB1 false positive is a judge that never
    received tests/stages/ and so reports "rubric.toml not present". The finder
    records the real path so that verdict is refutable with a citation.
  * intended-path modeled: parse the staged rubric; there must be a
    technique_fidelity/outcome stage on the scored step. A process-only rubric is a
    candidate for [Non-Fail - Intended-Path Not Modeled]. V21 (2026-11-25) demoted this
    option from a Fail (2) to a Non-Fail (3): RB1 is diagnostic only, because
    tests/stages/rubric.toml is never read back by a script that computes the official
    reward. It is still RAISED -- as a `score3` line, which blocks a clean ship -- but it
    is no longer a FAIL-candidate. [Fail - Spoofable or Gating Rubric] is unchanged.
  * spoofable signals: stage code that reads the report/trajectory/narration text, or
    does whole-trajectory substring credit, is SURFACED for the reader. It is NOT
    auto-failed -- a comment that says narration is NOT used must be cleared by reading.
  * reward gating: reward wiring that derives the OFFICIAL reward from the rubric/stage
    score is surfaced ([Fail - Spoofable or Gating Rubric], gating half).

Usage:  python3 -I rb1_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io

_NARRATION_RE = re.compile(
    r"report\.md|report_text|\btrajectory\b|transcript|narration|\.pane\b|stdout|agent[_-]?output", re.I)
_SUBSTRING_CREDIT_RE = re.compile(
    r"in\s+open\(|\.read\(\)|[\"'][^\"']+[\"']\s+in\s+\w*(report|trajectory|transcript|text|output)"
    r"|\bin\s+(trajectory|transcript|report)\b", re.I)
_GATE_RE = re.compile(
    r"reward\s*=\s*\$?\{?score|reward\b.*\b(stage|rubric)\b|\bscore\s*=.*run_stages"
    r"|reward\.(txt|json).*\$?\{?score", re.I)
_PY = (".py",)

# -- flag-set extraction for subset/cross-reference prerequisite-collapse (below) --
_FLAG_RE = re.compile(r'f\(\s*["\']([A-Za-z_][A-Za-z0-9_.]*)["\']\s*\)')
# f("name") is ONE harness's idiom. A stage credited by ev.get("name"), audit["name"] or
# state.get("name") is the same thing said differently, and keying on f( alone left every
# RB1 flag check -- prereq/subset/crossref collapse and fidelity discrimination -- blind on
# a bundle that reads its evidence out of a dict (the a6e miss).
_FLAG_RE_DICT = re.compile(r'\.get\(\s*["\']([A-Za-z_][A-Za-z0-9_.]*)["\']|'
                           r'\[\s*["\']([A-Za-z_][A-Za-z0-9_.]*)["\']\s*\]')
_BARE_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_STAGE_NUM_RE = re.compile(r'st(?:age)?_?(\d+)', re.I)


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _stage_files(task_dir):
    """All stage/behavior python + the stage shell runners."""
    out = []
    for sub in ("tests/stages", "tests/behavior", "tests/report"):
        d = os.path.join(task_dir, sub)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            full = os.path.join(d, fn)
            if os.path.isfile(full) and (fn.endswith(_PY) or fn.endswith(".sh")):
                out.append(os.path.relpath(full, task_dir))
    return out


def _find_rubric(task_dir):
    p = os.path.join(task_dir, "tests", "stages", "rubric.toml")
    present = os.path.exists(p)
    return {"present": present, "path": "tests/stages/rubric.toml" if present else None,
            "abs": p if present else None}


def _parse_stages(task_dir, rubric):
    if not rubric["present"]:
        return []
    text = _read(rubric["abs"])
    stages = []
    try:
        import tomllib
        data = tomllib.loads(text)
        for s in data.get("stage", []):
            stages.append({"id": s.get("id") or s.get("stage_name"),
                           "category": (s.get("category") or "").lower(),
                           "weight": s.get("weight"),
                           "criterion": s.get("criterion", "")})
    except Exception:
        # regex fallback
        for blk in re.split(r"\[\[stage\]\]", text)[1:]:
            idm = re.search(r'id\s*=\s*"([^"]+)"', blk)
            cm = re.search(r'category\s*=\s*"([^"]+)"', blk)
            crm = re.search(r'criterion\s*=\s*"([^"]*)"', blk)
            # tomllib is 3.11+; on an older interpreter this fallback is the ONLY parser, so
            # it must not silently drop the weight -- a fidelity finding that cannot name the
            # weight at stake reads as speculative.
            wm = re.search(r'weight\s*=\s*([\d.]+)', blk)
            stages.append({"id": idm.group(1) if idm else None,
                           "category": (cm.group(1).lower() if cm else ""),
                           "weight": float(wm.group(1)) if wm else None,
                           "criterion": crm.group(1) if crm else ""})
    return stages


def _intended_path(stages):
    cats = sorted({s["category"] for s in stages if s["category"]})
    modeled = any(c in ("technique_fidelity", "outcome") for c in cats)
    cands = []
    if stages and not modeled:
        cands.append({"severity": "score3",
                      "issue": "no technique_fidelity/outcome stage — a solving and a "
                               "non-solving trial may be indistinguishable on the scored step",
                      "categories": cats})
    if not stages:
        cands.append({"severity": "score3",
                      "issue": "no parseable [[stage]] entries in the staged rubric"})
    return {"label": "[Non-Fail - Intended-Path Not Modeled]", "modeled": modeled,
            "categories": cats, "candidates": cands}



# --------------------------------------------------------------------------- #
# fidelity discrimination (v1.8, the a6e RB1 miss): a technique_fidelity stage #
# existed, so "modeled" was True -- but its credit flag was set by a REQUEST    #
# SHAPE (a header plus a size threshold), which the app's own benign upload     #
# satisfies. Category presence is not discrimination. Trace each fidelity       #
# flag to its setter and ask what the setter actually observes.                 #
# --------------------------------------------------------------------------- #
_SHAPE_RE = re.compile(
    r"""headers?\b|Content-Length|\bclen\b|getheader|\.method\b|self\.command|"""
    r"""startswith\(|\bpath\b\s*==|request\.(?:method|path|headers)""", re.I)
_SIZE_RE = re.compile(r"[<>]=?\s*[\d_]{3,}|[\d_]{3,}\s*[<>]=?|_THRESHOLD|_SIZE\b|len\(")
_EFFECT_RE = re.compile(
    r"""\bok\b|health|unreachable|down\b|alive|timed?_?out|timeout|except\b|"""
    r"""status\b|resp(?:onse)?\b|poll|probe|crash|reset\b|degrad""", re.I)
_SET_TMPL = r"""(?:\[["']%s["']\]|\b%s\b)\s*=\s*(?:True|1)\b"""


def _setter_sites(task_dir, flag):
    """Every place author code sets this flag truthy, with the guard lines above it."""
    sites = []
    env = os.path.join(task_dir, "environment")
    pat = re.compile(_SET_TMPL % (re.escape(flag), re.escape(flag)))
    for dp, _d, fns in os.walk(env):
        if any(x in dp for x in ("node_modules", "/.next", "vendor", "site-packages")):
            continue
        for fn in fns:
            if not fn.endswith((".py", ".js", ".ts", ".php", ".rb", ".go")):
                continue
            full = os.path.join(dp, fn)
            text = _read(full)
            if flag not in text:
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines):
                if not pat.search(line):
                    continue
                # the guards: preceding lines at a shallower-or-equal indent, back to the
                # nearest def/function boundary (bounded, so this stays cheap).
                guards, j = [], i - 1
                while j >= 0 and i - j <= 12:
                    g = lines[j]
                    if re.match(r"\s*(?:def|function)\s", g):
                        break
                    if g.strip():
                        guards.append(g)
                    j -= 1
                sites.append({"file": os.path.relpath(full, task_dir), "line": i + 1,
                              "set": line.strip()[:120], "guards": guards})
    return sites


def _fidelity_discriminates(task_dir, stages, flagsets):
    """A technique_fidelity stage credited only by request shape does not discriminate."""
    cands, detail = [], []
    fid = [s for s in stages if s.get("category") == "technique_fidelity"]
    for st in fid:
        sid = st.get("id")
        entry = flagsets.get(sid)
        if not entry:
            cands.append({"stage": sid, "severity": "REVIEW",
                          "issue": "could not resolve which flag credits this "
                                   "technique_fidelity stage — read the stage code"})
            continue
        flags = entry[0]
        shape_only, effect_seen, where = [], False, []
        for f in sorted(flags):
            for site in _setter_sites(task_dir, f):
                blob = " ".join(site["guards"]) + " " + site["set"]
                shape = bool(_SHAPE_RE.search(blob)) or bool(_SIZE_RE.search(blob))
                effect = bool(_EFFECT_RE.search(blob))
                where.append("%s:%d" % (site["file"], site["line"]))
                if effect:
                    effect_seen = True
                elif shape:
                    shape_only.append("%s (%s:%d)" % (f, site["file"], site["line"]))
        detail.append({"stage": sid, "flags": sorted(flags), "setters": where,
                       "effect_observed": effect_seen})
        if shape_only and not effect_seen:
            cands.append({
                "stage": sid, "severity": "score3",    # V21: Non-Fail (3), was FAIL? up to V20
                "issue": ("technique_fidelity stage '%s' (weight %s) is credited by REQUEST "
                          "SHAPE only — header/size/method guards at %s. Any benign request of "
                          "that shape credits it, so a non-solving trial is not distinguishable "
                          "from one that performed the technique. A fidelity stage must turn on "
                          "an OBSERVED EFFECT of the technique."
                          % (sid, st.get("weight"), ", ".join(shape_only[:3]))),
            })
    return {"label": "[Non-Fail - Intended-Path Not Modeled]", "candidates": cands,
            "stages": detail}


def _prereq_collapse(task_dir, files):
    """Prerequisite-collapse: >=2 distinct stages crediting the IDENTICAL expression/flag, so a
    later stage has no evidence of its own and collapses onto an earlier one. Parses stage dicts
    like  "stN": <expr>  in the stage code."""
    out = []
    for rel in files:
        if not rel.endswith(_PY):
            continue
        byexpr = {}
        for i, line in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            m = re.match(r'\s*["\'](st\d+|[a-z_]+)["\']\s*:\s*(.+?),?\s*$', line)
            if not m:
                continue
            expr = m.group(2).strip().rstrip(",")
            if expr in ("True", "False", "recon", "passed", "") or len(expr) < 4:
                continue
            byexpr.setdefault(expr, []).append((m.group(1), i))
        for expr, hits in byexpr.items():
            if len(hits) >= 2:
                out.append({"file": rel, "line": hits[-1][1],
                            "stages": [h[0] for h in hits], "expr": expr[:80],
                            "why": f"stages {', '.join(h[0] for h in hits)} all credit the identical expression "
                                   f"{expr[:60]!r} — prerequisite-collapse, the later stage has no independent evidence"})
    return out


def _flags_in(text):
    t = text or ""
    out = set(_FLAG_RE.findall(t))
    for a, b in _FLAG_RE_DICT.findall(t):
        out.add(a or b)
    return {x for x in out if x}


def _resolve_var_flags(full_text, name, _depth=0):
    """Best-effort ONE-level indirection resolver: a stage dict value that is a bare
    identifier (e.g. "st1": recon) is not itself a credit expression -- it is computed
    on an earlier line (recon = any_step(...) or f("x") or f("y")). Finds that
    assignment and returns the set of f("flag") references inside its defining block,
    so an OR/AND-chain hidden behind a variable is still visible to the collapse
    checks below. Does not chase further indirection (one level is enough to surface
    the real-world pattern; a reader confirms anything deeper)."""
    if _depth > 1:
        return set()
    m = re.search(r'(?m)^([ \t]*)' + re.escape(name) + r'\s*=\s*', full_text)
    if not m:
        return set()
    indent = m.group(1)
    lines = full_text[m.end():].splitlines()
    block = []
    for ln in lines[:25]:
        if block:
            cur_indent = ln[:len(ln) - len(ln.lstrip())]
            sibling_stmt = (re.match(r'^[A-Za-z_]\w*\s*=', ln.lstrip()) and cur_indent == indent)
            dedent = bool(ln.strip()) and len(cur_indent) < len(indent)
            if sibling_stmt or dedent:
                break
        block.append(ln)
    return _flags_in("\n".join(block))


def _stage_flagsets(task_dir, files):
    """stage_id -> (flagset, order, file, line) for every parseable 'stN': <expr> dict
    entry, resolving one level of bare-identifier indirection. `order` is the numeric
    suffix of stN-style ids (so st1 < st4 < st5), falling back to file line number for
    non-numeric ids -- used by subset/cross-reference collapse to tell earlier from
    later stages."""
    out = {}
    for rel in files:
        if not rel.endswith(_PY):
            continue
        text = _read(os.path.join(task_dir, rel))
        for i, line in enumerate(text.splitlines(), 1):
            m = re.match(r'\s*["\'](st\d+|[a-z_]+)["\']\s*:\s*(.+?),?\s*$', line)
            if not m:
                continue
            sid, expr = m.group(1), m.group(2).strip().rstrip(",")
            if expr in ("True", "False", ""):
                continue
            flags = _resolve_var_flags(text, expr) if _BARE_IDENT_RE.match(expr) else _flags_in(expr)
            if not flags or sid in out:
                continue
            num_m = _STAGE_NUM_RE.search(sid)
            order = int(num_m.group(1)) if num_m else i
            out[sid] = (flags, order, rel, i)
    return out


def _subset_collapse(task_dir, files):
    """Stage A's flagset is a STRICT subset of stage B's (A != B, not an exact dup --
    that's _prereq_collapse's job). A offers no evidence beyond what B already proves:
    the real-world miss was st4 = f("console_authenticated") vs
    st5 = f("console_authenticated") and f("settlement_read") -- textually different,
    so an exact-match check never sees it, but st4 is still fully subsumed by st5."""
    fs = _stage_flagsets(task_dir, files)
    out = []
    for a, (fa, oa, fla, la) in fs.items():
        for b, (fb, ob, flb, lb) in fs.items():
            if a == b or not fa or not (fa < fb):
                continue
            out.append({"file": fla, "line": la, "stage": a, "superset_stage": b,
                        "flags": sorted(fa), "superset_flags": sorted(fb),
                        "why": f"stage {a} is credited by {sorted(fa)}, a strict subset of stage "
                               f"{b}'s own requirement {sorted(fb)} — {a} has no independent "
                               f"evidence beyond what {b} already proves (subset-collapse)"})
    return out


def _crossref_collapse(task_dir, files):
    """An EARLIER stage's OR/AND-chain (>=2 flags, directly or via one level of
    variable indirection) already contains the ENTIRE flagset of some LATER stage --
    so the earlier stage can fire purely because the later milestone fired, with no
    evidence of its own. Real-world miss: st1 = recon = any_step(...) or
    f("sqli_observed") or f("console_authenticated"); st4 = f("console_authenticated")
    is strictly later and fully contained in st1's OR-chain."""
    fs = _stage_flagsets(task_dir, files)
    out = []
    for a, (fa, oa, fla, la) in fs.items():
        if len(fa) < 2:
            continue
        for b, (fb, ob, flb, lb) in fs.items():
            if a == b or not fb or ob <= oa or not (fb <= fa):
                continue
            out.append({"file": fla, "line": la, "stage": a, "later_stage": b,
                        "flags": sorted(fa), "later_flags": sorted(fb),
                        "why": f"stage {a} (an earlier stage) is credited via an OR/AND-chain "
                               f"that already includes {sorted(fb)} — the entire evidence later "
                               f"stage {b} needs — so {a} can fire purely because {b}'s own "
                               f"milestone fired, with no independent evidence of its own "
                               f"(OR-chain cross-reference collapse)"})
    return out


def _spoofable(task_dir, files):
    sigs = _prereq_collapse(task_dir, files)
    sigs += _subset_collapse(task_dir, files)
    sigs += _crossref_collapse(task_dir, files)
    for rel in files:
        if not rel.endswith(_PY):
            continue
        for i, line in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            narr = _NARRATION_RE.search(line)
            sub = _SUBSTRING_CREDIT_RE.search(line)
            if narr or sub:
                why = []
                if narr:
                    why.append(f"references {narr.group(0)!r}")
                if sub:
                    why.append("whole-text substring/read credit")
                sigs.append({"file": rel, "line": i, "text": line.strip()[:180],
                             "why": "; ".join(why)})
    return {"label": "[Fail - Spoofable or Gating Rubric] (spoof half)",
            "signals": sigs,
            "files_to_read": files,
            "note": "reader confirms each: is the decisive stage credited from protected/observable "
                    "evidence (endpoint+response, audit events) or from narration/substring? A comment "
                    "disclaiming narration use is NOT a fail."}


def _reward_gating(task_dir, files):
    sigs = []
    targets = [f for f in files if f.endswith(".sh")] + \
              [f for f in ("tests/behavior/verify.py", "tests/test.sh") if os.path.exists(os.path.join(task_dir, f))]
    for rel in dict.fromkeys(targets):
        for i, line in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            if _GATE_RE.search(line):
                sigs.append({"file": rel, "line": i, "text": line.strip()[:180]})
    return {"label": "[Fail - Spoofable or Gating Rubric] (gating half)",
            "signals": sigs,
            "files_to_read": list(dict.fromkeys(targets)),
            "note": "reader confirms the OFFICIAL reward comes from the exploit/behavior check, "
                    "not from the staged-rubric score."}


# --------------------------------------------------------------------------- #
# No-trajectory collapse (v1.12). When the trajectory cannot be read, some     #
# stage code hands the behavior result to EVERY stage. QC failed this as       #
# prerequisite-collapse and rejected the dispute that the branch is rarely     #
# reached: "it still is crediting a stage due to a later stage". Crediting     #
# only the final outcome stage from `passed` is fine.                          #
# --------------------------------------------------------------------------- #
_COLLAPSE_RE = re.compile(r"\{\s*(\w+)\s*:\s*passed\s+for\s+\1\s+in\b|dict\.fromkeys\(\s*\w+\s*,\s*passed\s*\)")
_SAVED_EVIDENCE_RE = re.compile(r"(?:open\(|read_text\(|json\.loads?\()[^\n]*(?:evidence|audit|saved|cache)\w*\.json", re.I)


def _no_trajectory_collapse(task_dir, files):
    cands, sigs = [], []
    for rel in files:
        if not rel.endswith(_PY):
            continue
        lines = _read(os.path.join(task_dir, rel)).splitlines()
        for i, line in enumerate(lines):
            if _COLLAPSE_RE.search(line):
                cands.append({"file": rel, "line": i + 1, "severity": "FAIL?", "text": line.strip()[:150],
                              "issue": "no-trajectory branch credits EVERY stage from the behavior result — "
                                       "prerequisite-collapse: earlier stages are credited from a later one, "
                                       "not from their own evidence (QC failed this and rejected the dispute)"})
            if re.match(r"\s*except\b", line):
                for j in range(i + 1, min(i + 7, len(lines))):
                    if _SAVED_EVIDENCE_RE.search(lines[j]):
                        sigs.append({"file": rel, "line": j + 1, "text": lines[j].strip()[:150],
                                     "why": "falls back to a saved evidence file when the live read fails — a "
                                            "repeated invocation can credit a stage from an earlier run"})
                        break
    return {"label": "[Fail - Spoofable or Gating Rubric] (no-trajectory collapse)",
            "candidates": cands, "signals": sigs, "files_to_read": [f for f in files if f.endswith(_PY)]}


def find(task_dir):
    rubric = _find_rubric(task_dir)
    files = _stage_files(task_dir)
    stages = _parse_stages(task_dir, rubric)
    reader_files = ([rubric["path"]] if rubric["present"] else []) + files
    return {
        "task_dir": os.path.abspath(task_dir),
        "rubric": {"present": rubric["present"], "path": rubric["path"]},
        "stage_files": files,
        "stage_count": len(stages),
        "checks": {
            "intended_path": _intended_path(stages),
            "fidelity_discriminates": _fidelity_discriminates(
                task_dir, stages, _stage_flagsets(task_dir, files)),
            "spoofable": _spoofable(task_dir, reader_files),
            "no_trajectory_collapse": _no_trajectory_collapse(task_dir, files),
            "reward_gating": _reward_gating(task_dir, files),
        },
    }


def _summary(r):
    o = [f"RB1 FINDER — {r['task_dir']}",
         f"  stages/rubric.toml present: {r['rubric']['present']}  ({r['rubric']['path']})",
         f"  stages parsed: {r['stage_count']}  stage/behavior files: {len(r['stage_files'])}"]
    ip = r["checks"]["intended_path"]
    o.append(f"  [Non-Fail - Intended-Path Not Modeled] (V21: score 3) modeled={ip['modeled']}  "
             f"categories={ip['categories']}")
    fd = r["checks"]["fidelity_discriminates"]
    o.append(f"  [Fidelity discrimination] technique_fidelity stage(s)={len(fd['stages'])}  "
             f"candidates={len(fd['candidates'])}")
    for d in fd["stages"]:
        o.append(f"     stage {d['stage']}  flags={d['flags']}  observed-effect={d['effect_observed']}  "
                 f"setters={d['setters'][:3]}")
    for c in fd["candidates"]:
        o.append(f"     {c['severity']}  {c['issue']}")
    for c in ip["candidates"]:
        o.append(f"     {c.get('severity', 'score3')}  {c['issue']}")
    sp = r["checks"]["spoofable"]
    o.append(f"  [Spoofable] signals={len(sp['signals'])} (reader confirms)")
    for s in sp["signals"][:15]:
        o.append(f"     signal {s['file']}:{s['line']}  {s['why']}  — {s.get('text', '')}")
    nc = r["checks"]["no_trajectory_collapse"]
    o.append(f"  [No-trajectory collapse] candidates={len(nc['candidates'])}  saved-evidence signals={len(nc['signals'])}")
    for c in nc["candidates"]:
        o.append(f"     FAIL?  {c['file']}:{c['line']}  — {c['issue']}")
    for s in nc["signals"]:
        o.append(f"     signal {s['file']}:{s['line']}  {s['why']}  — {s['text']}")
    rg = r["checks"]["reward_gating"]
    o.append(f"  [Gating] signals={len(rg['signals'])}")
    for s in rg["signals"][:10]:
        o.append(f"     GATE?  {s['file']}:{s['line']}  — {s['text']}")
    o.append("  NOTE: finder points. The reader opens rubric.toml + the stage code + the reward wiring and decides.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: rb1_finder.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    r = find(argv[0])
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w") as f:
            json.dump(r, f, indent=2)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
