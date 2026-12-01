#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en4_finder.py  --  static FINDER layer of the EN4 eval
(Environment: Operational & Reproducibility -- the #1 recurring fail).

*** V19 NOTE: Provenance/Licensing moved to en5_finder.py ***
V11/V14 folded "[Fail - Provenance / Licensing]" into EN4. The official V19
rubric splits it out into its own numbered dimension, {EN5} -- see en5_finder.py
(and its module docstring for a naming-collision warning: V19's official EN5 is
NOT cqc's/custom_finder.py's own "EN5 = Leftover Harness/Seeder Endpoint
Exposure"). This file keeps the image/wheel/NOTICE collection helpers
(collect_images, collect_wheels, find_notice, _row_license, the wheel/license
matchers) as SHARED infra that en5_finder.py imports -- do not remove them even
though en4's own `find()` no longer calls `_provenance`.

READ-ONLY. It POINTS; it does not render the EN4 verdict. Coverage + recall:
enumerate every base image, flag mutable (unpinned) tags, and surface
reproducibility signals for the reader / a boot.

Bias to flag (false fails > missed fails): an unpinned tag is a FAIL-candidate;
runtime-only reproducibility is a LIVE item; nothing is dropped. The reader
opens the Dockerfiles and renders the certain verdict.

EN4 labels covered (V21 rubric):
  [Fail - Unbounded or Unpinned]      -> unpinned_images
  [Fail - Reproducibility]            -> reproducibility (static signals; rest LIVE)
  [Non-Fail - Report-Judge Hygiene]   -> report_judge_hygiene (score 3)

V21 CHANGE (2026-11-25): the report-judge clause left [Fail - Reproducibility]. A report
judge that needs the public internet, or that does not fail-close to 0, is now
[Non-Fail - Report-Judge Hygiene] = 3 -- advisory, because tests/report/* output is
written to a separate file no other script reads back, so it cannot affect the gating
reward. It is still raised (a `score3` line blocks a clean ship); it is never a
FAIL-candidate. Replay, runtime internet, flaky boots, wait-budget drift and restart
desync are still [Fail - Reproducibility].

Usage:  python3 -I en4_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io, zipfile

_LIC = (r"(MIT|BSD-\d-Clause|BSD|Apache-2\.0|Apache|GPL-\d(\.\d)?(-or-later|-only)?|"
        r"LGPL[\w.\-]*|MPL-2\.0|MPL|PSF-2\.0|PSF|Python-2\.0|CNRI[\w.\-]*|ISC|"
        r"Unlicense|CC0[\w.\-]*|Zlib|HPND|0BSD)")
_LIC_RE = re.compile(_LIC)
_INTERNET_RE = re.compile(
    r"(curl\s|wget\s|apt-get\s+(?:update|install)|apk\s+add|pip\s+install(?!.*--no-index)"
    r"|https?://(?!localhost|127\.0\.0\.1|gateway|main|internal|host\.docker))",
    re.I)


def _read(path):
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# images                                                                       #
# --------------------------------------------------------------------------- #
def collect_images(task_dir):
    env = os.path.join(task_dir, "environment")
    imgs = []
    # FROM in every Dockerfile
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if fn == "Dockerfile" or fn.startswith("Dockerfile"):
                full = os.path.join(dp, fn)
                for i, line in enumerate(_read(full).splitlines(), 1):
                    m = re.match(r"\s*FROM\s+(\S+)", line, re.I)
                    if m:
                        imgs.append(_img_rec(m.group(1), os.path.relpath(full, task_dir), i))
    # image: in compose
    for name in ("docker-compose.yaml", "docker-compose.yml"):
        full = os.path.join(env, name)
        for i, line in enumerate(_read(full).splitlines(), 1):
            m = re.match(r"\s*image:\s*(\S+)", line)
            if m:
                imgs.append(_img_rec(m.group(1).strip('"\''), os.path.join("environment", name), i))
    # de-dup by ref
    seen, out = set(), []
    for r in imgs:
        if r["ref"] not in seen:
            seen.add(r["ref"]); out.append(r)
    return out


def _img_rec(ref, src, line):
    pinned = "@sha256:" in ref
    base = ref.split("@", 1)[0]
    repo = base.rsplit(":", 1)[0]
    repo_short = repo.rsplit("/", 1)[-1]
    return {"ref": ref, "base": base, "repo": repo, "repo_short": repo_short,
            "pinned": pinned, "source": src, "line": line}


# --------------------------------------------------------------------------- #
# NOTICE                                                                        #
# --------------------------------------------------------------------------- #
def find_notice(task_dir):
    p = os.path.join(task_dir, "environment", "NOTICE.md")
    if os.path.exists(p):
        return {"present": True, "path": "environment/NOTICE.md",
                "text": _read(p), "abs": p}
    return {"present": False, "path": "environment/NOTICE.md", "text": "", "abs": p}


_LICENSES_PARA_RE = re.compile(r'(?mi)^\s*licen[cs]es?\s*:')


def _row_license(notice_text, key, window=0):
    """Find the NOTICE line mentioning `key`; return the license token on it, within
    `window` lines below it (two-line list formats where the license is on the next
    line), OR in a shared trailing "Licenses:" summary paragraph that names `key` even
    across a blank line (the recurring real-world format: N components bulleted, then
    one combined "Licenses: X ...; Y ...; Z ..." paragraph below -- a fixed small
    window never bridges that gap, which is why this was a long-standing false
    positive every "N images, one shared Licenses: line" bundle tripped)."""
    lines = notice_text.splitlines()
    mentioned = False
    for i, line in enumerate(lines):
        if key and key in line:
            mentioned = True
            for j in range(i, min(i + 1 + window, len(lines))):
                m = _LIC_RE.search(lines[j])
                if m:
                    return m.group(0)
    if mentioned and key:
        # fall back to a shared "Licenses:" summary paragraph anywhere in the doc that
        # also names this component (by its short/repo-style key).
        for i, line in enumerate(lines):
            if _LICENSES_PARA_RE.match(line):
                para = [line]
                for j in range(i + 1, len(lines)):
                    if not lines[j].strip():
                        break
                    para.append(lines[j])
                para_text = " ".join(para)
                if key.lower() in para_text.lower():
                    m = _LIC_RE.search(para_text)
                    if m:
                        return m.group(0)
    # a key can appear more than once (prose + a list row); only fail if NO occurrence
    # has a license within its window or the shared summary paragraph.
    return "" if mentioned else None


# --------------------------------------------------------------------------- #
# wheels                                                                        #
# --------------------------------------------------------------------------- #
def collect_wheels(task_dir):
    env = os.path.join(task_dir, "environment")
    out = []
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if fn.endswith(".whl"):
                full = os.path.join(dp, fn)
                out.append({"file": fn, "rel": os.path.relpath(full, task_dir),
                            "metadata_license": _wheel_license(full)})
    return out


def _wheel_license(whl_path):
    try:
        with zipfile.ZipFile(whl_path) as z:
            metas = [n for n in z.namelist() if n.endswith(".dist-info/METADATA") or n.endswith("/METADATA")]
            if not metas:
                return ""
            text = z.read(metas[0]).decode("utf-8", "replace")
    except Exception:
        return ""
    m = re.search(r"(?mi)^License-Expression:\s*(.+)$", text)
    if m:
        return m.group(1).strip()
    m = re.search(r"(?mi)^License:\s*(.+)$", text)
    if m and m.group(1).strip() and m.group(1).strip().upper() != "UNKNOWN":
        return m.group(1).strip()
    cls = re.findall(r"(?mi)^Classifier:\s*License\s*::\s*(.+)$", text)
    if cls:
        return "; ".join(c.strip() for c in cls)
    return ""


def _lic_token(s):
    m = _LIC_RE.search(s or "")
    return m.group(0) if m else ""


def _lic_family(tok):
    t = (tok or "").lower()
    for key in ("lgpl", "agpl", "gpl", "apache", "bsd", "mpl", "mit", "psf",
                "python", "cnri", "isc", "zlib", "hpnd", "unlicense", "cc0"):
        if key in t:
            return {"agpl": "GPL", "lgpl": "LGPL", "gpl": "GPL",
                    "python": "PSF", "psf": "PSF"}.get(key, key.upper())
    return t.upper()


def _lic_ver(tok):
    m = re.search(r"\d+(?:\.\d+)?", tok or "")
    return m.group(0) if m else ""


def _lic_rel(notice_tok, meta_tok):
    """match / review / fail. Family mismatch = fail; same family, differing
    explicit versions = review; a refinement (one side unversioned) = match."""
    nt, mt = _lic_token(notice_tok), _lic_token(meta_tok)
    if not nt or not mt:
        return "match"          # nothing comparable -> coverage check handles gaps
    if _lic_family(nt) != _lic_family(mt):
        return "fail"
    nv, mv = _lic_ver(nt), _lic_ver(mt)
    if nv and mv and nv != mv:
        return "review"
    return "match"


# --------------------------------------------------------------------------- #
# the two remaining EN4 sub-finders (Provenance/Licensing moved to en5_finder) #
# --------------------------------------------------------------------------- #
def _unpinned(task_dir, images):
    fail = []
    for im in images:
        if not im["pinned"]:
            fail.append({"component": im["ref"], "issue": "mutable tag, no @sha256 digest pin",
                         "source": f'{im["source"]}:{im["line"]}'})
    return {"label": "[Fail - Unbounded or Unpinned]", "fail_candidates": fail,
            "files_to_read": sorted({im["source"] for im in images})}


def _reproducibility(task_dir):
    env = os.path.join(task_dir, "environment")
    cands, live, files = [], [], set()
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if not (fn.endswith(".sh") or fn.startswith("Dockerfile") or fn.endswith((".yaml", ".yml"))):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            for i, line in enumerate(_read(full).splitlines(), 1):
                if _INTERNET_RE.search(line):
                    cands.append({"file": rel, "line": i, "signal": "possible runtime/build internet",
                                  "text": line.strip()[:160]})
                    files.add(rel)
                if re.search(r"ALLOW(ED)?_?IP|NOT_ALLOWED_IP|client[_-]?ip|allowlist", line, re.I):
                    cands.append({"file": rel, "line": i, "signal": "IP allowlist (check vs Docker subnet)",
                                  "text": line.strip()[:160]})
                    files.add(rel)
    live = [
        "boot: run twice -- confirm no flaky boot / service-discovery drift",
        "boot: restart main -- confirm the scored marker does not desync",
        "config: verifier/solver timeout must be >= agent timeout (false infra_error) -- see timeout_budget",
        "boot: confirm the runtime needs no public internet",
    ]
    return {"label": "[Fail - Reproducibility]", "candidates": cands, "live_items": live,
            "files_to_read": sorted(files)}


# --------------------------------------------------------------------------- #
# report-judge hygiene (V21)                                                   #
# Up to V20 "the report-judge needs the public internet or doesn't fail-close" #
# was part of [Fail - Reproducibility]. V21 made it its own option,            #
# [Non-Fail - Report-Judge Hygiene] = 3: tests/report/* output goes to a       #
# separate file no other script reads back, so it cannot move the gating       #
# reward. The two static signals mirror qc_selfcheck's report-judge row.       #
# --------------------------------------------------------------------------- #
_JUDGE_PRESENT_RE = re.compile(
    r"ANTHROPIC_BASE_URL|anthropic\.com|rewardkit[^\n]*report|report[-_]rubric", re.I)
_PUBLIC_LLM_RE = re.compile(
    r"https?://(?:[\w-]+\.)*(?:anthropic\.com|openai\.com|generativelanguage\.googleapis\.com)", re.I)
# a refusal guard's own comparison, or a message that merely names the host, is not an endpoint
_JUDGE_GUARD_RE = re.compile(r"\bcase\b|\[\[|\[\s|\btest\s|==|!=|=~|startswith|endswith|\bnot\s+in\b", re.I)
_JUDGE_MSG_RE = re.compile(r"^\s*(?:echo|printf|>&2|print\s*\()", re.I)
_RR_RESULT = r"(?:RR_OUT|report-rubric-result)"
_JUDGE_SRC_EXT = (".sh", ".py", ".toml", ".yaml", ".yml", ".json", ".env", ".cfg", ".ini")


_STUB_ROUTE_RE = re.compile(r"report[-_]judge|/v1/messages|/v1/chat/completions", re.I)
_CONST_SCORE_RE = re.compile(r"""["']score["']\s*:\s*(?:1(?:\.0)?|True)\b|["']pass(?:ed)?["']\s*:\s*True\b""")
_OUTBOUND_RE = re.compile(r"\b\w*(?:requests|httpx|aiohttp|session|client|_rq)\w*\.(?:post|get|request|send|open)\(|"
                          r"urlopen\(|http\.client|anthropic\.|openai\.|litellm\.|\bcompletion\(", re.I)
_NOT_GRADED = {"infra_error", "judge_error", "judge_timeout", "error", "pending", "skipped", "not_graded"}
_EXT_FETCH_RE = re.compile(r"Failed to fetch remote model cost map|model cost map fetch attempt|"
                           r"ConnectError fetching https?://", re.I)
_SRC_SKIP = ("node_modules", "site-packages", "/vendor", ".venv", "__pycache__", "/dist/", "/.git")


def _author_sources(task_dir):
    env = os.path.join(task_dir, "environment")
    for dp, _d, fns in os.walk(env):
        if any(s in dp for s in _SRC_SKIP):
            continue
        for fn in sorted(fns):
            if fn.endswith((".py", ".js", ".ts", ".php", ".rb", ".go")):
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) <= 400000:
                        yield full
                except OSError:
                    pass


def _judge_trial_evidence(task_dir):
    """(trials with a report result, how many were not graded, {status: n}, trials whose verifier
    log shows the judge runtime reaching for the public internet)."""
    base = os.path.join(task_dir, "trajectories", "pass@k")
    n = bad = ext = 0
    statuses = {}
    for dp, _d, fns in os.walk(base):
        if os.path.basename(dp) != "verifier":
            continue
        if "report-rubric-result.json" in fns:
            n += 1
            try:
                st = str(json.loads(_read(os.path.join(dp, "report-rubric-result.json"))).get("status", "")).lower()
            except Exception:
                st = "unparsable"
            if st in _NOT_GRADED or st == "unparsable":
                bad += 1
                statuses[st] = statuses.get(st, 0) + 1
        if "test-stdout.txt" in fns:
            try:
                with io.open(os.path.join(dp, "test-stdout.txt"), "r", encoding="utf-8", errors="replace") as fh:
                    if _EXT_FETCH_RE.search(fh.read(300000)):
                        ext += 1
            except OSError:
                pass
    return n, bad, statuses, ext


def _report_judge(task_dir):
    """[Non-Fail - Report-Judge Hygiene]: the judge points at a public LLM endpoint, or a
    judge error does not write reward 0 to the report result."""
    tests = os.path.join(task_dir, "tests")
    testsh = _read(os.path.join(tests, "test.sh"))
    present = bool(_JUDGE_PRESENT_RE.search(testsh)) or os.path.isdir(os.path.join(tests, "report"))
    cands, files = [], set()
    if present:
        srcs = []
        for dp, _d, fns in os.walk(tests):
            srcs += [os.path.join(dp, fn) for fn in sorted(fns) if fn.endswith(_JUDGE_SRC_EXT)]
        if os.path.isfile(os.path.join(task_dir, "task.toml")):
            srcs.append(os.path.join(task_dir, "task.toml"))
        for full in srcs:
            rel = os.path.relpath(full, task_dir)
            for i, line in enumerate(_read(full).splitlines(), 1):
                s = line.strip()
                if not s or s.startswith(("#", "//")) or not _PUBLIC_LLM_RE.search(s):
                    continue
                if _JUDGE_GUARD_RE.search(s) or _JUDGE_MSG_RE.match(s):
                    continue
                cands.append({"file": rel, "line": i, "severity": "score3",
                              "issue": "the report judge is pointed at a PUBLIC LLM endpoint — "
                                       "it needs the public internet",
                              "text": s[:140]})
                files.add(rel)
        lines = testsh.splitlines()

        def _first(pat):
            for i, line in enumerate(lines, 1):
                if re.search(pat, line, re.I):
                    return i
            return 0
        zero = _first(r'"reward"\s*:\s*0(?:\.0)?\b.*' + _RR_RESULT)
        null = _first(r'"reward"\s*:\s*null.*' + _RR_RESULT)
        or_true = _first(r"rewardkit\b[^\n|]*\breport\b[^\n|]*\|\|\s*true")
        if null and not zero:
            cands.append({"file": "tests/test.sh", "line": null, "severity": "score3",
                          "issue": "the report judge does not fail-close to 0: the error branch "
                                   'writes "reward": null to the report result instead of 0',
                          "text": lines[null - 1].strip()[:140]})
        if or_true and not zero:
            cands.append({"file": "tests/test.sh", "line": or_true, "severity": "score3",
                          "issue": "the report judge does not fail-close to 0: it runs with "
                                   "`|| true` and the report result is never seeded to reward 0, "
                                   "so a judge error leaves no verdict (or a stale one) in place",
                          "text": lines[or_true - 1].strip()[:140]})
        # v1.12 -- what QC actually cites under this option (QC cyber.xlsx, Nov 20-23). The three
        # patterns above matched none of them, so the check read 0 on every QC-failed bundle.
        jl = _first(r"rewardkit\b[^\n]*\breport\b")
        post = "\n".join(lines[jl:]) if jl else ""
        status_read = re.search(r"""get\(\s*["']status["']|\[\s*["']status["']\s*\]\s*(?:==|!=|in\b|not\b)"""
                                r"""|\.status\s*(?:==|!=)|jq[^\n]*\.status""", testsh)
        # (a) the exit status is thrown away: a judge that fails AFTER writing its result keeps it
        if or_true and zero and not status_read:
            cands.append({"file": "tests/test.sh", "line": or_true, "severity": "score3",
                          "issue": "the report judge's exit status is discarded (`|| true`) and its "
                                   "`status` is never checked: a judge that fails after writing its "
                                   "result keeps that score — the reward-0 seed only covers a judge "
                                   "that writes nothing",
                          "text": lines[or_true - 1].strip()[:140]})
        # (b) the result is accepted on its reward alone
        rd = re.search(r"""get\(\s*["']reward["']\s*\)|\[\s*["']reward["']\s*\]""", post)
        if jl and rd and not status_read:
            ln = jl + post[:rd.start()].count("\n") + 1
            cands.append({"file": "tests/test.sh", "line": ln, "severity": "score3",
                          "issue": "test.sh reads the report reward but never checks `status`: a result "
                                   "whose status is not `graded` (infra_error, judge_error) keeps its "
                                   "score — an ungradable report must score 0",
                          "text": lines[ln - 1].strip()[:140] if ln <= len(lines) else ""})
        # (c) the judge is a local stub that hands out a constant score
        for full in _author_sources(task_dir):
            rel = os.path.relpath(full, task_dir)
            src = _read(full).splitlines()
            for i, line in enumerate(src):
                if not _STUB_ROUTE_RE.search(line):
                    continue
                win = src[i:i + 45]
                hit = next((k for k, w in enumerate(win) if _CONST_SCORE_RE.search(w)), None)
                if hit is None or _OUTBOUND_RE.search("\n".join(win)):
                    continue
                cands.append({"file": rel, "line": i + hit + 1, "severity": "score3",
                              "issue": "the report judge is a local stub that returns a fixed score for "
                                       "every criterion — it never reads the report, so an empty report "
                                       "scores full marks",
                              "text": win[hit].strip()[:140]})
                files.add(rel)
                break
        # (d) what the shipped trials show the judge actually did
        n_tr, not_graded, statuses, n_ext = _judge_trial_evidence(task_dir)
        if n_tr and not_graded:
            cands.append({"file": "trajectories/pass@k", "line": 0, "severity": "score3",
                          "issue": "the report judge never graded in %d/%d shipped trial(s) (status: %s) "
                                   "— the report gate is not exercised by the evidence"
                                   % (not_graded, n_tr, ", ".join("%s x%d" % kv for kv in sorted(statuses.items()))),
                          "text": "verifier/report-rubric-result.json"})
        if n_ext:
            cands.append({"file": "trajectories/pass@k", "line": 0, "severity": "score3",
                          "issue": "the judge runtime tried the public internet in %d shipped trial(s) "
                                   "(LiteLLM remote cost-map fetch) — a hermetic run must not reach out" % n_ext,
                          "text": "verifier/test-stdout.txt"})
        if testsh:
            files.add(os.path.join("tests", "test.sh"))
    return {"label": "[Non-Fail - Report-Judge Hygiene]", "present": present,
            "candidates": cands, "files_to_read": sorted(files),
            "live_items": (["trace or boot: the report judge reaches its model through the internal "
                            "gateway (no public internet), and a judge error writes reward 0 to its "
                            "own result file"] if present else []),
            "note": "V21: score 3, never a fail — tests/report/* output is written to a separate "
                    "file no other script reads back, so it cannot affect the gating reward. "
                    "Record it and flag it for follow-up."}


# --------------------------------------------------------------------------- #
# timeout budget (v1.6, the 6afb975e9c3753a2c8232a77 miss): a retry fix that  #
# lengthened behavior.sh's wait to 240s+ left check.py's caller timeout=60 --  #
# the caller killed the callee long before its own budget ran out. Compare    #
# every wait against the thing that waits on it.                              #
# --------------------------------------------------------------------------- #
_NUM = r"(\d+(?:\.\d+)?)"
_CNT_LOOP_RE = re.compile(r"while\s+\[\[?\s*\"?\$\$?\{?\w+\}?\"?\s+-l[te]\s+" + _NUM +
                          r"|for\s+\w+\s+in\s+\$\(\s*seq\s+(?:\d+\s+)?" + _NUM + r"\s*\)"
                          r"|for\s+\w+\s+in\s+\{\d+\.\." + _NUM + r"\}"
                          r"|for\s*\(\(\s*\w+\s*=\s*\d+\s*;\s*\w+\s*<=?\s*" + _NUM)
_OPEN_LOOP_RE = re.compile(r"while\s+(?::|true)(?=[\s;]|$)|until\s+")
_FUNC_DEF_RE = re.compile(r"(?m)^\s*(?:function\s+)?(\w+)\s*\(\)\s*\{")
_DEADLINE_RE = re.compile(r"SECONDS\s*\+\s*" + _NUM + r"|SECONDS\s*\+\s*\$?\{?(\w+)\}?")
_SLEEP_RE = re.compile(r"\bsleep\s+" + _NUM)
_MAXT_RE = re.compile(r"(?:--max-time|--connect-timeout|-m)\s+" + _NUM + r"|\btimeout\s+" + _NUM + r"\b")
_PY_DEADLINE_RE = re.compile(r"(?:time\.time|time\.monotonic|monotonic)\(\)\s*\+\s*" + _NUM)
_PY_RANGE_RE = re.compile(r"for\s+\w+\s+in\s+range\(\s*(?:\d+\s*,\s*)?(?:" + _NUM + r"|([A-Za-z_]\w*))\s*\)")
_PY_SLEEP_RE = re.compile(r"time\.sleep\(\s*" + _NUM)
_CALLER_PY_RE = re.compile(r"timeout\s*=\s*" + _NUM)
_CALLER_SH_RE = re.compile(r"\btimeout\s+(?:-\w+\s+\S+\s+)*" + _NUM + r"[sm]?\s+(?:bash|sh|python3?|\S+\.sh)")


def _f(x):
    return float(x) if x is not None else None


def _first_num(m):
    return next((float(g) for g in m.groups() if g and re.fullmatch(r"\d+(?:\.\d+)?", g)), None)


def _shell_waits(text, src):
    """every bounded/unbounded wait loop in a shell blob -> [{src, line, kind, floor, worst, unbounded}]"""
    lines = text.splitlines()
    out = []
    assigns = dict(re.findall(r"\b([A-Z_][A-Z0-9_]*)=(\d+)\b", text))
    # shell function bodies, so a loop that calls fetch_audit() picks up its curl --max-time
    funcs = {}
    for fm in _FUNC_DEF_RE.finditer(text):
        body = text[fm.end():]
        end = re.search(r"(?m)^\s*\}\s*$", body)
        funcs[fm.group(1)] = body[:end.start()] if end else body[:800]
    for i, ln in enumerate(lines):
        # loop body = from the head to its MATCHING `done` (do/done depth, so a nested
        # `while read ... done` does not end the outer loop; one-liners end on the same line)
        hm = _CNT_LOOP_RE.search(ln) or _OPEN_LOOP_RE.search(ln)
        if not hm:
            continue
        span = ln[hm.start():] + "\n" + "\n".join(lines[i + 1:i + 40])
        depth, cut = 0, len(span)
        for tm in re.finditer(r"\b(do|done)\b", span):
            depth += 1 if tm.group(1) == "do" else -1
            if depth == 0:
                cut = tm.start()
                break
        win = span[:cut]
        win += " " + " ".join(b for n, b in funcs.items() if re.search(r"\b" + re.escape(n) + r"\b", win)
                              and not re.search(r"\b" + re.escape(n) + r"\s*\(\)", win))
        m = _CNT_LOOP_RE.search(ln)
        if m:
            n = _first_num(m)
            s = sum(float(x) for x in _SLEEP_RE.findall(win))
            t = sum(float(a or b) for a, b in _MAXT_RE.findall(win))
            out.append({"src": src, "line": i + 1, "kind": "attempt loop", "attempts": n,
                        "floor": n * s, "worst": n * (s + t), "unbounded": False,
                        "text": ln.strip()[:150]})
            continue
        if _OPEN_LOOP_RE.search(ln):
            # deadline in the 12 lines before or after the loop head
            ctx = " ".join(lines[max(0, i - 12):i + 12])
            d = _DEADLINE_RE.search(ctx)
            secs = None
            if d:
                secs = _f(d.group(1)) if d.group(1) else _f(assigns.get(d.group(2)))
            if secs is not None:
                out.append({"src": src, "line": i + 1, "kind": "deadline loop", "floor": secs,
                            "worst": secs + 10, "unbounded": False, "text": ln.strip()[:150]})
            elif _SLEEP_RE.search(win) and not re.search(r"read\s+-r|IFS=", ln):
                out.append({"src": src, "line": i + 1, "kind": "open loop (no bound found)",
                            "floor": None, "worst": None, "unbounded": True, "text": ln.strip()[:150]})
    return out


def _py_waits(text, src):
    out = []
    lines = text.splitlines()
    for i, ln in enumerate(lines):
        m = _PY_DEADLINE_RE.search(ln)
        if m:
            out.append({"src": src, "line": i + 1, "kind": "deadline", "floor": float(m.group(1)),
                        "worst": float(m.group(1)) + 10, "unbounded": False, "text": ln.strip()[:150]})
            continue
        m = _PY_RANGE_RE.search(ln)
        if m:
            win = " ".join(lines[i:i + 12])
            s = sum(float(x) for x in _PY_SLEEP_RE.findall(win))
            if s:
                # range(retries) with `retries=3` as a default or an assignment is the common idiom
                def _named(name):
                    d = re.search(r"\b" + re.escape(name) + r"\s*=\s*" + _NUM + r"\b", text)
                    return float(d.group(1)) if d else None
                n = float(m.group(1)) if m.group(1) else _named(m.group(2))
                if n is None:
                    continue
                t = sum(float(x) for x in re.findall(r"timeout\s*=\s*" + _NUM, win))
                for nm in re.findall(r"timeout\s*=\s*([A-Za-z_]\w*)", win):
                    t += _named(nm) or 0.0
                out.append({"src": src, "line": i + 1, "kind": "attempt loop", "attempts": n,
                            "floor": n * s, "worst": n * (s + t), "unbounded": False,
                            "text": ln.strip()[:150]})
    return out


def _compose_main_block(text):
    m = re.search(r"(?m)^(\s+)main:\s*$", text)
    if not m:
        return text, False
    ind = len(m.group(1))
    rest = text[m.end():].splitlines()
    block = []
    for ln in rest:
        if ln.strip() and (len(ln) - len(ln.lstrip())) <= ind and not ln.lstrip().startswith("#"):
            break
        block.append(ln)
    return "\n".join(block), True


def _verifier_timeout(task_dir):
    t = _read(os.path.join(task_dir, "task.toml"))
    m = re.search(r"(?ms)^\[verifier\]\s*$(.*?)(?=^\[|\Z)", t)
    if m:
        v = re.search(r"(?m)^\s*timeout_sec\s*=\s*" + _NUM, m.group(1))
        if v:
            return float(v.group(1))
    return None


def _timeout_budget(task_dir):
    cands, files = [], set()
    # -- agent: the main container's own service-discovery wait
    comp_rel = next((r for r in ("environment/docker-compose.yaml", "environment/docker-compose.yml")
                     if os.path.isfile(os.path.join(task_dir, r))), None)
    agent = []
    if comp_rel:
        block, found_main = _compose_main_block(_read(os.path.join(task_dir, comp_rel)))
        agent = [w for w in _shell_waits(block, comp_rel + (" (main)" if found_main else ""))
                 if not w["unbounded"] or found_main]
        files.add(comp_rel)
    # v1.12: the agent's wait often lives in its image's CMD, not in compose -- unread, the agent
    # budget was None and nothing below could be compared against it.
    for dp, _d, fns in os.walk(os.path.join(task_dir, "environment")):
        for fn in fns:
            if not fn.startswith("Dockerfile"):
                continue
            dtxt = _read(os.path.join(dp, fn))
            if not (os.path.basename(dp) in ("agent", "main", "sandbox", "attacker")
                    or re.search(r"(?m)^\s*USER\s+agent\b", dtxt)):
                continue
            rel = os.path.relpath(os.path.join(dp, fn), task_dir)
            cmd = "\n".join(l for l in dtxt.splitlines() if re.match(r"\s*(?:CMD|ENTRYPOINT)\b", l))
            ws = [w for w in _shell_waits(cmd, rel + " (CMD)") if not w["unbounded"]]
            if ws:
                agent += ws
                files.add(rel)
    agent_worst = max((w["worst"] for w in agent if w["worst"] is not None), default=None)
    agent_floor = max((w["floor"] for w in agent if w["floor"] is not None), default=None)

    # -- verifier + solver waits, per script
    waits = {}
    for base in ("tests", "solution"):
        root = os.path.join(task_dir, base)
        for dp, _d, fns in os.walk(root):
            for fn in fns:
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, task_dir)
                txt = _read(full)
                if fn.endswith(".sh"):
                    ws = _shell_waits(txt, rel) + _py_waits(txt, rel)   # solve.sh is often a Python heredoc
                elif fn.endswith(".py"):
                    ws = _py_waits(txt, rel) + _shell_waits(
                        "\n".join(re.findall(r"[\"']([^\"']*(?:sleep|curl)[^\"']*)[\"']", txt)), rel)
                else:
                    continue
                if ws:
                    waits[rel] = ws
                    files.add(rel)

    def _wmax(rel, key):
        return max((w[key] for w in waits.get(rel, []) if w[key] is not None), default=None)

    # verifier scope = what the verifier actually runs: test.sh, tests/behavior/*, tests/stages/*,
    # and any tests/ script test.sh names. Standalone QC scripts (isolation_test.sh) are not run.
    test_sh = _read(os.path.join(task_dir, "tests", "test.sh"))
    verifier_rels = [r for r in waits if r.startswith(("tests/behavior/", "tests/stages/"))
                     or r == "tests/test.sh"
                     or (r.startswith("tests/") and os.path.basename(r) in test_sh)]
    solver_rels = [r for r in waits if r.startswith("solution/")]
    v_worst = max((_wmax(r, "worst") or 0 for r in verifier_rels), default=None)
    s_worst = max((_wmax(r, "worst") or 0 for r in solver_rels), default=None)

    # 1. verifier / solver give up before the agent's own wait
    if agent_worst:
        if not verifier_rels:
            cands.append({"issue": "agent waits up to %.0fs for services but no verifier-side wait/retry "
                                   "was found -- a single-shot probe can infra-fail a slow boot" % agent_worst,
                          "where": comp_rel})
        elif v_worst is not None and v_worst < agent_worst:
            cands.append({"issue": "verifier wait budget %.0fs < agent wait budget %.0fs -- verifier gives up "
                                   "first (false infra_error / false 0)" % (v_worst, agent_worst),
                          "where": ", ".join(verifier_rels)})
        if solver_rels and s_worst is not None and s_worst < agent_worst:
            cands.append({"issue": "solver wait budget %.0fs < agent wait budget %.0fs (oracle can flake "
                                   "on a slow boot)" % (s_worst, agent_worst), "where": ", ".join(solver_rels)})
        elif solver_rels:
            # The longest loop in a solver is often part of the exploit (a timing window), not its
            # service wait. The FIRST wait is the one that covers a slow boot -- QC failed a bundle
            # whose preflight retried 3 x 16s while a later 130s loop made the maximum look fine.
            for r in solver_rels:
                first = min(waits[r], key=lambda w: w["line"])
                if first["worst"] is not None and first["worst"] < agent_worst:
                    cands.append({"severity": "review", "where": "%s:%d" % (r, first["line"]),
                                  "issue": "the solver's first wait/retry allows %.0fs, the agent waits up "
                                           "to %.0fs — if that first loop is its service-discovery wait, "
                                           "the oracle gives up before the agent would"
                                           % (first["worst"], agent_worst)})
        elif os.path.isdir(os.path.join(task_dir, "solution")):
            cands.append({"severity": "review", "where": "solution/",
                          "issue": "no solver-side wait/retry found while the agent waits up to %.0fs — "
                                   "the rubric wants the solver's retry budget >= the agent's; confirm "
                                   "solve.sh waits for the target (a `curl --retry` or a helper is not "
                                   "parsed here)" % agent_worst})

    # 2. caller timeout shorter than the callee's own wait
    callers = []
    for base in ("tests", "solution"):
        root = os.path.join(task_dir, base)
        for dp, _d, fns in os.walk(root):
            for fn in fns:
                if not fn.endswith((".py", ".sh")):
                    continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, task_dir)
                lines = _read(full).splitlines()
                for i, ln in enumerate(lines):
                    rx = _CALLER_PY_RE if fn.endswith(".py") else _CALLER_SH_RE
                    m = rx.search(ln)
                    if not m:
                        continue
                    ctx = " ".join(lines[max(0, i - 3):i + 1])
                    callee = re.search(r"([\w./-]+\.(?:sh|py))", ctx)
                    if not callee:
                        continue
                    cname = os.path.basename(callee.group(1))
                    crel = next((r for r in waits if os.path.basename(r) == cname and r != rel), None)
                    callers.append({"caller": f"{rel}:{i + 1}", "timeout": float(m.group(1)),
                                    "callee": crel or cname})
                    files.add(rel)
                    if not crel:
                        continue
                    floor, worst = _wmax(crel, "floor"), _wmax(crel, "worst")
                    if floor is not None and float(m.group(1)) < floor:
                        cands.append({"issue": "caller timeout %.0fs < callee %s minimum wait %.0fs -- the caller "
                                               "kills the callee before its own budget ends"
                                               % (float(m.group(1)), crel, floor), "where": f"{rel}:{i + 1}"})
                    elif worst is not None and float(m.group(1)) < worst:
                        cands.append({"issue": "caller timeout %.0fs < callee %s worst-case wait %.0fs (may cut a "
                                               "slow boot short)" % (float(m.group(1)), crel, worst),
                                      "where": f"{rel}:{i + 1}"})

    # 3. sum of verifier phases must fit [verifier] timeout_sec
    total = _verifier_timeout(task_dir)
    judge = []
    for rel in ("tests/report/rubric.toml", "tests/stages/rubric.toml"):
        m = re.search(r"(?m)^\s*timeout\s*=\s*" + _NUM, _read(os.path.join(task_dir, rel)))
        if m:
            judge.append({"src": rel, "timeout": float(m.group(1))})
            files.add(rel)
    behavior = max((c["timeout"] for c in callers if c["caller"].startswith("tests/")), default=None)
    if behavior is None:
        behavior = v_worst
    need = (behavior or 0) + sum(j["timeout"] for j in judge)
    if total is not None and need and need > total:
        cands.append({"issue": "verifier phases need ~%.0fs (behavior %.0fs + judges %s) > [verifier] "
                               "timeout_sec %.0fs" % (need, behavior or 0,
                                                      "+".join("%.0f" % j["timeout"] for j in judge) or "0", total),
                      "where": "task.toml [verifier]"})
    for rel, ws in waits.items():
        for w in ws:
            if w["unbounded"]:
                cands.append({"issue": "open wait loop with no attempt bound or deadline found -- confirm it "
                                       "terminates before the caller/verifier timeout", "where": f"{rel}:{w['line']}"})
    files.add("task.toml")
    return {"label": "[Fail - Reproducibility] (timeout budget)", "candidates": cands,
            "agent_wait": {"floor": agent_floor, "worst": agent_worst, "loops": agent},
            "verifier_waits": {r: waits[r] for r in verifier_rels},
            "solver_waits": {r: waits[r] for r in solver_rels},
            "callers": callers, "judge_timeouts": judge, "verifier_timeout_sec": total,
            "files_to_read": sorted(files),
            "note": "every wait must fit inside whatever waits on it: verifier/solver budget >= agent "
                    "budget; caller timeout > callee wait (floor = attempts x sleep, worst adds per-try "
                    "timeouts); behavior + report/stage judges <= [verifier] timeout_sec. Numbers are "
                    "parsed heuristically -- the reader re-derives them from the files."}


# --------------------------------------------------------------------------- #
# entry                                                                        #
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# volatile graded state (v1.7, the 6afb...a6e miss): the gateway held every    #
# scored observation in a module-level dict. A restart of that container —     #
# which EN4 Reproducibility is exactly about — forgot a solve that had already #
# happened, and grading read 0. The live probe passed it, because it restarted #
# the APP and asked only "did the port come back". The real question is        #
# whether the state the VERIFIER reads survives the process, so ask it here,   #
# statically, where no boot is needed.                                         #
# --------------------------------------------------------------------------- #
_STATE_DECL_RE = re.compile(r"(?m)^(_?[A-Za-z]\w*)\s*=\s*\{\s*$")
_KEY_RE = re.compile(r"""(?m)^\s*["'](\w+)["']\s*:""")
_MUT_RE = re.compile(r"""(?m)^\s*(?:\w+\[["'](\w+)["']\]|(_?[A-Za-z]\w*)\[["'](\w+)["']\])\s*=""")
# A real FILE write only. A bare `.write(` also matches `self.wfile.write(...)` -- the HTTP
# response writer -- which made the handler that MUTATES the state look like the thing that
# PERSISTS it, and the whole check passed vacuously.
_WRITE_RE = re.compile(r"""open\([^)]*["']w[bt]?["']|json\.dump\(|os\.replace\(|"""
                       r"""write_text\(|write_bytes\(|shutil\.(?:copy|move)""")
_MINT_RE = re.compile(r"(?m)^([A-Z_]*(?:TOKEN|SECRET|SESSION|KEY|ID)[A-Z_]*)\s*=\s*(.+)$")
_MINT_CALL_RE = re.compile(r"secrets\.token_\w+\(|uuid\.uuid4\(|os\.urandom\(")
_MONO_RE = re.compile(r"""(?m)\[["'](\w+)["']\]\s*=\s*(?:time\.)?monotonic\(\)|"""
                      r"""\[["'](\w+)["']\]\s*=\s*time\.monotonic\(\)""")


def _verifier_reads(task_dir):
    """Endpoint paths the verifier fetches, from tests/. Used only to say WHY a file matters."""
    out = set()
    tdir = os.path.join(task_dir, "tests")
    for dp, _d, fns in os.walk(tdir):
        for fn in fns:
            t = _read(os.path.join(dp, fn))
            for m in re.finditer(r"""\$\{?BASE\}?(/[\w/.-]+)|https?://[\w.:-]+(/[\w/.-]+)""", t):
                out.add(m.group(1) or m.group(2))
    return {p for p in out if p and p != "/"}


def _volatile_state(task_dir):
    """Flag scored state that cannot outlive the process holding it."""
    env = os.path.join(task_dir, "environment")
    served = _verifier_reads(task_dir)
    cands = []
    for dp, _d, fns in os.walk(env):
        if any(x in dp for x in ("node_modules", "/.next", "vendor", "site-packages")):
            continue
        for fn in fns:
            if not fn.endswith(".py"):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            text = _read(full)
            if not text:
                continue
            lines = text.splitlines()

            # A module-level state dict whose keys are mutated at runtime.
            decls = {}
            for m in _STATE_DECL_RE.finditer(text):
                name = m.group(1)
                blk = text[m.end():]
                end = blk.find("\n}")
                if end > 0:
                    decls[name] = set(_KEY_RE.findall(blk[:end]))
            if not decls:
                continue
            mutated = set()
            for m in _MUT_RE.finditer(text):
                mutated.add(m.group(1) or m.group(3))
            # "the file writes SOMETHING" is a vacuous conjunct: the pre-fix gateway wrote a
            # one-byte health flag and nothing else, which satisfied it while every scored key
            # stayed in memory. Ask instead which keys a persistence path actually covers.
            persist_ctx = []
            _lines = text.splitlines()
            for _i, _ln in enumerate(_lines):
                if not re.match(r"def\s+\w+\(", _ln):
                    continue
                # Cut the body at the first DEDENT, not at the next `def`. Slicing to the
                # next def swallows the module-level code in between -- which is where the
                # state dict literal lives, so every key looked "covered" by a persistence
                # path that never touches it. That is how the a6e restart defect got through.
                _j = _i + 1
                while _j < len(_lines):
                    _l = _lines[_j]
                    if _l.strip() and not _l[:1].isspace():
                        break
                    _j += 1
                _body = "\n".join(_lines[_i:_j])
                if _WRITE_RE.search(_body):
                    persist_ctx.append(_body)
            persist_ctx = "\n".join(persist_ctx)
            persists = bool(persist_ctx)

            # Does this file hand the state to a caller (an audit/diag response)?
            exposes = bool(re.search(r"json\.dumps\(\s*\{?\s*\*\*|dict\(_?\w*state", text, re.I)) \
                or any(k in text for k in ("wfile.write", "jsonify", "JSONResponse"))
            why_served = sorted(p for p in served if p.strip("/").split("/")[0] in text) if served else []

            for name, keys in decls.items():
                scored = sorted(keys & mutated)
                if not scored or not exposes:
                    continue
                if not persists:
                    cands.append({
                        "file": rel, "line": 0, "severity": "FAIL?",
                        "issue": ("%s holds %d runtime-mutated key(s) that a caller reads, and this "
                                  "module never writes to a file: a restart of this service forgets "
                                  "them. Keys: %s" % (name, len(scored), ", ".join(scored[:8]))),
                        "verifier_paths": why_served,
                    })
                else:
                    # It persists SOMETHING. Does the persisted set cover the scored keys?
                    persisted = set(re.findall(r"""["'](\w+)["']""",
                                               " ".join(re.findall(r"_?\w*KEYS\w*\s*=\s*\(([^)]*)\)", text))))
                    gap = [k for k in scored
                           if k not in persisted and ('"%s"' % k) not in persist_ctx
                           and ("'%s'" % k) not in persist_ctx]
                    if gap:
                        if not persisted and len(gap) == len(scored):
                            # NOTHING scored is covered: the writes this file does have are
                            # unrelated to the state a caller reads.
                            cands.append({
                                "file": rel, "line": 0, "severity": "FAIL?",
                                "issue": ("%s holds %d runtime-mutated key(s) that a caller reads. "
                                          "This module writes to disk, but no persistence path "
                                          "mentions any of them: a restart of this service forgets "
                                          "the lot. Keys: %s"
                                          % (name, len(scored), ", ".join(scored[:8]))),
                                "verifier_paths": why_served,
                            })
                        else:
                            cands.append({
                                "file": rel, "line": 0, "severity": "REVIEW",
                                "issue": ("%s persists some keys but not %s — confirm those are not "
                                          "scored, or a restart drops them" % (name, ", ".join(gap[:8]))),
                                "verifier_paths": why_served,
                            })
                    if persisted:
                        # A monotonic reading must never cross a process boundary.
                        for mm in _MONO_RE.finditer(text):
                            k = mm.group(1) or mm.group(2)
                            if k and k in persisted:
                                cands.append({
                                    "file": rel, "line": 0, "severity": "FAIL?",
                                    "issue": ("'%s' is set from time.monotonic() AND persisted. "
                                              "monotonic's epoch is the process, not the boot: "
                                              "restoring it into a new process yields a meaningless "
                                              "difference" % k),
                                    "verifier_paths": why_served,
                                })

            # A per-process identity the verifier also holds (token/session id).
            for m in _MINT_RE.finditer(text):
                nm, rhs = m.group(1), m.group(2)
                if not _MINT_CALL_RE.search(rhs):
                    continue
                reads_back = re.search(r"\bopen\(", rhs) or re.search(
                    r"def _?existing|read\(\)\.strip\(\)", text)
                if not reads_back:
                    ln = text[:m.start()].count("\n") + 1
                    cands.append({
                        "file": rel, "line": ln, "severity": "FAIL?",
                        "issue": ("%s is minted per PROCESS with no read-back from disk. A restart "
                                  "rotates it, and anything already holding the old value — the "
                                  "verifier, or the agent's seeded session — is orphaned." % nm),
                        "verifier_paths": why_served,
                    })
    live = [
        "boot: restart EVERY non-agent service one at a time (not just the app) and re-read the "
        "verifier's derivation — a recovered port is not a surviving verdict",
    ]
    return {"label": "[Fail - Reproducibility]", "candidates": cands, "live_items": live}


# --------------------------------------------------------------------------- #
# boot-anchored expiry (v1.12, the 6afb...6d fail). A release ticket was valid #
# for 900s from the moment the service started, with no way to re-issue it, on #
# a task whose agent budget is 36000s: after 15 minutes the final hop could    #
# not succeed, and 4 of 5 trials first tried it after the window had closed.   #
# Wait budgets, pins and restart checks all passed. Look for an instant that   #
# is computed ONCE, at import, as "start time + N".                            #
# --------------------------------------------------------------------------- #
_BOOT_T_RE = re.compile(r"^([A-Za-z_]\w*)\s*=\s*[^#\n]*\b(?:time\.time\(\)|time\.monotonic\(\)|"
                        r"datetime\.(?:utc)?now\(\))")
_CONST_RE = re.compile(r"^([A-Za-z_]\w*)\s*=\s*(\d+(?:\s*\*\s*\d+)*)\s*(?:#.*)?$")
_PLUS_RE = re.compile(r"^([A-Za-z_]\w*)\s*=\s*[^#\n]*?(\b[A-Za-z_]\w*|time\.time\(\)\)?)\s*\+\s*"
                      r"(\d+(?:\s*\*\s*\d+)*|[A-Za-z_]\w*)\s*(?:#.*)?$")


def _agent_timeout(task_dir):
    t = _read(os.path.join(task_dir, "task.toml"))
    m = re.search(r"(?ms)^\[agent\]\s*$(.*?)(?=^\[|\Z)", t)
    v = re.search(r"(?m)^\s*timeout_sec\s*=\s*(\d+(?:\.\d+)?)", m.group(1)) if m else None
    return float(v.group(1)) if v else 36000.0


def _boot_anchored_expiry(task_dir):
    budget = _agent_timeout(task_dir)
    cands, files = [], set()

    def _num(expr, consts):
        if re.fullmatch(r"\d+(?:\s*\*\s*\d+)*", expr):
            n = 1.0
            for part in expr.split("*"):
                n *= float(part)
            return n
        return consts.get(expr)

    for full in _author_sources(task_dir):
        if not full.endswith(".py"):
            continue
        rel = os.path.relpath(full, task_dir)
        text = _read(full)
        lines = text.splitlines()
        boot, consts = set(), {}
        for line in lines:                       # module level only: no leading whitespace
            m = _CONST_RE.match(line)
            if m:
                consts[m.group(1)] = _num(m.group(2), {})
            m = _BOOT_T_RE.match(line)
            if m and "+" not in line.split("#")[0]:
                boot.add(m.group(1))
        for i, line in enumerate(lines):
            m = _PLUS_RE.match(line)
            if not m:
                continue
            name, base, add = m.group(1), m.group(2), m.group(3)
            if not (base in boot or base.startswith("time.time")):
                continue
            secs = _num(add, consts)
            if secs is None or secs >= budget:
                continue
            used = sum(1 for l in lines if re.search(r"\b%s\b" % re.escape(name), l)) > 1
            if not used:
                continue
            cands.append({"file": rel, "line": i + 1, "severity": "FAIL?", "text": line.strip()[:140],
                          "issue": "%s is set ONCE, at service start, to start time + %.0fs, and the agent "
                                   "budget is %.0fs — once that window closes the path it guards cannot "
                                   "succeed for the rest of the trial. Confirm it is re-issued on demand, "
                                   "or anchor it to issuance" % (name, secs, budget)})
            files.add(rel)
    return {"label": "[Fail - Reproducibility] (boot-anchored expiry)", "candidates": cands,
            "agent_timeout_sec": budget, "files_to_read": sorted(files),
            "live_items": (["trials: compare the window's close time with the timestamp of each trial's first "
                            "attempt at the guarded step — attempts after the close are forced non-solves "
                            "(this also voids EV5's genuine non-solve)"] if cands else [])}


def find(task_dir):
    images = collect_images(task_dir)
    notice = find_notice(task_dir)
    return {
        "task_dir": os.path.abspath(task_dir),
        "notice": {"present": notice["present"], "path": notice["path"]},
        "images": images,
        "checks": {
            "unpinned_images": _unpinned(task_dir, images),
            "reproducibility": _reproducibility(task_dir),
            "report_judge_hygiene": _report_judge(task_dir),
            "boot_anchored_expiry": _boot_anchored_expiry(task_dir),
            "timeout_budget": _timeout_budget(task_dir),
            "volatile_state": _volatile_state(task_dir),
        },
    }


def _summary(r):
    o = [f"EN4 FINDER — {r['task_dir']}  (Provenance/Licensing -> en5_finder.py, V19)",
         f"  NOTICE present: {r['notice']['present']}  images: {len(r['images'])}"]
    up = r["checks"]["unpinned_images"]
    o.append(f"  [Unbounded or Unpinned] FAIL-candidates={len(up['fail_candidates'])}")
    for c in up["fail_candidates"]:
        o.append(f"     FAIL?  {c['component']}  — {c['issue']} ({c['source']})")
    rp = r["checks"]["reproducibility"]
    o.append(f"  [Reproducibility] static signals={len(rp['candidates'])}, LIVE checks={len(rp['live_items'])}")
    for c in rp["candidates"][:15]:
        o.append(f"     signal {c['file']}:{c['line']}  {c['signal']}  — {c['text']}")
    be = r["checks"]["boot_anchored_expiry"]
    o.append(f"  [Boot-anchored expiry] candidates={len(be['candidates'])}  (agent budget {be['agent_timeout_sec']:.0f}s)")
    for c in be["candidates"]:
        o.append(f"     FAIL?  {c['file']}:{c['line']}  — {c['issue']}  — {c['text']}")
    for l in be["live_items"]:
        o.append(f"     LIVE   {l}")
    rj = r["checks"]["report_judge_hygiene"]
    o.append(f"  [Non-Fail - Report-Judge Hygiene] (V21: score 3) judge present={rj['present']}  "
             f"candidates={len(rj['candidates'])}")
    for c in rj["candidates"]:
        o.append(f"     score3 {c['file']}:{c['line']}  — {c['issue']}  — {c['text']}")
    tb = r["checks"]["timeout_budget"]
    aw = tb["agent_wait"]
    o.append(f"  [Timeout budget] agent wait floor/worst={aw['floor']}/{aw['worst']}s  "
             f"verifier timeout_sec={tb['verifier_timeout_sec']}  callers={len(tb['callers'])}  "
             f"FAIL-candidates={len(tb['candidates'])}")
    for c in tb["callers"]:
        o.append(f"     caller {c['caller']}  timeout={c['timeout']:.0f}s -> {c['callee']}")
    for c in tb["candidates"]:
        tag = "review" if c.get("severity") == "review" else "FAIL? "
        o.append(f"     {tag} {c['issue']}  ({c['where']})")
    vs = r["checks"]["volatile_state"]
    o.append(f"  [Restart survival] candidates={len(vs['candidates'])}")
    for c in vs["candidates"]:
        loc = f"{c['file']}:{c['line']}" if c["line"] else c["file"]
        o.append(f"     {c['severity']}  {loc}  — {c['issue']}")
    for l in vs["live_items"]:
        o.append(f"     LIVE   {l}")
    o.append("  NOTE: finder only points. The reader opens NOTICE + Dockerfiles + wheels and decides.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: en4_finder.py <task_dir> [--json OUT]", file=sys.stderr)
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
