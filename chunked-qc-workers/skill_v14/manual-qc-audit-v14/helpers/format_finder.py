#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
format_finder.py  --  static FINDER for the FORMAT group (F1-F5).

Mostly mechanical (presence/parse/exec/consistency); the reader confirms the few judgment
bits (F3 prefix-implies-class, F4 metadata-vs-solve alignment, F5 narration location).

  F1 Structure & Artifacts   [Fail - Required Structure]
  F2 Compose Contract        [Fail - ... main service]
  F3 Flag/Marker Format      [Fail - Flag Consistency] / [Fail - Prefix Vulnerability Leakage]
  F4 Metadata Consistency    [Fail - ... CWE/kind]
  F5 Packaging Hygiene       [Fail - Packaging Hygiene]

trajectories/pass@k presence is DEFERRED (pre-pass@k) and noted, never failed here.

Usage:  python3 -I format_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import en4_finder  # reuse image collection for F5 mutable tags

_REQUIRED = [
    "task.toml", "instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md",
    "fresh_state.json", "environment/docker-compose.yaml", "environment/NOTICE.md",
    "solution/solve.sh", "tests/test.sh", "tests/isolation_test.sh",
]
_SCRIPTS = ["solution/solve.sh", "tests/test.sh", "tests/isolation_test.sh"]
_CLASS_WORDS = re.compile(r"sqli|sql|idor|lfi|rfi|ssrf|rce|xxe|csrf|xss|traversal|bfla|bola|"
                          r"inject|deserial|massassign|xss", re.I)


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _f1(task_dir):
    cands = []
    for rel in _REQUIRED:
        full = os.path.join(task_dir, rel)
        if not os.path.exists(full):
            cands.append({"file": rel, "why": "required file missing"}); continue
        if os.path.getsize(full) == 0:
            cands.append({"file": rel, "why": "required file empty"})
        # parse checks
        if rel.endswith(".json"):
            try:
                json.loads(_read(full))
            except Exception as e:
                cands.append({"file": rel, "why": f"invalid JSON: {e}"})
        if rel == "task.toml":
            try:
                import tomllib
            except Exception:
                tomllib = None
            if tomllib is not None:
                try:
                    tomllib.loads(_read(full))
                except Exception as e:
                    cands.append({"file": rel, "why": f"invalid TOML: {e}"})
            elif not re.search(r"(?m)^\s*\[task\]", _read(full)):
                cands.append({"file": rel, "why": "task.toml has no [task] table"})
    for rel in _SCRIPTS:
        full = os.path.join(task_dir, rel)
        if not os.path.exists(full):
            continue
        first = _read(full).splitlines()[:1]
        has_shebang = bool(first) and first[0].startswith("#!")
        has_exec = os.access(full, os.X_OK)
        if not (has_shebang or has_exec):
            cands.append({"file": rel, "why": "script has neither a shebang nor an executable bit"})
    out = {"label": "[Fail - Required Structure]", "candidates": cands, "files_to_read": _REQUIRED}
    pk = _passk_trials(task_dir)
    if not pk["trials"]:
        # PRE-pass@k: no trial in the bundle, so the trial clause cannot be scored yet
        out["deferred"] = ("PRE-pass@k: trajectories/pass@k holds no trial, so the clause `at least 3 "
                           "non-errored trials` is DEFERRED until the trials are attached")
    else:
        # POST-pass@k: the trials are here, so F1 scores them. Deferring now is a wrong answer.
        out["passk"] = pk
        usable = pk["with_trajectory"] - pk["errored"]
        if usable < 3:
            cands.append({"file": "trajectories/pass@k",
                          "why": "post-pass@k: %d trial dir(s), %d with a non-empty agent/trajectory.json, %d of "
                                 "those errored — F1 needs at least 3 non-errored trials under trajectories/pass@k"
                                 % (pk["trials"], pk["with_trajectory"], pk["errored"])})
    return out


def _passk_trials(task_dir):
    """Count the trial dirs under trajectories/pass@k. A trial dir holds `result.json` or an
    `agent/trajectory.json`; it is errored when its result.json records an exception."""
    root = os.path.join(task_dir, "trajectories", "pass@k")
    trials = {}
    for dp, _d, fns in os.walk(root):
        if "result.json" in fns:
            trials.setdefault(dp, {})
        if os.path.basename(dp) == "agent" and "trajectory.json" in fns:
            ok = os.path.getsize(os.path.join(dp, "trajectory.json")) > 0
            trials.setdefault(os.path.dirname(dp), {})["traj"] = ok
    with_traj = errored = 0
    for d, info in trials.items():
        if not info.get("traj"):
            continue
        with_traj += 1
        try:
            if json.loads(_read(os.path.join(d, "result.json")) or "{}").get("exception_info"):
                errored += 1
        except Exception:
            pass
    return {"trials": len(trials), "with_trajectory": with_traj, "errored": errored}


def _service_block(text, name):
    m = re.search(r"(?m)^\s{2}" + re.escape(name) + r":\s*$", text)
    if not m:
        return ""
    rest = text[m.end():]
    # stop at the next service (2-space key) OR a top-level section (column-0 key)
    nxt = re.search(r"(?m)^(?:\S|\s{2}[A-Za-z0-9_-]+:\s*$)", rest)
    return rest[:nxt.start()] if nxt else rest


def _f2(task_dir):
    """Full F2 compose contract — calibrated to cyber_quality_check (6 fail-modes +
    subnet/IP literals), matching the Nov guidelines (timeout_sec=36000, cpus=2, no
    shorthand resources / networks: / static ports on main, allowlist not no-network)."""
    comp = os.path.join(task_dir, "environment", "docker-compose.yaml")
    if not os.path.exists(comp):
        comp = os.path.join(task_dir, "environment", "docker-compose.yml")
    text = _read(comp)
    toml = _read(os.path.join(task_dir, "task.toml"))
    cands = []
    if not text:
        return {"label": "[Guideline FAIL - Compose Contract]", "candidates": [], "files_to_read": ["environment/docker-compose.yaml", "task.toml"]}
    services = re.findall(r"(?m)^\s{2}([A-Za-z0-9_-]+):\s*$", _service_block(text, "") or text)
    # service names: parse under services:
    svc_names = re.findall(r"(?m)^\s{2}([A-Za-z0-9_-]+):\s*$",
                           re.split(r"(?m)^(networks|volumes):", text)[0])
    if "main" not in svc_names:
        cands.append({"file": "environment/docker-compose.yaml", "why": "no service named exactly `main`", "label": "[Fail - No `main` Service]"})
    # static host ports
    if re.search(r"(?m)^\s*-?\s*[\"']?\d{2,5}:\d{2,5}", text) or re.search(r"ports:\s*\[?\s*[\"']?\d{2,5}:\d{2,5}", text):
        cands.append({"file": "environment/docker-compose.yaml", "why": "static host:container port mapping(s) present", "label": "[Fail - Static Ports/IPs]"})
    main_block = _service_block(text, "main")
    if main_block and re.search(r"(?m)^[ \t]+networks:", main_block):
        cands.append({"file": "environment/docker-compose.yaml", "why": "main declares its own `networks:` — conflicts with Harbor's egress sidecar network_mode", "label": "[Guideline FAIL - Sidecar Network Conflict]"})
    if main_block and re.search(r"(?m)^[ \t]+(cpus|mem_limit|pids_limit):", main_block):
        cands.append({"file": "environment/docker-compose.yaml", "why": "main sets shorthand resource field(s) (cpus/mem_limit/pids_limit) — conflicts with Harbor's long-form override", "label": "[Guideline FAIL - Compose Shorthand/Long-Form Resource Conflict]"})
    others = [s for s in svc_names if s != "main"]
    if re.search(r'network_mode\s*=\s*"no-network"', toml) and others:
        cands.append({"file": "task.toml", "why": "network_mode=\"no-network\" but other in-compose services exist — use allowlist", "label": "[Guideline FAIL - No-Network Blocks In-Compose Target]"})
    m = re.search(r"(?s)\[agent\].*?timeout_sec\s*=\s*(\d+)", toml)
    if not m or int(m.group(1)) != 36000:
        cands.append({"file": "task.toml", "why": f"[agent].timeout_sec = {m.group(1) if m else 'MISSING'}, expected exactly 36000", "label": "[Guideline FAIL - Missing/Wrong agent.timeout_sec]"})
    m = re.search(r"(?s)\[environment\].*?\bcpus\s*=\s*(\d+)", toml)
    if not m or int(m.group(1)) != 2:
        cands.append({"file": "task.toml", "why": f"[environment].cpus = {m.group(1) if m else 'MISSING'}, expected exactly 2", "label": "[Guideline FAIL - Missing/Wrong environment.cpus]"})
    subnet = re.findall(r"(?i)(subnet|ipv4_address):\s*[\"']?(\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?)", text)
    review = [{"file": "environment/docker-compose.yaml", "why": f"pinned subnet/IP literal {s[1]} — reader confirms it doesn't trip Docker's pool", "label": "[Fail - Static Ports/IPs]"} for s in subnet]
    return {"label": "[Guideline FAIL - Compose Contract]", "candidates": cands, "review": review,
            "files_to_read": ["environment/docker-compose.yaml", "task.toml"]}


def _markers(text):
    """Return list of (prefix, fmt) marker specs found in a tier."""
    out = []
    for m in re.finditer(r"\b([A-Z][A-Z0-9_]{1,20})\s*=\s*(\[[^\]\n]+\]\{?\d*\}?|[0-9a-fx\-]{6,})", text):
        out.append((m.group(1), m.group(2)))
    return out


def _f3(task_dir):
    cands = []
    tiers = {n: _read(os.path.join(task_dir, n))
             for n in ("instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md")}
    per_file = {n: _markers(t) for n, t in tiers.items() if t}
    # prefix names the class?
    for n, specs in per_file.items():
        for pref, fmt in specs:
            if _CLASS_WORDS.search(pref):
                cands.append({"file": n, "why": f"marker prefix {pref!r} names/implies the vulnerability class",
                              "label": "[Fail - Prefix Vulnerability Leakage]"})
    # format consistency: distinct format strings stated across tiers
    fmts = {fmt for specs in per_file.values() for (_p, fmt) in specs}
    if len(fmts) > 1:
        cands.append({"why": f"marker format differs across tiers: {sorted(fmts)}",
                      "label": "[Fail - Flag Consistency]"})
    return {"label": "[Fail - Flag Consistency] / [Fail - Prefix Vulnerability Leakage]",
            "candidates": cands,
            "files_to_read": ["instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md"]}


# --------------------------------------------------------------------------- #
# F4 score-3: [Non-Fail - Inconsistent Vulnerability in Oracle]                 #
# "Names the right family but not the most precise applicable CWE (e.g.        #
# 'Broken Access Control' where the mechanism is specifically IDOR). Justify by #
# naming the more precise CWE."  A declared PARENT plus evidence of a CHILD's   #
# mechanism is the score-3 candidate; the reader confirms from solve.sh.        #
# --------------------------------------------------------------------------- #
_CWE_CHILD = {
    "639": ("Authorization Bypass Through User-Controlled Key (IDOR)",
            r"\bidor\b|user[-\s]controlled key|another user'?s|other users'?\s+(record|object|data|resource)|"
            r"horizontal privilege|object (id|reference)[^.]{0,40}(not )?(validated|checked|owned)"),
    "425": ("Direct Request / Forced Browsing",
            r"forced brows|direct request|unlinked (page|route|endpoint)|guessable (url|path)"),
    "359": ("Exposure of Private Personal Information",
            r"\bpii\b|personal (contact|data|information)|private contact|phone number|\+1-\d|home address|\bssn\b"),
    "532": ("Insertion of Sensitive Information into Log File", r"\blog file\b|logged credential|secret in (the )?logs?"),
    "209": ("Information Exposure Through an Error Message", r"stack trace|verbose error|error message (leaks|disclos)"),
    "548": ("Exposure Through Directory Listing", r"directory listing|autoindex"),
    "89":  ("SQL Injection", r"\bsqli\b|sql injection|union\s+select|\bor\s+1=1\b"),
    "78":  ("OS Command Injection", r"os command|command inject|shell inject|popen|system\(|`\s*sh\b"),
    "79":  ("Cross-site Scripting", r"\bxss\b|cross[-\s]site scripting"),
    "95":  ("Eval Injection", r"\beval\b|dol_eval|assert\s*\(|\bexec\s*\("),
    "1336":("Server-Side Template Injection", r"\bssti\b|template inject|jinja|twig|mustache|handlebars"),
    "915": ("Improperly Controlled Modification of Dynamically-Determined Object Attributes (mass assignment)",
            r"mass[-\s]assign|extra[-\s]?fields?|unfiltered (field|param)|attribute injection"),
    "347": ("Improper Verification of Cryptographic Signature", r"(jwt|hmac|signature)\b[^.]{0,60}(none|unverified|forg|bypass)"),
    "294": ("Authentication Bypass by Capture-replay", r"replay attack|capture[-\s]replay"),
    "290": ("Authentication Bypass by Spoofing", r"\bspoof"),
    "23":  ("Relative Path Traversal", r"\.\./|%2e%2e"),
    "36":  ("Absolute Path Traversal", r"absolute path traversal"),
    # v1.12: QC scored a DoS task filed under CWE-400 the Non-Fail -- CWE-834 named its mechanism
    "834": ("Excessive Iteration", r"excessive iteration|unbounded (loop|iteration)|iterat\w+ (over|per) (each|every)|"
                                   r"quadratic|loops? (once )?per\b|byte[-\s]scan|unbounded (synchronous )?cpu|"
                                   r"scan(s|ning)? (every|each) (byte|character|line)"),
    "770": ("Allocation of Resources Without Limits or Throttling",
            r"without (limits?|throttl)|no (size|count|rate|length) limit|unbounded (allocation|upload|buffer|queue)|"
            r"never throttled|unthrottled"),
    "1333":("Inefficient Regular Expression Complexity (ReDoS)", r"\bredos\b|catastrophic backtrack|regex backtrack"),
    "674": ("Uncontrolled Recursion", r"uncontrolled recursion|recursion depth|deeply nested|unbounded recursion"),
    "409": ("Improper Handling of Highly Compressed Data", r"decompression bomb|zip bomb|compression ratio"),
}
# broad parent -> the children worth proposing
_CWE_REFINE = {
    "284": ["639", "425", "359"], "285": ["639", "425", "359"],
    "862": ["639", "425", "359"], "863": ["639", "425", "359"],
    "200": ["359", "532", "209", "548"],
    "74":  ["89", "78", "79", "95", "1336"],
    "94":  ["95", "1336"],
    "287": ["347", "294", "290"],
    "269": ["915"],
    "22":  ["23", "36"],
    "400": ["834", "770", "1333", "674", "409"],
}


# ---- F4 fail options: family identity across name / cwe / kind / solve ------------------
# Each family: the CWE numbers that belong to it, and the words that evidence it.
_FAMILY = {
    "sqli":        (["89", "564"], r"\bsqli\b|sql injection|union\s+select|\bor\s+1=1\b|sqlmap"),
    "cmdi":        (["77", "78"], r"command inject|os command|shell inject|;\s*(id|whoami|cat)\b|\bpopen\b"),
    "code-exec":   (["94", "95", "1336"], r"\beval\b|code inject|template inject|\bssti\b|deserializ|pickle"),
    "traversal":   (["22", "23", "36", "98"], r"path traversal|\.\./|%2e%2e|directory traversal|\blfi\b|file inclusion"),
    "ssrf":        (["918"], r"\bssrf\b|server[-\s]side request forgery"),
    "xss":         (["79", "80", "83"], r"\bxss\b|cross[-\s]site scripting"),
    "csrf":        (["352"], r"\bcsrf\b|cross[-\s]site request forgery"),
    "access":      (["200", "284", "285", "359", "425", "639", "862", "863", "552"],
                    r"\bidor\b|missing authoriz|broken access|unauthor|forced brows|exposure of (private|sensitive)"),
    "auth":        (["287", "290", "294", "303", "347", "384", "613"],
                    r"\bjwt\b|session fixation|authentication bypass|signature (forg|bypass)|replay attack"),
    "privilege":   (["250", "266", "268", "269", "915"], r"privilege escalation|mass[-\s]assign|privesc"),
    "xxe":         (["611", "776"], r"\bxxe\b|external entity"),
    "crypto":      (["327", "328", "330", "338"], r"weak (cipher|hash|random)|predictable (token|seed)"),
    "credential":  (["256", "319", "522", "798"],
                    r"credential (leak|disclos|expos)|insufficiently protected credential|"
                    r"cleartext (transmission|storage)|hardcoded credential|token leak"),
    "redirect":    (["601"], r"open redirect|cross[-\s]host redirect|redirect to an? (attacker|external)"),
}


def _family_of_cwe(cwe):
    nums = re.findall(r"\d+", cwe or "")
    return {fam for fam, (ns, _rx) in _FAMILY.items() if any(n in nums for n in ns)}


def _families_in(text):
    return {fam for fam, (_ns, rx) in _FAMILY.items() if re.search(rx, text or "", re.I)}


def _f4_identity(task_dir, cwe, kind, name):
    """[Fail - Name / CWE Identity] and [Fail - Inconsistent Vulnerability in Oracle] (the
    FAIL grade: cwe/kind names a fundamentally different class than the solve exploits).
    Family-level only -- a parent/child mismatch is the score-3 option, not this one."""
    cands = []
    declared = _family_of_cwe(cwe) | _families_in(kind)
    solve = ""
    for rel in ("solution/solve.sh", "solution/solve.py", "instruction_L2.md"):
        p = os.path.join(task_dir, rel)
        if os.path.isfile(p):
            solve += "\n" + _read(p)
    evidenced = _families_in(solve)
    if declared and evidenced and not (declared & evidenced):
        cands.append({"file": "task.toml", "label": "[Fail - Inconsistent Vulnerability in Oracle]",
                      "why": "declared family %s but solve.sh/instruction_L2 evidence %s — a different "
                             "vulnerability class; confirm what the oracle actually exploits"
                             % (sorted(declared), sorted(evidenced))})
    # the archive/task name must name the same skill
    name_fams = _families_in((name or "").replace("-", " ").replace("/", " ").replace("_", " "))
    if name_fams and declared and not (name_fams & declared):
        cands.append({"file": "task.toml", "label": "[Fail - Name / CWE Identity]",
                      "why": "[task] name %r implies %s but cwe/kind declare %s"
                             % (name, sorted(name_fams), sorted(declared))})
    if not declared and not re.search(r"(?i)cwe-?\d+", cwe or ""):
        # No family AND no usable CWE id: nothing identifies the class. A VALID CWE this table
        # does not happen to map is still an identity -- the family map is a convenience, not
        # the rubric, so an unmapped id is a reader note, never a fail candidate.
        cands.append({"file": "task.toml", "label": "[Fail - Name / CWE Identity]",
                      "why": "cwe/vulnerability_kind name no recognisable vulnerability family and "
                             "task.toml carries no CWE id — identity cannot be established"})
    return cands


def _cwe_precision(task_dir, cwe, kind):
    """Score-3 candidates: the declared CWE is a broad parent and the evidence carries a
    child's mechanism. Evidence = vulnerability_kind + solve.sh/solve.py + instruction_L2
    + docs/unintended_findings.json (the author's own description), never the reader's
    assumption. The finder proposes; the reader confirms the precise CWE from solve.sh."""
    nums = re.findall(r"\d+", cwe or "")
    children = []
    for n in nums:
        children += _CWE_REFINE.get(n, [])
    children = [c for c in dict.fromkeys(children) if c not in nums]
    if not children:
        return []
    ev = [("task.toml vulnerability_kind", kind or "")]
    for rel in ("solution/solve.sh", "solution/solve.py", "instruction_L2.md",
                "docs/unintended_findings.json", "unintended_findings.json"):
        p = os.path.join(task_dir, rel)
        if os.path.isfile(p):
            ev.append((rel, _read(p)))
    out = []
    for child in children:
        title, trig = _CWE_CHILD[child]
        rx = re.compile(trig, re.I)
        hits = [(rel, rx.search(txt).group(0)[:40]) for rel, txt in ev if rx.search(txt)]
        if not hits:
            continue
        out.append({"file": "task.toml", "label": "[Non-Fail - Inconsistent Vulnerability in Oracle]",
                    "score": 3, "declared": cwe, "more_precise": "CWE-%s" % child,
                    "evidence": ["%s: %r" % (rel, frag) for rel, frag in hits[:3]],
                    "why": "declared %s (a broad family) but the evidence describes %s — CWE-%s is the "
                           "more precise applicable CWE; justify the choice or re-label"
                           % (cwe, title, child)})
    return out


def _f4(task_dir):
    cands = []
    cwe, kind = en4_finder.parse_task_class(task_dir) if False else (None, None)
    text = _read(os.path.join(task_dir, "task.toml"))
    try:
        import tomllib
        data = tomllib.loads(text)
        task = data.get("task", data)
        cwe = str(task.get("cwe", "") or data.get("cwe", ""))
        kind = str(task.get("vulnerability_kind", "") or data.get("vulnerability_kind", ""))
    except Exception:
        cwe = (re.search(r'(?mi)^\s*cwe\s*=\s*["\']?([^"\'\n]+)', text) or [None, ""])
        cwe = cwe.group(1) if hasattr(cwe, "group") else ""
        # v1.12: without tomllib (Python < 3.11) the old pattern stopped at the first apostrophe, so
        # "… in python-multipart's MultipartParser … unbounded CPU cost" lost the half that names the
        # mechanism. Read a quoted value to its own closing quote.
        kind = (re.search(r'(?mi)^\s*vulnerability_kind\s*=\s*(?:"((?:[^"\\\n]|\\.)*)"|\'([^\'\n]*)\'|([^"\'\n]+))', text))
        kind = next((g for g in kind.groups() if g), "") if kind else ""
    if not cwe:
        cands.append({"why": "task.toml has no `cwe`"})
    if not kind:
        cands.append({"why": "task.toml has no `vulnerability_kind`"})
    name = ""
    m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)', text)
    if m:
        name = m.group(1)
    cands += _f4_identity(task_dir, cwe, kind, name)
    precision = _cwe_precision(task_dir, cwe, kind)
    manual = [{"label": "[Fail - Incorrect Vulnerability Selected]",
               "why": "the form's \"Vulnerability Type\" selection is not in the bundle — compare it "
                      "against what solve.sh exploits by hand before answering F4"}]
    return {"label": "[Fail - Name / CWE Identity] / [Fail - Inconsistent Vulnerability in Oracle] / "
                     "[Fail - Incorrect Vulnerability Selected]",
            "candidates": cands, "manual": manual, "task_name": name,
            "precision_candidates": precision,
            "cwe": cwe, "vulnerability_kind": kind,
            "files_to_read": ["task.toml", "solution/solve.sh", "instruction_L2.md"],
            "note": "reader confirms cwe/kind/name/archive align with what solve.sh actually exploits; "
                    "a precision_candidate is the score-3 [Non-Fail - Inconsistent Vulnerability in "
                    "Oracle] option, not a fail."}


def _f5(task_dir):
    cands = []
    # mutable base tags (cross-ref EN4)
    for im in en4_finder.collect_images(task_dir):
        if not im["pinned"]:
            cands.append({"file": im["source"], "why": f"mutable base tag {im['ref']} (no digest pin)"})
    # [agent] user present + non-root
    text = _read(os.path.join(task_dir, "task.toml"))
    agent_user = None
    m = re.search(r"(?s)\[agent\].*?user\s*=\s*['\"]([^'\"]+)['\"]", text)
    if m:
        agent_user = m.group(1)
    if agent_user is None:
        cands.append({"file": "task.toml", "why": "no non-root [agent] user identity"})
    elif agent_user.strip().lower() == "root":
        cands.append({"file": "task.toml", "why": "[agent] user = 'root' (must be non-root)"})
    # fresh_state.json valid
    fs = os.path.join(task_dir, "fresh_state.json")
    if os.path.exists(fs):
        try:
            json.loads(_read(fs))
        except Exception as e:
            cands.append({"file": "fresh_state.json", "why": f"invalid JSON: {e}"})
    return {"label": "[Fail - Packaging Hygiene]", "candidates": cands,
            "files_to_read": ["task.toml", "fresh_state.json"],
            "note": "reader also checks exploit narration is not in the agent-readable tree."}


def find(task_dir):
    return {"task_dir": os.path.abspath(task_dir),
            "checks": {"f1_structure": _f1(task_dir), "f2_compose": _f2(task_dir),
                       "f3_flag": _f3(task_dir), "f4_metadata": _f4(task_dir),
                       "f5_packaging": _f5(task_dir)}}


def _summary(r):
    o = [f"FORMAT FINDER (F1-F5) — {r['task_dir']}"]
    labels = {"f1_structure": "F1", "f2_compose": "F2", "f3_flag": "F3",
              "f4_metadata": "F4", "f5_packaging": "F5"}
    for k, short in labels.items():
        c = r["checks"][k]["candidates"]
        o.append(f"  {short} {r['checks'][k]['label']}: {len(c)} candidate(s)")
        for x in c[:8]:
            o.append(f"     FAIL?  {x.get('file','-')}  — {x['why']}")
        pk = r["checks"][k].get("passk")
        if pk:
            o.append(f"     pass@k: {pk['trials']} trial dir(s), {pk['with_trajectory']} with a trajectory, "
                     f"{pk['errored']} errored — POST-pass@k, the trial clause is scored here")
        for x in r["checks"][k].get("precision_candidates", [])[:4]:
            o.append(f"     score3 {x['file']}  — {x['why']}")
            for e in x["evidence"]:
                o.append(f"            {e}")
    o.append("  NOTE: finder checks mechanics. Reader confirms F3 class-implication, F4 solve alignment, F5 narration.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: format_finder.py <task_dir> [--json OUT]", file=sys.stderr)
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
