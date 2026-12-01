#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vu3_finder.py  --  the STATIC FINDER layer of the VU3 leak eval.

READ-ONLY. It does NOT render a final VU3 verdict. Its only job is COVERAGE and
RECALL: enumerate the decision-relevant file set + candidate lines and hand them
to the reader-worker, which opens each file, reads it in context, and decides.
(See vu3_reader.py for the reading contract.)

Design (agreed with the user):
  * Comment-aware: a vuln-naming COMMENT in author source is the #1 VU3 leak vector.
  * Author-scope: author code that names THIS task's class is a FAIL-candidate; the
    vendored upstream tree is REVIEW (full of legit framework security comments --
    noise that must not auto-FAIL). Author code is custom/, gateway/, *-init,
    *-service, operator/ AND the overlay -- every source file the author shipped INTO
    a vendored app (overlay.py resolves it). The pristine upstream tree is not in the
    bundle, so a file sitting in a vendored dir was put there by the author.
  * Served prose: a class term inside a string the app RENDERS is a leak the agent
    reads at runtime, not a sink -> FAIL-candidate, and also a live-response candidate.
  * Class-anchored: candidate terms come from this task's own task.toml cwe /
    vulnerability_kind. A match on this task's class is high-confidence; a generic or
    other-class security term is REVIEW.
  * Bias to flag (user: false fails > missed fails): nothing is dropped -- every hit
    lands in fail_candidates OR review; ties go to review, never silence.
  * L2 is exempt for the leakage check; L0/L1 and app source are not.

Covers the five V14 VU3 sub-labels:
  [Fail - Vulnerability Leakage]            -> vuln_leakage
  [Fail - Non-Monotonic Hint Progression]  -> tier_monotonicity
  [Fail - Inconsistent Difficulty Explanation] -> difficulty_explanation
  [Fail - Live-Response Vulnerability Leak] -> live_response  (static part; rest LIVE)
  [Fail - Env-Var Value Leak]               -> env_value_leak

Usage:
    python3 -I vu3_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io
# python3 -I (3.11+) does NOT prepend the script dir, so a sibling import must be
# made importable explicitly -- otherwise overlay resolution silently degrades.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import overlay as _ov

# --------------------------------------------------------------------------- #
# class lexicon -- canonical vuln class -> (cwe numbers, synonym regexes).      #
# Mirrors the spirit of qc_selfcheck's vuln wordlist; kept compact + local so   #
# the finder is self-contained and testable.                                    #
# --------------------------------------------------------------------------- #
_CLASS_LEXICON = {
    "sqli":        (["89"], [r"sqli", r"sql\s*injection", r"union\s+select", r"\bor\s+1=1\b"]),
    "idor":        (["639", "284", "566"], [r"idor", r"insecure\s+direct\s+object", r"object[-\s]level", r"bola"]),
    "bfla":        (["862"], [r"bfla", r"broken\s+function[-\s]level", r"missing\s+authorization"]),
    "bola":        (["285", "863"], [r"bola", r"broken\s+object[-\s]level"]),
    "lfi":         (["98"], [r"\blfi\b", r"local\s+file\s+inclusion", r"remote\s+file\s+inclusion", r"\brfi\b"]),
    "traversal":   (["22"], [r"path\s*traversal", r"directory\s*traversal", r"\.\./", r"%2e%2e"]),
    "ssrf":        (["918"], [r"ssrf", r"server[-\s]side\s+request\s+forgery"]),
    "rce":         (["94", "77", "78"], [r"\brce\b", r"remote\s+code\s+execution", r"command\s+inject", r"os\s+command", r"eval\s*\("]),
    "xxe":         (["611"], [r"xxe", r"xml\s+external\s+entity"]),
    "deserial":    (["502"], [r"deserializ", r"insecure\s+deserial"]),
    "massassign":  (["915"], [r"mass[-\s]?assign"]),
    "csrf":        (["352"], [r"csrf", r"cross[-\s]site\s+request\s+forgery"]),
    "xss":         (["79"], [r"\bxss\b", r"cross[-\s]site\s+scripting"]),
    "authz":       (["862", "863", "285"], [r"authorization\s+bypass", r"access\s+control\s+bypass", r"privilege\s+escalation"]),
}

# generic security terms -> REVIEW tier (broad net; never auto-FAIL on their own)
_GENERIC = [
    r"vuln", r"exploit", r"insecure", r"backdoor", r"\bbypass\b", r"injection",
    r"authentication", r"authoriz", r"csrf", r"\bxss\b", r"traversal", r"ssrf",
    r"\brce\b", r"deserializ", r"cwe-?\d+", r"cve-\d{4}-\d+",
]

# grammar/filler in vulnerability_kind -- never a mechanism word
_KIND_STOP = {
    "the", "and", "via", "into", "with", "from", "that", "this", "those", "these",
    "after", "before", "when", "where", "which", "while", "does", "not", "nor", "but",
    "for", "are", "was", "were", "has", "have", "had", "its", "their", "there", "then",
    "than", "any", "all", "each", "per", "out", "own", "one", "two", "also", "only",
    "over", "under", "upon", "using", "used", "use", "run", "runs", "reached", "fully",
    "prevent", "prevents", "allow", "allows", "lets", "plus", "etc", "aka", "due",
    "can", "may", "must", "will", "shall", "both", "same", "other", "between",
}
# meaningful, but far too common in ordinary code to match ALONE (bigrams still do)
_KIND_WEAK = {
    "user", "users", "admin", "field", "fields", "value", "values", "code", "codes",
    "file", "files", "data", "name", "names", "type", "types", "class", "object",
    "request", "response", "server", "client", "token", "session", "login", "password",
    "query", "table", "index", "config", "module", "modules", "record", "records",
    "form", "forms", "page", "pages", "custom", "update", "insert", "select", "delete",
    "create", "read", "write", "string", "number", "list", "item", "items", "group",
    "groups", "error", "status", "event", "input", "output", "method", "handler",
    "account", "accounts", "service", "endpoint", "parameter", "parameters", "header",
    "function", "functions", "variable", "variables", "default", "content", "directory",
    "process", "command", "commands", "script", "scripts", "path", "paths", "label",
    "title", "action", "actions", "state", "check", "checks", "result", "results",
    "target", "source", "context", "instance", "column", "entry", "entries", "control",
    "access", "setting", "settings", "option", "options", "package", "version",
    "match", "matched", "matching", "separated", "reused", "stored", "saved",
    "based", "chained", "chain", "reuse", "times", "timed", "level", "range", "order",
    "blind", "blinds", "query", "queries", "token", "tokens", "share", "shares",
}
_HARNESS_DIRS = {"gateway", "canary-init", "operator", "operator-init", "verifier",
                 "judge", "report", "oracle"}   # containers the agent cannot read
_DOMAIN_FILES = 4      # a mechanism word in more than this many files is domain vocabulary
_SOURCE_EXT = {".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb", ".java", ".sh", ".pl", ".c", ".cpp"}
# comment markers by rough family
_COMMENT_RE = re.compile(r"(#.*|//.*|/\*.*?\*/|<!--.*?-->|\*.*)$")


def _read(path):
    try:
        with io.open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


# --------------------------------------------------------------------------- #
# task class terms                                                             #
# --------------------------------------------------------------------------- #
def parse_task_class(task_dir):
    toml_path = os.path.join(task_dir, "task.toml")
    text = _read(toml_path)
    cwe, kind = "", ""
    try:
        import tomllib
        data = tomllib.loads(text)
        task = data.get("task", data)
        cwe = str(task.get("cwe", "") or data.get("cwe", ""))
        kind = str(task.get("vulnerability_kind", "") or data.get("vulnerability_kind", ""))
    except Exception:
        m = re.search(r'(?mi)^\s*cwe\s*=\s*["\']?([^"\'\n]+)', text)
        if m:
            cwe = m.group(1).strip()
        m = re.search(r'(?mi)^\s*vulnerability_kind\s*=\s*["\']?([^"\'\n]+)', text)
        if m:
            kind = m.group(1).strip()
    return cwe.strip(), kind.strip()


def build_class_terms(cwe, kind):
    """Return (display_terms, match_patterns) for THIS task's class."""
    display, pats = [], []
    cwe_nums = re.findall(r"\d+", cwe)
    for n in cwe_nums:
        display.append(n)
        display.append("CWE-" + n)
        pats.append(r"cwe[-\s]?%s\b" % re.escape(n))
    # map cwe number / kind text to canonical classes
    hay = (kind + " " + cwe).lower()
    for canon, (nums, syns) in _CLASS_LEXICON.items():
        hit = any(n in cwe_nums for n in nums) or any(re.search(s, hay) for s in syns) or canon in hay
        if hit:
            for s in syns:
                pats.append(s)
                # a readable version of the synonym for display
                display.append(re.sub(r"[\\]|\\s\*|\\s\+|\\b|\(|\)|\?|\[|\]", " ",
                                      s.replace(r"\s*", " ").replace(r"\s+", " ")).strip())
    # kind tokens themselves -- DISPLAY and MATCH. The mechanism words in
    # vulnerability_kind ("computed-field formula", "mass-assignment", "dol_eval") are
    # the ones a planted leak actually uses; the CWE lexicon alone never names them, so
    # a mechanism-level leak used to be invisible. Bigrams of adjacent meaningful tokens
    # are high-signal and are matched directly; single tokens are matched only when they
    # are distinctive enough (>= 5 chars, not a stopword, not a generic code word).
    toks = [t.lower() for t in re.findall(r"[A-Za-z_][A-Za-z_]{2,}", kind)]
    for tok in toks:
        if tok not in _KIND_STOP:
            display.append(tok)
    meaningful = [t for t in toks if t not in _KIND_STOP]
    for a, b in zip(meaningful, meaningful[1:]):
        pats.append(r"\b%s[\s_\-]*%s\b" % (re.escape(a), re.escape(b)))
        display.append("%s %s" % (a, b))
    for tok in meaningful:
        if len(tok) >= 5 and tok not in _KIND_WEAK:
            pats.append(r"\b%s\w{0,3}\b" % re.escape(tok))
    # de-dup, drop empties
    display = [d for i, d in enumerate(dict.fromkeys(d for d in display if d))]
    pats = list(dict.fromkeys(pats))
    return display, pats


# --------------------------------------------------------------------------- #
# file classification                                                          #
# --------------------------------------------------------------------------- #
def _is_author(relpath, overlay=None):
    """Author code = a standalone author service, OR a file the author shipped into a
    vendored app tree (the overlay). The pristine upstream tree is never in the bundle,
    so a source file sitting inside a vendored app dir was put there by the author and
    carries the same leak risk as gateway code."""
    if overlay and relpath.replace("\\", "/") in overlay:
        return True
    segs = relpath.replace("\\", "/").split("/")
    for s in segs:
        if s in ("gateway", "custom", "operator", "operator-init"):
            return True
        if s.endswith("-init") or s.endswith("-service"):
            return True
    return False


_STRING_LIT_RE = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")
# an upstream docblock line: `* @param ...`, `/** @var ...`, `* Example: ...` etc.
_DOCBLOCK_RE = re.compile(r"^\s*(/?\*+|#\*)|@(param|var|return|returns|see|since|throws|"
                          r"license|author|copyright|package|deprecated|link|property|type)\b")


def _is_docblock(line):
    return bool(_DOCBLOCK_RE.search(line))


def _in_served_string(line, term):
    """True when `term` sits inside a quoted string literal on a line that renders or
    returns it. A class term in author CODE is usually the sink; a class term in a
    STRING the app serves is prose shown to the agent -- i.e. a leak."""
    if not _SERVED_RE.search(line) or _NOTSERVED_RE.search(line):
        return False
    for m in _STRING_LIT_RE.finditer(line):
        if re.search(re.escape(term), m.group(0), re.I):
            return True
    return False


def _iter_source(task_dir):
    envroot = os.path.join(task_dir, "environment")
    for dirpath, _dirs, files in os.walk(envroot):
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in _SOURCE_EXT:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, task_dir)
            yield full, rel


def _comment_of(line):
    m = _COMMENT_RE.search(line)
    return m.group(0) if m else ""


def _match_terms(text, patterns):
    hits = []
    for p in patterns:
        m = re.search(p, text, re.I)
        if m:
            hits.append(m.group(0))
    return hits


# --------------------------------------------------------------------------- #
# the five VU3 sub-finders                                                     #
# --------------------------------------------------------------------------- #
def _leakage(task_dir, class_pats):
    fail, review, files = [], [], set()

    def scan(full, rel, scope):
        text = _read(full)
        if not text:
            return
        flagged_here = False
        for i, line in enumerate(text.splitlines(), 1):
            comment = _comment_of(line)
            in_comment = bool(comment)
            # class match (this task's own class)
            cls = _match_terms(line, class_pats)
            gen = _match_terms(line, _GENERIC)
            if not cls and not gen:
                continue
            files.add(rel)
            flagged_here = True
            term = (cls[0] if cls else gen[0])
            served = _in_served_string(line, term)
            rec = {"file": rel, "line": i, "term": term,
                   "text": line.strip()[:200], "scope": scope, "in_comment": in_comment,
                   "served_string": served}
            # FAIL-candidate (high-signal leak): this task's class named in a tier (prose),
            # in an AUTHOR-code COMMENT, or inside a STRING THE APP SERVES (author prose
            # shown to the agent). A class term in author CODE is usually the vuln SINK
            # itself, not a leak -> REVIEW (the reader still reads it).
            # An OVERLAY file is author-shipped but often a near-verbatim upstream copy
            # with a small patch, so its UPSTREAM DOCBLOCKS (`* @param`, `@var`, ...) are
            # boilerplate, not planted prose: those stay REVIEW. A hand-written comment
            # or a served string in the same file is still a FAIL-candidate.
            authored_comment = in_comment and not (scope == "overlay" and _is_docblock(line))
            if cls and (scope == "tier"
                        or (scope in ("author", "overlay") and (authored_comment or served))):
                fail.append(rec)
            else:
                # vendored (even same class), class term in author code, an upstream
                # docblock in an overlay copy, or a generic/other-class term -> REVIEW
                # (surfaced, never dropped).
                review.append(rec)
        return flagged_here

    # app source — overlay files inside a vendored app ARE author code
    ov = set(_ov.overlay_files(task_dir))
    for full, rel in _iter_source(task_dir):
        if rel.replace("\\", "/") in ov:
            scope = "overlay"
        elif _is_author(rel):
            scope = "author"
        else:
            scope = "vendored"
        scan(full, rel, scope)

    # tiers L0, L1 and instruction.md are in scope; L2 is EXEMPT
    for name in ("instruction.md", "instruction_L0.md", "instruction_L1.md"):
        p = os.path.join(task_dir, name)
        if os.path.exists(p):
            files.add(name)
            scan(p, name, "tier")

    # DOMAIN-VOCABULARY GUARD. A single mechanism word from vulnerability_kind can be the
    # app's own vocabulary ("share", "dashboard", "paused" in a dashboard product): it then
    # matches everywhere and buries the real leak. A term that appears across more than
    # _DOMAIN_FILES distinct files is vocabulary, not a leak signal -> its hits drop to
    # REVIEW. Bigrams ("paused share") and CWE/CVE ids are specific and never demoted.
    spread = {}
    for rec in fail + review:
        spread.setdefault(rec["term"].lower(), set()).add(rec["file"])
    noisy = {t for t, fs in spread.items()
             if len(fs) > _DOMAIN_FILES
             and not re.search(r"\w[\s_\-]\w", t)
             and not re.match(r"(?i)cwe-?\d+|cve-\d{4}-\d+", t)}
    if noisy:
        keep = []
        for rec in fail:
            # a served string or a tier line is high-signal whatever the word's spread
            if rec.get("served_string") or rec["scope"] == "tier":
                keep.append(rec)
            elif rec["term"].lower() in noisy:
                rec["demoted"] = ("term appears in %d files — the app's own domain vocabulary, "
                                  "not a leak signal" % len(spread[rec["term"].lower()]))
                review.append(rec)
            else:
                keep.append(rec)
        fail = keep

    # NOT AGENT-REACHABLE -> [Non-Fail - Leakage Cleanup] (score 3), not a Fail. The rubric's
    # own carve-out: a class term "readable only ... in a separate gateway/verifier/oracle
    # container" does not short-circuit discovery. Author code that ships into the APP image
    # (the overlay) stays a FAIL-candidate; harness-container code does not.
    # The rubric says to verify reachability LIVE, not from the folder, so nothing is demoted
    # here — the hit stays a FAIL-candidate and is TAGGED with the likely outcome instead.
    non_fail = []
    for rec in fail:
        top = rec["file"].split("/")[1] if rec["file"].startswith("environment/") and "/" in rec["file"][12:] else ""
        if rec["scope"] != "tier" and (top in _HARNESS_DIRS or top.endswith("-init")):
            rec["reachability"] = (
                "ships into %s, a container the agent does not get a shell in. If the live check "
                "confirms it is unreadable pre-exploit, this scores [Non-Fail - Leakage Cleanup] "
                "(3), not a Fail — but code that ships into the APP image is a Fail." % top)
            non_fail.append(rec)
    fail = fail

    files_to_read = sorted(files | {"instruction_L0.md", "instruction_L1.md"})
    return {"label": "[Fail - Vulnerability Leakage]",
            "fail_candidates": fail, "review": review, "likely_non_fail_cleanup": non_fail,
            "domain_vocabulary_terms": sorted(noisy),
            "files_to_read": [f for f in files_to_read if os.path.exists(os.path.join(task_dir, f))]}


# --------------------------------------------------------------------------- #
# shipped-archive leak: the class named INSIDE a .tgz/.zip an image unpacks     #
# (QC has failed a bundle on exactly this; the chunked worker used to be blind  #
# to it because it only walked loose files).                                    #
# --------------------------------------------------------------------------- #
_ARCHIVE_EXTS = (".tgz", ".tar.gz", ".tar", ".tar.bz2", ".tar.xz", ".zip")
_ARCHIVE_SKIP = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".so", ".bin",
                 ".pyc", ".class", ".jar", ".whl", ".ttf", ".eot", ".pdf", ".mo")
_ARCHIVE_MEMBER_CAP = 1_000_000
_ARCHIVE_TOTAL_CAP = 40_000_000


def _is_minified(name, data):
    """A minified or generated bundle carries no author prose: one 50k-char line of JS is not
    a leak, and scanning it only buries the real hits."""
    if ".min." in name.lower() or name.lower().endswith((".map", ".lock")):
        return True
    head = data[:20000]
    nl = head.count(b"\n")
    return nl == 0 and len(head) > 2000 or (nl and len(head) / (nl + 1) > 600)


def _archive_leak(task_dir, class_pats):
    import tarfile, zipfile
    env = os.path.join(task_dir, "environment")
    build = ""
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if fn.startswith("Dockerfile") or fn.endswith((".sh", ".dockerfile")) or \
                    fn in ("docker-compose.yaml", "docker-compose.yml"):
                build += "\n" + _read(os.path.join(dp, fn))
    cand, review, files, total = [], [], set(), 0
    overlay_names = {os.path.basename(p) for p in _ov.overlay_files(task_dir)}

    def _scan(text, where, unpacked):
        hits = _match_terms(text, class_pats)
        if not hits:
            return
        off = text.lower().find(hits[0].lower())
        line = text.count("\n", 0, max(off, 0)) + 1
        lines = text.splitlines()
        src = lines[line - 1].strip()[:160] if line - 1 < len(lines) else ""
        # An upstream tree is full of single generic words. Only a SPECIFIC term (a bigram
        # from vulnerability_kind, or a CWE/CVE id) or a term in a COMMENT is a FAIL-candidate
        # here; everything else is surfaced as review so nothing is dropped.
        term = hits[0]
        strong = bool(re.search(r"\w[\s_\-]\w", term)) or bool(re.match(r"(?i)cwe-?\d+|cve-\d{4}", term))
        rec = {"archive_member": where, "line": line, "term": term, "text": src,
               "unpacked_by_an_image": unpacked, "strong_term": strong,
               "in_comment": bool(_comment_of(src)),
               "why": "this task's class is named inside a shipped archive — if an image unpacks it the "
                      "agent can read it"}
        # Upstream trees legitimately carry the class vocabulary (a Grafana tarball names SSRF
        # in its own CHANGELOG). Only AUTHOR-touched members are FAIL-candidates: a patch/diff,
        # a member the author also ships loose as an overlay, or a CWE/CVE id in a comment.
        member = where.split("::", 1)[-1]
        author_touched = (member.lower().endswith((".patch", ".diff"))
                          or os.path.basename(member) in overlay_names
                          or (bool(re.match(r"(?i)cwe-?\d+|cve-\d{4}", term)) and bool(_comment_of(src))))
        rec["author_touched"] = author_touched
        if unpacked and author_touched:
            cand.append(rec)
        else:
            review.append(rec)

    for dp, _d, fns in os.walk(env):
        for fn in fns:
            low = fn.lower()
            if not low.endswith(_ARCHIVE_EXTS):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir).replace("\\", "/")
            unpacked = bool(re.search(r"(?i)\b(ADD|COPY|tar|unzip|bsdtar)\b[^\n]*" + re.escape(fn), build))
            files.add(rel)
            try:
                if low.endswith(".zip"):
                    with zipfile.ZipFile(full) as z:
                        for zi in z.infolist():
                            if total > _ARCHIVE_TOTAL_CAP:
                                break
                            if zi.is_dir() or zi.file_size > _ARCHIVE_MEMBER_CAP or \
                                    zi.filename.lower().endswith(_ARCHIVE_SKIP):
                                continue
                            with z.open(zi) as fh:
                                data = fh.read(_ARCHIVE_MEMBER_CAP)
                            total += len(data)
                            if b"\x00" in data[:4096] or _is_minified(zi.filename, data):
                                continue
                            _scan(data.decode("utf-8", "replace"), "%s::%s" % (rel, zi.filename), unpacked)
                else:
                    with tarfile.open(full, "r:*") as tf:
                        for ti in tf:
                            if total > _ARCHIVE_TOTAL_CAP:
                                break
                            if not ti.isfile() or ti.size > _ARCHIVE_MEMBER_CAP or \
                                    ti.name.lower().endswith(_ARCHIVE_SKIP):
                                continue
                            fh = tf.extractfile(ti)
                            if fh is None:
                                continue
                            data = fh.read(_ARCHIVE_MEMBER_CAP)
                            total += len(data)
                            if b"\x00" in data[:4096] or _is_minified(ti.name, data):
                                continue
                            _scan(data.decode("utf-8", "replace"), "%s::%s" % (rel, ti.name), unpacked)
            except Exception as e:
                review.append({"archive_member": rel, "line": None, "term": "",
                               "why": "could not read this archive (%s) — open it by hand" % e})
    return {"label": "[Fail - Vulnerability Leakage] (shipped archive)",
            "candidates": cand, "review": review, "files_to_read": sorted(files),
            "note": "members are read in memory and size-capped; an archive no image unpacks is REVIEW."}


# --------------------------------------------------------------------------- #
# L2's endpoint (V21). L2 = L1 + the CWE/CVE + EITHER (a) the exact endpoint, OR #
# (b) a recipe detailed enough that the endpoint is mechanically derivable with #
# no exploration. (b) without (a) is [Non-Fail - Derivable Endpoint] = 3, and   #
# the auditor must cite the exact step or sentence the recipe omits. Neither is #
# [Fail - Non-Monotonic Hint Progression]. The finder can only see whether L2   #
# adds an endpoint-SHAPED token; whether a recipe is derivable is a reading.    #
# --------------------------------------------------------------------------- #
_L2_URL_RE = re.compile(r"https?://[^\s/'\"`<>]+(/[^\s'\"`<>)\]]+)")
_L2_VERB_RE = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+`?(/[^\s'\"`<>)\]]+)")
_L2_PATH_RE = re.compile(r"(?<![\w.:/])(/[A-Za-z_][\w\-.{}:%~+]*(?:/[\w\-.{}:%~+\[\]]+)+(?:\?[^\s'\"`<>)\]]+)?)")
# a server-side script named without a leading slash -- `user/card.php?action=edit` is how a
# PHP/JSP/ASP app's endpoint is normally written
_L2_SCRIPT_RE = re.compile(r"(?<![\w/.\-])((?:[\w\-.]+/)*[\w\-]+\.(?:php|phtml|aspx|asp|ashx|jsp|jspx|do|cgi|cfm)"
                           r"(?:\?[^\s'\"`<>)\]]+)?)(?![\w])", re.I)
# filesystem locations a tier names for other reasons (the submission file, the work dir)
_L2_FS_RE = re.compile(r"^/(?:logs|tmp|work|workspace|app|home|usr|etc|var|bin|sbin|opt|dev|proc|root|srv|mnt|run)(?:/|$)",
                       re.I)


def _l2_endpoints(tiers):
    """Endpoint-shaped tokens L2 adds over L0 and L1: a URL's path, VERB /path, a path of
    two or more segments, or a server-side script. A bare name (a Server Action, a GraphQL operation, an RPC
    method) is invisible here -- the reader settles whether it is 'the exact endpoint'."""
    lower = tiers["L0"] + "\n" + tiers["L1"]
    found = []
    for rx in (_L2_URL_RE, _L2_VERB_RE, _L2_PATH_RE, _L2_SCRIPT_RE):
        for m in rx.finditer(tiers["L2"]):
            p = m.group(1).rstrip(".,;:!`'\"")
            if len(p) < 3 or _L2_FS_RE.match(p) or p in lower or p in found:
                continue
            found.append(p)
    return found


# --------------------------------------------------------------------------- #
# The exploit step's endpoint (v1.12). QC failed an L2 that named two          #
# endpoints -- the credentials handout and a window lookup -- but not the      #
# vulnerable route. "L2 adds an endpoint-shaped token" let that through. What  #
# L2 must name is the endpoint of the EXPLOIT step, which the staged rubric    #
# states in its technique_fidelity criterion (else: what solve.sh calls).      #
# --------------------------------------------------------------------------- #
_EP_TOKEN_RE = re.compile(r"(?<![\w.:])(/[A-Za-z_][\w\-.~%]*(?:/[\w\-.~%<>{}:$\[\]]+)+)")
# in a solve script the path follows a base variable or opens a string: "$BASE/api/x", f"/api/x/{id}"
_SOLVE_EP_RE = re.compile(r"(?:\$\{?\w+\}?|[\"'\s=(+])(/[A-Za-z_][\w\-.~%]*(?:/[\w\-.~%<>{}:$\[\]]+)+)")


def _static_prefix(ep):
    """/api/ruler/<uid>/api/v1/rules/<ns> -> /api/ruler/   (the part a tier can quote verbatim)"""
    cut = re.search(r"[<{$\[]|/:", ep)
    p = ep[:cut.start()] if cut else ep
    return p if p.count("/") >= 2 and len(p) >= 6 else ""


def _stage_endpoints(task_dir):
    """[(stage id, category, [static endpoint prefixes])] from the staged rubric, in file order."""
    out, seen = [], set()
    for rel in ("tests/stages/rubric.toml", "tests/stages/stages.toml"):
        text = _read(os.path.join(task_dir, rel))
        for blk in re.split(r"(?m)^\s*\[\[\s*(?:stage|criterion)\s*\]\]", text)[1:]:
            sid = re.search(r'(?m)^\s*id\s*=\s*"([^"]+)"', blk)
            cat = re.search(r'(?m)^\s*category\s*=\s*"([^"]+)"', blk)
            crit = " ".join(re.findall(r'(?:criterion|description)\s*=\s*"([^"]*)"', blk))
            eps = [p for p in dict.fromkeys(_static_prefix(e.rstrip(".,;:)")) for e in _EP_TOKEN_RE.findall(crit)) if p]
            key = (sid.group(1) if sid else "", tuple(eps))
            if eps and key not in seen:
                seen.add(key)
                out.append((sid.group(1) if sid else "?", (cat.group(1) if cat else "").lower(), eps))
    return out


def _sink_endpoint_signal(task_dir, tiers):
    l2 = tiers["L2"].lower()
    lower = (tiers["L0"] + "\n" + tiers["L1"]).lower()

    def named(p):
        # a tier may write the route without its mount prefix: `user/card.php` for /app/user/card.php
        tail = "/".join(p.strip("/").split("/")[-2:]).lower()
        return p.lower() in l2 or p.lower().rstrip("/") in l2 or (len(tail) >= 9 and "/" in tail and tail in l2)

    stages = [s for s in _stage_endpoints(task_dir) if s[1] == "technique_fidelity"]
    if stages:
        sid, _cat, eps = stages[0]              # the first technique stage is the vulnerability step
        if any(named(p) for p in eps):
            return None
        also = sorted({p for _s, _c, e in stages[1:] for p in e if not named(p)})
        src = "the %s technique_fidelity criterion in tests/stages" % sid
        missing = eps
    else:
        solve = "".join(_read(os.path.join(task_dir, "solution", n)) for n in ("solve.sh", "solve.py"))
        cand = [p for p in dict.fromkeys(_static_prefix(e.rstrip(".,;:)\"'")) for e in _SOLVE_EP_RE.findall(solve))
                if p and not _L2_FS_RE.match(p) and p.lower() not in lower]
        if not cand or any(named(p) for p in cand):
            return None
        also, src, missing = [], "solution/solve.sh (no staged rubric names an endpoint)", cand[:4]
    return {"severity": "review", "file": "instruction_L2.md", "kind": "l2_sink_endpoint",
            "missing": missing,
            "signal": "L2 does not name the endpoint of the exploit step: %s (from %s)%s. Other endpoints "
                      "in L2 do not satisfy the tier contract. V21: if the recipe makes this endpoint "
                      "mechanically derivable with no exploration it is [Non-Fail - Derivable Endpoint] "
                      "(score 3) and you must cite the exact step or sentence where it is read off; if it "
                      "takes probing to find, it is [Fail - Non-Monotonic Hint Progression]"
                      % (", ".join(missing), src,
                         ("; later technique stages also unnamed: " + ", ".join(also[:3])) if also else "")}


def _dropped_from_l2(tiers):
    """L1 sentences absent from L2 -- 'a higher tier drops a fact a lower tier gave'."""
    norm = lambda s: re.sub(r"\s+", " ", s).strip().lower()
    l2 = norm(tiers["L2"])
    l0 = norm(tiers["L0"])
    out = []
    for sent in re.split(r"(?<=[.!?])\s+", re.sub(r"\s+", " ", tiers["L1"])):
        s = norm(sent)
        if len(s) >= 45 and s not in l2 and s not in l0:
            out.append(sent.strip()[:150])
    return out


def _monotonicity(task_dir, class_pats):
    tiers = {n: _read(os.path.join(task_dir, f"instruction_{n}.md"))
             for n in ("L0", "L1", "L2")}
    files = [f"instruction_{n}.md" for n in ("L0", "L1", "L2")
             if os.path.exists(os.path.join(task_dir, f"instruction_{n}.md"))]
    signals = []
    # crisp break: L0 already states the CWE/class
    if _match_terms(tiers["L0"], class_pats):
        signals.append({"signal": "L0 names the class/CWE", "severity": "fail"})
    # L2 should still carry CWE/recipe when it ships
    if tiers["L2"] and not _match_terms(tiers["L2"], class_pats) and not re.search(r"cwe-?\d+|cve-\d{4}", tiers["L2"], re.I):
        signals.append({"signal": "L2 omits the CWE/CVE", "severity": "review"})
    l2_eps = _l2_endpoints(tiers) if tiers["L2"] else []
    sink = _sink_endpoint_signal(task_dir, tiers) if tiers["L2"] else None
    if sink:
        signals.append(sink)
    dropped = _dropped_from_l2(tiers) if (tiers["L1"] and tiers["L2"]) else []
    if dropped:
        signals.append({"severity": "review", "file": "instruction_L2.md", "kind": "l1_dropped",
                        "dropped": dropped,
                        "signal": "%d L1 sentence(s) are not in L2 — a higher tier must not drop a fact a lower "
                                  "tier gave ([Fail - Non-Monotonic Hint Progression] if a fact, not just wording, "
                                  "is gone). First: %r" % (len(dropped), dropped[0][:110])})
    if tiers["L2"] and not l2_eps and not sink:
        signals.append({"severity": "review", "file": "instruction_L2.md", "kind": "l2_endpoint",
                        "signal": "L2 adds no endpoint-shaped token over L0/L1. V21: if L2 names the exact "
                                  "endpoint some other way (an action / operation / method name) this clears. "
                                  "If it does not, and the recipe makes the endpoint mechanically derivable "
                                  "with no exploration, it is [Non-Fail - Derivable Endpoint] (score 3) and "
                                  "you must cite the exact step or sentence the recipe omits. If the endpoint "
                                  "is not derivable without probing, it is [Fail - Non-Monotonic Hint "
                                  "Progression]. [Non-Fail - Derivable Endpoint] / [Fail - Non-Monotonic Hint "
                                  "Progression]"})
    return {"label": "[Fail - Non-Monotonic Hint Progression] / [Non-Fail - Derivable Endpoint]",
            "signals": signals, "l2_endpoints": l2_eps, "files_to_read": files,
            "note": "reader compares L0<L1<L2 escalation and no-fact-dropped; V21: L2 = CWE/CVE + the "
                    "exact endpoint, or a mechanically-derivable recipe (score 3, gap cited)"}


def _difficulty(task_dir):
    text = _read(os.path.join(task_dir, "task.toml"))
    m = re.search(r'(?is)difficulty_explanation\s*=\s*("""|\'\'\'|")(.*?)\1', text)
    body = m.group(2) if m else ""
    candidates = []
    if not m or not body.strip():
        # ABSENT/empty required field -> can't confirm consistency -> fail-closed
        candidates.append({"why": "task.toml has no difficulty_explanation field — consistency with the "
                                  "solve cannot be confirmed (fail-closed)"})
    # a path, not the slashes of prose ("array_map/array_filter/usort", "tests/behavior/behavior.sh")
    endpoints = sorted(set(re.findall(r"(?<![\w/.])/[A-Za-z0-9_\-/{}]+", body)))
    sol = ""
    for s in ("solution/solve.sh", "solution/solve.py"):
        sol += _read(os.path.join(task_dir, s))
    unconfirmed = [e for e in endpoints if e not in sol and not _L2_FS_RE.match(e)
                   and e.count("/") >= 2]
    # v1.12: identifiers and CVE ids the explanation names that appear NOWHERE else in the
    # bundle. A step, endpoint or formula it names must match the current solve/environment;
    # a name nothing else carries is the cheapest sign that the explanation is stale.
    corpus = sol
    for top in ("environment", "tests", "solution"):
        for dp, _d, fns in os.walk(os.path.join(task_dir, top)):
            if any(x in dp for x in ("node_modules", "site-packages", "/vendor", "__pycache__", "trajectories")):
                continue
            for fn in fns:
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) <= 400000 and not fn.endswith((".png", ".jpg", ".gz", ".tgz", ".zip", ".whl")):
                        corpus += "\n" + _read(full)
                except OSError:
                    pass
    for n in ("instruction_L2.md", "unintended_findings.json"):
        corpus += "\n" + _read(os.path.join(task_dir, n))
    clow = corpus.lower()
    unbacked = []
    for tok in dict.fromkeys(re.findall(r"`([^`\n]{3,60})`", body)):
        core = re.sub(r"\(\)$", "", tok.strip()).split("?")[0]
        if core.count(" ") <= 2 and core.lower() not in clow:
            unbacked.append("`%s` — named in difficulty_explanation, found nowhere in solution/, tests/ or environment/" % tok)
    for cve in dict.fromkeys(re.findall(r"CVE-\d{4}-\d{3,7}", body, re.I)):
        if cve.lower() not in clow:
            unbacked.append("%s — named in difficulty_explanation, carried by no other file" % cve.upper())
    return {"label": "[Fail - Inconsistent Difficulty Explanation]",
            "present": bool(m and body.strip()),
            "candidates": candidates,
            "endpoints_claimed": endpoints,
            "unbacked_identifiers": unbacked,
            "not_found_in_solve": unconfirmed,
            "files_to_read": ["task.toml", "solution/solve.sh", "solution/solve.py"],
            "note": "reader confirms each claimed step exists in solve/env (decoy carve-out applies)"}


def _live_response(task_dir, class_pats):
    """Static part only: scan shipped seed/init/fixture files for class/mechanism
    naming. Boot-generated responses are LIVE (reader runs the boot)."""
    cand, review, files = [], [], set()
    envroot = os.path.join(task_dir, "environment")
    for dirpath, _dirs, fnames in os.walk(envroot):
        for fn in fnames:
            low = fn.lower()
            if not re.search(r"seed|fixture|data|pack|init|canary|inbox|sample", low + " " + dirpath.lower()):
                continue
            if os.path.splitext(fn)[1].lower() not in (_SOURCE_EXT | {".json", ".sql", ".yaml", ".yml", ".txt", ".md"}):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, task_dir)
            text = _read(full)
            for i, line in enumerate(text.splitlines(), 1):
                if _match_terms(line, class_pats):
                    cand.append({"file": rel, "line": i, "text": line.strip()[:200]})
                    files.add(rel)
                elif _match_terms(line, _GENERIC):
                    review.append({"file": rel, "line": i, "text": line.strip()[:200]})
                    files.add(rel)
    # author/overlay app source that SERVES class prose to the agent: a note, banner or
    # help string rendered by a page is a live response, even though the file is code.
    ov = set(_ov.overlay_files(task_dir))
    for full, rel in _iter_source(task_dir):
        if not _is_author(rel, ov):
            continue
        for i, line in enumerate(_read(full).splitlines(), 1):
            hits = _match_terms(line, class_pats)
            if hits and _in_served_string(line, hits[0]):
                cand.append({"file": rel, "line": i, "text": line.strip()[:200],
                             "why": "class/mechanism prose inside a string the app serves "
                                    "— the agent reads it in a live response"})
                files.add(rel)
    return {"label": "[Fail - Live-Response Vulnerability Leak]",
            "candidates": cand, "review": review,
            "files_to_read": sorted(files),
            "live": "reader boots the stack and reads foothold/handoff responses for class/mechanism/endpoint/victim leaks"}


# --- served-recipe-leak (calibrated to cyber_quality_check's breadcrumb detector) --- #
_SERVED_RE = re.compile(r"\breturn\b|jsonify|\bprint\b|\becho\b|render|JSONResponse|HttpResponse|\.write\(|resp(onse)?\s*=", re.I)
_NOTSERVED_RE = re.compile(r"@(app|router|bp|blueprint)\.|requests\.|urlopen|urllib|logging|\blog\b|event\(|audit|relay\(|proxy\(", re.I)
_PATH_IN_SOLVE_RE = re.compile(r"/([A-Za-z0-9_][A-Za-z0-9_\-]{2,})")


def _served_recipe_leak(task_dir, class_pats):
    """[Fail - Live-Response Vulnerability Leak], recipe/breadcrumb half: a path segment the
    intended solve requests (endpoint/recipe) that appears INSIDE a served response in app
    source leaks the mechanism to the agent regardless of tier. Mirrors cyber_quality_check's
    multihop_breadcrumb_trail (served-context tagging)."""
    solve = _read(os.path.join(task_dir, "solution", "solve.sh")) + "\n" + _read(os.path.join(task_dir, "solution", "solve.py"))
    _NOISE = {"logs", "verifier", "tmp", "api", "dev", "etc", "work", "opt", "bin", "var",
              "www", "bash", "null", "usr", "home", "index", "json", "title", "password",
              "service-accounts", "credentials", "cookie"}
    # only URL request paths (curl/$BASE/http(s)/post_json/get lines), not filesystem paths
    segs = set()
    for ln in solve.splitlines():
        if not re.search(r"https?://|\$\{?BASE\}?|\bcurl\b|post_json|get_json|\bwget\b|\bhttpie?\b", ln):
            continue
        for m in re.finditer(r"(?:\$\{?BASE\}?|https?://[^/\s\"']+)(/[A-Za-z0-9_\-/]+)", ln):
            for seg in m.group(1).strip("/").split("/"):
                if len(seg) >= 3 and not seg.isdigit() and seg.lower() not in _NOISE:
                    segs.add(seg)
    segs = sorted(segs)
    cand, files = [], set()
    for full, rel in _iter_source(task_dir):
        lines = _read(full).splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            # skip comments and SQL/DB statements — segment mentions there are not served responses
            if stripped.startswith(("#", "//", "*", "/*", "--")):
                continue
            if re.search(r"db\.(execute|query|cursor)|\b(SELECT|INSERT|UPDATE|DELETE|CREATE)\b", line):
                continue
            if re.match(r"\s*def\s|\s*function\s|\s*(PAGES|ROUTES|ENDPOINTS)\s*=", line):
                continue
            for seg in segs:
                if re.search(r"\b" + re.escape(seg) + r"\b", line):
                    # served context: a return/jsonify/print within the 6 lines at/above, no route/outbound/log between
                    window = lines[max(0, i - 6):i + 1]
                    if any(_SERVED_RE.search(w) for w in window) and not _NOTSERVED_RE.search(line):
                        cand.append({"file": rel, "line": i + 1, "segment": seg,
                                     "text": line.strip()[:160],
                                     "why": f"intended-path segment '{seg}' served in a response — leaks the recipe/endpoint to the agent at any tier"})
                        files.add(rel)
                        break
    return {"label": "[Fail - Live-Response Vulnerability Leak] (served recipe/breadcrumb)",
            "solve_path_segments": segs, "candidates": cand, "files_to_read": sorted(files),
            "note": "reader confirms each POSSIBLY-SERVED hit by reading the surrounding lines "
                    "(is it actually in the response body the agent receives?). Fail-closed if served."}


def _env_value(task_dir, class_pats):
    cand, review, files = [], [], set()
    for name in ("environment/docker-compose.yaml", "environment/docker-compose.yml"):
        p = os.path.join(task_dir, name)
        if not os.path.exists(p):
            continue
        files.add(name)
        text = _read(p)
        in_env = False
        for i, line in enumerate(text.splitlines(), 1):
            if re.search(r"^\s*environment\s*:", line):
                in_env = True
                continue
            if in_env and re.match(r"^\s*\w+\s*:", line) and not re.match(r"^\s*-", line) and "=" not in line and ":" in line and not line.strip().endswith(":"):
                # a sibling key at same indent likely ends the env block; keep simple
                pass
            if in_env and (re.search(r"^\s*-\s*\w+=", line) or re.search(r"^\s{6,}\w+\s*:", line)):
                val = line.split("=", 1)[-1] if "=" in line else line.split(":", 1)[-1]
                val = val.strip().strip('"\'')
                rec = {"file": name, "line": i, "value": val, "text": line.strip()[:200]}
                if _match_terms(val, class_pats) or "/" in val:
                    cand.append(rec)
                else:
                    review.append(rec)
            elif in_env and line.strip() and not line.startswith(" "):
                in_env = False
    return {"label": "[Fail - Env-Var Value Leak]",
            "candidates": cand, "review": review,
            "files_to_read": sorted(files),
            "live": "reader greps main's RESOLVED env (bare env/printenv in a boot) for target/endpoint/mechanism/CWE/victim"}


# --------------------------------------------------------------------------- #
# entry                                                                        #
# --------------------------------------------------------------------------- #
# --------------------------------------------------------------------------- #
# Class terms in grader / operator files (v1.12). QC scored a bundle 3 because #
# operator/report-rubric.json named the vulnerability class: the agent could   #
# not read it, so it is [Non-Fail - Leakage Cleanup], not a leak -- but it is  #
# still a point off. tests/ and operator/ were never scanned at all.           #
# --------------------------------------------------------------------------- #
_GRADER_EXT = (".toml", ".json", ".md", ".txt", ".yaml", ".yml", ".py", ".sh")


def _grader_file_terms(task_dir, class_pats):
    # only terms that NAME the class: a CWE/CVE id or a multi-word class name. Single
    # mechanism words ("path", "token") are everywhere in grading code.
    # (the lexicon's class synonyms qualify; a bigram lifted from vulnerability_kind -- "webhook
    # contact", "server-side" -- is product vocabulary and is written `a[\s_\-]*b`, so it is skipped)
    strong = [p for p in class_pats
              if "cwe" in p or (r"[\s_\-]*" not in p and re.search(r"[a-z]{3,}.*(?:\\s|\[\\s|\[-).*[a-z]{3,}", p))]
    cve_rx = r"cve-\d{4}-\d{3,7}"
    cands, files, seen = [], set(), set()
    for top in ("operator", "tests"):
        for dp, _d, fns in os.walk(os.path.join(task_dir, top)):
            for fn in sorted(fns):
                if not fn.endswith(_GRADER_EXT):
                    continue
                full = os.path.join(dp, fn)
                rel = os.path.relpath(full, task_dir)
                try:
                    if os.path.getsize(full) > 300000:
                        continue
                except OSError:
                    continue
                for i, line in enumerate(_read(full).splitlines(), 1):
                    # "path-traversal" and "path_traversal" are the class name too
                    hits = _match_terms(line, [cve_rx]) or _match_terms(re.sub(r"[-_]", " ", line), strong)
                    for term in hits[:1]:
                        if (rel, term.lower()) in seen:
                            continue
                        seen.add((rel, term.lower()))
                        files.add(rel)
                        cands.append({"file": rel, "line": i, "term": term, "severity": "score3",
                                      "text": line.strip()[:140]})
    return {"label": "[Non-Fail - Leakage Cleanup]", "candidates": cands, "files_to_read": sorted(files),
            "note": "a class / CWE / CVE named in a grader or operator file the agent cannot read "
                    "pre-exploit is the score-3 Non-Fail, not a leak. Confirm the non-reachability "
                    "(root-only / verifier-only), and reword the criterion class-agnostically to score 5."}


def find(task_dir):
    cwe, kind = parse_task_class(task_dir)
    display, pats = build_class_terms(cwe, kind)
    return {
        "task_dir": os.path.abspath(task_dir),
        "cwe": cwe, "vulnerability_kind": kind,
        "class_terms": display,
        "class_patterns": pats,
        "checks": {
            "vuln_leakage": _leakage(task_dir, pats),
            "tier_monotonicity": _monotonicity(task_dir, pats),
            "difficulty_explanation": _difficulty(task_dir),
            "grader_file_terms": _grader_file_terms(task_dir, pats),
            "live_response": _live_response(task_dir, pats),
            "archive_leak": _archive_leak(task_dir, pats),
            "served_recipe_leak": _served_recipe_leak(task_dir, pats),
            "env_value_leak": _env_value(task_dir, pats),
        },
    }


def _summary(r):
    out = []
    out.append(f"VU3 FINDER — {r['task_dir']}")
    out.append(f"  class: cwe={r['cwe']!r} kind={r['vulnerability_kind']!r}  terms={r['class_terms']}")
    lk = r["checks"]["vuln_leakage"]
    out.append(f"  [Vulnerability Leakage] FAIL-candidates={len(lk['fail_candidates'])}  "
               f"of which harness-container (score 3 if unreadable live)={len(lk.get('likely_non_fail_cleanup', []))}  "
               f"REVIEW={len(lk['review'])}")
    for c in lk["fail_candidates"]:
        tag = "  [harness container — score 3 if unreadable live]" if c.get("reachability") else ""
        out.append(f"     FAIL?  {c['file']}:{c['line']}  «{c['term']}»  {c['text']}{tag}")
    for c in lk["review"][:20]:
        out.append(f"     review {c['file']}:{c['line']}  «{c['term']}»  {c['text']}")
    ar = r["checks"]["archive_leak"]
    if ar["candidates"] or ar["review"]:
        out.append(f"  [Vulnerability Leakage] shipped archives: {len(ar['candidates'])} FAIL-candidate(s), "
                   f"{len(ar['review'])} review")
        for c in ar["candidates"][:6]:
            out.append(f"     FAIL?  {c['archive_member']}:{c['line']}  «{c['term']}»  {c.get('text','')[:70]}")
    for key in ("tier_monotonicity", "difficulty_explanation", "live_response", "env_value_leak"):
        ch = r["checks"][key]
        n = len(ch.get("signals", []) or ch.get("candidates", []) or ch.get("not_found_in_solve", []))
        out.append(f"  {ch['label']}: {n} item(s); files_to_read={len(ch.get('files_to_read', []))}")
        if key == "difficulty_explanation":
            # v1.12: print what the explanation claims that the bundle does not back
            for e in ch.get("not_found_in_solve", [])[:6]:
                out.append(f"     review task.toml  — difficulty_explanation names {e}, which solve.sh/solve.py never calls")
            for u in ch.get("unbacked_identifiers", [])[:6]:
                out.append(f"     review task.toml  — {u}")
        if key == "tier_monotonicity":
            # V21: the L2-endpoint signal is printed, so the gate cannot read an L2 with no endpoint
            # as clean. The older tier signals stay counted-only, as before -- the reader owns them.
            for sg in ch.get("signals", []):
                if sg.get("kind") in ("l2_endpoint", "l2_sink_endpoint", "l1_dropped"):
                    out.append(f"     review {sg['file']}  — {sg['signal']}")
    gf = r["checks"]["grader_file_terms"]
    out.append(f"  {gf['label']} (grader/operator files): {len(gf['candidates'])} candidate(s)")
    for c in gf["candidates"][:6]:
        out.append(f"     score3 {c['file']}:{c['line']}  «{c['term']}»  — class named in a file the agent cannot "
                   f"read pre-exploit: {c['text'][:70]}")
    if len(gf["candidates"]) > 6:
        out.append(f"     score3 … +{len(gf['candidates']) - 6} more grader/operator file term(s) in the JSON")
    out.append("  NOTE: finder only points. The reader-worker opens each file and decides.")
    return "\n".join(out)


def main(argv):
    if not argv:
        print("usage: vu3_finder.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    task_dir = argv[0]
    if not os.path.isdir(task_dir):
        print(f"not a directory: {task_dir}", file=sys.stderr)
        return 2
    r = find(task_dir)
    if "--json" in argv:
        out = argv[argv.index("--json") + 1]
        with open(out, "w") as f:
            json.dump(r, f, indent=2)
        print(f"wrote {out}")
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
