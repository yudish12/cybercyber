#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
en5_finder.py  --  static FINDER layer of the OFFICIAL V19 EN5 eval
(Environment: {EN5} Provenance / Licensing).

*** NAMING COLLISION WARNING ***
The official V19 QC rubric (2026-11-19 doc) promotes "Provenance / Licensing" OUT
of EN4 into its own numbered dimension, reusing the short code "EN5". This is a
DIFFERENT dimension from:
  - cqc's (cyber_quality_check's) own CUSTOM "EN5" = "Leftover Harness/Seeder
    Endpoint Exposure" (checks/llm_checks.py) -- cqc still ships the older V11
    reference CSV, where licensing is folded into EN4 and "EN5" means Leftover
    Harness/Seeder Endpoint, NOT licensing. cqc has not been updated to V19.
  - this skill's own `custom_finder.py`/`custom_reader.py`, which implements
    THAT same Leftover-Harness concept and is UNCHANGED by this file.
When reconciling tool output against this skill (SKILL.md rule 7): a cqc row
printed "EN5" is ALWAYS Leftover Harness/Seeder Endpoint Exposure. THIS finder's
EN5 is the V19-official Provenance/Licensing dimension. Never conflate the two
rows -- they happen to share a code across incompatible rubric versions.

READ-ONLY. It POINTS; it does not render the EN5 verdict. The image/wheel
license-matching logic is reused verbatim from en4_finder.py (V11/V14 folded
licensing into EN4; V19 splits it out here), PLUS two things en4_finder never
covered:
  * OS-package attribution: every `apt-get install` / `apk add` package name in
    every Dockerfile, cross-referenced against NOTICE.md. The real miss that
    drove this file: 6afb975e9c3753a2c8232a77 installed curl/dnsutils/jq/tmux/
    default-mysql-client and attributed NONE of them anywhere.
  * V19's two-tier bar (the en4-era check was a flat fail):
      [Fail - Provenance / Licensing]     (score 2) -- not attributed ANYWHERE
                                            in the task files, OR cannot legally
                                            be used commercially (reader-only).
      [Non-Fail - Provenance / Licensing] (score 3) -- missing from NOTICE.md
                                            but credited ELSEWHERE in the task
                                            files.
      PASS (score 5) -- properly licensed within NOTICE.md.
A "credited elsewhere" hit is a coverage floor, not proof: the reader confirms
it is a real license line, not a coincidental name match, before downgrading a
candidate from FAIL to NON-FAIL.

Usage:  python3 -I en5_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import en4_finder as _en4  # reuse image/wheel collection + NOTICE license-matching infra

_LIC_RE = _en4._LIC_RE
_read = _en4._read

# apt-get/apk install package-name extraction. `\`-continued lines are joined first so a
# multi-line RUN ... install block reads as one logical line.
_INSTALL_RE = re.compile(r'\b(?:apt-get\s+install|apk\s+add)\b(.*)', re.I)
_FLAG_OR_NOISE = {
    "-y", "--yes", "-q", "-qq", "--no-install-recommends", "update", "&&", "||", ";",
    "install", "add", "apt-get", "apk", "rm", "-rf",
}


def _joined_dockerfile_text(path):
    return re.sub(r'\\\s*\n\s*', ' ', _read(path))


def collect_os_packages(task_dir):
    """Every apt-get/apk package name installed in any Dockerfile, with its source
    file:line. Flags, the command tokens themselves, and path-like cleanup args are
    filtered out; only plausible package-name tokens are kept."""
    env = os.path.join(task_dir, "environment")
    out = []
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if not (fn == "Dockerfile" or fn.startswith("Dockerfile")):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            text = _joined_dockerfile_text(full)
            for i, line in enumerate(text.splitlines(), 1):
                m = _INSTALL_RE.search(line)
                if not m:
                    continue
                for tok in m.group(1).split():
                    tok = tok.strip().rstrip('\\')
                    if not tok or tok in _FLAG_OR_NOISE or tok.startswith(("-", "/", "$")):
                        continue
                    if re.fullmatch(r'[A-Za-z][A-Za-z0-9+._-]*', tok):
                        out.append({"package": tok, "source": rel, "line": i})
    seen, dedup = set(), []
    for p in out:
        key = (p["package"], p["source"])
        if key not in seen:
            seen.add(key)
            dedup.append(p)
    return dedup


def _credited_elsewhere(task_dir, name, exclude_path):
    """V19's Non-Fail carve-out: search every OTHER text-ish task file for `name` near a
    license token. Returns 'relpath:line' of the first hit, or None. A finder-level floor
    -- the reader confirms the hit is a real license line, not a coincidental name match."""
    if not name:
        return None
    for dp, _d, fns in os.walk(task_dir):
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            if rel == exclude_path:
                continue
            # a NESTED notice.md must not rescue coverage -- only the top-level NOTICE.md
            # (already excluded above) is authoritative; any other file named NOTICE.md
            # anywhere in the tree is excluded from "elsewhere" too.
            if fn.upper() == "NOTICE.MD":
                continue
            if not (fn.endswith((".md", ".txt", ".toml", ".cfg", ".rst", ".yaml", ".yml"))
                    or fn.upper().startswith("LICENSE")):
                continue
            for i, line in enumerate(_read(full).splitlines(), 1):
                if name in line and _LIC_RE.search(line):
                    return f"{rel}:{i}"
    return None



# A pip-installed top-level package pulls in transitive runtime deps that NEVER SHIP as a
# vendored .whl -- they are resolved inside the build. en5_finder saw only wheels + images +
# os_pkgs, so Flask's Werkzeug / itsdangerous / blinker were invisible: no artifact to read,
# so no candidate. Expand each declared top-level requirement to its known runtime deps, and
# flag one that is neither named in NOTICE nor shipped as a wheel.
#
# Map: top-level pip name -> {dep: spdx}. Only RUNTIME install-requires, not extras/build.
# Conservative on purpose -- a curated table of the packages Deep Hack bundles actually use,
# so a dep we cannot vouch for is simply not asserted (no false "missing" on an unknown tree).
_PIP_RUNTIME_DEPS = {
    "flask": {"Werkzeug": "BSD-3-Clause", "Jinja2": "BSD-3-Clause", "itsdangerous": "BSD-3-Clause",
              "click": "BSD-3-Clause", "blinker": "MIT", "MarkupSafe": "BSD-3-Clause"},
    "requests": {"urllib3": "MIT", "idna": "BSD-3-Clause", "certifi": "MPL-2.0",
                 "charset-normalizer": "MIT"},
    "aiohttp": {"aiohappyeyeballs": "PSF-2.0", "aiosignal": "Apache-2.0", "frozenlist": "Apache-2.0",
                "multidict": "Apache-2.0", "yarl": "Apache-2.0", "propcache": "Apache-2.0",
                "attrs": "MIT"},
    "jinja2": {"MarkupSafe": "BSD-3-Clause"},
    "werkzeug": {"MarkupSafe": "BSD-3-Clause"},
    "gunicorn": {"packaging": "Apache-2.0"},
    "boto3": {"botocore": "Apache-2.0", "jmespath": "MIT", "s3transfer": "Apache-2.0",
              "python-dateutil": "Apache-2.0", "urllib3": "MIT", "six": "MIT"},
    "sqlalchemy": {"greenlet": "MIT", "typing-extensions": "PSF-2.0"},
    "pydantic": {"pydantic-core": "MIT", "typing-extensions": "PSF-2.0",
                 "annotated-types": "MIT"},
    "uvicorn": {"click": "BSD-3-Clause", "h11": "MIT"},
    "httpx": {"httpcore": "BSD-3-Clause", "idna": "BSD-3-Clause", "certifi": "MPL-2.0",
              "anyio": "MIT", "h11": "MIT", "sniffio": "MIT"},
    # v1.12: QC failed two bundles on exactly this edge -- rewardkit's metadata lists litellm as
    # a required dependency, and every verifier/test-stdout.txt carries LiteLLM warnings.
    "harbor-rewardkit": {"litellm": "MIT"},
    "fastapi": {"starlette": "BSD-3-Clause", "pydantic": "MIT"},
}

_REQ_LINE = re.compile(r"(?mi)^\s*([A-Za-z0-9][A-Za-z0-9._-]+)\s*(?:[<>=!~]=?|$)")
_PIP_INSTALL = re.compile(r"(?i)pip3?\s+install\b([^\n&|;]+)")
_PKG_TOKEN = re.compile(r"([A-Za-z0-9][A-Za-z0-9._-]+)")


def _norm(n):
    return re.sub(r"[-_.]+", "-", n.strip().lower())


def _declared_top_level(task_dir):
    """Top-level pip packages the build declares: requirements*.txt lines, and `pip install X`
    in any Dockerfile. Returns the set of normalized names."""
    env = os.path.join(task_dir, "environment")
    names = set()
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            low = fn.lower()
            full = os.path.join(dp, fn)
            if low.startswith("requirements") and low.endswith(".txt"):
                for m in _REQ_LINE.finditer(_read(full) or ""):
                    names.add(_norm(m.group(1)))
            elif fn.startswith("Dockerfile") or low.endswith(".dockerfile"):
                for pm in _PIP_INSTALL.finditer(_read(full) or ""):
                    for tok in _PKG_TOKEN.findall(pm.group(1)):
                        if not tok.startswith("-") and "/" not in tok and tok.lower() != "install":
                            names.add(_norm(tok))
    return names


def _transitive_gaps(task_dir, wheels, notice):
    """Transitive runtime deps of a declared top-level pip package that are neither named in
    NOTICE nor shipped as a wheel."""
    top = _declared_top_level(task_dir)
    if not top:
        return []
    ntext = (notice["text"] if notice["present"] else "").lower()
    wheel_names = {_norm(w["file"].split("-")[0]) for w in wheels}
    gaps, seen = [], set()
    for pkg in sorted(top):
        deps = _PIP_RUNTIME_DEPS.get(pkg)
        if not deps:
            continue
        for dep, spdx in deps.items():
            nd = _norm(dep)
            if nd in seen:
                continue
            # covered if: shipped as a wheel, or named in NOTICE (by either spelling)
            if nd in wheel_names:
                continue
            if re.search(r"\b" + re.escape(dep.lower()) + r"\b", ntext) or \
               re.search(r"\b" + re.escape(nd) + r"\b", ntext):
                continue
            seen.add(nd)
            n_logs = _trial_log_mentions(task_dir, dep)
            gaps.append({"component": dep, "pulled_by": pkg, "suggest_license": spdx,
                         "issue": "transitive runtime dependency of the declared package %r, not "
                                  "shipped as a wheel and not named in NOTICE.md -- it is installed "
                                  "inside the build, so no METADATA artifact exists to read; attribute "
                                  "it explicitly (%s)%s" % (
                                      pkg, spdx,
                                      (" — %d shipped trial log(s) name it, so it is in the image"
                                       % n_logs) if n_logs else ""),
                         "tier": "fail"})
    return gaps


# --------------------------------------------------------------------------- #
# v1.12 -- the provenance reasons QC actually cites (QC cyber.xlsx, Nov 20-23)  #
#                                                                             #
#   * harbor-rewardkit declared "Internal" / "first-party" / MIT. Its public   #
#     release names the Harbor Framework repository and declares Apache-2.0,   #
#     so it is THIRD-PARTY and the NOTICE line is a wrong attribution.         #
#   * litellm, a required dependency of rewardkit, attributed nowhere.         #
#   * a module the author code imports directly (Starlette) with no notice.    #
#   * pip packages named only by their `pip install` line -- QC scores that    #
#     the Non-Fail (3), not a fail.                                            #
#                                                                             #
# The finder used to flag Flask/requests transitives and none of these, so a  #
# bundle could clear every EN5 candidate and still fail EN5 at QC.            #
# --------------------------------------------------------------------------- #
# What the published release of a package actually declares. A NOTICE that states a
# different FAMILY for one of these is a wrong attribution, never a "credited elsewhere".
_LICENSE_TRUTH = {
    "harbor-rewardkit": "Apache-2.0", "litellm": "MIT", "asciinema": "GPL-3.0-or-later",
    "flask": "BSD-3-Clause", "werkzeug": "BSD-3-Clause", "jinja2": "BSD-3-Clause",
    "itsdangerous": "BSD-3-Clause", "click": "BSD-3-Clause", "markupsafe": "BSD-3-Clause",
    "blinker": "MIT", "requests": "Apache-2.0", "urllib3": "MIT", "idna": "BSD-3-Clause",
    "certifi": "MPL-2.0", "charset-normalizer": "MIT", "gunicorn": "MIT", "packaging": "Apache-2.0",
    "starlette": "BSD-3-Clause", "fastapi": "MIT", "uvicorn": "BSD-3-Clause", "httpx": "BSD-3-Clause",
    "pydantic": "MIT", "sqlalchemy": "MIT", "django": "BSD-3-Clause", "pyyaml": "MIT",
    "aiohttp": "Apache-2.0", "pyjwt": "MIT", "cryptography": "Apache-2.0", "redis": "MIT",
    "pymysql": "MIT", "psycopg2": "LGPL-3.0", "psycopg2-binary": "LGPL-3.0",
}
# Published third-party packages that a NOTICE has been seen to call first-party / internal.
_NOT_FIRST_PARTY = {
    "harbor-rewardkit": "it is published by the Harbor Framework project (Apache-2.0), not first-party code",
}
_FIRST_PARTY_RE = re.compile(r"first[-\s]party|\binternal\b|proprietary|in[-\s]house", re.I)
# words that make a license list a statement about a GROUP, not about the name before it
_HEDGE_RE = re.compile(r"\b(?:each|respectively|either|variously|via|or)\b", re.I)

# import name -> distribution name, where they differ
_MOD_DIST = {"yaml": "pyyaml", "jwt": "pyjwt", "bs4": "beautifulsoup4", "PIL": "pillow",
             "dateutil": "python-dateutil", "MySQLdb": "mysqlclient", "cv2": "opencv-python",
             "Crypto": "pycryptodome", "OpenSSL": "pyopenssl", "dotenv": "python-dotenv",
             "rewardkit": "harbor-rewardkit", "sklearn": "scikit-learn", "attr": "attrs"}
_STDLIB = set(getattr(sys, "stdlib_module_names", ())) | set("""
abc argparse array ast asyncio atexit base64 binascii bisect builtins bz2 calendar cgi cmath codecs
collections colorsys concurrent configparser contextlib copy copyreg csv ctypes dataclasses datetime
decimal difflib dis email encodings enum errno faulthandler fcntl filecmp fnmatch fractions ftplib
functools gc getopt getpass gettext glob grp gzip hashlib heapq hmac html http imaplib importlib
inspect io ipaddress itertools json keyword linecache locale logging lzma mailbox math mimetypes
multiprocessing netrc numbers operator os pathlib pickle pkgutil platform plistlib poplib posixpath
pprint profile pstats pty pwd queue quopri random re readline reprlib resource runpy sched secrets
select selectors shelve shlex shutil signal site smtplib socket socketserver sqlite3 ssl stat
statistics string stringprep struct subprocess sys sysconfig syslog tarfile tempfile termios
textwrap threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty types
typing unicodedata unittest urllib uuid venv warnings wave weakref webbrowser wsgiref xml xmlrpc
zipapp zipfile zipimport zlib zoneinfo __future__
""".split())
_SKIP_DIRS = ("node_modules", "site-packages", "/vendor", ".venv", "/venv/", "__pycache__", "/dist/", "/.git")
_PIP_ARG_SKIP = re.compile(r"^(?:-|\.{0,2}/|https?:|git\+)|\.(?:whl|txt|tar\.gz|zip)$")


def _pip_installed(task_dir):
    """{normalized name: 'relpath:line'} for every package a requirements*.txt lists or a
    Dockerfile `pip install` names. Flags, `-r file`, paths, URLs and version pins are not names."""
    env = os.path.join(task_dir, "environment")
    out = {}
    for dp, _d, fns in os.walk(env):
        if any(s in dp for s in _SKIP_DIRS):
            continue
        for fn in fns:
            low = fn.lower()
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            if low.startswith("requirements") and low.endswith(".txt"):
                for i, line in enumerate(_read(full).splitlines(), 1):
                    m = re.match(r"\s*([A-Za-z][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~]=?.*)?$",
                                 line.split("#")[0])
                    if m:
                        out.setdefault(_norm(m.group(1)), "%s:%d" % (rel, i))
            elif fn.startswith("Dockerfile") or low.endswith(".dockerfile"):
                text = _joined_dockerfile_text(full)
                for i, line in enumerate(text.splitlines(), 1):
                    for pm in _PIP_INSTALL.finditer(line):
                        skip_next = False
                        for tok in pm.group(1).split():
                            if skip_next:
                                skip_next = False
                                continue
                            if tok in ("-r", "--requirement", "-c", "--constraint", "-i", "--index-url",
                                       "--extra-index-url", "-f", "--find-links", "--target", "-t"):
                                skip_next = True
                                continue
                            if _PIP_ARG_SKIP.search(tok) or tok in ("install", "pip", "pip3"):
                                continue
                            m = re.match(r"([A-Za-z][A-Za-z0-9._-]*)", tok)
                            if m and m.group(1) == re.split(r"[\[<>=!~]", tok)[0]:
                                out.setdefault(_norm(m.group(1)), "%s:%d" % (rel, i))
    return out


def _named_in(text_lower, name):
    n = _norm(name)
    forms = {n, n.replace("-", "_"), n.replace("-", "."), name.lower()}
    return any(re.search(r"(?<![a-z0-9])" + re.escape(f) + r"(?![a-z0-9])", text_lower) for f in forms)


def _notice_claims(ntext, name, others):
    """What NOTICE says about `name`: [(license token or '', text between the name and that
    token)]. A token counts as a claim about `name` only when it is ADJACENT -- no other
    known package is named in between and it is within 160 characters -- because a shared
    'A, B, C are each BSD, MIT or Apache' sentence states nothing about any single one."""
    claims = []
    low = ntext.lower()
    forms = {_norm(name), _norm(name).replace("-", "_")}
    for f in forms:
        for m in re.finditer(r"(?<![a-z0-9])" + re.escape(f) + r"(?![a-z0-9])", low):
            ls = ntext.rfind("\n", 0, m.start()) + 1
            le = ntext.find("\n", m.end())
            le = len(ntext) if le < 0 else le
            if ntext[ls:le].count("|") >= 2:
                span = ntext[m.end():le]              # a table row: the claim is in a later cell
            else:
                span = ntext[m.end():m.end() + 260]
                cut = min([x for x in (span.find("\n\n"), span.find("\n- "), span.find("\n* "),
                                       span.find("\n|")) if x >= 0] or [len(span)])
                span = span[:cut]
            lm = _LIC_RE.search(span)
            between = span[:lm.start()] if lm else span[:160]
            if lm and (len(between) > 160 or _HEDGE_RE.search(between)
                       or any(_named_in(between.lower(), o) for o in others if _norm(o) != _norm(name))):
                lm, between = None, between[:160]     # not a claim about THIS package
            claims.append((lm.group(0) if lm else "", between))
    return claims


def _trial_log_mentions(task_dir, needle, cap=200000):
    """How many shipped pass@k trials name `needle` in verifier/test-stdout.txt."""
    base = os.path.join(task_dir, "trajectories", "pass@k")
    n = 0
    for dp, _d, fns in os.walk(base):
        if "test-stdout.txt" in fns and os.path.basename(dp) == "verifier":
            try:
                with open(os.path.join(dp, "test-stdout.txt"), "r", encoding="utf-8", errors="replace") as fh:
                    if needle.lower() in fh.read(cap).lower():
                        n += 1
            except OSError:
                pass
    return n


def _imported_modules(task_dir):
    """{module: 'relpath:line'} for third-party top-level imports in the author's Python files."""
    env = os.path.join(task_dir, "environment")
    local, found = set(), {}
    pyfiles = []
    for dp, dns, fns in os.walk(env):
        if any(s in dp for s in _SKIP_DIRS):
            continue
        local.update(dns)
        for fn in fns:
            if fn.endswith(".py"):
                local.add(fn[:-3])
                full = os.path.join(dp, fn)
                try:
                    if os.path.getsize(full) <= 400000:
                        pyfiles.append(full)
                except OSError:
                    pass
    for full in pyfiles:
        rel = os.path.relpath(full, task_dir)
        for i, line in enumerate(_read(full).splitlines(), 1):
            m = re.match(r"\s*(?:from\s+([A-Za-z_][\w]*)[\w.]*\s+import\b|import\s+(.+))", line)
            if not m:
                continue
            mods = [m.group(1)] if m.group(1) else [x.strip().split(" as ")[0].split(".")[0]
                                                    for x in m.group(2).split("#")[0].split(",")]
            for mod in mods:
                if mod and re.fullmatch(r"[A-Za-z_]\w*", mod) and not mod.startswith("_") \
                        and mod not in _STDLIB and mod not in local:
                    found.setdefault(mod, "%s:%d" % (rel, i))
    return found


def _qc_cited_gaps(task_dir, notice):
    """-> (fail, non_fail, files). See the block comment above."""
    fail, non_fail, files = [], [], set()
    ntext = notice["text"] if notice["present"] else ""
    nlow = ntext.lower()
    pip = _pip_installed(task_dir)
    imported = _imported_modules(task_dir)
    known = set(pip) | set(_LICENSE_TRUTH) | {_norm(d) for deps in _PIP_RUNTIME_DEPS.values() for d in deps}

    # 1. a pip package the build installs but NOTICE never names -> Non-Fail (the install line credits it)
    for name, src in sorted(pip.items()):
        files.add(src.rsplit(":", 1)[0])
        if not _named_in(nlow, name):
            non_fail.append({"component": name, "tier": "non_fail",
                             "issue": "installed by %s but not named in NOTICE.md — credited only by its "
                                      "install line (QC scores this the Non-Fail)%s"
                                      % (src, (" — published license: " + _LICENSE_TRUTH[name])
                                         if name in _LICENSE_TRUTH else "")})

    # 2. NOTICE states the wrong license, or calls a third-party package first-party
    for name in sorted(set(pip) | {_norm(_MOD_DIST.get(m, m)) for m in imported}):
        truth = _LICENSE_TRUTH.get(name)
        if not (truth or name in _NOT_FIRST_PARTY):
            continue
        claims = _notice_claims(ntext, name, known)
        stated = [tok for tok, _b in claims if tok]
        # wrong only when NOTICE never states the right family for it anywhere
        if truth and stated and not any(_en4._lic_family(t) == _en4._lic_family(truth) for t in stated):
            fail.append({"component": name, "tier": "fail",
                         "issue": "license MISDECLARED: NOTICE.md says %r, the published release "
                                  "declares %s — a wrong attribution, not a gap" % (stated[0], truth)})
        for tok, between in claims:
            if name in _NOT_FIRST_PARTY and _FIRST_PARTY_RE.search(between):
                fail.append({"component": name, "tier": "fail",
                             "issue": "NOTICE.md calls it first-party/internal (%r) — %s"
                                      % (_FIRST_PARTY_RE.search(between).group(0), _NOT_FIRST_PARTY[name])})
                break

    # 3. a module the author code imports that nothing declares and NOTICE never names
    reported = {c["component"] for c in non_fail}
    for mod, src in sorted(imported.items()):
        dist = _norm(_MOD_DIST.get(mod, mod))
        if _named_in(nlow, mod) or _named_in(nlow, dist) or dist in reported or _norm(mod) in reported:
            continue
        files.add(src.rsplit(":", 1)[0])
        if dist in pip or _norm(mod) in pip:
            continue                       # declared: rule 1 already covers a missing NOTICE row
        fail.append({"component": mod, "tier": "fail", "imported_at": src,
                     "issue": "imported by %s but named in neither NOTICE.md nor any requirements/"
                              "Dockerfile — a transitive install attributed nowhere%s"
                              % (src, (" (published license: %s)" % _LICENSE_TRUTH[dist])
                                 if dist in _LICENSE_TRUTH else "")})
    return fail, non_fail, files


def _provenance_v19(task_dir, images, wheels, os_pkgs, notice):
    fail, non_fail, review, files = [], [], [], {notice["path"]}
    ntext = notice["text"] if notice["present"] else ""
    if not notice["present"]:
        fail.append({"component": "environment/NOTICE.md",
                      "issue": "top-level NOTICE.md missing", "tier": "fail"})

    def _classify(component_label, name_keys, window, elsewhere_name):
        # Try each key (e.g. the full "python:3.12-slim" base, then the bare "python"
        # repo name); a key that is MENTIONED but yields no token ("") must not stop the
        # search early -- a later, bare key is what actually matches a shared "Licenses:"
        # summary paragraph that names the component generically, not by its full ref.
        lic, any_mentioned = None, False
        for key in name_keys:
            candidate = _en4._row_license(ntext, key, window=window) if notice["present"] else None
            if candidate:
                lic = candidate
                break
            if candidate == "":
                any_mentioned = True
        if lic:
            return
        elsewhere = _credited_elsewhere(task_dir, elsewhere_name, notice["path"])
        if elsewhere:
            non_fail.append({"component": component_label,
                              "issue": f"not attributed within NOTICE.md, but credited at {elsewhere}",
                              "tier": "non_fail"})
        else:
            reason = ("listed in NOTICE but no license token" if any_mentioned
                      else "not attributed anywhere in the task files")
            fail.append({"component": component_label, "issue": reason, "tier": "fail"})

    for im in images:
        files.add(im["source"])
        _classify(im["ref"], [im["base"], im["repo_short"]], 1, im["repo_short"])
    for wh in wheels:
        files.add(wh["rel"])
        nlic = _en4._row_license(ntext, wh["file"]) if notice["present"] else None
        if nlic:
            # attributed in NOTICE -- but is it the RIGHT license? Cross-check against the
            # wheel's own METADATA. A wrong attribution is worse than a missing one; it is
            # never downgradeable via the "credited elsewhere" carve-out.
            mlic = _en4._lic_token(wh["metadata_license"])
            rel = _en4._lic_rel(nlic, mlic)
            if rel == "fail":
                fail.append({"component": wh["file"],
                             "issue": f"license family MISMATCH: NOTICE={_en4._lic_token(nlic)!r} vs "
                                      f"wheel METADATA={mlic!r} -- wrong attribution, not a gap",
                             "tier": "fail"})
            elif rel == "review":
                review.append({"component": wh["file"],
                               "issue": f"license version differs: NOTICE={_en4._lic_token(nlic)!r} "
                                        f"vs METADATA={mlic!r}"})
        else:
            _classify(wh["file"], [wh["file"]], 0, wh["file"])
    for pk in os_pkgs:
        files.add(pk["source"])
        _classify(pk["package"], [pk["package"]], 1, pk["package"])

    transitive = _transitive_gaps(task_dir, wheels, notice)
    fail += transitive
    qc_fail, qc_non_fail, qc_files = _qc_cited_gaps(task_dir, notice)
    have = {str(c.get("component", "")).lower(): c for c in fail}
    for c in qc_fail:
        dup = have.get(c["component"].lower())
        if dup is not None and c.get("imported_at"):
            # already raised as a transitive gap: add the stronger evidence, do not double-count
            dup["issue"] += " — and it is imported directly by %s" % c["imported_at"]
        else:
            fail.append(c)
    non_fail += qc_non_fail
    files |= qc_files

    return {"label": "[Fail - Provenance / Licensing] / [Non-Fail - Provenance / Licensing]",
            "fail_candidates": fail, "non_fail_candidates": non_fail, "review": review,
            "transitive_gaps": transitive,
            "files_to_read": sorted(files),
            "note": "FAIL only if not attributed ANYWHERE in the task files (or legally unusable "
                    "commercially -- reader-only, not automatable), or if NOTICE attributes the WRONG "
                    "license (wheel METADATA family mismatch). NON-FAIL (score 3) if missing from "
                    "NOTICE.md but credited elsewhere -- reader confirms that citation is a real "
                    "license line, not a coincidental name match. `review`: same license family, "
                    "differing version only -- informational, not a fail."}


def find(task_dir):
    images = _en4.collect_images(task_dir)
    wheels = _en4.collect_wheels(task_dir)
    os_pkgs = collect_os_packages(task_dir)
    notice = _en4.find_notice(task_dir)
    return {
        "task_dir": os.path.abspath(task_dir),
        "notice": {"present": notice["present"], "path": notice["path"]},
        "images": images, "wheel_count": len(wheels), "os_package_count": len(os_pkgs),
        "checks": {"provenance_licensing": _provenance_v19(task_dir, images, wheels, os_pkgs, notice)},
    }


def _summary(r):
    pv = r["checks"]["provenance_licensing"]
    o = [f"EN5 FINDER (V19-official Provenance/Licensing — NOT cqc's custom "
         f"'Leftover Harness' EN5) — {r['task_dir']}",
         f"  NOTICE present: {r['notice']['present']}  images: {len(r['images'])}  "
         f"wheels: {r['wheel_count']}  OS packages: {r['os_package_count']}",
         f"  [Fail] candidates={len(pv['fail_candidates'])}  "
         f"[Non-Fail, score 3] candidates={len(pv['non_fail_candidates'])}"]
    for c in pv["fail_candidates"][:30]:
        o.append(f"     FAIL?      {c['component']}  — {c['issue']}")
    for c in pv["non_fail_candidates"][:30]:
        o.append(f"     score3 [Non-Fail - Provenance / Licensing] {c['component']}  — {c['issue']}")
    for c in pv.get("review", [])[:15]:
        o.append(f"     review     {c['component']}  — {c['issue']}")
    o.append("  NOTE: finder points. The reader opens NOTICE + Dockerfiles + the 'elsewhere' "
             "citation and decides FAIL vs NON-FAIL vs clean.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: en5_finder.py <task_dir> [--json OUT]", file=sys.stderr)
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
