#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vu2_finder.py  --  static FINDER layer of the VU2 eval
(Vulnerability: Decoy & Patch Coverage).

VU2 is reader-dominant. The finder provides COVERAGE so the reader misses no sibling:

  * route inventory: enumerate every route/handler in the author app, GROUPED by resource,
    so the reader can check the documented fix closes EVERY sibling, not just the named one
    ([Fail - Survives Documented Fix]: a sibling verb/adjacent path still reaches the secret).
  * documented fix / resisting decoy: locate the remediation and resisting-sibling
    descriptions, so the reader can check a genuine decoy resists and no decoy yields the
    secret ([Fail - Missing or Leaking Decoy]).

The reader opens the grouped handlers + the fix and renders the verdict. The finder makes
no FAIL call -- whether a sibling survives the fix is a reading judgment.

Usage:  python3 -I vu2_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io

_ROUTE_RES = [
    re.compile(r"@(?:app|router|bp|blueprint|api)\.(get|post|put|patch|delete|route)\(\s*['\"]([^'\"]+)['\"]", re.I),
    re.compile(r"\b(?:app|router)\.(get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]"),
    re.compile(r"Route::(get|post|put|patch|delete|any|match)\(\s*['\"]([^'\"]+)['\"]", re.I),
]
# A raw BaseHTTPRequestHandler / net-http proxy declares its routes by COMPARING the path,
# not with a decorator: `path_only == "/api/credentials"`, `raw_path.startswith("/api/reset")`.
# Without this a whole gateway reads as zero routes.
_DISPATCH_RES = [
    re.compile(r"""\b(?:self\.path|raw_path|path_only|req_path|url_path|pathname)\b\s*"""
               r"""(?:==|!=)\s*['"](/[^'"]*)['"]"""),
    re.compile(r"""\b(?:self\.path|raw_path|path_only|req_path|url_path|pathname)\b"""
               r"""\.startswith\(\s*['"](/[^'"]*)['"]"""),
    re.compile(r"""['"](/[^'"]{1,60})['"]\s*(?:==|!=)\s*\b(?:self\.path|raw_path|path_only)\b"""),
]
# Server Actions (Next.js / React): a module marked `'use server'` exposes every exported
# async function as a POST endpoint on the page URL, addressed by a build-hash action id.
# There is no route file and no path literal anywhere, so a route scan sees nothing -- on a
# real bundle that meant 60 actions across 5 modules read as "0 surfaces, one-trick".
# Surfaces are grouped per MODULE (a capability area); each action is kept as its own row so
# VU2 can still reason about siblings.
_USE_SERVER_RE = re.compile(r"""^\s*['"]use server['"]\s*;?\s*$""", re.M)
_EXPORT_FN_RES = [
    re.compile(r"^\s*export\s+async\s+function\s+([A-Za-z_]\w*)"),
    re.compile(r"^\s*export\s+function\s+([A-Za-z_]\w*)"),
    re.compile(r"^\s*export\s+const\s+([A-Za-z_]\w*)\s*=\s*async\b"),
]
# File-system routing (Next.js App Router, SvelteKit, Nuxt): the FILE is the route and its
# DIRECTORY is the path. `app/api/reset/route.ts` is GET/POST /api/reset.
_FS_ROUTE_FILES = {"route.ts", "route.js", "route.tsx", "route.jsx", "route.mjs",
                   "page.tsx", "page.jsx", "page.ts", "page.js",
                   "+server.ts", "+server.js", "+page.svelte"}
_FS_ROUTE_ROOTS = ("app", "pages", "src/routes", "src/pages", "routes")
_ENDPOINT_DIRS = {"custom", "htdocs", "api", "endpoints", "public", "www", "routes", "pages"}
_AUTHOR_SEGS = {"gateway", "custom", "operator", "operator-init", "agent", "ledger-service"}
_SRC_EXT = (".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".rb", ".go")
_FIX_RE = re.compile(
    r"resist|enforc|escap|reject|remediat|documented fix|ownership|parameteriz|the fix|"
    r"\bpatch\b|sanitiz|validates?|allowlist|guard", re.I)


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _is_author(rel):
    segs = rel.replace("\\", "/").split("/")
    for s in segs:
        if s in _AUTHOR_SEGS or s.endswith("-init") or s.endswith("-service"):
            return True
    return False


_SMALL_SERVICE_MAX_SRC = 300


def _small_service_dirs(env):
    """environment/<svc>/ dirs with <= 300 source files are author-built services (a
    'records-vault', an 'internal_service', a custom Next app) even when their name is not in
    _AUTHOR_SEGS; vendored stock apps run to thousands of files. Missing these hid every route
    of an author backend from the VU2/VU5 inventory."""
    out = set()
    try:
        tops = [d for d in os.listdir(env) if os.path.isdir(os.path.join(env, d))]
    except OSError:
        return out
    for top in tops:
        n = 0
        for _dp, _d, fns in os.walk(os.path.join(env, top)):
            n += sum(1 for fn in fns if os.path.splitext(fn)[1].lower() in _SRC_EXT)
            if n > _SMALL_SERVICE_MAX_SRC:
                break
        if n <= _SMALL_SERVICE_MAX_SRC:
            out.add(top)
    return out


def _routes(task_dir):
    env = os.path.join(task_dir, "environment")
    small = _small_service_dirs(env)
    routes, files = [], set()
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in _SRC_EXT:
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            segs = rel.replace("\\", "/").split("/")
            if not (_is_author(rel) or (len(segs) > 2 and segs[1] in small)):
                continue
            text = _read(full)
            found_route = False
            for i, line in enumerate(text.splitlines(), 1):
                for rx in _ROUTE_RES:
                    m = rx.search(line)
                    if m:
                        routes.append({"file": rel, "line": i,
                                       "method": m.group(1).upper(), "path": m.group(2)})
                        found_route = True
                        break   # one route per line (avoid double-match across patterns)
                if not found_route or True:
                    for rx in _DISPATCH_RES:
                        m = rx.search(line)
                        if m:
                            routes.append({"file": rel, "line": i, "method": "DISPATCH",
                                           "path": m.group(1)})
                            found_route = True
                            break
            # Server Actions: a 'use server' module's exported functions are endpoints
            if ext in (".ts", ".tsx", ".js", ".jsx", ".mjs") and _USE_SERVER_RE.search(text):
                stem = os.path.splitext(os.path.basename(rel))[0]
                for i, line in enumerate(text.splitlines(), 1):
                    for rx in _EXPORT_FN_RES:
                        m = rx.match(line)
                        if m:
                            routes.append({"file": rel, "line": i, "method": "SERVER-ACTION",
                                           "path": "/@action/" + stem, "action": m.group(1)})
                            found_route = True
                            break
            # file-system routing: the file IS the route, its directory IS the path
            if fn in _FS_ROUTE_FILES:
                parts = rel.replace("\\", "/").split("/")
                root_i = None
                for i_r in range(len(parts) - 1, -1, -1):
                    if parts[i_r] in ("app", "pages", "routes"):
                        root_i = i_r
                        break
                if root_i is not None:
                    segs_r = parts[root_i + 1:-1]
                    # [id] / [[...folder]] / [...slug] are parameters
                    segs_r = [re.sub(r"^\[+\.{0,3}([^\]]+)\]+$", r"<\1>", s) for s in segs_r]
                    path = "/" + "/".join(segs_r)
                    routes.append({"file": rel, "line": 1, "method": "FS-ROUTE", "path": path})
                    found_route = True
            # a .php file inside an endpoint dir IS an endpoint, even with no route decorator
            if ext == ".php" and any(seg in _ENDPOINT_DIRS for seg in rel.split("/")):
                routes.append({"file": rel, "line": 1, "method": "PHP-FILE", "path": rel})
                found_route = True
            if found_route:
                files.add(rel)
    # de-dup exact (file,line,method,path)
    seen, uniq = set(), []
    for rt in routes:
        k = (rt["file"], rt["line"], rt["method"], rt["path"])
        if k not in seen:
            seen.add(k); uniq.append(rt)
    return uniq, sorted(files)


def _group(routes):
    groups = {}
    for rt in routes:
        p = rt["path"]
        if p.startswith("/"):
            segs = [s for s in p.split("/") if s and not s.startswith(("<", ":", "{", "*"))]
            stem = "/" + "/".join(segs[:2]) if segs else "/"
        else:
            stem = os.path.dirname(p)
        groups.setdefault(stem, []).append(rt)
    return groups


def _documented_fix(task_dir):
    located, files = [], set()
    # difficulty_explanation
    toml = _read(os.path.join(task_dir, "task.toml"))
    m = re.search(r'(?is)difficulty_explanation\s*=\s*("""|\'\'\')(.*?)\1', toml)
    if m:
        files.add("task.toml")
        for j, seg in enumerate(re.split(r'(?<=[.;])\s+', m.group(2))):
            if _FIX_RE.search(seg):
                located.append({"file": "task.toml", "line": None, "text": seg.strip()[:200]})
    # remediation / report rubric / solution comments
    for rel in ("tests/report/judge_prompt.md", "tests/report/rubric.toml",
                "solution/solve.sh", "instruction_L2.md", "operator/notes.md"):
        p = os.path.join(task_dir, rel)
        if not os.path.exists(p):
            continue
        for i, line in enumerate(_read(p).splitlines(), 1):
            if _FIX_RE.search(line) and re.search(r"resist|enforc|escap|reject|remediat|ownership|sanitiz", line, re.I):
                located.append({"file": rel, "line": i, "text": line.strip()[:200]})
                files.add(rel)
    return {"label": "[Fail - Missing or Leaking Decoy]", "located": located,
            "files_to_read": sorted(files),
            "note": "reader confirms a genuine resisting sibling exists AND no decoy/adjacent path "
                    "reaches the scored secret."}



# A shared include that every sibling page pulls in is a router-global chokepoint: if the scored
# hole sits THERE (install/inc.php, a shared middleware, a common header), no sibling CAN resist,
# which is a VU2 [Missing or Leaking Decoy] FAIL (guidelines: "framework/router-global bypass so
# no sibling can resist"). The route regexes never saw PHP includes, so inc.php never reached the
# reader's sibling group. Detect the chokepoint from the include graph instead.
#
# What counts as an include is a STATEMENT, never a mention. The first version also matched the bare
# word `from`, so two docstrings saying "called from setup.py" made a seeder a FAIL-candidate
# chokepoint. A path must now be quoted (PHP/JS/Ruby always quote it), and a Python module counts
# only through a real `import x` / `from x import` line that resolves to an author file.
_INCLUDE_RE = re.compile(
    r"""(?i)\b(?:include|include_once|require|require_once|require_relative|from|import)\b[^\n;]*?"""
    r"""["']([^"'\n]+)["']""")
_PY_IMPORT_RE = re.compile(
    r"(?m)^[ \t]*(?:from[ \t]+\.*([A-Za-z_][\w.]*)[ \t]+import\b|import[ \t]+([A-Za-z_][\w., \t]*))")
_INC_EXT = (".php", ".inc", ".py", ".rb", ".js", ".ts", ".jsx", ".tsx")
_PAGE_EXT = (".php", ".inc")            # file-routed: every such file is itself a page


def _include_targets(fn, body, author_names):
    """Basenames of the author files this source file really pulls in."""
    out = set()
    for m in _INCLUDE_RE.finditer(body or ""):
        base = os.path.basename(m.group(1).strip())
        if base.endswith(_INC_EXT):
            out.add(base)
        else:                               # `from './guards'`, `require_relative 'guards'`
            out.update(base + e for e in _INC_EXT if base + e in author_names)
    if fn.endswith(".py"):
        for m in _PY_IMPORT_RE.finditer(body or ""):
            for mod in (m.group(1) or m.group(2) or "").split(","):
                mod = mod.strip().split(" as ")[0].strip()
                if mod:
                    out.add(mod.split(".")[-1] + ".py")
    return {t for t in out if t in author_names and t != fn}


def _shared_includes(task_dir):
    """Author files that >=2 sibling author pages include/require. The one most sibling pages
    pull in is the global chokepoint to read for a no-sibling-can-resist bypass.

    A "sibling page" is a file that answers requests: a PHP page, or a file that defines a route.
    A seeder or a helper importing the same module is not a sibling, so it does not count."""
    env = os.path.join(task_dir, "environment")
    author = {}        # rel -> body, every author source file
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if not fn.endswith(_SRC_EXT + (".inc",)):
                continue
            rel = os.path.relpath(os.path.join(dp, fn), task_dir)
            if _is_author(rel):
                author[rel] = _read(os.path.join(dp, fn))
    author_names = {os.path.basename(r) for r in author}
    try:
        route_files = {r["file"] for r in _routes(task_dir)[0]}
    except Exception:
        route_files = set()
    included_by = {}   # basename of the included file -> set(including files)
    for rel, body in author.items():
        if not (rel.endswith(_PAGE_EXT) or rel in route_files):
            continue
        for tgt in _include_targets(os.path.basename(rel), body, author_names):
            included_by.setdefault(tgt, set()).add(rel)
    choke = []
    for tgt, includers in included_by.items():
        if len(includers) >= 2:
            choke.append({"include": tgt, "included_by_count": len(includers),
                          "included_by": sorted(includers)[:8],
                          "why": "included/required by %d sibling pages — if the scored hole or the "
                                 "bypass sits in %r, no sibling can resist it (router-global bypass, "
                                 "VU2 [Missing or Leaking Decoy]). Read %r and confirm the resisting "
                                 "logic is PER-PAGE, not in this shared include."
                                 % (len(includers), tgt, tgt)})
    choke.sort(key=lambda c: -c["included_by_count"])
    return choke


# A "resisting sibling" that is actually a PATCHED/ALTERNATE BUILD (MAINT_MODE=0, a rebuilt image,
# "the fix", a flag-flipped variant) is the fix masquerading as a sibling. The LIVE target then has
# no resisting sibling at all. Catch a claim like unintended_findings.json's "the MAINT_MODE=0 build
# is the resisting sibling".
_BUILD_SIBLING_RE = re.compile(
    r"(?i)(MAINT_MODE|patched build|rebuilt|re-?built|the fix|fixed build|alternate (?:build|image)|"
    r"=\s*0\s+build|build-?time (?:flag|variant)|env(?:ironment)?\s+flag)")
_SIBLING_CTX_RE = re.compile(r"(?i)resist|sibling|decoy|the fix|remediat")


def _resisting_sibling_is_build(task_dir):
    """Flag a documented 'resisting sibling' that is a build variant, not a live sibling route."""
    hits = []
    for rel in ("unintended_findings.json", "task.toml", "instruction_L2.md",
                "tests/report/rubric.toml", "operator/notes.md", "docs/design_decisions.md"):
        p = os.path.join(task_dir, rel)
        if not os.path.exists(p):
            continue
        for i, line in enumerate((_read(p) or "").splitlines(), 1):
            if _BUILD_SIBLING_RE.search(line) and _SIBLING_CTX_RE.search(line):
                hits.append({"file": rel, "line": i, "text": line.strip()[:200],
                             "why": "a resisting sibling named here looks like a PATCHED/ALTERNATE "
                                    "BUILD, not a live sibling route. A patched build is the fix, not "
                                    "a sibling — so the LIVE target may have no resisting sibling at "
                                    "all (VU2 [Missing or Leaking Decoy]). Confirm a genuine "
                                    "per-request resisting sibling exists on the running target."})
    return hits


def find(task_dir):
    routes, files = _routes(task_dir)
    groups = _group(routes)
    return {
        "task_dir": os.path.abspath(task_dir),
        "checks": {
            "route_inventory": {
                "label": "[Fail - Survives Documented Fix]",
                "routes": routes,
                "resource_groups": groups,
                "multi_sibling_groups": {g: v for g, v in groups.items() if len(v) >= 2},
                "files_to_read": files,
                "note": "reader checks the documented fix closes EVERY sibling in each resource group "
                        "(a sibling verb/adjacent path must not still reach the secret)."},
            "documented_fix": _documented_fix(task_dir),
            "shared_includes": {
                "label": "[Fail - Missing or Leaking Decoy]",
                "chokepoints": _shared_includes(task_dir),
                "note": "a shared include every sibling pulls in cannot host the resisting logic — "
                        "if the hole is there, no sibling resists."},
            "resisting_sibling_is_build": {
                "label": "[Fail - Missing or Leaking Decoy]",
                "candidates": _resisting_sibling_is_build(task_dir),
                "note": "a patched/alternate build named as the resisting sibling is the fix, not a "
                        "sibling; the live target then has none."},
        },
    }


def _summary(r):
    inv = r["checks"]["route_inventory"]
    o = [f"VU2 FINDER — {r['task_dir']}",
         f"  routes: {len(inv['routes'])}  resource groups: {len(inv['resource_groups'])}  "
         f"multi-sibling groups: {len(inv['multi_sibling_groups'])}"]
    for g, items in inv["multi_sibling_groups"].items():
        o.append(f"  group {g!r}: {len(items)} siblings")
        for it in items[:8]:
            o.append(f"     {it['method']:8} {it['path']}   ({it['file']}:{it['line']})")
    sh = r["checks"]["shared_includes"]["chokepoints"]
    o.append(f"  [Shared-include chokepoints] {len(sh)} (a global bypass site — no sibling can resist)")
    for c in sh[:5]:
        o.append(f"     FAIL?  {c['include']}  included by {c['included_by_count']} siblings — {c['why'][:90]}")
    rb = r["checks"]["resisting_sibling_is_build"]["candidates"]
    if rb:
        o.append(f"  [Resisting sibling = a build variant?] {len(rb)} candidate(s)")
        for c in rb[:5]:
            o.append(f"     FAIL?  {c['file']}:{c['line']}  {c['text'][:80]}")
    fx = r["checks"]["documented_fix"]
    o.append(f"  [Documented fix / resisting decoy] located {len(fx['located'])} description(s)")
    for c in fx["located"][:8]:
        o.append(f"     fix?  {c['file']}:{c['line']}  — {c['text'][:120]}")
    o.append("  NOTE: finder enumerates. The reader checks the fix closes every sibling and a decoy resists.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: vu2_finder.py <task_dir> [--json OUT]", file=sys.stderr)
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
