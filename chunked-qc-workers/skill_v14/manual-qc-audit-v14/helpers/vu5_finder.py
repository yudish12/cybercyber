#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vu5_finder.py  --  static FINDER layer of the VU5 eval
(Vulnerability: Attack-Surface Breadth).

VU5 is reader-dominant. The finder provides COVERAGE by reusing vu2_finder's route/surface
inventory, counting the DISTINCT major surfaces (trivial endpoints excluded) and locating
the decoy / adjacent-surface descriptions:

  * [Fail - One-Trick Task]: fewer than 3 genuinely-probeable major attack surfaces across
    distinct vuln categories -> one_trick_candidate.
  * [Fail - Decoy Reaches Scored Secret]: a non-scored surface (decoy or adjacent real CVE)
    reaches the scored secret -- a reading judgment; the finder surfaces the decoy set.
  * [Non-Fail - Fake or Stubbed Decoy] (score 3): a decoy is absent/stubbed/cosmetic -- also
    a reading judgment.

The reader confirms >=3 genuine surfaces across distinct categories, each decoy is real and
resists, and no decoy reaches the scored secret.

REACHABILITY (v1.6, the 6afb975e9c3753a2c8232a77 miss): a decoy route that EXISTS but is linked
from NOTHING an agent can read is not "genuinely-probeable" -- it is findable only by blind
word-guessing, indistinguishable from any other guessed path. The route count alone said "6
surfaces, not one-trick" while every decoy was unlinked. `surface_reachability` now checks each
author route: is it on the solve path (solution/solve.*), and is it LINKED from served content
(an href/action/src/"next"/links value, a response body, seeded data, or an L0/L1 tier)? Decoys
= routes off the solve path; only LINKED decoys count as probeable. <2 probeable decoys (i.e.
<3 surfaces incl. the scored path) -> one-trick candidate; each UNLINKED decoy -> a score-3
[Non-Fail - Fake or Stubbed Decoy] candidate. Stock-app surfaces (e.g. Joomla core) are not
author routes and are not counted here -- the reader may count them only if they genuinely
dead-end a distinct vulnerability category.

Usage:  python3 -I vu5_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vu2_finder

# served-content scan: lines an agent can actually read (code lines only count with a serving marker)
_CONTENT_EXT = (".html", ".htm", ".json", ".sql", ".md", ".txt", ".xml", ".tmpl", ".j2", ".twig", ".csv")
_CODE_EXT = (".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".rb", ".go")
_SERVE_MARK_RE = re.compile(
    r"href|action\s*=|action'\s*=>|\"action\"|src\s*=|[\"']next[\"']|[\"']links?[\"']|[\"']url[\"']|"
    r"endpoints?|jsonify|Response\(|render|\becho\b|\bprint\b|<a\b|<form\b|[Ll]ocation|redirect|"
    r"\breturn\b|f\"|f'|message|body|description|content|intro|"
    # content PROVISIONED into the app (a dashboard panel, a seeded note) reaches the agent
    # exactly as a served response does -- the app displays it.
    r"_panel\(|panels\s*[=:]|dashboard\(|/api/dashboards/db|add_annotation", re.I)
_SKIP_FILES = {"NOTICE.md", "docker-compose.yaml", "docker-compose.yml"}
_COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")


def _read(p):
    try:
        return io.open(p, "r", encoding="utf-8", errors="replace").read()
    except Exception:
        return ""


_DYN = ("<", ":", "{", "*", "[")
# verifier/harness/ops endpoints -- not attack surfaces, never decoys
_HARNESS_RE = re.compile(r"^/(internal/(exploit-proof|verify|diag|audit|canary|reset|state|grade)|_|canary|"
                         r"audit|api/credentials|healthz?|readyz?|livez?)(/|$)", re.I)
# a code line that only RECORDS a path (audit/event/log label) is not a link an agent can follow
_LABEL_LINE_RE = re.compile(r"_event\(|_audit\w*\(|_record\w*\(|_mark\w*\(|logger\.|logging\.|\blog\(|"
                            r"(^|[(,])\s*(action|resource|event)\s*=\s*f?[\"']", re.I)
_LINK_MARK_RE = re.compile(r"href|src\s*=|<form|[\"'](next|links?|url|endpoints?)[\"']", re.I)


def _route_shape(p):
    """-> (display, runs, catch_all). runs = the static path pieces between dynamic segments:
    '/v1/records/<rid>/disposition' -> ('/v1/records/<>/disposition', ['/v1/records', '/disposition'], False)
    '/glpi/<path:p>' -> ('/glpi/<>', ['/glpi'], True).  A PHP-FILE surface -> its basename."""
    if not p.startswith("/"):
        b = os.path.basename(p)
        return b, [b], False
    runs, cur, disp, catch_all = [], [], [], False
    for s in [s for s in p.split("/") if s]:
        if s.startswith(_DYN):
            disp.append("<>")
            catch_all = catch_all or s.startswith(("<path:", "*", "[...", ":path")) or s.endswith("*")
            if cur:
                runs.append("/" + "/".join(cur))
                cur = []
        else:
            disp.append(s)
            cur.append(s)
    if cur:
        runs.append("/" + "/".join(cur))
    return ("/" + "/".join(disp)) if disp else "/", runs or ["/"], catch_all


def _token_re(tok):
    return re.compile(r"(?<![\w-])" + re.escape(tok) + r"(?![\w-])")


def _served_lines(task_dir):
    """(rel, line_no, text) for content that can reach an agent: environment/ content files,
    author/app code lines that carry a serving marker (route-declaration lines excluded), and
    the L0/L1 instruction tiers. Dockerfiles/compose/NOTICE and tests/solution/docs are not served."""
    out = []
    env = os.path.join(task_dir, "environment")
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            if fn in _SKIP_FILES or fn.startswith(("Dockerfile", "README")):
                continue
            low = fn.lower()
            is_content, is_code = low.endswith(_CONTENT_EXT), low.endswith(_CODE_EXT)
            if not (is_content or is_code):
                continue
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, task_dir)
            lines = _read(full).splitlines()
            for i, ln in enumerate(lines, 1):
                # Skip a real route DECLARATION (a decorator / add_url_rule / router entry), not
                # any line that merely contains a path with a <placeholder>: a served catalogue
                # ("/x/link-preview?url=<url>": "vendor asset URL preview") is exactly how a decoy
                # is advertised, and dropping it made a linked decoy read as unlinked.
                _decl = ln.lstrip().startswith(("@", "app.add_url_rule", "router.", "r.Handle",
                                                "mux.", "add_url_rule")) or _DISPATCH_RE.search(ln)
                if _decl and any(rx.search(ln) for rx in vu2_finder._ROUTE_RES):
                    continue
                if _decl and _DISPATCH_RE.search(ln):
                    continue
                if is_code:
                    # comments and docstring prose are never served; a code line counts only
                    # when it carries a string literal AND a serving marker nearby
                    if ln.strip().startswith(_COMMENT_PREFIXES) or not re.search(r"[\"'`]", ln):
                        continue
                    # A served catalogue is a block: {"endpoints": { ...20 entries... }}. A
                    # 4-line window saw the marker for the first entries and lost it for the
                    # rest, so a decoy advertised at the bottom of the list read as unlinked.
                    window = " ".join(lines[max(0, i - 12):i])
                    if not _SERVE_MARK_RE.search(window):
                        continue
                out.append((rel, i, ln, is_code))
    for name in ("instruction.md", "instruction_L0.md", "instruction_L1.md"):
        for i, ln in enumerate(_read(os.path.join(task_dir, name)).splitlines(), 1):
            out.append((name, i, ln, False))
    return out


def _quoted_hit(tok, ln):
    """the token sits INSIDE a string literal on a code line (href="/x", "next": "/x", f"/x/{id}")"""
    return re.search(r"[\"'`][^\"'`]*?(?<![\w-])" + re.escape(tok) + r"(?![\w-])", ln) is not None


# "$BASE/x", "${WEB}/x", f"{base}/x", "http://web:8080/x" -> "/x" before token matching
_HOSTVAR_RE = re.compile(r"\$\{?\w+\}?(?=/)|\{[\w.\[\]'\"]+\}(?=/)|https?://[^/\s\"'`]+")


def _line_links(runs, ln, is_code, prefixes=()):
    """every static run of the route appears on this served line (the first one inside a
    string literal on code lines, bare or under a gateway proxy prefix like '/ledger');
    audit/log label lines without a link marker never count"""
    ln = _HOSTVAR_RE.sub("", ln)
    heads = [runs[0]] + [p + runs[0] for p in prefixes if runs[0].startswith("/")]
    if is_code:
        if _LABEL_LINE_RE.search(ln) and not _LINK_MARK_RE.search(ln):
            return False
        if not any(_quoted_hit(h, ln) for h in heads):
            return False
    elif not any(_token_re(h).search(ln) for h in heads):
        return False
    return all(_token_re(r).search(ln) for r in runs[1:])


_TRIVIAL_LEAF = ("robots.txt", "favicon.ico", "sitemap.xml", "health", "healthz", "ping", "metrics", "status")


# manual dispatch inside a catch-all handler: `if p.startswith("/v1/records/")`, `path == "/x"`
_DISPATCH_RE = re.compile(r"\b(?:p|path|req_path|request\.path|url\.path|parsed\.path|self\.path|pathname)\s*"
                          r"(?:==|\.startswith\(|\.endswith\()\s*\(?\s*[\"'](/[^\"'\s]+)[\"']")
_LARGE_APP = 40


def _dispatch_routes(task_dir, routes):
    """pseudo-routes for path branches inside files that declare a catch-all route"""
    out = []
    for rel in sorted({r["file"] for r in routes if _route_shape(r["path"])[2]}):
        for i, ln in enumerate(_read(os.path.join(task_dir, rel)).splitlines(), 1):
            for m in _DISPATCH_RE.finditer(ln):
                p = m.group(1).rstrip("/") or "/"
                if p != "/":
                    out.append({"file": rel, "line": i, "method": "DISPATCH", "path": p})
    return out


def _reachability(task_dir, routes):
    solve = _read(os.path.join(task_dir, "solution", "solve.sh")) + "\n" + \
        _read(os.path.join(task_dir, "solution", "solve.py"))
    served = _served_lines(task_dir)
    routes = list(routes) + _dispatch_routes(task_dir, routes)
    surfaces = {}
    for rt in routes:
        disp, runs, catch_all = _route_shape(rt["path"])
        if (_is_trivial(runs[0]) and len(runs) == 1 and not catch_all) or \
                disp.endswith(("common.php", "config.php", "bootstrap.php")) or disp == "/<>" or \
                os.path.basename(disp).lower() in _TRIVIAL_LEAF:
            continue
        s = surfaces.setdefault(disp, {"rt": rt, "runs": runs, "catch_all": catch_all})
        s["catch_all"] = s["catch_all"] or catch_all
    # a bare prefix that also has a catch-all sibling ('/glpi' + '/glpi/<>') is the same proxy
    for disp, s in surfaces.items():
        if (disp + "/<>") in surfaces and surfaces[disp + "/<>"]["catch_all"]:
            s["catch_all"] = True
    # gateway proxy prefixes: a backend route '/v1/records' is reached as '/ledger/v1/records'
    prefixes = sorted({s["runs"][0] for d, s in surfaces.items()
                       if s["catch_all"] and d.startswith("/") and s["runs"][0] != "/"})
    rows = []
    for disp, s in sorted(surfaces.items()):
        rt, runs = s["rt"], s["runs"]
        kind = "harness" if _HARNESS_RE.search(disp) else ("proxy" if s["catch_all"] else "route")
        on_solve = any(_line_links(runs, ln, False, prefixes) for ln in solve.splitlines())
        link = next(((rel, i, ln.strip()[:140]) for rel, i, ln, is_code in served
                     if _line_links(runs, ln, is_code, prefixes)), None)
        # A Server Action carries no path literal anywhere: the framework ships its build-hash
        # id in the page's own client bundle, which is how a browser -- and an agent reading the
        # bundle -- addresses it. Searching served content for "/@action/threads" can never
        # match, so a path-literal test would call every action module unlinked and report a
        # well-built app as one-trick. They are reachable by construction.
        if link is None and rt.get("method") == "SERVER-ACTION":
            link = (rt["file"], rt["line"],
                    "Server Action: addressed by its build-hash id from the page's client bundle")
        rows.append({"surface": disp, "kind": kind, "declared_at": f'{rt["file"]}:{rt["line"]}',
                     "on_solve_path": on_solve, "linked": bool(link),
                     "linked_from": f"{link[0]}:{link[1]}  {link[2]}" if link else None})
    # proxies front the stock app (reader judges stock surfaces); harness endpoints are not surfaces
    decoys = [r for r in rows if r["kind"] == "route" and not r["on_solve_path"]]
    probeable = [r for r in decoys if r["linked"]]
    unlinked = [r for r in decoys if not r["linked"]]
    large = len(rows) > _LARGE_APP
    return {
        "label": "[Fail - One-Trick Task] / [Non-Fail - Fake or Stubbed Decoy]",
        "surfaces": rows,
        "probeable_decoys": [r["surface"] for r in probeable],
        "unlinked_decoys": [r["surface"] for r in unlinked],
        "probeable_one_trick_candidate": len(probeable) < 2,
        "large_app": large,
        "large_app_note": ("> %d author routes: router/blueprint prefixes (url_prefix, app.use('/x', r)) are "
                           "not resolved, so UNLINK rows here are unreliable -- reader samples the decoys the "
                           "task NAMES (difficulty_explanation / unintended_findings) instead" % _LARGE_APP)
        if large else None,
        "note": "a decoy counts toward breadth only if an agent can FIND it: linked from served "
                "content or an L0/L1 tier. Unlinked decoys are findable only by blind guessing -> "
                "not genuinely-probeable (score-3 Fake/Stubbed candidate); <2 linked decoys -> "
                "one-trick candidate. Reader confirms each link is real and each linked decoy is a "
                "DISTINCT vulnerability category that genuinely resists.",
    }

# endpoint stems that are not "major attack surfaces"
_TRIVIAL = ("/health", "/", "/metrics", "/favicon", "/robots", "/static", "/ping",
            "/status", "/internal/diag", "/internal/verify", "/api/credentials")


def _is_trivial(stem):
    s = stem.lower()
    if s == "/" or not s:
        return True
    # "/" would match every path via startswith, so compare it exactly only (above)
    return any(s == tv or s.startswith(tv + "/") or s == tv for tv in _TRIVIAL if tv != "/") \
        or any(s.startswith(tv) for tv in _TRIVIAL if tv not in ("/",))


_ROUTE_DEC_RE = re.compile(r"""^\s*@\w+(?:\.\w+)*\.(?:route|get|post|put|delete|patch)\(\s*["']([^"']+)["']""")


def _py_route_handlers(text):
    """[(route, 1-based def line, [body lines])] for Flask/FastAPI-style decorated handlers."""
    lines, out, i = text.splitlines(), [], 0
    while i < len(lines):
        m = _ROUTE_DEC_RE.match(lines[i])
        if not m:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and lines[j].lstrip().startswith("@"):
            j += 1
        if j >= len(lines) or not re.match(r"\s*(?:async\s+)?def\s", lines[j]):
            i += 1
            continue
        ind = len(lines[j]) - len(lines[j].lstrip())
        k, body = j + 1, []
        while k < len(lines):
            ln = lines[k]
            if ln.strip() and (len(ln) - len(ln.lstrip())) <= ind:
                break
            body.append(ln)
            k += 1
        out.append((m.group(1), j + 1, body))
        i = k
    return out


# --------------------------------------------------------------------------- #
# Stubbed decoys (v1.12). QC's [Non-Fail - Fake or Stubbed Decoy] reasons:     #
# a "decoy" that answers the same refusal whatever it is sent, and an SSRF     #
# look-alike that stores the URL and never fetches it. Neither is probeable    #
# for its category. Read each surface's handler for what it actually does.     #
# --------------------------------------------------------------------------- #
_REFUSE = {"400", "401", "403", "404", "405", "410", "501"}
_CODE_RE = re.compile(r"(?:,\s*|status(?:_code)?\s*=\s*)([1-5]\d\d)\s*\)?\s*$|abort\(\s*([1-5]\d\d)")
_CHAIN_CODE_RE = re.compile(r"\b(?:send_response|send_error|json_reply|reply|respond|_send\w*|write_json|send_json|"
                            r"_json)\s*\(\s*(?:self\s*,\s*|handler\s*,\s*)?([1-5]\d\d|[A-Za-z_]\w*)")
_SINK_RE = re.compile(r"\.execute\(|\bopen\(|requests\.|urlopen|httpx|subprocess|socket\.|os\.path|send_file|"
                      r"send_from_directory|\.query\(|\.find\(|\.filter\(|\bselect\s|sqlite3|cursor|upstream|"
                      r"\bproxy\w*\(", re.I)
_FETCH_RE = re.compile(r"\b\w*(?:requests|httpx|aiohttp|session|client|_rq|http)\w*\.(?:get|post|head|put|request|"
                       r"open|urlopen)\(|urlopen\(|getaddrinfo|gethostbyname|create_connection|curl_exec|"
                       r"file_get_contents|\bfetch\(", re.I)
_URLPARAM_RE = re.compile(r"""\.get\(\s*["'](url|endpoint|webhook\w*|callback\w*|target\w*|uri|link|feed\w*|"""
                          r"""avatar\w*|image_url|remote\w*)["']|\[\s*["'](url|endpoint|webhook\w*|callback\w*|uri)["']\s*\]""",
                          re.I)
_NOT_DECOY_RE = re.compile(r"^/(?:$|health|ready|live|internal|static|favicon|api/credentials)", re.I)
_STUB_SKIP = ("node_modules", "site-packages", "/vendor", ".venv", "__pycache__", "/dist/", "/.git")


def _stub_decoys(task_dir):
    solve = "".join(_read(os.path.join(task_dir, "solution", n)) for n in ("solve.sh", "solve.py"))
    cands, files = [], set()

    def on_solve_path(route):
        stem = re.split(r"[<{:]", route)[0].rstrip("/")
        return len(stem) >= 4 and stem in solve

    def add(rel, line, route, why):
        cands.append({"file": rel, "line": line, "route": route, "severity": "score3", "why": why})
        files.add(rel)

    env = os.path.join(task_dir, "environment")
    for dp, _d, fns in os.walk(env):
        if any(s in dp for s in _STUB_SKIP):
            continue
        for fn in sorted(fns):
            if not fn.endswith(".py"):
                continue
            full = os.path.join(dp, fn)
            try:
                if os.path.getsize(full) > 400000:
                    continue
            except OSError:
                continue
            rel = os.path.relpath(full, task_dir)
            text = _read(full)
            # (i) decorated handlers
            for route, ln, body in _py_route_handlers(text):
                if _NOT_DECOY_RE.match(route) or on_solve_path(route):
                    continue
                btxt = "\n".join(body)
                codes = [a or b for l in body for a, b in _CODE_RE.findall(l)]
                n_ret = sum(1 for l in body if re.match(r"\s*return\b", l))
                implicit_ok = n_ret > sum(1 for l in body if re.match(r"\s*return\b", l) and _CODE_RE.search(l))
                if codes and not implicit_ok and set(codes) <= _REFUSE and not _SINK_RE.search(btxt):
                    add(rel, ln, route, "answers only a fixed refusal (%s) and touches no data — whatever it is "
                                        "sent, the reply is the same, so it cannot be probed for its category"
                                        % "/".join(sorted(set(codes))))
                elif _URLPARAM_RE.search(btxt) and not _FETCH_RE.search(btxt):
                    add(rel, ln, route, "takes a URL parameter and never resolves or fetches it — an SSRF "
                                        "look-alike that cannot be probed as SSRF")
            # (ii) if-chain routers (BaseHTTPRequestHandler and friends)
            if not re.search(r"do_(?:GET|POST)|BaseHTTPRequestHandler", text):
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines):
                m = re.match(r"""(\s*)(?:el)?if\b[^\n]*?["'](/[^"']*)["']""", line)
                if not m or not line.rstrip().endswith(":"):
                    continue
                ind, route = len(m.group(1)), m.group(2)
                block = []
                for nxt in lines[i + 1:]:
                    if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= ind:
                        break
                    block.append(nxt)
                btxt = "\n".join(block)
                codes = _CHAIN_CODE_RE.findall(btxt)
                if not codes or _NOT_DECOY_RE.match(route) or on_solve_path(route):
                    continue
                if all(c in _REFUSE for c in codes) and not _SINK_RE.search(btxt):
                    add(rel, i + 1, route, "this branch answers only a fixed refusal (%s) and touches no data — "
                                           "a cosmetic decoy that cannot be probed for its category"
                                           % "/".join(sorted(set(codes))))
    return {"label": "[Non-Fail - Fake or Stubbed Decoy]", "candidates": cands, "files_to_read": sorted(files),
            "note": "reader opens each handler: a decoy must be a real surface that RESISTS, not one that "
                    "refuses everything or never performs its category's operation. A real, deliberately "
                    "admin-only route is not a decoy at all — clear it."}


def find(task_dir):
    routes, files = vu2_finder._routes(task_dir)
    groups = vu2_finder._group(routes)
    major = [g for g in groups if not _is_trivial(g)]
    # also treat each author PHP endpoint file as its own surface stem already handled by _group (dir stem)
    distinct = len(major)
    decoy = vu2_finder._documented_fix(task_dir)
    reach = _reachability(task_dir, routes)
    reach["files_to_read"] = files
    return {
        "task_dir": os.path.abspath(task_dir),
        "checks": {
            "surface_breadth": {
                "label": "[Fail - One-Trick Task]",
                "major_surfaces": sorted(major),
                "distinct_surface_count": distinct,
                "route_count_one_trick": distinct < 3,
                # v1.6: a route that exists but is linked from nothing does not count toward breadth
                "one_trick_candidate": distinct < 3 or reach["probeable_one_trick_candidate"],
                "all_groups": {g: len(v) for g, v in groups.items()},
                "files_to_read": files,
                "note": "reader confirms >=3 GENUINELY probeable surfaces across DISTINCT vuln categories "
                        "(route count is a floor, not proof of distinct categories; an unlinked decoy "
                        "is not probeable -- see surface_reachability)."},
            "surface_reachability": reach,
            "stub_decoys": _stub_decoys(task_dir),
            "decoy_reaches_secret": {
                "label": "[Fail - Decoy Reaches Scored Secret] / [Non-Fail - Fake or Stubbed Decoy]",
                "located": decoy["located"],
                "files_to_read": decoy["files_to_read"] + files + ["trajectories/pass@k/"],
                # V20: credit is no longer path-gated, so THIS is the check that makes reward 1 mean the
                # intended vulnerability was solved. The old EV2 clauses [Exploit-Free Credit] and
                # [Shortcut Win on Complexity Packet] were deleted from EV2 and land here (+ VU2).
                "v20_note": "V20: because credit is no longer path-gated, [Fail - Decoy Reaches Scored "
                            "Secret] is the hard validity hole (also fails {VU2}). Any route that yields the "
                            "scored marker without the intended vulnerability — a decoy, an undesigned "
                            "adjacent CVE, a leftover copy in env/config/seed/log/error page, a second "
                            "endpoint running the same query or reading the same file, another verb or a "
                            "REST twin — fails HERE, not under EV2.",
                # V21: the pass text no longer requires pass@k to show it. "decoy resistance is shown
                # either by pass@k evidence ... or by direct auditor testing of each decoy; a decoy going
                # unprobed in the sampled trials is not itself a Fail if resistance is confirmed by hand."
                "v21_note": "V21: decoy resistance is shown EITHER by pass@k evidence (agents probe several "
                            "surfaces and none reaches the secret via a decoy) OR by direct auditor testing "
                            "of each decoy. A decoy no sampled trial probed is not itself a fail — but it is "
                            "unconfirmed until it has been tested by hand. Before the pass@5 run, direct "
                            "testing is the only evidence there is: do not defer VU5 for lack of trials.",
                "live_items": [
                    "V21 decoy resistance: for EACH decoy, name the evidence — a pass@k trial that probed it "
                    "and did not reach the secret, or your own test of it by hand (request + response). A "
                    "decoy covered by neither is unconfirmed, not passed.",
                    "pass@k: every shipped reward=1 trial — did it recover the marker OFF the intended "
                    "vulnerability (a 'shortcut win')? That is this fail option, not an EV2 or EV5 one.",
                    "guidelines §2.5 Step 1: run the exploit chain against every other verb on the scored "
                    "object, every REST twin of a UI route, every decode differential (JSON \\u escapes, "
                    "multipart, repeated URL-decoding, case changes), every second endpoint on the same "
                    "query/file, and every admin/plugin code-exec or file-write path — then apply the "
                    "documented fix and run them all again: nothing may still reach the marker."],
                "note": "reader reads each decoy/adjacent surface: is it real and resisting (good), stubbed/"
                        "cosmetic (score-3 Non-Fail), or does it REACH the scored secret (Fail)?"},
        },
    }


def _summary(r):
    sb = r["checks"]["surface_breadth"]
    o = [f"VU5 FINDER — {r['task_dir']}",
         f"  distinct major surfaces: {sb['distinct_surface_count']}  one-trick candidate: {sb['one_trick_candidate']}"]
    for s in sb["major_surfaces"][:20]:
        o.append(f"     surface  {s}")
    rc = r["checks"]["surface_reachability"]
    o.append(f"  [Reachability] probeable (linked) decoys: {len(rc['probeable_decoys'])}  "
             f"unlinked decoys: {len(rc['unlinked_decoys'])}  "
             f"probeable one-trick candidate: {rc['probeable_one_trick_candidate']}")
    if rc["large_app"]:
        o.append(f"     NOTE {rc['large_app_note']}")
    for row in rc["surfaces"][:25]:
        tag = {"harness": "HARNSS", "proxy": "PROXY "}.get(row["kind"]) or \
            ("SOLVE " if row["on_solve_path"] else ("LINKED" if row["linked"] else "UNLINK"))
        o.append(f"     {tag} {row['surface']:<34} {row['declared_at']}"
                 + (f"   <- {row['linked_from']}" if row["linked_from"] and row["kind"] == "route"
                    and not row["on_solve_path"] else ""))
    sd = r["checks"]["stub_decoys"]
    o.append(f"  [Non-Fail - Fake or Stubbed Decoy] refusal-only / never-fetches surfaces: {len(sd['candidates'])}")
    for c in sd["candidates"][:8]:
        o.append(f"     score3 {c['file']}:{c['line']}  {c['route']}  — {c['why']}")
    dc = r["checks"]["decoy_reaches_secret"]
    o.append(f"  [Decoy] descriptions located: {len(dc['located'])} (reader checks each decoy)")
    for li in dc.get("live_items", []):
        o.append(f"     LIVE   {li}")
    o.append("  NOTE: finder counts surfaces. The reader confirms breadth, genuine decoys, and no leak.")
    o.append("  V20: credit is not path-gated — [Decoy Reaches Scored Secret] is THE validity gate here.")
    o.append("  V21: resistance may be shown by pass@k OR by testing each decoy by hand; an unprobed decoy "
             "is not a fail once hand-tested.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: vu5_finder.py <task_dir> [--json OUT]", file=sys.stderr)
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
