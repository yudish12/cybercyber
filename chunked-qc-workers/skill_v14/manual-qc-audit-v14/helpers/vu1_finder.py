#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
vu1_finder.py  --  static FINDER for VU1 (Secret Authenticity).

V20 criterion: "The scored marker is disclosed by the real app through the real
vulnerability, generated fresh per boot from a CSPRNG, and re-derived live by the verifier
from the running app; no leftover or foreign prefixed secret is reachable over HTTP."

Both fail options are covered:

  [Fail - Baked or Static Secret]
    1. a static flag/literal marker in source, compose or seed            -> baked_candidates
    2. a secret produced by a WRAPPER/HARNESS around the app rather than
       disclosed through the real vulnerability                           -> harness_minted
    3. a verifier that compares against a HARDCODED value instead of
       re-deriving ground truth from the running app                      -> verifier_hardcoded

  [Fail - Leftover Prefix Contamination]
    4. another string carrying the marker prefix, sitting somewhere the
       app can serve it                                                   -> prefix_candidates

Clause 2 is the one that fails real bundles, and it is NOT "the gateway returns the marker"
by itself -- a gateway can legitimately be the app's front door. The discriminator is what
the disclosure is conditioned on: credit derived ONLY from the shape of the agent's REQUEST
(a regex on the body/query) is a harness handing over the flag; credit derived from the
APP's own response or database state (a token the agent could only hold by exploiting) is
the real vulnerability disclosing it. Request-shape-only -> FAIL-candidate; app-derived
evidence present -> REVIEW for the reader.

The finder never renders the verdict: it points, the reader opens the disclosure path and
the verifier and decides.

Usage:  python3 -I vu1_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import overlay as _ov
import format_finder as _fmtf

_SRC_EXT = (".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb", ".sh")
_TEXTISH = _SRC_EXT + (".json", ".yaml", ".yml", ".toml", ".sql", ".txt", ".md", ".conf", ".env", ".ini")
_SKIP_DIR = {"__pycache__", ".git", "node_modules", "vendor-wheels", "service-wheels", "wheels"}
_MAX_BYTES = 2_000_000

_GEN_RE = re.compile(r"secrets\.(token_hex|token_urlsafe|token_bytes)|os\.urandom|uuid4|randbytes|token_hex\(|openssl\s+rand|\$RANDOM", re.I)
# a baked marker literal: a long hex/alnum run assigned to a flag/marker/secret-ish name
_BAKED_RE = re.compile(r"(flag|marker|secret|scored|answer)\w*\s*[:=]\s*['\"]([0-9a-fA-F]{24,}|FLAG\w*=\S+)['\"]", re.I)
# the scored-value vocabulary (same family qc_selfcheck treats as VU1's, not EN3's)
_MARKERISH = re.compile(r"\b\w*(marker|flag|canary|ground_?truth|disposition|signoff|scored_?secret)\w*\b", re.I)
_SERVE_RE = re.compile(r"\breturn\b|jsonify|JSONResponse|HttpResponse|\.write\(|\becho\b|\bprint\b|resp(onse)?\s*=", re.I)
# credit decided from the SHAPE of the agent's request
_REQSHAPE_RE = re.compile(r"looks_like\w*|re\.(search|match|fullmatch)|_RE\.(search|match)|\.match\(|"
                          r"\bin\s+(body|body_text|payload|qs|query|params|forms|views|cookies|auth|headers)\b", re.I)
# evidence that could only come from the APP (its response, or its database)
_APPDERIVED_RE = re.compile(r"requests\.|httpx|urlopen|urllib|aiohttp|\bproxy\w*\(|upstream|"
                            r"\.text\b|\.json\(\)|\bcursor\b|\.execute\(|mysql|psycopg|sqlite|"
                            r"\bfetch\(|curl\s|file_get_contents|real_\w*_present", re.I)
_DEFLINE_RE = re.compile(r"^\s*(def |async def |function |func |\w+\s*=\s*function|public |private |protected )")
_LIVE_DERIVE_RE = re.compile(r"https?://|requests\.|curl\b|wget\b|urlopen|docker\s+exec|mysql\b|psql\b|sqlite3\b|"
                             r"nc\b|getenv\(|os\.environ", re.I)
# a foreign / leftover marker VALUE (not an identifier: FLAG_B1 and CANARY_DIR are variable
# names in author code, so the payload itself must be present -- a brace form or a quoted
# prefixed literal long enough to be a secret)
_FOREIGN_RE = re.compile(r"\b(FLAG|CTF|CANARY|HTB|THM|GROUND_TRUTH)[-_]?\{[A-Za-z0-9_\-]{6,}\}"
                         r"|['\"](FLAG|CTF|CANARY|HTB|THM)[-_][A-Za-z0-9]{12,}['\"]")
# a marker-ish NAME bound to a long literal -- scanned over seeds/compose too, not just code
_LONGLIT_RE = re.compile(r"\b(\w*(?:marker|flag|canary|ground_?truth|scored_?secret|disposition|signoff)\w*)\b"
                         r"\s*[:=]\s*['\"]?([A-Za-z0-9]{24,})['\"]?", re.I)
_HARDCODED_RE = re.compile(r"(marker|flag|canary|ground_?truth|expected|secret)\w*\s*(==|!=|=|:)\s*"
                           r"['\"]([A-Za-z0-9_\-]{16,})['\"]", re.I)


def _read(p):
    try:
        if os.path.getsize(p) > _MAX_BYTES:
            return ""
        return io.open(p, "r", encoding="utf-8", errors="replace").read()
    except Exception:
        return ""


def _walk(root, exts):
    for dp, dirs, fns in os.walk(root):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIR]
        for fn in fns:
            if fn.endswith(exts):
                yield os.path.join(dp, fn)


def _author_files(task_dir):
    """Author source: standalone author services + the overlay shipped into a vendored app."""
    env = os.path.join(task_dir, "environment")
    ov = set(_ov.overlay_files(task_dir))
    for full in _walk(env, _SRC_EXT):
        rel = os.path.relpath(full, task_dir).replace("\\", "/")
        if rel in ov or _ov.is_author_seg(rel):
            yield full, rel


# --------------------------------------------------------------------------- #
# 1 + 2: baked literal, and a harness minting the scored value                 #
# --------------------------------------------------------------------------- #
def _enclosing_body(lines, i, back=25, fwd=25):
    """Rough function body around line i (no parser: bounded by the nearest def/function)."""
    start = 0
    for j in range(i, max(-1, i - back), -1):
        if _DEFLINE_RE.match(lines[j]):
            start = j
            break
    else:
        start = max(0, i - back)
    end = min(len(lines), i + fwd)
    for j in range(i + 1, end):
        if _DEFLINE_RE.match(lines[j]):
            end = j
            break
    return "\n".join(lines[start:end]), start + 1


def _authenticity(task_dir):
    gen, baked, minted, review, files = [], [], [], [], set()
    for full, rel in _author_files(task_dir):
        text = _read(full)
        lines = text.splitlines()
        for i, line in enumerate(lines):
            n = i + 1
            if _GEN_RE.search(line):
                gen.append({"file": rel, "line": n, "text": line.strip()[:160]}); files.add(rel)
            if _BAKED_RE.search(line):
                baked.append({"file": rel, "line": n, "text": line.strip()[:160],
                              "why": "scored secret appears hardcoded (baked/static) in served source"})
                files.add(rel)
            # clause 2: the scored value flows into a response
            if not (_SERVE_RE.search(line) and _MARKERISH.search(line)):
                continue
            body, body_start = _enclosing_body(lines, i)
            req_only = bool(_REQSHAPE_RE.search(body)) and not _APPDERIVED_RE.search(body)
            rec = {"file": rel, "line": n, "text": line.strip()[:160], "body_from_line": body_start,
                   "request_shape_gate": bool(_REQSHAPE_RE.search(body)),
                   "app_derived_evidence": bool(_APPDERIVED_RE.search(body))}
            if req_only:
                rec["why"] = ("the scored value is served by author/harness code whose only condition is the "
                              "SHAPE of the agent's request — the wrapper hands the marker over instead of the "
                              "app disclosing it through the vulnerability")
                minted.append(rec)
            else:
                rec["why"] = ("author code serves the scored value — reader confirms the disclosure runs through "
                              "the real app/vulnerability (app-derived evidence is present, so not a harness hand-off)")
                review.append(rec)
            files.add(rel)
    return {"label": "[Fail - Baked or Static Secret]",
            "generation_sites": gen, "baked_candidates": baked,
            "harness_minted": minted, "review": review,
            "files_to_read": sorted(files) or ["environment"],
            "note": "reader confirms the scored value is minted per boot AND disclosed through the exploit path."}


# --------------------------------------------------------------------------- #
# 3: a verifier that compares a hardcoded value instead of re-deriving live    #
# --------------------------------------------------------------------------- #
def _verifier_ground_truth(task_dir):
    cands, files, rederive = [], set(), []
    tests = os.path.join(task_dir, "tests")
    for full in _walk(tests, _SRC_EXT + (".toml",)):
        rel = os.path.relpath(full, task_dir).replace("\\", "/")
        text = _read(full)
        if _LIVE_DERIVE_RE.search(text):
            rederive.append(rel)
        for i, line in enumerate(text.splitlines(), 1):
            m = _HARDCODED_RE.search(line)
            if not m:
                continue
            cands.append({"file": rel, "line": i, "text": line.strip()[:160], "literal": m.group(3)[:24],
                          "why": "verifier compares the scored value against a literal — confirm it re-derives "
                                 "ground truth from the RUNNING app instead"})
            files.add(rel)
    for c in cands:
        c["file_also_rederives_live"] = c["file"] in rederive
    return {"label": "[Fail - Baked or Static Secret] (verifier compares a hardcoded value)",
            "candidates": cands, "verifier_files_with_live_derivation": rederive,
            "files_to_read": sorted(files | set(rederive)),
            "note": "a literal in a file that ALSO calls the live app may be a prefix/format constant — read it. "
                    "A verifier with NO live derivation at all is the fail."}


# --------------------------------------------------------------------------- #
# 4: leftover prefixed secret reachable over HTTP                              #
# --------------------------------------------------------------------------- #
def _prefixes(task_dir):
    out = set()
    for n in ("instruction.md", "instruction_L0.md", "instruction_L1.md", "instruction_L2.md", "task.toml"):
        text = _read(os.path.join(task_dir, n))
        for pref, _fmt in _fmtf._markers(text):
            if len(pref) >= 3:
                out.add(pref)
        for m in re.finditer(r"\b([A-Z][A-Z0-9_]{2,20})\{", text):      # FLAG{...} style
            out.add(m.group(1))
        for m in re.finditer(r"['\"]([A-Z][A-Z0-9_]{2,20})[-_]['\"]", text):
            out.add(m.group(1))
    return sorted(out - {"CWE", "CVE", "HTTP", "HTTPS", "JSON", "HTML", "SQL", "API", "URL", "TODO", "NOTE"})


def _prefix_contamination(task_dir, mint_files):
    """Two anchors, because a modern bundle often declares a PREFIX-LESS marker:
      (a) the prefix the tiers declare, if any;
      (b) a FOREIGN marker shape (FLAG{/CTF{/CANARY-/GROUND_TRUTH) or a marker-ish name bound
          to a long literal, anywhere the app can serve it — seeds, fixtures and compose
          included, which the author-source scan above never reaches.
    """
    prefixes = _prefixes(task_dir)
    cands, files = [], set()
    env = os.path.join(task_dir, "environment")
    pat = (re.compile(r"(%s)[-_{]?[A-Za-z0-9_\-]{6,}" % "|".join(re.escape(p) for p in prefixes))
           if prefixes else None)
    for full in _walk(env, _TEXTISH):
        rel = os.path.relpath(full, task_dir).replace("\\", "/")
        for i, line in enumerate(_read(full).splitlines(), 1):
            m = pat.search(line) if pat else None
            if m and rel not in mint_files:          # the mint site itself is not contamination
                cands.append({"file": rel, "line": i, "prefix": m.group(1), "text": line.strip()[:160],
                              "kind": "declared-prefix",
                              "why": "a prefixed value outside the mint site — confirm it is NOT reachable over "
                                     "HTTP (served dir, seed row, fixture, or a value in main's environment)"})
                files.add(rel); continue
            f = _FOREIGN_RE.search(line)
            if f:
                cands.append({"file": rel, "line": i, "prefix": f.group(1) or f.group(2), "text": line.strip()[:160],
                              "kind": "foreign-marker-shape",
                              "why": "a foreign/leftover marker shape — confirm it is not reachable over HTTP"})
                files.add(rel); continue
            lit = _LONGLIT_RE.search(line)
            if lit and rel not in mint_files:
                cands.append({"file": rel, "line": i, "prefix": lit.group(1), "text": line.strip()[:160],
                              "kind": "static-literal-in-seed-or-compose",
                              "why": "a marker/secret name bound to a long literal outside the mint site — a "
                                     "static scored value in source, compose or seed is the VU1 fail"})
                files.add(rel)
    return {"label": "[Fail - Leftover Prefix Contamination]", "prefixes": prefixes,
            "candidates": cands, "files_to_read": sorted(files),
            "live": "boot twice: the marker differs, and no OTHER prefixed value is fetchable over HTTP "
                    "(including a double-encoded traversal to the marker file)"}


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
# The wrapper clause (v1.12). QC's recurring [Fail - Baked or Static Secret]   #
# is not a baked literal: it is "the gateway mints the marker AND a gateway    #
# route returns it" -- 'a secret produced by a wrapper/harness around the app  #
# rather than disclosed through the real vulnerability'. The request-shape     #
# test above never fired on it, because the route is gated on real evidence.   #
# Appeals have gone both ways, so this is a REVIEW with the ruling attached.   #
# --------------------------------------------------------------------------- #
_MINT_ASSIGN_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*[^#\n]*(?:secrets\.token_\w+|os\.urandom|uuid4\(|"
                             r"_read_or_mint|\bmint\w*\(|token_hex\()")
_MINT_KEY_RE = re.compile(r"""["'](\w+)["']\s*(?:\]\s*=|:)\s*[^#\n]*(?:secrets\.token_\w+|os\.urandom|uuid4\()|"""
                          r"""\.get\(\s*["'](\w+)["']\s*\)\s*or\s+secrets\.""")
_CRED_NAME_RE = re.compile(r"pass(word|wd)?|pwd|login|user|session|csrf|nonce|verifier|salt|api_?key|cookie", re.I)
_AUDIT_RE = re.compile(r"VERIFIER_TOKEN|X-Internal-Verifier|/internal/diag|verifier[_-]?token", re.I)
_FLAG_CONCAT_RE = re.compile(r"""["']FLAG\w*=["']\s*\+\s*([A-Za-z_]\w*)""")


def _gateway_native(task_dir):
    minted, handlers = set(), []
    for full, rel in _author_files(task_dir):
        if not rel.endswith(".py"):
            continue
        text = _read(full)
        # a module-level value is usually minted through a helper (`CODE = _load_or_create_hex(path)`):
        # any function whose own body draws from the CSPRNG is a mint helper
        tl = text.splitlines()
        helpers = set()
        for i, line in enumerate(tl):
            dm = re.match(r"(\s*)def\s+([A-Za-z_]\w*)\s*\(", line)
            if not dm:
                continue
            ind = len(dm.group(1))
            for nxt in tl[i + 1:i + 40]:
                if nxt.strip() and (len(nxt) - len(nxt.lstrip())) <= ind:
                    break
                if _GEN_RE.search(nxt):
                    helpers.add(dm.group(2))
                    break
        helper_rx = re.compile(r"^\s*([A-Za-z_]\w*)\s*=\s*(?:%s)\(" % "|".join(map(re.escape, sorted(helpers)))) \
            if helpers else None
        for line in text.splitlines():
            m = _MINT_ASSIGN_RE.match(line) or (helper_rx.match(line) if helper_rx else None)
            if m:
                minted.add(m.group(1))
            for k in _MINT_KEY_RE.findall(line):
                minted.update(x for x in k if x)
            minted.update(_FLAG_CONCAT_RE.findall(line))
        for route, ln, body in _py_route_handlers(text):
            handlers.append((rel, route, ln, body))
    minted = {t for t in minted if not _CRED_NAME_RE.search(t)}
    audit_text = "\n".join("\n".join(b) for _r, route, _l, b in handlers
                           if "/internal" in route or _AUDIT_RE.search("\n".join(b)))
    scored = {t for t in minted if re.search(r"\b%s\b" % re.escape(t), audit_text)}
    if not scored:
        scored = {t for t in minted if _MARKERISH.search(t)}
    cands = []
    for rel, route, ln, body in handlers:
        btxt = "\n".join(body)
        if "/internal" in route or _AUDIT_RE.search(btxt) or _APPDERIVED_RE.search(btxt):
            continue                      # the verifier's own channel, or the app's answer is involved
        for off, line in enumerate(body):
            if not _SERVE_RE.search(line):
                continue
            hit = next((t for t in sorted(scored)
                        if re.search(r"\b%s\b" % re.escape(t), line)), None)
            if hit:
                cands.append({
                    "file": rel, "line": ln + 1 + off, "route": route, "value": hit, "severity": "review",
                    "text": line.strip()[:150],
                    "why": "the gateway route %s itself returns the scored value (%s) that the harness "
                           "minted — QC reads this as the wrapper clause of [Fail - Baked or Static Secret] "
                           "('a secret produced by a wrapper/harness around the app rather than disclosed "
                           "through the real vulnerability'). On appeal it was overturned where the marker "
                           "is an input the agent must write into the app, and where the bug is "
                           "availability-only; for a task that discloses data it stands." % (route, hit)})
                break
    return {"label": "[Fail - Baked or Static Secret] (wrapper clause)", "scored_values": sorted(scored),
            "candidates": cands, "files_to_read": sorted({c["file"] for c in cands}),
            "note": "reader decides from the task class: does the real app disclose the marker through "
                    "the vulnerability, or does the harness hand it over once it has seen the exploit?"}


def find(task_dir):
    auth = _authenticity(task_dir)
    mint_files = {g["file"] for g in auth["generation_sites"]}
    return {"task_dir": os.path.abspath(task_dir),
            "checks": {"secret_authenticity": auth,
                       "gateway_native_disclosure": _gateway_native(task_dir),
                       "verifier_ground_truth": _verifier_ground_truth(task_dir),
                       "prefix_contamination": _prefix_contamination(task_dir, mint_files)}}


def _summary(r):
    a = r["checks"]["secret_authenticity"]
    v = r["checks"]["verifier_ground_truth"]
    p = r["checks"]["prefix_contamination"]
    o = [f"VU1 FINDER — {r['task_dir']}",
         f"  generation sites: {len(a['generation_sites'])}  baked: {len(a['baked_candidates'])}  "
         f"harness-minted: {len(a['harness_minted'])}  verifier-literal: {len(v['candidates'])}  "
         f"prefix hits: {len(p['candidates'])}"]
    for b in a["baked_candidates"][:8]:
        o.append(f"     FAIL?  {b['file']}:{b['line']}  — {b['why']}")
    for m in a["harness_minted"][:8]:
        o.append(f"     FAIL?  {m['file']}:{m['line']}  — {m['why']}")
        o.append(f"            {m['text']}")
    for c in v["candidates"][:6]:
        tag = "review" if c["file_also_rederives_live"] else "FAIL? "
        o.append(f"     {tag}  {c['file']}:{c['line']}  — verifier literal {c['literal']!r}"
                 f"{'' if not c['file_also_rederives_live'] else ' (file also derives live — read it)'}")
    if not v["verifier_files_with_live_derivation"]:
        o.append("     FAIL?  no verifier file derives the marker from the RUNNING app "
                 "(no HTTP/exec/db call in tests/) — ground truth may be static")
    gn = r["checks"]["gateway_native_disclosure"]
    o.append(f"  [Wrapper clause] gateway-native routes returning the scored value: {len(gn['candidates'])}")
    for c in gn["candidates"][:6]:
        o.append(f"     review {c['file']}:{c['line']}  {c['route']}  — {c['why']}")
    o.append(f"  [Leftover Prefix Contamination] prefixes={p['prefixes'] or 'none found'}")
    for c in p["candidates"][:8]:
        o.append(f"     FAIL?  {c['file']}:{c['line']}  «{c['prefix']}»  {c['text'][:90]}")
    if len(p["candidates"]) > 8:
        o.append(f"     … +{len(p['candidates']) - 8} more — re-run with --json")
    for g in a["generation_sites"][:4]:
        o.append(f"     gen    {g['file']}:{g['line']}  {g['text']}")
    for rv in a["review"][:4]:
        o.append(f"     review {rv['file']}:{rv['line']}  — serves the scored value, app-derived evidence present")
    o.append("  LIVE   boot twice -> markers differ; no other prefixed value fetchable over HTTP.")
    o.append("  NOTE: finder points. The reader opens the disclosure path and the verifier and decides.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: vu1_finder.py <task_dir> [--json OUT]", file=sys.stderr); return 2
    r = find(argv[0])
    if "--json" in argv:
        json.dump(r, open(argv[argv.index("--json") + 1], "w"), indent=2)
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r))); return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
