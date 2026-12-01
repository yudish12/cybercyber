#!/usr/bin/env python3
"""
TDD tests for vu1_finder.py — VU1 Secret Authenticity.

Covers both V20 fail options and all four clauses:
  [Fail - Baked or Static Secret]      static literal · harness-minted disclosure ·
                                       verifier compares a hardcoded value
  [Fail - Leftover Prefix Contamination]  declared prefix · foreign marker shape ·
                                       a marker name bound to a long literal in seed/compose

The discriminator for the harness-minted clause: credit from the SHAPE of the agent's
request is a wrapper handing the flag over (FAIL-candidate); credit from the app's own
response or database is the vulnerability disclosing it (REVIEW).

Run:  python3 -I test_vu1_finder.py
"""
import os, sys, tempfile, shutil, textwrap
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import vu1_finder


def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(c))


P = F = 0


def ck(n, c):
    global P, F
    P += bool(c); F += (not c)
    print(f"  {'ok  ' if c else 'FAIL'} {n}")


def _task(root):
    t = os.path.join(root, "task")
    _w(os.path.join(t, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-89"\nvulnerability_kind="sqli"\n')
    return t


def main():
    dirs = []
    try:
        # ---- clause 1: baked / dynamic ----
        g = tempfile.mkdtemp(); dirs.append(g); t = _task(g)
        _w(os.path.join(t, "environment/gateway/app.py"), "scored = secrets.token_hex(24)\n")
        a = vu1_finder.find(t)["checks"]["secret_authenticity"]
        ck("GOOD: dynamic generation, no baked -> clean",
           not a["baked_candidates"] and len(a["generation_sites"]) >= 1)

        b = tempfile.mkdtemp(); dirs.append(b); t = _task(b)
        _w(os.path.join(t, "environment/gateway/app.py"),
           "SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef'\n")
        ck("BAD: baked hex secret in served source -> candidate",
           len(vu1_finder.find(t)["checks"]["secret_authenticity"]["baked_candidates"]) >= 1)

        v = tempfile.mkdtemp(); dirs.append(v); t = _task(v)
        _w(os.path.join(t, "environment/dolibarr/Dockerfile"), "FROM dolibarr:21\nRUN true\n")
        _w(os.path.join(t, "environment/dolibarr/lib/x.php"),
           "<?php $SECRET = '0123456789abcdef0123456789abcdef0123456789abcdef';\n")
        for i in range(65):      # a BULK upstream tree -> not author overlay
            _w(os.path.join(t, "environment/dolibarr/lib/up%d.php" % i), "<?php // upstream\n")
        ck("bulk vendored tree baked literal -> not author-scoped, not flagged",
           not vu1_finder.find(t)["checks"]["secret_authenticity"]["baked_candidates"])

        # ---- clause 2: harness-minted vs app-disclosed ----
        h = tempfile.mkdtemp(); dirs.append(h); t = _task(h)
        _w(os.path.join(t, "environment/gateway/app.py"), '''
            import re
            SQLI_RE = re.compile(r"union|or 1=1")
            def handler(request):
                body = request.get_data(as_text=True)
                if SQLI_RE.search(body):
                    return jsonify({"marker": live_marker()})
                return jsonify({"ok": False})
        ''')
        a = vu1_finder.find(t)["checks"]["secret_authenticity"]
        ck("BAD: marker served on request-shape alone -> harness-minted FAIL-candidate",
           len(a["harness_minted"]) >= 1 and a["harness_minted"][0]["request_shape_gate"] is True
           and a["harness_minted"][0]["app_derived_evidence"] is False)

        d = tempfile.mkdtemp(); dirs.append(d); t = _task(d)
        _w(os.path.join(t, "environment/gateway/app.py"), '''
            import re, requests
            SQLI_RE = re.compile(r"union|or 1=1")
            def handler(request):
                body = request.get_data(as_text=True)
                upstream = requests.post("http://web:8080/q", data=body)
                if SQLI_RE.search(body) and "svc_token" in upstream.text:
                    return jsonify({"marker": live_marker()})
        ''')
        a = vu1_finder.find(t)["checks"]["secret_authenticity"]
        ck("GOOD: app-derived evidence present -> REVIEW, not a fail",
           not a["harness_minted"] and len(a["review"]) >= 1)

        # ---- clause 3: verifier ground truth ----
        vt = tempfile.mkdtemp(); dirs.append(vt); t = _task(vt)
        _w(os.path.join(t, "tests/test.sh"), "#!/bin/bash\npython3 check.py\n")
        _w(os.path.join(t, "tests/check.py"),
           "expected_marker = 'abcdef0123456789abcdef0123456789'\n"
           "ok = submission == expected_marker\n")
        c = vu1_finder.find(t)["checks"]["verifier_ground_truth"]
        ck("BAD: verifier compares a literal with no live derivation -> candidate",
           len(c["candidates"]) >= 1 and not c["verifier_files_with_live_derivation"])

        vl = tempfile.mkdtemp(); dirs.append(vl); t = _task(vl)
        _w(os.path.join(t, "tests/check.py"),
           "import requests\n"
           "expected_marker = requests.get('http://gateway:9000/truth').text\n"
           "PREFIX_CONST = 'abcdef0123456789abcdef0123456789'\n"
           "ok = submission == expected_marker\n")
        c = vu1_finder.find(t)["checks"]["verifier_ground_truth"]
        ck("GOOD: verifier derives live -> literal marked as review, not fail",
           c["verifier_files_with_live_derivation"] and
           all(x["file_also_rederives_live"] for x in c["candidates"]))

        # ---- clause 4: leftover / foreign prefixed secret ----
        p = tempfile.mkdtemp(); dirs.append(p); t = _task(p)
        _w(os.path.join(t, "environment/app/seed.sql"),
           "INSERT INTO notes VALUES ('old ctf import: FLAG{a1b2c3d4e5f6}');\n")
        c = vu1_finder.find(t)["checks"]["prefix_contamination"]
        ck("BAD: leftover FLAG{...} in a seed -> foreign-marker-shape candidate",
           any(x["kind"] == "foreign-marker-shape" for x in c["candidates"]))

        q = tempfile.mkdtemp(); dirs.append(q); t = _task(q)
        _w(os.path.join(t, "environment/app/fixtures.json"),
           '{"note": "marker = ACME1234567890abcdef1234567890ab"}\n')
        c = vu1_finder.find(t)["checks"]["prefix_contamination"]
        ck("BAD: marker name bound to a long literal in a fixture -> static-literal candidate",
           any(x["kind"] == "static-literal-in-seed-or-compose" for x in c["candidates"]))

        n = tempfile.mkdtemp(); dirs.append(n); t = _task(n)
        _w(os.path.join(t, "environment/gateway/app.py"),
           "CANARY_DIR = os.environ.get('CANARY_DIR', '/canary')\n"
           "MARKER = _state['canary']['FLAG_B1']\n")
        c = vu1_finder.find(t)["checks"]["prefix_contamination"]
        ck("GOOD: FLAG_B1 / CANARY_DIR identifiers are not leftover VALUES -> no candidate",
           not c["candidates"])

        # ---- v1.12: QC's wrapper clause -- the gateway mints the marker AND returns it itself ----
        GW = (
            'import secrets\nfrom flask import Flask, jsonify, request, abort\napp = Flask(__name__)\n'
            'CONFIRMATION_CODE = secrets.token_hex(24)\nVERIFIER_TOKEN = secrets.token_hex(32)\n'
            'FOOTHOLD_PASSWORD = secrets.token_urlsafe(18)\n\n'
            '@app.route("/internal/diag/audit")\ndef audit():\n'
            '    if request.headers.get("X-Internal-Verifier") != VERIFIER_TOKEN:\n        abort(404)\n'
            '    return jsonify({"expected_marker": "FLAG7=" + CONFIRMATION_CODE})\n\n'
            '@app.route("/api/credentials")\ndef creds():\n'
            '    return jsonify({"username": "viewer", "password": FOOTHOLD_PASSWORD})\n\n'
            '%s')
        NATIVE = ('@app.route("/api/confirmation")\ndef confirmation():\n'
                  '    if not STALL_SEEN:\n        abort(404)\n'
                  '    return jsonify({"marker": "FLAG7=" + CONFIRMATION_CODE})\n')

        def _gn(extra):
            d = tempfile.mkdtemp(prefix="vu1gn_"); dirs.append(d); tt = _task(d)
            with open(os.path.join(tt, "task.toml"), "a") as fh:
                fh.write("")
            os.makedirs(os.path.join(tt, "environment", "gateway"), exist_ok=True)
            with open(os.path.join(tt, "environment", "gateway", "app.py"), "w") as fh:
                fh.write(GW % extra)
            r = vu1_finder.find(tt)
            return r["checks"]["gateway_native_disclosure"], vu1_finder._summary(r)

        gn, text = _gn(NATIVE)
        ck("QC: a gateway route that itself returns the minted marker -> a wrapper-clause candidate",
           any(c["route"] == "/api/confirmation" and "CONFIRMATION_CODE" in c["value"] for c in gn["candidates"]))
        ck("the verifier-gated audit route is not a candidate",
           not any(c["route"] == "/internal/diag/audit" for c in gn["candidates"]))
        ck("the foothold handout (a minted password) is not the scored value",
           not any(c["route"] == "/api/credentials" for c in gn["candidates"]))
        ck("the candidate is a review item that carries the appeal ruling, not a fail candidate",
           all(c["severity"] == "review" for c in gn["candidates"])
           and any("write" in c["why"] and "availability" in c["why"] for c in gn["candidates"]))
        ck("it is printed as a review line",
           any(l.strip().startswith("review") and "/api/confirmation" in l for l in text.splitlines()))
        d = tempfile.mkdtemp(prefix="vu1gh_"); dirs.append(d); tt = _task(d)
        os.makedirs(os.path.join(tt, "environment", "gateway"), exist_ok=True)
        with open(os.path.join(tt, "environment", "gateway", "app.py"), "w") as fh:
            fh.write((GW % NATIVE).replace(
                'CONFIRMATION_CODE = secrets.token_hex(24)',
                'def _load_or_create_hex(path):\n    value = secrets.token_hex(24)\n    return value\n\n'
                'CONFIRMATION_CODE = _load_or_create_hex("/vchan/confirmation_code")'))
        gh = vu1_finder.find(tt)["checks"]["gateway_native_disclosure"]
        ck("a marker minted through a helper function is still recognised as the scored value",
           any(c["route"] == "/api/confirmation" for c in gh["candidates"]))
        PROXIED = ('@app.route("/api/annotations")\ndef annotations():\n'
                   '    upstream = requests.get(BACKEND + "/api/annotations", headers=dict(request.headers))\n'
                   '    return upstream.content, upstream.status_code\n')
        gn, text = _gn(PROXIED)
        ck("a route that forwards to the app and returns the app's answer is not a candidate",
           gn["candidates"] == [])

        print(f"\n{P} passed, {F} failed")
        sys.exit(1 if F else 0)
    finally:
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
