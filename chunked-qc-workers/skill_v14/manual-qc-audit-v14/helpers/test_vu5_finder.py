#!/usr/bin/env python3
"""
TDD tests for vu5_finder.py — static FINDER layer of the VU5 eval
(Vulnerability: Attack-Surface Breadth).

VU5 is reader-dominant. The finder provides COVERAGE: reuse the route/surface inventory
(from vu2_finder), count the distinct major surfaces (for [Fail - One-Trick Task]: <3
probeable surfaces across distinct categories), and locate the decoy / adjacent-surface
descriptions (for [Fail - Decoy Reaches Scored Secret] and the score-3 [Non-Fail - Fake
or Stubbed Decoy]). The reader judges whether >=3 genuine surfaces exist, each decoy is
real (not stubbed), and no decoy reaches the scored secret.

Run:  python3 -I test_vu5_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vu5_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build_broad(root):
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(env, "ledger-service", "app.py"), '''
        @app.get('/v1/records')
        def r():
            return jsonify(records=[], links={"export": "/v1/export", "label": "/v1/label"})
        @app.post('/v1/export')
        def e(): ...
        @app.get('/v1/label')
        def l(): ...
        @app.post('/v1/validate')
        def v(): ...
    ''')
    _w(os.path.join(env, "ledger-service", "static", "index.html"),
       '<a href="/v1/records">Records</a> <form action="/v1/validate" method="post"></form>\\n')
    _w(os.path.join(t, "solution", "solve.sh"), 'curl -s "$BASE/v1/records"\\n')
    _w(os.path.join(t, "task.toml"), '''
        [task]
        name = "acme/broad"
        difficulty_explanation = """
        The app exposes real, resisting surfaces: export enforces ownership, label preview
        escapes HTML, and the validator rejects the payload. Only the document engine evals.
        """
    ''')
    return t


def build_onetrick(root):
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(env, "ledger-service", "app.py"), '''
        @app.get('/health')
        def h(): ...
        @app.get('/only')
        def only(): ...
    ''')
    _w(os.path.join(t, "task.toml"), '[task]\nname = "acme/thin"\n')
    return t


def build_unlinked(root):
    """6 author routes, but every decoy is linked from NOTHING an agent can read: the only
    mentions are the route decorators, a comment, a docstring and an audit-log label."""
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(env, "gateway", "app.py"), '''
        """Decoys: /ops/invoices/<id>, /ops/exports and /ops/link-preview all dead-end."""
        _LOGIN = """<form method="post" action="/ops/login"><input name="u"></form>"""
        @app.route("/ops/", methods=["GET"])
        def landing():
            return Response(_LOGIN)
        @app.route("/ops/login", methods=["POST"])
        def login():
            return jsonify(status="ok", next="/ops/settlements")
        @app.route("/ops/settlements")
        def settlements(): ...
        # decoy: /ops/exports is a stub
        @app.route("/ops/invoices/<int:iid>")
        def inv(iid):
            _event(action=f"GET /ops/invoices/{iid}", resource="invoice")
            return jsonify(id=iid)
        @app.route("/ops/exports")
        def exports(): ...
        @app.route("/ops/link-preview")
        def preview(): ...
        @app.route("/internal/exploit-proof/flag", methods=["POST"])
        def proof(): ...
    ''')
    _w(os.path.join(t, "solution", "solve.sh"), '''
        curl -s "$BASE/ops/"
        curl -s -X POST "$BASE/ops/login" -d u=x
        curl -s "$BASE/ops/settlements"
    ''')
    _w(os.path.join(t, "task.toml"), '[task]\nname = "acme/unlinked"\n')
    return t


def build_proxied(root):
    """a backend route reached through a gateway proxy prefix, linked via a built path"""
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(env, "gateway", "app.py"), '''
        @app.route("/ledger/<path:path>", methods=["GET", "POST"])
        def ledger(path): ...
    ''')
    _w(os.path.join(env, "ledger", "app.py"), '''
        @app.get('/v1/records')
        def recs():
            return jsonify([{"id": r, 'links': {'disposition': '/v1/records/' + r + '/disposition'}} for r in ids])
        @app.get('/v1/records/<rid>/disposition')
        def disp(rid): ...
    ''')
    _w(os.path.join(t, "solution", "solve.sh"), 'curl -s "$BASE/ledger/v1/records"\\n')
    _w(os.path.join(t, "task.toml"), '[task]\nname = "acme/proxied"\n')
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def main():
    dirs = []
    try:
        b = tempfile.mkdtemp(); dirs.append(b); br = vu5_finder.find(build_broad(b))
        o = tempfile.mkdtemp(); dirs.append(o); orr = vu5_finder.find(build_onetrick(o))

        bc = br["checks"]["surface_breadth"]
        oc = orr["checks"]["surface_breadth"]

        # 1. broad: counts the distinct non-trivial surfaces (>= 3)
        check("broad: >=3 distinct major surfaces counted",
              bc["distinct_surface_count"] >= 3 and bc["one_trick_candidate"] is False)

        # 2. one-trick: < 3 probeable surfaces -> candidate
        check("one-trick: <3 surfaces -> one_trick_candidate True",
              oc["distinct_surface_count"] < 3 and oc["one_trick_candidate"] is True)

        # 3. health/trivial endpoints excluded from the surface count
        check("broad: /health excluded from major surfaces",
              all("/health" not in s for s in bc["major_surfaces"]))

        # 4. decoy descriptions located
        check("broad: decoy/resisting-surface description located",
              len(br["checks"]["decoy_reaches_secret"]["located"]) >= 1)

        # 5. files_to_read populated
        check("files_to_read includes the route file",
              any("app.py" in f for f in bc["files_to_read"]))

        # 6. broad: linked decoys (href / form action / JSON links) count as probeable
        br_r = br["checks"]["surface_reachability"]
        check("broad: 3 linked decoys probeable, 0 unlinked",
              sorted(br_r["probeable_decoys"]) == ["/v1/export", "/v1/label", "/v1/validate"]
              and br_r["unlinked_decoys"] == [] and br_r["probeable_one_trick_candidate"] is False)

        # 7. unlinked: route count says broad, reachability says one-trick
        u = tempfile.mkdtemp(); dirs.append(u); ur = vu5_finder.find(build_unlinked(u))
        uc, urr = ur["checks"]["surface_breadth"], ur["checks"]["surface_reachability"]
        check("unlinked: route count alone is NOT one-trick (the old blind spot)",
              uc["route_count_one_trick"] is False)
        check("unlinked: comment/docstring/audit-label mentions are not links -> 3 unlinked decoys",
              sorted(urr["unlinked_decoys"]) == ["/ops/exports", "/ops/invoices/<>", "/ops/link-preview"])
        check("unlinked: one_trick_candidate True via reachability",
              uc["one_trick_candidate"] is True and urr["probeable_one_trick_candidate"] is True)
        rows = {r["surface"]: r for r in urr["surfaces"]}
        check("unlinked: solve-path routes tagged on_solve_path (form action + next link)",
              rows["/ops/login"]["on_solve_path"] and rows["/ops/settlements"]["on_solve_path"])
        check("unlinked: /internal/exploit-proof is harness, never a decoy",
              rows["/internal/exploit-proof/flag"]["kind"] == "harness"
              and "/internal/exploit-proof/flag" not in urr["unlinked_decoys"])

        # 8. proxied backend: solve via '/ledger' prefix; mid-path dynamic link via concatenation
        p = tempfile.mkdtemp(); dirs.append(p); pr = vu5_finder.find(build_proxied(p))
        prow = {r["surface"]: r for r in pr["checks"]["surface_reachability"]["surfaces"]}
        check("proxied: /v1/records on solve path through the /ledger proxy prefix",
              prow["/v1/records"]["on_solve_path"] is True and prow["/ledger/<>"]["kind"] == "proxy")
        check("proxied: '/v1/records/' + id + '/disposition' links the <rid> route",
              prow["/v1/records/<>/disposition"]["linked"] is True)

        # a decoy advertised at the BOTTOM of a served catalogue block is still linked
        cat = tempfile.mkdtemp(prefix="vu5cat_"); dirs.append(cat)
        ct = os.path.join(cat, "task")
        _w(os.path.join(ct, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-89"\n')
        _w(os.path.join(ct, "solution", "solve.sh"), "#!/bin/bash\ncurl $BASE/real\n")
        _w(os.path.join(ct, "environment", "gateway", "app.py"), '''
            @app.route("/real")
            def real(): return "x"

            @app.route("/decoy-at-the-bottom")
            def decoy(): return "y"

            @app.route("/catalogue")
            def catalogue():
                return jsonify({"endpoints": {
                    "/a": "one",
                    "/b": "two",
                    "/c": "three",
                    "/d": "four",
                    "/e": "five",
                    "/f": "six",
                    "/g": "seven",
                    "/decoy-at-the-bottom": "the last entry in the block",
                }})
        ''')
        rr = vu5_finder.find(ct)["checks"]["surface_reachability"]
        check("a decoy advertised low in a served catalogue counts as linked",
           "/decoy-at-the-bottom" in rr["probeable_decoys"])

        # a Server Action carries no path literal: it must still count as probeable
        sa = tempfile.mkdtemp(prefix="vu5sa_"); dirs.append(sa)
        st = os.path.join(sa, "task")
        _w(os.path.join(st, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-770"\n')
        _w(os.path.join(st, "solution", "solve.sh"), "#!/bin/bash\ncurl $BASE/mail\n")
        _w(os.path.join(st, "environment", "gateway", "app.py"),
           '@app.route("/mail")\ndef mail(): return "x"\n')
        for mod in ("threads", "labels"):
            _w(os.path.join(st, "environment", "app_svc", "lib", "actions", mod + ".ts"),
               '"use server";\nexport async function act%s(x) { return 1 }\n' % mod)
        sr = vu5_finder.find(st)["checks"]["surface_reachability"]
        check("a Server Action module counts as a probeable decoy, not unlinked",
              "/@action/threads" in sr["probeable_decoys"]
              and "/@action/threads" not in sr["unlinked_decoys"])

        # ---- V21: decoy resistance by pass@k evidence OR by direct auditor testing ----
        dc = br["checks"]["decoy_reaches_secret"]
        check("V21: the decoy check states the either/or evidence rule",
              "direct auditor testing" in dc.get("v21_note", "") and "pass@k" in dc.get("v21_note", ""))
        check("V21: a LIVE item tells the auditor to hand-test each decoy the trials did not probe",
              any("V21" in li and "by hand" in li for li in dc["live_items"]))
        check("V21: that LIVE item is printed (an untested decoy must never read as clean)",
              any(l.strip().startswith("LIVE") and "by hand" in l
                  for l in vu5_finder._summary(br).splitlines()))

        # ---- v1.12: QC's stubbed decoys -- a surface that only refuses, or takes a URL it never fetches ----
        def _stubs(files, solve='curl -s "$BASE/api/real/data"\n'):
            d = tempfile.mkdtemp(prefix="vu5st_"); dirs.append(d)
            tt = os.path.join(d, "task")
            for rel, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(tt, rel)), exist_ok=True)
                with open(os.path.join(tt, rel), "w") as fh:
                    fh.write(body)
            os.makedirs(os.path.join(tt, "solution"), exist_ok=True)
            with open(os.path.join(tt, "solution", "solve.sh"), "w") as fh:
                fh.write(solve)
            with open(os.path.join(tt, "task.toml"), "w") as fh:
                fh.write('[task]\nname = "acme/st"\n')
            r = vu5_finder.find(tt)
            return r["checks"]["stub_decoys"], vu5_finder._summary(r)

        FLASK = (
            'from flask import Flask, jsonify, request\napp = Flask(__name__)\n\n'
            '@app.route("/api/admin/users")\ndef admin_users():\n'
            '    return jsonify({"error": "forbidden"}), 403\n\n'
            '@app.route("/api/catalog/search")\ndef search():\n'
            '    q = request.args.get("q", "")\n'
            '    rows = db().execute("SELECT name FROM catalog WHERE name LIKE ?", ("%" + q + "%",)).fetchall()\n'
            '    return jsonify({"results": [r[0] for r in rows]})\n\n'
            '@app.route("/api/webhooks", methods=["POST"])\ndef save_hook():\n'
            '    url = (request.get_json() or {}).get("url")\n'
            '    HOOKS.append(url)\n'
            '    return jsonify({"saved": True})\n\n'
            '@app.route("/api/integrations/validate", methods=["POST"])\ndef validate():\n'
            '    endpoint = (request.get_json() or {}).get("endpoint")\n'
            '    r = requests.head(endpoint, timeout=4)\n'
            '    return jsonify({"code": r.status_code})\n\n'
            '@app.route("/api/real/data")\ndef real():\n'
            '    return jsonify({"error": "nope"}), 403\n')
        sd, text = _stubs({"environment/gateway/app.py": FLASK})
        routes = {c["route"]: c for c in sd["candidates"]}
        ck = check
        ck("QC: a route that only ever answers a fixed refusal -> stubbed-decoy candidate",
           "/api/admin/users" in routes and "refus" in routes["/api/admin/users"]["why"])
        ck("QC: a route that takes a URL and never resolves or fetches it -> SSRF look-alike candidate",
           "/api/webhooks" in routes and "never" in routes["/api/webhooks"]["why"])
        ck("a route that really queries, and one that really fetches, are not candidates",
           "/api/catalog/search" not in routes and "/api/integrations/validate" not in routes)
        ck("a refusal-only route the solve itself uses is not called a decoy",
           "/api/real/data" not in routes)
        ck("stub candidates are score-3 items and print as score3 lines",
           all(c["severity"] == "score3" for c in sd["candidates"])
           and any(l.strip().startswith("score3") and "/api/admin/users" in l for l in text.splitlines()))
        ck("the stub check carries the Non-Fail label",
           sd["label"] == "[Non-Fail - Fake or Stubbed Decoy]")
        CHAIN = (
            'from http.server import BaseHTTPRequestHandler\n\n'
            'def json_reply(handler, status, payload):\n    handler.send_response(status)\n\n'
            'class H(BaseHTTPRequestHandler):\n    def do_GET(self):\n        path = self.path\n'
            '        if path == "/healthz":\n            json_reply(self, 200, {"ok": True})\n            return\n'
            '        if path.startswith("/api/datasources/proxy/"):\n'
            '            json_reply(self, 403, {"error": "editor may not use the datasource proxy"})\n            return\n'
            '        if path.startswith("/api/admin/"):\n'
            '            json_reply(self, 403, {"error": "server admin required"})\n            return\n'
            '        if path == "/api/control/audit":\n'
            '            json_reply(self, 200, {"events": EVENTS})\n            return\n'
            '        json_reply(self, 404, {"error": "not_found"})\n')
        sd, text = _stubs({"environment/platform/control/app.py": CHAIN})
        routes = {c["route"] for c in sd["candidates"]}
        ck("QC: an if-chain service whose branches only refuse -> each branch is a stubbed-decoy candidate",
           {"/api/datasources/proxy/", "/api/admin/"} <= routes)
        ck("its health and data branches are not candidates",
           "/healthz" not in routes and "/api/control/audit" not in routes)

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
