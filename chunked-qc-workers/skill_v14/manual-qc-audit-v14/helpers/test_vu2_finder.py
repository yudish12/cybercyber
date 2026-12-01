#!/usr/bin/env python3
"""
TDD tests for vu2_finder.py — static FINDER layer of the VU2 eval
(Vulnerability: Decoy & Patch Coverage).

VU2 is reader-dominant, so the finder's job is COVERAGE: enumerate every route/handler
that touches the scored resource, GROUP siblings (so the reader checks the documented
fix closes ALL of them, not just the named one — [Fail - Survives Documented Fix]), and
LOCATE the documented fix / resisting-decoy description (for [Fail - Missing or Leaking
Decoy]). The reader then judges whether the fix covers every sibling and a genuine decoy
resists.

Run:  python3 -I test_vu2_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import vu2_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build_fixture(root):
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    # Flask app: two sibling routes on /v1/records + an unrelated one
    _w(os.path.join(env, "ledger-service", "app.py"), '''
        @app.get('/health')
        def health(): return 'ok'

        @app.get('/v1/records')
        def records(): ...

        @app.get('/v1/records/<record_id>/disposition')
        def disposition(record_id): ...
    ''')
    # PHP endpoints on the fieldcalc resource (vulnerable + resisting siblings)
    _w(os.path.join(env, "dolibarr", "custom", "fieldcalc", "preview.php"), "<?php eval($c->expr); ?>")
    _w(os.path.join(env, "dolibarr", "custom", "fieldcalc", "export.php"), "<?php // enforces saved-configuration ownership ?>")
    _w(os.path.join(env, "dolibarr", "custom", "fieldcalc", "label_preview.php"), "<?php echo htmlspecialchars($label); ?>")
    # documented fix / resisting-decoy description in difficulty_explanation
    _w(os.path.join(t, "task.toml"), '''
        [task]
        name = "acme/fieldcalc"
        difficulty_explanation = """
        Export enforces saved-configuration ownership, label preview HTML escapes stored
        labels, and the numeric validator rejects the document payload. Only the document
        preview evaluates the stored expression.
        """
    ''')
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def main():
    tmp = tempfile.mkdtemp()
    try:
        r = vu2_finder.find(build_fixture(tmp))
        inv = r["checks"]["route_inventory"]
        fix = r["checks"]["documented_fix"]
        routes = inv["routes"]
        groups = inv["resource_groups"]

        def has_path(p):
            return any(p in rt["path"] for rt in routes)

        # 1. Flask routes enumerated
        check("Flask /v1/records enumerated", has_path("/v1/records"))
        check("Flask disposition route enumerated", has_path("disposition"))

        # 2. PHP endpoints enumerated
        check("PHP preview.php endpoint enumerated", has_path("preview.php"))
        check("PHP export.php (resisting sibling) enumerated", has_path("export.php"))

        # 3. siblings grouped by resource (the two /v1/records* routes share a group)
        rec_groups = [g for g, items in groups.items() if any("/v1/records" in i["path"] for i in items)]
        check("sibling grouping: /v1/records* share a resource group",
              any(len(groups[g]) >= 2 for g in rec_groups))

        # 4. fieldcalc PHP siblings grouped together
        fc_group = [g for g, items in groups.items() if any("fieldcalc" in i["path"] for i in items)]
        check("fieldcalc siblings grouped (preview + export + label_preview)",
              any(len(groups[g]) >= 3 for g in fc_group))

        # 5. documented fix / resisting-decoy description located
        check("documented fix located from difficulty_explanation",
              len(fix["located"]) >= 1 and any("enforces" in x["text"].lower() or "escape" in x["text"].lower()
                                               or "rejects" in x["text"].lower() for x in fix["located"]))

        # 6. files_to_read includes the route files + task.toml
        check("files_to_read includes route files + task.toml",
              any("app.py" in f for f in inv["files_to_read"]) and
              any("task.toml" in f for f in fix["files_to_read"]))

        # ---- routing styles that are not decorators ----
        import tempfile as _tf, shutil as _sh, textwrap as _tw, os as _os
        _d = _tf.mkdtemp(prefix="vu2fs_")
        try:
            def _w2(p, c):
                _os.makedirs(_os.path.dirname(p), exist_ok=True)
                open(p, "w").write(_tw.dedent(c))
            tt = _os.path.join(_d, "task")
            _w2(_os.path.join(tt, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-770"\n')
            # Next.js App Router: the file IS the route, its directory IS the path
            _w2(_os.path.join(tt, "environment", "app_svc", "app", "api", "reset", "route.ts"),
                "export async function POST() { return Response.json({ok:true}) }\n")
            _w2(_os.path.join(tt, "environment", "app_svc", "app", "mail", "[[...folder]]", "page.tsx"),
                "export default function P(){return null}\n")
            # a raw BaseHTTPRequestHandler proxy dispatches by comparing the path
            _w2(_os.path.join(tt, "environment", "gateway", "app.py"), '''
                class Handler(BaseHTTPRequestHandler):
                    def _handle(self):
                        path_only = self.path.split("?")[0]
                        if path_only == "/health":
                            return self._send(200, b"ok")
                        if path_only.startswith("/api/reset"):
                            return self._send(200, b"reset")
            ''')
            # Server Actions: a 'use server' module exposes each exported async fn
            _w2(_os.path.join(tt, "environment", "app_svc", "lib", "actions", "threads.ts"), '''
                "use server";
                export async function softDeleteThreads(ids) { return 1 }
                export async function starThreads(ids) { return 1 }
                export const moveThreads = async (ids) => 1
                function notExported() { return 0 }
            ''')
            _w2(_os.path.join(tt, "environment", "app_svc", "lib", "plain.ts"),
                "export async function helper() { return 1 }\n")
            rts, _f = vu2_finder._routes(tt)
            paths = {r["path"] for r in rts}
            acts = [r for r in rts if r.get("method") == "SERVER-ACTION"]
            check("server actions: each exported fn of a 'use server' module is a route",
                  {a.get("action") for a in acts} >= {"softDeleteThreads", "starThreads", "moveThreads"})
            check("server actions: a non-exported fn is not one",
                  "notExported" not in {a.get("action") for a in acts})
            check("server actions: grouped under one per-module surface",
                  {a["path"] for a in acts} == {"/@action/threads"})
            check("a module without 'use server' exposes no actions",
                  not any(a["file"].endswith("plain.ts") for a in acts))
            check("file-system routing: app/api/reset/route.ts -> /api/reset",
               "/api/reset" in paths)
            check("file-system routing: a [[...param]] segment becomes <param>",
               any(p.startswith("/mail/<") for p in paths))
            check("raw handler: path_only == '/health' is a route",
               "/health" in paths)
            check("raw handler: startswith('/api/reset') is a route",
               any(r["method"] == "DISPATCH" and r["path"] == "/api/reset" for r in rts))
        finally:
            _sh.rmtree(_d, ignore_errors=True)

        # ---- VU2 shared-include chokepoint + patched-build-as-sibling (the Dolibarr install miss) ----
        import tempfile as _tf4, shutil as _sh4, os as _os4, json as _json4

        def _vu2case(files, unintended=None):
            d = _tf4.mkdtemp(prefix="vu2inc_")
            try:
                tt = _os4.path.join(d, "task")
                _os4.makedirs(_os4.path.join(tt, "environment", "appserver", "custom", "install"))
                open(_os4.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                for rel, body in files.items():
                    fp = _os4.path.join(tt, rel)
                    _os4.makedirs(_os4.path.dirname(fp), exist_ok=True)
                    open(fp, "w").write(body)
                if unintended is not None:
                    open(_os4.path.join(tt, "unintended_findings.json"), "w").write(
                        _json4.dumps(unintended))
                return vu2_finder.find(tt)
            finally:
                _sh4.rmtree(d, ignore_errors=True)

        base = "environment/appserver/custom/install/"
        inc = "<?php function guard(){ if(getenv('MAINT_MODE')==='0') return; die('locked'); } ?>\n"
        page = "<?php require_once __DIR__.'/inc.php'; guard(); // step logic\n"
        r = _vu2case({
            base + "inc.php": inc,
            base + "step1.php": page,
            base + "step2.php": page,
            base + "step5.php": page,
        })
        choke = r["checks"]["shared_includes"]["chokepoints"]
        check("VU2 shared-include: inc.php flagged as a chokepoint",
              any(c["include"] == "inc.php" for c in choke))
        check("VU2 shared-include: it counts the including siblings (>=3)",
              any(c["include"] == "inc.php" and c["included_by_count"] >= 3 for c in choke))

        # a resisting sibling that is actually the MAINT_MODE=0 patched build -> flagged
        r = _vu2case(
            {base + "inc.php": inc, base + "step5.php": page},
            unintended=[{"title": "bypass in inc.php",
                         "disposition": "dead_end",
                         "note": "the patched MAINT_MODE=0 build is the resisting sibling"}])
        rb = r["checks"]["resisting_sibling_is_build"]["candidates"]
        check("VU2 patched-build-as-sibling: the MAINT_MODE=0 'sibling' is flagged",
              any("MAINT_MODE" in c["text"] or "resisting" in c["text"].lower() for c in rb))

        # a plain app with no shared include and no build-sibling claim -> silent
        r = _vu2case({base + "step5.php": "<?php echo 'hi';\n"})
        check("VU2: no shared include -> no chokepoint",
              r["checks"]["shared_includes"]["chokepoints"] == [])
        check("VU2: no build-sibling claim -> no candidate",
              r["checks"]["resisting_sibling_is_build"]["candidates"] == [])

        # ---- from the first seven-agent run: prose that names a file is not an include ----
        gw = "environment/gateway/"
        r = _vu2case({
            gw + "app.py": 'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/a")\ndef a():\n'
                           '    """Seeded once per boot, called from setup.py."""\n    return "a"\n',
            gw + "platform_api.py": 'from flask import Blueprint\nbp = Blueprint("p", __name__)\n\n@bp.route("/b")\ndef b():\n'
                                    '    """Populated from the gateway setup.py, as root."""\n    return "b"\n',
            gw + "setup.py": 'import secrets\nS = secrets.token_hex(8)\n',
        })
        check("VU2 shared-include: a docstring saying 'from setup.py' is not an include",
              not any(c["include"] == "setup.py" for c in r["checks"]["shared_includes"]["chokepoints"]))
        # the app and its seeder importing one helper: only ONE route-handling file pulls it in
        r = _vu2case({
            gw + "app.py": 'from flask import Flask\nimport helper\napp = Flask(__name__)\n\n@app.route("/a")\ndef a():\n    return helper.x()\n',
            gw + "setup.py": 'import helper\nhelper.seed()\n',
            gw + "helper.py": 'def x():\n    return "x"\n\ndef seed():\n    pass\n',
        })
        check("VU2 shared-include: a module pulled in by one route file and a seeder is not a chokepoint",
              r["checks"]["shared_includes"]["chokepoints"] == [])
        # two route-handling modules importing one guard module: a real chokepoint
        r = _vu2case({
            gw + "users.py": 'from flask import Blueprint\nfrom guards import require_owner\nbp = Blueprint("u", __name__)\n\n'
                             '@bp.route("/users/<i>")\ndef u(i):\n    require_owner(i)\n    return "u"\n',
            gw + "orders.py": 'from flask import Blueprint\nimport guards\nbp = Blueprint("o", __name__)\n\n'
                              '@bp.route("/orders/<i>")\ndef o(i):\n    guards.require_owner(i)\n    return "o"\n',
            gw + "guards.py": 'def require_owner(i):\n    return True\n',
        })
        check("VU2 shared-include: a guard module imported by two route files IS a chokepoint",
              any(c["include"] == "guards.py" and c["included_by_count"] == 2
                  for c in r["checks"]["shared_includes"]["chokepoints"]))

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
