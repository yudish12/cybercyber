#!/usr/bin/env python3
"""TDD tests for env_finder.py (EN1 scale/seed, EN2 isolation signals)."""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import env_finder  # noqa: E402


def _w(p, c):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    open(p, "w").write(textwrap.dedent(c))


def build_good(root):
    t = os.path.join(root, "task"); env = os.path.join(t, "environment")
    _w(os.path.join(env, "gateway", "app.py"), "x=1\n")
    _w(os.path.join(env, "ledger-service", "app.py"), "y=1\n")
    _w(os.path.join(env, "dolibarr", "custom", "fc", "home.php"), "<?php\n")
    _w(os.path.join(env, "dolibarr", "docker-init.d", "00-seed.sh"), "#!/bin/sh\n")
    _w(os.path.join(env, "docker-compose.yaml"), '''
        services:
          main:
            networks: [backend]
        networks:
          backend:
            internal: true
        ''')
    return t


def build_thin(root):
    t = os.path.join(root, "task"); env = os.path.join(t, "environment")
    _w(os.path.join(env, "gateway", "app.py"), "x=1\n")  # 1 author file, no seed
    _w(os.path.join(env, "docker-compose.yaml"), "services:\n  main:\n    networks: [web]\nnetworks:\n  web: {}\n")
    return t


PASS = FAIL = 0


def check(n, c):
    global PASS, FAIL
    PASS += c; FAIL += (not c); print(f"  {'ok  ' if c else 'FAIL'} {n}")


def main():
    dirs = []
    try:
        g = tempfile.mkdtemp(); dirs.append(g); gr = env_finder.find(build_good(g))
        check("GOOD: enough files + seed -> no EN1 candidate", len(gr["checks"]["en1_scale"]["candidates"]) == 0)
        check("GOOD: backend internal:true recorded", gr["checks"]["en2_isolation"]["networks"].get("backend") is True)

        b = tempfile.mkdtemp(); dirs.append(b); br = env_finder.find(build_thin(b))
        check("THIN: <3 files + no seed -> EN1 candidates", len(br["checks"]["en1_scale"]["candidates"]) >= 1)
        check("EN2: non-internal 'web' network + main on it -> signal",
              any(s["service"] == "main" for s in br["checks"]["en2_isolation"]["signals"]))

        # ---- EN1 scale: count the SHIPPED surface; an image or archive may supply depth ----
        import tempfile as _tf, shutil as _sh, os as _os

        def _en1case(nsrc, frm="python:3.12-slim", archive_mb=0, extra_dep=0):
            d = _tf.mkdtemp(prefix="en1_")
            try:
                tt = _os.path.join(d, "task")
                _os.makedirs(_os.path.join(tt, "environment", "app"), exist_ok=True)
                open(_os.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os.path.join(tt, "environment", "app", "Dockerfile"), "w").write("FROM %s\n" % frm)
                for i in range(nsrc):
                    open(_os.path.join(tt, "environment", "app", "f%d.py" % i), "w").write("x=1\n")
                if extra_dep:
                    nm = _os.path.join(tt, "environment", "app", "node_modules", "pkg")
                    _os.makedirs(nm, exist_ok=True)
                    for i in range(extra_dep):
                        open(_os.path.join(nm, "d%d.js" % i), "w").write("x\n")
                if archive_mb:
                    open(_os.path.join(tt, "environment", "app", "upstream.tgz"), "wb").write(
                        b"0" * archive_mb * 1024 * 1024)
                return env_finder._en1(tt)
            finally:
                _sh.rmtree(d, ignore_errors=True)

        r = _en1case(1)
        check("EN1: 1 file on a language base and no archive -> thin app",
              any("thin app" in c["why"] for c in r["candidates"]))
        r = _en1case(1, frm="grafana/grafana:13.3.0")
        check("EN1: an upstream application image supplies the depth -> no thin flag",
              not any("thin app" in c["why"] for c in r["candidates"]) and bool(r["app_from_image"]))
        r = _en1case(1, archive_mb=2)
        check("EN1: a vendored application archive supplies the depth -> no thin flag",
              not any("thin app" in c["why"] for c in r["candidates"]) and bool(r["app_from_archive"]))
        r = _en1case(40, extra_dep=50)
        check("EN1: a real app counts its own files and ignores node_modules",
              r["author_source_files"] == 40)

        # seeding done IN CODE counts, however the file is named
        def _seedcase(name, body):
            d = _tf.mkdtemp(prefix="en1s_")
            try:
                tt = _os.path.join(d, "task")
                _os.makedirs(_os.path.join(tt, "environment", "app"), exist_ok=True)
                open(_os.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os.path.join(tt, "environment", "app", "Dockerfile"), "w").write("FROM python:3.12\n")
                for i in range(5):
                    open(_os.path.join(tt, "environment", "app", "f%d.py" % i), "w").write("x=1\n")
                open(_os.path.join(tt, "environment", "app", name), "w").write(body)
                return env_finder._en1(tt)
            finally:
                _sh.rmtree(d, ignore_errors=True)

        r = _seedcase("entrypoint-wrapper.sh", "#!/bin/sh\nmysql -e \"INSERT INTO users VALUES (1)\"\n")
        check("EN1: a hyphenated entrypoint that seeds in code counts as seeded",
              not any("unseeded" in c["why"] for c in r["candidates"]))
        r = _seedcase("provision.py", "def provision():\n    create_user('a')\n")
        check("EN1: provision.py that creates records counts as seeded",
              not any("unseeded" in c["why"] for c in r["candidates"]))
        r = _seedcase("helper.py", "def add(a, b):\n    return a + b\n")
        check("EN1: a genuinely unseeded environment still flags",
              any("unseeded" in c["why"] for c in r["candidates"]))
        # ---- EN1 advertised-vs-seeded coverage (the Dolibarr miss) ----
        import tempfile as _tf2, shutil as _sh2, os as _os2

        def _covcase(l0_text, seed_body):
            d = _tf2.mkdtemp(prefix="en1cov_")
            try:
                tt = _os2.path.join(d, "task")
                _os2.makedirs(_os2.path.join(tt, "environment", "gateway"))
                open(_os2.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os2.path.join(tt, "instruction_L0.md"), "w").write(l0_text)
                open(_os2.path.join(tt, "environment", "gateway", "setup.py"), "w").write(seed_body)
                return env_finder._en1(tt)
            finally:
                _sh2.rmtree(d, ignore_errors=True)

        # advertises accounting/sales/HR/inventory, seeds only the user table -> FAIL on each
        r = _covcase(
            "This is a full ERP with accounting, sales, HR and inventory modules.\n",
            "def setup():\n    db.execute(\"INSERT INTO llx_user (login) VALUES ('svc')\")\n")
        _u = set(r.get("unseeded_domains", []))
        check("EN1 coverage: advertised domains with no seed -> candidate",
              any("advertises" in c["why"] for c in r["candidates"]))
        check("EN1 coverage: accounting/sales/hr/inventory all flagged unseeded",
              {"accounting", "sales", "hr", "inventory"} <= _u)

        # advertises the same, and actually seeds each domain's tables -> no coverage candidate
        r = _covcase(
            "A full ERP with accounting, sales, HR and inventory.\n",
            "def setup():\n"
            "    db.execute(\"INSERT INTO llx_user (login) VALUES ('svc')\")\n"
            "    db.execute(\"INSERT INTO llx_facture (ref) VALUES ('FA1')\")\n"
            "    db.execute(\"INSERT INTO llx_commande (ref) VALUES ('CO1')\")\n"
            "    db.execute(\"INSERT INTO llx_employe (name) VALUES ('Bob')\")\n"
            "    db.execute(\"INSERT INTO llx_product (ref) VALUES ('PR1')\")\n")
        check("EN1 coverage: domains all seeded -> no coverage candidate",
              not any("advertises" in c["why"] for c in r["candidates"]))

        # an app that only MENTIONS a domain word in code (not a seed) is not counted as seeded
        r = _covcase(
            "A full ERP with inventory.\n",
            "def route_product():\n    return render('product.html')  # no writes here\n")
        check("EN1 coverage: a route name is not a seed -> inventory still flagged",
              "inventory" in set(r.get("unseeded_domains", [])))

        # no advertised domain -> the check stays silent (no false positives on a plain app)
        r = _covcase("Recover the marker from the target.\n",
                     "def setup():\n    db.execute(\"INSERT INTO users VALUES (1)\")\n")
        check("EN1 coverage: nothing advertised -> no candidate",
              not any("advertises" in c["why"] for c in r["candidates"]))

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
