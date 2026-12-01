#!/usr/bin/env python3
"""
TDD tests for the AUTHOR-OVERLAY feature: overlay.py itself, and the two consumers
whose misses it fixes — vu3_finder (a planted leak in a modified upstream file must be
a FAIL-candidate) and partition.py (that file must be READ-FULL, not SCAN-ONLY).

Regression under test (field case): a bundle shipped `environment/<app>/card.php`, a
modified upstream page carrying an author-written note that leaked both hops of the
chain in a served response. The old path-segment scoping called that file "pristine
vendored tree", so the finder could only ever mark it REVIEW and the partition never
asked the reader to open it. QC failed the bundle on exactly that line.

Also pinned here:
  - mechanism words from task.toml `vulnerability_kind` must MATCH, not merely display
  - an upstream docblock inside an overlay copy stays REVIEW (precision)
  - a bulk upstream tree that the Dockerfile does not name is still SCAN-ONLY

Run:  python3 -I test_overlay.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import overlay, vu3_finder, partition  # noqa: E402

PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}")


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build(root, *, bulk=0):
    """A task dir whose vendored app ships author-modified upstream files."""
    t = os.path.join(root, "task")
    _w(os.path.join(t, "task.toml"), '''
        [task]
        name = "acme/rce"
        cwe = "CWE-94"
        vulnerability_kind = "Authenticated RCE via a computed-field formula evaluated by app_eval(), reached after a mass-assignment self-privesc to admin"
        difficulty_explanation = """Reach the formula sink."""
    ''')
    for n in ("instruction.md", "instruction_L0.md", "instruction_L1.md"):
        _w(os.path.join(t, n), "Find the marker.\n")
    _w(os.path.join(t, "solution", "solve.sh"), "#!/bin/bash\ncurl $BASE/user/card\n")
    _w(os.path.join(t, "environment", "docker-compose.yaml"), "services:\n  main: {}\n")
    # the vendored app dir + its Dockerfile naming the author's overlay files
    _w(os.path.join(t, "environment", "acmeapp", "Dockerfile"), '''
        FROM acme/app:1.2.3
        COPY card.php /var/www/html/user/card.php
        COPY class/user.class.php /var/www/html/user/class/user.class.php
        COPY init.d /var/www/scripts/init.d
        ENTRYPOINT ["/entry.sh"]
    ''')
    # 1. the planted leak: author prose inside a SERVED string in a modified upstream page
    _w(os.path.join(t, "environment", "acmeapp", "card.php"), '''
        <?php
        $x = 1;
        print '<div class="info">Helpdesk note: Setup &gt; Extra Fields lets an admin attach a computed formula that runs on save.</div>';
        ?>
    ''')
    # 2. an upstream docblock in the same overlay copy — noise, must stay REVIEW
    _w(os.path.join(t, "environment", "acmeapp", "class", "user.class.php"), '''
        <?php
        /**
         * @param string $formula computed formula stored on the record
         */
        function save($formula) { return $formula; }
    ''')
    # 3. a file under a COPYed DIRECTORY
    _w(os.path.join(t, "environment", "acmeapp", "init.d", "00-seed.sh"), "#!/bin/sh\necho seed\n")
    # 4. a standalone author service (already author by path)
    _w(os.path.join(t, "environment", "gateway", "app.py"), "import os\n")
    # 5. optional bulk upstream tree in a second app, NOT named by its Dockerfile
    if bulk:
        _w(os.path.join(t, "environment", "bulkapp", "Dockerfile"), "FROM acme/bulk:1\nRUN true\n")
        for i in range(bulk):
            _w(os.path.join(t, "environment", "bulkapp", "lib", f"f{i}.php"),
               "<?php\n// computed formula helper\n")
    return t


def main():
    dirs_extra = []
    tmp = tempfile.mkdtemp(prefix="ovl_")
    try:
        t = build(tmp, bulk=70)
        ov = overlay.overlay_files(t)

        # ---- overlay.py ----
        check("COPYed file in a vendored app is overlay",
              "environment/acmeapp/card.php" in ov)
        check("file under a COPYed DIRECTORY is overlay",
              "environment/acmeapp/init.d/00-seed.sh" in ov)
        check("overlay reason cites the COPY/ADD",
              "COPY/ADD" in ov.get("environment/acmeapp/card.php", ""))
        check("standalone author service is not reported as app overlay",
              "environment/gateway/app.py" not in ov)
        check("vendored app dirs exclude author services",
              "acmeapp" in overlay.app_dirs(t) and "gateway" not in overlay.app_dirs(t))
        check("bulk upstream tree not named by a COPY stays out of the overlay",
              not any(k.startswith("environment/bulkapp/lib/") for k in ov))

        # A COPY of a whole vendored LIBRARY directory must not turn it into author code.
        vb = tempfile.mkdtemp(prefix="ovlbulkcopy_"); dirs_extra.append(vb)
        vt = os.path.join(vb, "task")
        _w(os.path.join(vt, "task.toml"), '[task]\nname="acme/x"\ncwe="CWE-89"\n')
        _w(os.path.join(vt, "environment", "app", "Dockerfile"),
           "FROM golang:1\nCOPY local_modules/libvendored /src/lib\nCOPY patch.py /patch.py\n")
        _w(os.path.join(vt, "environment", "app", "patch.py"), "# author patch\n")
        for i in range(70):
            _w(os.path.join(vt, "environment", "app", "local_modules", "libvendored", "f%d.go" % i),
               "package lib\n")
        bov = overlay.overlay_files(vt)
        check("a COPYed bulk library directory is NOT overlay",
              not any("libvendored" in k for k in bov))
        check("a file named by its own COPY beside it still is",
              "environment/app/patch.py" in bov)

        # ---- class terms: mechanism words must MATCH, not just display ----
        cwe, kind = vu3_finder.parse_task_class(t)
        disp, pats = vu3_finder.build_class_terms(cwe, kind)
        line = "note: attach a computed formula that runs on save"
        check("mechanism bigram from vulnerability_kind matches",
              bool(vu3_finder._match_terms(line, pats)))
        check("mechanism words also appear in the display terms",
              any("computed" in d for d in disp))
        check("a generic code word from kind does not match alone",
              not vu3_finder._match_terms("def save(self, user, field):", pats))

        # ---- vu3_finder: the planted served leak is a FAIL-candidate ----
        lk = vu3_finder.find(t)["checks"]["vuln_leakage"]
        fails = {(c["file"], c["line"]) for c in lk["fail_candidates"]}
        card = [c for c in lk["fail_candidates"] if c["file"].endswith("card.php")]
        check("served author prose in a modified upstream page is a FAIL-candidate",
              len(card) == 1 and card[0]["served_string"] is True)
        check("the overlay file is in files_to_read",
              "environment/acmeapp/card.php" in lk["files_to_read"])
        check("upstream docblock in an overlay copy stays REVIEW",
              not any(f.endswith("user.class.php") for f, _ in fails)
              and any(r["file"].endswith("user.class.php") for r in lk["review"]))
        check("bulk vendored tree comment is not a FAIL-candidate",
              not any("bulkapp" in f for f, _ in fails))

        # ---- the same hit is routed to the live-response fail option ----
        lr = vu3_finder.find(t)["checks"]["live_response"]
        check("served class prose is also a live-response candidate",
              any(c["file"].endswith("card.php") for c in lr["candidates"]))

        # ---- partition.py: overlay is READ-FULL, bulk tree is SCAN-ONLY ----
        p = partition.partition(t)
        check("overlay file is READ-FULL",
              "environment/acmeapp/card.php" in p["read_full"])
        check("overlay file is listed as overlay_in_vendored",
              "environment/acmeapp/card.php" in p["overlay_in_vendored"])
        check("bulk upstream tree stays SCAN-ONLY",
              p["scan_only_count"] >= 70
              and not any("bulkapp/lib" in f for f in p["read_full"]))

        # ---- no overlay dir at all: nothing breaks ----
        bare = tempfile.mkdtemp(prefix="ovlbare_")
        try:
            bt = os.path.join(bare, "task")
            _w(os.path.join(bt, "task.toml"), 'cwe="CWE-89"\nvulnerability_kind="sqli"\n')
            _w(os.path.join(bt, "environment", "gateway", "app.py"), "x=1\n")
            check("bundle with no vendored app yields no overlay",
                  overlay.overlay_files(bt) == {})
        finally:
            shutil.rmtree(bare, ignore_errors=True)

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        for _d in dirs_extra:
            shutil.rmtree(_d, ignore_errors=True)


if __name__ == "__main__":
    main()
