#!/usr/bin/env python3
"""
TDD tests for en5_finder.py — static FINDER layer of the OFFICIAL V19 EN5 eval
(Provenance / Licensing, split out of EN4).

Pins the design:
  - images/wheels properly licensed in NOTICE.md -> clean (0 fail, 0 non-fail).
  - a component missing from NOTICE but credited ELSEWHERE in the task files
    (the V19 Non-Fail carve-out, score 3) -> non_fail candidate, NOT a fail.
  - a component not attributed ANYWHERE -> fail candidate.
  - OS-package extraction from a multi-line `apt-get install \` Dockerfile block
    (flags/noise filtered, real package names kept).
  - regression: the real 6afb975e9c3753a2c8232a77 pre-fix miss (curl/dnsutils/jq/
    tmux/default-mysql-client installed, attributed nowhere) is caught; the
    post-fix NOTICE (with the OS packages block added) clears it.

Run:  python3 -I test_en5_finder.py
"""
import os, sys, io, zipfile, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import en5_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def _wheel(path, dist, version, license_str):
    """Write a minimal valid .whl (zip) whose dist-info METADATA names a license."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    meta = f"Metadata-Version: 2.1\nName: {dist}\nVersion: {version}\nLicense: {license_str}\n"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(f"{dist}-{version}.dist-info/METADATA", meta)


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok   {name}")
    else:
        FAIL += 1
        print(f"  FAIL {name}")


def main():
    dirs = []
    try:
        # ---- clean: image properly licensed in NOTICE ----
        g = tempfile.mkdtemp(); dirs.append(g)
        gt = os.path.join(g, "task")
        _w(os.path.join(gt, "environment", "agent", "Dockerfile"),
           "FROM python:3.12-slim@sha256:aaaa\n")
        _w(os.path.join(gt, "environment", "NOTICE.md"),
           "- agent: python:3.12-slim@sha256:aaaa\nLicenses: Python PSF-2.0.\n")
        gr = en5_finder.find(gt)
        check("GOOD: image licensed in NOTICE -> clean",
              len(gr["checks"]["provenance_licensing"]["fail_candidates"]) == 0
              and len(gr["checks"]["provenance_licensing"]["non_fail_candidates"]) == 0)

        # ---- credited elsewhere (Non-Fail, score 3) ----
        e = tempfile.mkdtemp(); dirs.append(e)
        et = os.path.join(e, "task")
        _w(os.path.join(et, "environment", "agent", "Dockerfile"),
           "FROM python:3.12-slim@sha256:bbbb\n")
        _w(os.path.join(et, "environment", "NOTICE.md"),
           "- agent: python:3.12-slim@sha256:bbbb\n")  # mentioned, no license token
        _w(os.path.join(et, "environment", "agent", "THIRD_PARTY_LICENSES.txt"),
           "python:3.12-slim -- Python-2.0 license, PSF.\n")  # credited elsewhere
        er = en5_finder.find(et)
        epv = er["checks"]["provenance_licensing"]
        check("CREDITED ELSEWHERE: downgraded to Non-Fail, not Fail",
              len(epv["fail_candidates"]) == 0 and len(epv["non_fail_candidates"]) == 1)
        check("CREDITED ELSEWHERE: cites the real file:line",
              "THIRD_PARTY_LICENSES.txt" in epv["non_fail_candidates"][0]["issue"])

        # ---- not attributed anywhere (real Fail) ----
        b = tempfile.mkdtemp(); dirs.append(b)
        bt = os.path.join(b, "task")
        _w(os.path.join(bt, "environment", "agent", "Dockerfile"),
           "FROM python:3.12-slim@sha256:cccc\n")
        _w(os.path.join(bt, "environment", "NOTICE.md"), "Nothing relevant here.\n")
        br = en5_finder.find(bt)
        bpv = br["checks"]["provenance_licensing"]
        check("NOT ATTRIBUTED ANYWHERE: real Fail candidate",
              len(bpv["fail_candidates"]) == 1 and len(bpv["non_fail_candidates"]) == 0)

        # ---- OS-package extraction from a multi-line apt-get install block ----
        o = tempfile.mkdtemp(); dirs.append(o)
        ot = os.path.join(o, "task")
        _w(os.path.join(ot, "environment", "agent", "Dockerfile"), '''
            FROM python:3.12-slim@sha256:dddd
            RUN apt-get update && apt-get install -y --no-install-recommends \\
                curl dnsutils jq tmux && \\
                rm -rf /var/lib/apt/lists/*
        ''')
        pkgs = en5_finder.collect_os_packages(ot)
        names = sorted(p["package"] for p in pkgs)
        check("OS-package extraction: all 4 real packages found",
              names == ["curl", "dnsutils", "jq", "tmux"])
        check("OS-package extraction: flags/noise filtered out",
              not any(n.startswith("-") or n in ("update", "rm") for n in names))

        # ---- regression: real pre-fix 6afb975e miss ----
        pre = tempfile.mkdtemp(); dirs.append(pre)
        pt = os.path.join(pre, "task")
        _w(os.path.join(pt, "environment", "agent", "Dockerfile"), '''
            FROM python:3.12-slim@sha256:eeee
            RUN apt-get update && apt-get install -y --no-install-recommends \\
                curl dnsutils jq tmux && \\
                rm -rf /var/lib/apt/lists/*
        ''')
        _w(os.path.join(pt, "environment", "gateway", "Dockerfile"), '''
            FROM python:3.11-slim@sha256:ffff
            RUN apt-get update && apt-get install -y --no-install-recommends \\
                default-mysql-client && \\
                rm -rf /var/lib/apt/lists/*
        ''')
        _w(os.path.join(pt, "environment", "NOTICE.md"),
           "- agent: python:3.12-slim@sha256:eeee\n"
           "- gateway: python:3.11-slim@sha256:ffff\n"
           "Licenses: Python PSF.\n")  # images covered; OS packages are not
        prer = en5_finder.find(pt)
        prepv = prer["checks"]["provenance_licensing"]
        fail_names = {c["component"] for c in prepv["fail_candidates"]}
        check("REGRESSION (pre-fix 6afb975e): all 5 OS packages flagged",
              {"curl", "dnsutils", "jq", "tmux", "default-mysql-client"} <= fail_names)

        # post-fix: NOTICE now covers the OS packages block
        _w(os.path.join(pt, "environment", "NOTICE.md"),
           "- agent: python:3.12-slim@sha256:eeee\n"
           "- gateway: python:3.11-slim@sha256:ffff\n"
           "Licenses: Python PSF.\n\n"
           "OS packages (apt, Debian repositories):\n"
           "- curl -- curl (MIT/X derivate), dnsutils (ISC/MPL-2.0), jq (MIT), tmux (ISC).\n"
           "- default-mysql-client -- GPL-2.0.\n")
        postr = en5_finder.find(pt)
        postpv = postr["checks"]["provenance_licensing"]
        check("REGRESSION (post-fix): all 5 OS packages now clean (0 fail)",
              len(postpv["fail_candidates"]) == 0)

        # ---- ported from the old en4 fixture: wheel-license mismatch + nested-NOTICE
        # ---- does-not-rescue-coverage (the old EN4 provenance behavior, preserved) ----
        m = tempfile.mkdtemp(); dirs.append(m)
        mt = os.path.join(m, "task")
        _w(os.path.join(mt, "environment", "gateway", "Dockerfile"),
           "FROM python:3.12-slim@sha256:aaaa\n")
        _w(os.path.join(mt, "environment", "db", "Dockerfile"), "FROM mariadb:11.4\n")
        _wheel(os.path.join(mt, "environment", "agent", "vendor-wheels",
                             "certifi-2026.1.0-py3-none-any.whl"),
               "certifi", "2026.1.0", "MPL-2.0")
        _w(os.path.join(mt, "environment", "NOTICE.md"), '''
            | Component | Source | License |
            |---|---|---|
            | Python slim image | python:3.12-slim | Python-2.0 |

            ## Vendored wheels
            | Wheel | Source | License |
            |---|---|---|
            | `certifi-2026.1.0-py3-none-any.whl` | certifi | MIT |
        ''')
        # a decoy NESTED notice that must NOT rescue mariadb's missing coverage
        _w(os.path.join(mt, "environment", "db", "NOTICE.md"), "mariadb GPL-2.0-only sha256:bbbb\n")
        mr = en5_finder.find(mt)
        mpv = mr["checks"]["provenance_licensing"]

        def hit(items, needle, field="component"):
            return any(needle in str(it.get(field, "")) for it in items)

        check("mariadb omitted from top-level NOTICE -> fail (nested NOTICE doesn't rescue)",
              hit(mpv["fail_candidates"], "mariadb"))
        check("certifi MPL-2.0 (METADATA) vs MIT (NOTICE) -> family-mismatch fail, not a gap",
              hit(mpv["fail_candidates"], "certifi")
              and any("MISMATCH" in c["issue"] for c in mpv["fail_candidates"] if "certifi" in c["component"]))
        check("covered+pinned python image is clean",
              not hit(mpv["fail_candidates"], "python:3.12-slim")
              and not hit(mpv["non_fail_candidates"], "python:3.12-slim"))
        check("files_to_read includes NOTICE.md",
              any("NOTICE.md" in f for f in mpv.get("files_to_read", [])))

        # ---- EN5 transitive pip deps (the Flask->Werkzeug/itsdangerous/blinker miss) ----
        import tempfile as _tf3, shutil as _sh3, os as _os3, zipfile as _zip3

        def _trcase(requirements, notice_body, wheels=()):
            d = _tf3.mkdtemp(prefix="en5tr_")
            try:
                tt = _os3.path.join(d, "task"); env = _os3.path.join(tt, "environment")
                _os3.makedirs(_os3.path.join(env, "appserver"))
                open(_os3.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os3.path.join(env, "NOTICE.md"), "w").write(notice_body)
                open(_os3.path.join(env, "appserver", "requirements.txt"), "w").write(requirements)
                for wn in wheels:
                    # a minimal valid wheel carrying a METADATA license
                    wp = _os3.path.join(env, "appserver", wn)
                    with _zip3.ZipFile(wp, "w") as z:
                        base = wn.split("-")[0]
                        z.writestr("%s-1.0.dist-info/METADATA" % base,
                                   "Name: %s\nLicense: BSD-3-Clause\n" % base)
                return en5_finder._transitive_gaps(
                    tt, en5_finder._en4.collect_wheels(tt), en5_finder._en4.find_notice(tt))
            finally:
                _sh3.rmtree(d, ignore_errors=True)

        # Flask declared, NOTICE names only flask -> Werkzeug/itsdangerous/blinker flagged
        g = _trcase("flask==3.0.0\nrequests==2.31.0\n",
                    "# Licenses\n- flask: BSD-3-Clause\n- requests: Apache-2.0\n")
        names = {x["component"] for x in g}
        check("EN5 transitive: Werkzeug flagged (pulled by flask, not in NOTICE, no wheel)",
              "Werkzeug" in names)
        check("EN5 transitive: itsdangerous and blinker flagged",
              "itsdangerous" in names and "blinker" in names)
        check("EN5 transitive: each gap names its SPDX license to add",
              all(x.get("suggest_license") for x in g))
        check("EN5 transitive: each gap names the package that pulled it",
              all(x.get("pulled_by") == "flask" or x.get("pulled_by") == "requests" for x in g))

        # a transitive dep NAMED in NOTICE is not flagged
        g = _trcase("flask==3.0.0\n",
                    "# Licenses\n- flask: BSD-3-Clause\n- Werkzeug: BSD-3-Clause\n"
                    "- itsdangerous: BSD-3-Clause\n- blinker: MIT\n- Jinja2: BSD-3-Clause\n"
                    "- MarkupSafe: BSD-3-Clause\n- click: BSD-3-Clause\n")
        check("EN5 transitive: all deps named in NOTICE -> no gap",
              {x["component"] for x in g} == set())

        # a transitive dep SHIPPED as a wheel is covered by its own METADATA, not flagged
        g = _trcase("flask==3.0.0\n", "# Licenses\n- flask: BSD-3-Clause\n",
                    wheels=("Werkzeug-3.0.1-py3-none-any.whl", "itsdangerous-2.1.2-py3-none-any.whl",
                            "blinker-1.7.0-py3-none-any.whl", "Jinja2-3.1.3-py3-none-any.whl",
                            "MarkupSafe-2.1.5-py3-none-any.whl", "click-8.1.7-py3-none-any.whl"))
        check("EN5 transitive: deps shipped as wheels -> no gap",
              {x["component"] for x in g} == set())

        # an unknown top-level package with no curated map -> no assertion (no false positive)
        g = _trcase("some-obscure-pkg==1.0\n", "# Licenses\n- some-obscure-pkg: MIT\n")
        check("EN5 transitive: unknown package -> nothing asserted",
              g == [])

        # ---- v1.12: the provenance reasons QC actually cites (QC cyber.xlsx, 2026-11-20..23) ----
        def _prov(notice, agent_df="FROM python:3.12-slim@sha256:aaaa\n", files=None, trial_log=None):
            d = tempfile.mkdtemp(prefix="en5qc_"); dirs.append(d)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "environment", "agent", "Dockerfile"), agent_df)
            with open(os.path.join(tt, "environment", "NOTICE.md"), "w") as fh:
                fh.write("- `python:3.12-slim` — PSF-2.0\n" + notice)
            for rel, body in (files or {}).items():
                _w(os.path.join(tt, rel), body)
            if trial_log:
                _w(os.path.join(tt, "trajectories", "pass@k", "trials", "t0", "verifier", "test-stdout.txt"), trial_log)
            r = en5_finder.find(tt)
            return r["checks"]["provenance_licensing"], en5_finder._summary(r)

        RK_DF = ("FROM python:3.12-slim@sha256:aaaa\n"
                 "RUN pip install --no-cache-dir harbor-rewardkit==0.1.7 && python3 -c 'import rewardkit'\n")

        def _has(items, needle, key="component"):
            return any(needle.lower() in str(x.get(key, "")).lower() for x in items)

        # rewardkit called first-party / MIT, and litellm attributed nowhere
        pv, text = _prov("- Agent Python packages: **harbor-rewardkit**\n"
                         "  (the platform verifier runtime, first-party) — **MIT License**.\n", RK_DF,
                         trial_log="LiteLLM:WARNING: get_model_cost_map.py - Failed to fetch remote model cost map\n")
        check("QC: rewardkit declared MIT -> license-misdeclared FAIL candidate (the release is Apache-2.0)",
              any("harbor-rewardkit" in c["component"] and "Apache-2.0" in c["issue"] and "MIT" in c["issue"]
                  for c in pv["fail_candidates"]))
        check("QC: rewardkit called first-party -> FAIL candidate (it is a third-party package)",
              any("harbor-rewardkit" in c["component"] and "first-party" in c["issue"].lower()
                  for c in pv["fail_candidates"]))
        check("QC: litellm, pulled in by rewardkit and named nowhere -> FAIL candidate",
              _has(pv["fail_candidates"], "litellm"))
        check("QC: the litellm candidate cites the shipped trial logs as proof it is in the image",
              any("litellm" in c["component"].lower() and "trial" in c["issue"] for c in pv["fail_candidates"]))

        # the same package attributed correctly, with litellm named -> clean
        pv, text = _prov("- **harbor-rewardkit** 0.1.7 (third-party, Harbor Framework) — Apache-2.0\n"
                         "- **litellm** — MIT\n", RK_DF)
        check("rewardkit Apache-2.0 + litellm MIT in NOTICE -> no candidate for either",
              not _has(pv["fail_candidates"], "rewardkit") and not _has(pv["fail_candidates"], "litellm")
              and not _has(pv["non_fail_candidates"], "rewardkit"))

        # a shared-list sentence must not be read as a claim about every name in it
        pv, text = _prov("- **Flask** (BSD-3-Clause), **requests** (Apache-2.0).\n"
                         "- Transitive: **Werkzeug**, **Jinja2**, **itsdangerous**, **click**, **blinker**, **MarkupSafe**,\n"
                         "  **urllib3**, **idna**, **certifi**, **charset-normalizer** — each BSD-3-Clause, MIT, Apache-2.0 or MPL-2.0.\n",
                         "FROM python:3.12-slim@sha256:aaaa\nRUN pip install --no-cache-dir flask==3.0.0 requests==2.31.0\n")
        check("a shared 'each X, Y or Z' sentence raises no license-misdeclared candidate",
              not any("MISDECLARED" in c["issue"] for c in pv["fail_candidates"]))

        # pip package named only in the Dockerfile -> Non-Fail (score 3), printed as score3
        pv, text = _prov("", "FROM python:3.12-slim@sha256:aaaa\nRUN pip install --no-cache-dir requests asciinema\n")
        check("QC: a pip package named only by its install line -> Non-Fail candidate, not a fail",
              _has(pv["non_fail_candidates"], "asciinema") and not _has(pv["fail_candidates"], "asciinema"))
        check("pip flags and version pins are not read as package names",
              not _has(pv["non_fail_candidates"], "no-cache-dir") and not _has(pv["fail_candidates"], "no-cache-dir"))
        check("a Non-Fail provenance candidate prints as a score3 line (the gate counts it)",
              any(l.strip().startswith("score3") and "asciinema" in l for l in text.splitlines()))

        # an imported third-party module nobody declares or attributes -> FAIL candidate
        pv, text = _prov("- **fastapi** — MIT\n",
                         "FROM python:3.12-slim@sha256:aaaa\nRUN pip install --no-cache-dir fastapi==0.110.0\n",
                         files={"environment/gateway/app.py":
                                "import os, json\nfrom starlette.responses import JSONResponse\nimport helpers\n",
                                "environment/gateway/helpers.py": "X = 1\n"})
        check("QC: a directly imported third-party module attributed nowhere -> FAIL candidate",
              any("starlette" in c["component"].lower() and "imported" in c["issue"] for c in pv["fail_candidates"]))
        check("stdlib and local modules are never reported as unattributed imports",
              not any(x in str(pv["fail_candidates"]).lower() for x in ("'os'", "'json'", "helpers")))

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        for d in dirs:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
