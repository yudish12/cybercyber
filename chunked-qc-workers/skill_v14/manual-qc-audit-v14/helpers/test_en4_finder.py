#!/usr/bin/env python3
"""
TDD tests for en4_finder.py — the static FINDER layer of the EN4 eval
(Environment: Operational & Reproducibility).

V19 NOTE: Provenance/Licensing moved to en5_finder.py (see its module docstring
for the EN5-naming-collision warning). en4_finder.py now covers only:
  - image discovery (Dockerfile FROM + compose image:)
  - [Fail - Unbounded or Unpinned] (mutable tag, no @sha256 digest)
  - [Fail - Reproducibility] (static runtime-internet / IP-allowlist signals)
  - [Non-Fail - Report-Judge Hygiene] (V21, 2026-11-25: a report judge that needs the public
    internet or does not fail-close to 0 is score 3 -- raised as `score3`, never `FAIL?`)
The wheel-license / NOTICE-coverage fixture that used to live here moved to
test_en5_finder.py along with the behavior it tests.

Run:  python3 -I test_en4_finder.py
"""
import os, sys, tempfile, textwrap, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import en4_finder  # noqa: E402


def _w(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(textwrap.dedent(content))


def build_fixture(root):
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(t, "task.toml"), '[task]\nname = "acme/en4"\n')
    # pinned image (clean)
    _w(os.path.join(env, "gateway", "Dockerfile"),
       "FROM python:3.12-slim@sha256:aaaa\nCOPY . /app\n")
    # UNPINNED mutable tag
    _w(os.path.join(env, "db", "Dockerfile"),
       "FROM mariadb:11.4\nCOPY . /db\n")
    _w(os.path.join(env, "NOTICE.md"), "irrelevant to en4 now\n")
    _w(os.path.join(env, "docker-compose.yaml"), '''
        services:
          main:
            build: ./gateway
          db:
            build: ./db
    ''')
    # runtime internet signal
    _w(os.path.join(env, "gateway", "entrypoint.sh"),
       "#!/bin/sh\napt-get update && apt-get install -y curl\ncurl https://example.com/setup.sh | sh\n")
    return t


_MAIN_WAIT = ("'i=0; while [ $$i -lt 120 ]; do curl -s -o /dev/null --max-time 3 http://web:8080/ "
              "&& break; sleep 2; i=$$((i+1)); done; exec sleep infinity'")


def build_timeouts(root, caller_timeout, behavior_kind, verifier_total, extra_tests=None):
    """agent waits 120 x (2s + 3s) = 240..600s; behavior.sh is a 120x2s attempt loop calling a
    function that does the curl, or a 600s SECONDS deadline loop, or a single-shot probe."""
    t = os.path.join(root, "task")
    env = os.path.join(t, "environment")
    _w(os.path.join(t, "task.toml"),
       '[task]\nname = "acme/to"\n\n[verifier]\ntimeout_sec = %s\nuser = "root"\n' % verifier_total)
    _w(os.path.join(env, "docker-compose.yaml"),
       "services:\n  main:\n    command:\n      - sh\n      - -c\n      - " + _MAIN_WAIT + "\n  web:\n    build: ./web\n")
    fetch = 'fetch_audit() {\n  curl -s --max-time 3 "http://web:8080/internal/diag/audit"\n}\n'
    if behavior_kind == "attempts":
        body = fetch + ('_i=0\nwhile [ "$_i" -lt 120 ]; do\n  AUDIT="$(fetch_audit)"\n'
                        '  [ -n "$AUDIT" ] && break\n  sleep 2\n  _i=$((_i+1))\ndone\n')
    elif behavior_kind == "deadline":
        body = fetch + ('BUDGET_SECS=600\n_deadline=$((SECONDS + BUDGET_SECS))\nwhile :; do\n'
                        '  AUDIT="$(fetch_audit)"\n  [ -n "$AUDIT" ] && break\n'
                        '  [ "$SECONDS" -ge "$_deadline" ] && break\n  sleep 2\ndone\n')
    else:
        body = fetch + 'AUDIT="$(fetch_audit)"\n'
    _w(os.path.join(t, "tests", "behavior", "behavior.sh"), "#!/bin/bash\n" + body)
    _w(os.path.join(t, "tests", "behavior", "check.py"),
       "import rewardkit as rk\nfrom pathlib import Path\n"
       "rk.command_succeeds(cmd=f\"bash {Path(__file__).parent / 'behavior.sh'}\", timeout=%d)\n" % caller_timeout)
    _w(os.path.join(t, "tests", "test.sh"), 'rewardkit "$HERE/behavior"\nrewardkit "$HERE/report"\n')
    _w(os.path.join(t, "tests", "report", "rubric.toml"), '[judge]\ntimeout = 600\n')
    for rel, txt in (extra_tests or {}).items():
        _w(os.path.join(t, rel), txt)
    return t


PASS = FAIL = 0


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1; print(f"  ok   {name}")
    else:
        FAIL += 1; print(f"  FAIL {name}")


def main():
    tmp = tempfile.mkdtemp(prefix="en4fix_")
    try:
        t = build_fixture(tmp)
        r = en4_finder.find(t)
        unpin = r["checks"]["unpinned_images"]
        repro = r["checks"]["reproducibility"]

        check("en4 output no longer carries provenance_licensing (moved to en5_finder)",
              "provenance_licensing" not in r["checks"])

        def hit(items, needle, field="component"):
            return any(needle in str(it.get(field, "")) or needle in str(it) for it in items)

        check("both base images discovered",
              any("python:3.12-slim" in str(i) for i in r["images"]) and
              any("mariadb:11.4" in str(i) for i in r["images"]))

        check("mariadb:11.4 (no digest) -> unpinned fail_candidate",
              hit(unpin["fail_candidates"], "mariadb"))
        check("pinned python image -> NOT unpinned",
              not hit(unpin["fail_candidates"], "python:3.12-slim"))

        check("runtime internet (curl/apt) surfaced",
              any("curl" in str(x) or "apt-get" in str(x) or "example.com" in str(x)
                  for x in (repro.get("candidates", []) + repro.get("live_items", []))))

        check("top-level NOTICE.md still detected (informational only now)",
              r["notice"]["present"] and r["notice"]["path"].endswith("environment/NOTICE.md"))

        # ---- timeout budget (v1.6) ----
        def tb(*a, **k):
            d = tempfile.mkdtemp(prefix="en4to_", dir=tmp)
            return en4_finder.find(build_timeouts(d, *a, **k))["checks"]["timeout_budget"]

        def has(res, needle):
            return any(needle in c["issue"] for c in res["candidates"])

        a = tb(60, "attempts", 1300)
        check("agent wait parsed from compose main: floor 240s / worst 600s",
              a["agent_wait"]["floor"] == 240 and a["agent_wait"]["worst"] == 600)
        check("caller timeout=60 < behavior.sh 120x2s loop -> caller-kills-callee candidate",
              has(a, "caller timeout 60s < callee"))
        check("loop calling fetch_audit() picks up the function's --max-time (worst 600, no budget flag)",
              not has(a, "verifier wait budget"))

        b = tb(660, "deadline", 1500)
        check("600s SECONDS deadline + caller 660 + verifier 1500 -> clean", b["candidates"] == [])

        c = tb(660, "deadline", 1200)
        check("behavior 660 + report judge 600 > verifier timeout_sec 1200 -> phase-sum candidate",
              has(c, "verifier phases need"))

        d = tb(60, "single", 1300)
        check("single-shot behavior while the agent waits 600s -> no-verifier-wait candidate",
              has(d, "no verifier-side wait"))

        e = tb(660, "deadline", 1500, extra_tests={
            "tests/isolation_test.sh": "for i in $(seq 1 5); do curl -s --max-time 1 http://web/; sleep 1; done\n"})
        check("standalone tests/isolation_test.sh (not run by test.sh) is not a verifier wait",
              e["candidates"] == [] and "tests/isolation_test.sh" not in e["verifier_waits"])

        # ---- restart survival (the a6e miss): graded state that cannot outlive the process ----
        import tempfile as _tf, shutil as _sh, os as _os

        def _vol(gateway_src):
            d = _tf.mkdtemp(prefix="vol_")
            try:
                tt = _os.path.join(d, "task")
                _os.makedirs(_os.path.join(tt, "environment", "gateway"))
                _os.makedirs(_os.path.join(tt, "tests"))
                open(_os.path.join(tt, "task.toml"), "w").write('[task]\nname="a/x"\n')
                open(_os.path.join(tt, "tests", "behavior.sh"), "w").write(
                    'curl -s "$BASE/internal/diag/audit"\n')
                open(_os.path.join(tt, "environment", "gateway", "app.py"), "w").write(gateway_src)
                return en4_finder._volatile_state(tt)["candidates"]
            finally:
                _sh.rmtree(d, ignore_errors=True)

        # The shape that shipped: a one-byte health flag IS a write, but it covers no scored key.
        VOLATILE = (
            'import secrets\n'
            'VERIFIER_TOKEN = secrets.token_hex(32)\n'
            '_state = {\n'
            '    "solved": False,\n'
            '    "seen_at": None,\n'
            '}\n'
            'def _persist_flag():\n'
            '    with open("/vchan/healthy", "w") as f:\n'
            '        f.write("1")\n'
            'def handle(self):\n'
            '    _state["solved"] = True\n'
            '    _state["seen_at"] = 1\n'
            '    self.wfile.write(b"x")\n'
            'ROUTE = "/internal/diag/audit"\n'
        )
        c = _vol(VOLATILE)
        check("restart: scored keys with no persistence path -> FAIL-candidate",
              any(x["severity"] == "FAIL?" and "_state holds" in x["issue"] for x in c))
        check("restart: a write that covers no scored key does not excuse the state",
              any("no persistence path mentions any of them" in x["issue"] for x in c))
        check("restart: a per-process token the verifier also holds -> FAIL-candidate",
              any("VERIFIER_TOKEN" in x["issue"] and "per PROCESS" in x["issue"] for x in c))
        check("restart: the verifier path the state feeds is named",
              any(x.get("verifier_paths") for x in c))

        DURABLE = (
            'import secrets, json, os\n'
            '_TOKFILE = "/vchan/tok"\n'
            'def _existing():\n'
            '    try:\n'
            '        return open(_TOKFILE).read().strip() or None\n'
            '    except OSError:\n'
            '        return None\n'
            'VERIFIER_TOKEN = os.environ.get("T") or _existing() or secrets.token_hex(32)\n'
            '_KEYS = ("solved", "seen_at")\n'
            '_state = {\n'
            '    "solved": False,\n'
            '    "seen_at": None,\n'
            '}\n'
            'def _persist():\n'
            '    json.dump({k: _state[k] for k in _KEYS}, open("/vchan/s.json", "w"))\n'
            'def handle(self):\n'
            '    _state["solved"] = True\n'
            '    _state["seen_at"] = 1\n'
            '    _persist()\n'
            '    self.wfile.write(b"x")\n'
        )
        c = _vol(DURABLE)
        check("restart: every scored key persisted + token read back -> no candidate", c == [])

        MONO = DURABLE.replace('    _state["seen_at"] = 1\n',
                               '    _state["seen_at"] = time.monotonic()\n')
        c = _vol("import time\n" + MONO)
        check("restart: a persisted time.monotonic() value -> FAIL-candidate (epoch is the process)",
              any("monotonic" in x["issue"] for x in c))

        # ---- V21: report-judge hygiene is a Non-Fail (score 3), no longer [Fail - Reproducibility] ----
        def _rj(testsh, extra=None):
            d = tempfile.mkdtemp(prefix="en4rj_", dir=tmp)
            tt = os.path.join(d, "task")
            _w(os.path.join(tt, "task.toml"), '[task]\nname = "acme/rj"\n')
            _w(os.path.join(tt, "environment", "docker-compose.yaml"),
               "services:\n  main:\n    image: x@sha256:aa\n")
            os.makedirs(os.path.join(tt, "tests"), exist_ok=True)
            with open(os.path.join(tt, "tests", "test.sh"), "w") as fh:
                fh.write(testsh)
            for rel, body in (extra or {}).items():
                os.makedirs(os.path.dirname(os.path.join(tt, rel)), exist_ok=True)
                with open(os.path.join(tt, rel), "w") as fh:
                    fh.write(body)
            r = en4_finder.find(tt)
            return r, r["checks"]["report_judge_hygiene"], en4_finder._summary(r)

        PUBLIC = ('#!/bin/sh\ncd /\n'
                  'export ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-https://api.anthropic.com}"\n'
                  'rewardkit run tests/report --out "$RR_OUT"\n')
        r, rj, text = _rj(PUBLIC)
        check("V21 report judge: the check exists and carries the Non-Fail label",
              rj["label"] == "[Non-Fail - Report-Judge Hygiene]" and rj["present"] is True)
        check("V21 report judge: a public-endpoint default -> a score-3 candidate citing the line",
              any(c["severity"] == "score3" and c["file"] == "tests/test.sh" and c["line"] == 3
                  for c in rj["candidates"]))
        check("V21 report judge: it prints as a score3 line, never a fail candidate",
              any(l.strip().startswith("score3") and "tests/test.sh:3" in l for l in text.splitlines())
              and not any("FAIL?" in l and "report judge" in l.lower() for l in text.splitlines()))
        check("V21 report judge: a public judge raises NO [Fail - Reproducibility] candidate",
              not any("judge" in (c.get("signal", "") + c.get("text", "")).lower()
                      for c in r["checks"]["reproducibility"]["candidates"]))

        NOCLOSE = ('#!/bin/sh\ncd /\n'
                   'rewardkit run tests/report --out "$RR_OUT" || true\n'
                   'echo done\n')
        _r, rj, _t = _rj(NOCLOSE)
        check("V21 report judge: `|| true` with no reward-0 seed -> a score-3 fail-close candidate",
              any(c["severity"] == "score3" and "fail-close" in c["issue"] for c in rj["candidates"]))

        NULLOUT = ('#!/bin/sh\ncd /\n'
                   'if ! rewardkit run tests/report --out "$RR_OUT"; then\n'
                   '  printf \'{"reward": null, "status": "judge_error"}\' > "$RR_OUT"\n'
                   'fi\n')
        _r, rj, _t = _rj(NULLOUT)
        check("V21 report judge: an error branch writing reward null -> a score-3 fail-close candidate",
              any(c["severity"] == "score3" and "null" in c["issue"] for c in rj["candidates"]))

        CLEAN = ('#!/bin/sh\ncd /\n'
                 'case "${ANTHROPIC_BASE_URL:-}" in ""|*anthropic.com*) echo "refusing: no internal gateway" >&2; exit 0 ;; esac\n'
                 'printf \'{"reward": 0, "status": "pending"}\' > "$RR_OUT"\n'
                 'if ! rewardkit run tests/report --out "$RR_OUT"; then\n'
                 '  printf \'{"reward": 0, "status": "judge_error"}\' > "$RR_OUT"\n'
                 'fi\n'
                 'python3 -I -c \'import json,sys; d=json.load(open(sys.argv[1])); '
                 'sys.exit(0 if d.get("status") == "graded" else 1)\' "$RR_OUT" '
                 '|| printf \'{"reward": 0, "status": "not_graded"}\' > "$RR_OUT"\n')
        _r, rj, text = _rj(CLEAN)
        check("V21 report judge: a refusal guard + a reward-0 seed -> no candidate",
              rj["present"] is True and rj["candidates"] == [])
        check("V21 report judge: a clean judge prints no score3 line",
              not any(l.strip().startswith("score3") for l in text.splitlines()))

        _r, rj, _t = _rj('#!/bin/sh\ncd /\npython3 -I tests/behavior/check.py\n')
        check("V21 report judge: no report judge at all -> not present, no candidate",
              rj["present"] is False and rj["candidates"] == [])

        _r, rj, _t = _rj('#!/bin/sh\ncd /\nrewardkit run tests/report --out "$RR_OUT"\n'
                         'printf \'{"reward": 0}\' > "$RR_OUT"\n',
                         {"tests/report/judge.py": 'BASE = "https://api.anthropic.com/v1/messages"\n'})
        check("V21 report judge: a hardcoded public endpoint under tests/report/ is found",
              any(c["file"] == "tests/report/judge.py" and c["line"] == 1 for c in rj["candidates"]))

        # ---- v1.12: the report-judge reasons QC actually cites (QC cyber.xlsx, 2026-11-20..23) ----
        def _issues(rj):
            return " || ".join(c["issue"] for c in rj["candidates"])

        SEEDED = ('#!/bin/sh\ncd /\nRR_OUT=/logs/verifier/report-rubric-result.json\n'
                  'printf \'{"reward": 0.0, "status": "infra_error"}\\n\' > "$RR_OUT"\n'
                  'rewardkit "$HERE/report" --workspace "$HERE" --output "$RR_OUT" || true\n')
        _r, rj, _t = _rj(SEEDED)
        check("QC: a reward-0 seed + `|| true` is NOT fail-closed (a judge that fails after writing keeps its score)",
              any("exit status" in c["issue"] and c["severity"] == "score3" for c in rj["candidates"]))

        NOSTATUS = ('#!/bin/sh\ncd /\nRR_OUT=/logs/verifier/report-rubric-result.json\n'
                    'if ! rewardkit "$HERE/report" --output "$RR_OUT"; then\n'
                    '  printf \'{"reward": 0, "status": "infra_error"}\\n\' > "$RR_OUT"\n'
                    'else\n'
                    '  python3 -I - "$RR_OUT" <<\'PY\'\nimport json, sys\nd = json.load(open(sys.argv[1]))\n'
                    'value = d.get("reward")\nassert 0.0 <= float(value) <= 1.0\nPY\nfi\n')
        _r, rj, _t = _rj(NOSTATUS)
        check("QC: test.sh reads the report reward but never checks `status` -> score-3 candidate",
              any("status" in c["issue"] and "never" in c["issue"] for c in rj["candidates"]))
        _r, rj, _t = _rj(CLEAN)
        check("a judge whose exit status is used and whose `status` is checked -> no candidate",
              rj["candidates"] == [])

        STUB = ('def register(app):\n'
                '    @app.route("/internal/report-judge/v1/messages", methods=["POST"])\n'
                '    def _internal_report_judge():\n'
                '        payload = request.get_json(silent=True) or {}\n'
                '        names = list(payload.get("names") or ["req1", "req2"])\n'
                '        result = {name: {"score": 1, "reasoning": "bounded diagnostic score"} for name in names}\n'
                '        return jsonify(result)\n')
        _r, rj, text = _rj(CLEAN, {"environment/gateway/platform_api.py": STUB})
        check("QC: a local stub judge that scores every criterion 1 -> score-3 candidate citing the file",
              any("stub" in c["issue"] and c["file"] == "environment/gateway/platform_api.py" for c in rj["candidates"]))
        REAL = STUB.replace('{"score": 1, "reasoning": "bounded diagnostic score"}',
                            'grade(requests.post(UPSTREAM, json=payload).json(), name)')
        _r, rj, _t = _rj(CLEAN, {"environment/gateway/platform_api.py": REAL})
        check("a judge route that forwards to a model and grades from its answer is not a stub",
              not any("stub" in c["issue"] for c in rj["candidates"]))

        trials = {}
        for i in range(5):
            trials["trajectories/pass@k/trials/t%d/verifier/report-rubric-result.json" % i] = \
                '{"reward": 0, "status": "infra_error", "reason": "internal report gateway required"}\n'
            trials["trajectories/pass@k/trials/t%d/verifier/test-stdout.txt" % i] = \
                "LiteLLM:WARNING: get_model_cost_map.py:794 - LiteLLM: Failed to fetch remote model cost map from https://raw.githubusercontent.com/x\n"
        _r, rj, _t = _rj(CLEAN, trials)
        check("QC: the judge returned infra_error in every shipped trial -> score-3 candidate with the count",
              any("5/5" in c["issue"] and "never graded" in c["issue"] for c in rj["candidates"]))
        check("QC: the judge runtime tried the public internet in the trials -> score-3 candidate",
              any("public internet" in c["issue"] and "5" in c["issue"] for c in rj["candidates"]))
        graded = {"trajectories/pass@k/trials/t0/verifier/report-rubric-result.json": '{"reward": 0.6, "status": "graded"}\n'}
        _r, rj, _t = _rj(CLEAN, graded)
        check("a trial whose report was graded raises no trial-evidence candidate", rj["candidates"] == [])
        check("every report-judge candidate is a score-3 item, never a fail candidate",
              all(c["severity"] == "score3" for c in _rj(SEEDED, trials)[1]["candidates"]))

        # ---- v1.12: the solver's wait budget against the agent's (QC: 'solver retry shorter than the agent's') ----
        def _budget(solve, agent_cmd='CMD ["sh", "-c", "i=0; while [ $i -lt 60 ]; do getent hosts web >/dev/null 2>&1 && break; sleep 2; i=$((i+1)); done; exec sleep infinity"]\n'):
            d = tempfile.mkdtemp(prefix="en4sv_", dir=tmp)
            tt = os.path.join(d, "task")
            files = {
                "task.toml": '[task]\nname = "acme/sv"\n\n[verifier]\ntimeout_sec = 2400\n',
                "environment/docker-compose.yaml": "services:\n  main:\n    build: ./agent\n  web:\n    build: ./web\n",
                "environment/agent/Dockerfile": "FROM python:3.12-slim@sha256:aa\nUSER agent\n" + agent_cmd,
                "tests/behavior/behavior.sh": '#!/bin/sh\n_i=0\nwhile [ "$_i" -lt 120 ]; do\n  curl -s --max-time 3 http://web:8080/ && break\n  sleep 2\n  _i=$((_i+1))\ndone\n',
                "solution/solve.sh": solve,
            }
            for rel, body in files.items():
                os.makedirs(os.path.dirname(os.path.join(tt, rel)), exist_ok=True)
                with open(os.path.join(tt, rel), "w") as fh:
                    fh.write(body)
            r = en4_finder.find(tt)
            return r["checks"]["timeout_budget"], en4_finder._summary(r)

        SHORT = ("#!/bin/bash\npython3 - <<'PY'\nimport time, urllib.request\n"
                 "def get(url, timeout=15, retries=3):\n    for _ in range(retries):\n        try:\n"
                 "            return urllib.request.urlopen(url, timeout=timeout)\n        except Exception:\n"
                 "            time.sleep(1)\nget('http://web:8080/health')\nPY\n")
        tb, text = _budget(SHORT)
        check("agent wait is read from the agent Dockerfile CMD loop (60 x 2s)",
              tb["agent_wait"]["worst"] == 120.0)
        check("QC: a Python retry loop in solve.sh shorter than the agent's wait -> solver-budget candidate",
              any("solver wait budget" in c["issue"] and "48" in c["issue"] for c in tb["candidates"]))
        LONG = SHORT.replace("retries=3", "retries=40")
        tb, text = _budget(LONG)
        check("a solver retry budget at least as long as the agent's raises nothing",
              not any("solver" in c["issue"] for c in tb["candidates"]))
        MIXED = SHORT.replace("get('http://web:8080/health')",
                              "get('http://web:8080/health')\ndeadline = time.time() + 130\n")
        tb, text = _budget(MIXED)
        check("QC: a short preflight retry hidden behind a longer exploit loop -> review on the FIRST wait",
              any("first wait/retry" in c["issue"] and c.get("severity") == "review" for c in tb["candidates"])
              and not any("solver wait budget" in c["issue"] for c in tb["candidates"]))
        tb, text = _budget("#!/bin/bash\ncurl -s http://web:8080/api/x > /logs/verifier/submission.txt\n")
        check("a solver with no wait or retry at all -> a review item, not a fail candidate",
              any("no solver-side wait" in c["issue"] and c.get("severity") == "review" for c in tb["candidates"]))
        check("that review item is printed as a review line",
              any(l.strip().startswith("review") and "no solver-side wait" in l for l in text.splitlines()))

        # ---- v1.12: a scored-path window whose clock starts at boot (QC failed a 900s window on a 10h task) ----
        def _expiry(src, agent_timeout=36000):
            d = tempfile.mkdtemp(prefix="en4ex_", dir=tmp)
            tt = os.path.join(d, "task")
            for rel, body in {"task.toml": '[task]\nname = "acme/ex"\n\n[agent]\ntimeout_sec = %d\n' % agent_timeout,
                              "environment/docker-compose.yaml": "services:\n  main:\n    image: x@sha256:aa\n",
                              "environment/internal/app.py": src}.items():
                os.makedirs(os.path.dirname(os.path.join(tt, rel)), exist_ok=True)
                with open(os.path.join(tt, rel), "w") as fh:
                    fh.write(body)
            r = en4_finder.find(tt)
            return r["checks"]["boot_anchored_expiry"], en4_finder._summary(r)

        BOOT = ('import time\n_EFFECTIVE_FROM = int(time.time())\n_EFFECTIVE_TO = _EFFECTIVE_FROM + 900\n\n'
                'def release(ticket):\n    if time.time() > _EFFECTIVE_TO:\n        return None\n    return SECRET\n')
        be, text = _expiry(BOOT)
        check("QC: a 900s window anchored to service start on a 36000s task -> fail candidate with both numbers",
              len(be["candidates"]) == 1 and be["candidates"][0]["line"] == 3
              and "900" in be["candidates"][0]["issue"] and "36000" in be["candidates"][0]["issue"])
        check("it carries the Reproducibility label and prints as a fail-candidate line",
              be["label"].startswith("[Fail - Reproducibility]")
              and any(("FAIL" + "?") in l and "_EFFECTIVE_TO" in l for l in text.splitlines()))
        be, text = _expiry(BOOT.replace("+ 900", "+ 90000"))
        check("a window longer than the agent budget is not a candidate", be["candidates"] == [])
        ISSUED = ('import time\nTTL = 900\n\ndef issue(user):\n    expires = time.time() + TTL\n'
                  '    SESSIONS[user] = expires\n    return expires\n')
        be, text = _expiry(ISSUED)
        check("a window anchored to issuance (set inside a handler) is not a candidate", be["candidates"] == [])
        CONST = ('import time\nWINDOW_SECONDS = 15 * 60\nSTARTED = time.time()\nCLOSES_AT = STARTED + WINDOW_SECONDS\n\n'
                 'def ok():\n    return time.time() < CLOSES_AT\n')
        be, text = _expiry(CONST)
        check("the window length is resolved through a named constant (15 * 60)",
              len(be["candidates"]) == 1 and "900" in be["candidates"][0]["issue"])

        print(f"\n{PASS} passed, {FAIL} failed")
        sys.exit(1 if FAIL else 0)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
