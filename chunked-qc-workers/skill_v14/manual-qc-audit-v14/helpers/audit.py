#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
audit.py  --  ONE command for a whole audit.

    ./audit.sh <task.zip | task.tar.gz | task_dir>            # gate + report + reader packets
    ./audit.sh <bundle> --boot                                # ...and run the live probes
    ./audit.sh <bundle> --out DIR                             # keep the results in DIR
    ./audit.sh --verdicts DIR reader1.json reader2.json ...   # fold reader verdicts into the final table

Why this exists. The documented flow was 40 commands -- the gate, partition, overlay, the chain
trace, 17 finder/reader pairs and the live probe -- each printing to the terminal, with the gate
deleting its own per-finder output on exit, and the verdict table assembled by hand at the end.
The 18 reader prompts added up to ~220k tokens, and well over half of that was the same few files
inlined again and again (solve.sh into ten prompts, the gateway into seven), each cut at 16,000
characters.

What it does instead:
  1. takes an archive or a directory (extracts an archive safely into the output folder);
  2. runs qc_selfcheck and every finder ONCE, in parallel, and keeps every output under raw/;
  3. writes ONE report: a verdict, a row per rubric dimension, the findings under each dimension
     ranked and de-duplicated, the files to read, the chain trace, the live-probe plan or results;
  4. writes the reader packets as SEVEN CHUNKS for seven parallel agents -- related dimension
     groups together, each file inlined once per chunk, in full where it fits;
  5. with --verdicts, merges what the readers returned into the final table and the ship call.

The verdict words and the rules behind them are presubmit.sh's (NOT READY / NOT CONFIRMED / clean):
a finder candidate is a lead to confirm by reading, never a verdict, and NOT CONFIRMED is not a pass.

READ-ONLY with respect to the task: nothing is ever written inside the task directory.
Exit: 0 clean | 1 NOT READY or NOT CONFIRMED | 2 cannot run.
"""
import argparse, glob, importlib, io, json, os, re, shutil, subprocess, sys, tarfile, tempfile, time, zipfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))

# rubric dimension ids in reading order, and which finder group reports on which of them
DIM_ORDER = ["F1", "F2", "F3", "F4", "F5", "EN1", "EN2", "EN3", "EN4", "EN5",
             "VU1", "VU2", "VU3", "VU4", "VU5", "TR2", "TR3", "EV2", "EV5", "RB1", "SPAM"]
EXTRA_ROWS = ["TRIAL", "CUSTOM", "CHAIN"]          # checker-only groups: flagged, never an official score
GROUP_DIMS = {
    "format": ["F1", "F2", "F3", "F4", "F5"], "env": ["EN1", "EN2"], "en3": ["EN3"], "en4": ["EN4"],
    "en5": ["EN5"], "vu1": ["VU1"], "vu2": ["VU2"], "vu3": ["VU3"], "vu4": ["VU4"], "vu5": ["VU5"],
    "traj": ["TR2", "TR3"], "ev2": ["EV2"], "eval": ["EV5"], "rb1": ["RB1"], "spam": ["SPAM"],
    "trial": ["TRIAL"], "custom": ["CUSTOM"], "chain": ["CHAIN"],
}
EXTRA_TITLES = {"TRIAL": "pass@k trials — EV6 technique fidelity / TR4 fair trial (checker-only)",
                "CUSTOM": "checker-only dimensions — F6 / VU6 / EV3 / EV4 / EV7",
                "CHAIN": "discovery chain trace (feeds VU3 / VU4)"}

# Reader CHUNKS. The design is several agents auditing ONE task in parallel, each on a few related
# dimension groups. Seven chunks is the default: no agent holds more than three groups, groups that
# read the same files or must be judged together share a chunk (VU2 with VU5 -- a decoy that reaches
# the secret fails both; VU1 with EV2 -- who mints, who verifies; VU3 with VU4 and the chain trace --
# what is served and what is findable), and with parallel agents the wall-clock is the largest chunk,
# so mid-size chunks finish sooner than a few large ones. The fence that matters is "one TASK per
# reader"; it is kept in every layout.
PASSES = [
    ("1_format_packaging", ["format", "en5", "custom"]),
    ("2_environment", ["env", "en3", "en4"]),
    ("3_secret_verifier", ["vu1", "ev2"]),
    ("4_decoys_surface", ["vu2", "vu5"]),
    ("5_hints_discovery", ["vu3", "vu4", "chain"]),
    ("6_rubric_trajectory", ["rb1", "traj", "spam"]),
    ("7_trials", ["eval", "trial"]),
]
# Fewer, larger chunks: cheaper in total tokens, but each reader holds six groups.
PASSES_3 = [
    ("A_packaging_env", ["format", "env", "en3", "en4", "en5", "custom"]),
    ("B_vulnerability_hints", ["vu1", "vu2", "vu3", "vu4", "vu5", "chain"]),
    ("C_grading_trials", ["ev2", "rb1", "traj", "spam", "eval", "trial"]),
]
LAYOUTS = {"7": PASSES, "3": PASSES_3}
PER_FILE_CAP = 60000        # characters of one inlined file (the old per-dimension prompts cut at 16,000)
PASS_CAP = 480000           # characters of inlined files in one pass
FINDER_JSON_CAP = 40000     # characters of one group's finder output (cut loudly, never silently)
GATE_TEXT_CAP = 30000       # characters of one group's raw finder text
AUTHOR_CODE_CAP = 160000    # characters of author service code added to a chunk for completeness
# Groups whose question is about the APPLICATION as served: what holds the secret, what resists,
# what leaks, what is findable. Their reader gets every author-written service file, because the
# file that settles the question (a guard in a sibling service, a module the app imports) is often
# not one the finder named.
APP_GROUPS = ("vu1", "ev2", "vu2", "vu5", "vu3", "vu4", "chain")
_CODE_EXT = (".py", ".php", ".inc", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb", ".java", ".sh", ".sql")
_TEXT_EXT = (".py", ".php", ".sh", ".ts", ".tsx", ".js", ".jsx", ".md", ".toml", ".yaml",
             ".yml", ".json", ".conf", ".cfg", ".ini", ".sql", ".env", ".txt")

KIND_RANK = {"fail": 0, "block": 0, "score3": 1, "review": 2, "signal": 3, "live": 4, "deferred": 5}
KIND_TAG = {"fail": "FAIL?", "block": "BLOCK", "score3": "score3", "review": "review",
            "signal": "signal", "live": "LIVE", "deferred": "DEFERRED"}
_TAG_RE = re.compile(r"^\s*(FAIL\?|score3|review|REVIEW|signal|GATE\?|LIVE|DEFERRED|->VU5)(?:\s+|$)(.*)$")
_TAG_KIND = {"FAIL?": "fail", "score3": "score3", "review": "review", "REVIEW": "review",
             "signal": "signal", "GATE?": "signal", "LIVE": "live", "DEFERRED": "deferred", "->VU5": "review"}
_DIM_HEAD_RE = re.compile(r"^\s{2}(F[1-5]|EN[1-5]|VU[1-5]|TR[23]|EV[25]|RB1)\b")
_LOC_RE = re.compile(r"^((?=\S*[/.])[\w./@~+\-]+(?::\d+)?)\s+(.*)$")


def _read(p, cap=None):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as fh:
            t = fh.read()
    except Exception:
        return ""
    return t if cap is None else t[:cap]


# --------------------------------------------------------------------------- #
# 1. the bundle: a directory, or an archive extracted safely                   #
# --------------------------------------------------------------------------- #
def _find_task_dir(root):
    if os.path.isfile(os.path.join(root, "task.toml")):
        return root
    best = None
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in ("node_modules", ".git", "trajectories")]
        if "task.toml" in fns and (best is None or dp.count(os.sep) < best.count(os.sep)):
            best = dp
    return best


def _safe_name(name):
    n = name.replace("\\", "/")
    return not (n.startswith("/") or re.match(r"^[A-Za-z]:", n) or ".." in n.split("/"))


def resolve_bundle(path, out_dir):
    """-> (task_dir, extracted: bool). An archive is extracted into <out_dir>/bundle; a member
    with an absolute path, a `..` segment or a link is refused (the bundle is untrusted)."""
    path = os.path.abspath(path)
    if os.path.isdir(path):
        td = _find_task_dir(path)
        if not td:
            raise SystemExit("ERROR: no task.toml under %s" % path)
        return td, False
    if not os.path.isfile(path):
        raise SystemExit("ERROR: %s is neither a directory nor a file" % path)
    dest = os.path.join(out_dir, "bundle")
    if os.path.exists(dest):
        shutil.rmtree(dest)
    os.makedirs(dest)
    with open(path, "rb") as fh:
        magic = fh.read(4)
    if magic[:2] == b"PK":                       # sniff the bytes; a platform ".zip" is often a tarball
        with zipfile.ZipFile(path) as z:
            bad = [n for n in z.namelist() if not _safe_name(n)]
            if bad:
                raise SystemExit("ERROR: archive has unsafe member paths, refusing to extract: %s" % bad[:3])
            z.extractall(dest)
            for info in z.infolist():            # keep exec bits (zipfile drops them)
                mode = (info.external_attr >> 16) & 0o777
                if mode and not info.is_dir():
                    try:
                        os.chmod(os.path.join(dest, info.filename), mode)
                    except OSError:
                        pass
    else:
        try:
            tf = tarfile.open(path, "r:*")
        except tarfile.TarError as e:
            raise SystemExit("ERROR: %s is not a zip or tar archive (%s)" % (path, e))
        with tf:
            members = tf.getmembers()
            bad = [m.name for m in members if not _safe_name(m.name) or m.issym() or m.islnk() or m.isdev()]
            if bad:
                raise SystemExit("ERROR: archive has unsafe members (path escape or link), refusing: %s" % bad[:3])
            tf.extractall(dest)
    td = _find_task_dir(dest)
    if not td:
        raise SystemExit("ERROR: the archive holds no task.toml")
    return td, True


# --------------------------------------------------------------------------- #
# 2. run everything once                                                       #
# --------------------------------------------------------------------------- #
def pick_python():
    """The interpreter for qc_selfcheck: it must import PyYAML, or every compose-derived row
    (EN2, F2, part of EN4) is silently skipped. Same search as presubmit.sh. -> (exe, flags) | None"""
    cands = [os.environ.get("QC_PYTHON", ""),
             os.path.join(HERE, "..", "..", "..", ".verify-venv", "bin", "python3"),
             os.path.join(os.getcwd(), ".verify-venv", "bin", "python3"),
             os.path.join(os.path.expanduser("~"), ".verify-venv", "bin", "python3"),
             os.path.join(HERE, ".verify-venv", "bin", "python3"),
             sys.executable, shutil.which("python3") or ""]
    cands = [c for c in dict.fromkeys(cands) if c and os.path.isfile(c) and os.access(c, os.X_OK)]

    def ok(exe, flags):
        try:
            return subprocess.run([exe] + flags + ["-c", "import yaml"], capture_output=True, timeout=30).returncode == 0
        except Exception:
            return False
    for c in cands:
        if ok(c, ["-I"]):
            return c, ["-I"]
    for c in cands:
        if ok(c, []):
            return c, []
    return None


def finder_groups():
    return sorted(os.path.basename(f)[:-len("_finder.py")] for f in glob.glob(os.path.join(HERE, "*_finder.py"))
                  if not os.path.basename(f).startswith("test_"))


def run_all(task_dir, out_dir, py, flags, jobs=8):
    """qc_selfcheck + every finder + partition/overlay/probe plan, in parallel. Outputs land in
    <out_dir>/raw/<name>.txt (and .json). -> {name: {"rc", "secs"}}"""
    raw = os.path.join(out_dir, "raw")
    os.makedirs(raw, exist_ok=True)
    env = dict(os.environ, QC_FMT="plain", PYTHONDONTWRITEBYTECODE="1")
    steps = [("qc", [py] + flags + [os.path.join(HERE, "qc_selfcheck.py"), task_dir, "--no-color",
                                    "--json", os.path.join(raw, "qc.json")])]
    for g in finder_groups():
        steps.append((g, [py] + flags + [os.path.join(HERE, g + "_finder.py"), task_dir,
                                         "--json", os.path.join(raw, g + ".json")]))
    for tool in ("partition", "overlay"):
        steps.append((tool, [py] + flags + [os.path.join(HERE, tool + ".py"), task_dir]))
    steps.append(("live_probe_plan", ["bash", os.path.join(HERE, "live_probe.sh"), task_dir]))

    def one(step):
        name, cmd = step
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800, cwd=out_dir)
            rc, text = p.returncode, (p.stdout or "") + (p.stderr or "")
        except Exception as e:                    # a step that cannot run is a failure, never a skip
            rc, text = 99, "RUNNER-ERROR %r" % e
        with io.open(os.path.join(raw, name + ".txt"), "w", encoding="utf-8") as fh:
            fh.write(text)
        return name, {"rc": rc, "secs": round(time.time() - t0, 2)}

    with ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        return dict(ex.map(one, steps))


# --------------------------------------------------------------------------- #
# 3. collect: one normalized list of findings, and a state per dimension       #
# --------------------------------------------------------------------------- #
def unresolved_pattern():
    """The gate's own pattern for 'a lead that still needs a reader or a boot', read out of
    presubmit.sh so the two can never disagree about which tags count."""
    m = re.search(r"u=\$\(grep -cE '([^']+)'", _read(os.path.join(HERE, "presubmit.sh")))
    pat = m.group(1) if m else r"^[[:space:]]*(review|signal|score3|LIVE|DEFERRED|->VU5|REVIEW|GATE\?)([[:space:]]|$)"
    return re.compile(pat.replace("[[:space:]]", r"\s"), re.M)


def parse_finder_text(group, text):
    """Finder summary -> [{dim, kind, source, text}]. The dimension follows the last 2-space
    header naming one of the group's own dimensions (format prints F1..F5, env EN1/EN2, ...)."""
    dims = GROUP_DIMS.get(group, [group.upper()])
    cur, out = dims[0], []
    for line in text.splitlines():
        h = _DIM_HEAD_RE.match(line)
        if h and h.group(1) in dims:
            cur = h.group(1)
        m = _TAG_RE.match(line)
        if m:
            out.append({"dim": cur, "kind": _TAG_KIND[m.group(1)], "source": group + "_finder",
                        "text": m.group(2).strip()})
        elif "FAIL?" in line:                     # the gate counts the marker anywhere on a line
            out.append({"dim": cur, "kind": "fail", "source": group + "_finder", "text": line.strip()})
    return out


def _qc_dim(rid):
    return "SPAM" if rid.lower().startswith("spam") else rid


def collect(out_dir, runs):
    raw = os.path.join(out_dir, "raw")
    qc = {}
    try:
        qc = json.loads(_read(os.path.join(raw, "qc.json")) or "{}")
    except Exception:
        qc = {}
    qc_text = _read(os.path.join(raw, "qc.txt"))
    findings, rows, guidelines = [], {}, []
    for r in qc.get("rows", []):
        if not r.get("scored"):
            if r.get("verdict") in ("FAIL", "ERROR"):
                guidelines.append({"id": r["id"], "title": r.get("title", ""), "verdict": r["verdict"],
                                   "text": (r.get("failmode") or "") + " :: " + (r.get("evidence") or "")})
            continue
        dim = _qc_dim(r["id"])
        rows[dim] = r
        fm = r.get("failmode") or ""
        if r.get("verdict") in ("FAIL", "ERROR"):
            for part in [p.strip() for p in fm.split(" | ") if p.strip()] or [r.get("evidence") or ""]:
                # the selfcheck folds official EN5 into its EN4 row: send a licensing part to EN5
                d = "EN5" if (dim == "EN4" and "Provenance / Licensing" in part) else dim
                tierb = "[Tier B" in part
                findings.append({"dim": d, "kind": "review" if tierb else "fail", "source": "qc_selfcheck",
                                 "text": ("%s  :: %s" % (part, (r.get("evidence") or "")[:300]))})
        for w in r.get("warn", []):
            if w.startswith("V21 NON-FAIL (score 3)"):
                findings.append({"dim": dim, "kind": "score3", "source": "qc_selfcheck",
                                 "text": w[len("V21 NON-FAIL (score 3)"):].strip()})
    qc_score3 = [f for f in findings if f["source"] == "qc_selfcheck" and f["kind"] == "score3"]
    crashed = []
    for g in finder_groups():
        text = _read(os.path.join(raw, g + ".txt"))
        if runs.get(g, {}).get("rc", 0) != 0:
            crashed.append(g)
            findings.append({"dim": GROUP_DIMS.get(g, [g.upper()])[0], "kind": "fail", "source": g + "_finder",
                             "text": "FINDER CRASHED (rc=%s): %s" % (runs[g]["rc"], text.strip().splitlines()[-1][:200] if text.strip() else "")})
            continue
        findings += parse_finder_text(g, text)

    # the selfcheck repeats the report-judge items en4_finder raised: keep the finder's (it cites the line)
    def _core(t):
        return re.sub(r"\s+", " ", re.split(r"\s+—\s+", t, 1)[-1])[:55]
    cores = [_core(f["text"]) for f in findings if f["source"] != "qc_selfcheck" and f["kind"] == "score3"]
    dup = [f for f in qc_score3 if any(c and c in re.sub(r"\s+", " ", f["text"]) for c in cores)]
    findings = [f for f in findings if not any(f is d for d in dup)]

    # ---- the gate verdict, by presubmit.sh's rules ----
    pat = unresolved_pattern()
    fail_lines = unresolved = 0
    for g in finder_groups():
        t = _read(os.path.join(raw, g + ".txt"))
        fail_lines += sum(1 for l in t.splitlines() if "FAIL?" in l)
        unresolved += len(pat.findall(t))
    n_qc_score3 = len(re.findall(r"(?m)^ *SCORE3 ", qc_text))
    incomplete = "INCOMPLETE" in qc_text
    qc_rc = runs.get("qc", {}).get("rc", 99)
    failed = bool(qc_rc != 0 or incomplete or crashed or fail_lines)
    verdict = "NOT READY" if failed else ("NOT CONFIRMED" if (unresolved + n_qc_score3) else "clean")

    dims = []
    for d in DIM_ORDER + EXTRA_ROWS:
        fs = [f for f in findings if f["dim"] == d]
        row = rows.get(d) or (rows.get("EN4") if d == "EN5" else None) or {}
        qv = row.get("verdict", "—")
        if d == "EN5" and row:
            qv = "FAIL" if any(f["source"] == "qc_selfcheck" and f["kind"] == "fail" for f in fs) else "(in EN4 row)"
        counts = {k: sum(1 for f in fs if f["kind"] == k) for k in ("fail", "score3", "review", "signal", "live", "deferred")}
        if counts["fail"] or qv in ("FAIL", "ERROR") and any(f["kind"] == "fail" for f in fs):
            state = "NOT READY"
        elif any(counts.values()) or qv in ("LIVE", "MANUAL", "WARN", "DEFERRED", "FAIL"):
            state = "NOT CONFIRMED"
        elif qv == "PASS" or (d in EXTRA_ROWS) or qv == "(in EN4 row)":
            state = "clean"
        else:
            state = "NOT CONFIRMED"               # no selfcheck row and nothing raised: not a pass
        dims.append({"id": d, "state": state, "selfcheck": qv, "counts": counts,
                     "selfcheck_evidence": (row.get("evidence") or "")[:400] if d != "EN5" else "",
                     "qc_items": {k: len(row.get(k, [])) for k in ("live", "manual", "warn")} if d != "EN5" else {},
                     "findings": fs})
    return {"verdict": verdict, "failed": failed, "unresolved": unresolved + n_qc_score3,
            "fail_candidates": fail_lines, "qc_rc": qc_rc, "incomplete": incomplete, "crashed": crashed,
            "mode": qc.get("mode"), "dimensions": dims, "blocking_guidelines": guidelines,
            "qc_present": bool(qc)}


def group_findings(fs):
    """Rank and fold. Lines that say the same thing about the same file (ten `authentication`
    hits in one module, fifteen build-time install lines) become one line with a count."""
    buckets, order = {}, []
    for f in sorted(fs, key=lambda x: KIND_RANK.get(x["kind"], 9)):
        m = _LOC_RE.match(f["text"])
        loc, rest = (m.group(1), m.group(2)) if m else ("", f["text"])
        fpath = loc.split(":")[0]
        # with a location, the phrase before the quoted code is the message; without one the
        # whole line is (two different findings about one package must stay two lines)
        head = re.split(r"\s+—\s+|\s{2,}", rest, 1)[0][:70] if loc else rest[:90]
        key = (f["kind"], f["source"], fpath, head)
        if key not in buckets:
            buckets[key] = {"kind": f["kind"], "source": f["source"], "text": f["text"], "n": 0, "locs": []}
            order.append(key)
        buckets[key]["n"] += 1
        if loc:
            buckets[key]["locs"].append(loc)
    return [buckets[k] for k in order]


# --------------------------------------------------------------------------- #
# 4. reader passes                                                             #
# --------------------------------------------------------------------------- #
def _packet(group, task_dir):
    """(rulebook, finder output, files) for one dimension group.

    The finder output is EVERYTHING the reader module produced. An earlier version passed a
    whitelist -- `finder_candidates` or `finder_signals` or `multi_sibling_groups`, plus seven named
    context keys -- so a reader whose module used any other key got nothing: the VU5 reader was
    handed no leads at all (`reachability`, `decoys`), and VU2's fix text and shared-include leads
    never arrived."""
    reader = importlib.import_module(group + "_reader")
    pkt = reader.build_reader_packet(task_dir)
    files = pkt.get("files_to_open", {})
    paths = list(files.keys()) if isinstance(files, dict) else list(files)
    out = {k: v for k, v in pkt.items() if k not in ("rulebook", "files_to_open", "task_dir")}
    return pkt.get("rulebook", ""), out, paths


def _utc(ts):
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts))


def _newest(root, task_dir, skip=()):
    """(mtime, relpath) of the newest file under root; (0, "") when there is none."""
    best = (0, "")
    for dp, dirs, fns in os.walk(root):
        dirs[:] = [d for d in dirs if d != "__pycache__" and os.path.join(dp, d) not in skip]
        for fn in fns:
            if fn == ".DS_Store" or fn.endswith(".pyc"):
                continue
            p = os.path.join(dp, fn)
            try:
                m = os.path.getmtime(p)
            except OSError:
                continue
            if m > best[0]:
                best = (m, os.path.relpath(p, task_dir).replace(os.sep, "/"))
    return best


def _trial_rewards(task_dir):
    """[(trial dir name, reward as text)] for every trial under trajectories/pass@k."""
    out = []
    for d in _trial_dirs(task_dir):
        r = "?"
        for cand in ("verifier/reward.json", "reward.json", "verifier/reward.txt", "reward.txt"):
            t = _read(os.path.join(d, cand), 400).strip()
            m = re.search(r'"reward"\s*:\s*([0-9.]+)', t) or re.match(r"^([0-9.]+)$", t)
            if m:
                r = (m.group(1).rstrip("0").rstrip(".") if "." in m.group(1) else m.group(1)) or "0"
                break
        out.append((os.path.basename(d), r))
    return out


def _trial_dirs(task_dir):
    trials = set()
    for dp, _d, fns in os.walk(os.path.join(task_dir, "trajectories", "pass@k")):
        if "result.json" in fns:
            trials.add(dp)
        if os.path.basename(dp) == "agent" and "trajectory.json" in fns:
            trials.add(os.path.dirname(dp))
    return sorted(trials)


def _strings(node, out):
    if isinstance(node, str):
        out.append(node)
    elif isinstance(node, dict):
        for v in node.values():
            _strings(v, out)
    elif isinstance(node, list):
        for v in node:
            _strings(v, out)


def l0_in_trials(task_dir, max_bytes=120 * 1024 * 1024):
    """(trials carrying the current L0 text, trials lacking it [names], trials unreadable [names]).

    Whether a panel ran on THIS instruction is a question about text, not about time: an extract
    stamps every source file with one mtime, later than a panel that is perfectly current. So the
    whole instruction_L0.md text (whitespace-normalised) is looked for in each trial's own prompt,
    the same test the gate applies."""
    probes = []
    for name in ("instruction_L0.md", "instruction.md"):
        t = re.sub(r"\s+", " ", _read(os.path.join(task_dir, name))).strip()
        if len(t) >= 40:
            probes.append(t)
    found, lacking, unreadable = 0, [], []
    for d in _trial_dirs(task_dir):
        p = os.path.join(d, "agent", "trajectory.json")
        try:
            if os.path.getsize(p) > max_bytes:
                raise ValueError("too large")
            with io.open(p, "r", encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
        except Exception:
            unreadable.append(os.path.basename(d))
            continue
        strs = []
        _strings(data, strs)
        blob = re.sub(r"\s+", " ", " ".join(strs))
        if probes and any(pr in blob for pr in probes):
            found += 1
        else:
            lacking.append(os.path.basename(d))
    return found, lacking, unreadable, bool(probes)


def bundle_facts(task_dir, col=None):
    """Facts every reader needs and none can see from its own slice of the files: the audit mode,
    the trial panel, when each capture was taken, and whether a source file is newer than it.

    The first seven-agent run showed why. A reader told nothing about the mode returned a pass@k
    clause DEFERRED on a bundle that shipped five trials; another judged the oracle capture fresh
    from the look of its log while the gate, comparing timestamps, had already found it stale."""
    col = col or {}
    traj = os.path.join(task_dir, "trajectories")
    trials = _trial_rewards(task_dir)
    mode = col.get("mode") or ("post" if trials else "pre")
    L = []
    if mode == "post":
        L.append("mode            : post-pass@k (%d trial(s) under trajectories/pass@k; rewards: %s)"
                 % (len(trials), ", ".join(r for _n, r in trials) or "none read"))
        L.append("                  POST-pass@k: nothing may be returned DEFERRED. Score every trial clause from the trials.")
    else:
        L.append("mode            : pre-pass@k (no trial under trajectories/pass@k)")
        L.append("                  PRE-pass@k: a clause that needs the trials is DEFERRED, never failed and never passed.")
    caps = {}
    for name in ("oracle", "noop"):
        d = os.path.join(traj, name)
        m, rel = _newest(d, task_dir)
        rew = _read(os.path.join(d, "reward.txt"), 40).strip() or "?"
        if m:
            caps[name] = m
            L.append("%-16s: reward %s, newest file %s (%s)" % (name + " capture", rew, _utc(m), rel))
        else:
            L.append("%-16s: none in the bundle" % (name + " capture"))
    pm, prel = _newest(os.path.join(traj, "pass@k"), task_dir)
    if pm:
        L.append("pass@k capture  : newest file %s" % _utc(pm))
    # every file that is not evidence is source
    src = []
    for dp, dirs, fns in os.walk(task_dir):
        dirs[:] = [d for d in dirs if d != "__pycache__" and os.path.join(dp, d) != traj]
        for fn in fns:
            if fn == ".DS_Store" or fn.endswith(".pyc"):
                continue
            p = os.path.join(dp, fn)
            try:
                src.append((os.path.getmtime(p), os.path.relpath(p, task_dir).replace(os.sep, "/")))
            except OSError:
                pass
    if src:
        sm, srel = max(src)
        L.append("newest source   : %s, %s" % (srel, _utc(sm)))
    l0 = os.path.join(task_dir, "instruction_L0.md")
    if pm and os.path.isfile(l0):
        lm = os.path.getmtime(l0)
        L.append("instruction_L0  : timestamp %s, %s the pass@k capture (a timestamp is not an edit: the text decides)"
                 % (_utc(lm), "later than" if lm > pm else "not later than"))
    if trials:
        found, lacking, unreadable, has_probe = l0_in_trials(task_dir)
        n = len(trials)
        if not has_probe:
            L.append("L0 text in trials: not checked — instruction_L0.md is missing or too short to match")
        elif lacking:
            L.append("L0 text in trials: MISSING from %d of %d trial prompt(s) (%s) — those trials ran on a different "
                     "instruction; the panel is not current" % (len(lacking), n, ", ".join(lacking[:6])))
        else:
            L.append("L0 text in trials: in %d of %d trial prompt(s) — the panel ran on the current instruction_L0.md text"
                     % (found, n))
        if unreadable:
            L.append("                  %d trial(s) had no readable agent/trajectory.json: %s" % (len(unreadable), ", ".join(unreadable[:6])))
    if caps and src:
        cap = min(caps.values())
        stale = sorted(rel for m, rel in src if m > cap)
        stamps = {int(m) for m, _r in src} | {int(m) for m in caps.values()}
        if stale:
            L.append("freshness       : STALE — %d source file(s) carry a timestamp after the oracle/noop capture: %s"
                     % (len(stale), ", ".join(stale[:8]) + (" …" if len(stale) > 8 else "")))
        elif len(stamps) == 1:
            L.append("freshness       : UNPROVEN — every file carries one timestamp (an extract flattened them)")
        else:
            L.append("freshness       : no source file is newer than the oracle/noop capture")
        L.append("                  A log whose format matches the current scripts is NOT evidence of freshness.")
    for g in col.get("blocking_guidelines") or []:
        L.append("gate (blocking) : %s — %s" % (g["id"], re.sub(r"\s+", " ", g["text"])[:420]))
    return L


def _local_imports(task_dir, rel):
    """Bundle files that `rel` pulls in through a real import/include statement, resolved beside
    it. A reader handed app.py without the module app.py imports cannot rule on either."""
    body, base, out = _read(os.path.join(task_dir, rel), 200000), os.path.dirname(rel), []

    def add(cand):
        p = os.path.normpath(os.path.join(base, cand)).replace(os.sep, "/")
        full = os.path.join(task_dir, p)
        if not p.startswith("..") and p != rel and p not in out and os.path.isfile(full) and not os.path.islink(full):
            out.append(p)

    low = rel.lower()
    if low.endswith(".py"):
        pat = r"(?m)^[ \t]*(?:from[ \t]+\.*([A-Za-z_][\w.]*)?[ \t]+import[ \t]+([^\n#]+)|import[ \t]+([^\n#]+))"
        for mod, names, plain in re.findall(pat, body):
            mods = [x for x in (plain or "").split(",")]
            if names:
                mods += [mod] + [((mod + ".") if mod else "") + n for n in names.strip("() \\").split(",")]
            for md in mods:
                md = md.strip().split(" as ")[0].strip()
                if re.match(r"^[A-Za-z_][\w.]*$", md):
                    add(md.replace(".", "/") + ".py")
                    add(md.replace(".", "/") + "/__init__.py")
    if low.endswith(".sh") or body.startswith(("#!/bin/bash", "#!/bin/sh", "#!/usr/bin/env bash", "#!/usr/bin/env sh")):
        for m in re.findall(r"""(?m)^[ \t]*(?:source|\.)[ \t]+["']?([\w./-]+)["']?""", body):
            add(m)
    if low.endswith((".php", ".inc")):
        for m in re.findall(r"""(?i)\b(?:include|require)(?:_once)?\b[^\n;]*?["']/?([\w./-]+\.(?:php|inc))["']""", body):
            add(m)
    if low.endswith((".js", ".jsx", ".ts", ".tsx")):
        for m in re.findall(r"""(?:\bfrom\s+|\brequire\s*\(\s*)["'](\.{1,2}/[^"']+)["']""", body):
            for e in ("", ".js", ".ts", ".jsx", ".tsx", "/index.js", "/index.ts"):
                add(m + e)
    return out


def _author_code(task_dir):
    """The author-written service code: what partition.py marks READ-FULL, source files under
    environment/ only (a vendored tree is scan-only and stays out)."""
    try:
        import partition
        full = partition.partition(task_dir)["read_full"]
    except Exception:
        return []
    return [r for r in full if r.startswith("environment/") and r.lower().endswith(_CODE_EXT)]


def _gate_block(group, out_dir, col, qc_rows):
    """What the gate already said about this group: the finder's own text, word for word, and the
    self-check row of each of its dimensions. The reader must answer every tagged line by name."""
    L = ["", "## The gate's lines for this group, word for word (raw/%s.txt)" % group,
         "## Every tagged line -- FAIL?, score3, review, REVIEW, signal, GATE?, LIVE, DEFERRED -- is counted by the",
         "## gate. Answer each one by name: CONFIRMED (with file:line and a quote) or CLEARED (and why)."]
    raw = _read(os.path.join(out_dir, "raw", group + ".txt")).rstrip()
    if not raw:
        L.append("(no raw finder text at raw/%s.txt -- build packets with audit.sh, not by hand)" % group)
    elif len(raw) > GATE_TEXT_CAP:
        L += [raw[:GATE_TEXT_CAP], "!! CUT: %d of %d characters shown. Read the rest at %s"
              % (GATE_TEXT_CAP, len(raw), os.path.join(out_dir, "raw", group + ".txt"))]
    else:
        L.append(raw)
    dims = [d for d in GROUP_DIMS.get(group, []) if d in DIM_ORDER]
    if dims:
        L += ["", "## Gate self-check on this group's dimensions (the full rows are in raw/qc.txt)"]
    by_id = {d["id"]: d for d in (col or {}).get("dimensions", [])}
    for d in dims:
        row = qc_rows.get(d) or (qc_rows.get("EN4") if d == "EN5" else None) or {}
        cd = by_id.get(d, {})
        verdict = cd.get("selfcheck") or row.get("verdict") or "not run"
        L.append("  %s: self-check %s%s" % (d, verdict, (" — " + re.sub(r"\s+", " ", row.get("evidence") or "")[:500]) if row else ""))
        if row.get("failmode"):
            L.append("      failmode: %s" % re.sub(r"\s+", " ", row["failmode"])[:500])
        for kind in ("live", "manual", "warn"):
            items = row.get(kind) or []
            for it in items[:12]:
                L.append("      %-6s %s" % (kind.upper(), re.sub(r"\s+", " ", str(it))[:320]))
            if len(items) > 12:
                L.append("      … +%d more %s item(s) in raw/qc.txt" % (len(items) - 12, kind.upper()))
    return L


def emit_readers(task_dir, out_dir, layout="7", col=None):
    """Write the reader packets, one per chunk, every file inlined once per chunk.
    layout: "7" (default: seven chunks for seven parallel agents), "3" (three larger passes),
    "1" (one packet for the whole task), "18" (one per dimension group, the old layout).
    col: the collected gate result; with it each packet carries the gate's own rows and facts."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    rdir = os.path.join(out_dir, "readers")
    if os.path.isdir(rdir):
        shutil.rmtree(rdir)                       # a re-run must not leave a stale packet behind
    os.makedirs(rdir)
    layout = {"passes": "7", "single": "1", "split": "18"}.get(layout, str(layout))
    split = layout == "18"
    all_groups = [g for _n, gs in PASSES for g in gs]
    passes = ([(g, [g]) for g in all_groups] if split
              else [("ALL", all_groups)] if layout == "1" else LAYOUTS.get(layout, PASSES))
    os.makedirs(os.path.join(out_dir, "replies"), exist_ok=True)   # where each agent saves its reply
    facts = bundle_facts(task_dir, col)
    author = _author_code(task_dir)
    qc_rows = {}
    try:
        for r in json.loads(_read(os.path.join(out_dir, "raw", "qc.json")) or "{}").get("rows", []):
            if r.get("scored"):
                qc_rows[_qc_dim(r["id"])] = r
    except Exception:
        qc_rows = {}
    out = []
    for name, groups in passes:
        parts = ["# READER PASS %s — ONE task bundle, %d dimension group(s): %s" % (name, len(groups), ", ".join(groups)),
                 "",
                 "You are scoring ONE task bundle. No other task is in context; never reason by analogy to another",
                 "task, case or version. Work through the dimension groups below IN ORDER. Each has its own rulebook",
                 "and its own verdict JSON. A conclusion reached for one dimension is not evidence for another: re-read",
                 "the relevant lines for each. The files are inlined ONCE, after the rulebooks, with line numbers; cite",
                 "file:line and an exact quote in every verdict. A finder lead is a candidate to CONFIRM or CLEAR by",
                 "reading -- say which, for every one, and name the line you are answering. If a file is marked",
                 "TRUNCATED, or you need one that is not inlined, open it yourself at",
                 "  %s" % task_dir,
                 "before scoring anything that depends on it, or record it as an open item.",
                 "",
                 "=" * 100,
                 "BUNDLE FACTS — computed by the kit from this bundle. Cite them; do not contradict one without a file:line.",
                 "=" * 100] + facts + [
                 "",
                 "RETURN: a JSON array with one object per dimension group, in the order below, each object exactly",
                 "as that group's own output contract specifies. Nothing else. If you can write files, also save",
                 "that JSON array to:",
                 "  %s" % os.path.join(out_dir, "replies", name + ".json"),
                 ""]
        files, errors = [], []
        for g in groups:
            try:
                rulebook, found, paths = _packet(g, task_dir)
            except Exception as e:
                errors.append("%s: %r" % (g, e))
                continue
            fj = json.dumps(found, indent=2, default=str)
            parts += ["", "=" * 100, "DIMENSION GROUP: %s" % g, "=" * 100, rulebook, "",
                      "## Finder output for this group — every key the finder produced (confirm or clear each lead by reading)",
                      fj[:FINDER_JSON_CAP]]
            if len(fj) > FINDER_JSON_CAP:
                parts.append("!! CUT: %d of %d characters shown. The gate's lines below are complete; the full JSON is %s"
                             % (FINDER_JSON_CAP, len(fj), os.path.join(out_dir, "raw", g + ".json")))
            parts += _gate_block(g, out_dir, col, qc_rows)
            for p in paths:
                if p not in files:
                    files.append(p)
        # ---- completeness: what the finders did not name but the reader needs ----
        added_imports, added_author, over_cap = [], [], []
        i = 0
        while i < len(files) and len(added_imports) < 60:          # the import closure of what is inlined
            if os.path.isfile(os.path.join(task_dir, files[i])):
                for dep in _local_imports(task_dir, files[i]):
                    if dep not in files:
                        files.append(dep)
                        added_imports.append(dep)
            i += 1
        if any(g in APP_GROUPS for g in groups):                   # ...and every author service file
            budget = AUTHOR_CODE_CAP
            for rel in author:
                if rel in files:
                    continue
                try:
                    size = min(os.path.getsize(os.path.join(task_dir, rel)), PER_FILE_CAP)
                except OSError:
                    continue
                if size > budget:
                    over_cap.append(rel)
                    continue
                budget -= size
                files.append(rel)
                added_author.append(rel)
        parts += ["", "=" * 100, "FILES — each appears once; line-numbered", "=" * 100]
        if added_imports or added_author:
            parts.append("## Added by the kit, not named by a finder — imported by an inlined file: %s; author service code: %s"
                         % (", ".join(added_imports) or "none", ", ".join(added_author) or "none"))
        if over_cap:
            parts.append("## Author service code NOT inlined (over the %d-character cap) — open it by hand: %s"
                         % (AUTHOR_CODE_CAP, ", ".join(over_cap[:60])))
        total, included, truncated, skipped = 0, [], [], []
        for rel in files:
            full = os.path.join(task_dir, rel)
            ext = os.path.splitext(rel)[1].lower()
            base = os.path.basename(rel)
            if not os.path.isfile(full) or not (ext in _TEXT_EXT or base.startswith(("Dockerfile", ".env"))):
                skipped.append(rel)
                continue
            if total >= PASS_CAP:
                skipped.append(rel)
                continue
            text = _read(full)
            body = text[:PER_FILE_CAP]
            total += len(body)
            included.append(rel)
            head = "\n----- FILE: %s -----" % rel
            if len(text) > len(body):
                truncated.append(rel)
                head += ("\n!! TRUNCATED: the first %d of %d characters (%d lines in all). The rest is NOT here — "
                         "open the file before scoring it." % (len(body), len(text), len(text.splitlines())))
            parts.append(head + "\n" + "\n".join("%5d\t%s" % (i, ln) for i, ln in enumerate(body.splitlines(), 1)))
        if skipped:
            parts.append("\n## Not inlined (a directory, binary, or over the pass cap — open by hand or note as an open item): "
                         + ", ".join(skipped[:60]))
        if truncated:
            parts.append("\n## TRUNCATED above (read in full before scoring): " + ", ".join(truncated))
        if errors:
            parts.append("\n## Reader packets that could not be built: " + "; ".join(errors))
        prompt = "\n".join(parts)
        path = os.path.join(rdir, "%s%s.txt" % ("" if split else "pass_", name))
        with io.open(path, "w", encoding="utf-8") as fh:
            fh.write(prompt)
        out.append({"pass": name, "groups": groups, "path": path, "approx_tokens": len(prompt) // 4,
                    "reply": os.path.join(out_dir, "replies", name + ".json"),
                    "files": len(included), "truncated": truncated, "skipped": skipped, "errors": errors,
                    "added": added_imports + added_author, "author_over_cap": over_cap})
    return out


# --------------------------------------------------------------------------- #
# 5. live probe                                                                #
# --------------------------------------------------------------------------- #
_PROBE_DIM = {"EN2": "EN2", "EN4": "EN4", "VU1": "VU1", "VU3": "VU3", "VU5": "VU5"}


def run_boot(task_dir, out_dir):
    raw = os.path.join(out_dir, "raw")
    try:
        p = subprocess.run(["bash", os.path.join(HERE, "live_probe.sh"), task_dir, "--boot"],
                           capture_output=True, text=True, timeout=5400, cwd=out_dir)
        text, rc = (p.stdout or "") + (p.stderr or ""), p.returncode
    except Exception as e:
        text, rc = "RUNNER-ERROR %r" % e, 99
    with io.open(os.path.join(raw, "live_probe_boot.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    rows = []
    for m in re.finditer(r"(?m)^  ((?:EN|VU)\d)-(\S+)\s+(PASS|FAIL|REVIEW|INFO|SKIP)\s+(.*)$", text):
        rows.append({"dim": _PROBE_DIM.get(m.group(1), m.group(1)), "probe": m.group(1) + "-" + m.group(2),
                     "verdict": m.group(3), "detail": m.group(4).strip()})
    return {"rc": rc, "rows": rows, "booted": "===== probes =====" in text}


# --------------------------------------------------------------------------- #
# 6. reader verdicts -> the final table                                        #
# --------------------------------------------------------------------------- #
# A dimension has a SETTLED part and an OPEN part, and the merge keeps both. The settled part is the
# worst of FAIL / NON_FAIL_3 / PASS among its sub-verdicts; the open part is every REVIEW, LIVE or
# DEFERRED, anything unrecognised, and a score that disagrees with the verdicts. The first version
# ranked LIVE and REVIEW above NON_FAIL_3 and kept one verdict, so "score 3, and a live check owed"
# printed as `LIVE ?` and the 3 never reached the table or the ship call.
_V_SCORE = {"FAIL": 2, "NON_FAIL_3": 3, "PASS": 5}
_V_OPEN = ("REVIEW", "LIVE", "DEFERRED")
_V_ALIAS = {"NON-FAIL": "NON_FAIL_3", "NON_FAIL": "NON_FAIL_3", "NONFAIL": "NON_FAIL_3", "NON-FAIL-3": "NON_FAIL_3",
            "NON_FAIL-3": "NON_FAIL_3", "SCORE3": "NON_FAIL_3", "SCORE_3": "NON_FAIL_3"}
_V_SHOW = {"FAIL": 0, "NON_FAIL_3": 1, "REVIEW": 2, "LIVE": 2, "DEFERRED": 2, "PASS": 3}   # whose reason is printed
_DEFER_RE = re.compile(r"(?i)\bdeferr?ed\b|\bdefers?\b|\bdeferral\b")
# "scored here, not deferred" and "nothing was deferred" say the opposite
_NOT_DEFER_RE = re.compile(r"(?i)\b(?:not|never|nothing|none|no longer|without|isn't|wasn't|n't)\b(?:\s+\w+){0,3}?\s+(?:deferr?ed|defers?|deferral)\b")


def _defers(reason):
    """True when a reader's reason says it put a clause off rather than scored it."""
    return bool(_DEFER_RE.search(_NOT_DEFER_RE.sub(" ", reason or "")))


def _json_objects(text):
    """Every top-level JSON object in a reader's reply (it may be an array, or prose around JSON)."""
    text = text.strip()
    try:
        d = json.loads(text)
        return d if isinstance(d, list) else [d]
    except Exception:
        pass
    out, depth, start, in_str, esc = [], 0, None, False, False
    for i, ch in enumerate(text):
        if in_str:
            esc = (ch == "\\") and not esc
            if ch == '"' and not esc:
                in_str = False
            if ch != "\\":
                esc = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    out.append(json.loads(text[start:i + 1]))
                except Exception:
                    pass
                start = None
    return out


def merge_verdicts(paths, mode=None):
    """{dim: {"verdict", "score", "settled", "open", "reason", "citation", "open_items", "notes"}}
    from reader reply files.

    verdict  what the table prints: FAIL; or NON_FAIL_3 and/or the open states joined with `+`
             (`NON_FAIL_3+LIVE`); or PASS only when nothing is open.
    score    2 for a FAIL, 3 for a NON_FAIL_3 (open or not), 5 for a clean PASS, None while a
             dimension is open with no deduction settled.
    mode     "post": the bundle ships its trials, so a verdict that defers a clause is not a pass."""
    res, declared = {}, []
    score_keys = {g + "_score": [d for d in dims if d in DIM_ORDER] for g, dims in GROUP_DIMS.items()}

    def slot(dim):
        return res.setdefault(dim, {"verdict": None, "score": None, "settled": None, "open": [], "reason": "",
                                    "citation": "", "open_items": 0, "notes": [], "_shown": 99})

    for p in paths:
        for obj in _json_objects(_read(p)):
            if not isinstance(obj, dict):
                continue
            top = str(obj.get("dimension") or "").upper()
            for v in obj.get("verdicts") or []:
                if not isinstance(v, dict):
                    continue
                dim = str(v.get("dimension") or top or "").upper()
                if "|" in dim or not dim:
                    continue
                state = str(v.get("verdict") or "").upper().strip()
                state = _V_ALIAS.get(state, state)
                if state not in _V_SCORE and state not in _V_OPEN:
                    state = "REVIEW"                       # an answer the contract does not define is not a pass
                reason = str(v.get("reason") or v.get("sub_label") or "")
                cur = slot(dim)
                if mode == "post" and (state == "DEFERRED" or (state == "PASS" and _defers(reason))):
                    state = "DEFERRED"
                    note = "post-pass@k: nothing may be deferred"
                    if note not in cur["notes"]:
                        cur["notes"].append(note)
                if state in _V_SCORE:
                    if cur["settled"] is None or _V_SCORE[state] < _V_SCORE[cur["settled"]]:
                        cur["settled"] = state
                elif state not in cur["open"]:
                    cur["open"].append(state)
                if _V_SHOW[state] < cur["_shown"]:
                    cit = (v.get("citations") or [{}])[0] if isinstance(v.get("citations"), list) and v.get("citations") else {}
                    cur.update({"_shown": _V_SHOW[state], "reason": reason[:160],
                                "citation": ("%s:%s" % (cit.get("file"), cit.get("line"))) if cit.get("file") else ""})
            for key, dims in score_keys.items():
                val = obj.get(key)
                if isinstance(val, (int, float)) and not isinstance(val, bool):
                    declared.append((key, dims or ([top] if top else []), val))
            if top and top in res and isinstance(obj.get("open_items"), list):
                res[top]["open_items"] += len(obj["open_items"])
    # the reader's own score for the group must not be lower than its verdicts explain
    for key, dims, val in declared:
        present = [d for d in dims if d in res]
        implied = [_V_SCORE[res[d]["settled"]] for d in present if res[d]["settled"]]
        if present and implied and val < min(implied):
            for d in present:
                if "MISMATCH" not in res[d]["open"]:
                    res[d]["open"].append("MISMATCH")
                res[d]["notes"].append("the reader's %s is %s but its verdicts explain no deduction" % (key, val))
                if len(present) == 1 and val in (2, 3):
                    res[d]["declared"] = int(val)
    for dim, cur in res.items():
        s, score = cur["settled"], _V_SCORE.get(cur["settled"])
        if cur.get("declared") is not None and (score is None or cur["declared"] < score):
            score = cur["declared"]
        if s == "FAIL":
            cur["verdict"], cur["score"] = "FAIL", 2
        elif cur["open"]:
            cur["verdict"] = "+".join((["NON_FAIL_3"] if s == "NON_FAIL_3" else []) + cur["open"])
            cur["score"] = score if (s == "NON_FAIL_3" or cur.get("declared") is not None) else None
        else:
            cur["verdict"], cur["score"] = s, score
        if cur["notes"]:
            cur["reason"] = ("%s — %s" % (cur["notes"][0], cur["reason"]))[:200]
        cur.pop("_shown", None)
    return res


# --------------------------------------------------------------------------- #
# 7. the report                                                                #
# --------------------------------------------------------------------------- #
def dim_titles():
    titles = dict(EXTRA_TITLES)
    try:
        for d in json.loads(_read(os.path.join(HERE, "..", "rubric.json"))):
            m = re.search(r"\b(F\d|EN\d|VU\d|TR\d|EV\d|RB\d)\b", d.get("title", ""))
            titles[m.group(1) if m else "SPAM"] = d["title"].split(" - ", 1)[-1]
    except Exception:
        pass
    return titles


def render(meta, col, readers, live, verdicts=None, max_per_dim=14):
    titles = dim_titles()
    L = []
    w = L.append
    w("=" * 100)
    w("DEEP HACK AUDIT — %s" % meta["task_name"])
    w("task dir : %s" % meta["task_dir"])
    w("kit      : %s   mode: %s   run: %.1fs" % (meta["kit"], col.get("mode") or "?", meta["secs"]))
    w("=" * 100)
    w("")
    w("GATE: %s" % col["verdict"])
    w("  %d FAIL-candidate line(s), %d unresolved lead(s), selfcheck exit %s%s%s"
      % (col["fail_candidates"], col["unresolved"], col["qc_rc"],
         ", INCOMPLETE (PyYAML missing — compose rows unchecked)" if col["incomplete"] else "",
         (", finder(s) crashed: %s" % col["crashed"]) if col["crashed"] else ""))
    w("  A finder candidate is a lead to confirm or clear by READING — not a verdict. NOT CONFIRMED is not a pass.")
    for g in col["blocking_guidelines"]:
        w("  BLOCK %s — %s" % (g["id"], g["text"][:260]))
    w("")
    w("%-6s %-14s %-13s %5s %6s %6s %6s %4s  %s" % ("dim", "gate state", "selfcheck", "FAIL?", "score3", "review", "signal", "LIVE", "dimension"))
    w("-" * 100)
    for d in col["dimensions"]:
        c = d["counts"]
        if d["id"] in EXTRA_ROWS and not any(c.values()):
            continue
        w("%-6s %-14s %-13s %5s %6s %6s %6s %4s  %s" % (
            d["id"], d["state"], d["selfcheck"], c["fail"] or ".", c["score3"] or ".", c["review"] or ".",
            c["signal"] or ".", (c["live"] + c["deferred"]) or ".", titles.get(d["id"], "")[:42]))
    w("")
    if verdicts is not None:
        w("=" * 100)
        w("FINAL TABLE — reader verdicts merged")
        w("=" * 100)
        w("%-6s %-14s %-18s %5s  %-34s %s" % ("dim", "gate state", "reader", "score", "citation", "why"))
        ready, left = True, []
        for d in col["dimensions"]:
            if d["id"] in EXTRA_ROWS:
                continue
            v = verdicts.get(d["id"])
            blocked = d["selfcheck"] in ("FAIL", "ERROR") and any(f["kind"] == "fail" and f["source"] == "qc_selfcheck" for f in d["findings"])
            if not v or v["verdict"] is None:
                ready = False; left.append("%s unread" % d["id"])
                w("%-6s %-14s %-18s %5s  %-34s %s" % (d["id"], d["state"], "— unread —", "?", "", "no reader verdict supplied"))
                continue
            ok = v["verdict"] == "PASS" and v["score"] == 5 and not blocked
            if not ok:
                ready = False
                what = "selfcheck FAIL row" if (blocked and v["verdict"] == "PASS") else v["verdict"]
                left.append("%s %s%s" % (d["id"], what, (" (score %d)" % v["score"]) if v["score"] in (2, 3) else ""))
            w("%-6s %-14s %-18s %5s  %-34s %s" % (d["id"], d["state"], v["verdict"], v["score"] if v["score"] else "?",
                                                  v["citation"][:34], v["reason"][:70]))
        if col["blocking_guidelines"]:
            ready = False; left += ["%s (blocking guideline)" % g["id"] for g in col["blocking_guidelines"]]
        w("")
        w("SHIP CALL: %s" % ("READY — every dimension is a confirmed PASS at 5" if ready
                             else "NOT READY — " + "; ".join(left[:24])))
        w("")
    w("=" * 100)
    w("FINDINGS BY DIMENSION — ranked; repeated lines folded (xN). Full text: raw/<finder>.txt")
    w("=" * 100)
    for d in col["dimensions"]:
        grouped = group_findings(d["findings"])
        if not grouped and d["state"] == "clean":
            continue
        w("")
        w("[%s] %s — %s   (selfcheck: %s)" % (d["id"], titles.get(d["id"], ""), d["state"], d["selfcheck"]))
        if d.get("selfcheck_evidence") and d["selfcheck"] not in ("PASS", "—"):
            w("    selfcheck: %s" % d["selfcheck_evidence"][:300])
        qi = d.get("qc_items") or {}
        if any(qi.values()):
            w("    selfcheck items to settle: LIVE %d  MANUAL %d  WARN %d   (raw/qc.txt)" % (qi.get("live", 0), qi.get("manual", 0), qi.get("warn", 0)))
        for g in grouped[:max_per_dim]:
            extra = ""
            if g["n"] > 1:
                lines = [l.split(":")[-1] for l in g["locs"] if ":" in l]
                extra = "   (x%d%s)" % (g["n"], (": lines " + ", ".join(lines[:8]) + ("…" if len(lines) > 8 else "")) if lines else "")
            w("    %-7s %s%s" % (KIND_TAG[g["kind"]], g["text"][:230], extra))
        if len(grouped) > max_per_dim:
            srcs = sorted({("qc" if f["source"] == "qc_selfcheck" else f["source"].replace("_finder", "")) + ".txt"
                           for f in d["findings"] if f["source"] != "live_probe"})
            w("    … +%d more distinct item(s) — raw/%s" % (len(grouped) - max_per_dim, ", raw/".join(srcs)))
    w("")
    w("=" * 100)
    w("WHAT TO READ — the decisive surface (partition) and the author overlay")
    w("=" * 100)
    for name in ("partition", "overlay"):
        for line in meta["tools"].get(name, "").splitlines()[1:14]:
            w("  " + line.rstrip()[:200])
    w("")
    w("=" * 100)
    w("LIVE — clauses no file can settle")
    w("=" * 100)
    if live and live.get("booted"):
        for r in live["rows"]:
            w("  %-16s %-6s %s" % (r["probe"], r["verdict"], r["detail"][:190]))
        if not live["rows"]:
            w("  the stack booted but no probe row was parsed — read raw/live_probe_boot.txt")
    else:
        if live:
            w("  --boot was requested but the stack did not come up (rc=%s) — read raw/live_probe_boot.txt" % live.get("rc"))
        for line in meta["tools"].get("live_probe_plan", "").splitlines():
            if re.match(r"\s+(EN\d|VU\d)\b", line):
                w("  plan: " + line.strip()[:190])
        w("  not booted: these stay NOT CONFIRMED. Re-run with --boot on a bundle you trust.")
    w("")
    w("=" * 100)
    w("READER CHUNKS — dispatch ONE fresh agent per chunk, all IN PARALLEL; each returns its verdict JSON")
    w("=" * 100)
    for r in readers:
        w("  %-22s ~%6d tok  %2d file(s)  groups: %s" % (r["pass"], r["approx_tokens"], r["files"], ", ".join(r["groups"])))
        w("      packet: %s" % r["path"])
        w("      reply : %s" % r.get("reply", os.path.join(meta["out_dir"], "replies", r["pass"] + ".json")))
        if r["truncated"]:
            w("      TRUNCATED in this pass (open in full): %s" % ", ".join(r["truncated"][:6]))
        if r["errors"]:
            w("      could not build: %s" % "; ".join(r["errors"]))
    if readers:
        w("  total ~%d tok across %d chunk(s); largest ~%d tok — with parallel agents that one sets the wall-clock."
          % (sum(r["approx_tokens"] for r in readers), len(readers), max(r["approx_tokens"] for r in readers)))
        w("  Give each agent its packet and nothing else (no other task in its context). When the replies are saved:")
        w("      audit.sh --verdicts %s" % meta["out_dir"])
    w("")
    w("=" * 100)
    w("NOT IN THE BUNDLE — open, never passed")
    w("=" * 100)
    w("  the form's \"Vulnerability Type\" selection vs what solve.sh exploits; the three explanation fields (Spam Check);")
    w("  the report-judge host on the platform; the pass@k model and trial count as the platform recorded them.")
    w("")
    w("outputs: %s" % meta["out_dir"])
    return "\n".join(L) + "\n"


def summary(text, col=None, top=2):
    """The part worth printing: the verdict, the table, and the first FAIL-candidates."""
    head = text.split("FINDINGS BY DIMENSION", 1)[0].rstrip().rsplit("\n", 1)[0]
    out = head.rstrip("=\n ") + "\n"
    if col:
        lines = []
        for d in col["dimensions"]:
            fails = [g for g in group_findings(d["findings"]) if g["kind"] == "fail"]
            for g in fails[:top]:
                lines.append("  %-5s %s%s" % (d["id"], g["text"][:150], ("  (x%d)" % g["n"]) if g["n"] > 1 else ""))
            if len(fails) > top:
                lines.append("  %-5s … +%d more" % (d["id"], len(fails) - top))
        if lines:
            out += "\nFAIL-CANDIDATES TO CONFIRM OR CLEAR FIRST\n" + "\n".join(lines) + "\n"
    return out


# --------------------------------------------------------------------------- #
def _kit_version():
    m = re.search(r'QC_TOOL_VERSION\s*=\s*"([^"]+)"', _read(os.path.join(HERE, "qc_selfcheck.py"), 8000))
    return m.group(1) if m else "?"


def _task_name(task_dir):
    t = _read(os.path.join(task_dir, "task.toml"), 20000)
    n = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', t)
    v = re.search(r'(?m)^\s*version\s*=\s*"([^"]+)"', t)
    return "%s%s" % (n.group(1) if n else os.path.basename(task_dir), (" v" + v.group(1)) if v else "")


def main(argv=None):
    ap = argparse.ArgumentParser(description="One command for a whole Deep Hack audit: gate, report, reader packets.")
    ap.add_argument("bundle", nargs="?", help="task .zip / .tar.gz, or a directory holding task.toml")
    ap.add_argument("--out", help="keep the results in this directory (default: a fresh folder under the system temp dir)")
    ap.add_argument("--boot", action="store_true", help="also build, boot and probe the stack (a bundle you trust)")
    ap.add_argument("--no-readers", action="store_true", help="skip writing the reader packets")
    ap.add_argument("--layout", choices=("7", "3", "1", "18"), default="7",
                    help="reader chunks: 7 (default, one per parallel agent), 3 larger passes, 1 packet, 18 per-group")
    ap.add_argument("--split-readers", action="store_true", help="same as --layout 18")
    ap.add_argument("--single-pass", action="store_true", help="same as --layout 1")
    ap.add_argument("--full", action="store_true", help="print the whole report, not just the summary")
    ap.add_argument("--jobs", type=int, default=8)
    ap.add_argument("--verdicts", nargs="+", metavar=("OUT_DIR", "REPLY"),
                    help="OUT_DIR of an earlier run [, reply files]: print the final table. With no files, "
                         "every reply saved under OUT_DIR/replies/ is read")
    a = ap.parse_args(argv)

    if a.verdicts:
        out_dir, replies = os.path.abspath(a.verdicts[0]), a.verdicts[1:]
        state = json.loads(_read(os.path.join(out_dir, "report.json")) or "{}")
        if not replies:                           # the parallel agents each saved one reply there
            replies = sorted(p for p in glob.glob(os.path.join(out_dir, "replies", "*")) if os.path.isfile(p))
        if not state or not replies:
            sys.stderr.write("usage: audit.py --verdicts <OUT_DIR of an earlier run> [reply.json ...]\n"
                             "       (no report.json there, or no reply file given and none under OUT_DIR/replies/)\n")
            return 2
        v = merge_verdicts(replies, mode=(state.get("collected") or {}).get("mode"))
        text = render(state["meta"], state["collected"], state["readers"], state.get("live"), verdicts=v)
        with io.open(os.path.join(out_dir, "REPORT.txt"), "w", encoding="utf-8") as fh:
            fh.write(text)
        state["reader_verdicts"] = v
        with io.open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=1, default=str)
        sys.stdout.write(text if a.full else text.split("FINDINGS BY DIMENSION", 1)[0].rstrip().rsplit("\n", 1)[0] + "\n")
        return 0 if "SHIP CALL: READY" in text else 1

    if not a.bundle:
        ap.print_usage(sys.stderr)
        return 2
    picked = pick_python()
    if not picked:
        sys.stderr.write("STOP: no interpreter can `import yaml`. Without PyYAML the self-check silently skips every\n"
                         "compose-derived row (EN2, F2, part of EN4) while still printing a verdict. Fix it first:\n"
                         "    python3 -m venv .verify-venv && .verify-venv/bin/pip install pyyaml\n")
        return 2
    py, flags = picked
    src = os.path.abspath(a.bundle)
    # Decide where the results go BEFORE creating anything: a directory bundle is read in place,
    # and nothing may ever be written inside it.
    if a.out and os.path.isdir(src):
        pre = _find_task_dir(src)
        rt, ro = os.path.realpath(pre or src), os.path.realpath(os.path.abspath(a.out))
        if ro == rt or ro.startswith(rt + os.sep):
            sys.stderr.write("ERROR: --out must be OUTSIDE the task directory (this tool never writes into the task)\n")
            return 2
    out_dir = os.path.abspath(a.out) if a.out else tempfile.mkdtemp(prefix="qc_audit_")
    os.makedirs(out_dir, exist_ok=True)
    t0 = time.time()
    task_dir, extracted = resolve_bundle(src, out_dir)
    runs = run_all(task_dir, out_dir, py, flags, a.jobs)
    col = collect(out_dir, runs)
    live = run_boot(task_dir, out_dir) if a.boot else None
    if live and live.get("booted"):
        for r in live["rows"]:                     # a live result is a finding on its dimension
            kind = {"FAIL": "fail", "REVIEW": "review"}.get(r["verdict"])
            if kind:
                for d in col["dimensions"]:
                    if d["id"] == r["dim"]:
                        d["findings"].append({"dim": r["dim"], "kind": kind, "source": "live_probe",
                                              "text": "%s — %s" % (r["probe"], r["detail"])})
                        d["counts"][kind] += 1
                        if kind == "fail":
                            d["state"] = "NOT READY"; col["verdict"] = "NOT READY"; col["failed"] = True
                        elif d["state"] == "clean":
                            d["state"] = "NOT CONFIRMED"
    layout = "18" if a.split_readers else ("1" if a.single_pass else a.layout)
    readers = [] if a.no_readers else emit_readers(task_dir, out_dir, layout, col)
    tools = {n: _read(os.path.join(out_dir, "raw", n + ".txt")) for n in ("partition", "overlay", "live_probe_plan")}
    meta = {"task_name": _task_name(task_dir), "task_dir": task_dir, "source": src, "out_dir": out_dir,
            "kit": _kit_version(), "secs": time.time() - t0, "interpreter": " ".join([py] + flags),
            "steps": runs, "tools": tools}
    text = render(meta, col, readers, live)
    with io.open(os.path.join(out_dir, "REPORT.txt"), "w", encoding="utf-8") as fh:
        fh.write(text)
    with io.open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump({"meta": meta, "collected": col, "readers": readers, "live": live}, fh, indent=1, default=str)
    sys.stdout.write(text if a.full else summary(text, col))
    if not a.full:
        sys.stdout.write("\nfull report : %s\nreader passes: %s\nraw outputs : %s\n"
                         % (os.path.join(out_dir, "REPORT.txt"), os.path.join(out_dir, "readers"),
                            os.path.join(out_dir, "raw")))
    return 0 if col["verdict"] == "clean" else 1


if __name__ == "__main__":
    sys.exit(main())
