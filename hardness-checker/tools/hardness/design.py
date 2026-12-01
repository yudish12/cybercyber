"""Design preflight. Automatic signals are leads; reviewers can substantiate each decision."""

import hashlib
import json
import re
from pathlib import Path


AXES = {
    "discovery": ("Discovery", "Read the delivered prompt and ordinary screens. Preserve the objective and scope. Remove wording that gives the decisive method or value."),
    "decisions": ("Consequential decisions", "Identify an independent record that changes the correct decision. Show that ignoring it gives a different, explainable answer."),
    "alternatives": ("Plausible alternatives", "Compare a permitted result and a realistic near miss. Record what visible evidence tells them apart."),
    "variation": ("Shortcut resistance", "On fresh cases, test first, latest and fixed-position guesses against the full answer. Record how often each wins."),
    "outcome": ("Observable completion", "Check one alternate correct route and one wrong-then-correct attempt against the published outcome. Keep intermediate stages diagnostic."),
}
DEFAULT_REVIEWS = Path(__file__).with_name("reviews")
CODE = {".py", ".ts", ".tsx", ".js", ".jsx", ".php", ".go", ".rb", ".sh", ".rs", ".java", ".sql"}
SKIP_DIRS = {"vendor", "vendor-wheels", "node_modules", ".next", "dist", "__pycache__", ".git"}
METHOD = re.compile(r"\b(?:CWE-\d+|CVE-\d{4}-\d+|SSRF|SQL injection|server.side request forgery|authority information access|issuer.retrieval|event.loop stall)\b", re.I)
LITERAL = re.compile(r"\bFLAG\d*=[0-9a-f]{16,}\b", re.I)


def auto_design(files, root, names):
    sources = {}
    for path in sorted(names):
        if (path.startswith(("environment/", "tests/")) and Path(path).suffix.lower() in CODE
                and not (set(path.split("/")) & SKIP_DIRS)):
            entry = files.entries[root + path]
            size = entry.file_size if files.archive else entry.stat().st_size
            if size <= 512 * 1024:
                try:
                    sources[path] = files.text(root + path)
                except UnicodeDecodeError:
                    continue
    prompt = files.text(root + "instruction.md")

    def locate(prefix, pattern, exact_file=None):
        for path, content in sources.items():
            if path.startswith(prefix) and (exact_file is None or path == exact_file):
                for i, line in enumerate(content.splitlines(), 1):
                    if (not line.lstrip().startswith(("#", "//", "/*", "*", "--"))
                            and re.search(pattern, line, re.I)):
                        return f"{path}:{i}"
        return ""

    picks = {}
    def put(key, points, where, finding):
        picks[key] = dict(points=points, source=where, finding=finding, suggestion=AXES[key][1])

    clue = LITERAL.search(prompt) or METHOD.search(prompt)
    if clue:
        put("discovery", 0 if LITERAL.fullmatch(clue.group()) else 1,
            f"instruction.md:{prompt[:clue.start()].count(chr(10)) + 1}",
            "The delivered instruction contains a marker-shaped literal or names a specific mechanism. Review its role in this task.")
    else:
        navigable = locate("environment/", r"<(?:a\s+[^>]*href|form\b)|\bhref=\{")
        contract = bool(re.search(r"https?://|starting (account|session|point)", prompt, re.I)
                        and re.search(r"submit|submission|deliver|record the|write the", prompt, re.I))
        put("discovery", 1 + int(contract and bool(navigable)), "instruction.md:1",
            f"The prompt gives a starting point and deliverable, and the app contains navigation at {navigable}. Review reachability."
            if contract and navigable else "No listed mechanism matched the prompt. Check that the starting point leads to the requested outcome.")

    def pair(key, first, second, one, two):
        ref = first or second
        points = int(bool(first)) + int(bool(second))
        if first == second and first:
            points = 1
        finding = (f"{two} Second source: {second}." if points == 2 else one if ref
                   else "The built-in scan found no source evidence for this criterion.")
        put(key, points, ref, finding)

    time_or_effect = locate("environment/", r"effective_(at|from|to)|\bgoverning_time\b|\b(stall_observed|observation_id)\b")
    scope_or_accept = locate("environment/", r"(if|where|and|&&).*(asset_scope|authoriz(ed|ation)|action_accepted|accepted_event|superseded)")
    pair("decisions", time_or_effect, scope_or_accept,
         "The source contains a time, scope or observation rule. Identify what decision depends on it.",
         "The source contains both a dated or observed fact and a conditional scope or acceptance rule. Verify that each affects the answer.")
    negative = locate("tests/", r"(assert|require|expect).*\b(403|404|denied|rejected|bounded|blocked)\b")
    positive = (locate("tests/", r"(assert|require|expect).*\b(200|201|accepted|granted)\b",
                       exact_file=negative.rsplit(":", 1)[0]) if negative else "")
    pair("alternatives", negative, positive, "A control checks a rejected alternative.",
         "The same control file asserts allowed and rejected results. Verify that both are plausible choices for the user.")
    varied = locate("environment/", r"\b(shuffle|randbelow|sample)\s*\(|\b(rotation|permutation)\s*=")
    replay = locate("tests/", r"(assert|require|expect|if).*(permutation|shuffl|reordered|replayed|fresh.*!=)")
    pair("variation", varied, replay, "A source varies inputs or a test compares replays. Measure whether a simple rule predicts the outcome.",
         "The generator varies inputs and a control compares replays or orderings. Check which decision actually varies.")
    comparison = locate("tests/behavior/", r"(submitted|submission|candidate).*(==|!=| not in | in | = |match)|compare_digest")
    independent = locate("tests/behavior/", r"/ground-truth/|/[^\s]+audit/|trusted_marker\.|protected_snapshot|read_verified")
    pair("outcome", comparison, independent, "The grader contains an outcome comparison or an independent evidence source.",
         "The grader compares submitted data and refers to protected outcome evidence. Check an alternate correct route.")
    return picks


def row_valid(files, root, row):
    if not isinstance(row, dict) or type(row.get("points")) is not int or row["points"] not in (0, 1, 2):
        return False
    if not all(isinstance(row.get(k), str) and row[k].strip() for k in ("source", "finding", "suggestion")):
        return False
    name, sep, number = row["source"].rpartition(":")
    if not sep or not number.isdecimal() or root + name not in files.entries:
        return False
    return 1 <= int(number) <= len(files.text(root + name).splitlines())


def assess_design(files, root, hashes, source_hash, task, review_path):
    rows = auto_design(files, root, hashes)
    if review_path:
        paths = [Path(review_path)]
    else:
        paths = sorted(DEFAULT_REVIEWS.glob("*.json"))
    for p in paths:
        data = json.loads(p.read_bytes())
        if not isinstance(data, dict):
            raise ValueError(f"Invalid design review: {p}")
        shared_scores = not review_path and "criterion_scores" in data
        same_task = (data.get("task_sha256") == hashlib.sha256(task.encode("utf-8")).hexdigest()
                     if shared_scores else data.get("task") == task)
        if not same_task:
            if review_path:
                raise ValueError(f"Design review is for a different task: {p}")
            continue
        if data.get("source_sha256") != source_hash:
            return rows, "stale review", "Update the design review against the new source fingerprint."
        if shared_scores:
            scores = data["criterion_scores"]
            if (not isinstance(scores, dict) or set(scores) != set(AXES)
                    or any(type(n) is not int or n not in (0, 1, 2) for n in scores.values())):
                raise ValueError(f"Shared ratings need five integer criterion scores between 0 and 2: {p}")
            for key, row in rows.items():
                row["points"] = scores[key]
            return rows, "reviewed", ("The points come from a review of this exact build. "
                                      "The checker generates the observations, source locations and suggestions from the supplied task.")
        audited = data.get("criteria")
        if (not isinstance(audited, dict) or set(audited) != set(AXES)
                or not all(row_valid(files, root, row) for row in audited.values())):
            raise ValueError(f"Design review needs all five ratings and valid file:line references: {p}")
        return {k: audited[k] for k in AXES}, "reviewed", ""
    return rows, "automatic estimate", "Use --design-template if the matched source lines miss a design strength or give credit for an unrelated check."


def check_shortcuts(path, source_hash):
    data = json.loads(Path(path).read_bytes())
    if not isinstance(data, dict) or data.get("source_sha256") != source_hash:
        raise ValueError("Shortcut cases do not match this source fingerprint")
    unit = data.get("unit")
    cases = data.get("cases")
    if unit not in ("decision", "whole_outcome") or not isinstance(cases, list) or not cases:
        raise ValueError("Shortcut cases need a unit and at least one case")
    seen, wins = set(), {}
    for i, case in enumerate(cases):
        if not isinstance(case, dict):
            raise ValueError("Invalid shortcut case")
        key, truth, guesses = (case.get(x) for x in ("instance", "truth", "predictions"))
        if (not isinstance(key, str) or not key.strip() or key in seen or not isinstance(truth, str)
                or not truth.strip() or not isinstance(guesses, dict) or not guesses
                or any(not str(k).strip() or not isinstance(v, str) or not v.strip() for k, v in guesses.items())):
            raise ValueError("Each case needs a unique instance, truth and named predictions")
        if i and guesses.keys() != wins.keys():
            raise ValueError("Evaluate every shortcut on the same instances")
        seen.add(key)
        for name, guess in guesses.items():
            wins[name] = wins.get(name, 0) + (truth == guess)
    n = len(cases)
    cap = unit == "whole_outcome" and n >= 10 and max(wins.values()) * 5 > n
    best = max(wins, key=wins.get)
    advice = (f"Check why '{best}' recovers the complete answer. Vary the deciding evidence independently of that cue and repeat on held-out cases."
              if cap else f"Compare '{best}' with the full answer on held-out instances. A decision-level hit measures only that part of the task.")
    return dict(unit=unit, cases=n, wins=wins, cap_at_7=cap, suggestion=advice)
