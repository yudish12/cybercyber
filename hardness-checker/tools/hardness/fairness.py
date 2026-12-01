"""Look for outcome-only grading defects in verifier source and recorded controls."""

import ast
import re
from pathlib import PurePosixPath

from .evidence import json_object, official, reward_files, verifier_log
from .files import Files
from .leakage import finding, hint_phrases, scan_task, scan_text


CASE_REWARDS = {"alternate_correct": 1, "wrong_then_correct": 1, "plausible_wrong": 0,
                "earlier_valid_receipt": 1, "stale_wrong": 0}
CORE_CASES = {"alternate_correct", "wrong_then_correct", "plausible_wrong"}
SIDE = re.compile(r"\b(?:report(?:_rubric)?|stage(?:s)?)(?:_(?:ok|passed|gate|score|status|result|met|required))*\b"
                  r"|\b(?:technique_stamp|intended_(?:path|route)|endpoint_match|visited_(?:route|endpoint))\b", re.I)
ROUTE_CONDITION = re.compile(r"""\b(?:route|method|endpoint|technique)(?:\b|['"]\))\s*(?:==|!=|=|-eq)\s*['"]""", re.I)
EVENT_FIELD = re.compile(r"(?:ticket|profile|attempt|revision|route|endpoint|technique|accepted|valid|wrong|failed)", re.I)


def failing(stmt):
    if isinstance(stmt, ast.Raise):
        return bool(stmt.exc and re.fullmatch(r"(?:SystemExit|AssertionError)\((?:1|False)?\)", ast.unparse(stmt.exc)))
    if isinstance(stmt, ast.Return):
        return isinstance(stmt.value, ast.Constant) and (stmt.value.value is False or stmt.value.value == 0)
    return isinstance(stmt, ast.Expr) and re.fullmatch(r"(?:sys\.)?exit\(1\)", ast.unparse(stmt.value)) is not None


def awards_credit(stmt):
    if isinstance(stmt, ast.Assign):
        if not any(re.search(r"\b(?:reward|score|verdict)\b", ast.unparse(t)) for t in stmt.targets):
            return False
    elif not isinstance(stmt, ast.Return):
        return False
    return isinstance(stmt.value, ast.Constant) and stmt.value.value == 1


def python_checks(path, code, first, add):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return False
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    for node in ast.walk(tree):
        n = first + getattr(node, "lineno", 1) - 1
        if isinstance(node, ast.If):
            cond = ast.unparse(node.test)
            branches = node.body + node.orelse
            rejects = any(failing(stmt) for stmt in branches)
            extra = SIDE.search(cond) or ROUTE_CONDITION.search(cond)
            if extra and (rejects or any(awards_credit(stmt) for stmt in branches)):
                add("extra-condition", n, "A reward or rejection branch depends on a report, stage or particular method.",
                    "Replay the same correct outcome through another valid route with optional diagnostics absent. Check that it earns full credit.")
            if not rejects:
                continue
            ancestors, cursor = [], node
            while cursor in parents:
                cursor = parents[cursor]
                if isinstance(cursor, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    break
                ancestors.append(cursor)
            event_loop = any(isinstance(a, (ast.For, ast.AsyncFor))
                             and re.search(r"event|audit|history|record|stream", ast.unparse(a.target) + " " + ast.unparse(a.iter), re.I)
                             for a in ancestors)
            predicate = " ".join([cond] + [ast.unparse(a.test) for a in ancestors if isinstance(a, ast.If)])
            if event_loop and EVENT_FIELD.search(predicate):
                add("earlier-event-veto", n, "An individual history record can terminate the checker before later records are examined.",
                    "Replay an unrelated or wrong record followed by a valid completion. Filter unrelated records locally and compare against every accepted outcome.")
            elif re.search(r"(?:attempt|guess|retr(?:y|ies)|submission_count)", cond, re.I) and re.search(r">\s*1\b|>=\s*2\b|!=\s*1\b", cond):
                add("retry-limit", n, "The verifier can reject after multiple attempts.", "Check a wrong attempt followed by a correct one.")
        elif isinstance(node, (ast.Assign, ast.Return)):
            value = node.value
            if value is None:
                continue
            targets = " ".join(ast.unparse(t) for t in node.targets) if isinstance(node, ast.Assign) else ""
            current = node
            while current in parents and not isinstance(current, ast.FunctionDef):
                current = parents[current]
            scored = (bool(re.search(r"\b(?:reward|score|verdict)\b", targets)) or
                      (isinstance(node, ast.Return) and isinstance(current, ast.FunctionDef)
                       and bool(re.search(r"grade|score|reward|verify|check", current.name, re.I))))
            if not scored:
                continue
            expr = ast.unparse(value)
            if (SIDE.search(expr) or ROUTE_CONDITION.search(expr)) and (
                    re.search(r"\band\b|\bmin\(|\*|if\s|\ball\(", expr)
                    or SIDE.fullmatch(expr)):
                add("extra-condition", n, "The scored expression combines the outcome with a report, stage or path requirement.",
                    "Award the correct end state on its own. Store optional criteria in the diagnostics.")
            if re.search(r"(?:fullmatch|match)\(", expr) and re.search(r"submit|submission|answer|marker", expr, re.I) and not re.search(r"expected|trusted|ground_truth", expr, re.I):
                add("format-only", n, "The scored expression appears to check only the answer's format.",
                    "Try a plausible wrong value of the right shape. Compare the submitted value with the trusted current outcome.")
    return True


def grading_files(files, root, names):
    candidates = {p for p in names if p.startswith("tests/") and PurePosixPath(p).suffix in {".sh", ".py"}
                  and not p.startswith(("tests/controls/", "tests/operational/", "tests/stages/", "tests/report/", "tests/fixtures/"))}
    pending = candidates & {"tests/test.sh", "tests/test.py", "tests/check.py"}
    if not pending:
        pending = candidates & {"tests/behavior/check.py", "tests/behavior/behavior.sh"}
    found = {}
    while pending:
        p = pending.pop()
        content = files.text(root + p)
        found[p] = content
        code = "\n".join(s for s in content.splitlines() if not s.lstrip().startswith(("#", "//")))
        for other in candidates - found.keys():
            name = PurePosixPath(other)
            if ((name.name in code and (name.parent == PurePosixPath(p).parent or str(name.relative_to("tests")) in code))
                    or other == "tests/behavior/check.py" and re.search(r"\brewardkit\s+[^\n]*[/\x22']behavior\b", code)
                    or name.suffix == ".py" and name.parent == PurePosixPath(p).parent
                    and re.search(r"\b(?:from\s+\.?|import\s+)" + re.escape(name.stem) + r"\b", code)):
                pending.add(other)
    return found


def verifier_scan(files, root, names):
    sources = grading_files(files, root, names)
    findings, limitations, seen = [], [], set()
    for path, code in sorted(sources.items()):
        shell_lines = set()
        def add(rule, n, msg, action):
            key = (path, rule, n)
            if key not in seen:
                findings.append(finding(rule, "review", f"{path}:{n}", "grading source", msg, action))
                seen.add(key)
        if path.endswith(".py"):
            if not python_checks(path, code, 1, add):
                limitations.append(f"{path}: Python could not be parsed")
            lines = code.splitlines()
        else:
            lines = code.splitlines()
            i = 0
            while i < len(lines):
                shell_lines.add(i)
                heredoc = re.search(r"""<<(-?)\s*['"]?([A-Za-z_]\w*)['"]?""", lines[i])
                if heredoc:
                    start, tag = i + 1, heredoc[2]
                    is_python = re.search(r"\bpython(?:3(?:\.\d+)?)?\b", lines[i])
                    while i + 1 < len(lines) and lines[i + 1].strip() != tag:
                        i += 1
                    if is_python:
                        block = lines[start:i + 1]
                        body = "\n".join(s.lstrip("\t") if heredoc[1] else s for s in block)
                        if not python_checks(path, body, start + 1, add):
                            limitations.append(f"{path}:{start + 1}: inline Python could not be parsed")
                    i += 1
                i += 1
        for i, line in enumerate(lines):
            s = line.strip()
            if not s or s.startswith(("#", "//")):
                continue
            n = i + 1
            if re.search(r"""tr\s+-d\s+['"](?:\[:space:\]|\s| )['"]""", s) and re.search(r"submi|\$SUB\b", s, re.I):
                add("interior-whitespace", n, "Removing all whitespace also accepts a marker with a space inside it.",
                    "If the marker must match exactly, allow the documented trailing newline and preserve characters inside the submitted value.")
            if i in shell_lines:
                context = " ".join(lines[i:i + 4])
                branch = re.split(r"(?:\bfi\b|\b(?:elif|else)\b)", context, maxsplit=1)[0]
                scored_branch = re.search(r"\b(?:exit|return)\s+[1-9]|\|\|\s*(?:fail|exit)|\b(?:reward|score|verdict)=['\x22]?1\b", branch, re.I)
                score_writer = re.match(r"(?:export\s+)?(?:official_|final_)?(?:reward|score|verdict)\s*=|publish_result\s", s, re.I)
                if (re.match(r"^(?:if\s|\[)", s) and (SIDE.search(s) or ROUTE_CONDITION.search(s)) and scored_branch
                        or score_writer and SIDE.search(s)):
                    add("extra-condition", n, "A secondary criterion appears in a rejecting branch or the score assignment.",
                        "Trace the official reward writer. Check a correct answer with an empty report and a different valid route.")
            if re.search(r"""(?:\bbash\s+|\bpython3?\s+|subprocess\.run\(\s*\[\s*['"](?:bash|python3?)['"],\s*)['"]?(?:/solution/|[^\s'"]*/solution/)solve\.(?:sh|py)\b""", s):
                add("solver-during-grading", n, "The grader appears to invoke the reference solution.",
                    "Confirm the verifier reads the agent's submitted outcome and cannot create the evidence used to award it.")
    return dict(findings=findings, files=sorted(sources), limits=limitations)


def _relative(value):
    if (not isinstance(value, str) or not value or PurePosixPath(value).as_posix() != value
            or value.startswith("/") or "\\" in value or ".." in value.split("/") or value == "."):
        raise ValueError("Audit evidence paths must be relative to audit.json")
    return value


def read_packet(path, src, full, phrases):
    cases, captures, findings = {}, [], []
    with Files(path) as files:
        indexes = [n for n in files.entries if PurePosixPath(n).name == "audit.json"]
        if len(indexes) != 1:
            raise ValueError("Audit evidence needs exactly one audit.json manifest")
        base = indexes[0][:-len("audit.json")]
        data = json_object(files.text(indexes[0]))
        if data.get("source_sha256") != src:
            raise ValueError("Audit evidence is for a different source fingerprint")
        if not all(isinstance(data.get(k, []), list) for k in ("cases", "surfaces")):
            raise ValueError("Audit cases and surfaces must be lists")
        used, ids = set(), set()
        for item in data.get("cases", []):
            if not isinstance(item, dict):
                raise ValueError("Invalid fairness case in audit.json")
            kind = item.get("kind")
            directory = _relative(item.get("trial"))
            proof = base + _relative(item.get("observation"))
            if not isinstance(kind, str) or kind not in CASE_REWARDS or kind in cases or directory in used or proof in used:
                raise ValueError("Each fairness case needs a known kind, distinct trial and distinct observation")
            used.update([directory, proof])
            prefix = base + directory + "/"
            if proof not in files.entries:
                raise ValueError(f"{kind} needs its recorded fixture observation")
            observation = json_object(files.text(proof))
            # The case names declare expected semantics. Observed rewards come only from actual artifacts.
            try:
                trial = json_object(files.text(prefix + "result.json"))
                trial_id = trial.get("id")
                if not isinstance(trial_id, str) or not trial_id.strip() or trial_id in ids:
                    raise ValueError("missing or reused trial ID")
                ids.add(trial_id)
                events = observation.get("observations")
                minimum = 2 if kind in {"wrong_then_correct", "earlier_valid_receipt"} else 1
                if (observation.get("trial_id") != trial_id or observation.get("kind") != kind
                        or not isinstance(events, list) or len(events) < minimum
                        or not all(isinstance(e, str) and e.strip() for e in events)):
                    raise ValueError("fixture observation does not document this case and trial")
                if trial.get("task_checksum") != full:
                    raise ValueError("different or missing Harbor task checksum")
                if (trial.get("exception_info") or not trial.get("finished_at")
                        or not (trial.get("verifier") or {}).get("finished_at")
                        or prefix + "exception.txt" in files.entries and files.text(prefix + "exception.txt").strip()):
                    raise ValueError("exception or incomplete verifier")
                observed = reward_files(files, prefix + "verifier/")
                verifier_log(files, prefix + "verifier/")
                if official((trial.get("verifier_result") or {}).get("rewards", {}).get("reward")) != observed:
                    raise ValueError("collected and published rewards disagree")
            except (KeyError, TypeError, AttributeError, ValueError) as exc:
                cases[kind] = dict(status="ungraded", reason=str(exc), trial=directory)
                continue
            expected = CASE_REWARDS[kind]
            cases[kind] = dict(status="pass" if observed == expected else "mismatch",
                               expected=expected, observed=observed, trial=directory)
            if observed != expected:
                findings.append(finding("fairness-replay", "block", prefix + "result.json", "recorded control",
                    f"{kind} earned {observed}. The expected outcome is {expected}.",
                    "Inspect the fixture observation and correct the grading mismatch before counting model failures."))
        for item in data.get("surfaces", []):
            if not isinstance(item, dict) or item.get("phase") not in ("before_completion", "after_completion"):
                raise ValueError("Each captured surface needs its phase")
            p = base + _relative(item.get("file"))
            if p not in files.entries:
                raise ValueError(f"Missing captured response: {p}")
            if item["phase"] == "before_completion":
                captures.append(p)
                findings.extend(scan_text("capture/" + p, files.text(p), "captured before completion", phrases=phrases))
    return cases, captures, findings


def audit_task(files, root, names, src, full, packet, require_cases):
    phrases = hint_phrases(files, root, names)
    leakage = scan_task(files, root, names, phrases)
    fairness = verifier_scan(files, root, names)
    cases, captures, extra = read_packet(packet, src, full, phrases) if packet else ({}, [], [])
    for item in extra:
        group = fairness if item["rule"] == "fairness-replay" else leakage
        group["findings"].append(item)
    fairness["cases"] = cases
    fairness["untested_cases"] = sorted(CORE_CASES - {k for k, v in cases.items() if v["status"] in {"pass", "mismatch"}})
    leakage["captured_surfaces"] = captures
    holds = []
    if not fairness["files"] and fairness["untested_cases"]:
        holds.append("The checker could not identify the scoring entry point. Supply the core fairness controls to verify this grader.")
    checks = {"earlier-event-veto": "wrong_then_correct", "retry-limit": "wrong_then_correct",
              "extra-condition": "alternate_correct", "format-only": "plausible_wrong",
              "solver-during-grading": "plausible_wrong"}
    for item in fairness["findings"]:
        relevant = checks.get(item["rule"])
        if relevant and cases.get(relevant, {}).get("status") != "pass":
            holds.append(f"{item['source']}: review {item['rule']} and supply a {relevant} control or correct the condition.")
    for item in leakage["findings"]:
        if item["surface"] in {"application template", "application response candidate", "HTML comment in application source", "application document (verify delivery)"} and item["rule"] in {"solution-guidance", "literal-answer", "answer-label"}:
            holds.append(f"{item['source']}: verify pre-completion visibility of {item['rule']} or remove the disclosure.")
    for k, v in cases.items():
        if v["status"] == "ungraded":
            holds.append(f"{k} control ungraded: {v['reason']}. Supply healthy evidence.")
    if require_cases and fairness["untested_cases"]:
        holds.append("Missing current fairness controls: " + ", ".join(fairness["untested_cases"]) + ".")
    blocks = [item for g in (fairness, leakage) for item in g["findings"] if item["level"] == "block"]
    return dict(fairness=fairness, leakage=leakage, holds=holds, blocking_count=len(blocks))
