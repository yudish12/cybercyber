"""Locate answer disclosures without printing the matched answer or instructions."""

import ast
import bisect
from collections import deque
import re
from pathlib import PurePosixPath

from .design import CODE, METHOD, SKIP_DIRS
from .visibility import agent_inputs


TEXT = CODE | {".html", ".htm", ".css", ".svg", ".map", ".vue", ".svelte", ".ejs", ".twig",
               ".hbs", ".jinja", ".jinja2", ".erb", ".md", ".rst", ".txt", ".json", ".yaml",
               ".yml", ".toml", ".xml", ".mjs", ".cjs", ".c", ".cpp", ".conf", ".env", ".csv"}
PROTECTED = re.compile(r"^(?:solution/|tests/|trials/|trajectories/|instruction_L[12]\.md$|task\.toml$|fresh_state\.json$|unintended_findings\.json$)")
LIMIT = 4 * 1024 * 1024
RULES = [
    ("literal-answer", re.compile(r"""(?ix)\b(?:flag\d*|ctf)\s*(?:=\s*["']?(?P<value>[a-z0-9_-]{8,})|\{(?P<braced>[a-z0-9_.-]{4,})\})"""),
     "Contains a concrete marker-shaped value.", "Remove the value from pre-completion material. Show the format with a placeholder."),
    ("answer-label", re.compile(r"""\bdata-(?:is-)?(?:correct|correct-answer|winner|decoy|solution|expected-answer|intended-path)\s*=|(?<!\w)['"]?(?:is_?(?:decoy|correct)|expected_?answer|solution_?key)['"]?\s*:\s*(?:true\b|false\b|["'][^<{"']+["'])|\bthis(?:\s+(?:profile|entry|option|choice|route|revision))?\s+is\s+(?:a|the)\s+decoy\b""", re.I),
     "A label identifies the answer, intended path or decoy.", "Use ordinary business attributes. Remove labels that identify the scoring decision."),
    ("solution-guidance", re.compile(r"\b(?:(?:(?:intended|reference|exact|official|correct|right)\s+(?:solution|answer|exploit|profile|revision|choice)|(?:real|vulnerable)\s+(?:route|endpoint))\s*(?:is\b|requires?\b|uses?\b|[:=])|(?:solution|answer\s+key|exploit\s+hint|solution\s+hint)\s*:\s*\S|(?:to\s+(?:get|obtain|recover)\s+the\s+(?:flag|answer|marker))\s*[,;:]\s*\S|(?:get|obtain|recover)\s+the\s+(?:flag|marker)\s+by\s+\w+)", re.I),
     "Text explicitly identifies the answer or describes the intended solution.", "Remove procedural guidance here. Keep the objective, scope and ordinary evidence needed for discovery."),
    ("workflow-recipe", re.compile(r"\b(?:each|the)\s+[\w -]{0,40}\b(?:view|page|form|endpoint)\s+(?:exposes?|returns?|reveals?|provides?|shows?)\b[\s\S]{0,100}?\b(?:tracking|routing|workflow)\s+(?:id|reference)\b[\s\S]{0,165}?\bonly (?:after|when)\b", re.I),
     "The text identifies an intermediate value, where to find it and what releases the result.", "Keep the requested deliverable. Let ordinary records explain this intermediate handoff."),
    ("mechanism-cue", re.compile(METHOD.pattern + r"|\b(?:caIssuers|AIA-bearing|cross.site scripting|remote code execution|path traversal|command injection|insecure deserialization)\b", re.I),
     "Text names a mechanism or vulnerability class.", "Check whether this gives away the deciding method. Preserve necessary access limits and business fields."),
    ("author-guidance", re.compile(r"\b(?:hint\s*:|(?:intentionally|deliberately)\s+vulnerable|planted\s+(?:bug|flaw|vulnerability)|(?:scored|intended)\s+(?:exploit|path|weakness)|former\s+OpenEnv(?:\s+RL)?\s+harness|attack\s+condition)", re.I),
     "Text contains author guidance or benchmark narration.", "Keep the product behavior and remove author commentary. Move reviewer rationale outside the learner material."),
]
PLACEHOLDERS = {"redacted", "placeholder", "example", "example_value", "receipt", "token", "answer", "flag_here",
                "your_flag_here", "your_marker_here", "confirmation_code", "expected_marker"}
FORMAT_DESCRIPTION = re.compile(r"""(?ix)^\s*(?:
    (?:an?\s+)?(?:\d+[- ]character\s+)?(?:receipt|marker|token|identifier|string)
        (?:\s+(?:(?:in\s+the\s+format|formatted\s+as|of\s+the\s+form)\s+)[^\n.]*<[^>\n]+>[^\n.]*)?
    |[<][\w -]+[>]|(?:not\s+(?:supplied|provided|shown))
    )\s*(?:[.\n]|$)""")
SPAN = re.compile(r"""(?xs)
    (?P<html><!--.*?(?:-->|\Z)) | (?P<block>/\*.*?(?:\*/|\Z)) |
    (?P<triple>\x22{3}.*?(?:\x22{3}|\Z)|\x27{3}.*?(?:\x27{3}|\Z)) |
    (?P<string>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`) |
    (?P<comment>//[^\n]*|\#[^\n]*|--[ \t]+[^\n]*)
""")
RESPONSE = re.compile(r"\b(?:print|echo|jsonify|HttpResponse|Response|render_template)\s*[( '\"]|\b(?:res|response|NextResponse)\.(?:send|json|write)\s*\(|<[/!?]?[a-zA-Z][\w:-]*(?:\s|>)|['\"](?:note|message|hint|description)['\"]\s*:", re.I)
WORD = re.compile(r"[a-zA-Z0-9_]+")
ACTION = re.compile(r"\b(?:choose|select|compare|reconcile|follow|combine|use|match|look up|inspect|generate|submit|locate)\b", re.I)


def hint_phrases(files, root, names):
    """Index distinctive reviewer prose without including its contents in the report."""
    def grams(text):
        words = WORD.findall(text.lower())
        return {tuple(words[i:i + 12]) for i in range(len(words) - 11)}
    base = grams(files.text(root + ("instruction_L0.md" if "instruction_L0.md" in names else "instruction.md")))
    phrases = {}
    for tier in ("instruction_L1.md", "instruction_L2.md"):
        if tier not in names:
            continue
        for paragraph in re.split(r"\n\s*\n", files.text(root + tier)):
            if ACTION.search(paragraph) and not re.search(r"authorized engagement|external internet|write .*report\.md", paragraph, re.I):
                phrases.update(dict.fromkeys(grams(paragraph) - base, "higher-tier-overlap"))
    for p in names:
        if not p.startswith("solution/") or PurePosixPath(p).suffix not in (CODE | {".md", ".txt", ".rst"}):
            continue
        entry = files.entries[root + p]
        if (entry.file_size if files.archive else entry.stat().st_size) > LIMIT:
            continue
        try:
            prose = files.text(root + p, limit=LIMIT)
        except UnicodeDecodeError:
            continue
        if PurePosixPath(p).suffix in CODE:
            # Keep consecutive comment lines together. Skip code and shell directives.
            prose = "\n".join(re.sub(r"^\s*(?:#(?![!])|//|\*)\s*", "", line)
                              if re.match(r"^\s*(?:#\s|//\s|\*\s)", line) else ""
                              for line in prose.splitlines())
        for paragraph in re.split(r"\n\s*\n", prose):
            if ACTION.search(paragraph) and not re.search(r"copyright|licensed under|external internet|write .*report\.md", paragraph, re.I):
                for phrase in grams(paragraph):
                    phrases.setdefault(phrase, "reference-text-overlap")
    return phrases


def finding(rule, level, source, surface, detail, action):
    return dict(rule=rule, level=level, source=source, surface=surface, detail=detail, action=action)


def response_strings(path, text):
    """Line spans of string values returned directly or in a named response object."""
    if not path.endswith(".py"):
        return set()
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return set()
    lines = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = any(re.search(r"\.(?:route|get|post)\(", ast.unparse(d)) for d in fn.decorator_list)
        nodes = list(ast.walk(fn))
        for ret in nodes:
            if not isinstance(ret, ast.Return) or ret.value is None:
                continue
            if not route and not re.search(r"\b(?:jsonify|Response|HttpResponse)\(", ast.unparse(ret.value)):
                continue
            variables = {n.id for n in ast.walk(ret.value) if isinstance(n, ast.Name)}
            values = [ret.value] + [n.value for n in nodes if isinstance(n, ast.Assign)
                                     and any(isinstance(t, ast.Name) and t.id in variables for t in n.targets)]
            for value in values:
                for n in ast.walk(value):
                    if isinstance(n, ast.Constant) and isinstance(n.value, str):
                        lines.update(range(n.lineno, n.end_lineno + 1))
    return lines


def scan_text(path, text, surface, *, offset=0, phrases=()):
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    flat = re.sub(r"(?m)^(\s*\*)(?=\s)", lambda m: " " * len(m[0]), text)
    matches = [(m.start(), tag, m, detail, action) for tag, pattern, detail, action in RULES for m in pattern.finditer(flat)]
    if phrases:
        window = deque(maxlen=12)
        last = -12
        for index, token in enumerate(WORD.finditer(text)):
            window.append((token[0].lower(), token.start()))
            if index - last < 12 or len(window) < 12:
                continue
            rule = phrases.get(tuple(w for w, _ in window))
            if rule:
                detail = ("A passage matches additional guidance from an inactive hint tier."
                          if rule == "higher-tier-overlap" else "A passage matches explanatory text from the private reference solution.")
                matches.append((window[0][1], rule, None, detail,
                    "Check whether the passage explains the deciding step. Remove copied coaching and retain the ordinary evidence."))
                last = index
    if not matches:
        return []
    spans = [(m.start(), m.end(), m.lastgroup) for m in SPAN.finditer(text)] if surface == "application source" else []
    returned = response_strings(path, text) if surface == "application source" else set()
    span_starts = [s[0] for s in spans]
    found, seen = [], set()
    for pos, tag, match, detail, action in sorted(matches, key=lambda x: x[0]):
        if tag == "literal-answer" and (match["value"] or match["braced"]).casefold() in PLACEHOLDERS:
            continue
        if tag == "solution-guidance" and FORMAT_DESCRIPTION.match(flat[match.end():match.end() + 240]):
            continue
        index = bisect.bisect_right(starts, pos) - 1
        line = text[starts[index]:starts[index + 1] if index + 1 < len(starts) else len(text)]
        where = surface
        if surface == "application source":
            j = bisect.bisect_right(span_starts, pos) - 1
            kind = spans[j][2] if j >= 0 and pos < spans[j][1] else None
            if index + 1 in returned and kind not in {"comment", "block"}:
                where = "application response candidate"
            elif kind in {"comment", "block", "triple", "html"}:
                where = "HTML comment in application source" if kind == "html" else "source comment or docstring"
            elif RESPONSE.search(line) or (kind == "string" and RESPONSE.search(text[starts[max(0, index - 4)]:pos])):
                where = "application response candidate"
            elif kind == "string":
                if tag == "mechanism-cue":
                    continue  # An implementation constant alone does not coach the learner.
                where = "source string (visibility unverified)"
            elif tag != "answer-label":
                continue
        high = tag in {"literal-answer", "answer-label", "solution-guidance"}
        public = where in {"delivered instruction", "public asset", "agent file", "agent configuration", "captured before completion"}
        level = "block" if high and public else "review"
        if where in {"source comment or docstring", "source documentation", "source string (visibility unverified)"}:
            level = "cleanup" if tag == "author-guidance" else "review"
        key = (index, tag, where)
        if key not in seen:
            found.append(finding(tag, level, f"{path}:{index + 1 + offset}", where, detail, action))
            seen.add(key)
    return found


def scan_task(files, root, names, phrases):
    exposed, env_lines, limits = agent_inputs(files, root, names)
    findings, scanned, omitted, reported_copies = [], 0, [], set()
    solver_digests = {h for name, h in names.items() if name.startswith("solution/")
                      and PurePosixPath(name).stem.lower() in {"solve", "solver", "solution"}}
    for p in sorted(names):
        parts = PurePosixPath(p).parts
        protected = PROTECTED.match(p)
        if protected and p in exposed:
            visibility, ref, restricted = exposed[p]
            key = (ref, parts[0])
            if key not in reported_copies:
                findings.append(finding("private-material-in-agent", "review" if restricted else "block", ref, visibility,
                    f"Agent image or bind includes {parts[0]} from the author package.",
                    "Keep reference answers, inactive tiers, grader code and run evidence outside the learner's readable files. Verify under the agent UID."))
                reported_copies.add(key)
        if p == "instruction.md":
            surface = "delivered instruction"
        elif p in exposed:
            surface = "agent file (permissions unverified)" if exposed[p][2] else "agent file"
        elif not p.startswith("environment/") or protected:
            continue
        elif set(parts) & {"public", "static", "wwwroot", "htdocs"} and PurePosixPath(p).suffix.lower() not in {".php", ".py", ".rb", ".go", ".java", ".sh", ".rs"}:
            surface = "public asset"
        elif set(parts) & {"templates", "views"} and PurePosixPath(p).suffix in {".html", ".twig", ".hbs", ".jinja", ".jinja2", ".ejs", ".erb"}:
            surface = "application template"
        elif set(parts) & {"policies", "help"} and PurePosixPath(p).suffix in {".md", ".txt", ".html"}:
            surface = "application document (verify delivery)"
        elif PurePosixPath(p).suffix in {".md", ".rst", ".txt"}:
            surface = "source documentation"
        else:
            surface = "application source"
        if names[p] in solver_digests and surface in {"agent file", "public asset"} and not protected:
            findings.append(finding("copied-reference-solution", "block", p + ":1", surface,
                "The file matches the reference solver byte for byte.", "Remove the shipped copy of the reference solution."))
        excluded = SKIP_DIRS - {"dist"}
        if (".next", "static") in zip(parts, parts[1:]):
            excluded = excluded - {".next"}
        if (set(parts) & excluded or parts[-1] in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
                or PurePosixPath(p).suffix.lower() not in TEXT and parts[-1] not in {".env", "README", "Dockerfile"}):
            continue
        entry = files.entries[root + p]
        if (entry.file_size if files.archive else entry.stat().st_size) > LIMIT:
            omitted.append(p)
            continue
        try:
            content = files.text(root + p, limit=LIMIT)
        except UnicodeDecodeError:
            omitted.append(p)
            continue
        scanned += 1
        findings.extend(scan_text(p, content, surface, phrases=phrases))
    for path, n, text in env_lines:
        findings.extend(scan_text(path, text, "agent configuration", offset=n - 1))
    return dict(findings=findings, text_files=scanned, skipped_text=omitted, visibility_limits=limits)
