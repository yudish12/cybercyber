"""Identify simple local COPY and bind sources for the blind agent, without building images."""

import fnmatch
import json
import posixpath
import re
import shlex


def under(path, parent):
    return parent in ("", ".") or path == parent or path.startswith(parent.rstrip("/") + "/")


def ignored(path, patterns):
    parents = path.split("/")
    prefixes = ["/".join(parents[:i]) for i in range(1, len(parents) + 1)]
    result = False
    for pattern in patterns:
        include = pattern.startswith("!")
        pattern = pattern.removeprefix("!").strip("/")
        if any(fnmatch.fnmatchcase(part, pattern) for part in prefixes):
            result = not include
    return result


def agent_inputs(files, root, names):
    names = set(names)
    exposed, limits, config_lines = {}, [], []
    compose_names = sorted(p for p in names if posixpath.basename(p) in
                           {"docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml"})
    builds = {}

    def expose(src, reason, where, restricted=False):
        if src == ".." or src.startswith("../") or src.startswith("/"):
            limits.append(f"{where}: external source requires a deployment check")
            return
        for p in names:
            if under(p, src):
                if p not in exposed or not restricted:
                    exposed[p] = (reason, where, restricted)

    for path in compose_names:
        base = posixpath.dirname(path)
        service = section = child = ""
        service_indent = main_indent = build_indent = -1
        service_builds = {}
        for n, raw in enumerate(files.text(root + path).splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            indent = len(raw) - len(raw.lstrip())
            if indent == 0:
                service = section = child = ""
                service_indent = main_indent = -1
                if s == "services:":
                    service_indent = 0
                elif s.startswith("services:"):
                    limits.append(f"{path}:{n}: inline services require a deployment check")
                continue
            if service_indent < 0:
                continue
            if main_indent < 0 or indent <= main_indent:
                main_indent = indent
                service, _, inline = s.partition(":")
                service = service.strip("'\042")
                if service in ("main", "agent") and inline.strip():
                    limits.append(f"{path}:{n}: inline service definition requires a deployment check")
                section = child = ""
                build_indent = -1
                continue
            if service not in ("main", "agent"):
                continue
            if build_indent < 0 or indent <= build_indent:
                build_indent = indent
                section, _, val = s.partition(":")
                val = val.strip().strip("'\042")
                if section == "build":
                    service_builds[service] = {"context": val or ".", "dockerfile": "Dockerfile"}
                if section == "env_file" or section in ("volumes", "environment") and val:
                    limits.append(f"{path}:{n}: inspect additional environment or mount configuration under the agent UID")
                child = ""
                continue
            where = f"{path}:{n}"
            if section == "environment":
                config_lines.append((path, n, s))
            if section == "build":
                key, _, value = s.partition(":")
                if key in ("context", "dockerfile"):
                    service_builds[service][key] = value.strip().strip("'\042")
                elif key in ("target", "dockerfile_inline"):
                    limits.append(f"{where}: check the selected image stage or inline Dockerfile")
            if section == "volumes":
                spec = s.removeprefix("- ").strip().strip("'\042")
                if s.startswith("- "):
                    child = spec
                if spec.startswith(("./", "../")) and ":" in spec:
                    src, dest, *_ = spec.split(":")
                    expose(posixpath.normpath(posixpath.join(base, src)), "agent bind", where, under(dest, "/root"))
                elif spec.startswith(("/", "$")):
                    limits.append(f"{where}: external or computed mount requires a deployment check")
                elif spec.startswith("source:") and "type: bind" in child:
                    src = spec.partition(":")[2].strip().strip("'\042")
                    if src.startswith(("./", "../")):
                        expose(posixpath.normpath(posixpath.join(base, src)), "agent bind (confirm permissions)", where, True)
        for cfg in service_builds.values():
            context, dockerfile = cfg["context"], cfg["dockerfile"]
            if any(ch in context + dockerfile for ch in ("$", "{", "}", "&", "*")):
                limits.append(f"{path}: computed agent build requires a deployment check")
                continue
            ctx = posixpath.normpath(posixpath.join(base, context))
            builds[posixpath.normpath(posixpath.join(ctx, dockerfile))] = ctx
    if not builds and not compose_names and "environment/Dockerfile" in names:
        builds["environment/Dockerfile"] = "environment"
    for path, ctx in builds.items():
        if path not in names:
            limits.append(f"{path}: agent Dockerfile unavailable")
            continue
        lines = files.text(root + path).splitlines()
        starts = [i for i, line in enumerate(lines) if re.match(r"^\s*FROM\s", line, re.I)]
        start = starts[-1] if starts else 0
        patterns = []
        for ignore in (path + ".dockerignore", posixpath.normpath(posixpath.join(ctx, ".dockerignore"))):
            if ignore in names:
                patterns = [s.strip() for s in files.text(root + ignore).splitlines() if s.strip() and not s.startswith("#")]
                break
        for i, line in enumerate(lines[start:], start + 1):
            if re.match(r"^\s*ENV\s", line, re.I):
                config_lines.append((path, i, line))
            m = re.match(r"^\s*(?:COPY|ADD)\s+(.+)", line, re.I)
            if not m:
                continue
            spec = m[1]
            where = f"{path}:{i}"
            if "--from=" in spec or spec.endswith("\\") or "$" in spec or "--exclude" in spec:
                limits.append(f"{where}: computed, multiline or multistage COPY requires inspection")
                continue
            body = re.sub(r"^(?:--\S+\s+)+", "", spec)
            try:
                parts = json.loads(body) if body.startswith("[") else shlex.split(body, comments=True)
            except ValueError:
                limits.append(f"{where}: unsupported COPY syntax")
                continue
            if not isinstance(parts, list) or len(parts) < 2 or not all(isinstance(x, str) for x in parts):
                continue
            restricted = under(parts[-1], "/root") or "--chmod=" in spec
            for src in parts[:-1]:
                target = posixpath.normpath(posixpath.join(ctx, src.lstrip("/")))
                for p in names:
                    if not under(p, ctx) or ignored(posixpath.relpath(p, ctx), patterns):
                        continue
                    if under(p, target) or fnmatch.fnmatchcase(p, target):
                        if p not in exposed or not restricted:
                            exposed[p] = ("agent image", where, restricted)
    return exposed, config_lines, list(dict.fromkeys(limits))
