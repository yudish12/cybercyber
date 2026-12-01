#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
overlay.py  --  shared AUTHOR-OVERLAY resolution for the chunked QC workers.

Why this exists
---------------
A task bundle never ships the pristine upstream app: the base image or a vendored
tarball supplies that. Every source file physically present under a vendored app dir
was therefore put there BY THE AUTHOR -- it is overlay, i.e. author code, and it is
decision-relevant for VU3 (planted leaks), VU2/VU5 (planted routes, off-path hardening)
and EV2 (credit wiring).

Treating those files as "pristine vendored tree" is backwards, and it is how a planted
leak inside a modified upstream page escapes both the finder (scope "vendored" can never
be a FAIL-candidate) and partition.py (SCAN-ONLY, so the reader never opens it).

Resolution (bias to flag, never silently drop):
  1. a file a Dockerfile/compose in that app dir COPY/ADDs into the image -- exact path,
     or any ancestor directory it copies, or a whole-context copy (``COPY . /dst``);
  2. otherwise, a shipped source file in an app dir that ships only a HAND-PICKED set
     (<= _BULK_TREE source files) -- the author chose each one;
  3. a dir that really does ship a bulk upstream tree and does not name the file in a
     COPY is left to the scan-only path, so a full vendored tree never explodes the
     FAIL-candidate list.

Usage:  python3 -I overlay.py <task_dir>
"""
import os, re, sys, io, json

SRC_EXT = {".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb", ".java", ".sh",
           ".pl", ".c", ".cpp", ".sql", ".inc", ".phtml", ".tpl", ".twig", ".erb"}
# path segments that mark a STANDALONE author service (not a vendored app at all)
AUTHOR_SEGS = {"gateway", "custom", "operator", "operator-init", "canary-init",
               "docker-init.d", "ledger-service", "agent"}
_BULK_TREE = 60          # more shipped source files than this = a real upstream tree
_SKIP_DIR = {"vendor", "node_modules", "vendor-wheels", "service-wheels", "wheels",
             ".git", "__pycache__"}
_BUILDFILE_RE = re.compile(r"(?i)^(dockerfile.*|docker-compose\.ya?ml)$")
_COPY_RE = re.compile(r"(?im)^\s*(?:COPY|ADD)\s+(?:--[\w=.-]+\s+)*(.+?)\s*$")


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def is_author_seg(rel):
    """True when a path segment marks a standalone author service."""
    segs = rel.replace("\\", "/").split("/")
    return any(s in AUTHOR_SEGS or s.endswith("-init") or s.endswith("-service")
               for s in segs)


def app_dirs(task_dir):
    """Top-level dirs under environment/ that hold a vendored app (not author services)."""
    env = os.path.join(task_dir, "environment")
    out = []
    for name in sorted(os.listdir(env)) if os.path.isdir(env) else []:
        full = os.path.join(env, name)
        if not os.path.isdir(full) or name in _SKIP_DIR:
            continue
        if name in AUTHOR_SEGS or name.endswith("-init") or name.endswith("-service"):
            continue
        out.append(name)
    return out


def _copied_specs(app_full):
    """Sources named by COPY/ADD in the build files sitting in this app dir."""
    specs = []
    for fn in os.listdir(app_full) if os.path.isdir(app_full) else []:
        if not _BUILDFILE_RE.match(fn):
            continue
        for m in _COPY_RE.finditer(_read(os.path.join(app_full, fn))):
            parts = m.group(1).split()
            if len(parts) < 2:            # COPY needs at least src + dst
                continue
            if parts[0].startswith("["):  # JSON form: ["src", "dst"]
                parts = [p.strip('[],"') for p in parts]
            for src in parts[:-1]:        # every src, dst dropped
                src = src.strip('"\'').lstrip("./")
                if src and not src.startswith("--"):
                    specs.append(src or ".")
    return specs


def _spec_matches(spec, rel_in_app):
    if spec in (".", "*", "./"):
        return True
    spec = spec.rstrip("/")
    if spec == rel_in_app:
        return True
    if rel_in_app.startswith(spec + "/"):     # a copied directory
        return True
    if "*" in spec or "?" in spec:            # a copied glob
        import fnmatch
        return fnmatch.fnmatch(rel_in_app, spec) or fnmatch.fnmatch(
            os.path.basename(rel_in_app), spec)
    return False


def overlay_files(task_dir):
    """{relpath_from_task_dir: reason} for every author-overlay file in a vendored app."""
    out = {}
    env = os.path.join(task_dir, "environment")
    for app in app_dirs(task_dir):
        app_full = os.path.join(env, app)
        specs = _copied_specs(app_full)
        # A COPY of a whole DIRECTORY can be a vendored third-party library (one `COPY
        # local_modules/go-git-vendored` pulls in hundreds of upstream files). Copying it does
        # not make it author-written: a spec whose directory holds more than _BULK_TREE source
        # files is a bulk tree, and only the files named by some OTHER spec stay overlay.
        bulk_specs = set()
        for s in specs:
            sdir = os.path.join(app_full, s.rstrip("/"))
            if not os.path.isdir(sdir):
                continue
            n = sum(1 for dp, dirs, fns in os.walk(sdir)
                    for fn in fns
                    if os.path.splitext(fn)[1].lower() in SRC_EXT
                    and not any(x in _SKIP_DIR for x in dp.split(os.sep)))
            if n > _BULK_TREE:
                bulk_specs.add(s)
        shipped = []
        for dp, dirs, fns in os.walk(app_full):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIR]
            for fn in fns:
                if os.path.splitext(fn)[1].lower() not in SRC_EXT:
                    continue
                full = os.path.join(dp, fn)
                shipped.append((os.path.relpath(full, app_full).replace("\\", "/"),
                                os.path.relpath(full, task_dir).replace("\\", "/")))
        hand_picked = len(shipped) <= _BULK_TREE
        for rel_in_app, rel in shipped:
            matched = [s for s in specs if _spec_matches(s, rel_in_app)]
            spec = next((s for s in matched if s not in bulk_specs), None)
            if spec is None and matched:
                continue        # only a bulk-directory COPY claims it -> vendored, not overlay
            if spec is not None:
                out[rel] = "COPY/ADD %s -> shipped into the image by the author" % spec
            elif hand_picked:
                out[rel] = ("hand-picked into the vendored tree (%d shipped source file(s), "
                            "upstream comes from the base image)" % len(shipped))
    return out


def main(argv):
    if len(argv) < 2:
        print(__doc__.strip())
        return 2
    task = argv[1]
    ov = overlay_files(task)
    if "--json" in argv:
        print(json.dumps(ov, indent=2, sort_keys=True))
        return 0
    print("AUTHOR OVERLAY IN VENDORED APPS — %s" % task)
    print("  vendored app dirs: %s" % (app_dirs(task) or "none"))
    print("  overlay files: %d" % len(ov))
    for rel in sorted(ov):
        print("  overlay  %s  — %s" % (rel, ov[rel]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
