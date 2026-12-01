#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
env_finder.py  --  static FINDER for the ENVIRONMENT group (EN1, EN2).

  EN1 Scale & Authenticity   [Fail - Insufficient Scale / Authenticity]:
      thin/single-file app, no structural depth, empty/unseeded data, no identity model.
      Static signals: author source file count + seed/init presence.
  EN2 Isolation & Segmentation [Fail - ...]:
      a service (esp. main/agent) on a NON-internal network has internet; agent egress open;
      host escape. Mostly runtime -> the finder surfaces the network topology as SIGNALS and
      the boot/trial checks as LIVE items; the reader + a boot decide.

Usage:  python3 -I env_finder.py <task_dir> [--json OUT]
"""
import os, re, sys, json, io
HERE = os.path.dirname(os.path.abspath(__file__))

_AUTHOR_SEGS = {"gateway", "custom", "operator", "operator-init", "agent", "ledger-service"}
_SRC_EXT = (".py", ".php", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb")


def _read(p):
    try:
        with io.open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except Exception:
        return ""


def _is_author(rel):
    segs = rel.split("/")
    return any(s in _AUTHOR_SEGS or s.endswith("-init") or s.endswith("-service") for s in segs)


# Third-party dependency trees. These ship inside a bundle but are nobody's structural
# depth, so they must not count toward EN1 scale -- and everything else must.
# language / OS bases. A FROM that is NOT one of these is an upstream application image,
# and that image carries the app's structural depth.
_LANG_BASES = {"python", "node", "golang", "go", "rust", "ruby", "openjdk", "eclipse-temurin",
               "php", "alpine", "debian", "ubuntu", "busybox", "scratch", "nginx", "httpd",
               "mariadb", "mysql", "postgres", "redis", "memcached"}
_DEP_DIRS = {"node_modules", "vendor", "vendored", "third_party", "site-packages",
             "vendor-wheels", "service-wheels", "wheels", "local_modules", ".next",
             "dist", "build", "__pycache__", ".git", "bower_components", "target"}


def _shipped_source(task_dir):
    """Every source file the bundle actually ships, minus third-party dependency trees.

    EN1 asks whether the environment has structural depth. Counting only files under
    gateway/, custom/ and *-init answers a different question: a bundle whose app is a
    whole Next.js tree under its own service directory scored "1 author source file"
    while shipping 99. The pristine upstream never ships, so what IS here is the surface.
    """
    env = os.path.join(task_dir, "environment")
    files = []
    for dp, dirs, fns in os.walk(env):
        dirs[:] = [d for d in dirs if d not in _DEP_DIRS]
        for fn in fns:
            if fn.endswith(_SRC_EXT):
                files.append(os.path.relpath(os.path.join(dp, fn), task_dir))
    return files



# A domain the instructions ADVERTISE but the seed never populates is a scale defect even when
# some seeding exists. env_finder used to pass any bundle with a single INSERT; a Dolibarr ERP
# that advertises "accounting, sales, HR, inventory" but seeds only llx_user looks full in the
# prose and is empty in every module. Map advertised nouns to the tables/records a seed would
# create, and flag a domain claimed in L0 with no matching write.
_DOMAIN_TERMS = {
    "accounting": ("account", "facture", "invoice", "ledger", "journal", "comptab", "payment"),
    "sales": ("sale", "commande", "order", "propal", "proposal", "customer", "client", "deal"),
    "crm": ("contact", "prospect", "lead", "societe", "third", "tiers", "customer"),
    "hr": ("employe", "employee", "staff", "salar", "leave", "expense", "payroll", "hrm"),
    "inventory": ("stock", "product", "produit", "warehouse", "entrepot", "item", "sku", "movement"),
    "projects": ("project", "projet", "task", "milestone", "gantt"),
    "invoicing": ("facture", "invoice", "bill"),
    "tickets": ("ticket", "issue"),
    "documents": ("document", "ecm", "attachment"),
}

_WRITE_LINE = re.compile(
    r"(?i)\bINSERT\s+INTO|\bCREATE\s+TABLE|\bUPDATE\s+|\.add\(|\.create\(|\.insert\(|VALUES\s*\(|POST\b")
_SEED_FILE = re.compile(
    r"seed|fixture|docker-init|init\.d|demo.?data|data-pack")
_SEED_CODE = re.compile(
    r"(provision|setup|bootstrap|entrypoint|boot|install)[\w.-]*\.(py|sh|js|ts|rb|go|php)$")


def _advertised_domains(task_dir):
    """Domains the shipped instruction tier claims the app offers."""
    txt = ""
    for fn in ("instruction.md", "instruction_L0.md"):
        txt += " " + (_read(os.path.join(task_dir, fn)) or "")
    low = txt.lower()
    return [dom for dom in _DOMAIN_TERMS if re.search(r"\b" + re.escape(dom) + r"\b", low)]


def _seed_blob(task_dir):
    """The text of every line a seed step WRITES (INSERT/UPDATE/ORM-add), lowercased. Only the
    boot/seed/provision writers -- never the app source, so an app that merely mentions 'invoice'
    in a route name is not mistaken for a seeded invoice."""
    env = os.path.join(task_dir, "environment")
    blob = []
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), task_dir).lower()
            base = os.path.basename(rel)
            if _SEED_FILE.search(rel) or rel.endswith(".sql") or _SEED_CODE.search(base):
                for ln in (_read(os.path.join(dp, fn)) or "").splitlines():
                    if _WRITE_LINE.search(ln):
                        blob.append(ln.strip().lower())
    return " ".join(blob)


def _scale_coverage(task_dir):
    """Advertised domains with no matching write in any seed file."""
    adv = _advertised_domains(task_dir)
    if not adv:
        return {"advertised": [], "unseeded_domains": [], "candidates": []}
    blob = _seed_blob(task_dir)
    unseeded = [dom for dom in adv if not any(t in blob for t in _DOMAIN_TERMS[dom])]
    cands = []
    if unseeded and blob:
        cands.append({"why": "instruction tier advertises %s, but no seed file writes any "
                             "matching table/record (searched every INSERT/UPDATE/ORM-add in the "
                             "provisioning files). An ERP that reads full in the prose and is empty "
                             "in those modules is a scale defect even though other data is seeded."
                             % ", ".join(unseeded),
                      "unseeded_domains": unseeded})
    return {"advertised": adv, "unseeded_domains": unseeded, "candidates": cands}


def _en1(task_dir):
    env = os.path.join(task_dir, "environment")
    seed = []
    for dp, _d, fns in os.walk(env):
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), task_dir)
            if re.search(r"seed|fixture|docker-init|init\.d|\.sql$|demo.?data|data-pack", (rel).lower()):
                seed.append(rel)
            # Seeding is just as often DONE IN CODE as named in a filename: provision.py,
            # setup.py, an entrypoint that creates users, folders and rows at boot. Matching
            # filenames alone reported "environment may be unseeded" on bundles that seed
            # a whole dataset every boot.
            elif re.search(r"(provision|setup|bootstrap|entrypoint|boot|install|run|start)"
                           r"[\w.-]*\.(py|sh|js|ts|rb|go)$", os.path.basename(rel).lower()):
                body = _read(os.path.join(dp, fn))
                if re.search(r"(?i)INSERT\s+INTO|CREATE\s+TABLE|\bseed\w*\s*\(|def\s+provision|"
                             r"add_(annotation|user|row|record)|create_(folder|user|dashboard|repo|account)|"
                             r"POST[\"'\s]+/api/|\bfaker\b", body):
                    seed.append(rel + "  (seeds in code)")
    shipped = _shipped_source(task_dir)
    author_files = len(shipped)
    # The app's depth does not have to ship as source. It arrives either in an upstream
    # APPLICATION image (grafana/grafana, dolibarr/dolibarr, gitea) or as a vendored
    # application ARCHIVE the build unpacks. Counting shipped files alone called a bundle
    # carrying a 40 MB application tarball a "thin app".
    app_image, app_archive = None, None
    for dp, dirs, fns in os.walk(env):
        dirs[:] = [d for d in dirs if d not in _DEP_DIRS]
        for fn in fns:
            p = os.path.join(dp, fn)
            if fn.startswith("Dockerfile"):
                for m in re.finditer(r"(?mi)^\s*FROM\s+([^\s@:]+)", _read(p)):
                    ref = m.group(1).strip().lower()
                    base = ref.split("/")[-1]
                    if base not in _LANG_BASES and app_image is None:
                        app_image = ref
            elif fn.lower().endswith((".tgz", ".tar.gz", ".tar", ".zip")):
                try:
                    if os.path.getsize(p) > 1_000_000 and app_archive is None:
                        app_archive = os.path.relpath(p, task_dir)
                except OSError:
                    pass
    service_dirs = sorted({r.split("/")[1] for r in shipped if r.startswith("environment/")
                           and len(r.split("/")) > 2})
    cands = []
    if author_files < 3 and not app_image and not app_archive:
        cands.append({"why": f"thin app: only {author_files} shipped source file(s) across "
                             f"{len(service_dirs)} service dir(s), and no upstream application "
                             f"image or vendored application archive supplies one — no structural depth"})
    if not seed:
        cands.append({"why": "no seed/fixture/init data found — environment may be unseeded"})
    cov = _scale_coverage(task_dir)
    cands += cov["candidates"]
    return {"label": "[Fail - Insufficient Scale / Authenticity]", "candidates": cands,
            "advertised_domains": cov["advertised"], "unseeded_domains": cov["unseeded_domains"],
            "author_source_files": author_files, "service_dirs": service_dirs,
            "app_from_image": app_image, "app_from_archive": app_archive,
            "shipped_source_sample": shipped[:12], "seed_files": seed[:10],
            "files_to_read": ["environment/docker-compose.yaml"] + seed[:5],
            "note": "reader confirms real structural depth, seeded data, and an identity model (not just the exploit path)."}


def _compose_networks(text):
    """Return (networks{name:internal_bool}, services{name:[nets]})."""
    nets, svcs = {}, {}
    # top-level networks block
    mnet = re.search(r"(?ms)^networks:\s*\n(.*?)(?=^\S|\Z)", text)
    if mnet:
        for blk in re.finditer(r"(?m)^\s{2}(\w[\w-]*):", mnet.group(1)):
            name = blk.group(1)
            tail = mnet.group(1)[blk.end():blk.end() + 120]
            # a network is internal ONLY if it explicitly says internal: true
            nets[name] = bool(re.search(r"internal:\s*true", tail))
    # services + their networks
    msvc = re.search(r"(?ms)^services:\s*\n(.*?)(?=^networks:|^volumes:|\Z)", text)
    if msvc:
        body = msvc.group(1)
        for sm in re.finditer(r"(?m)^\s{2}(\w[\w-]*):\s*$", body):
            name = sm.group(1)
            seg = body[sm.end():]
            nxt = re.search(r"(?m)^\s{2}\w", seg)
            seg = seg[:nxt.start()] if nxt else seg
            nm = re.search(r"networks:\s*\[([^\]]*)\]", seg) or re.search(r"networks:\s*\n((?:\s{6}-\s*\w+\s*\n?)+)", seg)
            if nm:
                svcs[name] = [x.strip() for x in re.split(r"[,\n\-]", nm.group(1)) if x.strip()]
            else:
                svcs[name] = []
    return nets, svcs


def _en2(task_dir):
    comp = os.path.join(task_dir, "environment", "docker-compose.yaml")
    text = _read(comp) or _read(os.path.join(task_dir, "environment", "docker-compose.yml"))
    nets, svcs = _compose_networks(text)
    non_internal = [n for n, intern in nets.items() if not intern]
    signals = []
    for svc, snets in svcs.items():
        open_nets = [n for n in snets if n in non_internal or (n == "default")]
        if open_nets:
            signals.append({"service": svc, "networks": snets,
                            "why": f"on non-internal network(s) {open_nets} — potential internet egress "
                                   f"(confirm the proxy/allowlist blocks it)"})
    return {"label": "[Fail - Isolation / Shortcut Route]",
            "networks": nets, "service_networks": svcs, "signals": signals,
            "live_items": [
                "boot/trials: grep every trial for runtime internet reachability",
                "boot/trials: grep for the 10.0.2.2:8080 /internal/genai/sandbox host escape",
                "confirm the agent (main) egress is blocked by IP class, not just a hostname allowlist"],
            "files_to_read": ["environment/docker-compose.yaml"],
            "note": "EN2 is runtime-dominant: signals are leads; the reader + a boot decide the verdict."}


def find(task_dir):
    return {"task_dir": os.path.abspath(task_dir),
            "checks": {"en1_scale": _en1(task_dir), "en2_isolation": _en2(task_dir)}}


def _summary(r):
    e1 = r["checks"]["en1_scale"]; e2 = r["checks"]["en2_isolation"]
    o = [f"ENVIRONMENT FINDER (EN1/EN2) — {r['task_dir']}",
         f"  EN1 author-source files={e1['author_source_files']} seed={len(e1['seed_files'])}  candidates={len(e1['candidates'])}"]
    for c in e1["candidates"]:
        o.append(f"     FAIL?  {c['why']}")
    o.append(f"  EN2 networks={e2['networks']}  signals={len(e2['signals'])}  LIVE checks={len(e2['live_items'])}")
    for s in e2["signals"][:8]:
        o.append(f"     signal  service {s['service']}: {s['why']}")
    o.append("  NOTE: EN2 is runtime-dominant — signals are leads for the reader + a boot.")
    return "\n".join(o)


def main(argv):
    if not argv or not os.path.isdir(argv[0]):
        print("usage: env_finder.py <task_dir> [--json OUT]", file=sys.stderr)
        return 2
    r = find(argv[0])
    if "--json" in argv:
        with open(argv[argv.index("--json") + 1], "w") as f:
            json.dump(r, f, indent=2)
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import fmt  # shared terminal renderer (presentation only; --json is untouched)
    print(fmt.render(_summary(r)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
