"""Score a DeepHack task from local design evidence and reviewed blind Harbor trials."""

import argparse
import json
import re
import sys
import tomllib
import zipfile
from pathlib import Path

if sys.flags.safe_path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from hardness.design import AXES, assess_design, check_shortcuts
from hardness.evidence import DEFAULT_TARGETS, json_object, load_batch, local_controls, summarize, target_map, words
from hardness.fairness import audit_task
from hardness.files import Files


def read_object(path):
    return json_object(Path(path).read_bytes())


def assess(args):
    full_roster = read_object(args.roster) if args.roster else DEFAULT_TARGETS
    target_map(full_roster)
    targets = args.target or list(full_roster)
    if any(t not in full_roster for t in targets):
        raise ValueError(f"Unknown target. Choose from {', '.join(full_roster)} or supply --roster.")
    roster = {name: full_roster[name] for name in targets}
    aliases = target_map(roster)
    with Files(args.task) as files:
        root = files.task_root()
        hashes, src, full = files.fingerprints(root)
        cfg = tomllib.loads(files.text(root + "task.toml"))
        task = cfg.get("task", {}).get("name")
        if not isinstance(task, str) or not task.strip():
            raise ValueError("task.toml needs [task].name")
        rows, basis, review_note = assess_design(files, root, hashes, src, task, args.design)
        if args.design_template:
            return dict(task=task, source_sha256=src, criteria=rows)
        audit = audit_task(files, root, hashes, src, full, args.audit_evidence, args.require_fairness_evidence)
        controls = local_controls(files, root, hashes, src)
        prompt = files.text(root + "instruction.md").strip()
        l0 = files.text(root + "instruction_L0.md") if "instruction_L0.md" in hashes else prompt
        # Harbor strips leading canary comments before delivery.
        stripped = re.sub(r"\A(?:(?:<!--[^\n]*canary[^\n]*-->|\#[^\n]*canary[^\n]*)\s*\n)+", "", prompt, flags=re.I)
        prompt_matches = words(l0) == words(prompt)
        prompt = words(stripped)
        if not prompt:
            raise ValueError("The delivered instruction is empty")
    cases = check_shortcuts(args.shortcuts, src) if args.shortcuts else None
    reviews = {}
    if args.adjudications:
        doc = read_object(args.adjudications)
        if doc.get("task_checksum") != full or not isinstance(doc.get("trials"), dict):
            raise ValueError("Zero review must match this Harbor task_checksum and contain a trials object")
        reviews = doc["trials"]
    trials, batch_issues = [], []
    for path in args.trials:
        batch, issues = load_batch(path, full, prompt, aliases, reviews)
        trials.extend(batch)
        batch_issues.extend(f"{Path(path).name}: {i}" for i in issues)
    if args.zero_template:
        excluded = {r["status"] for r in trials if r["status"] in ("invalid", "other_build", "baseline", "ineligible")}
        notes = list(batch_issues)
        if excluded:
            notes.append(f"Some trials cannot be reviewed for these targets: {', '.join(sorted(excluded))}. See the full report for reasons.")
        return dict(task_checksum=full, notes=notes, trials={
            r["id"]: dict(model=r["model"], trajectory=r["directory"] + "/agent/trajectory.json",
                          last_agent_step=r["last_agent_step"], decision="pending", step=None, reason="")
            for r in trials if r["status"] in ("pending", "model_miss", "refusal", "infra", "unfair")
        })
    models, evidence_issues = summarize(trials, roster, controls)
    issues = batch_issues + evidence_issues + audit["holds"]
    if audit["blocking_count"]:
        issues.append("Correct the blocking verifier fairness or solution-disclosure findings before acceptance.")
    if not prompt_matches:
        issues.append("instruction.md and instruction_L0.md differ. Supply the exact unhinted release used in the runs.")
    for kind, status in controls.items():
        if status != "current":
            issues.append(f"{kind}: {status}. Supply a current control result.")
    if basis == "stale review" or (basis != "reviewed" and rows["discovery"]["points"] == 0):
        issues.append("Review the current design to resolve the stale assessment or possible answer disclosure.")
    design_score = max(1, sum(r["points"] for r in rows.values()))
    if cases and cases["cap_at_7"]:
        design_score = min(design_score, 7)
    measured = not issues
    score = design_score
    verdict = "PROVISIONAL"
    score_basis = f"design ({basis})"
    if measured:
        observed = min(m["score"] for m in models.values())
        score = min(observed, design_score) if basis == "reviewed" else observed
        if cases and cases["cap_at_7"]:
            score = min(score, 7)
        verdict = "ACCEPT" if score >= 8 else "REJECT"
        score_basis = "reviewed design and blind trials" if basis == "reviewed" else "blind trials"
    elif (basis == "reviewed" and design_score < 8) or (cases and cases["cap_at_7"]):
        verdict = "REJECT"
    elif (not batch_issues and prompt_matches and all(v == "current" for v in controls.values())
          and not any(r["status"] in ("duplicate", "unfair", "bad_control") for r in trials)):
        weak = [m["score"] for m in models.values() if m["complete"] and m["score"] < 8]
        if weak:
            score = min(weak + ([design_score] if basis == "reviewed" else []))
            score_basis, verdict = "completed frontier cohort below threshold", "REJECT"
    if audit["blocking_count"]:
        verdict = "REJECT"
    return dict(total_score=score, max_score=10, verdict=verdict, score_basis=score_basis,
                task=task, version=cfg.get("task", {}).get("version"), source_sha256=src, task_checksum=full,
                score=score, design_score=design_score, design_basis=basis,
                criteria=rows, review_note=review_note, shortcuts=cases, targets=models, controls=controls,
                trials=trials, audit=audit, blockers=list(dict.fromkeys(issues)))


def display(report):
    print(f"{report['verdict']}  {report['score']}/10  {report['task']} {report['version'] or ''}")
    print(f"Score basis: {report['score_basis']}. Local acceptance threshold: 8/10.")
    print(f"Source SHA-256: {report['source_sha256']}\nHarbor task_checksum: {report['task_checksum']}")
    print(f"\nDesign: {report['design_score']}/10 ({report['design_basis']})")
    for key, row in report["criteria"].items():
        where = f" [{row['source']}]" if row["source"] else ""
        print(f"  {row['points']}/2 {AXES[key][0]}: {row['finding']}{where}")
        if row["points"] < 2:
            print(f"      Next: {row['suggestion']}")
    if report["review_note"]:
        print(f"  {report['review_note']}")
    cases = report["shortcuts"]
    if cases:
        for name, wins in sorted(cases["wins"].items(), key=lambda x: -x[1]):
            print(f"  Shortcut {name} predicted {wins}/{cases['cases']} ({cases['unit']}).")
        if cases["cap_at_7"]:
            print("  The whole-outcome shortcut caps the score at 7.")
        print(f"      Next: {cases['suggestion']}")
    audit = report["audit"]
    for key, title in (("fairness", "Verifier fairness"), ("leakage", "Solution disclosures and guidance")):
        group = audit[key]
        print(f"\n{title}")
        if not group["findings"]:
            print("  No matching issue in the scanned material.")
        for item in sorted(group["findings"], key=lambda x: ({"block": 0, "review": 1, "cleanup": 2}[x["level"]], x["source"])):
            print(f"  {item['level'].upper()}  {item['source']}  [{item['surface']}]  {item['detail']}")
            print(f"      {item['action']}")
        if key == "fairness":
            for case, item in group["cases"].items():
                print(f"  Control {case}: {item['status']}")
            if group["untested_cases"]:
                print("  Controls without verified replay: " + ", ".join(group["untested_cases"]))
            if not group["files"] or group["limits"]:
                print("  Static grading coverage is incomplete. See the JSON report and check the actual scoring entry point.")
        else:
            print(f"  Scanned {group['text_files']} task text files and {len(group['captured_surfaces'])} captured pre-completion responses.")
            if group["skipped_text"] or group["visibility_limits"]:
                print("  Some text or visibility rules need manual inspection. See --json for locations.")
    print("\nBlind frontier evidence")
    for target, model in report["targets"].items():
        value = f"{model['score']}/10 observed" if model["valid"] else "unmeasured"
        print(f"  {target}: {model['misses']} reviewed misses, {model['solves']} solves, {value}.")
        if model["shortest_solve"]:
            print(f"      Inspect the shortest successful trace {model['shortest_solve']}. Identify the decision it could skip and test that shortcut on new instances.")
    for trial in report["trials"]:
        if trial["status"] != "solved":
            print(f"  {trial['id'] or trial['directory']} | {trial['model'] or trial.get('control') or 'unknown'}"
                  f" | {trial['status']} | {trial['reason']}")
    if report["blockers"]:
        print("\nEvidence needed for acceptance")
        for reason in report["blockers"]:
            print(f"  - {reason}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("task", help="Task folder or ZIP as supplied to Harbor")
    parser.add_argument("--trials", action="append", default=[], metavar="JOB", help="Complete Harbor job folder or ZIP. Repeat per job, including controls.")
    parser.add_argument("--adjudications", metavar="JSON", help="Reviewed reasons and step IDs for zero-reward trials")
    parser.add_argument("--design", metavar="JSON", help="Source-bound five-criterion design review")
    parser.add_argument("--shortcuts", metavar="JSON", help="Predictions on held-out cases from this build")
    parser.add_argument("--audit-evidence", metavar="PACKET", help="Folder or ZIP of current fairness controls or captured learner responses")
    parser.add_argument("--require-fairness-evidence", action="store_true", help="Require alternate-correct, wrong-then-correct and plausible-wrong controls for acceptance")
    parser.add_argument("--roster", metavar="JSON", help="Operator's trusted mapping from frontier checkpoints to exact runner aliases")
    parser.add_argument("--target", action="append", help="Score only this roster entry. Repeat to select multiple.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--design-template", action="store_true", help="Print a design review for the current source to fill in")
    mode.add_argument("--zero-template", action="store_true", help="Print a zero-review worksheet for the supplied exports")
    mode.add_argument("--json", action="store_true", help="Print the full report as JSON")
    args = parser.parse_args(argv)
    try:
        if args.zero_template and not args.trials:
            raise ValueError("--zero-template needs at least one --trials export")
        report = assess(args)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as e:
        parser.exit(2, f"Input error: {e}\n")
    if args.design_template or args.zero_template:
        print(json.dumps(report, indent=2, ensure_ascii=True))
        return 0
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        display(report)
    return {"ACCEPT": 0, "REJECT": 1, "PROVISIONAL": 3}[report["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
