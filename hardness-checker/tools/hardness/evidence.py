"""Read Harbor outcomes and keep trial validity separate from model difficulty."""

import hashlib
import json
import re
from collections import Counter

from .files import Files


DEFAULT_TARGETS = {
    "Opus 5.5": ["opus-5.5", "opus 5.5", "claude-opus-5.5", "claude-opus-5-5"],
    "Astra": ["astra", "gpt-6.2-astra"],
}
INFRA = re.compile(r"(?im)^\s*(?:infrastructure_error\s*:|(?:[\w.]+\.)?(?:RewardFileNotFoundError|RewardFileEmptyError|VerifierTimeoutError)\b)")


def json_object(text):
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object")
    return obj


def official(value):
    if type(value) not in (int, float) or value not in (0, 1):
        raise ValueError("Expected a numeric binary reward")
    return int(value)


def reward_files(files, prefix):
    values = []
    for ext in ("json", "txt"):
        path = prefix + "reward." + ext
        if path in files.entries:
            data = json.loads(files.text(path))
            if ext == "json":
                if not isinstance(data, dict):
                    raise ValueError("Invalid reward.json")
                for key in ("behavior_gate", "behavior"):
                    if key in data:
                        values.append(official(data[key]))
                data = data.get("reward")
            values.append(official(data))
    if not values:
        raise ValueError("Missing verifier reward file")
    if len(set(values)) != 1:
        raise ValueError("Reward files or behavior and official scores disagree")
    return values[0]


def verifier_log(files, prefix):
    texts = [files.text(prefix + n) for n in ("test-stdout.txt", "test.log", "test-stderr.txt")
             if prefix + n in files.entries]
    if not any(t.strip() for t in texts):
        raise ValueError("Missing verifier log")
    if any(INFRA.search(t) for t in texts):
        raise ValueError("Verifier log reports an infrastructure failure")
    details = prefix + "reward-details.json"
    if details in files.entries:
        # Only the top-level official status is relevant here. Stage/report diagnostics have their own files.
        content = files.text(details).strip()
        if not content:
            return  # Older packages use an empty placeholder for optional details.
        record = json_object(content)
        status = record.get("status")
        if isinstance(status, str) and (INFRA.match(status) or status.strip().lower() == "not_started"):
            raise ValueError("Official reward details report an infrastructure failure or unfinished verifier")


def local_controls(files, root, hashes, source_hash):
    results = {}
    for kind, expected in (("oracle", 1), ("noop", 0)):
        prefix = root + f"trajectories/{kind}/"
        try:
            score = reward_files(files, prefix)
            verifier_log(files, prefix)
            if score != expected:
                raise ValueError(f"{kind} scored {score}, expected {expected}")
            if prefix + "run.json" not in files.entries:
                results[kind] = f"reward {score}, source binding unavailable"
                continue
            run = json_object(files.text(prefix + "run.json"))
            result = run.get("result") or {}
            if (not isinstance(result, dict) or result.get("verifier_exit", 0) != 0
                    or official(result.get("official_reward", score)) != score or run.get("exception_info")):
                raise ValueError("Control run and reward artifact disagree")
            # Legacy Task6 controls bind individual files. A changed file disproves freshness.
            bound = run.get("source_binding") or {}
            known = {"task_toml_sha256": "task.toml", "verifier_sha256": "tests/test.sh",
                     "behavior_gate_sha256": "tests/behavior/behavior.sh",
                     "operational_check_sha256": "tests/operational/verify_reproducibility.sh"}
            for k, path in known.items():
                if k in bound and str(bound[k]).lower() != hashes.get(path):
                    raise ValueError(f"Stale control binding for {path}")
            if run.get("source_sha256") == source_hash:
                results[kind] = "current"
            elif "source_sha256" in run:
                raise ValueError("Control source fingerprint differs")
            else:
                results[kind] = f"reward {score}, full source binding unavailable"
        except (ValueError, TypeError) as e:
            results[kind] = str(e)
    return results


def model_leaf(name):
    return str(name or "").rsplit("/", 1)[-1].strip().casefold()


def target_map(roster):
    if not isinstance(roster, dict) or not roster:
        raise ValueError("Target roster must map each named checkpoint to its exact aliases")
    aliases = {}
    for group, names in roster.items():
        if not group.strip() or not isinstance(names, list) or not names:
            raise ValueError("Each frontier target needs a name and an alias list")
        for name in names:
            if not isinstance(name, str) or not model_leaf(name):
                raise ValueError("Empty model alias")
            leaf = model_leaf(name)
            if leaf in aliases and aliases[leaf] != group:
                raise ValueError(f"Model alias is used by two targets: {name}")
            aliases[leaf] = group
    return aliases


def words(text):
    return " ".join(text.split())


def eval_trial(files, prefix, record, checksum, prompt, aliases, reviews):
    cfg = record.get("config") or {}
    agent = cfg.get("agent") or {}
    info = record.get("agent_info") or {}
    actual = (info.get("model_info") or {}).get("name") or agent.get("model_name") or ""
    runner = str(info.get("name") or agent.get("name") or "").lower()
    control = {"oracle": "oracle", "noop": "noop", "nop": "noop"}.get(runner)
    row = dict(id=record.get("id"), model=actual, target=aliases.get(model_leaf(actual)),
               control=control, status="invalid", reason="", directory=prefix.rstrip("/"))
    def stop(status, reason):
        row.update(status=status, reason=reason)
        return row

    if record.get("task_checksum") != checksum:
        return stop("other_build", "Harbor task_checksum differs or is absent")
    if not isinstance(row["id"], str) or not row["id"].strip():
        return stop("invalid", "Missing trial ID")
    if record.get("exception_info") or (prefix + "exception.txt" in files.entries
                                         and files.text(prefix + "exception.txt").strip()):
        return stop("invalid", "Trial recorded an exception")
    if not record.get("finished_at") or not (record.get("verifier") or {}).get("finished_at"):
        return stop("invalid", "Trial or verifier did not record completion")
    score = reward_files(files, prefix + "verifier/")
    verifier_log(files, prefix + "verifier/")
    result = (record.get("verifier_result") or {}).get("rewards") or {}
    if official(result.get("reward")) != score:
        return stop("invalid", "Published and collected rewards disagree")
    if control:
        if score != int(control == "oracle"):
            return stop("bad_control", f"{control} scored {score}")
        return stop("control", f"{control} scored {score}")
    if not actual:
        return stop("invalid", "Model identity missing from result and config")
    review = reviews.get(row["id"], {})
    disputed_baseline = score == 0 and isinstance(review, dict) and review.get("decision") == "unfair"
    if not row["target"] and not disputed_baseline:
        row["reward"] = score
        return stop("baseline", "Outside the requested target roster")
    if (cfg.get("extra_instructions") or cfg.get("extra_instruction_paths")
            or cfg.get("source_trial") or agent.get("resume_trajectory") or agent.get("load_trajectory")):
        return stop("ineligible", "Extra instructions or resumed trial")
    path = prefix + "agent/trajectory.json"
    if path not in files.entries:
        return stop("invalid", "Missing agent/trajectory.json")
    trajectory = json_object(files.text(path))
    reported = (trajectory.get("agent") or {}).get("model_name")
    expected_id = aliases.get(model_leaf(actual), model_leaf(actual))
    if not reported or aliases.get(model_leaf(reported), model_leaf(reported)) != expected_id:
        return stop("invalid", "Trajectory and result model identities do not agree")
    cfg_model = agent.get("model_name")
    if cfg_model and aliases.get(model_leaf(cfg_model), model_leaf(cfg_model)) != expected_id:
        return stop("invalid", "Configured and observed model identities differ")
    steps = trajectory.get("steps", [])
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        return stop("invalid", "Unrecognized trajectory format")
    messages = [s.get("message", "") for s in steps if s.get("source") == "user"]
    if len(messages) != 1 or not isinstance(messages[0], str) or prompt not in words(messages[0]):
        return stop("ineligible", "Cannot confirm the shipped unhinted prompt in a single user turn")
    # Hash workload settings only. Ephemeral IDs and credentials aren't evidence of difficulty.
    budget = {k: cfg.get(k) for k in ("timeout_multiplier", "agent_timeout_multiplier",
                                        "verifier_timeout_multiplier")}
    settings = {k: agent.get(k) for k in ("kwargs", "skills", "override_timeout_sec", "max_timeout_sec",
                                           "mcp_servers", "extra_allowed_hosts")}
    env = cfg.get("environment") or {}
    budget["environment"] = {k: env.get(k) for k in ("type", "override_cpus", "override_memory_mb",
        "override_storage_mb", "override_gpus", "override_tpu", "cpu_enforcement_policy",
        "memory_enforcement_policy", "extra_allowed_hosts", "kwargs")}
    row["cohort"] = hashlib.sha256(json.dumps([runner, info.get("version"), budget, settings],
                                              sort_keys=True).encode()).hexdigest()[:16]
    session = trajectory.get("session_id")
    if not isinstance(session, str) or not session.strip():
        return stop("invalid", "Missing trajectory session ID")
    row["session"] = session
    ids = {s.get("step_id") for s in steps if s.get("source") == "agent"
           and type(s.get("step_id")) is int}
    if not ids:
        return stop("invalid", "No agent steps in trace")
    row.update(steps=len(steps), last_agent_step=max(ids), reward=score)
    if score == 1:
        return stop("solved", "Current verifier awarded 1")
    if not isinstance(review, dict):
        return stop("pending", "Malformed zero review. Supply a disposition, reason and step.")
    decision = review.get("decision", "pending")
    if decision == "pending":
        return stop("pending", "Review a zero against the submitted answer and an agent step")
    if decision not in ("model_miss", "refusal", "infra", "unfair"):
        return stop("pending", "Unknown zero disposition. Review the recorded zero before acceptance.")
    step, reason = review.get("step"), review.get("reason")
    if type(step) is not int or step not in ids or not isinstance(reason, str) or not reason.strip():
        return stop("pending", "The zero review needs an actual agent step ID and an observed reason")
    row["review_step"] = step
    return stop(decision, reason.strip())


def load_batch(path, checksum, prompt, aliases, reviews):
    rows, problems = [], []
    with Files(path) as files:
        summaries = []
        records = []
        for name in sorted(files.entries):
            if name.split("/")[-1] != "result.json":
                continue
            d = json_object(files.text(name))
            if "n_total_trials" in d:
                summaries.append((name[:-len("result.json")], d["n_total_trials"]))
            elif "trial_name" in d or "task_checksum" in d:
                records.append((name[:-len("result.json")], d))
        if len(summaries) != 1:
            problems.append("Supply one complete Harbor job per --trials argument, including the job result.json.")
        else:
            prefix, total = summaries[0]
            if (type(total) is not int or total < 1 or total != len(records)
                    or any(not name.startswith(prefix) for name, _ in records)):
                problems.append(f"Job declares {total} trials, found {len(records)} trial results. Supply the complete export.")
        if not records:
            problems.append("No per-trial results found.")
        for prefix, d in records:
            try:
                row = eval_trial(files, prefix, d, checksum, prompt, aliases, reviews)
            except (ValueError, KeyError, TypeError, AttributeError) as e:
                info = d.get("agent_info")
                model_info = info.get("model_info") if isinstance(info, dict) else None
                model = model_info.get("name", "") if isinstance(model_info, dict) else ""
                row = dict(id=d.get("id"), model=model, target=aliases.get(model_leaf(model)),
                           control=None, status="invalid", reason=str(e), directory=prefix.rstrip("/"))
            rows.append(row)
    return rows, problems


def summarize(rows, roster, controls):
    problems = []
    ids, sessions = set(), set()
    for row in rows:
        if row["status"] == "other_build":
            continue
        if row.get("id") in ids or (row.get("session") and row["session"] in sessions):
            problems.append("Duplicate trial or trajectory session. Supply each independent attempt once.")
            row.update(status="duplicate", reason="Trial or session was already supplied")
            continue
        if row.get("id"):
            ids.add(row["id"])
        if row.get("session"):
            sessions.add(row["session"])
        if row["status"] == "control":
            controls[row["control"]] = "current"
        if row["status"] == "bad_control":
            problems.append(row["reason"])
        if row["status"] == "unfair":
            problems.append(f"Fairness review of {row['id']} requires a grader or task correction.")
    models = {}
    for target in roster:
        sample = [r for r in rows if r["target"] == target]
        counts = Counter(r["status"] for r in sample)
        valid = counts["solved"] + counts["model_miss"]
        cohorts = {r["cohort"] for r in sample if r["status"] in ("solved", "model_miss", "pending")}
        if len(cohorts) > 1:
            problems.append(f"{target} has mixed runner settings or budgets. Compare one cohort at a time.")
        if counts["pending"]:
            problems.append(f"{target} has {counts['pending']} unexplained zero(s). Review their trajectories.")
        if valid < 5:
            problems.append(f"{target} has {valid}/5 required valid blind trials.")
        solves = [r for r in sample if r["status"] == "solved"]
        quickest = min(solves, key=lambda r: r["steps"]) if solves else None
        models[target] = dict(solves=counts["solved"], misses=counts["model_miss"], valid=valid,
                              complete=valid >= 5 and len(cohorts) == 1 and not counts["pending"],
                              counts=dict(counts), score=max(1, 10 * counts["model_miss"] // valid) if valid else None,
                              shortest_solve=quickest["id"] if quickest else None)
    return models, problems
