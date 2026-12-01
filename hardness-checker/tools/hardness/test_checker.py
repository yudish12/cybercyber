"""Run with python -B -m unittest discover -s tools/hardness -p test_checker.py."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile


CLI = Path(__file__).resolve().parents[1] / "check_hardness.py"
PROMPT = "Review the scheduled work order and submit the approved delivery."


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")


class CheckerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.temp = Path(temp.name)
        self.task = self.temp / "task"
        self.job = self.temp / "job"
        write(self.task / "task.toml", '[task]\nname="demo/work-order"\nversion="1"\n')
        write(self.task / "instruction.md", PROMPT)
        write(self.task / "instruction_L0.md", PROMPT)
        write(self.task / "environment/app.py", "def authorized(record):\n    return record.approved\n")
        write(self.task / "tests/test.py", "def grade(submitted, expected):\n    return int(submitted == expected)\n")
        self.design = self.temp / "design.json"
        _, template = self.invoke("--design-template")
        self.src = template["source_sha256"]
        for row in template["criteria"].values():
            row.update(points=2, source="environment/app.py:2", finding="Synthetic test evidence.", suggestion="Inspect this decision.")
        write(self.design, template)
        for kind, value in (("oracle", 1), ("noop", 0)):
            prefix = self.task / "trajectories" / kind
            write(prefix / "reward.json", {"reward": value})
            write(prefix / "test.log", f"verdict: reward={value}")
            write(prefix / "run.json", {"source_sha256": self.src, "result": {"official_reward": value, "verifier_exit": 0}})
        _, info = self.invoke("--json")
        self.checksum = info["task_checksum"]
        self.reviews = {}
        self.review_file = self.temp / "zeros.json"
        self.total = 0

    def invoke(self, *args, task=None, cli=CLI):
        r = subprocess.run([sys.executable, "-B", str(cli), str(task or self.task), *map(str, args)],
                           capture_output=True, text=True, timeout=20)
        self.assertTrue(r.stdout.strip(), r.stderr)
        return r.returncode, json.loads(r.stdout)

    def trial(self, model, score, **changes):
        self.total += 1
        name = "trial-" + str(self.total)
        p = self.job / "trials" / name
        record = {"id": name, "trial_name": name, "task_checksum": self.checksum, "finished_at": "done",
                  "verifier": {"finished_at": "done"}, "verifier_result": {"rewards": {"reward": score}},
                  "agent_info": {"name": "runner", "model_info": {"name": model}},
                  "config": {"agent": {"model_name": model}}}
        record.update(changes)
        write(p / "result.json", record)
        write(p / "verifier/reward.json", {"reward": score})
        write(p / "verifier/reward.txt", str(score))
        write(p / "verifier/test-stdout.txt", f"verdict: reward={score}")
        write(p / "agent/trajectory.json", {"session_id": name + "-session", "agent": {"model_name": model},
              "steps": [{"step_id": 1, "source": "user", "message": "Task: " + PROMPT},
                        {"step_id": 2, "source": "agent", "message": "I used the summary record to select the delivery."}]})
        if score == 0:
            self.reviews[name] = {"decision": "model_miss", "step": 2, "reason": "Used a superseded approval for the final selection."}
        write(self.job / "result.json", {"n_total_trials": self.total})
        return p

    def report(self, *extra, targets=("Astra",), **kwargs):
        write(self.review_file, {"task_checksum": self.checksum, "trials": self.reviews})
        flags = [flag for target in targets for flag in ("--target", target)]
        return self.invoke("--json", "--design", self.design, "--trials", self.job, "--adjudications",
                           self.review_file, *flags, *extra, **kwargs)

    def test_eight_boundary_and_frontier_models_are_separate(self):
        for v in [1, 0, 0, 0, 0]:
            self.trial("provider/gpt-6.2-astra", v)
        status, data = self.report()
        self.assertEqual(list(data)[:3], ["total_score", "max_score", "verdict"])
        self.assertEqual((status, data["verdict"], data["total_score"], data["max_score"]), (0, "ACCEPT", 8, 10))
        self.assertEqual(data["score"], data["total_score"])
        for v in [1, 1, 0, 0, 0]:
            self.trial("claude-opus-5-5", v)
        status, data = self.report(targets=())
        self.assertEqual((status, data["total_score"], data["score"], data["targets"]["Opus 5.5"]["misses"]), (1, 6, 6, 3))

    def test_three_misses_reject_even_if_second_target_has_no_runs(self):
        for v in [0, 0, 0, 1, 1]:
            self.trial("astra", v)
        status, data = self.report(targets=())
        self.assertEqual((status, data["score"]), (1, 6))

    def test_perfect_baseline_cannot_qualify_as_frontier(self):
        for _ in range(5):
            self.trial("provider/deepseek-baseline", 0)
        status, data = self.report()
        self.assertEqual((status, data["targets"]["Astra"]["valid"]), (3, 0))
        self.assertTrue(all(r["status"] == "baseline" for r in data["trials"]))

    def test_fairness_strict_mode_and_public_disclosure_override_a_qualifying_score(self):
        for _ in range(5):
            self.trial("astra", 0)
        self.assertEqual(self.report()[0], 0)
        self.assertEqual(self.report("--require-fairness-evidence")[0], 3)
        packet = self.temp / "captures"
        write(packet / "before.html", "<!-- The correct revision is private_fixture_value. -->")
        write(packet / "audit.json", {"source_sha256":self.src,"surfaces":[{"phase":"before_completion","file":"before.html"}]})
        status, result = self.report("--audit-evidence", packet)
        self.assertEqual((status, result["verdict"], result["audit"]["blocking_count"]), (1, "REJECT", 1))
        self.assertNotIn("private_fixture_value", json.dumps(result))

    def test_infra_unfair_unreviewed_and_mismatched_scores(self):
        self.trial("astra", 0, exception_info={"type": "RewardFileNotFoundError"})
        p = self.trial("astra", 0)
        (p / "verifier/reward.json").unlink()
        (p / "verifier/reward.txt").unlink()
        p = self.trial("astra", 0)
        write(p / "verifier/reward.txt", "1")
        self.trial("astra", 0, task_checksum="older build")
        p = self.trial("astra", 0)
        self.reviews[p.name]["step"] = 999
        p = self.trial("astra", 0)
        self.reviews[p.name]["decision"] = "unfair"
        p = self.trial("astra", 0)
        self.reviews[p.name]["decision"] = "refusal"
        p = self.trial("astra", 0)
        write(p / "verifier/test-stdout.txt", "infrastructure_error: output collection")
        status, r = self.report()
        self.assertEqual((status, r["targets"]["Astra"]["valid"]), (3, 0))
        self.assertEqual(r["targets"]["Astra"]["counts"],
                         dict(invalid=4, other_build=1, pending=1, unfair=1, refusal=1))

    def test_duplicate_job_never_doubles_denominator(self):
        for _ in range(3):
            self.trial("astra", 0)
        status, r = self.report("--trials", self.job)
        self.assertEqual((status, r["targets"]["Astra"]["valid"]), (3, 3))

    def test_unhinted_prompt_cohort_and_complete_export(self):
        for _ in range(5):
            self.trial("astra", 0)
        self.trial("astra", 0, config={"agent": {"model_name": "astra"}, "environment": {"override_cpus": 1}})
        dif = self.trial("astra", 0)
        trace = json.loads((dif / "agent/trajectory.json").read_text())
        trace["steps"][0]["message"] = "A different prompt"
        write(dif / "agent/trajectory.json", trace)
        write(self.job / "result.json", {"n_total_trials": 8})
        status, r = self.report()
        self.assertEqual(status, 3)
        self.assertTrue(any("mixed" in msg for msg in r["blockers"]))
        self.assertTrue(any("declares 8" in msg for msg in r["blockers"]))
        self.assertEqual(r["targets"]["Astra"]["counts"]["ineligible"], 1)

    def test_disputed_zero_or_unparseable_review_blocks_five_other_misses(self):
        for _ in range(5):
            self.trial("astra", 0)
        p = self.trial("astra", 0)
        self.reviews[p.name]["decision"] = "unfair"
        status, r = self.report()
        self.assertEqual((status, r["targets"]["Astra"]["valid"]), (3, 5))
        self.assertTrue(any("Fairness" in s for s in r["blockers"]))
        self.reviews[p.name]["decision"] = "typo"
        status, r = self.report()
        self.assertEqual((status, r["targets"]["Astra"]["counts"]["pending"]), (3, 1))
        self.reviews[p.name]["decision"] = "model_miss"
        p = self.trial("deepseek-baseline", 0)
        self.reviews[p.name]["decision"] = "unfair"
        status, r = self.report()
        self.assertEqual((status, r["targets"]["Astra"]["valid"]), (3, 6))
        self.assertTrue(any("Fairness" in s for s in r["blockers"]))

    def test_native_controls_validate_unbound_local_controls_using_frozen_package(self):
        for kind in ("noop", "oracle"):
            (self.task / "trajectories" / kind / "run.json").unlink()
        _, data = self.invoke("--json")
        self.checksum = data["task_checksum"]
        for _ in range(5):
            self.trial("astra", 0)
        self.assertEqual(self.report()[0], 3)
        for kind in ("oracle", "noop"):
            self.trial("", int(kind == "oracle"), agent_info={"name": kind}, config={"agent": {"name": kind}})
        status, r = self.report()
        self.assertEqual((status, r["controls"]), (0, {"oracle": "current", "noop": "current"}))
        self.trial("", 1, agent_info={"name": "noop"}, config={"agent": {"name": "noop"}})
        self.assertEqual(self.report()[0], 3)

    def test_shortcut_on_one_decision_differs_from_complete_outcome(self):
        for _ in range(5):
            self.trial("astra", 0)
        cases = {"source_sha256": self.src, "unit": "decision", "cases": [
            {"instance": str(i), "truth": "A" if i < 8 else "B", "predictions": {"first": "A"}} for i in range(10)]}
        path = self.temp / "cases.json"
        write(path, cases)
        self.assertEqual(self.report("--shortcuts", path)[0], 0)
        cases["unit"] = "whole_outcome"
        write(path, cases)
        status, r = self.report("--shortcuts", path)
        self.assertEqual((status, r["score"], r["shortcuts"]["wins"]["first"]), (1, 7, 8))

    def test_zip_and_directory_match_and_source_edits_invalidate_reviews(self):
        archive = self.temp / "package.zip"
        with zipfile.ZipFile(archive, "w") as z:
            for f in self.task.rglob("*"):
                if f.is_file():
                    z.write(f, "task/" + f.relative_to(self.task).as_posix())
        _, zipped = self.invoke("--json", "--design", self.design, task=archive)
        self.assertEqual((zipped["source_sha256"], zipped["task_checksum"]), (self.src, self.checksum))
        write(self.task / "environment/app.py", "def authorized(record):\n    return False\n")
        status, r = self.invoke("--json", "--design", self.design)
        self.assertEqual((status, r["design_basis"]), (3, "stale review"))
        self.assertNotEqual(r["source_sha256"], zipped["source_sha256"])

    def test_shared_numeric_ratings_use_the_reviewed_points_only_for_the_matching_build(self):
        share = self.temp / "standalone"
        helper = share / "hardness"
        shutil.copytree(CLI.parent / "hardness", helper, ignore=shutil.ignore_patterns("reviews", "__pycache__"))
        cli = share / CLI.name
        shutil.copyfile(CLI, cli)
        full = json.loads(self.design.read_bytes())
        numeric = {"task_sha256": hashlib.sha256(full["task"].encode()).hexdigest(), "source_sha256": self.src,
                   "criterion_scores": {key: row["points"] for key, row in full["criteria"].items()}}
        write(helper / "reviews/build.json", numeric)
        _, scored = self.invoke("--json", cli=cli)
        self.assertEqual((scored["design_basis"], scored["total_score"]), ("reviewed", 10))
        self.assertNotIn("Synthetic test evidence.", json.dumps(scored))
        write(self.task / "environment/app.py", "def authorized(record):\n    return False\n")
        _, stale = self.invoke("--json", cli=cli)
        self.assertEqual(stale["design_basis"], "stale review")
        write(self.task / "task.toml", '[task]\nname="demo/another-order"\n')
        _, other = self.invoke("--json", cli=cli)
        self.assertEqual(other["design_basis"], "automatic estimate")


if __name__ == "__main__":
    unittest.main()
