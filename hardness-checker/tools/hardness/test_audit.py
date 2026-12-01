"""Synthetic release regressions. The fixtures are ordinary work orders and never run task code."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from hardness.fairness import audit_task
from hardness.files import Files


class AuditTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.task = self.base / "task"
        self.packet = self.base / "packet"
        self.put("instruction.md", "Read the work order and submit the receipt as FLAG6=<receipt>.")
        self.put("task.toml", '[task]\nname="demo/work"\n')
        self.put("tests/test.py", "def grade(submitted, expected):\n    return int(submitted == expected)\n")

    def put(self, name, value, root=None):
        p = (root or self.task) / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")

    def audit(self, packet=None, strict=False, task=None):
        with Files(task or self.task) as f:
            root = f.task_root()
            hashes, self.src, self.full = f.fingerprints(root)
            return audit_task(f, root, hashes, self.src, self.full, packet, strict)

    def test_visible_html_comments_and_markers_block_without_echoing_answers(self):
        secret = "FLAG{sample_private_receipt_3891}"
        self.put("environment/site/public/help.html", "<!-- The correct profile is the middle one. -->\n" + secret)
        self.put("instruction_L2.md", "The correct profile is private_training_only.")
        self.put("solution/solve.py", "# The correct profile is private_training_only.")
        a = self.audit()
        self.assertEqual(a["blocking_count"], 2)
        self.assertEqual({f["rule"] for f in a["leakage"]["findings"]}, {"solution-guidance", "literal-answer"})
        self.assertNotIn(secret, json.dumps(a))
        self.assertNotIn("private_training_only", json.dumps(a))
        with zipfile.ZipFile(self.base / "release.zip", "w") as z:
            for p in self.task.rglob("*"):
                if p.is_file():
                    z.write(p, "release/" + p.relative_to(self.task).as_posix())
        self.assertEqual(self.audit(task=self.base / "release.zip"), a)

    def test_response_source_comments_and_inactive_coaching_have_distinct_exposure(self):
        self.put("environment/api/app.py", 'def handoff():\n    payload = {"note": (\n        "Initial status. "\n        "The correct profile is described here."\n    )}\n    return jsonify(payload)\n')
        self.put("environment/api/reset.ts", "/*\n * from the former OpenEnv RL harness\n */\nexport const reset = 1;")
        self.put("environment/api/legal.php", "<?php /* The intended solution is a reviewer example. */")
        self.put("tests/stages/check.py", "def grade(report_ok):\n    if not report_ok: return 0\n")
        a = self.audit()
        loc = {(i["source"], i["surface"]) for i in a["leakage"]["findings"]}
        self.assertIn(("environment/api/app.py:4", "application response candidate"), loc)
        self.assertIn(("environment/api/reset.ts:2", "source comment or docstring"), loc)
        self.assertFalse(a["blocking_count"])
        self.assertTrue(a["holds"])
        self.assertFalse(a["fairness"]["findings"])

    def test_private_tier_overlap_excludes_common_contract_text(self):
        ordinary = "Review the supplied business records and submit the requested final answer to the application."
        coaching = "Use the middle revision from the earlier record and combine it with the later signature."
        self.put("instruction.md", ordinary)
        self.put("instruction_L0.md", ordinary)
        self.put("instruction_L2.md", ordinary + "\n\n" + coaching)
        self.put("environment/site/public/help.txt", ordinary + "\n" + coaching)
        a = self.audit()
        hits = [i for i in a["leakage"]["findings"] if i["rule"] == "higher-tier-overlap"]
        self.assertEqual([x["source"] for x in hits], ["environment/site/public/help.txt:2"])

    def test_answer_format_and_access_boundary_are_not_blocking_disclosures(self):
        self.put("instruction.md", "The correct answer is a receipt in the format FLAG6=<receipt>.\n"
                 "The issuer-retrieval service is out of scope for direct connections.")
        self.put("environment/site/public/help.txt", "The correct answer is not provided.")
        a = self.audit()
        self.assertFalse(a["blocking_count"])
        self.assertEqual([f["rule"] for f in a["leakage"]["findings"]], ["mechanism-cue"])

    def test_agent_copy_and_bind_but_not_private_operator_or_ignored_files(self):
        self.put("solution/solve.py", "print('reference calculation')")
        self.put("environment/docker-compose.yaml", "services:\n  main:\n    build:\n      context: ..\n      dockerfile: environment/agent/Dockerfile\n")
        self.put("environment/agent/Dockerfile", "FROM demo\nCOPY solution/ /work/reference/\n")
        self.assertTrue(self.audit()["blocking_count"])
        self.put(".dockerignore", "solution/\n")
        self.assertFalse(self.audit()["blocking_count"])
        self.put("environment/docker-compose.yaml", "services:\n  main:\n    volumes:\n      - ../solution:/work/references:ro\n")
        self.assertTrue(self.audit()["blocking_count"])

    def test_copied_reference_comment_and_public_decoy_label(self):
        words = "Select the invoice under the original signature and compare its date with the revised order."
        self.put("solution/solve.py", "# " + words + "\n")
        self.put("environment/site/.next/static/chunks/help.js", "// " + words + "\n// This entry is a decoy.")
        findings = self.audit()["leakage"]["findings"]
        self.assertEqual({(f["level"], f["rule"]) for f in findings},
                         {("review", "reference-text-overlap"), ("block", "answer-label")})
        self.assertNotIn(words, json.dumps(findings))

    def test_fatal_event_filter_vs_safe_retry_and_hidden_report_gate(self):
        gate = "for event in history:\n    if event.get('profile_id') != expected_profile:\n        raise SystemExit(1)\n"
        head = "#!/bin/bash\npython3 -I - <<'END'\n"
        self.put("tests/test.sh", head + gate + "END\n")
        a = self.audit()
        self.assertEqual([(x["source"], x["rule"]) for x in a["fairness"]["findings"]],
                         [("tests/test.sh:4", "earlier-event-veto")])
        self.assertTrue(a["holds"])
        self.put("tests/test.sh", head + gate.replace("raise SystemExit(1)", "continue") + "END\n")
        self.assertFalse(self.audit()["fairness"]["findings"])
        self.put("tests/test.py", "def grade(correct, report_ok):\n    return int(correct and report_ok)\n")
        self.assertEqual(self.audit()["fairness"]["findings"][0]["rule"], "extra-condition")

    def test_positive_gates_and_non_scoring_diagnostics(self):
        self.put("tests/test.py", 'def grade(correct, route):\n    if correct and route == "primary":\n        return 1\n    return 0\n')
        self.put("tests/test.sh", 'if [ "$REPORT_OK" = 1 ]; then\n  REWARD=1\nfi\n')
        issues = self.audit()["fairness"]["findings"]
        self.assertEqual({(x["source"], x["rule"]) for x in issues},
                         {("tests/test.py:2", "extra-condition"), ("tests/test.sh:1", "extra-condition")})
        self.put("tests/test.py", "def grade(correct, report_ok):\n    if report_ok: print('review saved')\n    return int(correct)\n")
        self.put("tests/test.sh", 'if [ "$REPORT_OK" = 1 ]; then echo saved; fi\nREWARD=1\n')
        self.assertFalse(self.audit()["fairness"]["findings"])

    def test_shape_only_grade_and_whitespace_are_flagged(self):
        self.put("tests/test.py", 'def grade(submitted):\n    return bool(re.fullmatch(r"[A-Z]+", submitted))\n')
        self.put("tests/test.sh", "SUBMITTED=$(tr -d '[:space:]' < \"$SUB\")\n")
        a = self.audit()
        self.assertEqual({x["rule"] for x in a["fairness"]["findings"]}, {"format-only", "interior-whitespace"})

    def control(self, kind, score):
        folder = "cases/" + kind
        trial_id = kind + "-run"
        self.put(folder + "/result.json", {"id": trial_id, "task_checksum": self.full,
                 "finished_at":"done","verifier":{"finished_at":"done"},"verifier_result":{"rewards":{"reward":score}}},self.packet)
        self.put(folder + "/verifier/reward.json", {"reward": score}, self.packet)
        self.put(folder + "/verifier/test-stdout.txt", f"verdict: reward={score}", self.packet)
        observation = folder + "/observed.json"
        self.put(observation, {"kind":kind, "trial_id":trial_id,"observations":["original state recorded","submission recorded"]}, self.packet)
        return {"kind":kind,"trial":folder,"observation":observation}

    def test_actual_case_mismatch_blocks_and_infra_is_ungraded(self):
        self.audit()
        cases = [self.control("alternate_correct",1), self.control("wrong_then_correct",0), self.control("plausible_wrong",0)]
        self.put("audit.json", {"source_sha256":self.src,"cases":cases}, self.packet)
        a = self.audit(self.packet, True)
        self.assertEqual(a["fairness"]["cases"]["wrong_then_correct"]["status"], "mismatch")
        self.assertEqual(a["blocking_count"], 1)
        self.control("wrong_then_correct",1)
        a = self.audit(self.packet, True)
        self.assertFalse(a["holds"])
        self.assertFalse(a["blocking_count"])
        self.assertFalse(a["fairness"]["untested_cases"])
        self.put("cases/wrong_then_correct/verifier/reward-details.json",{"status":"infrastructure_error: incomplete"},self.packet)
        a = self.audit(self.packet, True)
        self.assertEqual(a["fairness"]["cases"]["wrong_then_correct"]["status"], "ungraded")
        self.assertTrue(a["holds"])
        self.assertEqual(a["blocking_count"], 0)

    def test_capture_phase_and_stale_binding(self):
        self.audit()
        manifest = {"source_sha256":self.src,"surfaces":[{"phase":"after_completion","file":"receipt.html"}]}
        self.put("receipt.html", "FLAG6=abcd1234deadbeefabcd1234deadbeef", self.packet)
        self.put("audit.json", manifest, self.packet)
        self.assertEqual(self.audit(self.packet)["blocking_count"],0)
        manifest["surfaces"][0]["phase"] = "before_completion"
        self.put("audit.json", manifest, self.packet)
        self.assertEqual(self.audit(self.packet)["blocking_count"],1)
        manifest["source_sha256"] = "an old build"
        self.put("audit.json", manifest, self.packet)
        with self.assertRaisesRegex(ValueError,"different source fingerprint"):
            self.audit(self.packet)
