from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import create_app
from llm_scan import build_llm_report


class LlmScanTests(unittest.TestCase):
    def setUp(self):
        d = TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.file = self.root / "sample.py"
        self.file.write_text("review_policy = 'require ownership'\n")
        self.item = {
            "file": "sample.py", "line": 1, "quote": "require ownership",
            "title": "Example review note", "explanation": "Synthetic evidence.",
            "remediation": "Inspect the policy.",
        }

    def test_each_severity_count_and_no_patch(self):
        for level in ("critical", "high", "medium", "low"):
            with self.subTest(level=level):
                answer = {"findings": [dict(self.item, severity=level)]}
                out = build_llm_report(self.root, [self.file], "demo", lambda _: lambda _: answer)
                self.assertEqual(out["summary"][level], 1)
                self.assertEqual(out["summary"]["total_findings"], 1)
                self.assertEqual(out["findings"][0]["patch_strategies"], [])

    def test_invented_evidence_cannot_become_finding(self):
        answer = {"findings": [dict(self.item, severity="critical", line=99)]}
        with self.assertRaisesRegex(ValueError, "valid source evidence"):
            build_llm_report(self.root, [self.file], "demo", lambda _: lambda _: answer)

    def test_quality_allows_exact_pass_but_not_substring_or_wrong_line(self):
        self.file.write_text("try:\n    load()\nexcept OSError:\n    pass\npass_through()\n")
        item = dict(self.item, severity="medium", line=4, quote="        pass")
        def scan(candidate):
            return build_llm_report(self.root, [self.file], "demo",
                                    lambda _: lambda _: {"findings": [candidate]}, focus="quality")

        self.assertEqual(scan(item)["findings"][0]["line"], 4)
        for bad in (dict(item, line=5), dict(item, quote="pas")):
            with self.assertRaisesRegex(ValueError, "valid source evidence"):
                scan(bad)

    def test_no_model_does_not_fall_back_to_rules(self):
        client = TestClient(create_app(self.root, llm_only=True))
        with patch("api.local_model_config", return_value=None), patch("api.build_report") as rules:
            reply = client.post("/api/scan", json={"repository": "."})
        self.assertEqual(reply.status_code, 503)
        rules.assert_not_called()

    def test_llm_success_uses_same_api_without_rules(self):
        client = TestClient(create_app(self.root, llm_only=True))
        answer = {"findings": [dict(self.item, severity="medium")]}
        with patch("api.local_model_config", return_value="demo"), patch("api.build_report") as rules, patch("llm_scan.LocalModel"):
            def report(root, paths, name):
                return build_llm_report(root, paths, name, lambda _: lambda _: answer)
            with patch("api.build_llm_report", side_effect=report):
                reply = client.post("/api/scan", json={"repository":"."})
        self.assertEqual(reply.status_code, 201)
        self.assertEqual(reply.json()["report"]["summary"]["medium"], 1)
        rules.assert_not_called()

    def test_model_chooses_related_file_and_can_cite_it(self):
        related = self.root / "z_related.py"
        related.write_text("owner_check = 'require matching account'\n")
        sequence = iter([
            {"read": {"file": "z_related.py", "start": 1}},
            {"findings": [dict(self.item, file="z_related.py", quote="matching account", severity="medium")]},
        ])
        result = build_llm_report(self.root, [self.file, related], "demo", lambda _: lambda _: next(sequence))
        self.assertEqual(result["summary"]["files_scanned"], 2)
        self.assertEqual(result["findings"][0]["file"], "z_related.py")


    def test_unavailable_approved_window_allows_final_report(self):
        def decide(messages):
            if len(messages) == 2:
                return {"read": {"file": "sample.py", "start": 99}}
            self.assertIn("read_unavailable", messages[-1]["content"])
            return {"findings": []}
        out = build_llm_report(self.root, [self.file], "demo", lambda _: decide)
        self.assertEqual(out["summary"]["files_scanned"], 1)
        self.assertEqual(out["summary"]["total_findings"], 0)
