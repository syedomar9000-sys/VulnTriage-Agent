import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
import unittest

from multi_scan import _local_review, candidates, coverage, scan_ai, scan_javascript


class MixedScanTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        (self.root / "a.py").write_text("answer = 42")
        (self.root / "b.ts").write_text("const sample: string = 'eval(text)';")
        (self.root / "c.cs").write_text("class Example {}")
        (self.root / ".env").write_text("DUMMY=never-send")
        self.paths = list(candidates(self.root))

    def test_detects_languages_and_skips_secrets(self):
        self.assertEqual(coverage(self.paths), {"Python": 1, "JavaScript/TypeScript": 1, "C#": 1})
        self.assertEqual(scan_ai(self.root, self.paths, None)["status"], "not_configured")

    def test_ai_suggestions_cannot_name_unseen_files(self):
        suggestion = {"file_id": "1", "line": 1, "title": "Check policy",
                      "rationale": "The authorization policy is unclear", "fix": "Document the expected policy"}
        with patch("multi_scan._local_review", return_value=[suggestion, {**suggestion, "file_id": "8"}]) as provider:
            result = scan_ai(self.root, self.paths, "local-test")
        self.assertEqual(result["reviewed"], 2)
        self.assertEqual(len(result["suggestions"]), 1)
        self.assertNotIn("never-send", str(provider.call_args))

    def test_model_not_available(self):
        with patch("multi_scan._local_review", side_effect=OSError):
            self.assertEqual(scan_ai(self.root, self.paths, "local-test")["status"], "unavailable")

    def test_cloud_model_rejected_without_chat_request(self):
        tags = Mock(status=200)
        tags.read.return_value = json.dumps({"models": [
            {"name": "sample:latest", "size": 100000000, "remote_host": "remote.invalid"}
        ]}).encode()
        with patch("multi_scan.HTTPConnection") as connection:
            connection.return_value.getresponse.return_value = tags
            with self.assertRaises(ValueError):
                _local_review("sample", [{"lines": [[1, "private sample"]]}])
            connection.return_value.request.assert_called_once_with("GET", "/api/tags")

    def test_parser_handles_typescript_and_ignores_string_literals(self):
        with patch("multi_scan.shutil.which", wraps=__import__("shutil").which):
            findings, stats = scan_javascript(self.root, self.paths)
        if stats.get("unavailable"):
            self.skipTest("JavaScript parser dependencies are not installed")
        self.assertEqual(stats["scanned"], 1)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
