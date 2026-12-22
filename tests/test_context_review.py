from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from context_review import review


class ContextReviewTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        (self.root / "api.py").write_text("from accounts import owned_report\n")
        (self.root / "accounts.py").write_text("# Ownership controls are documented here.\n")

    def test_model_selects_related_file_and_only_observed_lines_are_returned(self):
        decisions = iter([
            {"read": {"file": "accounts.py", "start": 1}},
            {"evidence": [{"file": "accounts.py", "line": 1}, {"file": "accounts.py", "line": 8}]},
        ])
        result = review(self.root, "api.py", ["accounts.py"], lambda _: next(decisions))
        self.assertEqual([step["file"] for step in result["reads"]], ["api.py", "accounts.py"])
        self.assertEqual(result["evidence"], [{"file": "accounts.py", "line": 1}])

    def test_unapproved_paths_and_symlinks_remain_unread(self):
        (self.root / "shortcut.py").symlink_to(self.root / "accounts.py")
        for path, allowed in [("accounts.py", []), ("shortcut.py", ["shortcut.py"]), ("../foreign.py", ["../foreign.py"])]:
            with self.subTest(path=path):
                result = review(self.root, "api.py", allowed, lambda _: {"read": {"file": path, "start": 1}})
                self.assertEqual(result["status"], "not_verified")
                self.assertEqual(len(result["reads"]), 1)
