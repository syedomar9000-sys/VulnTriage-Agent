from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient
from unittest.mock import patch
from api import create_app
from llm_scan import SOURCE_EXTENSIONS, build_llm_report
from multi_scan import candidates


class SourceSelectionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.allowed = {"a.py", "index.HTML", "style.css", "App.java", "main.c", "part.cpp", "header.hpp", "view.tsx"}
        for name in self.allowed | {"book.pdf", "image.png", "data.csv", "readme.md", ".env", "private_key.py"}:
            (self.root / name).write_text("example source text\n")
        (self.root / "alias.py").symlink_to(self.root / "book.pdf")

    def test_run_scan_only_collects_allowed_source(self):
        client = TestClient(create_app(self.root, llm_only=True))
        def inspect(root, paths, model):
            self.assertEqual({p.name for p in paths}, self.allowed)
            return {"project": {"title": "test"}, "findings": [], "summary": {}}
        with patch("api.local_model_config", return_value="test"), patch("api.build_llm_report", side_effect=inspect):
            response = client.post("/api/scan", json={"repository": "."})
        self.assertEqual(response.status_code, 201)

    def test_related_cpp_allowed(self):
        outputs = iter([{"read": {"file": "part.cpp", "start": 1}}, {"findings": []}])
        def model(messages):
            self.assertNotIn("book.pdf", str(messages))
            return next(outputs)
        result = build_llm_report(self.root, candidates(self.root, extensions=SOURCE_EXTENSIONS),
                                  "test", lambda _: model)
        self.assertEqual(result["summary"]["files_scanned"], 2)

    def test_related_pdf_denied(self):
        with self.assertRaisesRegex(ValueError, "invalid or unapproved"):
            build_llm_report(self.root, self.root.iterdir(), "test",
                             lambda _: lambda _: {"read": {"file": "book.pdf", "start": 1}})
