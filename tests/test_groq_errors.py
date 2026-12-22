import json
from pathlib import Path
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import patch
from fastapi.testclient import TestClient
from api import create_app
from llm_scan import GroqScanError
from review import ModelConfig


class GroqErrorTests(unittest.TestCase):
    def test_rate_limit_is_visible_and_creates_no_report(self):
        with TemporaryDirectory() as folder:
            model = ModelConfig("https://api.groq.com/openai/v1/chat/completions", "test", "test")
            with TestClient(create_app(Path(folder), model=model, llm_only=True, llm_groq_demo=True)) as client:
                with patch("api.build_llm_report", side_effect=GroqScanError(429, "12")), self.assertLogs("api", level="WARNING") as logs:
                    r = client.post("/api/scan", json={"repository": "."})
                self.assertEqual(r.status_code, 429)
                self.assertIn("Retry in 12 seconds", r.json()["detail"])
                self.assertEqual(r.headers["Retry-After"], "12")
                self.assertNotIn("report", r.json())
                self.assertIn("provider HTTP 429", logs.output[0])
                self.assertEqual(client.get("/api/scans").json()["scans"], [])


    def test_full_repo_resumes_after_cooldown_without_repeating_unchanged_source(self):
        for source_changed in (False, True):
            with self.subTest(source_changed=source_changed), TemporaryDirectory() as folder:
                root = Path(folder).resolve()
                first, second = root / "a.py", root / "b.py"
                first.write_text("value_a = 1\n")
                second.write_text("value_b = 2\n")
                model = ModelConfig("https://api.groq.com/openai/v1/chat/completions", "test", "test")
                clock, calls = [100.0], []

                def reviewer(messages):
                    name = json.loads(messages[-1]["content"])["source_file"]
                    calls.append(name)
                    if calls == ["a.py", "b.py"]:
                        raise GroqScanError(429, "60")
                    return {"findings": []}

                with patch("api.GroqDemoModel", return_value=reviewer), patch("api.monotonic", side_effect=lambda: clock[0]):
                    with TestClient(create_app(root, model=model, llm_only=True, llm_groq_demo=True)) as client:
                        payload = {"all_chunks": True, "focus": "quality"}
                        paused = client.post("/api/scan", json=payload)
                        self.assertEqual(paused.status_code, 429)
                        self.assertEqual(paused.headers["X-Scan-Saved-Chunks"], "1")
                        self.assertEqual(client.get("/api/scans").json()["scans"], [])
                        self.assertEqual(client.post("/api/scan", json=payload).status_code, 429)
                        self.assertEqual(calls, ["a.py", "b.py"])
                        if source_changed:
                            first.write_text("value_a = 3\n")
                        clock[0] += 61
                        resumed = client.post("/api/scan", json=payload)
                        self.assertEqual(resumed.status_code, 201)
                        self.assertEqual(resumed.json()["report"]["summary"]["files_scanned"], 2)
                        self.assertEqual(calls[2:], ["a.py", "b.py"] if source_changed else ["b.py"])
                        self.assertEqual(client.post("/api/scan", json=payload).status_code, 201)
                        self.assertEqual(calls[-2:], ["a.py", "b.py"])
