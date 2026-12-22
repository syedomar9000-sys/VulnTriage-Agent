from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient
from api import create_app
from report_privacy import protect_llm_report

class ReportPrivacyTest(TestCase):
    def test_new_scan_and_export_do_not_expose_raw_evidence(self):
        item = {"id":"LLM-001","line":9,"file":"report.py","severity":"high",
                "title":"Sensitive data for Example Person","explanation":"Example Person at 42 Sample Road",
                "code":["phone = '+1 202 555 0199'"],"vulnerable_line":1,
                "triage":{"score":65,"recommendation":"Do not print example@example.com"}}
        raw = {"project":{"title":"Fixtures","description":"Review"},"generated_at":"2026-12-21",
               "summary":{"files_scanned":1,"total_findings":0},"findings":[],"manual_review":[item]}
        with TemporaryDirectory() as directory:
            with patch("api.local_model_config",return_value="stub"), patch("api.build_repository_report",return_value=raw):
                with TestClient(create_app(Path(directory),llm_only=True)) as client:
                    result=client.post("/api/scan",json={"all_chunks":True})
                    self.assertEqual(result.status_code,201)
                    downloaded=client.get("/api/report/"+result.json()["id"])
                    self.assertEqual(downloaded.status_code,200)
        for response in (result,downloaded):
            for value in ("Example Person","42 Sample Road","555 0199","example@example.com"):
                self.assertNotIn(value,response.text)
        rendered = downloaded.json()["manual_review"][0]
        self.assertEqual((rendered["file"], rendered["line"], rendered["code"]),("report.py",9,[]))
        self.assertEqual(protect_llm_report(raw)["manual_review"][0]["title"],"Possible privacy issue")
