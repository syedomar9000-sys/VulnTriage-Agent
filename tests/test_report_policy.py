from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import create_app
from report_policy import ReportPolicy, audit_report_policy


class PolicyTest(TestCase):
    def test_dashboard_scan_separates_allowed_denied_and_unknown(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "report.py"
            path.write_text('def make_row(count, private_note, other):\n    return {"count": count, "note": private_note, "other": other}\n')
            policy = {"file": "report.py", "function": "make_row", "recipient": "analytics",
                      "fields": {"count": ["analytics"], "note": ["support"]}}
            with patch("api.local_model_config", return_value="stub"), patch(
                "api.build_repository_report", return_value={"summary": {}, "findings": []}
            ):
                response = TestClient(create_app(root, llm_only=True)).post(
                    "/api/scan", json={"all_chunks": True, "report_policy": policy})
            self.assertEqual(response.status_code, 201)
            result = response.json()["report"]["policy_review"]
            self.assertEqual([(x["field"], x["decision"]) for x in result["rows"]],
                             [("count", "allowed"), ("note", "not_allowed"), ("other", "unknown")])
            traversal = ReportPolicy(**{**policy, "file": "../report.py"})
            self.assertEqual(audit_report_policy(root, [path], traversal)["status"], "unavailable")

    def test_dynamic_return_is_not_guessed(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / "report.py"
            path.write_text("def make_row(fields):\n    return dict(fields)\n")
            policy = ReportPolicy(file="report.py", function="make_row", recipient="analytics", fields={})
            self.assertEqual(audit_report_policy(root, [path], policy)["status"], "not_established")
