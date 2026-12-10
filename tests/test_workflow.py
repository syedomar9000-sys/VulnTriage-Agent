import json
from pathlib import Path
from tempfile import TemporaryDirectory
from textwrap import dedent
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from api import create_app
from review import ModelConfig
from vulnerability_scanner import detect_vulnerabilities, scan_sources


class ExpandedScannerTests(unittest.TestCase):
    def test_trace_through_relative_import(self):
        sources = {
            Path("project/views.py"): "from .helpers import read as read_value\neval(read_value())\n",
            Path("project/helpers.py"): "def read():\n    return input()\n",
        }
        finding, = scan_sources(sources)[Path("project/views.py")]
        trace = finding["taint_trace"]
        self.assertEqual([step["kind"] for step in trace], ["source", "return", "sink"])
        self.assertEqual(trace[0]["location"], "project/helpers.py:2")
        self.assertEqual(trace[-1]["location"], "project/views.py:2")

    def test_argument_trace_reaches_imported_sink(self):
        sources = {
            Path("entry.py"): "import worker as actions\nactions.handle(input())\n",
            Path("worker.py"): "import os as commands\ndef handle(value):\n    commands.system(value)\n",
        }
        finding, = scan_sources(sources)[Path("worker.py")]
        self.assertEqual(finding["cwe"], "CWE-78")
        self.assertEqual(finding["taint_trace"][0]["location"], "entry.py:2")

    def test_additional_rules_and_safe_variants(self):
        source = dedent("""
            import hashlib as hashes
            import subprocess as process
            import yaml as y
            from pickle import loads
            process.run(args, shell=True)
            process.run(args, shell=False)
            hashes.md5(data)
            hashes.sha256(data)
            loads(data)
            y.load(data, Loader=y.SafeLoader)
            cursor.execute(f"SELECT id FROM example WHERE owner = {owner}")
            cursor.execute("SELECT id FROM example WHERE owner = ?", (owner,))
        """)
        findings = detect_vulnerabilities(source, Path("example.py"))
        self.assertEqual([item["cwe"] for item in findings], ["CWE-78", "CWE-328", "CWE-502", "CWE-89"])

    def test_request_arguments_are_a_taint_source(self):
        source = "from flask import request as req\ncommand = req.args.get('command')\neval(command)"
        finding, = detect_vulnerabilities(source, Path("example.py"))
        self.assertEqual(finding["taint_trace"][0]["label"], "Read untrusted flask.request.args")

    def test_numeric_conversion_drops_text_taint_but_keeps_the_rule_match(self):
        source = "number = int(input())\neval(str(number))\n"
        finding, = detect_vulnerabilities(source, Path("example.py"))
        self.assertEqual(finding["cwe"], "CWE-95")
        self.assertNotIn("taint_trace", finding)

    def test_sql_parameters_do_not_count_as_taint_in_the_query(self):
        source = 'cursor.execute(f"SELECT {column} FROM example WHERE owner = ?", (input(),))'
        finding, = detect_vulnerabilities(source, Path("example.py"))
        self.assertEqual(finding["cwe"], "CWE-89")
        self.assertNotIn("taint_trace", finding)


class ReviewWorkflowTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "example.py"
        self.source = '# Example\n"""Demo."""\nfrom __future__ import annotations\nreader = input()\nresult = eval(reader)'
        self.path.write_text(self.source)
        self.client = TestClient(create_app(self.root))

    def scan(self, client=None):
        client = self.client if client is None else client
        response = client.post("/api/scan", json={"repository": "."})
        self.assertEqual(response.status_code, 201)
        scan = response.json()
        finding, = scan["report"]["findings"]
        return scan, f'/api/scan/{scan["id"]}/findings/{finding["id"]}'

    def test_scan_review_approve_and_export(self):
        scan, url = self.scan()
        self.assertEqual(self.client.get(url + "/patch").status_code, 409)
        self.assertEqual(self.client.post(url + "/patch/approve", json={"checksum": "0" * 64}).status_code, 409)
        preview_response = self.client.post(url + "/patch", json={"strategy": "literal_eval"})
        self.assertEqual(preview_response.status_code, 200)
        preview = preview_response.json()
        self.assertIn("+import ast as _vulntriage_ast", preview["diff"])
        self.assertIn("+result = _vulntriage_ast.literal_eval(reader)", preview["diff"])
        self.assertIn("No newline at end of file", preview["diff"])
        self.assertEqual(len(preview["checks"]), 2)
        self.assertEqual(self.client.get(url + "/patch").status_code, 409)
        approved = self.client.post(url + "/patch/approve", json={"checksum": preview["checksum"]})
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(self.client.get(url + "/patch").text, preview["diff"])
        report = self.client.get(f'/api/report/{scan["id"]}').json()
        self.assertEqual(report["findings"][0]["patch_status"], "approved")
        self.assertEqual(self.path.read_text(), self.source)

    def test_refuses_a_stale_snapshot(self):
        _, url = self.scan()
        preview = self.client.post(url + "/patch", json={"strategy": "literal_eval"}).json()
        self.path.write_text(self.source + "\n# edited")
        response = self.client.post(url + "/patch/approve", json={"checksum": preview["checksum"]})
        self.assertEqual(response.status_code, 409)

    def test_root_containment(self):
        for repository in ("..", str(self.root.parent)):
            with self.subTest(repository=repository):
                response = self.client.post("/api/scan", json={"repository": repository})
                self.assertEqual(response.status_code, 400)

    def test_absolute_path_inside_scan_root(self):
        response = self.client.post("/api/scan", json={"repository": str(self.root)})
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["report"]["summary"]["files_scanned"], 1)

    def test_pasted_absolute_path_with_leading_dot(self):
        response = self.client.post("/api/scan", json={"repository": "." + str(self.root)})
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["report"]["summary"]["files_scanned"], 1)

    def test_dot_prefixed_path_preserves_existing_relative_folders(self):
        nested = self.root / str(self.root).lstrip("/")
        nested.mkdir(parents=True)
        response = self.client.post("/api/scan", json={"repository": "." + str(self.root)})
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["report"]["summary"]["files_scanned"], 0)

    def test_dot_prefixed_paste_cannot_escape_scan_root(self):
        response = self.client.post("/api/scan", json={"repository": "." + str(self.root.parent)})
        self.assertEqual(response.status_code, 404)

    def test_local_dashboard_switches_repositories(self):
        with TemporaryDirectory() as directory:
            other = Path(directory)
            (other / "second.py").write_text("value = 42\n")
            client = TestClient(create_app(self.root, local_paths=True), base_url="http://localhost", client=("127.0.0.1", 50000))
            self.assertTrue(client.get("/api/health").json()["local_paths"])
            first_scan, _ = self.scan(client)
            response = client.post("/api/scan", json={"repository": str(other)})
            self.assertEqual(response.status_code, 201)
            second_scan = response.json()
            self.assertEqual(second_scan["report"]["project"]["title"], other.name)
            self.assertEqual(second_scan["report"]["summary"]["files_scanned"], 1)
            self.assertEqual(second_scan["report"]["summary"]["total_findings"], 0)
            self.assertNotEqual(first_scan["id"], second_scan["id"])
            self.assertEqual(client.get(f'/api/report/{first_scan["id"]}').json(), first_scan["report"])

    def test_local_dashboard_rejects_non_loopback_host_and_client(self):
        app = create_app(self.root, local_paths=True)
        for hostname, peer in (("outside.example", "127.0.0.1"), ("localhost", "192.0.2.1")):
            with self.subTest(hostname=hostname, peer=peer):
                client = TestClient(app, base_url=f"http://{hostname}", client=(peer, 50000))
                response = client.post("/api/scan", json={"repository": str(self.root)})
                self.assertEqual(response.status_code, 403)

    def test_yaml_preview_and_no_model_key(self):
        self.path.write_text("import yaml as y\ny.load(payload)\n")
        _, url = self.scan()
        self.assertEqual(self.client.post(url + "/triage", json={}).status_code, 503)
        preview = self.client.post(url + "/patch", json={"strategy": "yaml_safe_load"})
        self.assertEqual(preview.status_code, 200)
        self.assertIn("+_vulntriage_yaml.safe_load(payload)", preview.json()["diff"])

    @patch("review.HTTPSConnection")
    def test_model_gets_metadata_only_and_suggestion_is_restricted(self, connection):
        client = TestClient(create_app(self.root, model=ModelConfig("https://model.example/review", "stub", "test-key")))
        scan, url = self.scan(client)
        self.assertTrue(scan["ai_enabled"])
        transport = connection.return_value
        provider = transport.getresponse.return_value
        provider.status = 200
        provider.read.return_value = json.dumps({"choices": [{"message": {"content": json.dumps({
            "assessment": "Review the parsing contract.",
            "verification": "Exercise valid literals and rejected nonliteral input.",
            "priority": "soon",
            "patch_strategy": "yaml_safe_load",
        })}}]}).encode()
        response = client.post(url + "/triage", json={})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["ai_review"]["patch_strategy"], "manual")
        payload = json.loads(transport.request.call_args.args[2])
        sent = json.loads(payload["messages"][1]["content"])
        self.assertEqual(sent["patch_strategies"], ["literal_eval"])
        self.assertNotIn("reader", json.dumps(sent))
        self.assertNotIn("example.py", json.dumps(sent))


if __name__ == "__main__":
    unittest.main()
