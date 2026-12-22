from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from fastapi.testclient import TestClient
from api import create_app
from llm_scan import build_llm_report, review_instructions
from repository_review import build_repository_report


class ScanFocusTests(TestCase):
    def test_repository_quality_keeps_contract_and_failure_path_instructions(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "sample.py"
            source.write_text("def example():\n    return 1\n")

            def fake_model(messages):
                prompt = messages[0]["content"]
                self.assertIn("Trace failure paths", prompt)
                self.assertIn("documented input precondition", prompt)
                self.assertIn("explicitly requires rejecting invalid inputs", prompt)
                self.assertNotIn("If a related source-code file", prompt)
                return {"findings": []}

            build_repository_report(root, [source], "test", lambda _: fake_model, focus="quality")
        self.assertNotIn("documented input precondition", review_instructions("security"))

    def test_quality_distinguishes_style_from_demonstrable_contract_failures(self):
        prompt = review_instructions("quality")
        self.assertIn("A function name alone is not a contract", prompt)
        self.assertIn("Do not report hypothetical performance costs", prompt)
        self.assertIn("performance finding needs a concrete workload", prompt)
        self.assertIn("actual mutation of caller data", prompt)
        self.assertNotIn("hypothetical performance costs", review_instructions("security"))

    def test_security_instructions_require_concrete_cookie_evidence(self):
        prompt = review_instructions("security", allow_related_reads=False)
        self.assertIn("concrete security-control failure", prompt)
        self.assertIn("honor flags set before", prompt)
        self.assertNotIn("Trace cookies", review_instructions("quality"))

    def test_quality_uses_distinct_analysis_and_report(self):
        with TemporaryDirectory() as temp:
            root=Path(temp)
            source=root/'source.py'
            source.write_text('result = 1\n')
            def fake_model(messages):
                self.assertIn('correctness or reliability', messages[0]['content'])
                return {'findings': []}
            def report(p, paths, model, **options):
                self.assertEqual(options, {'focus': 'quality'})
                return build_llm_report(p, paths, model, lambda _: fake_model, **options)
            with patch('api.local_model_config', return_value='test'), patch('api.build_llm_report', side_effect=report):
                r=TestClient(create_app(root,llm_only=True)).post('/api/scan',json={'focus':'quality'})
            self.assertEqual(r.status_code,201)
            self.assertIn('Code quality review',r.json()['report']['project']['description'])

    def test_invalid_focus_rejected(self):
        r=TestClient(create_app(Path('.'),llm_only=True)).post('/api/scan',json={'focus':'unknown'})
        self.assertEqual(r.status_code,422)
