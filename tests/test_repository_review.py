import json
from tempfile import TemporaryDirectory
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from fastapi.testclient import TestClient
from api import create_app
from llm_scan import GroqScanError, _groq_answer
from repository_review import apply_evidence_verdicts, build_repository_report, verify_report_evidence


class RepositoryReviewTests(TestCase):
    def test_all_files_and_long_file_chunks_are_visited(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / 'a.py').write_text('value = 1\n' * 73)
            (root / 'b.py').write_text('value = 2\n')
            (root / 'empty.py').write_text('\n')
            (root / 'noncode.pdf').write_text('not source')
            read = {}
            def decide(messages):
                item = json.loads(messages[-1]['content'])
                read.setdefault(item['source_file'], []).extend(x['line'] for x in item['numbered_source'])
                return {'findings': []}
            report = build_repository_report(root, root.iterdir(), 'stub', lambda _: decide)
            self.assertEqual(read, {'a.py': list(range(1, 74)), 'b.py': [1]})
            self.assertEqual(report['summary']['files_scanned'], 2)
            self.assertEqual(report['review_coverage']['files_eligible'], 3)
            self.assertEqual(report['review_coverage']['files_skipped'], ['empty.py'])
            self.assertEqual(report['review_coverage']['chunks_reviewed'], 4)

    def test_security_chunk_requests_exact_privacy_evidence(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "sample.py"
            source.write_text("display = None\n")

            def decide(messages):
                prompt = messages[0]["content"]
                self.assertIn("exact statement that emits or writes", prompt)
                self.assertIn("does not establish a disclosure by itself", prompt)
                return {"findings": []}

            build_repository_report(root, [source], "stub", lambda _: decide)

    def test_security_report_omits_declaration_only_evidence(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "sample.py"
            source.write_text("def show_note():\n    print(note)\n")

            def decide(messages):
                return {"findings": [
                    {"file": "sample.py", "line": line, "quote": quote, "severity": "low",
                     "title": "Privacy review candidate", "explanation": "Review output",
                     "remediation": "Avoid exposing private notes"}
                    for line, quote in ((1, "def show_note():"), (2, "print(note)"))
                ]}

            report = build_repository_report(root, [source], "stub", lambda _: decide)
            self.assertEqual([f["line"] for f in report["findings"]], [2])
            self.assertEqual(report["review_coverage"]["declaration_citations_omitted"], 1)
            self.assertEqual(report["summary"]["files_scanned"], 1)

    def test_chunk_keeps_more_than_two_valid_citations(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "sample.py"
            source.write_text("print(first)\nprint(second)\nprint(third)\n")

            def decide(messages):
                item = json.loads(messages[-1]["content"])
                self.assertIn("at most 6 possible", messages[0]["content"])
                return {"findings": [
                    {"file": "sample.py", "line": row["line"], "quote": row["text"],
                     "severity": "low", "title": "Fixture", "explanation": "Test evidence",
                     "remediation": "No change."}
                    for row in item["numbered_source"]
                ]}

            report = build_repository_report(root, [source], "stub", lambda _: decide)
            self.assertEqual([f["line"] for f in report["findings"]], [1, 2, 3])

    def test_opt_in_splits_only_full_chunks_and_merges_without_duplicates(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "sample.py"
            source.write_text("print(note)\n" * 47)
            def decide(messages):
                rows = json.loads(messages[-1]["content"])["numbered_source"]
                selected = rows[:6] if rows[0]["line"] == 1 else rows[:1]
                return {"findings": [
                    {"file": "sample.py", "line": row["line"], "quote": row["text"],
                     "severity": "low", "title": "Fixture", "explanation": "Test evidence",
                     "remediation": "No change."} for row in selected
                ]}
            report = build_repository_report(root, [source], "stub", lambda _: decide,
                                             split_full_chunks=True)
            lines = [f["line"] for f in report["findings"]]
            self.assertEqual(len(lines), len(set(lines)))
            self.assertIn(18, lines)
            self.assertEqual(report["review_coverage"]["chunks_split"], 2)
            self.assertEqual(report["review_coverage"]["chunks_reviewed"], 6)

    def test_opt_in_keeps_bounded_overfull_groq_response(self):
        response = {"read": None, "findings": [{"line": n} for n in range(7)]}
        with self.assertRaises(ValueError):
            _groq_answer(response, 6)
        self.assertEqual(len(_groq_answer(response, 6, truncate_full_chunk=True)["findings"]), 6)

    def test_api_full_review_combines_two_sources(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            for name in ('a.py', 'b.py'):
                (root / name).write_text('marker = "local test"\n')
            def decide(messages):
                item = json.loads(messages[-1]['content'])
                return {'findings': [{'file': item['source_file'], 'line': 1, 'quote': 'local test',
                    'severity': 'low', 'title': 'Test note', 'explanation': 'Test evidence',
                    'remediation': 'No change.'}]}
            with patch('api.local_model_config', return_value='stub'), patch(
                    'api.build_repository_report', side_effect=lambda root, files, model:
                    build_repository_report(root, files, model, lambda _: decide)):
                result = TestClient(create_app(root, llm_only=True)).post('/api/scan', json={'all_chunks': True})
            self.assertEqual(result.status_code, 201)
            entries = result.json()['report']['findings']
            self.assertEqual([f['file'] for f in entries], ['a.py', 'b.py'])
            self.assertEqual([f['id'] for f in entries], ['LLM-001', 'LLM-002'])

    def test_disagreed_finding_retains_evidence_separately(self):
        claims = [
            {"id": "supported", "severity": "medium", "file": "public.py", "line": 2},
            {"id": "disagreed", "severity": "high", "file": "internal.py", "line": 2,
             "code": ["    return {'note': private_note}"]},
            {"id": "uncertain", "severity": "low", "file": "other.py", "line": 3},
            {"id": "missing", "severity": "low", "file": "other.py", "line": 8},
        ]
        original = {"findings": claims, "summary": {"files_scanned": 3, "total_findings": 4}}
        report = apply_evidence_verdicts(original, {
            "supported": "supported", "disagreed": "unsupported", "uncertain": "uncertain",
        })
        self.assertEqual(report["summary"]["total_findings"], 1)
        self.assertEqual(report["summary"]["manual_review_count"], 3)
        self.assertEqual(report["summary"]["high"], 0)
        self.assertEqual(report["summary"]["files_scanned"], 3)
        self.assertEqual([f["id"] for f in report["findings"]], ["supported"])
        self.assertEqual([f["evidence_status"] for f in report["manual_review"]], [
            "unsupported", "uncertain", "not_checked",
        ])
        self.assertEqual(report["manual_review"][0]["code"], claims[1]["code"])
        self.assertEqual(report["manual_review"][0]["review_status"], "manual_review")
        self.assertEqual(len(original["findings"]), 4)

    def test_internal_replay_never_turns_disagreement_into_clean_report(self):
        candidate = {"id": "LLM-001", "file": "internal.py", "line": 2, "severity": "medium"}
        report = apply_evidence_verdicts(
            {"findings": [candidate], "summary": {"files_scanned": 1}},
            {"LLM-001": "unsupported"},
        )
        self.assertEqual(report["summary"]["total_findings"], 0)
        self.assertEqual(report["summary"]["manual_review_count"], 1)
        self.assertEqual(report["manual_review"][0]["line"], 2)

    def test_short_provider_wait_retries_only_the_interrupted_chunk(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            paths = [root / "a.py", root / "b.py"]
            for path in paths:
                path.write_text("value = 1\n")
            calls = []
            def decide(messages):
                name = json.loads(messages[-1]["content"])["source_file"]
                calls.append(name)
                if calls == ["a.py", "b.py"]:
                    raise GroqScanError(429, "3")
                return {"findings": []}
            with patch("repository_review.sleep") as sleep:
                report = build_repository_report(root, paths, "stub", lambda _: decide,
                                                 retry_short_cooldown=True)
            sleep.assert_called_once_with(4)
            self.assertEqual(calls, ["a.py", "b.py", "b.py"])
            self.assertEqual(report["summary"]["files_scanned"], 2)
            self.assertEqual(report["review_coverage"]["short_retries"], 1)

    def test_multiple_interrupted_chunks_resume_without_repeating_earlier_chunks(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            paths = [root / name for name in ("a.py", "b.py", "c.py")]
            for path in paths:
                path.write_text("value = 1\n")
            calls = []

            def decide(messages):
                name = json.loads(messages[-1]["content"])["source_file"]
                calls.append(name)
                if name != "a.py" and calls.count(name) == 1:
                    raise GroqScanError(429, "12")
                return {"findings": []}

            with patch("repository_review.sleep") as sleeper:
                report = build_repository_report(root, paths, "stub", lambda _: decide,
                                                 retry_short_cooldown=True)
            self.assertEqual(calls, ["a.py", "b.py", "b.py", "c.py", "c.py"])
            self.assertEqual([x.args for x in sleeper.call_args_list], [(13,), (13,)])
            self.assertEqual(report["review_coverage"]["cooldown_seconds"], 26)
            self.assertEqual(report["summary"]["files_scanned"], 3)

    def test_retry_wait_budget_is_shared_across_chunks(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            paths = [root / name for name in ("a.py", "b.py")]
            for path in paths:
                path.write_text("value = 1\n")
            seen = set()

            def decide(messages):
                name = json.loads(messages[-1]["content"])["source_file"]
                if name not in seen:
                    seen.add(name)
                    raise GroqScanError(429, "24")
                return {"findings": []}

            with patch("repository_review.sleep") as sleeper, self.assertRaises(GroqScanError):
                build_repository_report(root, paths, "stub", lambda _: decide,
                                        retry_short_cooldown=True)
            sleeper.assert_called_once_with(25)

    def test_long_provider_wait_is_returned_without_a_hidden_retry(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            source = root / "a.py"
            source.write_text("value = 1\n")
            def decide(_):
                raise GroqScanError(429, "35")
            with patch("repository_review.sleep") as sleep, self.assertRaises(GroqScanError):
                build_repository_report(root, [source], "stub", lambda _: decide,
                                        retry_short_cooldown=True)
            sleep.assert_not_called()

    def test_no_readable_source_is_a_folder_error(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "empty.py").write_text("\n")
            with patch("api.local_model_config", return_value="stub"):
                response = TestClient(create_app(root, llm_only=True)).post(
                    "/api/scan", json={"all_chunks": True})
            self.assertEqual(response.status_code, 400)
            self.assertIn("No readable eligible source", response.json()["detail"])

    def test_verifier_keeps_valid_verdicts_in_incomplete_batch(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            lines = [f"value_{n} = {n}" for n in range(1, 16)]
            (root / "example.py").write_text("\n".join(lines))
            entries = [
                {"id": str(i), "file": "example.py", "line": i, "code": [lines[i-1]],
                 "title": "Candidate", "explanation": "Example claim", "severity": "medium"}
                for i in (6, 7, 8)
            ]
            def complete(messages, _):
                claims = json.loads(messages[1]["content"])
                self.assertIn(12, [line["line"] for line in claims[0]["source"]])
                return {"decisions": [{"id": "6", "verdict": "supported"},
                                      {"id": "8", "verdict": "unsupported"},
                                      {"id": "invented", "verdict": "supported"}]}
            result = verify_report_evidence(root, {"findings": entries, "summary": {}}, complete)
            self.assertEqual([item["id"] for item in result["findings"]], ["6"])
            by_id = {item["id"]: item for item in result["manual_review"]}
            self.assertEqual(by_id["7"]["review_reason"], "missing_verdict")
            self.assertEqual(by_id["8"]["evidence_status"], "unsupported")

    def test_verifier_retries_same_batch_after_short_limit(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            (root / "example.py").write_text("print(private_note)\n")
            item = {"id": "one", "file": "example.py", "line": 1, "code": ["print(private_note)"],
                    "title": "Private note shown", "explanation": "Candidate", "severity": "medium"}
            calls = []
            def complete(messages, response_format):
                calls.append(messages)
                if len(calls) == 1:
                    raise GroqScanError(429, "3")
                return {"decisions": [{"id": "one", "verdict": "supported"}]}
            with patch("repository_review.sleep") as sleeper:
                result = verify_report_evidence(root, {"findings": [item], "summary": {}}, complete)
            sleeper.assert_called_once_with(4)
            self.assertEqual(calls[0], calls[1])
            self.assertEqual(result["summary"]["total_findings"], 1)

    def test_verifier_rate_limit_preserves_candidate_and_evidence(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            target = root / "notice.py"
            target.write_text("print(private_note)\n")
            item = {"id": "LLM-001", "file": "notice.py", "line": 1, "code": ["print(private_note)"],
                    "title": "Private note shown", "explanation": "Candidate", "severity": "medium"}
            def verify(_messages, _format):
                raise GroqScanError(429, "60")
            report = verify_report_evidence(root, {"findings": [item], "summary": {"files_scanned": 1}}, verify)
            self.assertEqual(report["summary"]["total_findings"], 0)
            self.assertEqual(report["summary"]["manual_review_count"], 1)
            self.assertEqual(report["manual_review"][0]["code"], item["code"])
            self.assertEqual(report["manual_review"][0]["evidence_status"], "not_checked")
            self.assertEqual(report["manual_review"][0]["review_reason"], "rate_limited")
