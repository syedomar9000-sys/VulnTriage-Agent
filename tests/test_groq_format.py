import json
import unittest
from llm_scan import GROQ_REPORT_FORMAT, _groq_answer, _groq_messages


class GroqFormatTests(unittest.TestCase):
    def test_strict_schema(self):
        config = GROQ_REPORT_FORMAT["json_schema"]
        self.assertTrue(config["strict"])
        self.assertEqual(set(config["schema"]["required"]), {"read", "findings"})
        self.assertFalse(config["schema"]["additionalProperties"])

    def test_final_report(self):
        self.assertEqual(_groq_answer({"read": None, "findings": []}), {"findings": []})

    def test_read_request(self):
        read = {"file": "account.py", "start": 1}
        self.assertEqual(_groq_answer({"read": read, "findings": []}), {"read": read})

    def test_reject_mixed_response(self):
        with self.assertRaises(ValueError):
            _groq_answer({"read": {"file": "account.py", "start": 1}, "findings": [{}]})


    def test_follow_up_sends_both_windows_without_synthetic_assistant_message(self):
        first = {"source_file": "main.py", "numbered_source": [{"line": 1, "text": "example"}]}
        second = {"source_file": "related.py", "numbered_source": [{"line": 1, "text": "example"}]}
        payload = _groq_messages([
            {"role": "system", "content": "Read only"},
            {"role": "user", "content": json.dumps(first)},
            {"role": "assistant", "content": '{"read":{"file":"related.py","start":1}}'},
            {"role": "user", "content": json.dumps(second)},
        ])
        self.assertEqual([m["role"] for m in payload], ["system", "user"])
        self.assertEqual(json.loads(payload[1]["content"])["source_excerpts"], [first, second])
