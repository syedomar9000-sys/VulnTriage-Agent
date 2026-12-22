import unittest
from unittest.mock import Mock

from benchmarks.evidence_verifier import verify


class EvidenceVerifierTests(unittest.TestCase):
    def test_no_claims_skips_second_request(self):
        call = Mock()
        self.assertEqual(verify("return value", [], call), {})
        call.assert_not_called()

    def test_second_pass_returns_only_verdict_for_existing_claim(self):
        claim = {"id": "one", "line": 1, "title": "Claim", "explanation": "Example"}
        call = Mock(return_value={"decisions": [{"id": "one", "verdict": "unsupported"}]})
        self.assertEqual(verify("return value", [claim], call), {"one": "unsupported"})
        call.return_value = {"decisions": [{"id": "invented", "verdict": "supported"}]}
        with self.assertRaisesRegex(ValueError, "invalid decision"):
            verify("return value", [claim], call)
