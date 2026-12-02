import unittest

from modecrypt.core.assessment import assess


class AssessmentTests(unittest.TestCase):
    def test_missing_mode_is_unverified(self):
        result = assess({})
        self.assertIsNone(result.mode)
        self.assertEqual(result.status, "UNVERIFIED")

    def test_other_known_mode_is_pending(self):
        result = assess({"mode": " GCM "})
        self.assertEqual(result.mode, "GCM")
        self.assertEqual(result.status, "PENDING")
        self.assertEqual(result.findings, ())

    def test_unrecognized_mode_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "mode must be one of"):
            assess({"mode": "AES"})

    def test_cbc_passes_with_complete_positive_evidence(self):
        result = assess({
            "mode": "cbc",
            "authenticated_before_decryption": True,
            "uniform_decryption_errors": True,
            "regular_user_denied_admin_access": True,
        })
        self.assertEqual(result.mode, "CBC")
        self.assertEqual(result.status, "PASS")
        self.assertEqual([finding.status for finding in result.findings], ["PASS"] * 3)

    def test_cbc_reports_missing_evidence(self):
        result = assess({"mode": "CBC", "uniform_decryption_errors": None})
        self.assertEqual(result.status, "UNVERIFIED")
        self.assertEqual([finding.status for finding in result.findings], ["UNVERIFIED"] * 3)

    def test_cbc_failure_takes_precedence_over_missing_evidence(self):
        result = assess({"mode": "CBC", "regular_user_denied_admin_access": False})
        self.assertEqual(result.status, "FAIL")
        self.assertEqual(result.findings[2].status, "FAIL")

    def test_cbc_rejects_non_boolean_evidence(self):
        for value in ("true", 1, []):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ValueError, "uniform_decryption_errors"),
            ):
                assess({"mode": "CBC", "uniform_decryption_errors": value})
