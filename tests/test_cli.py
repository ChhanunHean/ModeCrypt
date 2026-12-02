import base64
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock
from unittest.mock import patch

from modecrypt.attacks.cbc.http_oracle import HttpOracleConfig
from modecrypt.attacks.cbc.oracle_detector import OracleDetection
from modecrypt.cli import decode_token, main


class CLITests(unittest.TestCase):
    def test_website_alone_leaves_mode_unverified(self):
        output = StringIO()
        with redirect_stdout(output):
            status = main(["assess", "https://app.example.com"])

        self.assertEqual(status, 0)
        self.assertIn("Mode       Unknown", output.getvalue())
        self.assertIn("Result     UNVERIFIED", output.getvalue())

    def test_cbc_evidence_produces_report(self):
        evidence = '{"mode":"CBC","regular_user_denied_admin_access":false}'
        output = StringIO()
        with patch.object(Path, "read_text", return_value=evidence), redirect_stdout(output):
            status = main(["assess", "https://app.example.com", "--evidence", "cbc.json"])

        self.assertEqual(status, 0)
        self.assertIn("Mode       CBC", output.getvalue())
        self.assertIn("FAIL       Regular user denied admin-only access", output.getvalue())
        self.assertIn("Result     FAIL", output.getvalue())

    def test_invalid_url_is_a_usage_error(self):
        with (
            redirect_stderr(StringIO()) as errors,
            self.assertRaises(SystemExit) as result,
        ):
            main(["assess", "app.example.com"])

        self.assertEqual(result.exception.code, 2)
        self.assertIn("website URL", errors.getvalue())

    def test_invalid_evidence_is_a_usage_error(self):
        with (
            patch.object(Path, "read_text", return_value="[]"),
            redirect_stderr(StringIO()) as errors,
            self.assertRaises(SystemExit) as result,
        ):
            main(["assess", "https://app.example.com", "--evidence", "cbc.json"])

        self.assertEqual(result.exception.code, 2)
        self.assertIn("evidence file must contain a JSON object", errors.getvalue())

    def test_decode_token_supports_common_encodings(self):
        raw = bytes(range(16))
        self.assertEqual(decode_token(raw.hex(), "hex"), raw)
        self.assertEqual(decode_token(base64.b64encode(raw).decode(), "base64"), raw)
        self.assertEqual(
            decode_token(base64.urlsafe_b64encode(raw).decode().rstrip("="), "base64url"),
            raw,
        )

    def test_cbc_probe_requires_authorization(self):
        with (
            redirect_stderr(StringIO()) as errors,
            self.assertRaises(SystemExit) as result,
        ):
            main(["cbc", "probe", "oracle.json", "--token", "AAAA"])

        self.assertEqual(result.exception.code, 2)
        self.assertIn("--authorized", errors.getvalue())

    def test_cbc_probe_reports_detection_evidence(self):
        config = HttpOracleConfig.from_mapping(
            {"url": "https://app.example.com/api/validate", "token_location": "json"}
        )
        detection = OracleDetection(
            verdict="PADDING_ORACLE",
            probes=12,
            valid_accepted=3,
            invalid_accepted=0,
            attempts=3,
            evidence=("valid sample accepted 3/3 times",),
        )
        output = StringIO()
        with (
            patch("modecrypt.cli.HttpOracleConfig.from_json_file", return_value=config),
            patch("modecrypt.cli.HttpPaddingOracle"),
            patch("modecrypt.cli.detect_padding_oracle", return_value=detection),
            redirect_stdout(output),
        ):
            status = main(
                [
                    "cbc",
                    "probe",
                    "oracle.json",
                    "--token",
                    "A" * 44,
                    "--authorized",
                ]
            )

        self.assertEqual(status, 0)
        report = output.getvalue()
        self.assertIn("Website    https://app.example.com", report)
        self.assertIn("Mode       CBC", report)
        self.assertIn("Verdict    PADDING_ORACLE", report)
        self.assertIn("Evidence   valid sample accepted 3/3 times", report)

    def test_cbc_forge_requires_authorization(self):
        with (
            redirect_stderr(StringIO()) as errors,
            self.assertRaises(SystemExit) as result,
        ):
            main(["cbc", "forge", "oracle.json", "--payload", "x"])

        self.assertEqual(result.exception.code, 2)
        self.assertIn("--authorized", errors.getvalue())

    def test_cbc_forge_success_writes_report(self):
        config = HttpOracleConfig.from_mapping(
            {"url": "https://app.example.com/api/validate", "token_location": "json"}
        )
        attack = _fake_attack(b"\xab" * 16)
        oracle = _fake_oracle(200, b'{"status":"ok"}')

        with tempfile.TemporaryDirectory() as directory:
            report_path = Path(directory) / "report.json"
            output = StringIO()
            with (
                patch("modecrypt.cli.HttpOracleConfig.from_json_file", return_value=config),
                patch("modecrypt.cli.HttpPaddingOracle", return_value=oracle),
                patch("modecrypt.cli.PaddingOracleAttack", return_value=attack),
                patch(
                    "modecrypt.cli._http_get_with_cookie",
                    return_value=(200, b"<h1>Admin Vault</h1>"),
                ),
                redirect_stdout(output),
            ):
                status = main(
                    [
                        "cbc",
                        "forge",
                        "oracle.json",
                        "--payload",
                        '{"admin":1}',
                        "--verify-url",
                        "https://app.example.com/dashboard",
                        "--verify-marker",
                        "Admin Vault",
                        "--report",
                        str(report_path),
                        "--authorized",
                    ]
                )

            self.assertEqual(status, 0)
            report = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(report["outcome"], "SUCCESS")
            self.assertEqual(report["forged_token"], (b"\xab" * 16).hex())
            self.assertEqual(report["payload"], '{"admin":1}')
            self.assertIn("verify marker found", " ".join(report["observed_evidence"]))

        self.assertIn("Result     SUCCESS", output.getvalue())

    def test_cbc_forge_missing_verify_marker_fails(self):
        config = HttpOracleConfig.from_mapping(
            {"url": "https://app.example.com/api/validate", "token_location": "json"}
        )
        attack = _fake_attack(b"\x00" * 16)
        oracle = _fake_oracle(403, b"valid padding, bad content")

        output = StringIO()
        with (
            patch("modecrypt.cli.HttpOracleConfig.from_json_file", return_value=config),
            patch("modecrypt.cli.HttpPaddingOracle", return_value=oracle),
            patch("modecrypt.cli.PaddingOracleAttack", return_value=attack),
            patch(
                "modecrypt.cli._http_get_with_cookie",
                return_value=(200, b"<h1>Login</h1>"),
            ),
            redirect_stdout(output),
        ):
            status = main(
                [
                    "cbc",
                    "forge",
                    "oracle.json",
                    "--payload",
                    "x",
                    "--verify-url",
                    "https://app.example.com/dashboard",
                    "--verify-marker",
                    "Admin Vault",
                    "--authorized",
                ]
            )

        self.assertEqual(status, 1)
        self.assertIn("Result     FAILED", output.getvalue())

    def test_cbc_forge_without_verify_url_is_unverified(self):
        config = HttpOracleConfig.from_mapping(
            {"url": "https://app.example.com/api/validate", "token_location": "json"}
        )
        attack = _fake_attack(b"\x01" * 16)
        oracle = _fake_oracle(400, b"bad padding")

        output = StringIO()
        with (
            patch("modecrypt.cli.HttpOracleConfig.from_json_file", return_value=config),
            patch("modecrypt.cli.HttpPaddingOracle", return_value=oracle),
            patch("modecrypt.cli.PaddingOracleAttack", return_value=attack),
            redirect_stdout(output),
        ):
            status = main(
                ["cbc", "forge", "oracle.json", "--payload", "x", "--authorized"]
            )

        self.assertEqual(status, 1)
        self.assertIn("Result     UNVERIFIED", output.getvalue())


def _fake_oracle(status: int, body: bytes):
    oracle = mock.Mock()
    oracle.fetch.return_value = (status, body)
    return oracle


def _fake_attack(forged: bytes):
    attack = mock.Mock()
    attack.encrypt_token.return_value = forged
    attack.probes = 1
    return attack
