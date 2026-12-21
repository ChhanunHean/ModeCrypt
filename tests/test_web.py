import json
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from tempfile import TemporaryDirectory

from modecrypt import web


class WebConsoleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        oracle_path = root / "oracle.json"
        oracle_path.write_text(
            json.dumps(
                {
                    "url": "https://app.example.com/api/validate",
                    "method": "POST",
                    "token_location": "json",
                    "token_name": "token",
                    "token_encoding": "hex",
                    "accepted_status": [200, 403],
                }
            ),
            encoding="utf-8",
        )
        self.report_path = root / "report.json"
        self.gcm_oracle_path = root / "gcm-oracle.json"
        self.gcm_oracle_path.write_text(
            json.dumps(
                {
                    "url": "https://gcm.example.com/check",
                    "encoding": "hex",
                    "nonce_field": "nonce",
                    "ciphertext_field": "ciphertext",
                    "tag_field": "tag",
                    "accepted_status": [200],
                }
            ),
            encoding="utf-8",
        )
        self.gcm_report_path = root / "gcm-report.json"
        settings = web.Settings(
            oracle_path=oracle_path,
            report_path=self.report_path,
            gcm_oracle_path=self.gcm_oracle_path,
            gcm_report_path=self.gcm_report_path,
        )
        self.settings = settings
        self.server = web.create_server("127.0.0.1", 0, settings)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.tmp.cleanup()

    def request(self, method, path, body=None, headers=None):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_homepage_is_served_at_root(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("Choose a mode to explore", text)
        self.assertIn("Cipher Block Chaining", text)
        self.assertIn("Galois/Counter Mode", text)
        self.assertIn("Electronic Codebook", text)
        self.assertIn("Cipher Feedback", text)
        self.assertNotIn("CTR", text)
        self.assertNotIn("OFB", text)
        self.assertIn('href="/cbc"', text)
        self.assertIn('href="/gcm"', text)
        self.assertIn('href="/ecb"', text)
        self.assertIn('href="/cfb"', text)
        self.assertEqual(text.count('class="mode-card mode-card-available"'), 4)
        self.assertEqual(text.count('class="mode-card mode-card-locked"'), 0)
        self.assertEqual(text.count('aria-disabled="true"'), 0)

    def test_ecb_console_is_served_at_ecb(self):
        status, body = self.request("GET", "/ecb")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("ECB analysis console", text)
        self.assertIn("Back to Home", text)
        self.assertIn('href="/"', text)

    def test_cfb_console_is_served_at_cfb(self):
        status, body = self.request("GET", "/cfb")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("CFB analysis console", text)
        self.assertIn("Back to Home", text)
        self.assertIn('href="/"', text)

    def test_ecb_detect_action(self):
        repeated = "00112233445566778899aabbccddeeff" * 4
        status, body = self.request(
            "POST",
            "/api/ecb/detect",
            body=json.dumps({"authorized": True, "ciphertext_hex": repeated}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["mode"], "ECB")
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertGreater(result["details"]["duplicate_blocks"], 0)

    def test_ecb_recover_action(self):
        status, body = self.request(
            "POST",
            "/api/ecb/recover",
            body=json.dumps({"authorized": True, "secret": "abc123", "prefixed": False}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertEqual(result["details"]["recovered"], "abc123")

    def test_ecb_forge_action(self):
        status, body = self.request(
            "POST",
            "/api/ecb/forge",
            body=json.dumps({"authorized": True, "target_role": "admin"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertEqual(result["details"]["fields"]["role"], "admin")

    def test_cfb_forge_action(self):
        status, body = self.request(
            "POST",
            "/api/cfb/forge",
            body=json.dumps({"authorized": True, "username": "guest"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertIs(result["details"]["admin_before"], False)
        self.assertIs(result["details"]["admin_after"], True)

    def test_cfb_analyze_action(self):
        status, body = self.request(
            "POST",
            "/api/cfb/analyze",
            body=json.dumps(
                {"authorized": True, "plaintext": "A" * 16 + "B" * 16 + "C" * 16, "flip_index": 2}
            ),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertGreater(result["details"]["next_block_corrupted_bytes"], 0)

    def test_cfb_auth_action(self):
        status, body = self.request(
            "POST",
            "/api/cfb/auth",
            body=json.dumps({"authorized": True, "username": "guest"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        result = json.loads(body)
        self.assertEqual(result["outcome"], "SUCCESS")
        self.assertIs(result["details"]["rejected"], True)

    def test_lab_action_requires_authorization(self):
        status, body = self.request(
            "POST",
            "/api/cfb/forge",
            body=json.dumps({"username": "guest"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertIn("authorization", json.loads(body)["error"])

    def test_ecb_detect_rejects_invalid_hex(self):
        status, body = self.request(
            "POST",
            "/api/ecb/detect",
            body=json.dumps({"authorized": True, "ciphertext_hex": "zzzz"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("hex", json.loads(body)["error"])

    def test_gcm_console_is_served_at_gcm(self):
        status, body = self.request("GET", "/gcm")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("GCM analysis console", text)
        self.assertIn("Back to Home", text)
        self.assertIn('href="/"', text)

    def test_gcm_config_describes_the_oracle(self):
        status, body = self.request("GET", "/api/gcm/config")
        self.assertEqual(status, 200)
        config = json.loads(body)
        self.assertEqual(config["target"], "https://gcm.example.com")
        self.assertEqual(config["encoding"], "hex")
        self.assertEqual(config["accepted_status"], [200])
        self.assertEqual(config["report_path"], str(self.gcm_report_path.resolve()))

    def test_gcm_report_is_missing_before_a_run(self):
        status, body = self.request("GET", "/api/gcm/report")
        self.assertEqual(status, 404)
        self.assertIn("no GCM report", json.loads(body)["error"])

    def test_gcm_job_requires_authorization(self):
        status, body = self.request(
            "POST",
            "/api/gcm/auth",
            body=json.dumps({"samples": []}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertIn("authorization", json.loads(body)["error"])

    def test_gcm_job_rejects_invalid_oracle_override(self):
        status, body = self.request(
            "POST",
            "/api/gcm/auth",
            body=json.dumps(
                {
                    "authorized": True,
                    "oracle": {"url": "not-a-url"},
                    "samples": [],
                }
            ),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("http", json.loads(body)["error"])

    def test_cbc_console_is_served_at_cbc(self):
        status, body = self.request("GET", "/cbc")
        self.assertEqual(status, 200)
        text = body.decode("utf-8")
        self.assertIn("CBC attack console", text)
        self.assertIn("Back to Home", text)
        self.assertIn('href="/"', text)

    def test_stylesheet_is_served(self):
        status, body = self.request("GET", "/static/style.css")
        self.assertEqual(status, 200)
        self.assertIn(b"--accent", body)

    def test_homepage_stylesheet_is_served(self):
        status, body = self.request("GET", "/static/home.css")
        self.assertEqual(status, 200)
        self.assertIn(b"grid-template-columns: repeat(2", body)
        self.assertIn(b"@media", body)

    def test_config_describes_the_oracle(self):
        status, body = self.request("GET", "/api/config")
        self.assertEqual(status, 200)
        config = json.loads(body)
        self.assertEqual(config["target"], "https://app.example.com")
        self.assertEqual(config["token_encoding"], "hex")
        self.assertEqual(config["accepted_status"], [200, 403])
        self.assertEqual(config["report_path"], str(self.report_path.resolve()))

    def test_status_is_idle_before_any_job(self):
        status, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"state": "idle"})

    def test_job_requires_authorization(self):
        status, body = self.request(
            "POST",
            "/api/forge",
            body=json.dumps({"payload": "x"}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)
        self.assertIn("authorization", json.loads(body)["error"])

    def test_job_requires_json_content_type(self):
        status, _body = self.request(
            "POST",
            "/api/probe",
            body="token=",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 415)

    def test_invalid_json_body_is_rejected(self):
        status, _body = self.request(
            "POST",
            "/api/forge",
            body="{not json",
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)

    def test_job_rejects_invalid_oracle_override(self):
        status, body = self.request(
            "POST",
            "/api/forge",
            body=json.dumps({"authorized": True, "oracle": {"url": "not-a-url"}}),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertIn("http", json.loads(body)["error"])

    def test_report_is_missing_before_a_run(self):
        status, body = self.request("GET", "/api/report")
        self.assertEqual(status, 404)
        self.assertIn("no report", json.loads(body)["error"])

    def test_report_can_be_downloaded(self):
        self.report_path.write_text('{"outcome": "SUCCESS"}', encoding="utf-8")
        status, body = self.request("GET", "/api/report?download=1")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["outcome"], "SUCCESS")

    def test_unknown_path_returns_404(self):
        status, _body = self.request("GET", "/nope")
        self.assertEqual(status, 404)


class WebHelperTests(unittest.TestCase):
    def test_website_of_strips_the_path(self):
        self.assertEqual(
            web._website_of("https://app.example.com/a/b?c=1"),
            "https://app.example.com",
        )

    def test_clamp_workers_keeps_values_in_range(self):
        self.assertEqual(web._clamp_workers(0), 1)
        self.assertEqual(web._clamp_workers(8), 8)
        self.assertEqual(web._clamp_workers(999), web.MAX_WORKERS)
        self.assertEqual(web._clamp_workers("not a number"), 8)

    def test_positive_int_falls_back_for_invalid_status(self):
        self.assertEqual(web._positive_int(200, default=200), 200)
        self.assertEqual(web._positive_int("403", default=200), 403)
        self.assertEqual(web._positive_int(42, default=200), 200)
        self.assertEqual(web._positive_int(None, default=200), 200)

    def test_decode_token_supports_common_encodings(self):
        raw = bytes(range(16))
        self.assertEqual(web._decode_token(raw.hex(), "hex"), raw)
        self.assertEqual(
            web._decode_token(web.base64.b64encode(raw).decode(), "base64"), raw
        )

    def test_decode_token_rejects_invalid_hex(self):
        with self.assertRaises(ValueError):
            web._decode_token("zzzz", "hex")


class OracleOverrideTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        root = Path(self.tmp.name)
        self.oracle_path = root / "oracle.json"
        self.oracle_path.write_text(
            json.dumps(
                {
                    "url": "https://old.example.com/check",
                    "token_location": "json",
                    "token_name": "cookie",
                    "token_encoding": "hex",
                    "accepted_status": [200, 403],
                }
            ),
            encoding="utf-8",
        )
        self.settings = web.Settings(
            oracle_path=self.oracle_path,
            report_path=root / "report.json",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_overrides_replace_file_values(self):
        config = web._config_from_request(
            self.settings,
            {
                "oracle": {
                    "url": "https://new.example.com/validate",
                    "token_name": "session",
                    "accepted_status": [200],
                }
            },
        )

        self.assertEqual(config.url, "https://new.example.com/validate")
        self.assertEqual(config.token_name, "session")
        self.assertEqual(config.accepted_status, (200,))
        self.assertEqual(config.token_encoding, "hex")

    def test_empty_url_is_rejected(self):
        with self.assertRaises(ValueError):
            web._config_from_request(self.settings, {"oracle": {"url": ""}})

    def test_unknown_override_is_rejected(self):
        with self.assertRaises(ValueError):
            web._config_from_request(self.settings, {"oracle": {"bogus": 1}})

    def test_timeout_and_retry_overrides_are_applied(self):
        config = web._config_from_request(
            self.settings,
            {"oracle": {"timeout": 30, "retries": 3, "retry_backoff": 1.5}},
        )

        self.assertEqual(config.timeout, 30.0)
        self.assertEqual(config.retries, 3)
        self.assertEqual(config.retry_backoff, 1.5)

    def test_invalid_retry_override_is_rejected(self):
        with self.assertRaises(ValueError):
            web._config_from_request(self.settings, {"oracle": {"retries": -1}})


if __name__ == "__main__":
    unittest.main()
