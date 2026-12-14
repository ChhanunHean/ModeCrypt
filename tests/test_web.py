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
        settings = web.Settings(oracle_path=oracle_path, report_path=self.report_path)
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

    def test_index_is_served(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"ModeCrypt", body)
        self.assertIn(b"CBC attack console", body)

    def test_stylesheet_is_served(self):
        status, body = self.request("GET", "/static/style.css")
        self.assertEqual(status, 200)
        self.assertIn(b"--accent", body)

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
        self.assertEqual(web._clamp_workers("not a number"), 16)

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


if __name__ == "__main__":
    unittest.main()
