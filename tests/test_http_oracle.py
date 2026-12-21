import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from modecrypt.attacks.cbc.http_oracle import (
    HttpOracleConfig,
    HttpPaddingOracle,
    OracleRequestError,
)


class FakeResponse:
    def __init__(self, body: bytes, status: int = 200):
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


def json_config(**overrides):
    data = {
        "url": "https://app.example.com/api/validate",
        "method": "POST",
        "token_location": "json",
        "token_name": "token",
        "token_encoding": "hex",
        "accepted_status": [200],
        "rejected_markers": ["invalid padding"],
    }
    data.update(overrides)
    return HttpOracleConfig.from_mapping(data)


class HttpOracleConfigTests(unittest.TestCase):
    def test_json_config_round_trips(self):
        config = json_config()
        self.assertEqual(config.token_location, "json")
        self.assertEqual(config.accepted_status, (200,))
        self.assertEqual(config.rejected_markers, ("invalid padding",))

    def test_body_location_requires_placeholder(self):
        with self.assertRaisesRegex(ValueError, "body_template"):
            json_config(token_location="body", body_template="token=abc")

    def test_unknown_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unknown oracle config fields"):
            HttpOracleConfig.from_mapping(
                {"url": "https://app.example.com", "secret": "value"}
            )

    def test_url_must_be_http_or_https(self):
        with self.assertRaisesRegex(ValueError, "http"):
            HttpOracleConfig.from_mapping({"url": "app.example.com"})

    def test_token_location_is_validated(self):
        with self.assertRaisesRegex(ValueError, "token_location"):
            json_config(token_location="path")

    def test_retry_defaults_and_validation(self):
        config = json_config()
        self.assertEqual(config.retries, 2)
        self.assertEqual(config.retry_backoff, 0.5)

        with self.assertRaisesRegex(ValueError, "retries"):
            json_config(retries=-1)
        with self.assertRaisesRegex(ValueError, "retry_backoff"):
            json_config(retry_backoff=-0.1)


class HttpPaddingOracleTests(unittest.TestCase):
    def test_remote_use_requires_explicit_authorization(self):
        with self.assertRaises(PermissionError):
            HttpPaddingOracle(json_config())

    def test_accepted_response_is_classified_as_valid_padding(self):
        oracle = HttpPaddingOracle(json_config(), authorized=True)
        with patch(
            "modecrypt.attacks.cbc.http_oracle.urlopen",
            return_value=FakeResponse(b"ok"),
        ):
            observation = oracle.observe(b"\x00\x01")

        self.assertTrue(observation.accepted)
        self.assertEqual(observation.status_code, 200)
        self.assertEqual(oracle.probes, 1)

    def test_rejected_marker_is_classified_as_invalid_padding(self):
        oracle = HttpPaddingOracle(json_config(), authorized=True)
        with patch(
            "modecrypt.attacks.cbc.http_oracle.urlopen",
            return_value=FakeResponse(b"invalid padding"),
        ):
            self.assertFalse(oracle(b"\x00\x01"))

    def test_http_error_body_still_reaches_the_classifier(self):
        oracle = HttpPaddingOracle(json_config(), authorized=True)
        error = HTTPError(
            "https://app.example.com/api/validate",
            400,
            "Bad Request",
            None,
            io.BytesIO(b"invalid padding"),
        )
        with patch("modecrypt.attacks.cbc.http_oracle.urlopen", side_effect=error):
            observation = oracle.observe(b"\x00\x01")

        self.assertFalse(observation.accepted)
        self.assertEqual(observation.status_code, 400)

    def test_network_failure_is_reported(self):
        oracle = HttpPaddingOracle(json_config(retries=0), authorized=True)
        with patch(
            "modecrypt.attacks.cbc.http_oracle.urlopen",
            side_effect=URLError("unreachable"),
        ), self.assertRaisesRegex(OracleRequestError, "unreachable"):
            oracle(b"\x00\x01")

    def test_transient_timeout_is_retried(self):
        oracle = HttpPaddingOracle(
            json_config(retries=2, retry_backoff=0.0), authorized=True
        )
        with patch(
            "modecrypt.attacks.cbc.http_oracle.urlopen",
            side_effect=[TimeoutError("timed out"), FakeResponse(b"ok")],
        ):
            observation = oracle.observe(b"\x00\x01")

        self.assertTrue(observation.accepted)
        self.assertEqual(oracle.probes, 2)

    def test_retries_are_exhausted_before_reporting_failure(self):
        oracle = HttpPaddingOracle(
            json_config(retries=2, retry_backoff=0.0), authorized=True
        )
        error = URLError("unreachable")
        with patch(
            "modecrypt.attacks.cbc.http_oracle.urlopen", side_effect=error
        ), self.assertRaisesRegex(OracleRequestError, "after 3 attempts"):
            oracle(b"\x00\x01")

        self.assertEqual(oracle.probes, 3)

    def test_query_token_is_appended_without_dropping_existing_parameters(self):
        oracle = HttpPaddingOracle(
            json_config(
                url="https://app.example.com/check?user=1",
                token_location="query",
                token_name="session",
            ),
            authorized=True,
        )
        request = oracle._build_request("00ff")

        self.assertIn("user=1", request.full_url)
        self.assertIn("session=00ff", request.full_url)

    def test_header_token_is_placed_in_the_request_header(self):
        oracle = HttpPaddingOracle(
            json_config(token_location="header", token_name="X-Session"),
            authorized=True,
        )
        request = oracle._build_request("00ff")

        headers = {key.lower(): value for key, value in request.header_items()}
        self.assertEqual(headers["x-session"], "00ff")

    def test_cookie_token_is_appended_to_existing_cookies(self):
        oracle = HttpPaddingOracle(
            json_config(
                token_location="cookie",
                token_name="session",
                headers={"Cookie": "theme=dark"},
            ),
            authorized=True,
        )
        request = oracle._build_request("00ff")

        headers = {key.lower(): value for key, value in request.header_items()}
        self.assertEqual(headers["cookie"], "theme=dark; session=00ff")

    def test_json_token_produces_a_json_body(self):
        oracle = HttpPaddingOracle(json_config(), authorized=True)
        request = oracle._build_request("00ff")

        self.assertEqual(json.loads(request.data), {"token": "00ff"})
        headers = {key.lower(): value for key, value in request.header_items()}
        self.assertEqual(headers["content-type"], "application/json")

    def test_body_template_replaces_the_placeholder(self):
        oracle = HttpPaddingOracle(
            json_config(token_location="body", body_template="session={token}"),
            authorized=True,
        )
        request = oracle._build_request("00ff")

        self.assertEqual(request.data, b"session=00ff")


if __name__ == "__main__":
    unittest.main()
