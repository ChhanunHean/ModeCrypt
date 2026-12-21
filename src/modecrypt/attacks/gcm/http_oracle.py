"""HTTP adapter for a GCM validation oracle on an authorized target.

The adapter submits one ``(nonce, ciphertext, tag, aad)`` sample and reports
whether the endpoint accepted it. It never guesses: a network failure is
retried and then raised, never treated as a verdict.

Use it only against an application you own or have explicit written permission
to test. ``HttpGcmOracle`` refuses to send requests unless ``authorized=True``.
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request, urlopen

from modecrypt.attacks.gcm.gcm import (
    Encoding,
    GcmMessage,
    encode_token,
    message_from_mapping,
)

_ENCODINGS = {"hex", "base64", "base64url"}


class GcmRequestError(RuntimeError):
    """Raised when the target cannot be reached or answers unexpectedly."""


@dataclass(frozen=True)
class GcmObservation:
    """One response from the validation endpoint."""

    accepted: bool
    status_code: int | None = None
    body: bytes = b""

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace").strip()


@dataclass(frozen=True)
class GcmOracleConfig:
    """How to submit one GCM sample to the target."""

    url: str
    method: str = "POST"
    encoding: Encoding = "hex"
    nonce_field: str = "nonce"
    ciphertext_field: str = "ciphertext"
    tag_field: str = "tag"
    aad_field: str = "aad"
    headers: Mapping[str, str] = field(default_factory=dict)
    accepted_status: tuple[int, ...] = (200,)
    timeout: float = 10.0
    retries: int = 2
    retry_backoff: float = 0.5
    sample_url: str | None = None

    def __post_init__(self) -> None:
        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("url must begin with http:// or https:// and include a host")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("url must not contain credentials")
        if self.encoding not in _ENCODINGS:
            raise ValueError(f"encoding must be one of {sorted(_ENCODINGS)}")
        if not self.method.strip():
            raise ValueError("method must not be empty")
        for name in (
            self.nonce_field,
            self.ciphertext_field,
            self.tag_field,
            self.aad_field,
        ):
            if not name.strip():
                raise ValueError("field names must not be empty")
        if not all(
            isinstance(key, str) and isinstance(value, str)
            for key, value in self.headers.items()
        ):
            raise ValueError("headers must map strings to strings")
        if any(status < 100 or status > 599 for status in self.accepted_status):
            raise ValueError("accepted_status values must be valid HTTP status codes")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        if (
            not isinstance(self.retries, int)
            or isinstance(self.retries, bool)
            or self.retries < 0
        ):
            raise ValueError("retries must be a non-negative integer")
        if self.retry_backoff < 0:
            raise ValueError("retry_backoff must not be negative")
        if self.sample_url:
            sample = urlsplit(self.sample_url)
            if sample.scheme not in {"http", "https"} or not sample.hostname:
                raise ValueError("sample_url must begin with http:// or https://")

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> "GcmOracleConfig":
        if not isinstance(data, Mapping):
            raise TypeError("oracle config must be a JSON object")
        known = {
            "url",
            "method",
            "encoding",
            "nonce_field",
            "ciphertext_field",
            "tag_field",
            "aad_field",
            "headers",
            "accepted_status",
            "timeout",
            "retries",
            "retry_backoff",
            "sample_url",
        }
        unknown = set(data) - known
        if unknown:
            raise ValueError(f"unknown settings: {', '.join(sorted(unknown))}")
        if "url" not in data:
            raise ValueError("url is required")
        method = str(data.get("method", "POST")).upper()
        headers = data.get("headers", {})
        if not isinstance(headers, Mapping):
            raise ValueError("headers must be an object")
        statuses = data.get("accepted_status", [200])
        if not isinstance(statuses, list) or not statuses:
            raise ValueError("accepted_status must be a non-empty list")
        encoding = str(data.get("encoding", "hex"))
        if encoding not in _ENCODINGS:
            raise ValueError(f"encoding must be one of {sorted(_ENCODINGS)}")
        return cls(
            url=str(data["url"]),
            method=method,
            encoding=encoding,  # type: ignore[arg-type]
            nonce_field=str(data.get("nonce_field", "nonce")),
            ciphertext_field=str(data.get("ciphertext_field", "ciphertext")),
            tag_field=str(data.get("tag_field", "tag")),
            aad_field=str(data.get("aad_field", "aad")),
            headers={str(k): str(v) for k, v in headers.items()},
            accepted_status=tuple(int(status) for status in statuses),
            timeout=float(data.get("timeout", 10.0)),
            retries=int(data.get("retries", 2)),
            retry_backoff=float(data.get("retry_backoff", 0.5)),
            sample_url=(
                str(data["sample_url"]) if data.get("sample_url") else None
            ),
        )

    @classmethod
    def from_json_file(cls, path: Path) -> "GcmOracleConfig":
        return cls.from_mapping(json.loads(path.read_text(encoding="utf-8")))


class HttpGcmOracle:
    """Submit GCM samples to an authorized endpoint."""

    def __init__(self, config: GcmOracleConfig, *, authorized: bool = False) -> None:
        if not authorized:
            raise PermissionError(
                "authorized=True is required: only test endpoints you own or "
                "have written permission to assess"
            )
        self.config = config
        self.probes = 0

    def _payload(self, message: GcmMessage) -> dict[str, str]:
        payload = {
            self.config.nonce_field: encode_token(message.nonce, self.config.encoding),
            self.config.ciphertext_field: encode_token(
                message.ciphertext, self.config.encoding
            ),
            self.config.tag_field: encode_token(message.tag, self.config.encoding),
        }
        if message.aad:
            payload[self.config.aad_field] = encode_token(
                message.aad, self.config.encoding
            )
        return payload

    def _request(self, message: GcmMessage) -> Request:
        payload = self._payload(message)
        headers = {
            "User-Agent": "ModeCrypt/0.1 (authorized assessment)",
            **self.config.headers,
        }
        url = self.config.url
        if self.config.method == "GET":
            parts = urlsplit(url)
            query = parts.query
            extra = urlencode(payload)
            query = f"{query}&{extra}" if query else extra
            url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, query, parts.fragment)
            )
            return Request(url, headers=headers, method="GET")
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
        return Request(url, data=body, headers=headers, method=self.config.method)

    def submit(self, message: GcmMessage) -> GcmObservation:
        """Submit one sample, retrying transient network failures."""
        request = self._request(message)
        attempts = self.config.retries + 1
        last_error: Exception | None = None

        for attempt in range(attempts):
            self.probes += 1
            try:
                with urlopen(request, timeout=self.config.timeout) as response:
                    return GcmObservation(
                        response.status in self.config.accepted_status,
                        response.status,
                        response.read(),
                    )
            except HTTPError as error:
                return GcmObservation(
                    error.code in self.config.accepted_status,
                    error.code,
                    error.read(),
                )
            except (URLError, TimeoutError, OSError) as error:
                last_error = error
                if attempt + 1 < attempts:
                    time.sleep(self.config.retry_backoff * (attempt + 1))

        reason = getattr(last_error, "reason", last_error)
        raise GcmRequestError(
            f"request failed after {attempts} attempts: {reason}"
        ) from last_error

    def fetch_sample(self, message: str | None = None) -> GcmMessage:
        """Fetch one sample from ``sample_url`` (optionally with ``{msg}``)."""
        url = self.config.sample_url
        if not url:
            raise ValueError("sample_url is not configured")
        if "{msg}" in url:
            from urllib.parse import quote

            url = url.replace("{msg}", quote(message or ""))
        elif message:
            parts = urlsplit(url)
            extra = urlencode({"msg": message})
            query = f"{parts.query}&{extra}" if parts.query else extra
            url = urlunsplit(
                (parts.scheme, parts.netloc, parts.path, query, parts.fragment)
            )
        request = Request(
            url,
            headers={"User-Agent": "ModeCrypt/0.1 (authorized assessment)"},
            method="GET",
        )
        try:
            with urlopen(request, timeout=self.config.timeout) as response:
                data = json.loads(response.read())
        except HTTPError as error:
            raise GcmRequestError(f"sample endpoint returned HTTP {error.code}") from error
        except (URLError, TimeoutError, OSError) as error:
            raise GcmRequestError(f"sample request failed: {error}") from error
        except json.JSONDecodeError as error:
            raise GcmRequestError("sample endpoint did not return JSON") from error
        if not isinstance(data, dict):
            raise GcmRequestError("sample endpoint must return a JSON object")
        return message_from_mapping(data, self.config.encoding)
