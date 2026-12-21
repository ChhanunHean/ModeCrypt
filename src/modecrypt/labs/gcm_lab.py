"""A deliberately vulnerable local GCM lab for ModeCrypt demonstrations.

The lab is **intentionally insecure** so the GCM attack modules have a safe,
authorized target:

- every encryption reuses the same nonce and key (nonce reuse),
- tag verification only compares the first ``--tag-bytes`` bytes (weak tag),
- the dashboard grants admin access when the decrypted cookie contains
  ``{"admin":1}``.

It binds to ``127.0.0.1`` only and is for local education.

Run it with::

    PYTHONPATH=src python3 -m modecrypt.labs.gcm_lab --port 8070
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from modecrypt.attacks.gcm.gcm import (
    GcmMessage,
    ctr_crypt,
    gcm_encrypt,
    gcm_tag,
)

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")
FIXED_NONCE = bytes.fromhex("cafebabefacedbaddecaf888")
FLAG = "flag{gcm_nonce_reuse_and_weak_tag}"
DEFAULT_MESSAGE = "user=guest"


class LabState:
    """Configuration of the vulnerable lab."""

    def __init__(self, *, tag_bytes: int = 2, nonce_mode: str = "fixed") -> None:
        if tag_bytes < 1 or tag_bytes > 16:
            raise ValueError("tag-bytes must be between 1 and 16")
        if nonce_mode not in {"fixed", "random"}:
            raise ValueError("nonce-mode must be fixed or random")
        self.tag_bytes = tag_bytes
        self.nonce_mode = nonce_mode

    def nonce(self) -> bytes:
        import os

        return FIXED_NONCE if self.nonce_mode == "fixed" else os.urandom(12)

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> GcmMessage:
        nonce = self.nonce()
        ciphertext, tag = gcm_encrypt(KEY, nonce, plaintext, aad)
        return GcmMessage(nonce, ciphertext, tag, aad)

    def weak_check(self, message: GcmMessage) -> bytes | None:
        """Return the plaintext when the *prefix* of the tag matches."""
        correct = gcm_tag(KEY, message.nonce, message.ciphertext, message.aad)
        if message.tag[: self.tag_bytes] != correct[: self.tag_bytes]:
            return None
        return ctr_crypt(KEY, message.nonce, message.ciphertext)


STATE = LabState()


def _message_from_json(data: dict[str, object]) -> GcmMessage:
    def field(name: str) -> bytes:
        value = data.get(name)
        if not isinstance(value, str) or not value:
            raise ValueError(f"{name} is required")
        return bytes.fromhex(value)

    aad = data.get("aad")
    return GcmMessage(
        field("nonce"),
        field("ciphertext"),
        field("tag"),
        bytes.fromhex(aad) if isinstance(aad, str) and aad else b"",
    )


def _cookie_value(message: GcmMessage) -> str:
    return f"{message.nonce.hex()}.{message.ciphertext.hex()}.{message.tag.hex()}"


def _message_from_cookie(value: str) -> GcmMessage:
    parts = value.split(".")
    if len(parts) != 3:
        raise ValueError("cookie must be nonce.ciphertext.tag in hex")
    return GcmMessage(
        bytes.fromhex(parts[0]), bytes.fromhex(parts[1]), bytes.fromhex(parts[2])
    )


INDEX = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>ModeCrypt GCM Lab</title>
<style>
body{font-family:monospace;background:#0b0912;color:#e9e3f7;margin:40px auto;max-width:780px;padding:0 20px}
h1,h2{color:#c9a7ff} a{color:#8ecbff} code{color:#ffdd00;word-break:break-all}
.box{border:1px solid #2e2544;border-radius:12px;padding:18px;margin:18px 0;background:#14101f}
input,button{background:#111;color:#e9e3f7;border:1px solid #b06cff;padding:8px;margin:4px;border-radius:6px}
.warn{color:#ffc857}
</style></head>
<body>
<h1>[ ModeCrypt GCM Lab ]</h1>
<p class="warn">Deliberately vulnerable. Local use only.</p>
<div class="box">
  <h2>Weaknesses</h2>
  <ul>
    <li>fixed nonce reused for every encryption</li>
    <li>tag verification compares only the first TAG_BYTES bytes</li>
    <li>dashboard trusts the cookie plaintext</li>
  </ul>
</div>
<div class="box">
  <h2>API</h2>
  <p><code>GET /gcm/encrypt?msg=hello&amp;aad=</code> &rarr; <code>{nonce, ciphertext, tag, aad}</code> (hex)</p>
  <p><code>POST /gcm/check</code> body <code>{"nonce":"..","ciphertext":"..","tag":"..","aad":""}</code></p>
  <p><code>GET /gcm/dashboard</code> with cookie <code>gcm_session=nonce.ciphertext.tag</code></p>
  <p><a href="/gcm/encrypt?msg=user%3Dguest">Try a sample encryption</a></p>
</div>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    server_version = "ModeCryptGcmLab/0.1"

    def log_message(self, format_: str, *args: object) -> None:
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, object]) -> None:
        self._send(
            status,
            json.dumps(payload).encode("utf-8"),
            "application/json; charset=utf-8",
        )

    def do_GET(self) -> None:  # noqa: N802
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if parts.path == "/":
            self._send(200, INDEX.encode("utf-8"), "text/html; charset=utf-8")
            return
        if parts.path == "/gcm/encrypt":
            message_text = query.get("msg", [DEFAULT_MESSAGE])[0]
            aad_text = query.get("aad", [""])[0]
            sample = STATE.encrypt(
                message_text.encode("utf-8"),
                aad_text.encode("utf-8") if aad_text else b"",
            )
            self._json(
                200,
                {
                    "nonce": sample.nonce.hex(),
                    "ciphertext": sample.ciphertext.hex(),
                    "tag": sample.tag.hex(),
                    "aad": sample.aad.hex(),
                    "plaintext": message_text,
                    "encoding": "hex",
                },
            )
            return
        if parts.path == "/gcm/dashboard":
            cookie = self.headers.get("Cookie", "")
            value = ""
            for item in cookie.split(";"):
                name, _, raw = item.strip().partition("=")
                if name == "gcm_session":
                    value = raw
            try:
                message = _message_from_cookie(value)
                plaintext = STATE.weak_check(message)
            except ValueError:
                plaintext = None
            if plaintext is not None and b'{"admin":1}' in plaintext:
                body = (
                    "<h1>Admin Vault</h1><p>Admin: True</p>"
                    f"<p>Flag: <code>{FLAG}</code></p>"
                ).encode()
                self._send(200, body, "text/html; charset=utf-8")
            else:
                self._send(
                    403,
                    b"<h1>Forbidden</h1><p>Admin cookie required.</p>",
                    "text/html; charset=utf-8",
                )
            return
        self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        if urlsplit(self.path).path != "/gcm/check":
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        try:
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("body must be a JSON object")
            message = _message_from_json(data)
        except (ValueError, json.JSONDecodeError) as error:
            self._json(400, {"error": str(error)})
            return
        plaintext = STATE.weak_check(message)
        if plaintext is None:
            self._json(403, {"status": "tag_failed"})
            return
        self._json(
            200,
            {
                "status": "accepted",
                "plaintext": plaintext.decode("utf-8", errors="replace"),
                **(
                    {"flag": FLAG}
                    if b'{"admin":1}' in plaintext
                    else {}
                ),
            },
        )


def main(argv: list[str] | None = None) -> int:
    global STATE
    parser = argparse.ArgumentParser(
        prog="modecrypt-gcm-lab",
        description="Deliberately vulnerable local GCM lab (authorized demos)",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8070)
    parser.add_argument("--tag-bytes", type=int, default=2)
    parser.add_argument("--nonce-mode", choices=["fixed", "random"], default="fixed")
    args = parser.parse_args(argv)

    STATE = LabState(tag_bytes=args.tag_bytes, nonce_mode=args.nonce_mode)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"ModeCrypt GCM lab: http://{args.host}:{server.server_address[1]}/")
    print("Deliberately vulnerable. Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
