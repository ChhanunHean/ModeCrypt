from __future__ import annotations

import hmac
import os
from hashlib import sha256

from Crypto.Cipher import AES

BLOCK_SIZE = 16
SEGMENT = 128
MAC_LEN = 32


def _sanitize(name: str) -> str:
    return name.replace("&", "").replace("=", "")


def _parse(token: str) -> dict:
    return dict(p.split("=", 1) for p in token.split("&") if "=" in p)


class CFBTokenOracle:
    def __init__(self, key: bytes | None = None):
        self._key = key or os.urandom(BLOCK_SIZE)

    def make_token(self, username: str) -> bytes:
        token = f"user={_sanitize(username)}&admin=0".encode()
        iv = os.urandom(BLOCK_SIZE)
        ct = AES.new(self._key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).encrypt(token)
        return iv + ct

    def _decrypt(self, blob: bytes) -> str:
        iv, ct = blob[:BLOCK_SIZE], blob[BLOCK_SIZE:]
        pt = AES.new(self._key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).decrypt(ct)
        return pt.decode(errors="replace")

    def fields(self, blob: bytes) -> dict:
        return _parse(self._decrypt(blob))

    def is_admin(self, blob: bytes) -> bool:
        return self.fields(blob).get("admin") == "1"


class AuthenticatedCFBTokenOracle:
    def __init__(self, key: bytes | None = None, mac_key: bytes | None = None):
        self._key = key or os.urandom(BLOCK_SIZE)
        self._mac_key = mac_key or os.urandom(MAC_LEN)

    def make_token(self, username: str) -> bytes:
        token = f"user={_sanitize(username)}&admin=0".encode()
        iv = os.urandom(BLOCK_SIZE)
        ct = AES.new(self._key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).encrypt(token)
        body = iv + ct
        tag = hmac.new(self._mac_key, body, sha256).digest()
        return body + tag

    def _verify_and_decrypt(self, blob: bytes) -> str:
        body, tag = blob[:-MAC_LEN], blob[-MAC_LEN:]
        expected = hmac.new(self._mac_key, body, sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("authentication failed: token was tampered with")
        iv, ct = body[:BLOCK_SIZE], body[BLOCK_SIZE:]
        pt = AES.new(self._key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).decrypt(ct)
        return pt.decode(errors="replace")

    def fields(self, blob: bytes) -> dict:
        return _parse(self._verify_and_decrypt(blob))

    def is_admin(self, blob: bytes) -> bool:
        return self.fields(blob).get("admin") == "1"
