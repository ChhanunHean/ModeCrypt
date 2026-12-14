from __future__ import annotations

import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

BLOCK_SIZE = 16


class ECBOracle:

    def __init__(self, secret: bytes, key: bytes | None = None):
        self._key = key or os.urandom(BLOCK_SIZE)
        self._secret = secret

    def encrypt(self, attacker_input: bytes) -> bytes:
        cipher = AES.new(self._key, AES.MODE_ECB)
        return cipher.encrypt(pad(attacker_input + self._secret, BLOCK_SIZE))


class PrefixedECBOracle(ECBOracle):

    def __init__(self, secret: bytes, key: bytes | None = None, prefix_len: int | None = None):
        super().__init__(secret, key)
        n = prefix_len if prefix_len is not None else os.urandom(1)[0] % 32
        self._prefix = os.urandom(n)

    def encrypt(self, attacker_input: bytes) -> bytes:
        cipher = AES.new(self._key, AES.MODE_ECB)
        return cipher.encrypt(pad(self._prefix + attacker_input + self._secret, BLOCK_SIZE))


class ProfileOracle:

    def __init__(self, key: bytes | None = None):
        self._key = key or os.urandom(BLOCK_SIZE)

    @staticmethod
    def _sanitize(email: str) -> str:
        return email.replace("&", "").replace("=", "")

    def profile_for(self, email: str) -> bytes:
        clean = self._sanitize(email)
        token = f"email={clean}&uid=10&role=user".encode()
        cipher = AES.new(self._key, AES.MODE_ECB)
        return cipher.encrypt(pad(token, BLOCK_SIZE))

    def encrypt_block(self, plaintext_block: bytes) -> bytes:
        assert len(plaintext_block) == BLOCK_SIZE
        cipher = AES.new(self._key, AES.MODE_ECB)
        return cipher.encrypt(plaintext_block)

    def parse_role(self, ciphertext: bytes) -> dict:
        cipher = AES.new(self._key, AES.MODE_ECB)
        token = unpad(cipher.decrypt(ciphertext), BLOCK_SIZE).decode(errors="replace")
        fields = dict(
            part.split("=", 1) for part in token.split("&") if "=" in part
        )
        return fields
