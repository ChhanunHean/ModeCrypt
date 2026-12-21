"""Pure-Python AES-GCM primitives for the GCM attack demonstrations.

This module is deliberately small and dependency-free, matching the CBC
module's teaching style. It is used by the local vulnerable lab, the Forbidden
Attack and the offline tests. It is **not** hardened for production use.

Included:

- AES-128 block encryption (:func:`aes_encrypt_block`),
- GHASH and GF(2^128) arithmetic (:func:`ghash`, :func:`gf_mul`),
- GCM encryption and authenticated decryption (:func:`gcm_encrypt`,
  :func:`gcm_decrypt`),
- :class:`GcmMessage` for a single nonce/ciphertext/tag sample.

Only use this against systems you own or have written permission to test.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Literal

BLOCK_SIZE = 16
TAG_SIZE = 16

Encoding = Literal["hex", "base64", "base64url"]


# ---------------------------------------------------------------------------
# AES-128
# ---------------------------------------------------------------------------


def _xtime(value: int) -> int:
    value <<= 1
    return (value ^ 0x1B) & 0xFF if value & 0x100 else value


def _gf8_mul(left: int, right: int) -> int:
    result = 0
    while right:
        if right & 1:
            result ^= left
        left = _xtime(left)
        right >>= 1
    return result


def _gf8_pow(base: int, exponent: int) -> int:
    result = 1
    while exponent:
        if exponent & 1:
            result = _gf8_mul(result, base)
        base = _gf8_mul(base, base)
        exponent >>= 1
    return result


def _rotl8(value: int, amount: int) -> int:
    return ((value << amount) | (value >> (8 - amount))) & 0xFF


def _build_sbox() -> tuple[int, ...]:
    sbox = []
    for value in range(256):
        inverse = 0 if value == 0 else _gf8_pow(value, 254)
        sbox.append(
            inverse
            ^ _rotl8(inverse, 1)
            ^ _rotl8(inverse, 2)
            ^ _rotl8(inverse, 3)
            ^ _rotl8(inverse, 4)
            ^ 0x63
        )
    return tuple(sbox)


_SBOX = _build_sbox()


def _expand_key(key: bytes) -> tuple[tuple[int, ...], ...]:
    if len(key) != 16:
        raise ValueError("AES-GCM in this module requires a 16-byte key")
    words = [list(key[index : index + 4]) for index in range(0, 16, 4)]
    round_constant = 1
    for index in range(4, 44):
        temp = list(words[index - 1])
        if index % 4 == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[byte] for byte in temp]
            temp[0] ^= round_constant
            round_constant = _xtime(round_constant)
        words.append([a ^ b for a, b in zip(words[index - 4], temp)])
    return tuple(
        tuple(sum(words[index : index + 4], [])) for index in range(0, 44, 4)
    )


def _add_round_key(state: list[int], round_key: tuple[int, ...]) -> list[int]:
    return [a ^ b for a, b in zip(state, round_key)]


def _sub_bytes(state: list[int]) -> list[int]:
    return [_SBOX[byte] for byte in state]


def _shift_rows(state: list[int]) -> list[int]:
    shifted = [0] * 16
    for row in range(4):
        for column in range(4):
            shifted[4 * column + row] = state[4 * ((column + row) % 4) + row]
    return shifted


def _mix_columns(state: list[int]) -> list[int]:
    mixed: list[int] = []
    for column in range(4):
        a0, a1, a2, a3 = state[4 * column : 4 * column + 4]
        mixed += [
            _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3,
            a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3,
            a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3),
            (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3),
        ]
    return mixed


def aes_encrypt_block(
    round_keys: tuple[tuple[int, ...], ...], block: bytes
) -> bytes:
    """Encrypt one 16-byte block with AES-128."""
    if len(block) != BLOCK_SIZE:
        raise ValueError("block must be exactly 16 bytes")
    state = _add_round_key(list(block), round_keys[0])
    for round_index in range(1, 10):
        state = _sub_bytes(state)
        state = _shift_rows(state)
        state = _mix_columns(state)
        state = _add_round_key(state, round_keys[round_index])
    state = _sub_bytes(state)
    state = _shift_rows(state)
    state = _add_round_key(state, round_keys[10])
    return bytes(state)


# ---------------------------------------------------------------------------
# GF(2^128) arithmetic used by GHASH
# ---------------------------------------------------------------------------

# x^128 + x^7 + x^2 + x + 1, reduced after shifting right.
_R = 0xE1000000000000000000000000000000

# GCM numbers bits most-significant first, so the field's multiplicative
# identity is the top bit, not the integer 1.
_IDENTITY = 0x80000000000000000000000000000000


def gf_mul(left: int, right: int) -> int:
    """Multiply two GF(2^128) elements."""
    result = 0
    value = right
    for bit in range(127, -1, -1):
        if (left >> bit) & 1:
            result ^= value
        if value & 1:
            value = (value >> 1) ^ _R
        else:
            value >>= 1
    return result


def gf_pow(base: int, exponent: int) -> int:
    result = _IDENTITY
    while exponent:
        if exponent & 1:
            result = gf_mul(result, base)
        base = gf_mul(base, base)
        exponent >>= 1
    return result


def gf_inv(value: int) -> int:
    """Return the multiplicative inverse (0 has no inverse)."""
    if value == 0:
        raise ZeroDivisionError("0 has no inverse in GF(2^128)")
    return gf_pow(value, (1 << 128) - 2)


def gf_sqrt(value: int) -> int:
    """Return the unique square root of ``value`` in GF(2^128)."""
    return gf_pow(value, 1 << 127)


# ---------------------------------------------------------------------------
# GHASH and GCM
# ---------------------------------------------------------------------------


def _padded_blocks(data: bytes):
    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset : offset + BLOCK_SIZE]
        if len(block) < BLOCK_SIZE:
            block = block + b"\x00" * (BLOCK_SIZE - len(block))
        yield block


def ghash(h: int, aad: bytes, ciphertext: bytes) -> int:
    """Compute GHASH_H(AAD, ciphertext) as an integer."""
    result = 0
    for block in _padded_blocks(aad):
        result = gf_mul(result ^ int.from_bytes(block, "big"), h)
    for block in _padded_blocks(ciphertext):
        result = gf_mul(result ^ int.from_bytes(block, "big"), h)
    length_block = (len(aad) * 8) << 64 | (len(ciphertext) * 8)
    return gf_mul(result ^ length_block, h)


def _j0(h: int, nonce: bytes) -> int:
    if len(nonce) == 12:
        return int.from_bytes(nonce + b"\x00\x00\x00\x01", "big")
    return ghash(h, b"", nonce)


def _inc32(block: int) -> int:
    counter = (block & 0xFFFFFFFF) + 1 & 0xFFFFFFFF
    return (block & ~0xFFFFFFFF) | counter


def _keystream(
    round_keys: tuple[tuple[int, ...], ...], j0: int, length: int
) -> bytes:
    stream = bytearray()
    counter = j0
    while len(stream) < length:
        counter = _inc32(counter)
        stream += aes_encrypt_block(round_keys, counter.to_bytes(16, "big"))
    return bytes(stream)


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Apply the GCM counter-mode keystream (encryption and decryption)."""
    round_keys = _expand_key(key)
    h = int.from_bytes(aes_encrypt_block(round_keys, b"\x00" * 16), "big")
    j0 = _j0(h, nonce)
    return _xor(data, _keystream(round_keys, j0, len(data)))


def gcm_tag(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    """Compute the correct authentication tag for a ciphertext."""
    round_keys = _expand_key(key)
    h = int.from_bytes(aes_encrypt_block(round_keys, b"\x00" * 16), "big")
    j0 = _j0(h, nonce)
    tag_mask = int.from_bytes(
        aes_encrypt_block(round_keys, j0.to_bytes(16, "big")), "big"
    )
    return (tag_mask ^ ghash(h, aad, ciphertext)).to_bytes(16, "big")


def gcm_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> tuple[bytes, bytes]:
    """Encrypt with AES-GCM and return ``(ciphertext, tag)``."""
    if not nonce:
        raise ValueError("nonce must not be empty")
    ciphertext = ctr_crypt(key, nonce, plaintext)
    return ciphertext, gcm_tag(key, nonce, ciphertext, aad)


def gcm_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes | None:
    """Authenticate and decrypt. Returns ``None`` when the tag is invalid."""
    if len(tag) != TAG_SIZE:
        return None
    if not hmac.compare_digest(gcm_tag(key, nonce, ciphertext, aad), tag):
        return None
    return ctr_crypt(key, nonce, ciphertext)


def keystream_block(key: bytes, nonce: bytes) -> bytes:
    """Return the first 16-byte CTR keystream block for ``nonce``."""
    round_keys = _expand_key(key)
    h = int.from_bytes(aes_encrypt_block(round_keys, b"\x00" * 16), "big")
    j0 = _j0(h, nonce)
    return aes_encrypt_block(round_keys, _inc32(j0).to_bytes(16, "big"))


# ---------------------------------------------------------------------------
# Samples and encodings
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GcmMessage:
    """One GCM sample: nonce, ciphertext, tag and optional AAD."""

    nonce: bytes
    ciphertext: bytes
    tag: bytes
    aad: bytes = b""

    def __post_init__(self) -> None:
        if not self.nonce:
            raise ValueError("nonce must not be empty")
        if not self.tag:
            raise ValueError("tag must not be empty")

    def with_ciphertext(self, ciphertext: bytes) -> "GcmMessage":
        return GcmMessage(self.nonce, ciphertext, self.tag, self.aad)

    def with_tag(self, tag: bytes) -> "GcmMessage":
        return GcmMessage(self.nonce, self.ciphertext, tag, self.aad)


def encode_token(data: bytes, encoding: Encoding) -> str:
    if encoding == "hex":
        return data.hex()
    import base64

    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "base64url":
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    raise ValueError(f"unsupported encoding: {encoding}")


def decode_token(value: str, encoding: Encoding) -> bytes:
    value = value.strip()
    if encoding == "hex":
        return bytes.fromhex(value)
    import base64
    import binascii

    try:
        if encoding == "base64":
            return base64.b64decode(value, validate=True)
        if encoding == "base64url":
            return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, binascii.Error) as error:
        raise ValueError(f"token is not valid {encoding}: {error}") from error
    raise ValueError(f"unsupported encoding: {encoding}")


def message_from_mapping(data: dict[str, object], encoding: Encoding) -> GcmMessage:
    """Build a :class:`GcmMessage` from JSON fields (hex/base64 strings)."""
    try:
        nonce = decode_token(str(data["nonce"]), encoding)
        ciphertext = decode_token(str(data["ciphertext"]), encoding)
        tag = decode_token(str(data["tag"]), encoding)
    except KeyError as error:
        raise ValueError(f"missing field: {error.args[0]}") from error
    aad = decode_token(str(data["aad"]), encoding) if data.get("aad") else b""
    return GcmMessage(nonce, ciphertext, tag, aad)
