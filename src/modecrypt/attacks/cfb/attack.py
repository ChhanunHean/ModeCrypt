from __future__ import annotations

from modecrypt.attacks.cfb.oracle import BLOCK_SIZE


def flip_byte(data: bytes, index: int, known: int, desired: int) -> bytes:
    out = bytearray(data)
    out[index] ^= known ^ desired
    return bytes(out)


def forge_admin(blob: bytes) -> bytes:
    iv, ct = blob[:BLOCK_SIZE], blob[BLOCK_SIZE:]
    flipped = flip_byte(ct, len(ct) - 1, ord("0"), ord("1"))
    return iv + flipped
