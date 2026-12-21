from __future__ import annotations

import os

from Crypto.Cipher import AES

from modecrypt.attacks.cfb.oracle import BLOCK_SIZE, SEGMENT


def analyze_bit_flip(
    plaintext: bytes, flip_index: int, xor_mask: int = 0x01, key: bytes | None = None
) -> dict:
    if not 0 <= flip_index < len(plaintext):
        raise ValueError("flip_index out of range")
    key = key or os.urandom(BLOCK_SIZE)
    iv = os.urandom(BLOCK_SIZE)

    ct = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).encrypt(plaintext)
    tampered = bytearray(ct)
    tampered[flip_index] ^= xor_mask
    recovered = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=SEGMENT).decrypt(bytes(tampered))

    changed = [i for i in range(len(plaintext)) if recovered[i] != plaintext[i]]

    this_block = flip_index // BLOCK_SIZE
    next_start = (this_block + 1) * BLOCK_SIZE
    next_end = min(next_start + BLOCK_SIZE, len(plaintext))
    corrupted_next = [i for i in changed if next_start <= i < next_end]

    return {
        "flip_index": flip_index,
        "targeted_change": recovered[flip_index] == (plaintext[flip_index] ^ xor_mask),
        "changed_indices": changed,
        "next_block_exists": next_start < len(plaintext),
        "next_block_corrupted_bytes": len(corrupted_next),
    }


def classify(result: dict) -> str:
    if result["targeted_change"] and result["next_block_corrupted_bytes"] > 0:
        return (
            "CFB malleability observed: targeted byte flipped predictably; "
            f"{result['next_block_corrupted_bytes']} byte(s) of the next block corrupted"
        )
    if result["targeted_change"] and not result["next_block_exists"]:
        return "CFB malleability observed: targeted byte flipped predictably; no following block to corrupt"
    return "Inconclusive: expected flip not observed"
