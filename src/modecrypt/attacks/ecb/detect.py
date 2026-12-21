from __future__ import annotations

from collections import defaultdict

COMMON_BLOCK_SIZES = (16, 8)


def find_repeated_blocks(ciphertext: bytes, block_size: int = 16) -> dict:
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    ciphertext = bytes(ciphertext)

    positions: dict[bytes, list[int]] = defaultdict(list)
    for i in range(0, len(ciphertext) - block_size + 1, block_size):
        positions[ciphertext[i:i + block_size]].append(i // block_size)

    repeated = {blk.hex(): idx for blk, idx in positions.items() if len(idx) > 1}
    total = len(ciphertext) // block_size
    dup = sum(len(v) - 1 for v in repeated.values())

    return {
        "block_size": block_size,
        "total_blocks": total,
        "duplicate_blocks": dup,
        "score": dup / total if total else 0.0,
        "repeated": repeated,
        "ciphertext_len_multiple": len(ciphertext) % block_size == 0,
    }


def detect_ecb(ciphertext: bytes, block_sizes=COMMON_BLOCK_SIZES) -> list[dict]:
    return [
        find_repeated_blocks(ciphertext, bs)
        for bs in block_sizes
        if len(ciphertext) % bs == 0
    ]


def best_candidate(results: list[dict]) -> dict | None:
    with_dups = [r for r in results if r["duplicate_blocks"] > 0]
    return max(with_dups, key=lambda r: r["block_size"]) if with_dups else None


def classify(result: dict) -> str:
    if result["duplicate_blocks"] > 0:
        return (
            f"ECB candidate: {result['duplicate_blocks']} repeated "
            f"{result['block_size']}-byte block(s) observed"
        )
    return "Inconclusive: no repeated blocks (does not rule out ECB)"
