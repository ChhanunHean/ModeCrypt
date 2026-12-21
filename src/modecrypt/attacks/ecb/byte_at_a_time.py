from __future__ import annotations

from modecrypt.attacks.ecb.detect import find_repeated_blocks

Oracle = object


def find_block_size_and_extra_len(oracle: Oracle) -> tuple[int, int]:
    base_len = len(oracle.encrypt(b""))
    for n in range(1, 65):
        new_len = len(oracle.encrypt(b"A" * n))
        if new_len > base_len:
            block_size = new_len - base_len
            extra_len = base_len - n
            return block_size, extra_len
    raise RuntimeError("no length change observed in 64 bytes; check the oracle")


def confirm_ecb(oracle: Oracle, block_size: int) -> bool:
    probe = oracle.encrypt(b"A" * 3 * block_size)
    return find_repeated_blocks(probe, block_size)["duplicate_blocks"] > 0


def find_prefix_len(oracle: Oracle, block_size: int) -> int:
    # Use a non-repeating block as the filler. A constant filler such as b"B"
    # can falsely match the last byte of an unknown random prefix, producing
    # an early duplicate and the wrong prefix length.
    filler = bytes((i * 37 + 11) % 256 for i in range(block_size))
    for pad_len in range(block_size):
        probe = oracle.encrypt(b"A" * pad_len + filler * 2)
        blocks = [
            probe[i:i + block_size]
            for i in range(0, len(probe) - block_size + 1, block_size)
        ]
        for i in range(len(blocks) - 1):
            if blocks[i] == blocks[i + 1]:
                return i * block_size - pad_len

    raise RuntimeError("could not determine prefix length")


def recover_secret(oracle: Oracle, prefix_len: int = 0) -> bytes:
    block_size, extra_len = find_block_size_and_extra_len(oracle)
    if not confirm_ecb(oracle, block_size):
        raise RuntimeError("target does not appear to use ECB; attack not applicable")

    secret_len = extra_len - prefix_len
    align = (-prefix_len) % block_size
    base_offset = prefix_len + align

    recovered = b""
    for i in range(secret_len):
        pad_len = block_size - 1 - (i % block_size)
        probe_input = b"A" * (align + pad_len)
        block_index = (base_offset + i) // block_size
        sl = slice(block_index * block_size, (block_index + 1) * block_size)

        target = oracle.encrypt(probe_input)[sl]

        found = False
        for guess in range(256):
            candidate = probe_input + recovered + bytes([guess])
            if oracle.encrypt(candidate)[sl] == target:
                recovered += bytes([guess])
                found = True
                break
        if not found:
            break

    return recovered
