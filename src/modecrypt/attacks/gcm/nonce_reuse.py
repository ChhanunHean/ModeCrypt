"""Detect GCM nonce reuse and recover plaintext from the reused keystream.

In GCM (CTR mode underneath), reusing a nonce with the same key repeats the
keystream. For two ciphertexts ``C1`` and ``C2``::

    C1 XOR C2 = P1 XOR P2

so if either plaintext is known, the other is recovered immediately. This
module needs no network access: it works on samples the tester already has.

Only use this against systems you own or have written permission to test.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from modecrypt.attacks.gcm.gcm import GcmMessage

Outcome = str  # "SUCCESS" | "FAILED" | "UNVERIFIED"


@dataclass(frozen=True)
class NonceReusePair:
    """Two samples that share a nonce."""

    first: int
    second: int
    nonce: bytes


@dataclass(frozen=True)
class RecoveredPlaintext:
    """Plaintext of ``target`` recovered using ``source``'s known plaintext."""

    pair: NonceReusePair
    source: int
    target: int
    plaintext: bytes


@dataclass(frozen=True)
class NonceReuseAnalysis:
    pairs: tuple[NonceReusePair, ...]
    recovered: tuple[RecoveredPlaintext, ...]
    evidence: tuple[str, ...]
    outcome: Outcome


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def find_nonce_reuse(messages: Sequence[GcmMessage]) -> tuple[NonceReusePair, ...]:
    """Return every pair of samples that share a nonce."""
    pairs = []
    for first in range(len(messages)):
        for second in range(first + 1, len(messages)):
            if messages[first].nonce == messages[second].nonce:
                pairs.append(
                    NonceReusePair(first, second, messages[first].nonce)
                )
    return tuple(pairs)


def analyze_nonce_reuse(
    messages: Sequence[GcmMessage],
    known_plaintexts: Mapping[int, bytes] | None = None,
) -> NonceReuseAnalysis:
    """Find nonce reuse and recover plaintext where a plaintext is known."""
    if len(messages) < 2:
        raise ValueError("at least two samples are required")
    known = dict(known_plaintexts or {})
    for index in known:
        if index < 0 or index >= len(messages):
            raise ValueError(f"known plaintext index out of range: {index}")

    pairs = find_nonce_reuse(messages)
    evidence: list[str] = []
    recovered: list[RecoveredPlaintext] = []

    if not pairs:
        evidence.append(
            f"no nonce reuse across {len(messages)} samples; "
            "keystream reuse does not apply"
        )
        return NonceReuseAnalysis((), (), tuple(evidence), "FAILED")

    for pair in pairs:
        first = messages[pair.first]
        second = messages[pair.second]
        xored = _xor(first.ciphertext, second.ciphertext)
        evidence.append(
            f"samples {pair.first} and {pair.second} share nonce "
            f"{pair.nonce.hex()}: C{pair.first} XOR C{pair.second} = {xored.hex()}"
        )
        if first.ciphertext == second.ciphertext:
            evidence.append(
                f"samples {pair.first} and {pair.second} are identical; "
                "they carry no new plaintext"
            )

        for source, target in (
            (pair.first, pair.second),
            (pair.second, pair.first),
        ):
            if source not in known:
                continue
            plaintext = known[source]
            length = min(len(plaintext), len(xored))
            if length == 0:
                continue
            recovered_plaintext = _xor(plaintext[:length], xored[:length])
            recovered.append(
                RecoveredPlaintext(pair, source, target, recovered_plaintext)
            )
            evidence.append(
                f"known plaintext of sample {source} recovers sample {target}: "
                f"{recovered_plaintext!r}"
            )

    if recovered:
        evidence.append(
            f"{len(recovered)} plaintext(s) recovered from reused keystream"
        )
    else:
        evidence.append(
            "nonce reuse confirmed; supply a known plaintext for one sample "
            "to recover the other"
        )
    return NonceReuseAnalysis(pairs, tuple(recovered), tuple(evidence), "SUCCESS")
