"""Detect whether a remote endpoint behaves like a CBC padding oracle.

The detector does not need to know the key or the encryption mode. It sends a
known-good token plus several deliberately malformed variants and compares how
the endpoint responds. A reliable difference between "padding accepted" and
"padding rejected" is the signal a padding-oracle attack needs.

Only use this against systems you own or have written permission to test.
"""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

BLOCK_SIZE = 16

Verdict = Literal["PADDING_ORACLE", "NO_ORACLE", "INCONCLUSIVE"]


@dataclass(frozen=True)
class OracleObservation:
    """One response observed from the token-validation endpoint."""

    accepted: bool
    status_code: int | None = None
    body_length: int | None = None
    body_digest: str | None = None

    @classmethod
    def from_body(
        cls,
        *,
        accepted: bool,
        status_code: int | None,
        body: bytes,
    ) -> "OracleObservation":
        return cls(
            accepted=accepted,
            status_code=status_code,
            body_length=len(body),
            body_digest=sha256(body).hexdigest(),
        )

    @property
    def signature(self) -> tuple[object, ...]:
        """Fields that should stay stable when errors are handled uniformly."""
        return (self.status_code, self.body_length, self.body_digest)


@dataclass(frozen=True)
class OracleDetection:
    """Result of probing an endpoint for distinguishable padding errors."""

    verdict: Verdict
    probes: int
    valid_accepted: int
    invalid_accepted: int
    attempts: int
    uniform_invalid_responses: bool | None = None
    evidence: tuple[str, ...] = ()

    @property
    def is_padding_oracle(self) -> bool:
        return self.verdict == "PADDING_ORACLE"


def detect_padding_oracle(
    observe: Callable[[bytes], OracleObservation],
    sample_token: bytes,
    *,
    block_size: int = BLOCK_SIZE,
    attempts: int = 3,
) -> OracleDetection:
    """Probe ``observe`` with valid and malformed tokens.

    ``observe`` must return an :class:`OracleObservation` for one token. The
    sample token should include its IV as the first block, matching the value
    the target normally receives.

    A ``PADDING_ORACLE`` verdict requires the valid token to be accepted on
    every attempt and every malformed token to be rejected. Anything mixed is
    reported as ``INCONCLUSIVE`` rather than guessed.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1")
    if len(sample_token) < 2 * block_size or len(sample_token) % block_size:
        raise ValueError(
            "sample token must be at least two blocks and a multiple of the block size"
        )

    valid_observations = [observe(sample_token) for _ in range(attempts)]
    invalid_observations: list[OracleObservation] = []
    for _label, token in _malformed_tokens(sample_token, block_size):
        for _ in range(attempts):
            invalid_observations.append(observe(token))

    valid_accepted = sum(observation.accepted for observation in valid_observations)
    invalid_accepted = sum(observation.accepted for observation in invalid_observations)
    invalid_total = len(invalid_observations)

    rejected_invalid = [
        observation for observation in invalid_observations if not observation.accepted
    ]
    uniform_invalid = None
    if rejected_invalid:
        uniform_invalid = len({observation.signature for observation in rejected_invalid}) == 1

    evidence = [
        f"valid sample accepted {valid_accepted}/{attempts} times",
        f"malformed samples accepted {invalid_accepted}/{invalid_total} times",
    ]
    if uniform_invalid is not None:
        evidence.append(
            "rejected responses were uniform"
            if uniform_invalid
            else "rejected responses differed from one another"
        )

    if valid_accepted == attempts and invalid_accepted == 0:
        verdict: Verdict = "PADDING_ORACLE"
    elif invalid_accepted == invalid_total and valid_accepted == attempts:
        verdict = "NO_ORACLE"
    else:
        verdict = "INCONCLUSIVE"

    return OracleDetection(
        verdict=verdict,
        probes=len(valid_observations) + invalid_total,
        valid_accepted=valid_accepted,
        invalid_accepted=invalid_accepted,
        attempts=attempts,
        uniform_invalid_responses=uniform_invalid,
        evidence=tuple(evidence),
    )


def _malformed_tokens(token: bytes, block_size: int):
    """Yield tokens whose final plaintext byte is guaranteed to change.

    CBC decryption XORs the previous ciphertext block into the plaintext. The
    final byte of the penultimate block therefore controls the final plaintext
    byte, which is exactly the byte PKCS#7 validation checks first. Changing it
    always invalidates the padding, regardless of the original padding length.
    """
    index = len(token) - block_size - 1
    for mask in (0x01, 0x80, 0xFF):
        mutated = bytearray(token)
        mutated[index] ^= mask
        yield f"penultimate block final byte flipped by 0x{mask:02x}", bytes(mutated)
