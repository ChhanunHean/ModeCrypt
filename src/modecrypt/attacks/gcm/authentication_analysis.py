"""Check whether a GCM endpoint really verifies the authentication tag.

Correct GCM must reject *any* modified nonce, ciphertext, AAD or tag. This
module sends a valid sample and a series of tampered variants, then reports
which ones the target accepted. An accepted tampered message means the
endpoint does not actually authenticate, which breaks GCM completely.

Only use this against systems you own or have written permission to test.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal, Protocol

from modecrypt.attacks.gcm.gcm import GcmMessage

Verdict = Literal["PASS", "FAIL", "UNVERIFIED"]
Outcome = Literal["SUCCESS", "FAILED", "UNVERIFIED"]


class Observation(Protocol):
    accepted: bool
    status_code: int | None
    body: bytes


Submit = Callable[[GcmMessage], Observation]


@dataclass(frozen=True)
class AuthCheck:
    """One tampering test and what the target answered."""

    name: str
    expected: str
    accepted: bool | None
    status_code: int | None
    verdict: Verdict
    detail: str = ""

    @property
    def vulnerable(self) -> bool:
        return self.verdict == "FAIL"


@dataclass(frozen=True)
class AuthAnalysis:
    """Result of the full tampering suite."""

    baseline_accepted: bool
    checks: tuple[AuthCheck, ...]
    replay_accepted: bool | None
    evidence: tuple[str, ...]
    outcome: Outcome
    probes: int = 0

    @property
    def weak_checks(self) -> tuple[AuthCheck, ...]:
        return tuple(check for check in self.checks if check.vulnerable)


def _flip(data: bytes, index: int = 0) -> bytes:
    if not data:
        return b"\x00"
    mutated = bytearray(data)
    mutated[index] ^= 0x01
    return bytes(mutated)


def _describe(status: int | None, accepted: bool) -> str:
    answer = "accepted" if accepted else "rejected"
    return f"{answer} (HTTP {status})" if status is not None else answer


def analyze_authentication(
    submit: Submit,
    sample: GcmMessage,
    *,
    truncated_tag_sizes: tuple[int, ...] = (8, 2),
) -> AuthAnalysis:
    """Run the authentication tampering suite against one valid sample."""
    probes = 0
    baseline = submit(sample)
    probes += 1
    if not baseline.accepted:
        return AuthAnalysis(
            baseline_accepted=False,
            checks=(),
            replay_accepted=None,
            evidence=(
                "the unmodified sample was rejected, so tampering results "
                "cannot be interpreted",
            ),
            outcome="UNVERIFIED",
            probes=probes,
        )

    candidates: list[tuple[str, str, GcmMessage]] = []
    if sample.ciphertext:
        candidates.append(
            (
                "Ciphertext modified",
                "reject: ciphertext is authenticated",
                sample.with_ciphertext(_flip(sample.ciphertext)),
            )
        )
    candidates.append(
        (
            "Tag modified",
            "reject: the tag must match exactly",
            sample.with_tag(_flip(sample.tag, len(sample.tag) - 1)),
        )
    )
    candidates.append(
        (
            "Nonce modified",
            "reject: the nonce is not part of the ciphertext",
            GcmMessage(_flip(sample.nonce, len(sample.nonce) - 1), sample.ciphertext, sample.tag, sample.aad),
        )
    )
    if sample.aad:
        candidates.append(
            (
                "AAD modified",
                "reject: associated data is authenticated",
                GcmMessage(sample.nonce, sample.ciphertext, sample.tag, _flip(sample.aad)),
            )
        )
    for size in truncated_tag_sizes:
        if len(sample.tag) > size:
            candidates.append(
                (
                    f"Tag truncated to {size} bytes",
                    f"reject: a {size}-byte tag is too weak to be accepted",
                    sample.with_tag(sample.tag[:size]),
                )
            )

    checks: list[AuthCheck] = []
    for name, expected, message in candidates:
        try:
            observation = submit(message)
        except Exception as error:  # noqa: BLE001 - reported as unverified
            checks.append(
                AuthCheck(name, expected, None, None, "UNVERIFIED", str(error))
            )
            continue
        probes += 1
        verdict: Verdict = "FAIL" if observation.accepted else "PASS"
        detail = (
            "target accepted a message it should have rejected"
            if observation.accepted
            else "target rejected the modified message"
        )
        checks.append(
            AuthCheck(
                name,
                expected,
                observation.accepted,
                observation.status_code,
                verdict,
                detail,
            )
        )

    try:
        replay = submit(sample)
        replay_accepted: bool | None = replay.accepted
        probes += 1
    except Exception:  # noqa: BLE001 - replay is informational only
        replay_accepted = None

    evidence = [
        f"unmodified sample accepted (HTTP {baseline.status_code})",
    ]
    for check in checks:
        evidence.append(
            f"{check.name}: {_describe(check.status_code, bool(check.accepted))}"
            if check.accepted is not None
            else f"{check.name}: no answer ({check.detail})"
        )
    if replay_accepted is not None:
        evidence.append(
            "replay of the identical message: "
            + ("accepted" if replay_accepted else "rejected")
            + " (GCM itself does not prevent replay)"
        )

    weak = [check for check in checks if check.vulnerable]
    if weak:
        outcome: Outcome = "SUCCESS"
        evidence.append(
            "authentication bypassed: "
            + ", ".join(check.name.lower() for check in weak)
        )
    elif any(check.verdict == "UNVERIFIED" for check in checks):
        outcome = "UNVERIFIED"
    else:
        outcome = "FAILED"
        evidence.append("every tampered variant was rejected")

    return AuthAnalysis(
        baseline_accepted=True,
        checks=tuple(checks),
        replay_accepted=replay_accepted,
        evidence=tuple(evidence),
        outcome=outcome,
        probes=probes,
    )
