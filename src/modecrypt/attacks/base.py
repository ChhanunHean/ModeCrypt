"""Shared result types for the cryptographic attack modules."""

from dataclasses import dataclass, field
from typing import Literal

AttackStatus = Literal["SUCCESS", "FAILED", "UNVERIFIED"]


@dataclass(frozen=True)
class AttackResult:
    """Outcome of a single, mode-specific attack attempt.

    ``objective`` is the concrete goal that was tested (for CBC this is
    normally access to an admin-only action). ``evidence`` records what was
    observed so a report can explain why the outcome was reached.
    """

    mode: str
    objective: str
    status: AttackStatus
    evidence: tuple[str, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if not self.mode.strip():
            raise ValueError("mode must not be empty")
        if not self.objective.strip():
            raise ValueError("objective must not be empty")
        if self.status not in {"SUCCESS", "FAILED", "UNVERIFIED"}:
            raise ValueError("status must be SUCCESS, FAILED, or UNVERIFIED")

    def as_dict(self) -> dict[str, object]:
        """Serialize for a JSON report (matches the report fields)."""
        return {
            "mode": self.mode,
            "objective": self.objective,
            "status": self.status,
            "evidence": list(self.evidence),
        }
