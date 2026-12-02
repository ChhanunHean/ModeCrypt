from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from modecrypt.attacks.cbc.review import review_cbc
from modecrypt.core.findings import Finding

AssessmentStatus = Literal["PASS", "FAIL", "UNVERIFIED", "PENDING"]

KNOWN_MODES = frozenset({"CBC", "CFB", "CTR", "ECB", "GCM", "OFB"})
REVIEWS = {"CBC": review_cbc}


@dataclass(frozen=True)
class Assessment:
    mode: str | None
    status: AssessmentStatus
    findings: tuple[Finding, ...] = ()


def assess(evidence: Mapping[str, object]) -> Assessment:
    raw_mode = evidence.get("mode")
    if raw_mode is None:
        return Assessment(mode=None, status="UNVERIFIED")

    if not isinstance(raw_mode, str) or raw_mode.strip().upper() not in KNOWN_MODES:
        raise ValueError("mode must be one of CBC, CFB, CTR, ECB, GCM, or OFB")

    mode = raw_mode.strip().upper()
    review = REVIEWS.get(mode)
    if review is None:
        return Assessment(mode=mode, status="PENDING")

    findings = review(evidence)
    statuses = {finding.status for finding in findings}
    if "FAIL" in statuses:
        return Assessment(mode, "FAIL", findings)
    if statuses == {"PASS"}:
        return Assessment(mode, "PASS", findings)
    return Assessment(mode, "UNVERIFIED", findings)
