from collections.abc import Mapping

from modecrypt.core.findings import Finding, FindingStatus

CHECKS = (
    ("authenticated_before_decryption", "Token integrity checked before decryption"),
    ("uniform_decryption_errors", "Decryption failures use a uniform client response"),
    ("regular_user_denied_admin_access", "Regular user denied admin-only access"),
)
STATUSES: dict[bool | None, FindingStatus] = {
    True: "PASS",
    False: "FAIL",
    None: "UNVERIFIED",
}


def review_cbc(evidence: Mapping[str, object]) -> tuple[Finding, ...]:
    findings = []
    for key, label in CHECKS:
        value = evidence.get(key)
        if value is not None and not isinstance(value, bool):
            raise ValueError(f"{key} must be true, false, or null")
        findings.append(Finding(label, STATUSES[value]))

    return tuple(findings)
