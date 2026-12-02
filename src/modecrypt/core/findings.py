from dataclasses import dataclass
from typing import Literal

FindingStatus = Literal["PASS", "FAIL", "UNVERIFIED"]


@dataclass(frozen=True)
class Finding:
    label: str
    status: FindingStatus
