"""Shared decision model used by every TrustGate check."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict


@dataclass
class Finding:
    rule: str          # stable rule id, e.g. PROV-SUBJECT-MISMATCH
    message: str       # human-readable explanation
    blocking: bool = True
    detail: dict = field(default_factory=dict)


@dataclass
class Decision:
    check: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return not any(f.blocking for f in self.findings)

    def deny(self, rule: str, message: str, **detail) -> None:
        self.findings.append(Finding(rule, message, True, detail))

    def warn(self, rule: str, message: str, **detail) -> None:
        self.findings.append(Finding(rule, message, False, detail))

    def to_dict(self) -> dict:
        return {
            "check": self.check,
            "allowed": self.allowed,
            "findings": [asdict(f) for f in self.findings],
        }
