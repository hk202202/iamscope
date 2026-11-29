"""Shared result types."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Finding:
    """One rule match inside a policy."""

    rule_id: str
    severity: str
    statement_index: Optional[int]
    message: str
    fix_hint: str
    actions: tuple[str, ...] = ()
    statement_sid: Optional[str] = None
    line: int = 1

    def __post_init__(self) -> None:
        if self.severity not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {self.severity}")


@dataclass(frozen=True)
class Report:
    """Audit result for a single policy document."""

    policy_path: Optional[str]
    findings: tuple[Finding, ...]

    @property
    def summary(self) -> dict[str, int]:
        counts = {"high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            counts[finding.severity] += 1
        counts["total"] = len(self.findings)
        return counts

    def at_or_above(self, threshold: str) -> tuple[Finding, ...]:
        if threshold not in SEVERITY_RANK:
            raise ValueError(f"unknown severity: {threshold}")
        minimum = SEVERITY_RANK[threshold]
        return tuple(
            finding
            for finding in self.findings
            if SEVERITY_RANK[finding.severity] >= minimum
        )


@dataclass(frozen=True)
class Widening:
    """A way the new policy allows more than the old one."""

    kind: str
    message: str
    old_statement_index: Optional[int]
    new_statement_index: Optional[int]
