"""Shared data model for audit findings."""

from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITIES = ("info", "low", "medium", "high", "critical")
SEVERITY_RANK = {severity: index for index, severity in enumerate(SEVERITIES)}
SEVERITY_LABELS = {
    "info": "INFO",
    "low": "BAJO",
    "medium": "MEDIO",
    "high": "ALTO",
    "critical": "CRÍTICO",
}


@dataclass(frozen=True)
class Finding:
    """One audit observation."""

    check: str
    severity: str  # info | low | medium | high | critical
    title: str
    evidence: str | None = None
    remediation: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)
