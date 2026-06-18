"""Data models for blue-kql-hunt."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Alert and incident severity levels ordered by risk."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def base_score(self) -> int:
        return {
            Severity.LOW: 20,
            Severity.MEDIUM: 45,
            Severity.HIGH: 75,
            Severity.CRITICAL: 95,
        }[self]

    @classmethod
    def from_str(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(f"Unsupported severity: {value!r}")


@dataclass(frozen=True, slots=True)
class MitreMapping:
    """MITRE ATT&CK technique reference."""

    technique_id: str
    technique_name: str
    tactic: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DetectionRule:
    """Declarative or analytic detection rule."""

    rule_id: str
    name: str
    description: str
    severity: Severity
    mitre: list[MitreMapping]
    log_sources: list[str] = field(default_factory=list)
    field_patterns: dict[str, str] = field(default_factory=dict)
    analytic_type: str = "pattern"
    containment_actions: list[str] = field(default_factory=list)
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class Alert:
    """Single detection hit against a normalized log event."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    timestamp: str
    user_principal_name: str
    ip_address: str
    mitre: list[MitreMapping]
    evidence: dict[str, Any]
    containment_actions: list[str] = field(default_factory=list)
    event_id: str = ""
    log_source: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(slots=True)
class ContainmentStep:
    """Actionable responder containment step."""

    priority: int
    action: str
    target: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Incident:
    """Correlated security incident grouping related alerts."""

    incident_id: str
    title: str
    severity: Severity
    risk_score: int
    first_seen: str
    last_seen: str
    affected_users: list[str]
    source_ips: list[str]
    mitre_techniques: list[MitreMapping]
    alerts: list[Alert]
    containment_plan: list[ContainmentStep]

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "title": self.title,
            "severity": self.severity.value,
            "risk_score": self.risk_score,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "affected_users": self.affected_users,
            "source_ips": self.source_ips,
            "mitre_techniques": [m.to_dict() for m in self.mitre_techniques],
            "alerts": [a.to_dict() for a in self.alerts],
            "containment_plan": [c.to_dict() for c in self.containment_plan],
        }


@dataclass(slots=True)
class HuntReport:
    """Complete hunt output across all evaluated events."""

    generated_at: str
    total_events: int
    total_alerts: int
    total_incidents: int
    incidents: list[Incident]
    uncorrelated_alerts: list[Alert] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "total_events": self.total_events,
            "total_alerts": self.total_alerts,
            "total_incidents": self.total_incidents,
            "incidents": [inc.to_dict() for inc in self.incidents],
            "uncorrelated_alerts": [a.to_dict() for a in self.uncorrelated_alerts],
        }
