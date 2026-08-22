"""Shared dataclasses for DataSentinel runtime objects."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


def _dump(obj: Any) -> Any:
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    if isinstance(obj, list):
        return [_dump(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _dump(v) for k, v in obj.items()}
    return obj


@dataclass
class Finding:
    pii_type: str
    field_path: str
    last4: str
    sha256: str
    valid: bool
    span: tuple[int, int] | None = None
    display: str = ""
    token: str = ""
    # IN / US / UK / CA / AU / … / FOREIGN / GLOBAL — which jurisdiction the
    # identifier belongs to (foreign principals have no Aadhaar/PAN).
    jurisdiction: str = "GLOBAL"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["span"] = list(self.span) if self.span else None
        return d


@dataclass
class Violation:
    code: str
    title: str
    detail: str
    dpdpa_section: str
    dpdpa_title: str
    severity: str  # LOW MEDIUM HIGH CRITICAL

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RiskBreakdown:
    score: float
    tier: str
    color: str
    exposure_inr: int
    factors: dict[str, float]
    action: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Incident:
    id: str
    ts: str
    service_id: str
    service_name: str
    endpoint: str
    method: str
    destination: str
    findings: list[Finding] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    risk: RiskBreakdown | None = None
    autohealed: bool = False
    autoheal_enforced: bool = False
    latency_us: int = 0
    latency_budget: list[dict[str, int]] = field(default_factory=list)
    status: str = "open"  # open, healed, shredded, verified, allowed
    stage: str = "detect"
    lineage_path: list[str] = field(default_factory=list)
    payload_redacted: Any = None
    payload_healed: Any = None
    declared_purpose: str = ""
    observed_purpose: str = ""
    explanation: str = ""
    dpdpa: list[dict[str, str]] = field(default_factory=list)
    principal_id: str = ""
    github_pr: dict[str, Any] | None = None
    erasure_proof: dict[str, Any] | None = None
    verify_probe: dict[str, Any] | None = None
    scenario: str | None = None
    kind: str = "violation"  # violation | allowed | system
    gate: dict[str, Any] | None = None
    principal_alert: dict[str, Any] | None = None
    purpose_bindings: list[dict[str, Any]] = field(default_factory=list)
    # API Behavior Verifier verdict — what the downstream actually did vs what
    # it was called for: {ok, action, checks[], sanitized_response, quarantined}
    behavior: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["findings"] = [f.to_dict() if isinstance(f, Finding) else f for f in self.findings]
        d["violations"] = [v.to_dict() if isinstance(v, Violation) else v for v in self.violations]
        d["risk"] = self.risk.to_dict() if isinstance(self.risk, RiskBreakdown) else self.risk
        return d
