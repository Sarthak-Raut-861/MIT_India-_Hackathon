"""Deterministic Privacy Risk Score — 0-100 plus ₹ INR exposure."""

from __future__ import annotations

from engine.models import Finding, RiskBreakdown, Violation
from engine.pii_engine import SENSITIVITY

WEIGHTS = {
    "severity": 0.30,
    "pii_sensitivity": 0.25,
    "exposure_scope": 0.15,
    "purpose_mismatch": 0.10,
    "retention_risk": 0.10,
    "event_frequency": 0.05,
    "data_location_risk": 0.05,
}

_SEV_RANK = {"LOW": 22, "MEDIUM": 48, "HIGH": 74, "CRITICAL": 96}

EXTERNAL_HOST_HINTS = (
    "openai.com",
    "api.openai.com",
    "anthropic.com",
    "googleapis.com",
    "generativelanguage.googleapis.com",
    "groq.com",
    "mixpanel.com",
    "segment.com",
    "amplitude.com",
    "analytics",
    "llm",
)


def _tier(score: float) -> tuple[str, str, str]:
    if score <= 25:
        return "LOW", "#3dff9a", "Passive Logging"
    if score <= 50:
        return "MEDIUM", "#ffb020", "Dashboard Alert"
    if score <= 75:
        return "HIGH", "#ff7a45", "Auto-Heal Suggested"
    return "CRITICAL", "#ff2d55", "Auto-Heal Enforced + Legal Export"


def exposure_from_score(score: float) -> int:
    """Map 0-100 risk onto the DPDPA penalty bands (rupees)."""
    s = max(0.0, min(100.0, score))
    if s <= 25:
        return int((s / 25.0) * 5_000_000)  # ₹0 – ₹50 Lakh
    if s <= 50:
        t = (s - 25.0) / 25.0
        return int(5_000_000 + t * (50_000_000 - 5_000_000))  # ₹50 Lakh – ₹5 Cr
    if s <= 75:
        t = (s - 50.0) / 25.0
        return int(50_000_000 + t * (1_500_000_000 - 50_000_000))  # ₹5 Cr – ₹150 Cr
    t = (s - 75.0) / 25.0
    return int(1_500_000_000 + t * (2_500_000_000 - 1_500_000_000))  # ₹150 Cr – ₹250 Cr


def _severity(violations: list[Violation], findings: list[Finding]) -> float:
    if violations:
        return max(_SEV_RANK.get(v.severity, 50) for v in violations)
    if any(f.pii_type in {"AADHAAR", "BIOMETRIC", "PAN"} for f in findings):
        return 90
    if findings:
        return 55
    return 8


def _pii_sensitivity(findings: list[Finding]) -> float:
    if not findings:
        return 5
    return max(SENSITIVITY.get(f.pii_type, 40) for f in findings)


def _exposure_scope(destination: str, autohealed: bool) -> float:
    dest = (destination or "").lower()
    if autohealed:
        return 12
    if any(h in dest for h in EXTERNAL_HOST_HINTS):
        return 100
    if "log" in dest or "cloudwatch" in dest or "debug" in dest:
        return 88
    if "s3" in dest or "backup" in dest:
        return 70
    if "analytics" in dest or "third" in dest:
        return 92
    if "postgres" in dest or "redis" in dest or "db" in dest:
        return 48
    return 40


def _purpose_mismatch(violations: list[Violation]) -> float:
    if any(v.code in {"PURPOSE_DRIFT", "PURPOSE_REUSE"} for v in violations):
        return 95
    if any(v.code == "DATA_MINIMIZATION" for v in violations):
        return 70
    return 8


def _retention(violations: list[Violation]) -> float:
    if any(v.code == "RETENTION_EXPIRED" for v in violations):
        return 90
    return 6


def _location(destination: str, violations: list[Violation]) -> float:
    dest = (destination or "").lower()
    if any(v.code == "SHADOW_AI_OUTBOUND" for v in violations) or "openai" in dest or "anthropic" in dest:
        return 100
    if "mixpanel" in dest or "segment" in dest:
        return 85
    if dest.startswith("http") and "novabharat.internal" not in dest:
        return 70
    return 20


def calculate(
    findings: list[Finding],
    violations: list[Violation],
    destination: str = "",
    autohealed: bool = False,
    recent_same_count: int = 0,
) -> RiskBreakdown:
    factors = {
        "severity": _severity(violations, findings),
        "pii_sensitivity": _pii_sensitivity(findings),
        "exposure_scope": _exposure_scope(destination, autohealed),
        "purpose_mismatch": _purpose_mismatch(violations),
        "retention_risk": _retention(violations),
        "event_frequency": min(100.0, 10 + recent_same_count * 18),
        "data_location_risk": _location(destination, violations),
    }
    score = sum(factors[k] * WEIGHTS[k] for k in WEIGHTS)
    high_id = any(f.pii_type in {"AADHAAR", "BIOMETRIC", "SSN", "ITIN", "NINO", "SIN", "FOREIGN_PASSPORT"} for f in findings)
    if high_id and not autohealed and any(v.severity == "CRITICAL" for v in violations):
        # Unmasked Aadhaar / biometrics / foreign national IDs are Section 8(5)
        # class events even on an internal hop.
        score = max(score, 87.0)
        factors["exposure_scope"] = max(factors["exposure_scope"], 90)
        factors["data_location_risk"] = max(factors["data_location_risk"], 80)
    if autohealed:
        # Intercepted in-flight — residual procedural risk only.
        score = min(score, 24.0) * 0.55 + 6.0
        factors["exposure_scope"] = min(factors["exposure_scope"], 12)
    score = round(max(0.0, min(100.0, score)), 1)
    tier, color, action = _tier(score)
    exposure = exposure_from_score(score)
    if autohealed:
        exposure = min(exposure, 400_000)  # residual ₹4 Lakh procedural
    return RiskBreakdown(
        score=score,
        tier=tier,
        color=color,
        exposure_inr=int(exposure),
        factors={k: round(v, 1) for k, v in factors.items()},
        action=action,
    )
