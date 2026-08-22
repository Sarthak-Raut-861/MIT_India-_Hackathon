"""Policy-as-Code evaluator. YAML purpose registries → deterministic violations."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from engine.models import Finding, Violation

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"

DPDPA = {
    "PURPOSE_DRIFT": (
        "Section 6",
        "Consent & Purpose Limitation",
        "Personal data may be processed only for the purpose specified in the notice / consent. Using KYC identifiers for marketing, fulfilment or model-training is purpose drift.",
    ),
    "PURPOSE_REUSE": (
        "Section 6 read with Section 8(7)",
        "Purpose Limitation at Storage/Use",
        "Stored personal data is being processed for a purpose other than the one it was collected under, without fresh notice and consent. Every later use of stored data must stay within its bound purpose.",
    ),
    "RESPONSE_FIELD_DRIFT": (
        "Section 6",
        "Purpose Limitation at Output",
        "The API returned fields that are not part of its contract for the declared purpose. Returning data nobody called for is processing beyond the specified purpose.",
    ),
    "RESPONSE_PII_LEAK": (
        "Section 8(5)",
        "Security Safeguards",
        "Raw confidential identifiers were returned in the API response although the declared purpose does not entitle the API to disclose them.",
    ),
    "PURPOSE_MISMATCH_RESPONSE": (
        "Section 6",
        "Consent & Purpose Limitation",
        "The downstream API declared, in its own response, that it processed the data for a purpose different from the one it was called for.",
    ),
    "UNEXPECTED_THIRD_PARTY": (
        "Section 8(5)",
        "Security Safeguards / Breach",
        "The API response references a host outside the outbound allowlist — an unauthorised third-party side effect.",
    ),
    "TEMP_DATA_EXPIRED": (
        "Section 8(7)",
        "Erasure / Retention Limit",
        "Short-lived data (OTP, reset token, session, temporary location, cart, verification doc) must be erased once its purpose is served. An expired value is still stored and being processed — it outlived its purpose.",
    ),
    "BLOCKED_FIELD": (
        "Section 6 read with Section 8",
        "Data Minimisation",
        "The endpoint's policy forbids this category of personal data. Collecting or transmitting it is processing beyond what is necessary for the specified purpose.",
    ),
    "DATA_MINIMIZATION": (
        "Section 8(1)",
        "General Obligations of Data Fiduciary",
        "A Data Fiduciary must process only such personal data as is necessary for the specified purpose. Extra PII on this payload violates minimisation.",
    ),
    "RETENTION_EXPIRED": (
        "Section 8(7)",
        "Erasure / Retention Limit",
        "Personal data must be erased when it is no longer necessary for the specified purpose, unless retention is required by law. TTL has lapsed.",
    ),
    "SHADOW_AI_OUTBOUND": (
        "Section 8(5)",
        "Security Safeguards / Breach",
        "Unmasked personal data leaving the fiduciary's boundary to an external LLM or analytics vendor is an unauthorised disclosure — a personal data breach.",
    ),
    "PII_IN_LOG": (
        "Section 8(5)",
        "Security Safeguards",
        "Plaintext PII in application logs, debug traces or APM dumps is an unreasonably weak security safeguard and a foreseeable leak path.",
    ),
    "UNMASKED_SENSITIVE": (
        "Section 8(4)–8(5)",
        "Accuracy & Security",
        "Sensitive identifiers (Aadhaar, PAN, biometrics) were observed in plaintext on the wire. Reasonable security safeguards were not applied.",
    ),
    "NEEDLESS_COLLECTION": (
        "Section 6 read with Section 8(1)",
        "Need-to-Know / Data Minimisation",
        "This website's declared purpose does not require this confidential field. The Data Principal must be warned not to enter it; copies already taken must be swept and masked.",
    ),
}


def load_policies(directory: Path | None = None) -> dict[str, dict[str, Any]]:
    d = directory or POLICIES_DIR
    out: dict[str, dict[str, Any]] = {}
    for p in sorted(d.glob("*.yaml")):
        with p.open("r", encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        sid = doc.get("service_id") or p.stem
        out[sid] = doc
        # Also index by endpoint for convenience
        out[doc.get("endpoint", "")] = doc
    return out


def _v(code: str, title: str, detail: str, severity: str) -> Violation:
    sec, sec_title, _ = DPDPA[code]
    return Violation(
        code=code,
        title=title,
        detail=detail,
        dpdpa_section=sec,
        dpdpa_title=sec_title,
        severity=severity,
    )


def reuse_violation(drift: Any) -> Violation:
    """PURPOSE_REUSE — stored data processed outside its bound purpose."""
    return _v(
        "PURPOSE_REUSE",
        f"Stored {drift.pii_type} reused: {drift.bound_purpose} → {drift.observed_purpose}",
        f"{drift.pii_type} (principal {drift.principal_id}) was collected on "
        f"{drift.collected_via} for {drift.bound_purpose} at {drift.collected_at} and stored at "
        f"{drift.stored_at}. It is now being processed for {drift.observed_purpose} on "
        f"{drift.service_name} — outside the purpose it was collected under.",
        "CRITICAL",
    )


def behavior_violation(check: Any) -> Violation:
    """Map an API Behavior Verifier check onto a DPDPA violation."""
    return _v(
        check.code,
        check.title,
        check.detail,
        check.severity,
    )


def temp_violation(finding: Any, ttl_human: str, severity: str) -> Violation:
    """TEMP_DATA_EXPIRED — expired short-lived data still in storage / reuse."""
    return _v(
        "TEMP_DATA_EXPIRED",
        f"Expired {finding.temp_type} still stored and reused",
        f"{finding.temp_type} ({finding.display}) was bound to a {ttl_human} TTL at collection. "
        f"Its purpose is served — it should have been erased under Section 8(7), but the value "
        f"is still present and is being processed again (field {finding.field_path}).",
        severity,
    )


def _payload_keys(payload: Any) -> set[str]:
    if not isinstance(payload, dict):
        return set()
    keys: set[str] = set()

    def rec(o: Any) -> None:
        if isinstance(o, dict):
            for k, v in o.items():
                keys.add(str(k).lower())
                rec(v)
        elif isinstance(o, list):
            for i in o:
                rec(i)

    rec(payload)
    return keys


def evaluate(
    policy: dict[str, Any] | None,
    payload: Any,
    findings: list[Finding],
    *,
    declared_purpose: str = "",
    observed_purpose: str = "",
    destination: str = "",
    retention_days_over: int = 0,
    is_log: bool = False,
) -> list[Violation]:
    violations: list[Violation] = []
    if not policy:
        if findings:
            violations.append(
                _v(
                    "UNMASKED_SENSITIVE",
                    "Unmasked PII on unregistered endpoint",
                    "Traffic hit a route with no Policy-as-Code contract. Sensitive identifiers were still present in plaintext.",
                    "HIGH",
                )
            )
        return violations

    dm = policy.get("data_minimization") or {}
    blocked = {str(x).lower() for x in dm.get("blocked_fields") or []}
    allowed = {str(x).lower() for x in dm.get("allowed_fields") or []}
    keys = _payload_keys(payload)

    for b in blocked:
        if b in keys:
            violations.append(
                _v(
                    "BLOCKED_FIELD",
                    f"Blocked field '{b}' present on {policy.get('endpoint')}",
                    f"Policy for {policy.get('service_name')} forbids '{b}' on this endpoint under purpose {policy.get('declared_purpose')}.",
                    "CRITICAL"
                    if b
                    in {
                        "aadhaar",
                        "aadhaar_number",
                        "pan",
                        "pan_number",
                        "biometric_data",
                        "face_embedding",
                        "ssn",
                        "ssn_number",
                        "itin",
                        "nino",
                        "sin",
                        "sin_number",
                        "national_id",
                        "foreign_passport",
                        "passport_number",
                    }
                    else "HIGH",
                )
            )

    policy_purpose = (policy.get("declared_purpose") or "").upper()
    obs = (observed_purpose or declared_purpose or "").upper()
    if obs and policy_purpose and obs not in {policy_purpose, "UNSPECIFIED"} and findings:
        if obs in {"MARKETING", "ADS", "TRAINING", "ANALYTICS", "LLM_TRAINING"}:
            violations.append(
                _v(
                    "PURPOSE_DRIFT",
                    f"Purpose drift: {policy_purpose} → {obs}",
                    f"Identifiers collected for {policy_purpose} were observed being processed for {obs}. DPDPA Section 6 confines processing to the specified purpose.",
                    "CRITICAL",
                )
            )

    allowlist = [h.lower() for h in (policy.get("outbound_allowlist") or [])]
    dest = (destination or "").lower()
    if dest.startswith("http") and allowlist:
        if not any(h in dest for h in allowlist):
            if findings:
                violations.append(
                    _v(
                        "SHADOW_AI_OUTBOUND",
                        "Outbound PII to unauthorised third party",
                        f"Payload containing personal data targeted {destination}, which is outside the service allowlist ({', '.join(allowlist)}).",
                        "CRITICAL",
                    )
                )

    if policy.get("shadow_ai") and findings and dest and "novabharat.internal" not in dest:
        if not any(v.code == "SHADOW_AI_OUTBOUND" for v in violations):
            violations.append(
                _v(
                    "SHADOW_AI_OUTBOUND",
                    "Shadow-AI leak path",
                    "Sahayak SupportBot is forwarding unredacted personal data toward an external model API.",
                    "CRITICAL",
                )
            )

    if is_log and findings:
        violations.append(
            _v(
                "PII_IN_LOG",
                "Plaintext PII in logs / debug trace",
                "Application logs are a high-exfiltration surface (SIEM exports, support bundles, APM). PII must be tokenised before emit.",
                "HIGH",
            )
        )

    if retention_days_over and retention_days_over > 0:
        ttl = (policy.get("retention_policy") or {}).get("max_retention_days", 30)
        violations.append(
            _v(
                "RETENTION_EXPIRED",
                f"Retention overrun by {retention_days_over} days",
                f"Policy TTL is {ttl} days. Records for this principal are {ttl + retention_days_over} days old and were not erased.",
                "HIGH",
            )
        )

    def _leaf(path: str) -> str:
        return path.split(".")[-1].split("[")[0].lower()

    HIGH_RISK = {"AADHAAR", "BIOMETRIC", "PAN", "CARD", "BANK", "PASSPORT", "VOTER", "SSN", "ITIN", "NINO", "SIN", "FOREIGN_PASSPORT", "DRIVER_LICENSE", "NATIONAL_ID"}

    if findings and allowed:
        sensitive = {f.pii_type for f in findings}
        if "AADHAAR" in sensitive and "aadhaar_number" not in allowed and "aadhaar" not in allowed:
            if not any(v.code == "BLOCKED_FIELD" for v in violations):
                violations.append(
                    _v(
                        "DATA_MINIMIZATION",
                        "Aadhaar not required for this purpose",
                        "Aadhaar is not in the allowed field set for this endpoint. Collection fails the necessity test.",
                        "CRITICAL",
                    )
                )

    unjustified = [
        f
        for f in findings
        if f.pii_type in HIGH_RISK and _leaf(f.field_path) not in allowed
    ]
    if unjustified and not violations:
        top = max(unjustified, key=lambda f: {"AADHAAR": 5, "BIOMETRIC": 5, "PAN": 4}.get(f.pii_type, 1))
        sev = "CRITICAL" if top.pii_type in {"AADHAAR", "BIOMETRIC", "PAN", "SSN", "ITIN", "NINO", "SIN", "FOREIGN_PASSPORT"} else "HIGH"
        violations.append(
            _v(
                "UNMASKED_SENSITIVE",
                f"Unmasked {top.pii_type} on {policy.get('endpoint')}",
                "Plaintext identifier crossed the trust boundary without format-preserving redaction.",
                sev,
            )
        )

    # Deduplicate by code+title
    uniq: list[Violation] = []
    seen: set[str] = set()
    for v in violations:
        k = v.code + v.title
        if k in seen:
            continue
        seen.add(k)
        uniq.append(v)
    return uniq
