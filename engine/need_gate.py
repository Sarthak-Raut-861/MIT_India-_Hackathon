"""Need-to-Know Gate — deterministic, not the LLM.

Need(site, field) = field is allowed for that website's declared purpose
                    AND not on the blocked list.

Confidential data that fails Need() raises a dual alert:
  Data Principal  — do not enter this on this website
  Command Center  — NEEDLESS_COLLECTION incident
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from engine.models import Finding, Violation
from engine.pii_engine import _FIELD_HINTS

# Inverse of field hints.
PII_TO_FIELDS: dict[str, set[str]] = {}
for _field, _pii in _FIELD_HINTS.items():
    PII_TO_FIELDS.setdefault(_pii, set()).add(_field)

CONFIDENTIAL = {
    "AADHAAR",
    "BIOMETRIC",
    "PAN",
    "CARD",
    "BANK",
    "PASSPORT",
    "VOTER",
    "UPI",
    "GSTIN",
    # foreign / global identifiers — a foreign principal's SSN/NINO/SIN etc.
    "SSN",
    "ITIN",
    "NINO",
    "SIN",
    "FOREIGN_PASSPORT",
    "DRIVER_LICENSE",
    "NATIONAL_ID",
}

SITE_CATALOG: list[dict[str, Any]] = [
    {
        "id": "kartsetu",
        "name": "KartSetu",
        "kind": "website",
        "purpose": "ORDER_DELIVERY",
        "form_fields": [
            "customer_name",
            "delivery_address",
            "phone_number",
            "aadhaar_number",
            "pan_number",
            "upi_id",
        ],
    },
    {
        "id": "nivaas",
        "name": "Nivaas",
        "kind": "website",
        "purpose": "ACCOUNT_MANAGEMENT",
        "form_fields": [
            "customer_name",
            "email_address",
            "phone_number",
            "pan_number",
            "upi_id",
            "aadhaar_number",
        ],
    },
    {
        "id": "paysetu_kyc",
        "name": "PaySetu KYC",
        "kind": "website",
        "purpose": "KYC_VERIFICATION",
        "form_fields": [
            "customer_name",
            "aadhaar_number",
            "pan_number",
            "phone_number",
            "face_embedding",
        ],
    },
    {
        "id": "sahayak",
        "name": "Sahayak Support",
        "kind": "website",
        "purpose": "CUSTOMER_SUPPORT",
        "form_fields": [
            "ticket_id",
            "message",
            "customer_name",
            "aadhaar_number",
            "pan_number",
            "phone_number",
        ],
    },
]

_FOREIGN_BLOCKED = [
    "ssn",
    "ssn_number",
    "itin",
    "nino",
    "sin",
    "sin_number",
    "national_id",
    "foreign_passport",
    "passport_number",
    "driver_license",
    "driver_license_number",
]


def _blocked(*extra: str) -> list[str]:
    return list(extra) + _FOREIGN_BLOCKED


HOP_POLICIES: dict[str, dict[str, Any]] = {
    "analytics": {
        "service_id": "analytics",
        "service_name": "Mixpanel / Ads",
        "endpoint": "https://api.mixpanel.com",
        "declared_purpose": "ANALYTICS",
        "data_minimization": {"allowed_fields": [], "blocked_fields": _blocked("aadhaar_number", "pan_number", "upi_id", "phone_number")},
    },
    "llm": {
        "service_id": "llm",
        "service_name": "External LLM",
        "endpoint": "https://api.openai.com",
        "declared_purpose": "MODEL_INFERENCE",
        "data_minimization": {"allowed_fields": ["ticket_id"], "blocked_fields": _blocked("aadhaar_number", "pan_number", "phone_number")},
    },
    "logs": {
        "service_id": "logs",
        "service_name": "CloudWatch Logs",
        "endpoint": "cloudwatch://debug",
        "declared_purpose": "DEBUG",
        "data_minimization": {"allowed_fields": ["order_id"], "blocked_fields": _blocked("aadhaar_number", "pan_number", "email_address")},
    },
}


def _leaf(path: str) -> str:
    return path.split(".")[-1].split("[")[0].lower()


def _sets(policy: dict[str, Any] | None) -> tuple[set[str], set[str]]:
    dm = (policy or {}).get("data_minimization") or {}
    allowed = {str(x).lower() for x in dm.get("allowed_fields") or []}
    blocked = {str(x).lower() for x in dm.get("blocked_fields") or []}
    return allowed, blocked


def field_needed(policy: dict[str, Any] | None, field: str, pii_type: str | None = None) -> bool:
    """Need(site, field) — the only decision the Gate makes."""
    allowed, blocked = _sets(policy)
    leaf = field.lower()
    pii = pii_type or _FIELD_HINTS.get(leaf)
    aliases = {leaf}
    if pii:
        aliases |= PII_TO_FIELDS.get(pii, set())
    if aliases & blocked:
        return False
    if aliases & allowed:
        return True
    if pii in CONFIDENTIAL:
        return False
    return False


def pii_needed(policy: dict[str, Any] | None, pii_type: str, field_path: str = "") -> bool:
    return field_needed(policy, _leaf(field_path) if field_path else "", pii_type)


@dataclass
class GateVerdict:
    field: str
    pii_type: str
    needed: bool
    severity: str
    user_alert: str
    soc_alert: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _severity(pii_type: str) -> str:
    if pii_type in {"AADHAAR", "BIOMETRIC", "PAN", "SSN", "ITIN", "NINO", "SIN", "FOREIGN_PASSPORT"}:
        return "CRITICAL"
    if pii_type in CONFIDENTIAL:
        return "HIGH"
    return "MEDIUM"


def user_message(site_name: str, purpose: str, pii_type: str, field: str) -> str:
    pretty = pii_type.replace("_", " ").title()
    return (
        f"{site_name} does not need your {pretty} ({field}) for {purpose or 'this purpose'}. "
        f"Do not enter it. DPDPA Section 6 / 8(1) — data minimisation."
    )


def soc_message(site_name: str, purpose: str, pii_type: str, principal_id: str) -> str:
    who = principal_id or "unknown principal"
    return (
        f"NEEDLESS_COLLECTION · {site_name} · {pii_type} · {who} · purpose {purpose or '—'}. "
        f"Field is outside Policy-as-Code allowed set."
    )


def evaluate_fields(
    policy: dict[str, Any] | None,
    fields: list[str],
    *,
    site_name: str = "",
    principal_id: str = "",
) -> list[GateVerdict]:
    purpose = (policy or {}).get("declared_purpose") or ""
    name = site_name or (policy or {}).get("service_name") or "this website"
    out: list[GateVerdict] = []
    for field in fields:
        leaf = field.lower()
        pii = _FIELD_HINTS.get(leaf)
        needed = field_needed(policy, leaf, pii)
        if needed:
            continue
        if not pii or (pii not in CONFIDENTIAL and pii not in {"MOBILE", "EMAIL"}):
            continue
        sev = _severity(pii) if pii in CONFIDENTIAL else "MEDIUM"
        out.append(
            GateVerdict(
                field=leaf,
                pii_type=pii,
                needed=False,
                severity=sev,
                user_alert=user_message(name, purpose, pii, leaf),
                soc_alert=soc_message(name, purpose, pii, principal_id),
            )
        )
    return out


def evaluate_findings(
    policy: dict[str, Any] | None,
    findings: list[Finding],
    *,
    site_name: str = "",
    principal_id: str = "",
) -> list[GateVerdict]:
    purpose = (policy or {}).get("declared_purpose") or ""
    name = site_name or (policy or {}).get("service_name") or "this website"
    out: list[GateVerdict] = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        needed = pii_needed(policy, f.pii_type, f.field_path)
        if needed:
            continue
        if f.pii_type not in CONFIDENTIAL and f.pii_type not in {"MOBILE", "EMAIL", "FOREIGN_PHONE"}:
            continue
        # Phone/email are needless only when not allowed.
        key = (f.pii_type, _leaf(f.field_path))
        if key in seen:
            continue
        seen.add(key)
        sev = _severity(f.pii_type)
        out.append(
            GateVerdict(
                field=_leaf(f.field_path),
                pii_type=f.pii_type,
                needed=False,
                severity=sev,
                user_alert=user_message(name, purpose, f.pii_type, _leaf(f.field_path)),
                soc_alert=soc_message(name, purpose, f.pii_type, principal_id),
            )
        )
    return out


def violations_from(verdicts: list[GateVerdict]) -> list[Violation]:
    from engine.policy_evaluator import _v

    out: list[Violation] = []
    for v in verdicts:
        out.append(
            _v(
                "NEEDLESS_COLLECTION",
                f"{v.pii_type} not required on this website",
                v.soc_alert,
                v.severity,
            )
        )
    return out


def summarize(verdicts: list[GateVerdict], site_name: str, purpose: str) -> dict[str, Any]:
    needless = [v for v in verdicts if not v.needed]
    return {
        "site": site_name,
        "purpose": purpose,
        "needless_count": len(needless),
        "block": any(v.severity == "CRITICAL" for v in needless),
        "user_message": needless[0].user_alert if needless else f"{site_name} only asked for data it needs for {purpose}.",
        "soc_summary": (
            f"{len(needless)} needless field(s) on {site_name}: "
            + ", ".join(f"{v.pii_type}/{v.field}" for v in needless)
            if needless
            else "NEED_OK"
        ),
        "verdicts": [v.to_dict() for v in verdicts],
    }
