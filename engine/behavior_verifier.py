"""API Behavior Verifier — the response / side-effect gate.

The request gate proves the CALLER only sent what the declared purpose allows.
This module proves the API only DID what it was called for:

  RESPONSE_FIELD_DRIFT       returned fields the api_contract does not allow for
                             this purpose (extra work / hidden output)
  RESPONSE_PII_LEAK          raw PII in the response that the purpose does not
                             entitle the API to return
  PURPOSE_MISMATCH_RESPONSE  the downstream itself declares a different purpose
                             in its response headers (x-purpose / x-used-for)
  UNEXPECTED_THIRD_PARTY     the response points at / forwards to a host outside
                             the outbound allowlist (side-effect exfiltration)

Enforcement ladder (per policy api_contract.behavior_enforce):
  alert  → SOC incident only (default)
  redact → leaked PII is masked in the response before it reaches the caller
           (auto-heal ON implies redact)
  block  → the response is quarantined (HTTP 403) instead of being returned
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from typing import Any

from engine.models import Finding
from engine.need_gate import CONFIDENTIAL
from engine.pii_engine import detect

_URL_HOST = re.compile(r"https?://([A-Za-z0-9.\-]+)")
_HEADER_PURPOSE = ("x-purpose", "x-used-for", "x-processing-purpose")


@dataclass
class BehaviorCheck:
    code: str
    title: str
    detail: str
    severity: str
    expected: str
    observed: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class BehaviorVerdict:
    ok: bool
    action: str                      # VERIFIED | ALERT_SOC | REDACTED_RESPONSE | QUARANTINED
    checks: list[BehaviorCheck] = field(default_factory=list)
    sanitized_response: Any = None
    quarantined: bool = False
    enforce: str = "alert"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "enforce": self.enforce,
            "quarantined": self.quarantined,
            "checks": [c.to_dict() for c in self.checks],
            "sanitized_response": self.sanitized_response,
        }


def _contract(policy: dict[str, Any] | None) -> dict[str, Any]:
    return (policy or {}).get("api_contract") or {}


def _response_keys(obj: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            leaf = str(k).lower()
            keys.add(leaf)
            keys |= _response_keys(v, f"{prefix}.{leaf}")
    elif isinstance(obj, list):
        for i in obj:
            keys |= _response_keys(i, prefix)
    return keys


def _hosts_in(obj: Any) -> list[str]:
    hosts: set[str] = set()
    text = ""
    if isinstance(obj, dict):
        for v in obj.values():
            hosts |= set(_hosts_in(v))
    elif isinstance(obj, list):
        for i in obj:
            hosts |= set(_hosts_in(i))
    elif isinstance(obj, str):
        text = obj
    for m in _URL_HOST.finditer(text):
        hosts.add(m.group(1).lower())
    return sorted(hosts)


def verify(
    *,
    policy: dict[str, Any] | None,
    purpose: str,
    response_payload: Any,
    response_headers: dict[str, str] | None = None,
    outbound_allowlist: list[str] | None = None,
) -> BehaviorVerdict:
    """Compare what the API returned against what it was called to do."""
    headers = {k.lower(): v for k, v in (response_headers or {}).items()}
    contract = _contract(policy)
    allowed_out = {str(x).lower() for x in (contract.get("response_allowed_fields") or [])}
    enforce = str(contract.get("behavior_enforce") or "alert").lower()
    allowlist = [h.lower() for h in (outbound_allowlist or [])]

    checks: list[BehaviorCheck] = []
    observed_purpose = (purpose or "").upper()

    # --- 1. Field drift: returned fields the contract does not allow ---------
    if allowed_out:
        extra = sorted(_response_keys(response_payload) - allowed_out)
        for k in extra[:6]:
            checks.append(
                BehaviorCheck(
                    code="RESPONSE_FIELD_DRIFT",
                    title=f"API returned '{k}' — not in the contract for {observed_purpose}",
                    detail=(
                        f"The {observed_purpose} contract allows returning "
                        f"{sorted(allowed_out)}. The API returned '{k}', which this purpose "
                        "never asked for — hidden extra work at the output boundary."
                    ),
                    severity="HIGH",
                    expected=f"fields ⊆ {sorted(allowed_out)}",
                    observed=f"extra field '{k}'",
                )
            )

    # --- 2. PII leak: raw PII in the response this purpose may not return ----
    findings, _ = detect(response_payload)
    for f in findings:
        if f.pii_type not in CONFIDENTIAL:
            continue
        leaf = f.field_path.split(".")[-1].split("[")[0].lower()
        if leaf in allowed_out:
            continue
        sev = "CRITICAL" if f.pii_type in {"AADHAAR", "BIOMETRIC", "PAN", "SSN", "ITIN", "NINO", "SIN"} else "HIGH"
        checks.append(
            BehaviorCheck(
                code="RESPONSE_PII_LEAK",
                title=f"Raw {f.pii_type} leaked back in the response",
                detail=(
                    f"The API was called for {observed_purpose} but its response carried "
                    f"raw {f.pii_type} ({f.display}). The contract does not allow returning "
                    "this identifier for that purpose."
                ),
                severity=sev,
                expected="no confidential PII in the response",
                observed=f"{f.pii_type} at {f.field_path}",
            )
        )

    # --- 3. Purpose mismatch: downstream declares another purpose ------------
    for h in _HEADER_PURPOSE:
        declared = (headers.get(h) or "").upper()
        if declared and declared not in {observed_purpose, "UNSPECIFIED"}:
            checks.append(
                BehaviorCheck(
                    code="PURPOSE_MISMATCH_RESPONSE",
                    title=f"Downstream processed for {declared} instead of {observed_purpose}",
                    detail=(
                        f"The API was called for {observed_purpose} but its response header "
                        f"'{h}' declares it processed the data for {declared} — the stored "
                        "data was used for a purpose it was not called for."
                    ),
                    severity="CRITICAL",
                    expected=f"response purpose = {observed_purpose}",
                    observed=f"{h}: {declared}",
                )
            )

    # --- 4. Third-party side effect ------------------------------------------
    if allowlist:
        for host in _hosts_in(response_payload):
            if not any(h in host for h in allowlist) and "novabharat.internal" not in host:
                checks.append(
                    BehaviorCheck(
                        code="UNEXPECTED_THIRD_PARTY",
                        title=f"Response forwards data to {host}",
                        detail=(
                            f"The response references {host}, outside the outbound allowlist "
                            f"({allowlist}). The API is doing extra work — sending data toward "
                            "an unauthorised third party."
                        ),
                        severity="CRITICAL",
                        expected=f"hosts ⊆ {allowlist}",
                        observed=host,
                    )
                )

    ok = not checks
    action = "VERIFIED" if ok else "ALERT_SOC"
    if not ok and any(c.severity == "CRITICAL" for c in checks) and enforce == "block":
        return BehaviorVerdict(
            ok=False,
            action="QUARANTINED",
            checks=checks,
            quarantined=True,
            enforce=enforce,
        )
    return BehaviorVerdict(
        ok=ok,
        action=action,
        checks=checks,
        enforce=enforce,
    )


def sanitize_response(
    response_payload: Any,
    findings: list[Finding] | None = None,
    raw_by_hash: dict[str, str] | None = None,
) -> Any:
    """Mask raw PII in the response before it reaches the caller (zero-knowledge
    output). Falls back to re-detecting if not pre-computed."""
    if findings is None:
        findings, raw_by_hash = detect(response_payload)
    out = response_payload

    def rec(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: rec(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [rec(v) for v in obj]
        if isinstance(obj, str):
            s = obj
            for f in findings:
                raw = (raw_by_hash or {}).get(f.sha256)
                if raw and raw in s:
                    s = s.replace(raw, f.display)
            return s
        return obj

    return rec(out)
