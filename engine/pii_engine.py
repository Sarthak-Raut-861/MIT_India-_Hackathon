"""Algorithmic PII identifier — Aadhaar (Verhoeff), PAN, UPI, mobile, email, card, biometric.

Zero I/O. Precompiled regex + table lookups only. Designed for the sub-2ms fast path.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any, Iterable

from engine.models import Finding
from proxy.verhoeff_check import is_aadhaar

_AADHAAR = re.compile(r"(?<!\d)([2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4})(?!\d)")
_PAN = re.compile(r"\b([A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z])\b")
_UPI = re.compile(r"\b([a-zA-Z0-9.\-_]{2,256}@[a-zA-Z]{2,64})\b")
_MOBILE = re.compile(r"(?<!\d)(?:\+91[\s\-]?|91[\s\-]?|0)?([6-9]\d{9})(?!\d)")
_EMAIL = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})\b")
_PASSPORT = re.compile(r"\b([A-Z][0-9]{7})\b")
_VOTER = re.compile(r"\b([A-Z]{3}[0-9]{7})\b")
_IFSC = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_GSTIN = re.compile(r"\b([0-9]{2}[A-Z]{5}[0-9]{4}[A-Z][1-9A-Z]Z[0-9A-Z])\b")
_CARD = re.compile(r"(?<!\d)((?:\d{4}[\s\-]?){3}\d{4})(?!\d)")
_UPI_DOMAINS = {
    "paytm", "ybl", "okaxis", "okicici", "okhdfcbank", "oksbi", "upi",
    "ibl", "axl", "apl", "paysetu", "okbizaxis", "waaxis", "yesg",
}

_FIELD_HINTS: dict[str, str] = {
    "aadhaar": "AADHAAR",
    "aadhaar_number": "AADHAAR",
    "aadhar": "AADHAAR",
    "uid": "AADHAAR",
    "uidai": "AADHAAR",
    "pan": "PAN",
    "pan_number": "PAN",
    "permanent_account_number": "PAN",
    "upi": "UPI",
    "vpa": "UPI",
    "upi_id": "UPI",
    "phone": "MOBILE",
    "phone_number": "MOBILE",
    "mobile": "MOBILE",
    "mobile_number": "MOBILE",
    "email": "EMAIL",
    "email_address": "EMAIL",
    "passport": "PASSPORT",
    "passport_number": "PASSPORT",
    "voter_id": "VOTER",
    "ifsc": "IFSC",
    "gstin": "GSTIN",
    "card": "CARD",
    "card_number": "CARD",
    "biometric": "BIOMETRIC",
    "biometrics": "BIOMETRIC",
    "face_embedding": "BIOMETRIC",
    "fingerprint": "BIOMETRIC",
    "iris": "BIOMETRIC",
    "bank_account": "BANK",
    "account_number": "BANK",
}

_EMAIL_DOMAINS_OK_IN_UPI = False


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 13:
        return False
    s = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        s += d
    return s % 10 == 0


def _sha(value: str) -> str:
    norm = re.sub(r"[\s\-]", "", value).upper()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _last4(value: str) -> str:
    compact = re.sub(r"\s", "", value)
    return compact[-4:] if len(compact) >= 4 else compact


def _redact_display(value: str, pii_type: str) -> str:
    compact = value.strip()
    if pii_type == "AADHAAR":
        d = re.sub(r"\D", "", compact)
        return f"{d[:2]}×× ×××× ×{d[-3:]}" if len(d) == 12 else "××××-××××-××××"
    if pii_type == "PAN":
        return f"{compact[:2]}×××{compact[5:7]}××{compact[-1]}" if len(compact) == 10 else "×××××9999×"
    if pii_type == "MOBILE":
        d = re.sub(r"\D", "", compact)[-10:]
        return f"+91 ××××× {d[-5:]}" if len(d) == 10 else "××××××××××"
    if pii_type in {"EMAIL", "UPI"}:
        if "@" in compact:
            local, _, domain = compact.partition("@")
            return f"{local[:1]}×××@{domain}"
    if pii_type == "BIOMETRIC":
        return "⟨embedding redacted⟩"
    return f"{compact[:2]}…{_last4(compact)}"


def _finding(pii_type: str, path: str, raw: str, valid: bool, span=None) -> Finding:
    return Finding(
        pii_type=pii_type,
        field_path=path or "$",
        last4=_last4(raw),
        sha256=_sha(raw),
        valid=valid,
        span=span,
        display=_redact_display(raw, pii_type),
    )


def walk_strings(obj: Any, path: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = f"{path}.{k}" if path else str(k)
            yield from walk_strings(v, p)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from walk_strings(v, f"{path}[{i}]")
    elif isinstance(obj, str):
        yield path, obj
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield path, str(obj)


def _scan_text(text: str, path: str, occupied: list[tuple[int, int]]) -> list[tuple[Finding, str]]:
    """Return (finding, raw_value) pairs. Occupied spans prevent double-counting."""
    out: list[tuple[Finding, str]] = []

    def taken(a: int, b: int) -> bool:
        return any(a < y and b > x for x, y in occupied)

    def add(pii: str, raw: str, span: tuple[int, int], valid: bool = True) -> None:
        if taken(*span):
            return
        occupied.append(span)
        out.append((_finding(pii, path, raw, valid, span), raw))

    for m in _AADHAAR.finditer(text):
        raw = m.group(1)
        compact = re.sub(r"\D", "", raw)
        if is_aadhaar(compact):
            add("AADHAAR", raw, m.span(1), True)

    for m in _PAN.finditer(text):
        add("PAN", m.group(1), m.span(1), True)

    for m in _GSTIN.finditer(text):
        add("GSTIN", m.group(1), m.span(1), True)

    for m in _CARD.finditer(text):
        raw = m.group(1)
        compact = re.sub(r"\D", "", raw)
        if 13 <= len(compact) <= 19 and _luhn(compact):
            add("CARD", raw, m.span(1), True)

    for m in _IFSC.finditer(text):
        add("IFSC", m.group(1), m.span(1), True)

    for m in _PASSPORT.finditer(text):
        add("PASSPORT", m.group(1), m.span(1), True)

    for m in _MOBILE.finditer(text):
        add("MOBILE", m.group(0).strip(), m.span(), True)

    for m in _EMAIL.finditer(text):
        raw = m.group(1)
        domain = raw.split("@")[-1].lower()
        local_dom = domain.split(".")[0]
        if local_dom in _UPI_DOMAINS or (domain in _UPI_DOMAINS):
            add("UPI", raw, m.span(1), True)
        else:
            add("EMAIL", raw, m.span(1), True)

    for m in _UPI.finditer(text):
        raw = m.group(1)
        domain = raw.split("@")[-1].lower()
        if domain in _UPI_DOMAINS or domain.split(".")[0] in _UPI_DOMAINS:
            add("UPI", raw, m.span(1), True)

    return out


def detect(payload: Any) -> tuple[list[Finding], dict[str, str]]:
    """Scan a JSON-like payload or raw string.

    Returns findings (no raw PII) and a map of finding.sha256 -> raw value
    that MUST remain in RAM only for the duration of the request.
    """
    findings: list[Finding] = []
    raw_by_hash: dict[str, str] = {}
    seen: set[tuple[str, str]] = set()

    if isinstance(payload, (dict, list)):
        for path, text in walk_strings(payload):
            leaf = path.split(".")[-1].split("[")[0].lower()
            hinted = _FIELD_HINTS.get(leaf)
            occupied: list[tuple[int, int]] = []
            if hinted and isinstance(text, str) and text.strip():
                # Field name is authoritative — still validate where possible.
                valid = True
                if hinted == "AADHAAR":
                    valid = is_aadhaar(re.sub(r"\D", "", text))
                f = _finding(hinted, path, str(text), valid)
                key = (f.pii_type, f.sha256)
                if key not in seen:
                    seen.add(key)
                    findings.append(f)
                    raw_by_hash[f.sha256] = str(text)
                occupied.append((0, len(str(text))))
            for f, raw in _scan_text(str(text), path, occupied):
                key = (f.pii_type, f.sha256)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(f)
                raw_by_hash[f.sha256] = raw
    else:
        text = payload if isinstance(payload, str) else str(payload)
        for f, raw in _scan_text(text, "$", []):
            key = (f.pii_type, f.sha256)
            if key in seen:
                continue
            seen.add(key)
            findings.append(f)
            raw_by_hash[f.sha256] = raw

    return findings, raw_by_hash


SENSITIVITY = {
    "BIOMETRIC": 100,
    "AADHAAR": 100,
    "PASSPORT": 92,
    "PAN": 90,
    "BANK": 88,
    "CARD": 90,
    "VOTER": 80,
    "UPI": 78,
    "GSTIN": 70,
    "IFSC": 65,
    "MOBILE": 62,
    "EMAIL": 45,
}
