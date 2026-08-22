"""Algorithmic PII identifier — Indian (Aadhaar/PAN/UPI/…) + global/foreign identifiers.

Indian fast path: Aadhaar (Verhoeff), PAN, UPI, mobile, email, card, biometric.
Global / foreign path: US SSN & ITIN, UK NINO, Canada SIN, foreign passports
(2-letter + 7-digit series), E.164 international phones, plus field-hint driven
driver's licenses and national IDs — so a foreign data principal's identifiers
are caught by the same zero-I/O, sub-2ms rules.

Every finding carries a ``jurisdiction`` tag (IN / US / UK / CA / … / GLOBAL) so
the Command Center can distinguish a local principal from a foreign one.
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
_CARD = re.compile(r"(?<![\d.])((?:\d{4}[\s\-]?){3}\d{4})(?!\d)")

# --- Foreign / global identifiers -------------------------------------------
# US SSN: area 001-899 (never 000/666/9xx), group 01-99, serial 0001-9999.
_SSN = re.compile(r"\b((?!000|666|9\d\d)\d{3})[- ](\d{2})[- ]((?!0000)\d{4})(?!\d)")
# US ITIN: 9xx-xx-xxxx (9xx area is reserved for ITINs).
_ITIN = re.compile(r"\b(9\d{2}[- ]\d{2}[- ]\d{4})(?!\d)")
# UK National Insurance number (gov.uk pattern + reserved-prefix exclusions).
_NINO = re.compile(r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)([ABCEGHJ-PRSTW-Z][ABCEGHJ-NPRSTW-Z]\d{6}[A-D])\b")
# Canada SIN: 9 digits, Luhn-valid, never starts with 0/8.
_SIN = re.compile(r"\b(\d{3}-\d{3}-\d{3})(?!\d)")
# Foreign passport series: 2 letters + 7 digits (EU / new US-adjacent series).
_FOREIGN_PASSPORT = re.compile(r"\b([A-Z]{2}\d{7})\b")
# E.164 international phone: +CC + national number (7-13 digits total).
_FOREIGN_PHONE = re.compile(r"(?<![\d+])\+([1-9]\d{0,2})[\s\-]?\(?(\d{2,5})\)?[\s\-]?(\d{3,5})[\s\-]?(\d{3,5})(?!\d)")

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
    # --- foreign identifiers ---
    "ssn": "SSN",
    "ssn_number": "SSN",
    "social_security": "SSN",
    "social_security_number": "SSN",
    "itin": "ITIN",
    "itin_number": "ITIN",
    "nino": "NINO",
    "ni_number": "NINO",
    "national_insurance": "NINO",
    "national_insurance_number": "NINO",
    "sin": "SIN",
    "sin_number": "SIN",
    "social_insurance": "SIN",
    "social_insurance_number": "SIN",
    "foreign_passport": "FOREIGN_PASSPORT",
    "foreign_passport_number": "FOREIGN_PASSPORT",
    "driver_license": "DRIVER_LICENSE",
    "drivers_license": "DRIVER_LICENSE",
    "driver_license_number": "DRIVER_LICENSE",
    "drivers_license_number": "DRIVER_LICENSE",
    "dl_number": "DRIVER_LICENSE",
    "license_number": "DRIVER_LICENSE",
    "state_id": "DRIVER_LICENSE",
    "national_id": "NATIONAL_ID",
    "national_id_number": "NATIONAL_ID",
    "national_identity": "NATIONAL_ID",
    "national_identity_number": "NATIONAL_ID",
    "id_number": "NATIONAL_ID",
    "citizen_id": "NATIONAL_ID",
    "tax_id": "NATIONAL_ID",
    "taxpayer_id": "NATIONAL_ID",
    "foreign_phone": "FOREIGN_PHONE",
    "foreign_phone_number": "FOREIGN_PHONE",
    "international_phone": "FOREIGN_PHONE",
}

_CC_JURISDICTION: dict[int, str] = {
    1: "US", 7: "RU", 27: "ZA", 30: "GR", 31: "NL", 32: "BE", 33: "FR",
    34: "ES", 39: "IT", 41: "CH", 43: "AT", 44: "UK", 45: "DK", 46: "SE",
    47: "NO", 48: "PL", 49: "DE", 52: "MX", 55: "BR", 61: "AU", 62: "ID",
    63: "PH", 64: "NZ", 65: "SG", 66: "TH", 81: "JP", 82: "KR", 86: "CN",
    90: "TR", 91: "IN", 351: "PT", 852: "HK", 966: "SA", 971: "AE", 974: "QA",
}


def _luhn_any(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 2:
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


def _luhn(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 13:
        return False
    return _luhn_any(num)


def _sha(value: str) -> str:
    norm = re.sub(r"[\s\-]", "", value).upper()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _last4(value: str) -> str:
    compact = re.sub(r"\s", "", value)
    return compact[-4:] if len(compact) >= 4 else compact


def _jurisdiction(pii_type: str, value: str) -> str:
    """Tag each finding with the jurisdiction the identifier belongs to."""
    if pii_type == "PASSPORT":
        # Indian series is 1 letter + 7 digits; anything else is a foreign passport.
        return "IN" if re.fullmatch(r"[A-Z][0-9]{7}", value.strip()) else "FOREIGN"
    if pii_type == "SSN" or pii_type == "ITIN":
        return "US"
    if pii_type == "NINO":
        return "UK"
    if pii_type == "SIN":
        return "CA"
    if pii_type == "MOBILE":
        return "IN"
    if pii_type == "FOREIGN_PHONE":
        m = re.match(r"\+(\d{1,3})", value.strip())
        return _CC_JURISDICTION.get(int(m.group(1)), "FOREIGN") if m else "FOREIGN"
    if pii_type in {"FOREIGN_PASSPORT", "DRIVER_LICENSE", "NATIONAL_ID"}:
        return "FOREIGN"
    if pii_type in {"AADHAAR", "PAN", "UPI", "VOTER", "GSTIN", "IFSC"}:
        return "IN"
    return "GLOBAL"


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
    if pii_type == "SSN":
        d = re.sub(r"\D", "", compact)
        return f"XXX-XX-{d[-4:]}" if len(d) >= 9 else "XXX-XX-XXXX"
    if pii_type == "ITIN":
        d = re.sub(r"\D", "", compact)
        return f"9XX-XX-{d[-4:]}" if len(d) >= 9 else "9XX-XX-XXXX"
    if pii_type == "SIN":
        d = re.sub(r"\D", "", compact)
        return f"XXX-XXX-{d[-3:]}" if len(d) >= 9 else "XXX-XXX-XXX"
    if pii_type == "NINO":
        return f"{compact[:2]}××××××{compact[-1]}" if len(compact) == 9 else "×××××××××"
    if pii_type == "FOREIGN_PASSPORT":
        return f"{compact[:2]}×××××{compact[-2:]}" if len(compact) >= 7 else "×××××××"
    if pii_type == "FOREIGN_PHONE":
        d = re.sub(r"\D", "", compact)
        return f"+{d[:3]}…{_last4(compact)}"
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
        jurisdiction=_jurisdiction(pii_type, raw),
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


def _valid_hinted(hinted: str, text: str) -> bool:
    """Deterministic validation for hint-driven foreign fields."""
    norm = re.sub(r"[\s\-]", "", text)
    if hinted == "AADHAAR":
        return is_aadhaar(norm)
    if hinted == "SSN":
        return bool(re.fullmatch(r"(?!000|666|9\d\d)\d{3}\d{2}(?!0000)\d{4}", norm))
    if hinted == "ITIN":
        return bool(re.fullmatch(r"9\d{2}\d{2}\d{4}", norm))
    if hinted == "NINO":
        return bool(
            re.fullmatch(
                r"(?!BG|GB|NK|KN|TN|NT|ZZ)[ABCEGHJ-PRSTW-Z][ABCEGHJ-NPRSTW-Z]\d{6}[A-D]",
                norm.upper(),
            )
        )
    if hinted == "SIN":
        return len(norm) == 9 and not norm.startswith(("0", "8")) and _luhn_any(norm)
    if hinted == "FOREIGN_PASSPORT":
        return bool(re.fullmatch(r"[A-Z]{2}\d{7}", norm.upper()))
    if hinted in {"DRIVER_LICENSE", "NATIONAL_ID"}:
        return bool(re.fullmatch(r"[A-Za-z0-9.\-]{5,24}", norm)) and any(c.isdigit() for c in norm)
    if hinted == "FOREIGN_PHONE":
        return bool(re.match(r"\+[1-9]\d{0,2}[\s\-]?\d{4,12}", text.strip()))
    return True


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

    for m in _VOTER.finditer(text):
        add("VOTER", m.group(1), m.span(1), True)

    for m in _FOREIGN_PASSPORT.finditer(text):
        add("FOREIGN_PASSPORT", m.group(1), m.span(1), True)

    for m in _SSN.finditer(text):
        raw = f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
        add("SSN", raw, m.span(), True)

    for m in _ITIN.finditer(text):
        add("ITIN", m.group(1), m.span(1), True)

    for m in _NINO.finditer(text):
        add("NINO", m.group(1), m.span(1), True)

    for m in _SIN.finditer(text):
        compact = re.sub(r"\D", "", m.group(1))
        if len(compact) == 9 and not compact.startswith(("0", "8")) and _luhn_any(compact):
            add("SIN", m.group(1), m.span(1), True)

    for m in _MOBILE.finditer(text):
        add("MOBILE", m.group(0).strip(), m.span(), True)

    for m in _FOREIGN_PHONE.finditer(text):
        cc = m.group(1)
        digits = cc + m.group(2) + m.group(3) + m.group(4)
        if not (7 <= len(digits) <= 13):
            continue
        raw = m.group(0)
        if cc == "91":
            add("MOBILE", raw, m.span(), True)
        else:
            add("FOREIGN_PHONE", raw, m.span(), True)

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
                f = _finding(hinted, path, str(text), _valid_hinted(hinted, str(text)))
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
    "FOREIGN_PASSPORT": 92,
    "PAN": 90,
    "BANK": 88,
    "CARD": 90,
    "VOTER": 80,
    "UPI": 78,
    "GSTIN": 70,
    "IFSC": 65,
    "MOBILE": 62,
    "EMAIL": 45,
    # foreign / global identifiers
    "SSN": 95,
    "ITIN": 92,
    "NINO": 88,
    "SIN": 90,
    "DRIVER_LICENSE": 78,
    "NATIONAL_ID": 85,
    "FOREIGN_PHONE": 62,
}
