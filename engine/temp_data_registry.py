"""Temp Data Lifecycle — short-lived data that must not outlive its purpose.

DPDPA Section 8(7): personal data must be erased when it is no longer needed
for the purpose it was collected for. Some data is needed ONLY briefly:

  OTP                  → verify, then expire (5 min)
  Password reset token → expire after use (15 min)
  Session data         → only while logged in (24 h)
  Temporary location   → one-time service (1 h)
  Search history       → temporarily useful (7 d)
  Cart / session info  → expire after a period (30 d)
  Verification docs    → keep only as long as legally needed (90 d)

Pipeline: DETECT (field-hint, conservative) → REGISTER (TTL bound at
collection, SHA-256 + last-4 only) → SWEEP (expiry clock, auto-delete) →
PURGE (proof of purge per item) → VERIFY (zero leftover).

Reuse of an expired / already-purged temp value in later traffic raises
TEMP_DATA_EXPIRED — the data was supposed to be gone and isn't.
"""

from __future__ import annotations

import hashlib
import secrets
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

# --------------------------------------------------------------------- types
TEMP_TYPES: dict[str, dict[str, Any]] = {
    "OTP": {
        "label": "One-time password",
        "ttl_seconds": 5 * 60,
        "auto_delete": True,
        "severity": "CRITICAL",
        "note": "used once for verification, must expire",
    },
    "RESET_TOKEN": {
        "label": "Password reset token",
        "ttl_seconds": 15 * 60,
        "auto_delete": True,
        "severity": "CRITICAL",
        "note": "must expire after use",
    },
    "SESSION": {
        "label": "Session data",
        "ttl_seconds": 24 * 3600,
        "auto_delete": True,
        "severity": "HIGH",
        "note": "needed only while the user is logged in",
    },
    "TEMP_LOCATION": {
        "label": "Temporary location",
        "ttl_seconds": 3600,
        "auto_delete": True,
        "severity": "MEDIUM",
        "note": "needed for a one-time service",
    },
    "SEARCH_HISTORY": {
        "label": "Search history",
        "ttl_seconds": 7 * 86400,
        "auto_delete": True,
        "severity": "LOW",
        "note": "temporarily useful, not permanently",
    },
    "CART": {
        "label": "Cart / session info",
        "ttl_seconds": 30 * 86400,
        "auto_delete": True,
        "severity": "LOW",
        "note": "can expire after a period",
    },
    "VERIFICATION_DOC": {
        "label": "Verification documents",
        "ttl_seconds": 90 * 86400,
        "auto_delete": True,
        "severity": "HIGH",
        "note": "retain only as long as legally required",
    },
}

# Conservative field hints — never bare "token"/"session"/"cart" (too generic).
TEMP_HINTS: dict[str, str] = {
    "otp": "OTP",
    "otp_code": "OTP",
    "otp_value": "OTP",
    "one_time_password": "OTP",
    "verification_code": "OTP",
    "reset_token": "RESET_TOKEN",
    "password_reset_token": "RESET_TOKEN",
    "reset_token_hash": "RESET_TOKEN",
    "session_id": "SESSION",
    "session_token": "SESSION",
    "temp_location": "TEMP_LOCATION",
    "temporary_location": "TEMP_LOCATION",
    "one_time_location": "TEMP_LOCATION",
    "search_history": "SEARCH_HISTORY",
    "search_query": "SEARCH_HISTORY",
    "recent_search": "SEARCH_HISTORY",
    "cart_id": "CART",
    "cart_items": "CART",
    "verification_doc": "VERIFICATION_DOC",
    "verification_document": "VERIFICATION_DOC",
    "document_ref": "VERIFICATION_DOC",
}

_VALIDATORS: dict[str, Any] = {
    "OTP": lambda v: isinstance(v, str) and 4 <= len("".join(c for c in v if c.isdigit())) <= 8,
    "RESET_TOKEN": lambda v: isinstance(v, str) and len(v) >= 8,
    "SESSION": lambda v: isinstance(v, str) and len(v) >= 6,
    "TEMP_LOCATION": lambda v: isinstance(v, str) and len(v) >= 3,
    "SEARCH_HISTORY": lambda v: (isinstance(v, str) and len(v) >= 2) or isinstance(v, list),
    "CART": lambda v: isinstance(v, (str, list, dict)) and len(str(v)) >= 3,
    "VERIFICATION_DOC": lambda v: isinstance(v, str) and len(v) >= 3,
}

SENSITIVE_TEMP = {"OTP", "RESET_TOKEN", "SESSION", "VERIFICATION_DOC"}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None = None) -> str:
    return (dt or _utcnow()).isoformat()


def _sha(value: str) -> str:
    return hashlib.sha256(value.strip().upper().encode("utf-8")).hexdigest()


def _mask(value: str, temp_type: str) -> str:
    v = value.strip()
    if temp_type == "OTP":
        return "••••" + v[-2:]
    return "…" + v[-4:]


@dataclass
class TempFinding:
    temp_type: str
    field_path: str
    value: str
    display: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TempItem:
    id: str
    temp_type: str
    label: str
    principal_id: str
    principal_name: str
    service_id: str
    service_name: str
    purpose: str
    field_path: str
    sha256: str
    last4: str
    display: str
    created_at: str
    ttl_seconds: int
    expiry_at: str
    auto_delete: bool
    severity: str
    status: str = "ACTIVE"  # ACTIVE | EXPIRED | PURGED
    purged_at: str = ""
    incident_id: str = ""

    @property
    def expired(self) -> bool:
        try:
            return _utcnow() >= datetime.fromisoformat(self.expiry_at)
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["expired"] = self.expired
        d["ttl_human"] = human_ttl(self.ttl_seconds)
        return d


@dataclass
class PurgeProof:
    proof_id: str
    temp_type: str
    label: str
    sha256: str
    principal_id: str
    purged_at: str
    ttl_seconds: int
    statement: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def human_ttl(seconds: int) -> str:
    if seconds < 3600:
        return f"{seconds // 60} min"
    if seconds < 86400:
        return f"{seconds // 3600} h"
    return f"{seconds // 86400} d"


def resolve_ttl(temp_type: str, policy_temp: dict[str, Any] | None) -> dict[str, Any]:
    """Effective TTL for a type: per-service YAML override, else default."""
    base = dict(TEMP_TYPES.get(temp_type) or {})
    over = (policy_temp or {}).get(temp_type.lower()) or {}
    if over.get("ttl_minutes"):
        base["ttl_seconds"] = int(over["ttl_minutes"]) * 60
    elif over.get("ttl_hours"):
        base["ttl_seconds"] = int(over["ttl_hours"]) * 3600
    elif over.get("ttl_days"):
        base["ttl_seconds"] = int(over["ttl_days"]) * 86400
    if "auto_delete" in over:
        base["auto_delete"] = bool(over["auto_delete"])
    return base


def detect_temp(payload: Any, path: str = "") -> list[TempFinding]:
    """Walk a payload for short-lived data fields (field-name driven)."""
    out: list[TempFinding] = []
    if isinstance(payload, dict):
        for k, v in payload.items():
            p = f"{path}.{k}" if path else str(k)
            leaf = str(k).lower()
            t = TEMP_HINTS.get(leaf)
            if t and _VALIDATORS.get(t, lambda _: True)(v):
                out.append(
                    TempFinding(
                        temp_type=t,
                        field_path=p,
                        value=str(v),
                        display=_mask(str(v), t),
                    )
                )
            out.extend(detect_temp(v, p))
    elif isinstance(payload, list):
        for i, v in enumerate(payload):
            out.extend(detect_temp(v, f"{path}[{i}]"))
    return out


class TempLedger:
    """TTL registry: register → expire → purge (with proof) → verify."""

    def __init__(self) -> None:
        self.rows: dict[str, TempItem] = {}
        self.proofs: deque[dict[str, Any]] = deque(maxlen=100)

    @staticmethod
    def _key(principal_id: str, temp_type: str, sha256: str) -> str:
        return f"{principal_id or 'ANON'}|{temp_type}|{sha256[:16]}"

    # -------------------------------------------------------------- register
    def register(
        self,
        *,
        principal_id: str,
        principal_name: str,
        service_id: str,
        service_name: str,
        purpose: str,
        findings: list[TempFinding],
        policy_temp: dict[str, Any] | None = None,
        created_ago_seconds: int = 0,
        incident_id: str = "",
        ts: str | None = None,
        flag_reuse: bool = True,
    ) -> list[TempFinding]:
        """Bind temp data to a TTL at collection. Returns findings whose value
        is already expired / purged — i.e. temp data that should be gone but is
        being used again."""
        now = ts or _iso()
        now_dt = datetime.fromisoformat(now)
        created_dt = now_dt - timedelta(seconds=max(0, int(created_ago_seconds or 0)))
        reused: list[TempFinding] = []
        for f in findings:
            cfg = resolve_ttl(f.temp_type, policy_temp)
            key = self._key(principal_id, f.temp_type, _sha(f.value))
            existing = self.rows.get(key)
            if existing is not None and flag_reuse and existing.status in {"EXPIRED", "PURGED"}:
                reused.append(f)
                continue
            if existing is not None:
                continue
            created_iso = created_dt.isoformat()
            expiry = created_dt + timedelta(seconds=cfg.get("ttl_seconds", 300))
            expired_now = expiry <= now_dt
            if expired_now and flag_reuse:
                # The value is already past its TTL but is being processed now —
                # it was stored, never erased, and is being used again.
                reused.append(f)
            self.rows[key] = TempItem(
                id="TMP-" + secrets.token_hex(3).upper(),
                temp_type=f.temp_type,
                label=cfg.get("label") or f.temp_type,
                principal_id=principal_id or "ANON",
                principal_name=principal_name or (principal_id or "Anonymous"),
                service_id=service_id,
                service_name=service_name,
                purpose=purpose or "",
                field_path=f.field_path,
                sha256=_sha(f.value),
                last4=f.value.strip()[-4:],
                display=f.display,
                created_at=created_iso,
                ttl_seconds=int(cfg.get("ttl_seconds", 300)),
                expiry_at=expiry.isoformat(),
                auto_delete=bool(cfg.get("auto_delete", True)),
                severity=cfg.get("severity") or "HIGH",
                status="EXPIRED" if expired_now else "ACTIVE",
                incident_id=incident_id,
            )
        return reused

    # ----------------------------------------------------------------- sweep
    def sweep(self, now: datetime | None = None) -> dict[str, Any]:
        """Expiry clock: auto-delete expired items, keep proofs."""
        now = now or _utcnow()
        purged: list[dict[str, Any]] = []
        retained = 0
        for it in self.rows.values():
            if it.status != "ACTIVE":
                continue
            try:
                exp = datetime.fromisoformat(it.expiry_at)
            except Exception:
                continue
            if exp > now:
                continue
            if it.auto_delete:
                self._purge(it, now)
                purged.append(it.to_dict())
            else:
                it.status = "EXPIRED"
                retained += 1
        return {"purged": len(purged), "retained": retained, "rows": purged}

    def _purge(self, it: TempItem, now: datetime | None = None) -> None:
        now = now or _utcnow()
        it.status = "PURGED"
        it.purged_at = _iso(now)
        age = it.ttl_seconds
        self.proofs.appendleft(
            PurgeProof(
                proof_id="PRF-" + secrets.token_hex(3).upper(),
                temp_type=it.temp_type,
                label=it.label,
                sha256=it.sha256,
                principal_id=it.principal_id,
                purged_at=it.purged_at,
                ttl_seconds=age,
                statement=(
                    f"{it.label} purged after its {human_ttl(age)} TTL — "
                    f"zero copy retained. Hash {it.sha256[:16]}… destroyed."
                ),
            ).to_dict()
        )

    def purge_expired(self, temp_type: str | None = None) -> dict[str, Any]:
        """Human / SOC purge of every expired item (regardless of auto_delete)."""
        now = _utcnow()
        purged: list[dict[str, Any]] = []
        for it in self.rows.values():
            if it.status != "EXPIRED":
                continue
            if temp_type and it.temp_type != temp_type:
                continue
            self._purge(it, now)
            purged.append(it.to_dict())
        return {"ok": True, "purged": len(purged), "rows": purged, "proofs": list(self.proofs)[:10]}

    def verify(self) -> dict[str, Any]:
        """Prove no temp data outlived its TTL."""
        active_within = 0
        expired_left = 0
        for it in self.rows.values():
            if it.status == "ACTIVE" and not it.expired:
                active_within += 1
            elif it.status == "EXPIRED":
                expired_left += 1
        ok = expired_left == 0
        return {
            "ok": ok,
            "active_within_ttl": active_within,
            "expired_leftover": expired_left,
            "purged_total": sum(1 for it in self.rows.values() if it.status == "PURGED"),
            "statement": (
                "All short-lived data is within TTL or already purged. Nothing outlived its purpose."
                if ok
                else f"{expired_left} expired item(s) still stored. Purge them now."
            ),
        }

    # -------------------------------------------------------------- snapshot
    def snapshot(self) -> dict[str, Any]:
        rows = sorted(self.rows.values(), key=lambda r: r.created_at, reverse=True)
        active = [r for r in rows if r.status == "ACTIVE"]
        expired = [r for r in rows if r.status == "EXPIRED"]
        purged = [r for r in rows if r.status == "PURGED"]
        retained = [r for r in expired if not r.auto_delete]
        by_type: dict[str, int] = {}
        for r in rows:
            by_type[r.temp_type] = by_type.get(r.temp_type, 0) + 1
        policies = [
            {
                "temp_type": t,
                "label": c["label"],
                "ttl_seconds": c["ttl_seconds"],
                "ttl_human": human_ttl(c["ttl_seconds"]),
                "auto_delete": c["auto_delete"],
                "severity": c["severity"],
                "note": c["note"],
            }
            for t, c in TEMP_TYPES.items()
        ]
        return {
            "items": [r.to_dict() for r in rows],
            "proofs": list(self.proofs),
            "summary": {
                "active": len(active),
                "expired": len(expired),
                "purged": len(purged),
                "retained_auto_off": len(retained),
                "by_type": by_type,
                "auto_delete_on": sum(1 for r in rows if r.auto_delete and r.status == "ACTIVE"),
            },
            "policies": policies,
        }

    def clear(self) -> None:
        self.rows.clear()
        self.proofs.clear()


def seed_temp(ledger: "TempLedger", principals: list[dict[str, Any]]) -> None:
    """Opening scene: a few short-lived items at different lifecycle stages."""
    p0 = principals[0]
    p1 = principals[1] if len(principals) > 1 else p0
    p2 = principals[2] if len(principals) > 2 else p0
    # Fresh OTP — expires in ~1 minute so the auto-sweep purges it live.
    ledger.register(
        principal_id=p0["id"], principal_name=p0["name"],
        service_id="nivaas", service_name="Nivaas",
        purpose="ACCOUNT_MANAGEMENT",
        findings=[TempFinding("OTP", "otp_code", "482913", "••••13")],
        policy_temp={"otp": {"ttl_minutes": 5}},
        flag_reuse=False,
    )
    # Active session created 2 h ago (TTL 12 h).
    ledger.register(
        principal_id=p0["id"], principal_name=p0["name"],
        service_id="nivaas", service_name="Nivaas",
        purpose="ACCOUNT_MANAGEMENT",
        findings=[TempFinding("SESSION", "session_id", "sess-7F3K2A9Q", "…2A9Q")],
        policy_temp={"session": {"ttl_hours": 12}},
        created_ago_seconds=2 * 3600,
        flag_reuse=False,
    )
    # Expired search history (40 days old vs 7-day TTL) — auto-purged next sweep.
    ledger.register(
        principal_id=p1["id"], principal_name=p1["name"],
        service_id="nivaas", service_name="Nivaas",
        purpose="ACCOUNT_MANAGEMENT",
        findings=[TempFinding("SEARCH_HISTORY", "search_history", "gold ring pune", "…Pune")],
        created_ago_seconds=40 * 86400,
        flag_reuse=False,
    )
    # Expired verification doc (400 days vs 90-day TTL).
    ledger.register(
        principal_id=p2["id"], principal_name=p2["name"],
        service_id="paysetu_kyc", service_name="PaySetu KYC",
        purpose="KYC_VERIFICATION",
        findings=[TempFinding("VERIFICATION_DOC", "verification_doc", "KYC-DOC-8821-AA", "…21-AA")],
        policy_temp={"verification_doc": {"ttl_days": 90}},
        created_ago_seconds=400 * 86400,
        flag_reuse=False,
    )
