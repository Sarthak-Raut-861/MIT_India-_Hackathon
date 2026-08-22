"""Unnecessary Data Sweep — locate needless copies, alert, MASK ALL on command.

Holdings never persist raw PII. An in-RAM ephemeral map (sha256 → value) exists
only so FPE can mint a schema-valid token at mask time. Process restart wipes it.
"""

from __future__ import annotations

import secrets
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from engine.models import Finding
from engine.need_gate import HOP_POLICIES, pii_needed


def _iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hid() -> str:
    return "HLD-" + secrets.token_hex(4).upper()


@dataclass
class Holding:
    id: str
    principal_id: str
    principal_name: str
    service_id: str
    site: str
    endpoint: str
    pii_type: str
    field_path: str
    last4: str
    sha256: str
    display: str
    needed: bool
    status: str  # PLAINTEXT | PENDING_MASK | MASKED | VERIFIED
    token: str = ""
    incident_id: str = ""
    ts: str = field(default_factory=_iso)
    user_alert: str = ""
    soc_alert: str = ""
    source: str = "SEED"  # SEED | LIVE
    jurisdiction: str = "GLOBAL"  # IN / US / UK / CA / … / FOREIGN

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HoldingsLedger:
    def __init__(self) -> None:
        self.rows: dict[str, Holding] = {}
        self._ephemeral: dict[str, str] = {}  # sha256 -> raw, RAM only

    def _key(self, principal_id: str, service_id: str, pii_type: str, sha256: str) -> str:
        return f"{principal_id}|{service_id}|{pii_type}|{sha256[:16]}"

    def remember_raw(self, sha256: str, raw: str) -> None:
        if sha256 and raw:
            self._ephemeral[sha256] = raw

    def upsert(self, holding: Holding) -> Holding:
        k = self._key(holding.principal_id, holding.service_id, holding.pii_type, holding.sha256)
        existing = self.rows.get(k)
        if existing:
            existing.ts = holding.ts
            existing.incident_id = holding.incident_id or existing.incident_id
            existing.display = holding.display or existing.display
            if holding.status == "MASKED" or existing.status == "MASKED":
                existing.status = "MASKED" if existing.status == "VERIFIED" else holding.status or existing.status
            elif holding.status == "PENDING_MASK" and existing.status == "PLAINTEXT":
                existing.status = "PENDING_MASK"
            if holding.token:
                existing.token = holding.token
            existing.needed = holding.needed
            existing.user_alert = holding.user_alert or existing.user_alert
            existing.soc_alert = holding.soc_alert or existing.soc_alert
            if holding.source == "LIVE":
                existing.source = "LIVE"
            return existing
        if not holding.id:
            holding.id = _hid()
        self.rows[k] = holding
        return holding

    def record_finding(
        self,
        *,
        principal_id: str,
        principal_name: str,
        service_id: str,
        site: str,
        endpoint: str,
        finding: Finding,
        needed: bool,
        incident_id: str = "",
        raw: str = "",
        autohealed: bool = False,
        user_alert: str = "",
        soc_alert: str = "",
        source: str = "LIVE",
    ) -> Holding:
        if raw:
            self.remember_raw(finding.sha256, raw)
        status = "MASKED" if autohealed else ("PENDING_MASK" if not needed else "PLAINTEXT")
        h = Holding(
            id=_hid(),
            principal_id=principal_id,
            principal_name=principal_name,
            service_id=service_id,
            site=site,
            endpoint=endpoint,
            pii_type=finding.pii_type,
            field_path=finding.field_path,
            last4=finding.last4,
            sha256=finding.sha256,
            display=finding.display,
            needed=needed,
            status=status,
            token=finding.token if autohealed else "",
            incident_id=incident_id,
            user_alert=user_alert,
            soc_alert=soc_alert,
            source=source,
            jurisdiction=finding.jurisdiction,
        )
        return self.upsert(h)

    def list(
        self,
        *,
        principal_id: str | None = None,
        needless_only: bool = False,
        status: str | None = None,
    ) -> list[Holding]:
        rows = list(self.rows.values())
        if principal_id:
            rows = [r for r in rows if r.principal_id == principal_id]
        if needless_only:
            rows = [r for r in rows if not r.needed]
        if status:
            rows = [r for r in rows if r.status == status]
        rows.sort(key=lambda r: (0 if r.source == "LIVE" else 1, r.ts), reverse=True)
        return rows

    def summary(self) -> dict[str, Any]:
        rows = list(self.rows.values())
        needless = [r for r in rows if not r.needed]
        pending = [r for r in needless if r.status in {"PLAINTEXT", "PENDING_MASK"}]
        masked = [r for r in needless if r.status in {"MASKED", "VERIFIED"}]
        sites = sorted({r.site for r in pending})
        return {
            "total": len(rows),
            "needless": len(needless),
            "pending_mask": len(pending),
            "masked": len(masked),
            "needed_ok": len(rows) - len(needless),
            "sites_with_needless": sites,
            "plaintext_remaining": len(pending),
        }

    def mask_all(
        self,
        fpe_encrypt: Callable[[str, str], str],
        principal_id: str | None = None,
    ) -> dict[str, Any]:
        targets = [
            r
            for r in self.rows.values()
            if not r.needed and r.status in {"PLAINTEXT", "PENDING_MASK"}
            and (principal_id is None or r.principal_id == principal_id)
        ]
        masked = []
        for r in targets:
            raw = self._ephemeral.get(r.sha256)
            if raw:
                token = fpe_encrypt(raw, r.pii_type)
            else:
                token = f"TKN_{r.pii_type}_{r.sha256[:10].upper()}"
            r.token = token if len(token) <= 28 else token[:12] + "…" + token[-4:]
            r.status = "MASKED"
            r.ts = _iso()
            masked.append(r.to_dict())
            # Drop raw after mask — zero knowledge.
            self._ephemeral.pop(r.sha256, None)
        return {"ok": True, "masked": len(masked), "rows": masked}

    def verify_scan(self, policies: dict[str, Any]) -> dict[str, Any]:
        remaining = []
        verified = 0
        for r in self.rows.values():
            pol = policies.get(r.service_id) or HOP_POLICIES.get(r.service_id)
            r.needed = pii_needed(pol, r.pii_type, r.field_path)
            if not r.needed and r.status in {"PLAINTEXT", "PENDING_MASK"}:
                remaining.append(r.to_dict())
            elif not r.needed and r.status == "MASKED":
                r.status = "VERIFIED"
                verified += 1
        return {
            "ok": len(remaining) == 0,
            "verified": verified,
            "plaintext_remaining": len(remaining),
            "remaining": remaining,
            "statement": (
                "Re-scan complete. No plaintext needless copies remain. Tokens only."
                if not remaining
                else f"{len(remaining)} plaintext needless cop(ies) still sit on websites. Hit MASK ALL."
            ),
        }

    def clear(self) -> None:
        self.rows.clear()
        self._ephemeral.clear()


def seed_stale_copies(
    ledger: HoldingsLedger,
    principals: list[dict[str, Any]],
    sha_fn: Callable[[str], str],
    last4_fn: Callable[[str], str],
    display_fn: Callable[[str, str], str],
) -> None:
    """Copies that were 'already taken' before the demo — the sweep's opening scene."""
    if len(principals) < 2:
        return
    priya, arjun = principals[0], principals[1]
    ananya = principals[2] if len(principals) > 2 else arjun
    rahul = principals[3] if len(principals) > 3 else arjun

    def add(p, service_id, site, endpoint, pii, value, field, needed, status="PENDING_MASK"):
        digest = sha_fn(value)
        ledger.remember_raw(digest, value)
        f = Finding(
            pii_type=pii,
            field_path=field,
            last4=last4_fn(value),
            sha256=digest,
            valid=True,
            display=display_fn(value, pii),
        )
        h = Holding(
            id=_hid(),
            principal_id=p["id"],
            principal_name=p["name"],
            service_id=service_id,
            site=site,
            endpoint=endpoint,
            pii_type=pii,
            field_path=field,
            last4=f.last4,
            sha256=digest,
            display=f.display,
            needed=needed,
            status="PLAINTEXT" if needed else status,
            user_alert=(
                ""
                if needed
                else f"Your {pii.replace('_', ' ').title()} is sitting on {site}. It is not required there."
            ),
            soc_alert="" if needed else f"NEEDLESS copy of {pii} on {site} for {p['id']}.",
            jurisdiction=("IN" if pii in {"AADHAAR", "PAN", "UPI"} else "GLOBAL"),
        )
        ledger.upsert(h)

    # Legitimate KYC copies — needed, leave them.
    add(priya, "paysetu_kyc", "PaySetu KYC", "/api/v1/kyc", "AADHAAR", priya["aadhaar"], "aadhaar_number", True)
    add(priya, "paysetu_kyc", "PaySetu KYC", "/api/v1/kyc", "PAN", priya["pan"], "pan_number", True)
    add(arjun, "paysetu_kyc", "PaySetu KYC", "/api/v1/kyc", "AADHAAR", arjun["aadhaar"], "aadhaar_number", True)

    # Already-taken needless copies — the sweep queue.
    add(priya, "kartsetu", "KartSetu", "/api/v1/order", "AADHAAR", priya["aadhaar"], "aadhaar_number", False)
    add(priya, "sahayak", "Sahayak Support", "/api/v1/copilot", "AADHAAR", priya["aadhaar"], "aadhaar_number", False)
    add(priya, "sahayak", "Sahayak Support", "/api/v1/copilot", "PAN", priya["pan"], "pan_number", False)
    add(arjun, "nivaas", "Nivaas", "/api/v1/users", "PAN", arjun["pan"], "pan_number", False)
    add(arjun, "analytics", "Mixpanel / Ads", "https://api.mixpanel.com/track", "UPI", arjun["upi"], "upi_id", False)
    add(ananya, "logs", "CloudWatch Logs", "cloudwatch://debug", "PAN", ananya["pan"], "pan_number", False)
    add(rahul, "llm", "External LLM", "https://api.openai.com/v1/chat/completions", "AADHAAR", rahul["aadhaar"], "aadhaar_number", False)
