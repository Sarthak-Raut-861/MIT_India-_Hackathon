"""Purpose Registry — the collection→storage→use purpose pipeline.

DPDPA Section 6 confines processing to the purpose specified at collection.
This ledger makes that enforceable end to end:

  COLLECTION  every identifier is registered with the purpose(s) it has been
              processed under, the service/endpoint that collected it, and the
              storage destination it was written to.
  USE         any later request that processes the *same* identifier (same
              principal) under a purpose it has NEVER been bound to raises a
              PURPOSE_REUSE drift — stored data being repurposed without fresh
              notice/consent. Alert-only: the request still forwards; the SOC
              remediates.

Legitimate collections are pre-seeded (e.g. Aadhaar/PAN bound to
KYC_VERIFICATION at PaySetu KYC), so reusing those stored identifiers for
MARKETING / ORDER_DELIVERY / CUSTOMER_SUPPORT is detected as drift.

Raw values are never stored — only SHA-256 + last-4, matching the audit rule.
Low-sensitivity contact data (mobile / email / foreign phone) is excluded so
clean fulfilment traffic (which legitimately reuses a phone) never self-flags;
the ledger focuses on confidential identifiers where purpose binding matters.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
from typing import Any

from engine.models import Finding

# Contact channels are reused legitimately across services (order + support +
# account all need a phone). Purpose binding is meaningful for confidential IDs.
SKIP_TYPES = {"MOBILE", "EMAIL", "FOREIGN_PHONE"}


@dataclass
class PurposeRecord:
    sha256: str
    pii_type: str
    jurisdiction: str
    last4: str
    principal_id: str
    principal_name: str
    bound_purpose: str              # primary (first) binding — for display
    bound_purposes: list[str] = field(default_factory=list)  # all purposes seen
    collected_via: str = ""         # service name that collected it
    collected_endpoint: str = ""
    collected_at: str = ""
    stored_at: str = ""             # destination it was written to
    uses: list[dict[str, Any]] = field(default_factory=list)  # {ts, purpose, service, incident_id, drift}
    status: str = "ACTIVE"

    @property
    def drift_count(self) -> int:
        return sum(1 for u in self.uses if u.get("drift"))

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["drift_count"] = self.drift_count
        return d


@dataclass
class ReuseDrift:
    sha256: str
    pii_type: str
    jurisdiction: str
    last4: str
    principal_id: str
    bound_purpose: str
    observed_purpose: str
    collected_via: str
    collected_at: str
    stored_at: str
    service_id: str
    service_name: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PurposeLedger:
    """In-memory purpose-binding registry + reuse-drift log."""

    def __init__(self) -> None:
        self._records: dict[str, PurposeRecord] = {}
        self.drift_log: deque[dict[str, Any]] = deque(maxlen=120)

    @staticmethod
    def _key(principal_id: str, sha256: str) -> str:
        return f"{principal_id or 'ANON'}|{sha256}"

    # ------------------------------------------------------------------ seed
    def seed(
        self,
        *,
        principal_id: str,
        principal_name: str,
        pii_type: str,
        jurisdiction: str,
        sha256: str,
        last4: str,
        purpose: str,
        collected_via: str,
        collected_endpoint: str,
        collected_at: str,
        stored_at: str,
    ) -> None:
        """Register a legitimate pre-existing collection (e.g. KYC vault)."""
        key = self._key(principal_id, sha256)
        if key in self._records:
            return
        bound = (purpose or "UNSPECIFIED").upper()
        self._records[key] = PurposeRecord(
            sha256=sha256,
            pii_type=pii_type,
            jurisdiction=jurisdiction,
            last4=last4,
            principal_id=principal_id or "ANON",
            principal_name=principal_name or principal_id,
            bound_purpose=bound,
            bound_purposes=[bound],
            collected_via=collected_via,
            collected_endpoint=collected_endpoint,
            collected_at=collected_at,
            stored_at=stored_at,
            uses=[],
        )

    # ------------------------------------------------------------------ use
    def check_reuse(
        self,
        *,
        principal_id: str,
        findings: list[Finding],
        observed_purpose: str,
        service_id: str,
        service_name: str,
    ) -> list[ReuseDrift]:
        """Stored data processed for a purpose it was never bound to →
        PURPOSE_REUSE drift (alert-only; SOC remediates)."""
        drifts: list[ReuseDrift] = []
        obs = (observed_purpose or "").upper()
        if not obs or obs == "UNSPECIFIED":
            return drifts
        for f in findings:
            if f.pii_type in SKIP_TYPES:
                continue
            rec = self._records.get(self._key(principal_id, f.sha256))
            if not rec:
                continue
            if obs in rec.bound_purposes:
                continue
            drifts.append(
                ReuseDrift(
                    sha256=f.sha256,
                    pii_type=f.pii_type,
                    jurisdiction=f.jurisdiction,
                    last4=f.last4,
                    principal_id=principal_id or rec.principal_id,
                    bound_purpose=rec.bound_purpose,
                    observed_purpose=obs,
                    collected_via=rec.collected_via,
                    collected_at=rec.collected_at,
                    stored_at=rec.stored_at,
                    service_id=service_id,
                    service_name=service_name,
                )
            )
        return drifts

    # ------------------------------------------------------------ collection
    def register(
        self,
        *,
        principal_id: str,
        principal_name: str,
        findings: list[Finding],
        purpose: str,
        service_id: str,
        service_name: str,
        endpoint: str,
        destination: str,
        incident_id: str,
        ts: str,
        drifts: list[ReuseDrift] | None = None,
    ) -> None:
        bound = (purpose or "UNSPECIFIED").upper()
        drift_keys = {self._key(principal_id, d.sha256) for d in (drifts or [])}
        for f in findings:
            if f.pii_type in SKIP_TYPES:
                continue
            key = self._key(principal_id, f.sha256)
            use = {
                "ts": ts,
                "purpose": bound,
                "service": service_name,
                "incident_id": incident_id,
                "drift": key in drift_keys,
            }
            rec = self._records.get(key)
            if rec:
                rec.uses.append(use)
                if bound not in rec.bound_purposes:
                    rec.bound_purposes.append(bound)
                if destination and destination != rec.stored_at:
                    rec.stored_at = f"{rec.stored_at} → {destination}"
                continue
            rec = PurposeRecord(
                sha256=f.sha256,
                pii_type=f.pii_type,
                jurisdiction=f.jurisdiction,
                last4=f.last4,
                principal_id=principal_id or "ANON",
                principal_name=principal_name or (principal_id or "Anonymous"),
                bound_purpose=bound,
                bound_purposes=[bound],
                collected_via=service_name or service_id,
                collected_endpoint=endpoint,
                collected_at=ts,
                stored_at=destination or "memory",
                uses=[use],
            )
            self._records[key] = rec

        for d in drifts or []:
            self.drift_log.appendleft(
                {
                    "ts": ts,
                    "incident_id": incident_id,
                    "principal_id": d.principal_id,
                    "pii_type": d.pii_type,
                    "jurisdiction": d.jurisdiction,
                    "last4": d.last4,
                    "bound_purpose": d.bound_purpose,
                    "observed_purpose": d.observed_purpose,
                    "collected_via": d.collected_via,
                    "collected_at": d.collected_at,
                    "stored_at": d.stored_at,
                    "service_name": d.service_name,
                }
            )

    # -------------------------------------------------------------- inspect
    def bindings_for(
        self,
        principal_id: str,
        findings: list[Finding],
        drift_keys: set[str],
    ) -> list[dict[str, Any]]:
        """Per-finding binding snapshot for the incident payload."""
        out: list[dict[str, Any]] = []
        for f in findings:
            if f.pii_type in SKIP_TYPES:
                continue
            rec = self._records.get(self._key(principal_id, f.sha256))
            out.append(
                {
                    "pii_type": f.pii_type,
                    "jurisdiction": f.jurisdiction,
                    "last4": f.last4,
                    "bound_purpose": rec.bound_purpose if rec else "",
                    "bound_purposes": list(rec.bound_purposes) if rec else [],
                    "collected_via": rec.collected_via if rec else "",
                    "collected_at": rec.collected_at if rec else "",
                    "stored_at": rec.stored_at if rec else "",
                    "drift": self._key(principal_id, f.sha256) in drift_keys,
                    "uses": len(rec.uses) if rec else 0,
                }
            )
        return out

    def snapshot(self) -> dict[str, Any]:
        records = [r.to_dict() for r in self._records.values()]
        jurisdictions: dict[str, int] = {}
        by_purpose: dict[str, int] = {}
        drifted = 0
        for r in self._records.values():
            jurisdictions[r.jurisdiction] = jurisdictions.get(r.jurisdiction, 0) + 1
            by_purpose[r.bound_purpose] = by_purpose.get(r.bound_purpose, 0) + 1
            if r.drift_count:
                drifted += 1
        return {
            "records": sorted(records, key=lambda r: r["collected_at"], reverse=True),
            "drift_log": list(self.drift_log),
            "summary": {
                "bound": len(self._records),
                "principals": len({r.principal_id for r in self._records.values()}),
                "drifted": drifted,
                "drift_events": sum(r.drift_count for r in self._records.values()),
                "jurisdictions": jurisdictions,
                "by_purpose": by_purpose,
            },
        }
