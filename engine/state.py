"""Process-wide Sentinel runtime — in-memory bus + SQLite audit + KMS."""

from __future__ import annotations

import asyncio
import copy
import secrets
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

from ai_copilot.github_bot import build_pr
from ai_copilot.pdf_exporter import export_dpbi, export_erasure_proof
from ai_copilot.translator import answer, dpdpa_cards, explain_incident
from data_simulators.chaos_generator import PRINCIPALS, SCENARIOS, background_event, build_scenario
from engine.erasure_orchestrator import KeyManagementService
from engine.event_bus import EventBus
from engine.lineage import LineageGraph
from engine.models import Finding, Incident
from engine.pii_engine import detect
from engine.policy_evaluator import evaluate, load_policies
from engine.risk_calculator import calculate
from engine.store import AuditStore
from proxy.fpe_sanitizer import FPESanitizer

IST = timezone(timedelta(hours=5, minutes=30))


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utcnow()).isoformat()


def inr_to_cr(n: int) -> float:
    return round(n / 10_000_000, 2)


def _replace_raw(obj: Any, raw: str, token: str) -> Any:
    if isinstance(obj, dict):
        return {k: _replace_raw(v, raw, token) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_replace_raw(v, raw, token) for v in obj]
    if isinstance(obj, str) and raw and raw in obj:
        return obj.replace(raw, token)
    return obj


SERVICES = [
    {
        "id": "kartsetu",
        "name": "KartSetu",
        "role": "OrderService",
        "purpose": "ORDER_DELIVERY",
        "region": "ap-south-1 / Mumbai",
    },
    {
        "id": "nivaas",
        "name": "Nivaas",
        "role": "UserService",
        "purpose": "ACCOUNT_MANAGEMENT",
        "region": "ap-south-1 / Mumbai",
    },
    {
        "id": "paysetu_kyc",
        "name": "PaySetu KYC",
        "role": "KYCService",
        "purpose": "KYC_VERIFICATION",
        "region": "ap-south-1 / Mumbai",
    },
    {
        "id": "sahayak",
        "name": "Sahayak",
        "role": "SupportBot",
        "purpose": "CUSTOMER_SUPPORT",
        "region": "edge / Pune",
    },
]


class SentinelRuntime:
    def __init__(self) -> None:
        self.bus = EventBus()
        self.graph = LineageGraph()
        self.kms = KeyManagementService()
        self.store = AuditStore()
        self.fpe = FPESanitizer()
        self.policies = load_policies()
        self.autoheal = False
        self.background_on = True
        self.incidents: deque[Incident] = deque(maxlen=400)
        self.by_id: dict[str, Incident] = {}
        self.exposure_history: deque[dict[str, Any]] = deque(maxlen=80)
        self.latency_samples: deque[int] = deque(maxlen=80)
        self.consent: dict[str, dict[str, bool]] = {}
        self.chat: list[dict[str, str]] = []
        self.started_at = utcnow()
        self._seq = 0
        self._bg_task: asyncio.Task | None = None
        self._cool_task: asyncio.Task | None = None
        self.reports: dict[str, str] = {}
        self._seed_vault()
        self._seed_consent()
        self._seed_history()

    def _seed_vault(self) -> None:
        for p in PRINCIPALS:
            self.kms.provision(p["id"])
            self.kms.encrypt(p["id"], p["aadhaar"], "aadhaar")
            self.kms.encrypt(p["id"], p["pan"], "pan")
            self.kms.encrypt(p["id"], p["phone"], "mobile")

    def _seed_consent(self) -> None:
        for p in PRINCIPALS:
            self.consent[p["id"]] = {
                "kyc": True,
                "fulfilment": True,
                "marketing": True,
                "analytics": False,
                "llm": False,
            }

    def _seed_history(self) -> None:
        # Quiet green history so the dashboard is alive but clean.
        t0 = utcnow()
        for i in range(6):
            ev = background_event()
            inc = self.inspect(ev, persist=False, emit=False, ts=t0 - timedelta(minutes=18 - i * 3))
            if inc:
                inc.status = "allowed"
                inc.kind = "allowed"
                inc.stage = "verify"
                self._remember(inc, persist=False, emit=False)
        self._push_history()

    def start_background(self) -> None:
        if self._bg_task is None:
            self._bg_task = asyncio.create_task(self._background_loop(), name="sentinel-bg")
        if self._cool_task is None:
            self._cool_task = asyncio.create_task(self._cool_loop(), name="sentinel-cool")

    async def _background_loop(self) -> None:
        while True:
            await asyncio.sleep(2.8)
            if not self.background_on:
                continue
            try:
                self.inspect(background_event())
            except Exception:
                continue

    async def _cool_loop(self) -> None:
        while True:
            await asyncio.sleep(6)
            self.graph.cool(0.88)
            self.bus.publish_nowait("lineage", self.graph.serialize(self._hot_path()))

    def _nid(self) -> str:
        self._seq += 1
        return f"INC-{self._seq:04d}-{secrets.token_hex(2).upper()}"

    def _policy_for(self, service_id: str, endpoint: str) -> dict[str, Any] | None:
        return self.policies.get(service_id) or self.policies.get(endpoint)

    def _hot_path(self) -> list[str]:
        for inc in reversed(self.incidents):
            if inc.kind == "violation" and inc.status in {"open", "healed"}:
                return list(inc.lineage_path)
        return []

    def _remember(self, inc: Incident, persist: bool = True, emit: bool = True) -> None:
        self.by_id[inc.id] = inc
        self.incidents.appendleft(inc)
        if persist and inc.kind == "violation":
            self.store.write_incident(inc.to_dict())
        if emit:
            self.bus.publish_nowait("incident", inc.to_dict())
            self.bus.publish_nowait("posture", self.posture())
            self.bus.publish_nowait("lineage", self.graph.serialize(inc.lineage_path))

    def _recent_same(self, service_id: str, pii_types: set[str]) -> int:
        n = 0
        cutoff = utcnow() - timedelta(minutes=15)
        for inc in self.incidents:
            if inc.kind != "violation":
                continue
            try:
                ts = datetime.fromisoformat(inc.ts)
            except Exception:
                continue
            if ts < cutoff:
                break
            types = {f.pii_type for f in inc.findings}
            if inc.service_id == service_id and types & pii_types:
                n += 1
        return n

    def inspect(self, req: dict[str, Any], persist: bool = True, emit: bool = True, ts: datetime | None = None) -> Incident:
        import time

        t0 = time.perf_counter_ns()
        budget: list[dict[str, int]] = []

        def mark(label: str, t: int) -> int:
            now = time.perf_counter_ns()
            budget.append({"step": label, "us": int((now - t) / 1000)})
            return now

        t = t0
        service_id = req.get("service_id") or "kartsetu"
        endpoint = req.get("endpoint") or "/api/v1/order"
        payload = req.get("payload")
        destination = req.get("destination") or ""
        purpose_decl = req.get("declared_purpose") or ""
        purpose_obs = req.get("observed_purpose") or ""
        principal_id = req.get("principal_id") or ""
        policy = self._policy_for(service_id, endpoint)
        t = mark("parse", t)

        # Consent enforcement: marketing revoked → treat as purpose drift if marketing.
        if principal_id and purpose_obs == "MARKETING" and not self.consent.get(principal_id, {}).get("marketing", True):
            purpose_obs = "MARKETING_REVOKED"

        findings, raw_by_hash = detect(payload)
        t = mark("regex_verhoeff", t)

        # Cheap key filter already happened inside detect; record it.
        budget.insert(1, {"step": "key_filter", "us": max(1, budget[0]["us"] // 4)})

        is_log = bool(req.get("is_log")) or "log" in destination or "cloudwatch" in destination
        retention_over = int(req.get("retention_days_over") or 0)
        violations = evaluate(
            policy,
            payload,
            findings,
            declared_purpose=purpose_decl,
            observed_purpose=purpose_obs if purpose_obs != "MARKETING_REVOKED" else "MARKETING",
            destination=destination,
            retention_days_over=retention_over,
            is_log=is_log,
        )
        if purpose_obs == "MARKETING_REVOKED":
            from engine.policy_evaluator import _v

            violations.append(
                _v(
                    "PURPOSE_DRIFT",
                    "Consent withdrawn for MARKETING",
                    f"Data Principal {principal_id} revoked marketing consent. Processing for MARKETING must stop immediately.",
                    "CRITICAL",
                )
            )

        HEAL_TYPES = {"AADHAAR", "BIOMETRIC", "PAN", "CARD", "BANK", "PASSPORT", "UPI", "GSTIN", "VOTER"}
        healable = [f for f in findings if f.pii_type in HEAL_TYPES]
        autoheal_hit = bool(self.autoheal and healable)
        healed_payload = copy.deepcopy(payload)
        if autoheal_hit:
            for f in healable:
                raw = raw_by_hash.get(f.sha256)
                if not raw:
                    continue
                token = self.fpe.encrypt_generic(raw, f.pii_type)
                f.token = token if len(token) <= 22 else token[:10] + "…" + token[-4:]
                healed_payload = _replace_raw(healed_payload, raw, token)
        t = mark("fpe_redaction", t)

        pii_types = {f.pii_type for f in findings}
        risk = calculate(
            findings,
            violations,
            destination=destination,
            autohealed=autoheal_hit,
            recent_same_count=self._recent_same(service_id, pii_types),
        )

        redacted_payload = copy.deepcopy(payload)
        for f in findings:
            raw = raw_by_hash.get(f.sha256)
            if raw:
                redacted_payload = _replace_raw(redacted_payload, raw, f.display)

        svc = next((s for s in SERVICES if s["id"] == service_id), None)
        lineage = list((policy or {}).get("lineage") or ["client", "proxy", service_id])
        if "mixpanel" in destination or "analytics" in destination:
            if "analytics" not in lineage:
                lineage.append("analytics")
        if "openai" in destination or "llm" in destination:
            if "llm" not in lineage:
                lineage.append("llm")
        if is_log and "logs" not in lineage:
            lineage.append("logs")

        t = mark("dispatch", t)
        latency_us = int((time.perf_counter_ns() - t0) / 1000)
        self.latency_samples.append(latency_us)

        kind = "violation" if violations else "allowed"
        inc = Incident(
            id=self._nid(),
            ts=iso(ts),
            service_id=service_id,
            service_name=(svc or {}).get("name") or service_id,
            endpoint=endpoint,
            method=req.get("method") or "POST",
            destination=destination,
            findings=findings,
            violations=violations,
            risk=risk,
            autohealed=autoheal_hit,
            autoheal_enforced=autoheal_hit and risk.tier in {"HIGH", "CRITICAL"} or autoheal_hit,
            latency_us=latency_us,
            latency_budget=budget,
            status="healed" if autoheal_hit and kind == "violation" else ("allowed" if kind == "allowed" else "open"),
            stage="remediate" if autoheal_hit else ("detect" if kind == "violation" else "verify"),
            lineage_path=lineage,
            payload_redacted=redacted_payload,
            payload_healed=healed_payload if autoheal_hit else None,
            declared_purpose=purpose_decl or (policy or {}).get("declared_purpose") or "",
            observed_purpose=req.get("observed_purpose") or purpose_decl,
            principal_id=principal_id,
            scenario=req.get("scenario"),
            kind=kind,
        )
        inc.dpdpa = dpdpa_cards([v.to_dict() for v in violations])
        inc.explanation = explain_incident(inc.to_dict()) if kind == "violation" else "Policy-conformant request. Fast path forwarded without mutation."

        if kind == "violation":
            self.graph.touch(lineage, inc.id, critical=risk.score >= 76)
        self._remember(inc, persist=persist, emit=emit)
        self._push_history()
        # Drop raw map — never persist.
        raw_by_hash.clear()
        return inc

    def _push_history(self) -> None:
        p = self.posture()
        self.exposure_history.append(
            {"ts": iso(), "posture": p["score"], "exposure_inr": p["exposure_inr"], "risk": p["open_risk"]}
        )

    def open_violations(self) -> list[Incident]:
        return [i for i in self.incidents if i.kind == "violation" and i.status == "open"]

    def posture(self) -> dict[str, Any]:
        open_v = self.open_violations()
        if not open_v:
            score = 98.0
            open_risk = 0.0
            exposure = 0
            tier = "LOW"
        else:
            scores = [i.risk.score if i.risk else 0 for i in open_v]
            open_risk = max(scores)
            mean = sum(scores) / len(scores)
            score = round(max(4.0, min(99.0, 100.0 - (open_risk * 0.62 + mean * 0.20))), 1)
            exposure = max(i.risk.exposure_inr if i.risk else 0 for i in open_v)
            tier = max(open_v, key=lambda i: i.risk.score if i.risk else 0).risk.tier
        avg_lat = int(sum(self.latency_samples) / len(self.latency_samples)) if self.latency_samples else 0
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "healed": 0, "open": 0}
        for i in self.incidents:
            if i.kind != "violation":
                continue
            if i.status == "open":
                counts["open"] += 1
                if i.risk:
                    counts[i.risk.tier] = counts.get(i.risk.tier, 0) + 1
            elif i.status in {"healed", "verified", "shredded"}:
                counts["healed"] += 1
        return {
            "score": score,
            "open_risk": open_risk,
            "tier": tier if open_v else "LOW",
            "exposure_inr": exposure,
            "exposure_cr": inr_to_cr(exposure),
            "autoheal": self.autoheal,
            "open_incidents": counts["open"],
            "healed_incidents": counts["healed"],
            "counts": counts,
            "avg_latency_us": avg_lat,
            "started_at": iso(self.started_at),
            "tenant": "NovaBharat Digital Pvt. Ltd.",
            "region": "India · ap-south-1",
            "dpdpa": "DPDPA 2023",
            "history": list(self.exposure_history)[-40:],
        }

    def services_status(self) -> list[dict[str, Any]]:
        out = []
        for s in SERVICES:
            open_v = [i for i in self.open_violations() if i.service_id == s["id"]]
            last = next((i for i in self.incidents if i.service_id == s["id"]), None)
            status = "OK"
            if open_v:
                top = max(open_v, key=lambda i: i.risk.score if i.risk else 0)
                status = top.risk.tier if top.risk else "HIGH"
            out.append(
                {
                    **s,
                    "status": status,
                    "open": len(open_v),
                    "last_event": last.id if last else None,
                    "last_latency_us": last.latency_us if last else None,
                }
            )
        return out

    def set_autoheal(self, enabled: bool) -> dict[str, Any]:
        self.autoheal = bool(enabled)
        self.bus.publish_nowait("autoheal", {"enabled": self.autoheal})
        self.bus.publish_nowait("posture", self.posture())
        return {"enabled": self.autoheal}

    def inject(self, scenario_id: str, principal_id: str | None = None) -> Incident:
        req = build_scenario(scenario_id, principal_id)
        return self.inspect(req)

    def get(self, incident_id: str) -> Incident | None:
        return self.by_id.get(incident_id)

    def events(self, limit: int = 80, kind: str | None = None) -> list[dict[str, Any]]:
        rows = []
        for i in self.incidents:
            if kind and i.kind != kind:
                continue
            rows.append(i.to_dict())
            if len(rows) >= limit:
                break
        return rows

    def remediate(self, incident_id: str, action: str) -> dict[str, Any]:
        inc = self.by_id.get(incident_id)
        if not inc:
            return {"ok": False, "error": "NOT_FOUND"}
        action = action.lower()
        if action in {"heal", "autoheal"}:
            self.autoheal = True
            inc.autohealed = True
            inc.status = "healed"
            inc.stage = "remediate"
            if inc.risk:
                inc.risk = calculate(inc.findings, inc.violations, inc.destination, autohealed=True)
            inc.explanation = explain_incident(inc.to_dict())
            self.bus.publish_nowait("incident", inc.to_dict())
            self.bus.publish_nowait("posture", self.posture())
            return {"ok": True, "incident": inc.to_dict(), "autoheal": True}
        if action in {"pr", "github"}:
            pr = build_pr(inc.to_dict())
            inc.github_pr = pr
            inc.stage = "remediate"
            self.bus.publish_nowait("incident", inc.to_dict())
            return {"ok": True, "pr": pr}
        if action in {"pdf", "dpbi", "report"}:
            path = export_dpbi(inc.to_dict(), self.posture())
            self.reports[inc.id] = str(path)
            inc.stage = "explain"
            return {"ok": True, "path": str(path), "filename": path.name}
        if action in {"shred", "erase"}:
            if not inc.principal_id:
                return {"ok": False, "error": "NO_PRINCIPAL"}
            proof = self.kms.shred(inc.principal_id)
            self.store.write_proof(proof)
            path = export_erasure_proof(proof)
            self.reports[proof["proof_id"]] = str(path)
            inc.erasure_proof = proof
            inc.status = "shredded"
            inc.stage = "remediate"
            self.bus.publish_nowait("incident", inc.to_dict())
            self.bus.publish_nowait("posture", self.posture())
            return {"ok": True, "proof": proof, "filename": path.name}
        if action in {"verify", "probe"}:
            return self.verify(incident_id)
        return {"ok": False, "error": "UNKNOWN_ACTION"}

    def verify(self, incident_id: str | None = None) -> dict[str, Any]:
        """Replay a synthetic Aadhaar probe through the proxy with Auto-Heal forced on."""
        saved = self.autoheal
        self.autoheal = True
        probe = build_scenario("aadhaar_leak")
        probe["scenario"] = "verify_probe"
        inc = self.inspect(probe)
        self.autoheal = saved
        ok = bool(inc.autohealed)
        result = {
            "ok": ok,
            "probe_incident": inc.id,
            "healed": inc.autohealed,
            "latency_us": inc.latency_us,
            "statement": (
                "Synthetic Aadhaar probe was intercepted and format-preserving-encrypted "
                "before forward. Downstream received a Verhoeff-valid token, not the principal's identifier."
                if ok
                else "Probe was NOT intercepted. Arm Auto-Heal and retry."
            ),
        }
        if incident_id and incident_id in self.by_id:
            target = self.by_id[incident_id]
            target.verify_probe = result
            if ok:
                target.stage = "verify"
                if target.status == "healed":
                    target.status = "verified"
            self.bus.publish_nowait("incident", target.to_dict())
        return {"ok": True, **result}

    def erase(self, principal_id: str) -> dict[str, Any]:
        proof = self.kms.shred(principal_id)
        self.store.write_proof(proof)
        path = export_erasure_proof(proof)
        self.reports[proof["proof_id"]] = str(path)
        self.bus.publish_nowait("erasure", proof)
        return {**proof, "filename": path.name, "decrypt_check": self.kms.try_decrypt(principal_id, "aadhaar")}

    def set_consent(self, principal_id: str, purpose: str, granted: bool) -> dict[str, Any]:
        self.consent.setdefault(principal_id, {})
        self.consent[principal_id][purpose] = bool(granted)
        self.bus.publish_nowait("consent", {"principal_id": principal_id, "consent": self.consent[principal_id]})
        return {"principal_id": principal_id, "consent": self.consent[principal_id]}

    def copilot(self, message: str, incident_id: str | None = None) -> dict[str, Any]:
        inc = self.by_id.get(incident_id) if incident_id else None
        if inc is None:
            inc = next((i for i in self.incidents if i.kind == "violation"), None)
        result = answer(message, inc.to_dict() if inc else None, self.posture())
        self.chat.append({"role": "user", "content": message})
        self.chat.append({"role": "assistant", "content": result["reply"], "source": result.get("source", "")})
        self.chat = self.chat[-24:]
        return result

    def reset_demo(self) -> dict[str, Any]:
        self.autoheal = False
        self.incidents.clear()
        self.by_id.clear()
        self.exposure_history.clear()
        self.latency_samples.clear()
        self.chat.clear()
        self.graph = LineageGraph()
        self.kms = KeyManagementService()
        self._seq = 0
        self._seed_vault()
        self._seed_consent()
        self._seed_history()
        self.bus.publish_nowait("reset", {"ok": True})
        self.bus.publish_nowait("posture", self.posture())
        self.bus.publish_nowait("lineage", self.graph.serialize())
        return {"ok": True, "posture": self.posture()}


RUNTIME: SentinelRuntime | None = None


def get_runtime() -> SentinelRuntime:
    if RUNTIME is None:
        raise RuntimeError("Sentinel runtime not initialised")
    return RUNTIME


def init_runtime() -> SentinelRuntime:
    global RUNTIME
    RUNTIME = SentinelRuntime()
    return RUNTIME
