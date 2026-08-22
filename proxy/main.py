"""DataSentinel FastAPI application — proxy + compliance API + SSE."""

from __future__ import annotations

import json
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from data_simulators.chaos_generator import PRINCIPALS, SCENARIOS, simulate_downstream
from engine.need_gate import SITE_CATALOG
from engine.policy_evaluator import load_policies
from engine.state import get_runtime, init_runtime
from proxy.middleware import inspect_request

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")


@asynccontextmanager
async def lifespan(app: FastAPI):
    rt = init_runtime()
    rt.start_background()
    yield


app = FastAPI(
    title="DataSentinel",
    description="Real-Time Privacy Intelligence, Compliance & Remediation — DPDPA 2023",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChaosBody(BaseModel):
    scenario: str
    principal_id: str | None = None


class AutoHealBody(BaseModel):
    enabled: bool


class ChatBody(BaseModel):
    message: str
    incident_id: str | None = None


class ConsentBody(BaseModel):
    principal_id: str
    purpose: str
    granted: bool


class RemediateBody(BaseModel):
    action: str = Field(description="heal | pr | pdf | shred | verify")


class EraseBody(BaseModel):
    principal_id: str


class ProxyBody(BaseModel):
    payload: Any = None
    purpose: str | None = None
    destination: str | None = None
    principal_id: str | None = None


class GateBody(BaseModel):
    service_id: str
    fields: list[str]
    principal_id: str | None = None
    submit: bool = False
    payload: dict[str, Any] | None = None


class MaskBody(BaseModel):
    principal_id: str | None = None


@app.get("/api/health")
def health():
    rt = get_runtime()
    return {
        "ok": True,
        "name": "DataSentinel",
        "tenant": "NovaBharat Digital Pvt. Ltd.",
        "autoheal": rt.autoheal,
        "incidents": len(rt.incidents),
    }


@app.get("/api/posture")
def posture():
    return get_runtime().posture()


@app.get("/api/events")
def events(limit: int = 80, kind: str | None = None):
    return {"events": get_runtime().events(limit=limit, kind=kind)}


@app.get("/api/events/{incident_id}")
def event(incident_id: str):
    inc = get_runtime().get(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc.to_dict()


@app.get("/api/lineage")
def lineage():
    rt = get_runtime()
    return rt.graph.serialize(rt._hot_path())


@app.get("/api/policies")
def policies():
    docs = []
    for k, v in load_policies().items():
        if k.startswith("/"):
            continue
        docs.append(v)
    return {"policies": docs}


@app.get("/api/services")
def services():
    return {"services": get_runtime().services_status()}


@app.get("/api/principals")
def principals():
    rt = get_runtime()
    rows = []
    for p in PRINCIPALS:
        rows.append(
            {
                "id": p["id"],
                "name": p["name"],
                "city": p["city"],
                "consent": rt.consent.get(p["id"], {}),
                "kms": rt.kms.status(p["id"]),
                "decrypt_aadhaar": rt.kms.try_decrypt(p["id"], "aadhaar"),
            }
        )
    return {"principals": rows}


@app.get("/api/chaos/scenarios")
def chaos_scenarios():
    return {"scenarios": SCENARIOS}


@app.post("/api/chaos/inject")
def chaos_inject(body: ChaosBody):
    ids = {s["id"] for s in SCENARIOS}
    if body.scenario not in ids:
        raise HTTPException(400, f"unknown scenario {body.scenario}")
    inc = get_runtime().inject(body.scenario, body.principal_id)
    return inc.to_dict()


@app.get("/api/autoheal")
def autoheal_get():
    return {"enabled": get_runtime().autoheal}


@app.post("/api/autoheal")
def autoheal_set(body: AutoHealBody):
    return get_runtime().set_autoheal(body.enabled)


@app.post("/api/remediate/{incident_id}")
def remediate(incident_id: str, body: RemediateBody):
    result = get_runtime().remediate(incident_id, body.action)
    if not result.get("ok"):
        raise HTTPException(400, result.get("error") or "failed")
    return result


@app.post("/api/erasure")
def erasure(body: EraseBody):
    return get_runtime().erase(body.principal_id)


@app.get("/api/erasure/{principal_id}")
def erasure_status(principal_id: str):
    rt = get_runtime()
    return {
        "kms": rt.kms.status(principal_id),
        "decrypt": {
            "aadhaar": rt.kms.try_decrypt(principal_id, "aadhaar"),
            "pan": rt.kms.try_decrypt(principal_id, "pan"),
            "mobile": rt.kms.try_decrypt(principal_id, "mobile"),
        },
    }


@app.post("/api/github/pr")
def github_pr(body: dict[str, Any]):
    incident_id = body.get("incident_id")
    if not incident_id:
        raise HTTPException(400, "incident_id required")
    return get_runtime().remediate(incident_id, "pr")


@app.get("/api/copilot/explain/{incident_id}")
def copilot_explain(incident_id: str):
    inc = get_runtime().get(incident_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return {"explanation": inc.explanation, "dpdpa": inc.dpdpa, "incident_id": inc.id}


@app.post("/api/copilot/chat")
def copilot_chat(body: ChatBody):
    return get_runtime().copilot(body.message, body.incident_id)


@app.get("/api/reports/dpbi/{incident_id}")
def report_dpbi(incident_id: str):
    rt = get_runtime()
    result = rt.remediate(incident_id, "pdf")
    if not result.get("ok"):
        raise HTTPException(400, result.get("error") or "failed")
    path = Path(result["path"])
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.get("/api/reports/erasure/{principal_id}")
def report_erasure(principal_id: str):
    rt = get_runtime()
    proof = rt.kms.status(principal_id)
    if proof.get("status") != "SHREDDED":
        # shred then export
        out = rt.erase(principal_id)
        filename = out["filename"]
    else:
        from ai_copilot.pdf_exporter import export_erasure_proof

        p = proof.get("proof") or proof
        path = export_erasure_proof(p)
        filename = path.name
        rt.reports[p.get("proof_id", filename)] = str(path)
    path = ROOT / "data" / "reports" / filename
    if not path.exists():
        # locate via runtime map
        for pth in rt.reports.values():
            if Path(pth).name == filename:
                path = Path(pth)
                break
    return FileResponse(path, media_type="application/pdf", filename=path.name)


@app.post("/api/consent")
def consent_set(body: ConsentBody):
    return get_runtime().set_consent(body.principal_id, body.purpose, body.granted)


@app.get("/api/consent")
def consent_get():
    rt = get_runtime()
    return {"consent": rt.consent, "principals": [{"id": p["id"], "name": p["name"]} for p in PRINCIPALS]}


@app.post("/api/verify/probe")
def verify_probe(body: dict[str, Any] | None = None):
    body = body or {}
    return get_runtime().verify(body.get("incident_id"))


@app.get("/api/gate/sites")
def gate_sites():
    return {
        "sites": SITE_CATALOG,
        "principals": [{"id": p["id"], "name": p["name"], "city": p["city"]} for p in PRINCIPALS],
    }


@app.post("/api/gate/check")
def gate_check(body: GateBody):
    rt = get_runtime()
    if body.submit:
        if not body.principal_id:
            raise HTTPException(400, "principal_id required to submit")
        return rt.gate_submit(body.service_id, body.fields, body.principal_id)
    return rt.gate_check(body.service_id, body.fields, body.principal_id)


@app.get("/api/purpose")
def purpose_get():
    """Purpose Registry — collected PII bound to purpose + storage, reuse drift log."""
    return get_runtime().purpose_snapshot()


@app.get("/api/behavior")
def behavior_get():
    """API Behavior Verifier — contracts, latest verdicts, stats."""
    return get_runtime().behavior_snapshot()


@app.get("/api/temp")
def temp_get():
    """Temp Data Lifecycle — short-lived data bound to TTLs, proofs of purge."""
    return get_runtime().temp_snapshot()


@app.post("/api/temp/purge")
def temp_purge(body: dict[str, Any] | None = None):
    """Purge all expired short-lived data now (SOC action)."""
    return get_runtime().temp_purge((body or {}).get("temp_type"))


@app.post("/api/temp/verify")
def temp_verify():
    """Prove no short-lived data outlived its TTL."""
    return get_runtime().temp_verify()


@app.get("/api/sweep")
def sweep_get(principal_id: str | None = None, needless_only: bool = False):
    rt = get_runtime()
    rows = rt.holdings.list(principal_id=principal_id, needless_only=needless_only)
    return {
        "summary": rt.holdings.summary(),
        "holdings": [h.to_dict() for h in rows],
        "alerts": list(rt.principal_alerts)[:20],
        "access_logs": list(rt.access_logs)[:40],
        "purpose": rt.purpose.snapshot(),
    }


@app.post("/api/sweep/mask")
def sweep_mask(body: MaskBody):
    return get_runtime().mask_all(body.principal_id)


@app.post("/api/sweep/verify")
def sweep_verify():
    return get_runtime().verify_sweep()


@app.get("/api/alerts/principal")
def principal_alerts():
    rt = get_runtime()
    return {"alerts": list(rt.principal_alerts)[:30]}


@app.post("/api/demo/reset")
def demo_reset():
    return get_runtime().reset_demo()


@app.get("/api/demo/script")
def demo_script():
    return {
        "title": "3-minute live demo",
        "steps": [
            {"t": "0:00–0:45", "title": "Set the scene", "text": "Posture ~98/100, ₹0 exposure, green lineage, Auto-Heal OFF."},
            {"t": "0:45–1:30", "title": "Trigger the incident", "text": "Chaos → Aadhaar leak. Watch the ticker go crimson, posture collapse, ₹ crore meter spike, lineage pulse."},
            {"t": "1:30–2:15", "title": "Explain", "text": "Open the incident. Copilot translates to DPDPA Section 6 / 8(5)."},
            {"t": "2:15–3:00", "title": "Remediate & verify", "text": "Auto-Heal ON, re-inject, GitHub PR, DPBI PDF, posture recovers."},
        ],
    }


@app.post("/api/traffic/{state}")
def traffic(state: str):
    rt = get_runtime()
    rt.background_on = state.lower() in {"on", "start", "true", "1"}
    return {"background_on": rt.background_on}


@app.post("/api/proxy/{service_id}/{path:path}")
async def proxy_entry(service_id: str, path: str, request: Request):
    try:
        payload = await request.json()
    except Exception:
        payload = {"raw": (await request.body()).decode("utf-8", "replace")}
    headers = {k.lower(): v for k, v in request.headers.items()}
    endpoint = "/" + path if not path.startswith("/") else path
    if not endpoint.startswith("/api"):
        endpoint = "/api/" + path
    # Mock downstream answers the call; a drift hint (X-Behavior-Drift header)
    # makes it do extra work so the Behavior Verifier can prove it live.
    drift_hint = headers.get("x-behavior-drift")
    response_body, response_headers = simulate_downstream(service_id, endpoint, payload, drift=drift_hint)
    result = inspect_request(
        service_id=service_id,
        endpoint=endpoint,
        method=request.method,
        payload=payload,
        headers=headers,
        destination=headers.get("x-destination", ""),
        principal_id=headers.get("x-principal-id", ""),
        downstream_response=response_body,
        downstream_headers=response_headers,
    )
    fwd = result["forward_payload"]
    behavior = result["behavior"] or {}
    if behavior.get("quarantined"):
        # Policy block mode: the drifting response never reaches the caller.
        return JSONResponse(
            {
                "error": "RESPONSE_QUARANTINED",
                "detail": "The API's response was quarantined by DataSentinel — it did work "
                "outside the purpose it was called for. See incident for checks.",
                "sentinel": {
                    "event_id": result["event_id"],
                    "action": "QUARANTINED",
                    "checks": [c["code"] for c in behavior.get("checks", [])],
                },
            },
            status_code=403,
            headers=result["headers"],
        )
    return JSONResponse(
        {
            "downstream": {
                "ok": True,
                "service": service_id,
                "accepted": fwd,
                "response": result["forward_response"] if result["forward_response"] is not None else response_body,
            },
            "sentinel": {
                "event_id": result["event_id"],
                "healed": result["healed"],
                "latency_us": result["latency_us"],
                "behavior": {
                    "verified": bool(behavior.get("checks")) is False,
                    "action": behavior.get("action") or "VERIFIED",
                    "checks": [c["code"] for c in behavior.get("checks", [])],
                },
            },
        },
        headers=result["headers"],
    )


@app.get("/api/stream")
async def stream(request: Request):
    rt = get_runtime()
    q = rt.bus.subscribe()

    async def gen():
        snapshot = {
            "posture": rt.posture(),
            "lineage": rt.graph.serialize(rt._hot_path()),
            "services": rt.services_status(),
            "autoheal": rt.autoheal,
            "sweep": rt.sweep_snapshot(),
        }
        yield f"event: snapshot\ndata: {json.dumps(snapshot, default=str)}\n\n"
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    packet = await q.get()
                except Exception:
                    break
                yield f"event: {packet['type']}\ndata: {json.dumps(packet['data'], default=str)}\n\n"
        finally:
            rt.bus.unsubscribe(q)

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
