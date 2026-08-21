"""Fast-path Auto-Heal gateway.

`inspect_request` is the only synchronous work on the hot path: parse, detect,
policy, optional FPE, async-style dispatch into the in-memory bus. No disk, no
LLM, no network.
"""

from __future__ import annotations

from typing import Any

from engine.state import get_runtime


def inspect_request(
    *,
    service_id: str,
    endpoint: str,
    method: str,
    payload: Any,
    headers: dict[str, str] | None = None,
    destination: str = "",
    scenario: str | None = None,
    principal_id: str = "",
) -> dict[str, Any]:
    headers = headers or {}
    purpose = headers.get("x-purpose") or headers.get("X-Purpose") or ""
    runtime = get_runtime()
    req = {
        "service_id": service_id,
        "endpoint": endpoint,
        "method": method,
        "payload": payload,
        "destination": destination,
        "declared_purpose": purpose,
        "observed_purpose": purpose,
        "principal_id": principal_id,
        "scenario": scenario,
    }
    inc = runtime.inspect(req)
    return {
        "event_id": inc.id,
        "healed": inc.autohealed,
        "latency_us": inc.latency_us,
        "forward_payload": inc.payload_healed if inc.autohealed else payload,
        "incident": inc.to_dict(),
        "headers": {
            "X-Sentinel-Event-Id": inc.id,
            "X-Sentinel-Healed": "1" if inc.autohealed else "0",
            "X-Sentinel-Latency-Us": str(inc.latency_us),
            "X-Sentinel-Risk": str(inc.risk.score if inc.risk else 0),
        },
    }
