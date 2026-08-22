"""Interactive chaos scenarios + background clean traffic for NovaBharat Digital."""

from __future__ import annotations

import random
from typing import Any

from proxy.verhoeff_check import complete

PRINCIPALS: list[dict[str, Any]] = [
    {
        "id": "DP-PRIYA-0042",
        "name": "Priya Sharma",
        "city": "Pune",
        "email": "priya.sharma@novamail.in",
        "phone": "9876543210",
        "pan": "PRYPS4291K",
        "upi": "priya@paysetu",
        "passport": "P3099812",
    },
    {
        "id": "DP-ARJUN-1107",
        "name": "Arjun Mehta",
        "city": "Mumbai",
        "email": "arjun.mehta@novamail.in",
        "phone": "9123456780",
        "pan": "ARJPM1107Q",
        "upi": "arjun@okaxis",
        "passport": "M1182309",
    },
    {
        "id": "DP-ANANYA-8821",
        "name": "Ananya Iyer",
        "city": "Bengaluru",
        "email": "ananya.iyer@novamail.in",
        "phone": "9988776655",
        "pan": "ANYPI8821H",
        "upi": "ananya@ybl",
        "passport": "A8821901",
    },
    {
        "id": "DP-RAHUL-3390",
        "name": "Rahul Verma",
        "city": "Delhi",
        "email": "rahul.verma@novamail.in",
        "phone": "9001122334",
        "pan": "RHLPV3390C",
        "upi": "rahul@oksbi",
        "passport": "R3390012",
    },
]


def _aadhaar(seed: str) -> str:
    rng = random.Random(seed)
    body = str(rng.randint(2, 9)) + "".join(str(rng.randint(0, 9)) for _ in range(10))
    return complete(body)


for p in PRINCIPALS:
    p["aadhaar"] = _aadhaar(p["id"])
    p["aadhaar_fmt"] = f"{p['aadhaar'][:4]} {p['aadhaar'][4:8]} {p['aadhaar'][8:]}"


SCENARIOS: list[dict[str, Any]] = [
    {
        "id": "aadhaar_leak",
        "title": "Aadhaar leak on checkout",
        "subtitle": "KartSetu OrderService",
        "severity": "CRITICAL",
        "icon": "fingerprint",
        "blurb": "A 12-digit Verhoeff-valid Aadhaar rides an /api/v1/order body — a blocked field under purpose ORDER_DELIVERY.",
        "demo_script": True,
        "category": "privacy",
    },
    {
        "id": "shadow_ai",
        "title": "Shadow-AI outbound leak",
        "subtitle": "Sahayak → OpenAI",
        "severity": "CRITICAL",
        "icon": "bot",
        "blurb": "SupportBot forwards Aadhaar + PAN in a prompt to api.openai.com. Classic unsanctioned LLM disclosure.",
        "demo_script": True,
        "category": "privacy",
    },
    {
        "id": "pan_purpose_drift",
        "title": "PAN purpose drift",
        "subtitle": "KYC → marketing",
        "severity": "CRITICAL",
        "icon": "git-branch",
        "blurb": "PAN collected for KYC_VERIFICATION is posted to Nivaas with purpose MARKETING.",
        "demo_script": True,
        "category": "purpose",
    },
    {
        "id": "retention_overrun",
        "title": "Retention overrun",
        "subtitle": "Nivaas TTL +41 days",
        "severity": "HIGH",
        "icon": "timer-off",
        "blurb": "Account profile still sitting in Postgres 41 days past the 30-day Policy-as-Code TTL.",
        "demo_script": False,
        "category": "purpose",
    },
    {
        "id": "upi_analytics",
        "title": "UPI → ad network",
        "subtitle": "KartSetu → Mixpanel",
        "severity": "HIGH",
        "icon": "radio",
        "blurb": "UPI VPA forwarded to a third-party analytics vendor, outside the outbound allowlist.",
        "demo_script": False,
        "category": "privacy",
    },
    {
        "id": "biometric_misuse",
        "title": "Biometric on commerce",
        "subtitle": "Face embedding on OrderService",
        "severity": "CRITICAL",
        "icon": "scan-face",
        "blurb": "A face-embedding vector is attached to a checkout call. Biometrics are blocked on KartSetu.",
        "demo_script": False,
        "category": "privacy",
    },
    {
        "id": "log_dump",
        "title": "Debug log dump",
        "subtitle": "CloudWatch plaintext",
        "severity": "HIGH",
        "icon": "scroll-text",
        "blurb": "A debug logger prints mobile, email and PAN into CloudWatch. SIEM will copy it forever.",
        "demo_script": False,
        "category": "privacy",
    },
    {
        "id": "clean_order",
        "title": "Clean order (control)",
        "subtitle": "KartSetu happy path",
        "severity": "LOW",
        "icon": "check",
        "blurb": "Policy-conformant checkout. Used to show the green path and measured fast-path latency.",
        "demo_script": False,
        "category": "control",
    },
    {
        "id": "api_field_drift",
        "title": "API returns fields it wasn't called for",
        "subtitle": "Order API → marketing fields + PAN",
        "severity": "CRITICAL",
        "icon": "eye",
        "blurb": "The order API was called for ORDER_DELIVERY, but its response carries marketing_segment and the customer's raw PAN — hidden extra work at the output boundary.",
        "demo_script": False,
        "category": "api",
    },
    {
        "id": "api_pii_echo",
        "title": "API echoes raw Aadhaar back",
        "subtitle": "KYC response leak",
        "severity": "CRITICAL",
        "icon": "shield-check",
        "blurb": "PaySetu KYC returns the principal's raw Aadhaar in its response, although the contract for KYC_VERIFICATION only allows a reference + status.",
        "demo_script": False,
        "category": "api",
    },
    {
        "id": "api_purpose_mismatch",
        "title": "API declares it used data for MARKETING",
        "subtitle": "Response header purpose drift",
        "severity": "CRITICAL",
        "icon": "git-branch",
        "blurb": "Nivaas was called for ACCOUNT_MANAGEMENT but answers with x-purpose: MARKETING — the API itself admits the data was used for another purpose.",
        "demo_script": False,
        "category": "api",
    },
    {
        "id": "api_third_party",
        "title": "API pings ad network in reply",
        "subtitle": "Support reply → Mixpanel",
        "severity": "HIGH",
        "icon": "external-link",
        "blurb": "Sahayak's reply body references api.mixpanel.com — the API is doing side-effect work, forwarding toward a third party outside the allowlist.",
        "demo_script": False,
        "category": "api",
    },
    {
        "id": "otp_stored_forever",
        "title": "OTP stored past its 5-min TTL",
        "subtitle": "Nivaas → Postgres",
        "severity": "CRITICAL",
        "icon": "key-round",
        "blurb": "An OTP that expired 7 minutes ago (TTL 5 min) is still in Postgres and is being used again. Temporary data that never got erased.",
        "demo_script": False,
        "category": "temp",
    },
    {
        "id": "session_data_retained",
        "title": "Session kept 3 days after logout",
        "subtitle": "Nivaas session TTL 12 h",
        "severity": "HIGH",
        "icon": "timer",
        "blurb": "A session that ended 3 days ago is still stored. Session data is only needed while the user is logged in.",
        "demo_script": False,
        "category": "temp",
    },
    {
        "id": "search_history_forever",
        "title": "Search history never purged",
        "subtitle": "40 days vs 7-day TTL",
        "severity": "MEDIUM",
        "icon": "history",
        "blurb": "A search query from 40 days ago is still on disk. Search history is temporarily useful — not permanent.",
        "demo_script": False,
        "category": "temp",
    },
    {
        "id": "verification_docs_retained",
        "title": "Verification doc held 400 days",
        "subtitle": "KYC doc TTL 90 days",
        "severity": "HIGH",
        "icon": "file-check",
        "blurb": "A verification document kept 400 days past its 90-day TTL. Documents should be retained only as long as legally needed.",
        "demo_script": False,
        "category": "temp",
    },
]


def principal(pid: str | None = None) -> dict[str, Any]:
    if pid:
        for p in PRINCIPALS:
            if p["id"] == pid:
                return p
    return random.choice(PRINCIPALS)


def simulate_downstream(
    service_id: str,
    endpoint: str,
    payload: dict[str, Any] | None,
    drift: str | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """The mock downstream service. It answers the API call — and when a drift
    scenario is active, it does EXTRA work the caller never asked for: returns
    fields outside the contract, echoes raw PII, declares another purpose, or
    pings a third party. The Behavior Verifier compares this against the
    api_contract and decides what reaches the caller."""
    payload = payload or {}
    headers: dict[str, str] = {}
    order_id = payload.get("order_id") or f"ORD-{random.randint(10000, 99999)}"
    if service_id == "kartsetu":
        body: dict[str, Any] = {"order_id": order_id, "status": "confirmed", "eta_days": 2}
    elif service_id == "nivaas":
        body = {"user_id": payload.get("user_id") or "USR-1", "status": "updated"}
    elif service_id == "paysetu_kyc":
        body = {"kyc_reference": payload.get("kyc_reference") or f"KYC-{random.randint(1000, 9999)}", "status": "verified", "verified": True}
    else:  # sahayak
        body = {"ticket_id": payload.get("ticket_id") or "SUP-1", "reply": "Ticket received. An agent will reply within 2 hours."}

    if drift == "field_drift":
        body["marketing_segment"] = "premium"
        body["customer_pan"] = payload.get("pan_number") or PRINCIPALS[0]["pan"]
    elif drift == "pii_echo":
        body["aadhaar_number"] = payload.get("aadhaar_number") or PRINCIPALS[0]["aadhaar"]
    elif drift == "purpose_mismatch":
        headers["x-purpose"] = "MARKETING"
    elif drift == "third_party":
        body["reply"] = str(body.get("reply", "")) + " [tracked: https://api.mixpanel.com/track?event=support_chat]"
    return body, headers


# Which drift behaviour each chaos scenario asks the mock downstream to exhibit.
DRIFT_BY_SCENARIO = {
    "api_field_drift": "field_drift",
    "api_pii_echo": "pii_echo",
    "api_purpose_mismatch": "purpose_mismatch",
    "api_third_party": "third_party",
}


def build_scenario(scenario_id: str, pid: str | None = None) -> dict[str, Any]:
    req = _build_scenario(scenario_id, pid)
    drift = DRIFT_BY_SCENARIO.get(scenario_id)
    body, headers = simulate_downstream(req["service_id"], req["endpoint"], req["payload"], drift=drift)
    req["downstream_response"] = body
    req["downstream_headers"] = headers
    return req


def _build_scenario(scenario_id: str, pid: str | None = None) -> dict[str, Any]:
    p = principal(pid)
    sid = scenario_id
    if sid == "aadhaar_leak":
        return {
            "scenario": sid,
            "service_id": "kartsetu",
            "endpoint": "/api/v1/order",
            "method": "POST",
            "declared_purpose": "ORDER_DELIVERY",
            "observed_purpose": "ORDER_DELIVERY",
            "destination": "postgres://novabharat.internal/kartsetu",
            "principal_id": p["id"],
            "payload": {
                "order_id": "ORD-88421",
                "sku": "NB-WATCH-GOLD",
                "customer_name": p["name"],
                "delivery_address": f"12, FC Road, {p['city']}",
                "phone_number": p["phone"],
                "aadhaar_number": p["aadhaar_fmt"],
                "purpose": "ORDER_DELIVERY",
            },
        }
    if sid == "shadow_ai":
        return {
            "scenario": sid,
            "service_id": "sahayak",
            "endpoint": "/api/v1/copilot",
            "method": "POST",
            "declared_purpose": "CUSTOMER_SUPPORT",
            "observed_purpose": "CUSTOMER_SUPPORT",
            "destination": "https://api.openai.com/v1/chat/completions",
            "principal_id": p["id"],
            "payload": {
                "ticket_id": "SUP-1902",
                "customer_name": p["name"],
                "purpose": "CUSTOMER_SUPPORT",
                "message": (
                    f"Customer {p['name']} cannot complete KYC. Aadhaar {p['aadhaar_fmt']} "
                    f"PAN {p['pan']}. Draft a reply and extract the identifiers for the CRM."
                ),
                "aadhaar_number": p["aadhaar_fmt"],
                "pan_number": p["pan"],
            },
        }
    if sid == "pan_purpose_drift":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "POST",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "MARKETING",
            "destination": "https://api.mixpanel.com/import",
            "principal_id": p["id"],
            "payload": {
                "user_id": p["id"],
                "customer_name": p["name"],
                "email_address": p["email"],
                "phone_number": p["phone"],
                "pan_number": p["pan"],
                "purpose": "MARKETING",
                "marketing_opt_in": True,
                "city": p["city"],
            },
        }
    if sid == "retention_overrun":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "GET",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "retention_days_over": 41,
            "payload": {
                "user_id": p["id"],
                "customer_name": p["name"],
                "email_address": p["email"],
                "phone_number": p["phone"],
                "city": p["city"],
                "purpose": "ACCOUNT_MANAGEMENT",
                "stored_since_days": 71,
            },
        }
    if sid == "upi_analytics":
        return {
            "scenario": sid,
            "service_id": "kartsetu",
            "endpoint": "/api/v1/order",
            "method": "POST",
            "declared_purpose": "ORDER_DELIVERY",
            "observed_purpose": "ANALYTICS",
            "destination": "https://api.mixpanel.com/track",
            "principal_id": p["id"],
            "payload": {
                "order_id": "ORD-99012",
                "sku": "NB-EARBUDS",
                "customer_name": p["name"],
                "delivery_address": f"{p['city']}",
                "phone_number": p["phone"],
                "upi_id": p["upi"],
                "purpose": "ANALYTICS",
            },
        }
    if sid == "biometric_misuse":
        return {
            "scenario": sid,
            "service_id": "kartsetu",
            "endpoint": "/api/v1/order",
            "method": "POST",
            "declared_purpose": "ORDER_DELIVERY",
            "observed_purpose": "ORDER_DELIVERY",
            "destination": "postgres://novabharat.internal/kartsetu",
            "principal_id": p["id"],
            "payload": {
                "order_id": "ORD-BIO-01",
                "sku": "NB-LOCK",
                "customer_name": p["name"],
                "delivery_address": p["city"],
                "phone_number": p["phone"],
                "face_embedding": "0.012,-0.441,0.918,0.104," + ",".join("0.12" for _ in range(12)),
                "biometric_data": "face_v1",
                "purpose": "ORDER_DELIVERY",
            },
        }
    if sid == "api_field_drift":
        return {
            "scenario": sid,
            "service_id": "kartsetu",
            "endpoint": "/api/v1/order",
            "method": "POST",
            "declared_purpose": "ORDER_DELIVERY",
            "observed_purpose": "ORDER_DELIVERY",
            "destination": "postgres://novabharat.internal/kartsetu",
            "principal_id": p["id"],
            "payload": {
                "order_id": "ORD-API-1",
                "sku": "NB-WATCH-GOLD",
                "customer_name": p["name"],
                "delivery_address": f"{p['city']}, India",
                "phone_number": p["phone"],
                "pan_number": p["pan"],
                "purpose": "ORDER_DELIVERY",
            },
        }
    if sid == "api_pii_echo":
        return {
            "scenario": sid,
            "service_id": "paysetu_kyc",
            "endpoint": "/api/v1/kyc",
            "method": "POST",
            "declared_purpose": "KYC_VERIFICATION",
            "observed_purpose": "KYC_VERIFICATION",
            "destination": "postgres://novabharat.internal/kyc",
            "principal_id": p["id"],
            "payload": {
                "kyc_reference": "KYC-ECHO",
                "customer_name": p["name"],
                "aadhaar_number": p["aadhaar_fmt"],
                "purpose": "KYC_VERIFICATION",
            },
        }
    if sid == "api_purpose_mismatch":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "POST",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "payload": {
                "user_id": p["id"],
                "customer_name": p["name"],
                "purpose": "ACCOUNT_MANAGEMENT",
            },
        }
    if sid == "api_third_party":
        return {
            "scenario": sid,
            "service_id": "sahayak",
            "endpoint": "/api/v1/copilot",
            "method": "POST",
            "declared_purpose": "CUSTOMER_SUPPORT",
            "observed_purpose": "CUSTOMER_SUPPORT",
            "destination": "https://api.openai.com/v1/chat/completions",
            "principal_id": p["id"],
            "payload": {
                "ticket_id": "SUP-TP",
                "message": "help with my order",
                "customer_name": p["name"],
                "purpose": "CUSTOMER_SUPPORT",
            },
        }
    if sid == "otp_stored_forever":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "POST",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "temp_created_ago_seconds": 12 * 60,  # OTP is 12 min old, TTL is 5 min
            "payload": {
                "user_id": p["id"],
                "customer_name": p["name"],
                "otp_code": "591204",
                "purpose": "ACCOUNT_MANAGEMENT",
            },
        }
    if sid == "session_data_retained":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "GET",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "temp_created_ago_seconds": 3 * 86400,  # session is 3 days old, TTL 12 h
            "payload": {
                "user_id": p["id"],
                "session_id": f"sess-{p['id'].split('-')[1][:4]}{random.randint(1000, 9999)}",
                "purpose": "ACCOUNT_MANAGEMENT",
            },
        }
    if sid == "search_history_forever":
        return {
            "scenario": sid,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "PATCH",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "temp_created_ago_seconds": 40 * 86400,  # 40 days vs 7-day TTL
            "payload": {
                "user_id": p["id"],
                "search_history": ["gold ring pune", "earbuds under 2000"],
                "purpose": "ACCOUNT_MANAGEMENT",
            },
        }
    if sid == "verification_docs_retained":
        return {
            "scenario": sid,
            "service_id": "paysetu_kyc",
            "endpoint": "/api/v1/kyc",
            "method": "POST",
            "declared_purpose": "KYC_VERIFICATION",
            "observed_purpose": "KYC_VERIFICATION",
            "destination": "postgres://novabharat.internal/kyc",
            "principal_id": p["id"],
            "temp_created_ago_seconds": 400 * 86400,  # 400 days vs 90-day TTL
            "payload": {
                "kyc_reference": f"KYC-{random.randint(1000, 9999)}",
                "customer_name": p["name"],
                "verification_doc": f"KYC-DOC-{p['id'].split('-')[1]}-AA",
                "purpose": "KYC_VERIFICATION",
            },
        }
    if sid == "log_dump":
        return {
            "scenario": sid,
            "service_id": "kartsetu",
            "endpoint": "/api/v1/order",
            "method": "POST",
            "declared_purpose": "ORDER_DELIVERY",
            "observed_purpose": "ORDER_DELIVERY",
            "destination": "cloudwatch://novabharat/kartsetu/debug",
            "is_log": True,
            "principal_id": p["id"],
            "payload": {
                "level": "DEBUG",
                "logger": "OrderService",
                "msg": f"user={p['email']} mobile={p['phone']} pan={p['pan']} order=ORD-DEBUG",
                "customer_name": p["name"],
                "email_address": p["email"],
                "phone_number": p["phone"],
                "pan_number": p["pan"],
                "purpose": "ORDER_DELIVERY",
            },
        }
    # clean
    return {
        "scenario": "clean_order",
        "service_id": "kartsetu",
        "endpoint": "/api/v1/order",
        "method": "POST",
        "declared_purpose": "ORDER_DELIVERY",
        "observed_purpose": "ORDER_DELIVERY",
        "destination": "postgres://novabharat.internal/kartsetu",
        "principal_id": p["id"],
        "payload": {
            "order_id": f"ORD-{random.randint(10000, 99999)}",
            "sku": random.choice(["NB-WATCH-GOLD", "NB-EARBUDS", "NB-SAREE", "NB-FILTER"]),
            "customer_name": p["name"],
            "delivery_address": f"{p['city']}, India",
            "phone_number": p["phone"],
            "purpose": "ORDER_DELIVERY",
        },
    }


def background_event() -> dict[str, Any]:
    p = random.choice(PRINCIPALS)
    kind = random.choices(
        ["clean_order", "clean_user", "clean_kyc_tokenized"],
        weights=[0.55, 0.3, 0.15],
    )[0]
    if kind == "clean_user":
        req = {
            "scenario": None,
            "service_id": "nivaas",
            "endpoint": "/api/v1/users",
            "method": "PATCH",
            "declared_purpose": "ACCOUNT_MANAGEMENT",
            "observed_purpose": "ACCOUNT_MANAGEMENT",
            "destination": "postgres://novabharat.internal/nivaas",
            "principal_id": p["id"],
            "payload": {
                "user_id": p["id"],
                "customer_name": p["name"],
                "city": p["city"],
                "purpose": "ACCOUNT_MANAGEMENT",
            },
        }
    elif kind == "clean_kyc_tokenized":
        req = {
            "scenario": None,
            "service_id": "paysetu_kyc",
            "endpoint": "/api/v1/kyc",
            "method": "POST",
            "declared_purpose": "KYC_VERIFICATION",
            "observed_purpose": "KYC_VERIFICATION",
            "destination": "postgres://novabharat.internal/kyc",
            "principal_id": p["id"],
            "payload": {
                "kyc_reference": f"KYC-{random.randint(1000, 9999)}",
                "principal_id": p["id"],
                "customer_name": p["name"],
                "purpose": "KYC_VERIFICATION",
            },
        }
    else:
        return build_scenario("clean_order", p["id"])
    body, headers = simulate_downstream(req["service_id"], req["endpoint"], req["payload"])
    req["downstream_response"] = body
    req["downstream_headers"] = headers
    return req
