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
    },
    {
        "id": "shadow_ai",
        "title": "Shadow-AI outbound leak",
        "subtitle": "Sahayak → OpenAI",
        "severity": "CRITICAL",
        "icon": "bot",
        "blurb": "SupportBot forwards Aadhaar + PAN in a prompt to api.openai.com. Classic unsanctioned LLM disclosure.",
        "demo_script": True,
    },
    {
        "id": "pan_purpose_drift",
        "title": "PAN purpose drift",
        "subtitle": "KYC → marketing",
        "severity": "CRITICAL",
        "icon": "git-branch",
        "blurb": "PAN collected for KYC_VERIFICATION is posted to Nivaas with purpose MARKETING.",
        "demo_script": True,
    },
    {
        "id": "retention_overrun",
        "title": "Retention overrun",
        "subtitle": "Nivaas TTL +41 days",
        "severity": "HIGH",
        "icon": "timer-off",
        "blurb": "Account profile still sitting in Postgres 41 days past the 30-day Policy-as-Code TTL.",
        "demo_script": False,
    },
    {
        "id": "upi_analytics",
        "title": "UPI → ad network",
        "subtitle": "KartSetu → Mixpanel",
        "severity": "HIGH",
        "icon": "radio",
        "blurb": "UPI VPA forwarded to a third-party analytics vendor, outside the outbound allowlist.",
        "demo_script": False,
    },
    {
        "id": "biometric_misuse",
        "title": "Biometric on commerce",
        "subtitle": "Face embedding on OrderService",
        "severity": "CRITICAL",
        "icon": "scan-face",
        "blurb": "A face-embedding vector is attached to a checkout call. Biometrics are blocked on KartSetu.",
        "demo_script": False,
    },
    {
        "id": "log_dump",
        "title": "Debug log dump",
        "subtitle": "CloudWatch plaintext",
        "severity": "HIGH",
        "icon": "scroll-text",
        "blurb": "A debug logger prints mobile, email and PAN into CloudWatch. SIEM will copy it forever.",
        "demo_script": False,
    },
    {
        "id": "clean_order",
        "title": "Clean order (control)",
        "subtitle": "KartSetu happy path",
        "severity": "LOW",
        "icon": "check",
        "blurb": "Policy-conformant checkout. Used to show the green path and measured fast-path latency.",
        "demo_script": False,
    },
]


def principal(pid: str | None = None) -> dict[str, Any]:
    if pid:
        for p in PRINCIPALS:
            if p["id"] == pid:
                return p
    return random.choice(PRINCIPALS)


def build_scenario(scenario_id: str, pid: str | None = None) -> dict[str, Any]:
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
        return {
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
    if kind == "clean_kyc_tokenized":
        return {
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
    return build_scenario("clean_order", p["id"])
