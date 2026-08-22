"""API Behavior Verifier — proving the API only did what it was called for.

Response gate: no fields outside the api_contract, no raw PII echo, no purpose
mismatch declared in response headers, no third-party side effects. Plus the
enforcement ladder: alert → redact (auto-heal) → quarantine (policy block).
"""

from __future__ import annotations

import unittest

from engine.state import SentinelRuntime
from data_simulators.chaos_generator import simulate_downstream


def _inspect(rt: SentinelRuntime, req: dict):
    return rt.inspect(req)


class BehaviorVerifierTests(unittest.TestCase):
    def test_clean_response_verified(self):
        rt = SentinelRuntime()
        body, hdrs = simulate_downstream("kartsetu", "/api/v1/order", {"order_id": "ORD-1"})
        inc = rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"order_id": "ORD-1", "phone_number": "9876543210", "purpose": "ORDER_DELIVERY"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        self.assertIsNotNone(inc.behavior)
        self.assertTrue(inc.behavior["ok"])
        self.assertEqual(inc.behavior["action"], "VERIFIED")
        self.assertEqual(inc.behavior["checks"], [])
        self.assertNotIn("RESPONSE_FIELD_DRIFT", {v.code for v in inc.violations})

    def test_field_drift_detected(self):
        rt = SentinelRuntime()
        body, hdrs = simulate_downstream("kartsetu", "/api/v1/order", {"pan_number": "PRYPS4291K"}, drift="field_drift")
        inc = rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"order_id": "ORD-1", "pan_number": "PRYPS4291K", "purpose": "ORDER_DELIVERY"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("RESPONSE_FIELD_DRIFT", codes)
        self.assertIn("RESPONSE_PII_LEAK", codes)
        self.assertFalse(inc.behavior["ok"])
        self.assertEqual(inc.behavior["action"], "ALERT_SOC")

    def test_autoheal_redacts_response_pii(self):
        rt = SentinelRuntime()
        rt.autoheal = True
        body, hdrs = simulate_downstream("paysetu_kyc", "/api/v1/kyc", {"aadhaar_number": "499118665248"}, drift="pii_echo")
        inc = rt.inspect(
            {
                "service_id": "paysetu_kyc",
                "endpoint": "/api/v1/kyc",
                "declared_purpose": "KYC_VERIFICATION",
                "observed_purpose": "KYC_VERIFICATION",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kyc",
                "payload": {"kyc_reference": "KYC-1", "aadhaar_number": "499118665248", "purpose": "KYC_VERIFICATION"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        self.assertIn("RESPONSE_PII_LEAK", {v.code for v in inc.violations})
        self.assertEqual(inc.behavior["action"], "REDACTED_RESPONSE")
        sanitized = inc.behavior["sanitized_response"]
        raw = str(sanitized.get("aadhaar_number", ""))
        self.assertNotIn("499118665248", raw)
        self.assertIn("×", raw)

    def test_purpose_mismatch_header(self):
        rt = SentinelRuntime()
        body, hdrs = simulate_downstream("nivaas", "/api/v1/users", {}, drift="purpose_mismatch")
        self.assertEqual(hdrs.get("x-purpose"), "MARKETING")
        inc = rt.inspect(
            {
                "service_id": "nivaas",
                "endpoint": "/api/v1/users",
                "declared_purpose": "ACCOUNT_MANAGEMENT",
                "observed_purpose": "ACCOUNT_MANAGEMENT",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/nivaas",
                "payload": {"user_id": "DP-PRIYA-0042", "purpose": "ACCOUNT_MANAGEMENT"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("PURPOSE_MISMATCH_RESPONSE", codes)
        self.assertEqual(inc.behavior["action"], "ALERT_SOC")

    def test_third_party_side_effect(self):
        rt = SentinelRuntime()
        body, hdrs = simulate_downstream("sahayak", "/api/v1/copilot", {}, drift="third_party")
        inc = rt.inspect(
            {
                "service_id": "sahayak",
                "endpoint": "/api/v1/copilot",
                "declared_purpose": "CUSTOMER_SUPPORT",
                "observed_purpose": "CUSTOMER_SUPPORT",
                "principal_id": "DP-PRIYA-0042",
                "destination": "https://api.openai.com/v1/chat/completions",
                "payload": {"ticket_id": "SUP-1", "message": "help", "purpose": "CUSTOMER_SUPPORT"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("UNEXPECTED_THIRD_PARTY", codes)

    def test_block_enforce_quarantines(self):
        rt = SentinelRuntime()
        policy = dict(rt._policy_for("kartsetu", ""))
        policy["api_contract"] = {"response_allowed_fields": ["order_id", "status", "eta_days"], "behavior_enforce": "block"}
        rt.policies["kartsetu"] = policy
        body, hdrs = simulate_downstream("kartsetu", "/api/v1/order", {}, drift="field_drift")
        inc = rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"order_id": "ORD-1", "purpose": "ORDER_DELIVERY"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        self.assertTrue(inc.behavior["quarantined"])
        self.assertEqual(inc.behavior["action"], "QUARANTINED")

    def test_behavior_log_and_snapshot(self):
        rt = SentinelRuntime()
        body, hdrs = simulate_downstream("kartsetu", "/api/v1/order", {"order_id": "ORD-2"})
        rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"order_id": "ORD-2", "purpose": "ORDER_DELIVERY"},
                "downstream_response": body,
                "downstream_headers": hdrs,
            }
        )
        snap = rt.behavior_snapshot()
        self.assertGreaterEqual(snap["stats"]["verified"], 1)
        self.assertTrue(any(c["service_id"] == "kartsetu" for c in snap["contracts"]))
        self.assertGreaterEqual(len(snap["log"]), 1)


if __name__ == "__main__":
    unittest.main()
