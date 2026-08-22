"""Temp Data Lifecycle — short-lived data must not outlive its purpose.

OTP / reset token / session / temp location / search history / cart /
verification docs: bound to a TTL at collection, auto-expired and purged with
proof, verified to zero leftover. Reuse of expired data raises
TEMP_DATA_EXPIRED (DPDPA §8(7)).
"""

from __future__ import annotations

import unittest
from datetime import timedelta

from engine.state import SentinelRuntime, utcnow
from engine.temp_data_registry import TempFinding, TempLedger, detect_temp, human_ttl, resolve_ttl


class TempDetectionTests(unittest.TestCase):
    def test_field_hints(self):
        f = detect_temp({"otp_code": "591204", "session_id": "sess-ABC123", "search_history": ["a", "b"]})
        types = {x.temp_type for x in f}
        self.assertIn("OTP", types)
        self.assertIn("SESSION", types)
        self.assertIn("SEARCH_HISTORY", types)

    def test_no_false_positive_on_generic_keys(self):
        f = detect_temp({"token": "abcdef12", "session": "x", "cart": "y", "message": "otp is 123456"})
        self.assertEqual(f, [])

    def test_otp_validation(self):
        f = detect_temp({"otp_code": "123"})   # too short
        self.assertEqual(f, [])
        f = detect_temp({"otp_code": "591204"})
        self.assertEqual(len(f), 1)


class TempLifecycleTests(unittest.TestCase):
    def test_register_sweep_purge_verify(self):
        ledger = TempLedger()
        ledger.register(
            principal_id="DP-PRIYA-0042", principal_name="Priya Sharma",
            service_id="nivaas", service_name="Nivaas", purpose="ACCOUNT_MANAGEMENT",
            findings=[TempFinding("OTP", "otp_code", "482913", "••••13")],
            policy_temp={"otp": {"ttl_minutes": 5}},
            flag_reuse=False,
        )
        snap = ledger.snapshot()
        self.assertEqual(snap["summary"]["active"], 1)
        # Expire by travelling forward in time.
        swept = ledger.sweep(utcnow() + timedelta(minutes=6))
        self.assertEqual(swept["purged"], 1)
        snap = ledger.snapshot()
        self.assertEqual(snap["summary"]["purged"], 1)
        self.assertEqual(len(snap["proofs"]), 1)
        self.assertIn("TTL", snap["proofs"][0]["statement"])
        # Nothing left to erase.
        self.assertTrue(ledger.verify()["ok"])

    def test_ttl_override(self):
        cfg = resolve_ttl("SESSION", {"session": {"ttl_hours": 12}})
        self.assertEqual(cfg["ttl_seconds"], 12 * 3600)
        self.assertEqual(human_ttl(12 * 3600), "12 h")
        cfg = resolve_ttl("OTP", None)
        self.assertEqual(cfg["ttl_seconds"], 300)

    def test_expired_reuse_raises_violation(self):
        rt = SentinelRuntime()
        inc = rt.inspect(
            {
                "service_id": "nivaas",
                "endpoint": "/api/v1/users",
                "declared_purpose": "ACCOUNT_MANAGEMENT",
                "observed_purpose": "ACCOUNT_MANAGEMENT",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/nivaas",
                "temp_created_ago_seconds": 12 * 60,  # OTP 12 min old, TTL 5 min
                "payload": {"otp_code": "591204", "purpose": "ACCOUNT_MANAGEMENT"},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("TEMP_DATA_EXPIRED", codes)
        v = next(v for v in inc.violations if v.code == "TEMP_DATA_EXPIRED")
        self.assertIn("OTP", v.title)
        self.assertEqual(v.severity, "CRITICAL")

    def test_scenarios_register_expired_items(self):
        rt = SentinelRuntime()
        rt.inject("otp_stored_forever", "DP-PRIYA-0042")
        snap = rt.temp_snapshot()
        otps = [i for i in snap["items"] if i["temp_type"] == "OTP"]
        self.assertTrue(any(i["status"] == "EXPIRED" for i in otps))
        # Manual purge + verify.
        out = rt.temp_purge()
        self.assertGreaterEqual(out["purged"], 1)
        self.assertTrue(rt.temp_verify()["ok"])

    def test_seeded_lifecycle(self):
        rt = SentinelRuntime()
        snap = rt.temp_snapshot()
        types = {i["temp_type"] for i in snap["items"]}
        self.assertIn("OTP", types)
        self.assertIn("SESSION", types)
        self.assertIn("SEARCH_HISTORY", types)
        self.assertIn("VERIFICATION_DOC", types)
        self.assertGreaterEqual(len(snap["policies"]), 7)


if __name__ == "__main__":
    unittest.main()
