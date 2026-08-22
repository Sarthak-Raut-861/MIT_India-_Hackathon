"""Need-to-Know Gate + Unnecessary Data Sweep."""

from __future__ import annotations

import unittest

from engine.need_gate import evaluate_fields, field_needed, pii_needed
from engine.policy_evaluator import load_policies
from engine.state import SentinelRuntime
from proxy.verhoeff_check import complete


class NeedGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policies = load_policies()

    def test_kartsetu_does_not_need_aadhaar(self):
        pol = self.policies["kartsetu"]
        self.assertFalse(field_needed(pol, "aadhaar_number", "AADHAAR"))
        self.assertTrue(field_needed(pol, "phone_number", "MOBILE"))

    def test_kyc_needs_aadhaar(self):
        pol = self.policies["paysetu_kyc"]
        self.assertTrue(field_needed(pol, "aadhaar_number", "AADHAAR"))
        self.assertTrue(pii_needed(pol, "PAN", "pan_number"))

    def test_form_check_alerts_both_sides(self):
        pol = self.policies["kartsetu"]
        v = evaluate_fields(pol, ["phone_number", "aadhaar_number", "customer_name"], site_name="KartSetu", principal_id="DP-PRIYA-0042")
        types = {x.pii_type for x in v}
        self.assertIn("AADHAAR", types)
        self.assertNotIn("MOBILE", types)
        self.assertTrue(any("Do not enter" in x.user_alert for x in v))
        self.assertTrue(any("NEEDLESS_COLLECTION" in x.soc_alert for x in v))


class SweepTests(unittest.TestCase):
    def test_seed_and_mask_all(self):
        rt = SentinelRuntime()
        snap = rt.sweep_snapshot()
        self.assertGreaterEqual(snap["summary"]["pending_mask"], 1)
        sites = snap["summary"]["sites_with_needless"]
        self.assertTrue(any("KartSetu" in s or "Sahayak" in s for s in sites))
        out = rt.mask_all()
        self.assertGreaterEqual(out["masked"], 1)
        ver = rt.verify_sweep()
        self.assertTrue(ver["ok"])
        self.assertEqual(ver["plaintext_remaining"], 0)

    def test_gate_submit_creates_holding(self):
        rt = SentinelRuntime()
        r = rt.gate_submit("kartsetu", ["aadhaar_number", "phone_number"], "DP-PRIYA-0042")
        self.assertTrue(r["gate"]["needless_count"] >= 1)
        self.assertIsNotNone(r.get("principal_alert"))
        codes = {v["code"] for v in r["incident"]["violations"]}
        self.assertTrue("NEEDLESS_COLLECTION" in codes or "BLOCKED_FIELD" in codes)


class DetectorStillWorks(unittest.TestCase):
    def test_aadhaar(self):
        from engine.pii_engine import detect

        aad = complete("49911866524")
        f, _ = detect({"aadhaar_number": aad})
        self.assertTrue(any(x.pii_type == "AADHAAR" for x in f))


if __name__ == "__main__":
    unittest.main()
