"""Foreign PII detection + Purpose Registry (collection→storage→use) pipeline.

Covers: US SSN/ITIN, UK NINO, Canada SIN, foreign passports, E.164 phones,
driver's license / national ID hints, jurisdiction tags, policy treatment of
foreign fields, and PURPOSE_REUSE drift when stored data is processed for a
purpose it was never bound to.
"""

from __future__ import annotations

import unittest

from engine.pii_engine import detect
from engine.policy_evaluator import load_policies
from engine.state import SentinelRuntime


class ForeignDetectionTests(unittest.TestCase):
    def _types(self, payload):
        findings, _ = detect(payload)
        return {(f.pii_type, f.jurisdiction) for f in findings}

    def test_us_ssn(self):
        types = self._types({"ssn_number": "123-45-6789"})
        self.assertIn(("SSN", "US"), types)

    def test_us_itin(self):
        # 9xx area = ITIN, never a valid SSN.
        types = self._types({"itin_number": "987-65-4321"})
        self.assertIn(("ITIN", "US"), types)

    def test_uk_nino(self):
        types = self._types({"nino": "AB123456C"})
        self.assertIn(("NINO", "UK"), types)

    def test_canada_sin(self):
        # 123-456-782 is Luhn-valid.
        types = self._types({"sin_number": "123-456-782"})
        self.assertIn(("SIN", "CA"), types)

    def test_foreign_passport_series(self):
        types = self._types({"passport_number": "FR1234567"})
        self.assertIn(("PASSPORT", "FOREIGN"), types)
        types2 = self._types({"foreign_passport_number": "AB1234567"})
        self.assertIn(("FOREIGN_PASSPORT", "FOREIGN"), types2)

    def test_indian_passport_series(self):
        types = self._types({"passport_number": "P3099812"})
        self.assertIn(("PASSPORT", "IN"), types)

    def test_e164_foreign_phone(self):
        types = self._types({"contact": "Call +44 7911 123456 please"})
        self.assertIn(("FOREIGN_PHONE", "UK"), types)
        types2 = self._types({"contact": "Call +1 (415) 555-2671"})
        self.assertIn(("FOREIGN_PHONE", "US"), types2)

    def test_spaced_indian_mobile_still_mobile(self):
        types = self._types({"phone_number": "+91 98765 43210"})
        self.assertIn(("MOBILE", "IN"), types)
        self.assertNotIn(("FOREIGN_PHONE", "IN"), types)

    def test_hint_driven_license_and_national_id(self):
        types = self._types({"driver_license_number": "D1234567", "national_id_number": "NID-99887766"})
        self.assertIn(("DRIVER_LICENSE", "FOREIGN"), types)
        self.assertIn(("NATIONAL_ID", "FOREIGN"), types)

    def test_no_false_positives(self):
        # 9-digit phone-ish strings must not become SIN/SSN; voter IDs must not
        # be partially consumed as foreign passports.
        f1, _ = detect({"note": "ref 987-654-3210"})
        self.assertFalse(any(x.pii_type in {"SIN", "SSN"} for x in f1))
        f2, _ = detect({"note": "ABC1234567"})
        self.assertFalse(any(x.pii_type == "FOREIGN_PASSPORT" for x in f2))
        # Invalid SSN area 666 / 000 is flagged invalid, never treated as real.
        f3, _ = detect({"ssn_number": "666-12-3456"})
        ssn = [x for x in f3 if x.pii_type == "SSN"]
        self.assertEqual(len(ssn), 1)
        self.assertFalse(ssn[0].valid)


class ForeignPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policies = load_policies()

    def test_kartsetu_blocks_ssn(self):
        rt = SentinelRuntime()
        inc = rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-FOREIGN-01",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"customer_name": "Emma Watson", "ssn_number": "123-45-6789"},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("BLOCKED_FIELD", codes)
        self.assertTrue(any(v.code == "BLOCKED_FIELD" and v.severity == "CRITICAL" for v in inc.violations))
        # Alert-only: nothing is auto-healed unless armed, request still forwarded.
        self.assertFalse(inc.autohealed)

    def test_kyc_accepts_foreign_passport(self):
        rt = SentinelRuntime()
        inc = rt.inspect(
            {
                "service_id": "paysetu_kyc",
                "endpoint": "/api/v1/kyc",
                "declared_purpose": "KYC_VERIFICATION",
                "observed_purpose": "KYC_VERIFICATION",
                "principal_id": "DP-FOREIGN-02",
                "destination": "postgres://novabharat.internal/kyc",
                "payload": {"customer_name": "Liam O'Connor", "passport_number": "FR1234567", "national_id_number": "NID-99887766"},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertNotIn("BLOCKED_FIELD", codes)
        self.assertNotIn("UNMASKED_SENSITIVE", codes)
        self.assertEqual(inc.kind, "allowed")


class PurposeReusePipelineTests(unittest.TestCase):
    def test_stored_kyc_data_reused_for_marketing(self):
        rt = SentinelRuntime()
        # KYC-seeded Aadhaar/PAN of Priya are bound to KYC_VERIFICATION.
        snap0 = rt.purpose_snapshot()
        self.assertGreaterEqual(snap0["summary"]["bound"], 8)  # 4 principals × 2 IDs

        inc = rt.inspect(
            {
                "service_id": "nivaas",
                "endpoint": "/api/v1/users",
                "declared_purpose": "ACCOUNT_MANAGEMENT",
                "observed_purpose": "MARKETING",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/nivaas",
                "payload": {"pan_number": "PRYPS4291K", "marketing_segment": "premium"},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("PURPOSE_REUSE", codes)
        drift = next(v for v in inc.violations if v.code == "PURPOSE_REUSE")
        self.assertIn("KYC_VERIFICATION", drift.detail)
        self.assertIn("MARKETING", drift.detail)
        # The binding is visible on the incident + the ledger drift log.
        self.assertTrue(any(b["drift"] for b in inc.purpose_bindings))
        snap = rt.purpose_snapshot()
        self.assertGreaterEqual(snap["summary"]["drift_events"], 1)
        self.assertTrue(any(d["observed_purpose"] == "MARKETING" for d in snap["drift_log"]))

    def test_same_purpose_reuse_is_not_drift(self):
        rt = SentinelRuntime()
        inc = rt.inspect(
            {
                "service_id": "paysetu_kyc",
                "endpoint": "/api/v1/kyc",
                "declared_purpose": "KYC_VERIFICATION",
                "observed_purpose": "KYC_VERIFICATION",
                "principal_id": "DP-PRIYA-0042",
                "destination": "postgres://novabharat.internal/kyc",
                "payload": {"aadhaar_number": rt.kms.decrypt("DP-PRIYA-0042", "aadhaar")},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertNotIn("PURPOSE_REUSE", codes)

    def test_foreign_identifier_also_flows_through_registry(self):
        rt = SentinelRuntime()
        # A foreign SSN enters the ledger when first seen…
        rt.inspect(
            {
                "service_id": "paysetu_kyc",
                "endpoint": "/api/v1/kyc",
                "declared_purpose": "KYC_VERIFICATION",
                "observed_purpose": "KYC_VERIFICATION",
                "principal_id": "DP-FOREIGN-03",
                "destination": "postgres://novabharat.internal/kyc",
                "payload": {"passport_number": "FR1234567"},
            }
        )
        # …and its reuse for another purpose is flagged like any Indian ID.
        inc = rt.inspect(
            {
                "service_id": "kartsetu",
                "endpoint": "/api/v1/order",
                "declared_purpose": "ORDER_DELIVERY",
                "observed_purpose": "ORDER_DELIVERY",
                "principal_id": "DP-FOREIGN-03",
                "destination": "postgres://novabharat.internal/kartsetu",
                "payload": {"passport_number": "FR1234567"},
            }
        )
        codes = {v.code for v in inc.violations}
        self.assertIn("PURPOSE_REUSE", codes)
        self.assertIn("BLOCKED_FIELD", codes)
        self.assertTrue(any(f.jurisdiction == "FOREIGN" for f in inc.findings))


if __name__ == "__main__":
    unittest.main()
