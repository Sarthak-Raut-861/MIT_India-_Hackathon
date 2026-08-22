"""Unit tests for Verhoeff, FPE invertibility, PAN structure, risk bands."""

from __future__ import annotations

import unittest

from engine.pii_engine import detect
from engine.risk_calculator import calculate, exposure_from_score
from proxy.fpe_sanitizer import FPESanitizer, decrypt_digits, encrypt_digits
from proxy.verhoeff_check import complete, is_aadhaar, verify


class VerhoeffTests(unittest.TestCase):
    def test_roundtrip(self):
        body = "23456789012"
        num = complete(body)
        self.assertEqual(len(num), 12)
        self.assertTrue(verify(num))
        self.assertTrue(is_aadhaar(num))

    def test_rejects_bad(self):
        self.assertFalse(verify("234567890120"))
        self.assertFalse(is_aadhaar("123412341234"))  # starts with 1
        self.assertFalse(is_aadhaar("abcdefghijkl"))


class FPETests(unittest.TestCase):
    def test_digits_invertible(self):
        key = b"unit-test-key-32-bytes-long!!!!"
        src = "86753091234"
        enc = encrypt_digits(src, key, "tweak")
        self.assertEqual(len(enc), len(src))
        self.assertNotEqual(enc, src)
        self.assertEqual(decrypt_digits(enc, key, "tweak"), src)

    def test_aadhaar_stays_valid(self):
        fpe = FPESanitizer(b"unit-test-key-32-bytes-long!!!!")
        aad = complete("49911866524")
        self.assertTrue(is_aadhaar(aad))
        tok = fpe.encrypt_aadhaar(aad)
        compact = "".join(ch for ch in tok if ch.isdigit())
        self.assertTrue(is_aadhaar(compact))


class DetectorTests(unittest.TestCase):
    def test_aadhaar_and_pan(self):
        aad = complete("49911866524")
        payload = {
            "customer_name": "Priya Sharma",
            "aadhaar_number": aad,
            "pan_number": "PRYPS4291K",
            "upi_id": "priya@paysetu",
        }
        findings, raw = detect(payload)
        types = {f.pii_type for f in findings}
        self.assertIn("AADHAAR", types)
        self.assertIn("PAN", types)
        self.assertIn("UPI", types)
        self.assertTrue(raw)


class RiskTests(unittest.TestCase):
    def test_bands(self):
        self.assertEqual(exposure_from_score(0), 0)
        self.assertLessEqual(exposure_from_score(25), 5_000_000)
        self.assertGreaterEqual(exposure_from_score(80), 1_500_000_000)
        self.assertLessEqual(exposure_from_score(100), 2_500_000_000)

    def test_autoheal_caps(self):
        from engine.models import Finding, Violation

        f = Finding("AADHAAR", "aadhaar_number", "1234", "ab", True, display="xx")
        v = Violation("BLOCKED_FIELD", "blocked", "d", "Section 6", "Purpose", "CRITICAL")
        r1 = calculate([f], [v], destination="postgres://x", autohealed=False)
        r2 = calculate([f], [v], destination="postgres://x", autohealed=True)
        self.assertGreater(r1.score, r2.score)
        self.assertLess(r2.exposure_inr, r1.exposure_inr)


if __name__ == "__main__":
    unittest.main()
