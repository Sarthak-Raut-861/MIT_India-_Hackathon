"""Format-preserving encryption for Indian PII.

An 8-round alternating Feistel permutes the digit (or Latin) alphabet so
ciphertext keeps the original schema: Aadhaar stays 12 digits and Verhoeff
valid, PAN keeps letter/digit slots. The master key never leaves process RAM.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import string

from proxy.verhoeff_check import complete, is_aadhaar

_LATIN = string.ascii_uppercase


def _prf(key: bytes, msg: str, mod: int) -> int:
    if mod <= 1:
        return 0
    digest = hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()
    return int.from_bytes(digest, "big") % mod


def _feistel(n: int, width: int, key: bytes, tweak: str, decrypt: bool = False) -> int:
    """Domain-preserving Feistel over 10^width (halves may be unbalanced)."""
    if width <= 1:
        return n % (10 ** max(width, 0) or 1)
    left_w = width // 2
    right_w = width - left_w
    l_mod = 10 ** left_w
    r_mod = 10 ** right_w
    left = n // r_mod
    right = n % r_mod
    rounds = range(7, -1, -1) if decrypt else range(8)
    for r in rounds:
        if r % 2 == 0:
            f = _prf(key, f"{tweak}|{r}|R|{right}", l_mod)
            left = (left - f) % l_mod if decrypt else (left + f) % l_mod
        else:
            f = _prf(key, f"{tweak}|{r}|L|{left}", r_mod)
            right = (right - f) % r_mod if decrypt else (right + f) % r_mod
    return left * r_mod + right


def encrypt_digits(digits: str, key: bytes, tweak: str) -> str:
    if not digits.isdigit() or not digits:
        return digits
    width = len(digits)
    enc = _feistel(int(digits), width, key, tweak, decrypt=False)
    return f"{enc:0{width}d}"


def decrypt_digits(digits: str, key: bytes, tweak: str) -> str:
    if not digits.isdigit() or not digits:
        return digits
    width = len(digits)
    dec = _feistel(int(digits), width, key, tweak, decrypt=True)
    return f"{dec:0{width}d}"


def _permute_alphabet(text: str, alphabet: str, key: bytes, tweak: str, decrypt: bool = False) -> str:
    rad = len(alphabet)
    idx = {ch: i for i, ch in enumerate(alphabet)}
    out = []
    for i, ch in enumerate(text):
        if ch not in idx:
            out.append(ch)
            continue
        shift = _prf(key, f"{tweak}|{i}", rad)
        pos = idx[ch]
        pos = (pos - shift) % rad if decrypt else (pos + shift) % rad
        out.append(alphabet[pos])
    return "".join(out)


class FPESanitizer:
    def __init__(self, master_key: bytes | None = None) -> None:
        self.key = master_key or os.environ.get("SENTINEL_FPE_KEY", "datasentinel-demo-fpe-key-v1").encode()

    def encrypt_aadhaar(self, aadhaar: str) -> str:
        compact = re.sub(r"\D", "", aadhaar)
        if len(compact) != 12:
            return aadhaar
        body = encrypt_digits(compact[:11], self.key, "aadhaar")
        if body[0] < "2":
            body = str(int(body[0]) + 2) + body[1:]
        token = complete(body)
        if " " in aadhaar:
            return f"{token[:4]} {token[4:8]} {token[8:]}"
        if "-" in aadhaar:
            return f"{token[:4]}-{token[4:8]}-{token[8:]}"
        return token

    def encrypt_pan(self, pan: str) -> str:
        pan = pan.upper()
        letters = [i for i, ch in enumerate(pan) if ch.isalpha()]
        digits = [i for i, ch in enumerate(pan) if ch.isdigit()]
        chars = list(pan)
        letter_text = "".join(chars[i] for i in letters)
        digit_text = "".join(chars[i] for i in digits)
        enc_l = _permute_alphabet(letter_text, _LATIN, self.key, "pan-L")
        enc_d = encrypt_digits(digit_text, self.key, "pan-D") if digit_text else ""
        for i, ch in zip(letters, enc_l):
            chars[i] = ch
        for i, ch in zip(digits, enc_d):
            chars[i] = ch
        if len(chars) == 10:
            # Keep PAN type letter (4th) so downstream regex still accepts the token.
            chars[3] = pan[3]
        return "".join(chars)

    def encrypt_mobile(self, mobile: str) -> str:
        digits = re.sub(r"\D", "", mobile)
        prefix = ""
        core = digits
        if digits.startswith("91") and len(digits) == 12:
            prefix = "91"
            core = digits[2:]
        if len(core) == 10:
            enc = encrypt_digits(core, self.key, "mobile")
            if enc[0] not in "6789":
                enc = str(6 + (int(enc[0]) % 4)) + enc[1:]
            if mobile.strip().startswith("+"):
                return "+91" + enc
            return prefix + enc if prefix and not mobile.strip().startswith("+") else enc
        return encrypt_digits(digits, self.key, "mobile") if digits else mobile

    def encrypt_generic(self, value: str, pii_type: str) -> str:
        if pii_type == "AADHAAR":
            return self.encrypt_aadhaar(value)
        if pii_type == "PAN":
            return self.encrypt_pan(value)
        if pii_type == "MOBILE":
            return self.encrypt_mobile(value)
        if pii_type in {"EMAIL", "UPI"}:
            return self._tokenize_handle(value, pii_type)
        if pii_type == "CARD":
            digits = re.sub(r"\D", "", value)
            enc = encrypt_digits(digits, self.key, "card") if digits else value
            if len(enc) == 16:
                return " ".join(enc[i : i + 4] for i in range(0, 16, 4))
            return enc
        if pii_type == "BIOMETRIC":
            digest = hmac.new(self.key, value.encode(), hashlib.sha256).hexdigest()
            return f"BIO_{digest[:20].upper()}"
        digits = re.sub(r"\D", "", value)
        if digits and digits == re.sub(r"[\s\-]", "", value):
            return encrypt_digits(digits, self.key, pii_type.lower())
        digest = hmac.new(self.key, f"{pii_type}:{value}".encode(), hashlib.sha256).hexdigest()[:12]
        return f"TKN_{pii_type}_{digest.upper()}"

    def _tokenize_handle(self, value: str, pii_type: str) -> str:
        if "@" not in value:
            digest = hmac.new(self.key, value.encode(), hashlib.sha256).hexdigest()[:10]
            return f"redacted_{digest}"
        _local, _, domain = value.partition("@")
        digest = hmac.new(self.key, value.lower().encode(), hashlib.sha256).hexdigest()[:8]
        if pii_type == "UPI":
            return f"upi{digest}@{domain}"
        return f"u{digest}@{domain}"


def looks_like_aadhaar_token(value: str) -> bool:
    compact = re.sub(r"\D", "", value)
    return is_aadhaar(compact)
