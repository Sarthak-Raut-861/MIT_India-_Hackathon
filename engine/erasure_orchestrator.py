"""Per-principal AES-256-GCM vault + crypto-shredding.

Destroying K_user makes every ciphertext that was wrapped with it
mathematically unreadable — including replicas, logs and backups.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    import base64

    return base64.b64decode(data.encode("ascii"))


@dataclass
class VaultRecord:
    principal_id: str
    key_id: str
    ciphertext: str  # nonce||tag||ct, base64
    label: str
    shredded: bool = False


class KeyManagementService:
    def __init__(self, hmac_secret: bytes | None = None) -> None:
        self._keys: dict[str, bytes] = {}
        self._meta: dict[str, dict[str, Any]] = {}
        self._vault: dict[str, VaultRecord] = {}
        self._shredded: dict[str, dict[str, Any]] = {}
        self._hmac_secret = hmac_secret or b"datasentinel-demo-hmac-v1"

    def provision(self, principal_id: str) -> str:
        if principal_id in self._keys:
            return self._meta[principal_id]["key_id"]
        key = AESGCM.generate_key(bit_length=256)
        key_id = "K-" + hashlib.sha256(principal_id.encode()).hexdigest()[:12].upper()
        self._keys[principal_id] = key
        self._meta[principal_id] = {
            "key_id": key_id,
            "created_at": _now(),
            "alg": "AES-256-GCM",
            "status": "ACTIVE",
        }
        return key_id

    def encrypt(self, principal_id: str, plaintext: str, label: str) -> VaultRecord:
        if principal_id not in self._keys:
            self.provision(principal_id)
        if principal_id in self._shredded:
            raise RuntimeError("KEY_DESTROYED")
        aes = AESGCM(self._keys[principal_id])
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), principal_id.encode())
        blob = _b64(nonce + ct)
        rec = VaultRecord(
            principal_id=principal_id,
            key_id=self._meta[principal_id]["key_id"],
            ciphertext=blob,
            label=label,
        )
        self._vault[f"{principal_id}:{label}"] = rec
        return rec

    def decrypt(self, principal_id: str, label: str) -> str:
        if principal_id in self._shredded or principal_id not in self._keys:
            raise RuntimeError("KEY_DESTROYED")
        rec = self._vault.get(f"{principal_id}:{label}")
        if not rec:
            raise KeyError("NO_RECORD")
        raw = _b64d(rec.ciphertext)
        nonce, ct = raw[:12], raw[12:]
        aes = AESGCM(self._keys[principal_id])
        return aes.decrypt(nonce, ct, principal_id.encode()).decode("utf-8")

    def try_decrypt(self, principal_id: str, label: str) -> dict[str, Any]:
        try:
            pt = self.decrypt(principal_id, label)
            return {"ok": True, "plaintext_redacted": pt[:2] + "…" + pt[-2:] if len(pt) > 4 else "••", "status": "DECRYPT_OK"}
        except RuntimeError as e:
            return {"ok": False, "error": str(e), "status": "KEY_DESTROYED"}
        except Exception as e:
            return {"ok": False, "error": type(e).__name__, "status": "UNREADABLE"}

    def shred(self, principal_id: str) -> dict[str, Any]:
        meta = self._meta.get(principal_id) or {}
        key = self._keys.pop(principal_id, None)
        if key is not None:
            # Best-effort overwrite of the bytearray view
            try:
                ba = bytearray(key)
                for i in range(len(ba)):
                    ba[i] = 0
            except Exception:
                pass
        for rec in self._vault.values():
            if rec.principal_id == principal_id:
                rec.shredded = True
        proof_body = f"{principal_id}|{meta.get('key_id')}|{_now()}|{secrets.token_hex(8)}"
        digest = hashlib.sha256(proof_body.encode()).hexdigest()
        sig = hmac.new(self._hmac_secret, digest.encode(), hashlib.sha256).hexdigest()
        proof = {
            "proof_id": "ER-" + digest[:12].upper(),
            "principal_id": principal_id,
            "key_id": meta.get("key_id"),
            "alg": "AES-256-GCM",
            "action": "CRYPTO_SHRED",
            "ts": _now(),
            "sha256": digest,
            "signature": sig,
            "statement": (
                "K_user has been deleted from the DataSentinel KMS. All AES-256-GCM "
                "ciphertexts wrapped with this key — including replicas, WAL archives, "
                "log shippers and cold storage — are permanently unreadable."
            ),
        }
        self._shredded[principal_id] = proof
        if principal_id in self._meta:
            self._meta[principal_id]["status"] = "SHREDDED"
            self._meta[principal_id]["shredded_at"] = proof["ts"]
        return proof

    def status(self, principal_id: str) -> dict[str, Any]:
        if principal_id in self._shredded:
            return {"principal_id": principal_id, "status": "SHREDDED", "proof": self._shredded[principal_id]}
        if principal_id in self._meta:
            return {"principal_id": principal_id, **self._meta[principal_id]}
        return {"principal_id": principal_id, "status": "UNKNOWN"}

    def list_principals(self) -> list[dict[str, Any]]:
        ids = set(self._meta) | set(self._shredded)
        rows = []
        for pid in sorted(ids):
            labels = [k.split(":", 1)[1] for k in self._vault if k.startswith(pid + ":")]
            st = self.status(pid)
            rows.append({**st, "labels": labels})
        return rows
