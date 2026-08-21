"""SQLite audit log — metadata only, never raw PII."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "data" / "sentinel.db"


class AuditStore:
    def __init__(self, path: Path | None = None) -> None:
        self.path = Path(path or DEFAULT_PATH)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                kind TEXT,
                service_id TEXT,
                risk REAL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS erasure_proofs (
                id TEXT PRIMARY KEY,
                ts TEXT NOT NULL,
                principal_id TEXT,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def write_incident(self, incident: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO audit_events (id, ts, kind, service_id, risk, payload_json) VALUES (?,?,?,?,?,?)",
                (
                    incident.get("id"),
                    incident.get("ts"),
                    incident.get("kind"),
                    incident.get("service_id"),
                    (incident.get("risk") or {}).get("score"),
                    json.dumps(incident, ensure_ascii=False),
                ),
            )
            self._conn.commit()

    def write_proof(self, proof: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO erasure_proofs (id, ts, principal_id, payload_json) VALUES (?,?,?,?)",
                (proof.get("proof_id"), proof.get("ts"), proof.get("principal_id"), json.dumps(proof)),
            )
            self._conn.commit()

    def recent(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT payload_json FROM audit_events ORDER BY ts DESC LIMIT ?", (limit,)
            )
            rows = cur.fetchall()
        return [json.loads(r[0]) for r in rows]
