"""Data lineage graph — NetworkX model + serialisation for React Flow."""

from __future__ import annotations

from typing import Any

import networkx as nx

NODE_META = {
    "client": {"label": "Client Apps", "kind": "source", "x": 40, "y": 210},
    "proxy": {"label": "Auto-Heal Proxy", "kind": "shield", "x": 260, "y": 210},
    "kartsetu": {"label": "KartSetu", "kind": "service", "x": 520, "y": 40},
    "nivaas": {"label": "Nivaas", "kind": "service", "x": 520, "y": 150},
    "paysetu_kyc": {"label": "PaySetu KYC", "kind": "service", "x": 520, "y": 260},
    "sahayak": {"label": "Sahayak AI", "kind": "service", "x": 520, "y": 370},
    "pg": {"label": "Postgres", "kind": "store", "x": 780, "y": 80},
    "redis": {"label": "Redis", "kind": "store", "x": 780, "y": 190},
    "logs": {"label": "CloudWatch", "kind": "store", "x": 780, "y": 300},
    "s3": {"label": "S3 / Backups", "kind": "store", "x": 780, "y": 400},
    "llm": {"label": "External LLM", "kind": "external", "x": 1040, "y": 300},
    "analytics": {"label": "3rd-party Ads", "kind": "external", "x": 1040, "y": 410},
}

EDGES = [
    ("client", "proxy"),
    ("proxy", "kartsetu"),
    ("proxy", "nivaas"),
    ("proxy", "paysetu_kyc"),
    ("proxy", "sahayak"),
    ("kartsetu", "pg"),
    ("kartsetu", "redis"),
    ("nivaas", "pg"),
    ("nivaas", "redis"),
    ("paysetu_kyc", "pg"),
    ("paysetu_kyc", "s3"),
    ("sahayak", "logs"),
    ("sahayak", "llm"),
    ("kartsetu", "logs"),
    ("nivaas", "analytics"),
    ("pg", "s3"),
]


class LineageGraph:
    def __init__(self) -> None:
        self.g = nx.DiGraph()
        for nid, meta in NODE_META.items():
            self.g.add_node(nid, **meta, heat=0.0, last_incident=None)
        for a, b in EDGES:
            self.g.add_edge(a, b, heat=0.0, count=0)

    def touch(self, path: list[str], incident_id: str, critical: bool) -> None:
        bump = 1.0 if critical else 0.45
        for nid in path:
            if nid in self.g:
                self.g.nodes[nid]["heat"] = min(1.0, float(self.g.nodes[nid].get("heat", 0)) + bump)
                self.g.nodes[nid]["last_incident"] = incident_id
        for a, b in zip(path, path[1:]):
            if self.g.has_edge(a, b):
                self.g.edges[a, b]["heat"] = min(1.0, float(self.g.edges[a, b].get("heat", 0)) + bump)
                self.g.edges[a, b]["count"] = int(self.g.edges[a, b].get("count", 0)) + 1
            else:
                self.g.add_edge(a, b, heat=bump, count=1)

    def cool(self, factor: float = 0.82) -> None:
        for nid in self.g.nodes:
            self.g.nodes[nid]["heat"] = float(self.g.nodes[nid].get("heat", 0)) * factor
        for a, b in self.g.edges:
            self.g.edges[a, b]["heat"] = float(self.g.edges[a, b].get("heat", 0)) * factor

    def reset_heat(self) -> None:
        for nid in self.g.nodes:
            self.g.nodes[nid]["heat"] = 0.0
            self.g.nodes[nid]["last_incident"] = None
        for a, b in self.g.edges:
            self.g.edges[a, b]["heat"] = 0.0

    def serialize(self, hot_path: list[str] | None = None) -> dict[str, Any]:
        hot = set(hot_path or [])
        nodes = []
        for nid, meta in self.g.nodes(data=True):
            info = NODE_META.get(nid, {})
            nodes.append(
                {
                    "id": nid,
                    "label": info.get("label", nid),
                    "kind": info.get("kind", "service"),
                    "x": info.get("x", 0),
                    "y": info.get("y", 0),
                    "heat": round(float(meta.get("heat", 0)), 3),
                    "hot": nid in hot,
                    "last_incident": meta.get("last_incident"),
                }
            )
        edges = []
        for a, b, meta in self.g.edges(data=True):
            edges.append(
                {
                    "id": f"{a}->{b}",
                    "source": a,
                    "target": b,
                    "heat": round(float(meta.get("heat", 0)), 3),
                    "count": int(meta.get("count", 0)),
                    "hot": a in hot and b in hot,
                }
            )
        return {"nodes": nodes, "edges": edges, "hot": list(hot)}
