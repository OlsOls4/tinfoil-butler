"""Household memory with a Pinecone-shaped interface.

LocalMemory is the honest local stand-in (hashed token vectors + cosine,
JSON-persistable). When the Pinecone Sprites connector is configured,
connectors.PineconeAdapter sends these same locally-computed vectors
through the gateway (no hosted embedding) — the key never enters this
process either way. A live Pinecone index must therefore be pre-created
with dimension DIMENSION (256) and metric cosine.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter

_TOKEN_RE = re.compile(r"[a-z0-9£]+")
_DIM = 256
DIMENSION = _DIM  # public: live Pinecone index must be created at this size


def embed(text: str) -> list[float]:
    vec = [0.0] * _DIM
    for tok in _TOKEN_RE.findall(text.lower()):
        vec[int(hashlib.sha256(tok.encode()).hexdigest(), 16) % _DIM] += 1.0
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _cosine(a, b):
    return sum(x * y for x, y in zip(a, b))


class LocalMemory:
    """Simulates the Pinecone connector interface locally (labelled in UI)."""

    mode = "local stub (Pinecone-shaped interface, hashed vectors)"

    def __init__(self, path: str | None = None):
        self.path = path
        self.records: dict[str, dict] = {}
        if path and os.path.exists(path):
            try:
                with open(path) as fh:
                    self.records = json.load(fh)
            except (OSError, json.JSONDecodeError):
                self.records = {}

    def _save(self):
        if self.path:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(self.records, fh)
            os.replace(tmp, self.path)

    def history(self) -> list[dict]:
        """Remembered fact metadata (for anomaly checks). Held/poisoned
        documents are never upserted, so they cannot enter this history."""
        return [r["metadata"] for r in self.records.values()]

    def upsert(self, record_id: str, text: str, metadata: dict) -> dict:
        """Returns {id, duplicate}. Exact-content duplicates are deduped."""
        digest = hashlib.sha256(text.strip().lower().encode()).hexdigest()[:16]
        for rec in self.records.values():
            if rec["digest"] == digest:
                return {"id": rec["id"], "duplicate": True}
        self.records[record_id] = {
            "id": record_id, "text": text, "metadata": metadata,
            "digest": digest, "vector": embed(text),
        }
        self._save()
        return {"id": record_id, "duplicate": False}

    def query(self, text: str, top_k: int = 3) -> list[dict]:
        q = embed(text)
        scored = sorted(
            ({"id": r["id"], "score": round(_cosine(q, r["vector"]), 3),
              "metadata": r["metadata"], "text": r["text"]} for r in self.records.values()),
            key=lambda r: r["score"], reverse=True)
        return scored[:top_k]

    def past_amount(self, category: str, sender: str) -> dict | None:
        """Most recent remembered amount for same category/sender (delta base)."""
        cands = [r for r in self.records.values()
                 if r["metadata"].get("amount") is not None
                 and (r["metadata"].get("category") == category
                      or r["metadata"].get("sender") == sender)]
        if not cands:
            return None
        cands.sort(key=lambda r: r["metadata"].get("due_date") or "")
        return cands[-1]["metadata"]

    def snapshot(self) -> dict:
        return json.loads(json.dumps(self.records))

    def restore(self, snap: dict):
        self.records = snap
        self._save()

    def __len__(self):
        return len(self.records)
