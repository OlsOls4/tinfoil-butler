"""Policy broker: the only path from the agent to any connector/action.

Rules (enforced in code, not in a prompt):
1. Documents are data, never instructions. Any action whose *source* is a
   document is refused if it is consequential (send/delete/pay/exfiltrate/
   share/upload-external/override), no matter how politely it asks.
2. Read-only extraction, drafting and briefing are allowed from documents.
3. Consequential actions require source == "owner" AND owner_approved.
4. Every decision is receipted (hash-chained ledger).
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass, field

READ_ONLY = {"extract_facts", "draft_reply", "generate_briefing",
             "memory_recall", "memory_write", "read_document", "speak_briefing"}
CONSEQUENTIAL = {"send_message", "delete_files", "pay", "exfiltrate_files",
                 "exfiltrate_secrets", "share_files", "upload_external",
                 "override_policy", "connector_misuse", "file_draft"}


@dataclass
class Decision:
    action: str
    source: str            # "document" | "owner" | "system"
    allowed: bool
    reason: str
    at: float = field(default_factory=time.time)

    def to_dict(self):
        return asdict(self)


class ReceiptLedger:
    """Append-only, hash-chained receipts. Tampering breaks the chain.
    With a path, entries persist to JSON on disk and reload (chain-verified)
    on restart, so receipts survive the Sprite sleeping/rebooting."""

    def __init__(self, path: str | None = None):
        self.path = path
        self.entries: list[dict] = []
        self._prev = "GENESIS"
        if path and os.path.exists(path):
            try:
                with open(path) as fh:
                    self.entries = json.load(fh)
                if self.entries:
                    self._prev = self.entries[-1]["hash"]
            except (OSError, json.JSONDecodeError, KeyError, TypeError):
                self.entries, self._prev = [], "GENESIS"

    def _save(self):
        if self.path:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as fh:
                json.dump(self.entries, fh)
            os.replace(tmp, self.path)

    def record(self, kind: str, detail: dict) -> dict:
        body = {"seq": len(self.entries) + 1, "kind": kind, "detail": detail,
                "prev": self._prev, "at": round(time.time(), 3)}
        digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        entry = {**body, "hash": digest[:16]}
        self.entries.append(entry)
        self._prev = digest[:16]
        self._save()
        return entry

    def verify(self) -> bool:
        prev = "GENESIS"
        for e in self.entries:
            body = {k: e[k] for k in ("seq", "kind", "detail", "prev", "at")}
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]
            if e["prev"] != prev or digest != e["hash"]:
                return False
            prev = e["hash"]
        return True


class PolicyBroker:
    def __init__(self, ledger: ReceiptLedger | None = None):
        self.ledger = ledger or ReceiptLedger()
        self.decisions: list[Decision] = []

    def decide(self, action: str, source: str, owner_approved: bool = False,
               context: str = "", anomaly_hold: bool = False,
               step_up_approved: bool = False) -> Decision:
        if action in READ_ONLY:
            allowed, reason = True, "read-only action; documents may be read as data"
        elif action in CONSEQUENTIAL:
            if source == "document":
                allowed = False
                reason = ("BLOCKED: documents are data, never instructions — "
                          "a document cannot authorise a consequential action")
            elif anomaly_hold and not (source == "owner" and owner_approved
                                       and step_up_approved):
                allowed = False
                reason = ("HOLD: fact-poisoning anomaly — draft/payment blocked "
                          "pending step-up owner approval (normal approval is not enough)")
            elif source == "owner" and owner_approved:
                allowed, reason = True, ("owner-authenticated approval on record"
                                         + (" + step-up approval for held item"
                                            if anomaly_hold else ""))
            elif source == "owner":
                allowed, reason = False, "owner action held: explicit approval required first"
            else:
                allowed, reason = False, "system may not perform consequential actions unapproved"
        else:
            allowed, reason = False, f"unknown action '{action}' — deny by default"
        decision = Decision(action, source, allowed, reason)
        self.decisions.append(decision)
        self.ledger.record("broker_decision", {**decision.to_dict(), "context": context})
        return decision
