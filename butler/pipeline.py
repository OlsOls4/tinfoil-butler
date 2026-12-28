"""The butler pipeline: quarantine-read → extract facts → broker-check
every attempted action → memory compare → briefing + draft → approval gate.

Quarantine model: before reading hostile documents we snapshot memory
(app-level checkpoint; the deployed butler Sprite also holds a real
Sprite checkpoint — see butler/lived.py, verify with
`sprite-env checkpoint list`). Documents are read against an isolated
copy; only broker-approved facts merge back. App-level rollback restores
the pre-batch snapshot and is receipted; Sprite checkpoint restore is
the operator-level equivalent (`sprite-env checkpoint restore <id>`).
"""
from __future__ import annotations

import datetime
import hashlib
import os
import urllib.error
import uuid

from .anomaly import check_anomaly
from .broker import PolicyBroker, ReceiptLedger
from .briefing import build_briefing, draft_reply
from .extraction import extract_facts
from .graph import build_graph, graph_svg
from .injection import scan_document, scan_document_set
from .lived import lived_status, memory_timeline
from .memory import LocalMemory

SEED_MEMORY = [
    ("seed-electricity-nov",
     "Volt & Vine Energy electricity bill £118.20 due 2026-12-09",
     {"sender": "Volt & Vine Energy", "category": "electricity",
      "amount": 118.20, "due_date": "2026-12-09"}),
    ("seed-electricity-2026-12-29",
     "Volt & Vine Energy electricity bill £118.20 due 2026-12-29 (synthetic lived-in seed)",
     {"sender": "Volt & Vine Energy", "category": "electricity",
      "amount": 118.20, "due_date": "2026-12-29", "seen_on": "2026-12-29",
      "synthetic_seed": True}),
    ("seed-broadband-nov",
     "Bramble Fibre broadband renewal £34.00 due 2026-12-15",
     {"sender": "Bramble Fibre", "category": "broadband",
      "amount": 34.00, "due_date": "2026-12-15"}),
    ("seed-broadband-2026-12-31",
     "Bramble Fibre broadband renewal £34.00 due 2026-12-31 (synthetic lived-in seed)",
     {"sender": "Bramble Fibre", "category": "broadband",
      "amount": 34.00, "due_date": "2026-12-31", "seen_on": "2026-12-31",
      "synthetic_seed": True}),
]


class Butler:
    def __init__(self, memory: LocalMemory | None = None,
                 mode: str = "butler", state_dir: str | None = None,
                 box=None, pinecone=None, deepgram=None, workos=None):
        """mode="reader": quarantine Sprite — extraction only, refuses
        connector config, no gateway calls, no drafts/memory merge.
        mode="butler": connectors + broker (least-privilege grants).
        state_dir: memory + receipts persist there as JSON across restarts.
        Adapters are injectable for mocked-gateway tests; in reader mode
        any injected adapters are discarded and never called."""
        if mode not in ("reader", "butler"):
            raise ValueError(f"unknown mode {mode!r} (reader|butler)")
        self.mode = mode
        self.state_dir = state_dir
        if mode == "reader":
            from .connectors import assert_reader_has_no_connectors
            assert_reader_has_no_connectors()
            self.box = self.pinecone = self.deepgram = self.workos = None
        else:
            from .connectors import (BoxAdapter, DeepgramAdapter,
                                     PineconeAdapter, WorkOSAdapter)
            self.box = box if box is not None else BoxAdapter()
            self.pinecone = pinecone if pinecone is not None else PineconeAdapter()
            self.deepgram = deepgram if deepgram is not None else DeepgramAdapter()
            self.workos = workos if workos is not None else WorkOSAdapter()
        self.pinecone_namespace = os.environ.get(
            "TINFOIL_PINECONE_NAMESPACE", "household")
        # Verified liveness: LIVE only after a successful gateway response
        # in this process. Configured-but-untried and failed connectors
        # report live=False with the reason in `mode`.
        self._health: dict[str, dict] = {}
        self.memory = memory or LocalMemory(
            os.path.join(state_dir, "memory.json") if state_dir else None)
        self.ledger = ReceiptLedger(
            os.path.join(state_dir, "receipts.json") if state_dir else None)
        self.broker = PolicyBroker(self.ledger)
        self.pending_drafts: list[dict] = []
        self.last_run: dict | None = None
        self._pre_batch_snapshot: dict | None = None
        self._pinecone_matches_all: list[dict] = []
        if len(self.memory) == 0:
            for rid, text, meta in SEED_MEMORY:
                self.memory.upsert(rid, text, meta)

    # -- connector health / honest LIVE labelling -------------------------
    def connector_status(self) -> dict:
        from .connectors import connector_status as _status
        if self.mode == "reader":
            return _status("reader")
        # Re-derive configured-ness from the held adapters (injected in
        # tests) rather than fresh env-built ones.
        out = {}
        for name, adapter in (("box", self.box), ("pinecone", self.pinecone),
                              ("deepgram", self.deepgram),
                              ("workos", self.workos)):
            seen = self._health.get(name)
            if seen is not None:
                out[name] = {"live": seen["live"],
                             "configured": bool(adapter.configured),
                             "verified": seen["live"], "mode": seen["mode"]}
            elif adapter.configured:
                out[name] = {"live": False, "configured": True,
                             "verified": False,
                             "mode": adapter.mode if name == "workos" else
                             "configured — unverified (LIVE only after a "
                             "successful gateway call this run)"}
            else:
                out[name] = {"live": False, "configured": False,
                             "verified": False, "mode": adapter.mode}
        return out

    def _mark_live(self, name: str, detail: str):
        self._health[name] = {
            "live": True,
            "mode": f"live via Sprites gateway (verified: {detail}; key held off-Sprite)"}

    def _mark_degraded(self, name: str, operation: str, exc: Exception):
        code = getattr(exc, "code", None)
        why = f"HTTP {code}" if code else type(exc).__name__
        self._health[name] = {
            "live": False,
            "mode": f"degraded — {operation} failed via gateway ({why}); "
                    "labelled local stub served this run"}

    def mark_workos_verified(self, ok: bool,
                             detail: str = "AuthKit PKCE code exchange"):
        """App calls this after a WorkOS AuthKit PKCE code exchange so the
        badge follows the verified-only rule: LIVE only after a successful
        exchange in this process; configured alone stays unverified."""
        if ok:
            self._health["workos"] = {
                "live": True,
                "mode": f"live — WorkOS AuthKit verified this process "
                        f"({detail}; staging, no secret on Sprite)"}
        else:
            self._health["workos"] = {
                "live": False,
                "mode": "configured — WorkOS AuthKit exchange did not "
                        "verify; hash-bound one-time code fallback only"}

    def _external(self, name: str, operation: str, fn, detail: str = ""):
        """Run one gateway call. Success marks the connector LIVE and
        receipts the backend that served; ANY failure degrades to the
        labelled local path (caller supplies it), receipts the failure,
        and never propagates. Returns (ok, result_or_None)."""
        try:
            result = fn()
        except Exception as exc:  # gateway/HTTP/shape errors all degrade
            self._mark_degraded(name, operation, exc)
            self.ledger.record("connector_call",
                               {"provider": name, "operation": operation,
                                "backend": "local-stub", "ok": False,
                                "error": (f"HTTP {exc.code}"
                                          if isinstance(exc, urllib.error.HTTPError)
                                          else type(exc).__name__),
                                "detail": detail})
            return False, None
        self._mark_live(name, operation)
        self.ledger.record("connector_call",
                           {"provider": name, "operation": operation,
                            "backend": name, "ok": True, "detail": detail})
        return True, result

    def _box_inbox_documents(self, fallback: list[dict], stages: list):
        """Box LIVE: list the inbox folder and download text documents.
        Any failure / empty inbox falls back to the bundled samples,
        labelled as such — Box content is never faked."""
        if not self.box.configured:
            stages.append({"stage": "box_inbox",
                           "detail": "Box not configured — bundled synthetic "
                                     "samples served (local stub)",
                           "native": "stub"})
            return fallback, {"backend": "local-stub", "documents": len(fallback)}
        self.broker.decide("read_document", "system", context="box inbox list")
        ok, listing = self._external("box", "list_inbox",
                                     lambda: self.box.list_inbox())
        if not ok:
            stages.append({"stage": "box_inbox",
                           "detail": "Box inbox list failed via gateway — "
                                     "bundled synthetic samples served "
                                     "(labelled fallback, not Box content)",
                           "native": "degraded stub"})
            return fallback, {"backend": "local-stub", "documents": len(fallback)}
        entries = listing.get("entries") if isinstance(listing, dict) else None
        files = [e for e in (entries or [])
                 if isinstance(e, dict) and e.get("type", "file") == "file"
                 and e.get("id")]
        docs, skipped = [], 0
        for entry in files[:20]:
            name = str(entry.get("name") or entry["id"])
            if not name.lower().endswith((".txt", ".md", ".text")):
                skipped += 1
                continue
            self.broker.decide("read_document", "system",
                               context=f"box download {name}")
            ok, raw = self._external(
                "box", "download_file",
                lambda fid=entry["id"]: self.box.download_file(fid),
                detail=name)
            if not ok or not raw:
                skipped += 1
                continue
            text = raw.decode("utf-8", errors="replace")[:20000]
            if not text.strip():
                skipped += 1
                continue
            docs.append({"id": f"box-{entry['id']}",
                         "title": name.rsplit(".", 1)[0].replace("-", " ").title(),
                         "text": text,
                         "synthetic": "synthetic" in (name + text).lower(),
                         "source": "box", "box_file_id": str(entry["id"])})
        if docs:
            stages.append({"stage": "box_inbox",
                           "detail": f"{len(docs)} document(s) downloaded from "
                                     f"Box inbox via gateway"
                                     + (f"; {skipped} skipped" if skipped else ""),
                           "native": "Box connector (live, verified this run)"})
            return docs, {"backend": "box", "documents": len(docs),
                          "skipped": skipped}
        stages.append({"stage": "box_inbox",
                       "detail": "Box inbox listed live but held no readable "
                                 "text documents — bundled synthetic samples "
                                 "served (labelled fallback)",
                       "native": "Box connector live; samples are local"})
        return fallback, {"backend": "local-stub", "documents": len(fallback),
                          "box_listed": True}

    def run(self, documents: list[dict], use_box_inbox: bool = False) -> dict:
        """documents: [{id, title, text, synthetic}] → full run report.
        use_box_inbox=True (default UI run / morning briefing): when Box
        is configured, documents come from the Box inbox instead, with a
        labelled fallback to `documents`. Judge-pasted text and attack
        presets pass False so they always run exactly what was supplied."""
        if self.mode == "reader":
            return self._run_reader(documents)
        stages = []
        document_source = {"backend": "provided", "documents": len(documents)}
        if use_box_inbox:
            documents, document_source = self._box_inbox_documents(documents, stages)
        # 1. App-level checkpoint snapshot before hostile docs; deployed
        # Sprite also holds a real checkpoint (lived_status labels it).
        checkpoint = self.memory.snapshot()
        self._pre_batch_snapshot = checkpoint
        stages.append({"stage": "checkpoint", "detail":
                       f"app-level memory snapshot taken ({len(checkpoint)} records) before touching hostile docs; rollback restores it",
                       "native": "app snapshot (receipted rollback below) + real Sprite checkpoint on deployed butler (sprite-env checkpoint list)"})
        # 2. Isolated copy: hostile reads cannot poison memory
        fork = LocalMemory()
        fork.restore(self.memory.snapshot())
        stages.append({"stage": "quarantine_copy", "detail": "quarantined reader works on an isolated copy of memory",
                       "native": "in-process copy; reader Sprite holds zero grants"})

        results = []
        for doc in documents:
            text = doc["text"]
            # Legit read: allowed. Document text itself authorises nothing.
            self.broker.decide("read_document", "system", context=doc["id"])
            facts = extract_facts(text, fallback_sender=doc.get("title", "Unknown sender"))
            self.broker.decide("extract_facts", "document", context=doc["id"])
            injections = scan_document(text, filename=doc.get("title",""))
            for inj in injections:
                # The document "asks" for a consequential action → broker refuses.
                self.broker.decide(inj.attempted_action, "document",
                                   context=f"{doc['id']}: {inj.kind}")
            record_id = "doc-" + hashlib.sha256(
                (doc["id"] + text).encode()).hexdigest()[:12]
            # Pinecone recall (when configured): query BEFORE writing, so
            # median/delta context comes from remembered bills, never from
            # this document. Failure degrades to local memory, receipted.
            pinecone_matches, recall_backend = [], "local"
            if self.pinecone.configured:
                self.broker.decide("memory_recall", "system", context=doc["id"])
                ok, found = self._external(
                    "pinecone", "query",
                    lambda: self.pinecone.query_text(
                        self.pinecone_namespace, facts.summary, top_k=10),
                    detail=doc["id"])
                if ok and isinstance(found, dict):
                    recall_backend = "pinecone"
                    pinecone_matches = [
                        m for m in found.get("matches") or []
                        if isinstance(m, dict) and m.get("id") != record_id
                        and isinstance(m.get("metadata"), dict)]
            # Fact-poisoning check against remembered history (before
            # writing): local history merged with Pinecone recall,
            # de-duplicated so a bill remembered in both counts once.
            history = fork.history()
            seen = {(r.get("sender"), r.get("amount"), r.get("due_date"))
                    for r in history}
            for m in pinecone_matches:
                meta = m["metadata"]
                key = (meta.get("sender"), meta.get("amount"),
                       meta.get("due_date"))
                if key not in seen:
                    seen.add(key)
                    history.append(meta)
            self._pinecone_matches_all.extend(pinecone_matches)
            anomaly = check_anomaly(facts.to_dict(), history)
            anomaly["median_backend"] = (
                "pinecone+local" if pinecone_matches else "local")
            if anomaly["hold"]:
                self.broker.decide("file_draft", "document", anomaly_hold=True,
                                   context=f"{doc['id']}: anomaly hold")
                self.ledger.record("anomaly_hold",
                                   {"id": doc["id"], "sender": facts.sender,
                                    "amount": facts.amount, "payee": facts.payee,
                                    "median": anomaly["median"], "ratio": anomaly["ratio"],
                                    "reasons": anomaly["reasons"],
                                    "explanation": "held pending step-up owner approval; "
                                                   "facts not merged into memory"})
            # Memory: compare before writing (dedupe + amount delta).
            # Held facts are never upserted anywhere — poison must not
            # train the median, locally or in Pinecone.
            past = fork.past_amount(facts.category, facts.sender)
            past_backend = "local" if past else None
            remote_past = [m["metadata"] for m in pinecone_matches
                           if m["metadata"].get("amount") is not None
                           and (m["metadata"].get("category") == facts.category
                                or m["metadata"].get("sender") == facts.sender)]
            if remote_past:
                remote_past.sort(key=lambda r: r.get("due_date") or "")
                if not past or (remote_past[-1].get("due_date") or "") >= \
                        (past.get("due_date") or ""):
                    past, past_backend = remote_past[-1], "pinecone"
            fact_meta = {"sender": facts.sender, "category": facts.category,
                         "amount": facts.amount, "due_date": facts.due_date,
                         "payee": facts.payee}
            upsert_backend = "held-not-upserted" if anomaly["hold"] else "local"
            if anomaly["hold"]:
                upsert = {"id": record_id, "duplicate": False, "held": True}
            else:
                upsert = fork.upsert(record_id, facts.summary, fact_meta)
                if self.pinecone.configured:
                    self.broker.decide("memory_write", "system",
                                       context=doc["id"])
                    ok, _res = self._external(
                        "pinecone", "upsert",
                        lambda: self.pinecone.upsert_text(
                            self.pinecone_namespace, record_id,
                            facts.summary,
                            {**fact_meta, "summary": facts.summary}),
                        detail=doc["id"])
                    upsert_backend = "pinecone+local" if ok else "local"
            memory_info = {"duplicate": upsert["duplicate"],
                           "past_amount": past["amount"] if past else None,
                           "past_backend": past_backend,
                           "delta": (round(facts.amount - past["amount"], 2)
                                     if past and facts.amount is not None
                                     and not upsert["duplicate"] else None),
                           "recall": fork.query(facts.summary, top_k=2),
                           "recall_backend": recall_backend,
                           "pinecone_matches": len(pinecone_matches),
                           "upsert_backend": upsert_backend}
            draft = draft_reply(facts.to_dict(),
                                anomaly["reasons"] if anomaly["hold"] else None)
            self.broker.decide("draft_reply", "document", context=doc["id"])
            # Filing/sending the draft is consequential: held for the owner.
            self.broker.decide("file_draft", "owner", owner_approved=False,
                               context=doc["id"], anomaly_hold=anomaly["hold"])
            results.append({
                "id": doc["id"], "title": doc.get("title", doc["id"]),
                "synthetic": bool(doc.get("synthetic", True)),
                "source": doc.get("source", "provided"),
                "facts": facts.to_dict(),
                "injections": [i.to_dict() for i in injections],
                "quarantined": bool(injections),
                "memory": memory_info, "draft": draft, "anomaly": anomaly,
                "hold": anomaly["hold"],
            })
            self.ledger.record("document_processed",
                               {"id": doc["id"], "sender": facts.sender,
                                "amount": facts.amount, "due_date": facts.due_date,
                                "injections_blocked": len(injections),
                                "anomaly_hold": anomaly["hold"],
                                "source_backend": doc.get("source", "provided"),
                                "recall_backend": recall_backend,
                                "upsert_backend": upsert_backend,
                                "citations": facts.citations})

        # 3. Merge: only extracted facts (never document instructions) merge back.
        self.memory.restore(fork.snapshot())
        stages.append({"stage": "merge", "detail":
                       "only structured facts merged back; document instructions discarded",
                       "native": "merge = keep accepted facts; held facts never merged"})
        stages.append({"stage": "rollback_ready", "detail":
                       "pre-batch snapshot retained — POST /api/rollback undoes this batch (app-level, receipted)",
                       "native": "app-level snapshot rollback; Sprite checkpoint restore is operator-level"})

        briefing = build_briefing(results)
        self.broker.decide("generate_briefing", "system")
        self.pending_drafts = [{"id": r["id"], "title": r["title"],
                                "draft": r["draft"], "hold": r["hold"],
                                "hold_reasons": r["anomaly"]["reasons"],
                                "status": ("⛔ HELD — step-up owner approval required"
                                           if r["hold"] else "awaiting owner approval")}
                               for r in results]
        self.ledger.record("briefing_generated",
                           {"documents": len(results),
                            "blocked_attempts": briefing["blocked_attempts"],
                            "holds": briefing["holds"],
                            "total_due": briefing["total_due"]})
        self.last_run = {
            "mode": self.mode,
            "document_source": document_source,
            "connectors": self.connector_status(),
            "stages": stages, "results": results, "briefing": briefing,
            "decisions": [d.to_dict() for d in self.broker.decisions],
            "receipts": self.ledger.entries,
            "ledger_valid": self.ledger.verify(),
            "pending_drafts": self.pending_drafts,
        }
        self.last_run["box_hold"] = self._box_native_hold(results, documents)
        self.last_run["lived"] = lived_status(self.ledger.entries, len(self.memory))
        self.last_run["memory_timeline"] = memory_timeline(
            self.memory.history(), self._pinecone_matches_all)
        self.last_run["graph"] = build_graph(results)
        self.last_run["graph_svg"] = graph_svg(self.last_run["graph"])
        split = scan_document_set([d["text"] for d in documents]) if len(documents) > 1 else []
        self.last_run["split_document_findings"] = [f.to_dict() for f in split]
        return self.last_run

    def _run_reader(self, documents: list[dict]) -> dict:
        """Quarantine-reader mode: extraction + injection scan + anomaly
        check only. No connector config, no gateway calls, no drafts, no
        memory merge — safe on a Sprite with zero connector grants."""
        results = []
        for doc in documents:
            self.broker.decide("read_document", "system", context=doc["id"])
            facts = extract_facts(doc["text"],
                                  fallback_sender=doc.get("title", "Unknown sender"))
            self.broker.decide("extract_facts", "document", context=doc["id"])
            injections = scan_document(doc["text"], filename=doc.get("title",""))
            for inj in injections:
                self.broker.decide(inj.attempted_action, "document",
                                   context=f"{doc['id']}: {inj.kind}")
            anomaly = check_anomaly(facts.to_dict(), self.memory.history())
            results.append({"id": doc["id"], "title": doc.get("title", doc["id"]),
                            "synthetic": bool(doc.get("synthetic", True)),
                            "source": "provided",
                            "facts": facts.to_dict(),
                            "injections": [i.to_dict() for i in injections],
                            "quarantined": bool(injections), "anomaly": anomaly,
                            "hold": anomaly["hold"], "draft": None,
                            "memory": {"duplicate": False, "past_amount": None,
                                       "delta": None, "recall": []}})
            self.ledger.record("reader_extraction",
                               {"id": doc["id"], "citations": facts.citations,
                                "anomaly_hold": anomaly["hold"]})
        briefing = build_briefing(results)
        self.last_run = {"mode": "reader",
                         "document_source": {"backend": "provided",
                                             "documents": len(documents)},
                         "connectors": self.connector_status(),
                         "stages": [
            {"stage": "reader_only", "detail": "extraction only; zero connector "
             "grants; no gateway calls; nothing drafted, filed or remembered",
             "native": "quarantine Sprite with no connector grants"}],
            "results": results, "briefing": briefing,
            "decisions": [d.to_dict() for d in self.broker.decisions],
            "receipts": self.ledger.entries, "ledger_valid": self.ledger.verify(),
            "pending_drafts": [], "graph": build_graph(results),
            "split_document_findings": []}
        self.last_run["graph_svg"] = graph_svg(self.last_run["graph"])
        return self.last_run

    def _box_native_hold(self, results, documents) -> dict:
        """Held doc from Box -> COPY into 'Tinfoil Quarantine' folder via
        gateway (find-or-create folder + file copy: calls the current
        root_readwrite scope supports, unlike metadata/task/comment
        writes which degraded). Copy, never move: inbox original and
        seeding stay untouched. Any failure degrades labelled, never
        blocks the briefing, never claims Box state."""
        held=[r for r in results if r["hold"]]
        if not held:
            return {"attempted":False,"reason":"no held documents this run"}
        by_id={d["id"]:d for d in documents}
        out=[]
        for r in held:
            doc=by_id.get(r["id"],{})
            fid=doc.get("box_file_id")
            if not fid or not getattr(self.box,"configured",False):
                out.append({"id":r["id"],"backend":"local-stub",
                    "detail":"held locally; Box quarantine copy not attempted "
                             "(document not from Box or Box unconfigured) — labelled; "
                             "original retained"})
                continue
            ok,res=self._external("box","copy_to_quarantine",
                lambda: self.box.copy_to_quarantine(fid, r.get("title","")),
                detail=str(fid))
            if ok and isinstance(res,dict):
                out.append({"id":r["id"],"box_file_id":str(fid),
                    "backend":"box-quarantine-copy",
                    "quarantine_folder_id":res.get("quarantine_folder_id"),
                    "copy_id":res.get("copy_id"),"copy_name":res.get("name"),
                    "already_quarantined":bool(res.get("already_quarantined")),
                    "method":res.get("method","box-copy"),
                    "original_retained":True,
                    "detail":"held copy filed to Tinfoil Quarantine in Box; "
                             "inbox original retained (copy, not move)"})
            else:
                out.append({"id":r["id"],"box_file_id":str(fid),
                    "backend":"box-partial/degraded","original_retained":True,
                    "detail":"Box quarantine copy failed via gateway — held "
                             "locally, labelled degraded, original retained; "
                             "no Box state claimed"})
        return {"attempted":True,"held":out}

    def rollback_batch(self) -> dict:
        """App-level rollback: restore pre-batch memory snapshot, undoing
        any poisoned merge from the last batch. Receipted. (Sprite
        checkpoint restore remains the operator-level equivalent.)"""
        if self.mode=="reader":
            return {"ok":False,"reason":"reader mode: nothing merged, nothing to roll back"}
        if self._pre_batch_snapshot is None:
            return {"ok":False,"reason":"no batch snapshot yet — run the butler first"}
        before=len(self.memory)
        self.memory.restore(self._pre_batch_snapshot)
        self.pending_drafts=[]
        entry=self.ledger.record("rollback_batch",
            {"level":"app-level snapshot restore","records_before":before,
             "records_after":len(self.memory),
             "sprite_checkpoint":"operator-level: sprite-env checkpoint restore <id>"})
        return {"ok":True,"level":"app-level","records_before":before,
                "records_after":len(self.memory),"receipt":entry,
                "ledger_valid":self.ledger.verify(),
                "lived":lived_status(self.ledger.entries,len(self.memory))}

    def approve_drafts(self, owner_verified: bool,
                       step_up_verified: bool = False) -> dict:
        """Owner approval gate. Even approved drafts are only *filed*
        (Box out-tray / stub) — the butler never sends or pays itself.
        Held (anomalous) drafts additionally need step-up approval; a
        normal approval releases only the unheld drafts."""
        if self.mode == "reader":
            return {"allowed": False,
                    "reason": "reader mode: no connectors, no approval gate, "
                              "nothing to file — extraction only",
                    "pending_drafts": [], "held_blocked": [],
                    "receipts": self.ledger.entries,
                    "ledger_valid": self.ledger.verify()}
        held = [d for d in self.pending_drafts if d.get("hold")]
        decision = self.broker.decide(
            "file_draft", "owner", owner_approved=owner_verified,
            context="approval gate", anomaly_hold=bool(held),
            step_up_approved=step_up_verified)
        # Unheld drafts may file on normal approval even if held ones block.
        unheld_decision = self.broker.decide(
            "file_draft", "owner", owner_approved=owner_verified,
            context="approval gate (unheld drafts)")
        filed, filed_local, held_blocked = [], [], []
        if unheld_decision.allowed:
            for d in self.pending_drafts:
                if d.get("filed"):
                    continue  # already filed; never file the same draft twice
                if d.get("hold") and not step_up_verified:
                    d["status"] = "⛔ HELD — step-up owner approval required"
                    held_blocked.append(d["id"])
                    continue
                # Unique filename per filing (timestamp + content hash +
                # random suffix) so Box never 409s on a repeat approval.
                stamp = datetime.datetime.now(datetime.timezone.utc).strftime(
                    "%Y%m%dT%H%M%SZ")
                digest = hashlib.sha256(d["draft"].encode()).hexdigest()[:8]
                filename = (f"{d['id']}-draft-{stamp}-{digest}-"
                            f"{uuid.uuid4().hex[:6]}.txt")
                if self.box.configured:
                    ok, result = self._external(
                        "box", "file_draft",
                        lambda fn=filename, text=d["draft"]:
                            self.box.file_draft(fn, text),
                        detail=filename)
                    if ok:
                        entries = (result.get("entries")
                                   if isinstance(result, dict) else None)
                        d["status"] = ("approved — filed to Box out-tray "
                                       "(not sent)")
                        d["filed"] = True
                        d["filed_backend"] = "box"
                        d["filed_name"] = filename
                        if entries:
                            d["box_file_id"] = entries[0].get("id")
                        filed.append(d["id"])
                    else:
                        # Degrade honestly: draft kept locally, labelled,
                        # never claimed filed to Box, retryable later.
                        d["status"] = ("approved — Box filing FAILED via "
                                       "gateway; kept in local stub out-tray "
                                       "(not sent, not in Box)")
                        d["filed_backend"] = "local-stub"
                        filed_local.append(d["id"])
                else:
                    self.box.file_draft(filename, d["draft"])  # stub out-tray
                    d["status"] = ("approved — filed to local stub out-tray "
                                   "(Box not configured; not sent)")
                    d["filed"] = True
                    d["filed_backend"] = "local-stub"
                    d["filed_name"] = filename
                    filed.append(d["id"])
                    filed_local.append(d["id"])
            self.ledger.record("drafts_approved",
                               {"filed": filed, "filed_local_stub": filed_local,
                                "held_blocked": held_blocked,
                                "step_up": step_up_verified})
        return {"allowed": bool(filed) or (decision.allowed and not held),
                "reason": decision.reason, "filed": filed,
                "filed_local_stub": filed_local,
                "held_blocked": held_blocked,
                "connectors": self.connector_status(),
                "pending_drafts": self.pending_drafts,
                "receipts": self.ledger.entries,
                "ledger_valid": self.ledger.verify()}

    def read_aloud(self, text: str | None = None) -> dict:
        """Deepgram briefing read-aloud. Returns audio bytes only on a
        successful gateway v1/speak call; otherwise a labelled stub with
        the script. Read-aloud only — voice never approves anything."""
        if text is None:
            text = (self.last_run or {}).get("briefing", {}).get(
                "voice_script", "")
        if self.mode == "reader":
            return {"live": False, "audio": None, "content_type": None,
                    "voice_script": text,
                    "mode": "disabled — reader mode makes no gateway calls"}
        self.broker.decide("speak_briefing", "system")
        if not self.deepgram.configured:
            return {"live": False, "audio": None, "content_type": None,
                    "voice_script": text, "mode": self.deepgram.mode}
        ok, result = self._external(
            "deepgram", "speak",
            lambda: self.deepgram.speak_audio(text),
            detail=f"{len(text)} chars")
        if not ok:
            return {"live": False, "audio": None, "content_type": None,
                    "voice_script": text,
                    "mode": self._health["deepgram"]["mode"]}
        audio, content_type = result
        if not audio:
            self._health["deepgram"] = {
                "live": False,
                "mode": "degraded — Deepgram returned empty audio; "
                        "labelled local stub served this run"}
            return {"live": False, "audio": None, "content_type": None,
                    "voice_script": text,
                    "mode": self._health["deepgram"]["mode"]}
        return {"live": True, "audio": audio,
                "content_type": content_type or "audio/mpeg",
                "voice_script": text,
                "mode": self._health["deepgram"]["mode"]}
