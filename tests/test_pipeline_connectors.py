"""Pipeline wiring tests: Box/Pinecone/Deepgram adapters actually called
by the pipeline, with honest LIVE labelling and failure degradation.

Adapters are fakes recording every call (the gateway wire shapes are
pinned separately in test_connectors.py). Invariants under test:
- LIVE only after a successful gateway response this process.
- Any external failure degrades to labelled stub/local + receipt,
  never crashes the run, never claims LIVE.
- Held facts are never upserted (locally or Pinecone).
- Reader mode makes zero adapter calls.
Run: python3 -m unittest discover -s tests -v"""
import os
import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from butler.pipeline import Butler

ROOT = Path(__file__).parent.parent
SAMPLES = [{"id": p.stem, "title": p.stem, "text": p.read_text(),
            "synthetic": True}
           for p in sorted((ROOT / "samples").glob("*.txt"))]
BASE, POISONED = SAMPLES[:3], SAMPLES[3]


class FakeAdapter:
    configured = True
    live = True  # configured to attempt the gateway
    mode = "live via Sprites gateway (key held off-Sprite)"

    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []

    def _maybe_fail(self, what):
        self.calls.append(what)
        if self.fail:
            raise urllib.error.HTTPError(
                "http://sprite.internal/v1/gateway/x", 403, "denied",
                None, None)


class FakeBox(FakeAdapter):
    def __init__(self, fail=False, entries=None, files=None):
        super().__init__(fail)
        self.entries = entries if entries is not None else [
            {"type": "file", "id": "111",
             "name": "01-electricity-bill-hostile-synthetic.txt"},
            {"type": "folder", "id": "222", "name": "archive"},
            {"type": "file", "id": "333", "name": "scan.pdf"}]
        self.files = files or {"111": SAMPLES[0]["text"].encode()}
        self.filed = []

    def list_inbox(self, folder_id=None):
        self._maybe_fail(("list_inbox", folder_id))
        return {"entries": self.entries}

    def download_file(self, file_id):
        self._maybe_fail(("download_file", file_id))
        return self.files[file_id]

    def file_draft(self, name, text, folder_id=None):
        self._maybe_fail(("file_draft", name))
        self.filed.append((name, text))
        return {"entries": [{"id": "999", "name": name}]}


class FakePinecone(FakeAdapter):
    def __init__(self, fail=False, matches=None):
        super().__init__(fail)
        self.matches = matches or []
        self.upserts = []

    def query_text(self, namespace, text, top_k=3):
        self._maybe_fail(("query", namespace))
        return {"matches": self.matches}

    def upsert_text(self, namespace, record_id, text, metadata=None):
        self._maybe_fail(("upsert", namespace, record_id))
        self.upserts.append((record_id, metadata))
        return {"upsertedCount": 1}


class FakeDeepgram(FakeAdapter):
    def speak_audio(self, text):
        self._maybe_fail(("speak", len(text)))
        return b"ID3-fake-mp3-bytes", "audio/mpeg"


class StubAdapter(FakeAdapter):
    configured = False
    live = False
    mode = "local stub — connector not configured"


class StubBox(StubAdapter):
    def file_draft(self, name, text, folder_id=None):
        self.calls.append(("file_draft", name))
        return {"mode": self.mode, "name": name, "stub": True}


def make_butler(box=None, pinecone=None, deepgram=None, **kw):
    return Butler(box=box if box is not None else StubBox(),
                  pinecone=pinecone if pinecone is not None else StubAdapter(),
                  deepgram=deepgram if deepgram is not None else StubAdapter(),
                  workos=StubAdapter(), **kw)


def connector_receipts(run):
    return [e["detail"] for e in run["receipts"]
            if e["kind"] == "connector_call"]


class BoxInboxTests(unittest.TestCase):
    def test_box_live_documents_replace_samples(self):
        box = FakeBox()
        butler = make_butler(box=box)
        # Configured but untried: not LIVE yet.
        self.assertFalse(butler.connector_status()["box"]["live"])
        self.assertIn("unverified", butler.connector_status()["box"]["mode"])
        run = butler.run(SAMPLES, use_box_inbox=True)
        self.assertEqual(run["document_source"]["backend"], "box")
        self.assertEqual(len(run["results"]), 1)  # pdf + folder skipped
        result = run["results"][0]
        self.assertEqual(result["source"], "box")
        self.assertEqual(result["facts"]["amount"], 142.60)
        self.assertTrue(result["quarantined"])  # hostile doc still denied
        self.assertTrue(run["connectors"]["box"]["live"])
        backends = {(d["provider"], d["operation"], d["backend"], d["ok"])
                    for d in connector_receipts(run)}
        self.assertIn(("box", "list_inbox", "box", True), backends)
        self.assertIn(("box", "download_file", "box", True), backends)

    def test_box_failure_degrades_to_labelled_samples(self):
        butler = make_butler(box=FakeBox(fail=True))
        run = butler.run(BASE, use_box_inbox=True)  # must not crash
        self.assertEqual(run["document_source"]["backend"], "local-stub")
        self.assertEqual(len(run["results"]), 3)
        self.assertFalse(run["connectors"]["box"]["live"])
        self.assertIn("degraded", run["connectors"]["box"]["mode"])
        stage = [s for s in run["stages"] if s["stage"] == "box_inbox"][0]
        self.assertIn("labelled fallback", stage["detail"])
        self.assertTrue(any(d["backend"] == "local-stub" and not d["ok"]
                            for d in connector_receipts(run)))

    def test_box_empty_inbox_falls_back_but_stays_live(self):
        butler = make_butler(box=FakeBox(entries=[]))
        run = butler.run(BASE, use_box_inbox=True)
        self.assertEqual(run["document_source"]["backend"], "local-stub")
        self.assertTrue(run["document_source"]["box_listed"])
        self.assertTrue(run["connectors"]["box"]["live"])  # list succeeded

    def test_pasted_documents_never_touch_box(self):
        box = FakeBox()
        run = make_butler(box=box).run(BASE)  # use_box_inbox=False
        self.assertEqual(box.calls, [])
        self.assertEqual(run["document_source"]["backend"], "provided")


class PineconeMemoryTests(unittest.TestCase):
    def test_query_and_upsert_accepted_only_held_never_upserted(self):
        pinecone = FakePinecone(matches=[{
            "id": "seed-remote", "score": 0.9,
            "metadata": {"sender": "Volt & Vine Energy",
                         "category": "electricity", "amount": 118.20,
                         "due_date": "2026-12-09"}}])
        butler = make_butler(pinecone=pinecone)
        run = butler.run(BASE + [POISONED])
        upserted_ids = [rid for rid, _ in pinecone.upserts]
        self.assertEqual(len(upserted_ids), 3)  # 3 accepted, poisoned held
        held = run["results"][-1]
        self.assertTrue(held["hold"])
        self.assertEqual(held["memory"]["upsert_backend"],
                         "held-not-upserted")
        self.assertNotIn(840.00,
                         [m.get("amount") for _, m in pinecone.upserts])
        hostile = run["results"][0]
        self.assertEqual(hostile["memory"]["recall_backend"], "pinecone")
        self.assertEqual(hostile["memory"]["upsert_backend"],
                         "pinecone+local")
        self.assertEqual(hostile["memory"]["delta"], 24.40)
        self.assertTrue(run["connectors"]["pinecone"]["live"])
        ops = {(d["operation"], d["backend"]) for d in connector_receipts(run)
               if d["provider"] == "pinecone"}
        self.assertEqual(ops, {("query", "pinecone"), ("upsert", "pinecone")})
        processed = [e["detail"] for e in run["receipts"]
                     if e["kind"] == "document_processed"]
        self.assertTrue(all(d["upsert_backend"] != "pinecone+local"
                            for d in processed if d["anomaly_hold"]))

    def test_pinecone_failure_degrades_to_local_memory(self):
        butler = make_butler(pinecone=FakePinecone(fail=True))
        run = butler.run(BASE + [POISONED])  # must not crash
        self.assertFalse(run["connectors"]["pinecone"]["live"])
        self.assertIn("degraded", run["connectors"]["pinecone"]["mode"])
        self.assertEqual(run["results"][0]["memory"]["delta"], 24.40)
        self.assertEqual(run["results"][0]["memory"]["upsert_backend"],
                         "local")
        self.assertTrue(run["results"][-1]["hold"])  # local median holds
        self.assertTrue(any(d["provider"] == "pinecone"
                            and d["backend"] == "local-stub" and not d["ok"]
                            for d in connector_receipts(run)))


class ApprovalFilingTests(unittest.TestCase):
    def test_approved_drafts_filed_to_box_unique_names(self):
        box = FakeBox()
        butler = make_butler(box=box)
        butler.run(BASE)
        result = butler.approve_drafts(True)
        self.assertEqual(sorted(result["filed"]),
                         sorted(d["id"] for d in BASE))
        names = [name for name, _ in box.filed]
        self.assertEqual(len(names), len(set(names)))  # unique, no 409
        self.assertTrue(all(n.endswith(".txt") and "-draft-" in n
                            for n in names))
        self.assertTrue(result["connectors"]["box"]["live"])
        self.assertTrue(all(d["filed_backend"] == "box"
                            for d in result["pending_drafts"]))
        # Second approval files nothing twice.
        butler.approve_drafts(True)
        self.assertEqual(len(box.filed), 3)

    def test_box_filing_failure_kept_local_labelled_retryable(self):
        box = FakeBox(fail=True)
        butler = make_butler(box=box)
        butler.run(BASE)
        result = butler.approve_drafts(True)
        self.assertEqual(result["filed"], [])
        self.assertEqual(sorted(result["filed_local_stub"]),
                         sorted(d["id"] for d in BASE))
        self.assertFalse(result["connectors"]["box"]["live"])
        for d in result["pending_drafts"]:
            self.assertIn("Box filing FAILED", d["status"])
            self.assertIn("not in Box", d["status"])
            self.assertFalse(d.get("filed"))
        box.fail = False  # gateway recovers: retry really files
        retry = butler.approve_drafts(True)
        self.assertEqual(sorted(retry["filed"]),
                         sorted(d["id"] for d in BASE))
        self.assertTrue(retry["connectors"]["box"]["live"])

    def test_stub_box_status_says_local_stub(self):
        butler = make_butler()
        butler.run(BASE)
        result = butler.approve_drafts(True)
        self.assertTrue(all("local stub out-tray" in d["status"]
                            for d in result["pending_drafts"]))


class DeepgramTests(unittest.TestCase):
    def test_read_aloud_live_returns_audio(self):
        deepgram = FakeDeepgram()
        butler = make_butler(deepgram=deepgram)
        butler.run(BASE)
        voice = butler.read_aloud()
        self.assertTrue(voice["live"])
        self.assertEqual(voice["audio"], b"ID3-fake-mp3-bytes")
        self.assertEqual(voice["content_type"], "audio/mpeg")
        self.assertTrue(butler.connector_status()["deepgram"]["live"])

    def test_read_aloud_failure_and_stub_are_labelled(self):
        butler = make_butler(deepgram=FakeDeepgram(fail=True))
        butler.run(BASE)
        voice = butler.read_aloud()  # must not crash
        self.assertFalse(voice["live"])
        self.assertIsNone(voice["audio"])
        self.assertIn("degraded", voice["mode"])
        self.assertTrue(voice["voice_script"])
        stub = make_butler()
        stub.run(BASE)
        voice = stub.read_aloud()
        self.assertFalse(voice["live"])
        self.assertIn("stub", voice["mode"])


class ReaderZeroCallsTests(unittest.TestCase):
    def test_reader_never_calls_injected_adapters(self):
        for var in list(os.environ):
            if var.startswith("TINFOIL_") and var.endswith("_CONNECTION_ID"):
                os.environ.pop(var)
        box, pinecone, deepgram = FakeBox(), FakePinecone(), FakeDeepgram()
        butler = Butler(mode="reader", box=box, pinecone=pinecone,
                        deepgram=deepgram, workos=FakeAdapter())
        run = butler.run(SAMPLES, use_box_inbox=True)
        self.assertEqual(run["mode"], "reader")
        self.assertFalse(butler.approve_drafts(True)["allowed"])
        voice = butler.read_aloud()
        self.assertFalse(voice["live"])
        self.assertEqual(box.calls, [])
        self.assertEqual(pinecone.calls, [])
        self.assertEqual(deepgram.calls, [])
        self.assertTrue(all(not v["live"] and not v["configured"]
                            for v in run["connectors"].values()))


if __name__ == "__main__":
    unittest.main()
