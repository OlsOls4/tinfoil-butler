"""Adapter wire-shape tests with the Sprites gateway HTTP mocked out.

These pin the three live traps: Box upload is multipart to
upload/files/content (attributes before file), Pinecone takes local
256-d vectors only into a pre-created index (no hosted embedding), and
WorkOS authenticate carries client_id + grant_type=authorization_code.
No network, no keys: urlopen is replaced and every request is inspected,
including that no Authorization header is ever sent.
Run: python3 -m unittest discover -s tests -v"""
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent.parent))

from butler import connectors
from butler.connectors import (BoxAdapter, DeepgramAdapter,
                               PineconeAdapter, WorkOSAdapter,
                               connector_status, env_key_proof)
from butler.memory import DIMENSION, embed

ENV_VARS = ("TINFOIL_BOX_CONNECTION_ID", "TINFOIL_BOX_FOLDER_ID",
            "TINFOIL_PINECONE_CONNECTION_ID", "TINFOIL_PINECONE_INDEX_NAME",
            "TINFOIL_PINECONE_INDEX_HOST", "TINFOIL_DEEPGRAM_CONNECTION_ID",
            "TINFOIL_WORKOS_CONNECTION_ID", "TINFOIL_WORKOS_CLIENT_ID",
            "TINFOIL_DEMO_PIN", "SPRITES_GATEWAY_BASE")


class FakeResponse:
    def __init__(self, payload, content_type="application/json"):
        self._raw = (payload if isinstance(payload, bytes)
                     else json.dumps(payload).encode())
        self.headers = mock.Mock()
        self.headers.get_content_type = lambda: content_type

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._raw


class GatewayMock:
    """Records requests; replies with a per-call payload (or a callable)."""

    def __init__(self, payload, content_type="application/json"):
        self.payload = payload
        self.content_type = content_type
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(req)
        payload = self.payload(req) if callable(self.payload) else self.payload
        return FakeResponse(payload, self.content_type)

    @property
    def last(self):
        return self.requests[-1]

    def last_json(self):
        return json.loads(self.last.data)


class AdapterTestCase(unittest.TestCase):
    def setUp(self):
        self._saved = {v: os.environ.pop(v, None) for v in ENV_VARS}

    def tearDown(self):
        for var, value in self._saved.items():
            if value is None:
                os.environ.pop(var, None)
            else:
                os.environ[var] = value

    def assert_no_auth(self, req):
        headers = {k.lower() for k in req.headers}
        self.assertNotIn("authorization", headers)


class BoxAdapterTests(AdapterTestCase):
    def test_live_upload_is_multipart_to_upload_path(self):
        gateway = GatewayMock({"entries": [{"id": "123", "name": "draft.txt"}]})
        box = BoxAdapter(connection_id="conn_box", folder_id="987")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = box.file_draft("reply draft.txt", "Dear supplier,\n£142.60 due.")
        req = gateway.last
        self.assertEqual(req.method, "POST")
        self.assertEqual(
            req.full_url,
            "http://sprite.internal/v1/gateway/box/conn_box/upload/files/content")
        self.assertNotIn("2.0/files/content", req.full_url)
        self.assert_no_auth(req)
        content_type = req.headers["Content-type"]
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        boundary = content_type.split("boundary=", 1)[1]
        body = req.data
        # attributes part comes before the file part (Box/gateway requirement)
        self.assertLess(body.index(b'name="attributes"'), body.index(b'name="file"'))
        attributes = json.loads(body.split(b"\r\n\r\n", 1)[1].split(b"\r\n", 1)[0])
        self.assertEqual(attributes,
                         {"name": "reply draft.txt", "parent": {"id": "987"}})
        self.assertIn(b'filename="reply draft.txt"', body)
        self.assertIn("£142.60 due.".encode("utf-8"), body)
        self.assertTrue(body.endswith(f"--{boundary}--\r\n".encode()))
        self.assertEqual(result["entries"][0]["id"], "123")

    def test_live_upload_defaults_to_root_folder_from_env(self):
        os.environ["TINFOIL_BOX_FOLDER_ID"] = "555"
        gateway = GatewayMock({"entries": []})
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            BoxAdapter(connection_id="conn_box").file_draft("d.txt", "x")
        self.assertIn(b'"parent": {"id": "555"}', gateway.last.data)
        gateway2 = GatewayMock({"entries": []})
        os.environ.pop("TINFOIL_BOX_FOLDER_ID")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway2):
            BoxAdapter(connection_id="conn_box").file_draft("d.txt", "x")
        self.assertIn(b'"parent": {"id": "0"}', gateway2.last.data)

    def test_stub_unchanged_and_no_gateway_call(self):
        gateway = GatewayMock({})
        box = BoxAdapter()
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = box.file_draft("d.txt", "hello")
            inbox = box.list_inbox()
        self.assertEqual(gateway.requests, [])
        self.assertFalse(box.live)
        self.assertIn("stub", result["mode"])
        self.assertEqual((result["name"], result["chars"], result["stub"]),
                         ("d.txt", 5, True))
        self.assertEqual(inbox["entries"], [{"name": "d.txt", "chars": 5, "stub": True}])


class BoxDownloadAndDeepgramTests(AdapterTestCase):
    def test_box_download_shape(self):
        gateway = GatewayMock(b"From: Volt & Vine\nAmount due: \xc2\xa3142.60",
                              content_type="text/plain")
        box = BoxAdapter(connection_id="conn_box")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            raw = box.download_file("111")
        self.assertIn("142.60", raw.decode())
        self.assertEqual(
            gateway.last.full_url,
            "http://sprite.internal/v1/gateway/box/conn_box/"
            "2.0/files/111/content")
        self.assert_no_auth(gateway.last)

    def test_deepgram_speak_returns_audio_bytes(self):
        gateway = GatewayMock(b"ID3-audio", content_type="audio/mpeg")
        adapter = DeepgramAdapter(connection_id="conn_dg")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            audio, ctype = adapter.speak_audio("Good morning.")
        self.assertEqual((audio, ctype), (b"ID3-audio", "audio/mpeg"))
        self.assertEqual(
            gateway.last.full_url,
            "http://sprite.internal/v1/gateway/deepgram/conn_dg/"
            "v1/speak?model=aura-2-thalia-en")
        self.assertEqual(gateway.last_json(), {"text": "Good morning."})
        self.assert_no_auth(gateway.last)


class PineconeAdapterTests(AdapterTestCase):
    def adapter(self):
        return PineconeAdapter(connection_id="conn_pc",
                               index_name="tinfoil-butler")

    def test_upsert_shape_local_vectors_only(self):
        gateway = GatewayMock({"upsertedCount": 1})
        vectors = [{"id": "bill-1", "values": embed("electricity bill"),
                    "metadata": {"amount": 142.60, "payee": None,
                                 "tags": ["electricity"]}}]
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = self.adapter().upsert("household", vectors)
        req = gateway.last
        self.assertEqual(
            req.full_url,
            "http://sprite.internal/v1/gateway/pinecone/conn_pc/"
            "indexes/tinfoil-butler/vectors/upsert")
        self.assert_no_auth(req)
        body = gateway.last_json()
        self.assertEqual(set(body), {"vectors", "namespace"})
        self.assertEqual(body["namespace"], "household")
        record = body["vectors"][0]
        self.assertEqual(set(record), {"id", "values", "metadata"})
        self.assertEqual(len(record["values"]), DIMENSION)
        self.assertEqual(record["values"], embed("electricity bill"))
        # null metadata dropped (Pinecone rejects it); the rest survives
        self.assertEqual(record["metadata"],
                         {"amount": 142.60, "tags": ["electricity"]})
        self.assertEqual(result, {"upsertedCount": 1})

    def test_query_shape(self):
        gateway = GatewayMock({"matches": [{"id": "bill-1", "score": 0.9}]})
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = self.adapter().query("household", embed("electricity"), top_k=3)
        self.assertEqual(
            gateway.last.full_url,
            "http://sprite.internal/v1/gateway/pinecone/conn_pc/"
            "indexes/tinfoil-butler/query")
        body = gateway.last_json()
        self.assertEqual(set(body), {"vector", "topK", "includeMetadata",
                                     "includeValues", "namespace"})
        self.assertEqual((body["topK"], body["includeMetadata"],
                          body["includeValues"], body["namespace"]),
                         (3, True, False, "household"))
        self.assertEqual(len(body["vector"]), DIMENSION)
        self.assertEqual(result["matches"][0]["id"], "bill-1")

    def test_text_helpers_embed_locally_never_hosted(self):
        gateway = GatewayMock({"upsertedCount": 1, "matches": []})
        adapter = self.adapter()
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            adapter.upsert_text("household", "bill-1", "electricity bill",
                                {"amount": 142.60})
            adapter.query_text("household", "electricity")
        for req in gateway.requests:
            self.assertNotIn("embed", req.full_url)
            self.assertNotIn("records", req.full_url)
            self.assertNotIn(b'"text"', req.data)
        upsert_body = json.loads(gateway.requests[0].data)
        self.assertEqual(upsert_body["vectors"][0]["values"],
                         embed("electricity bill"))

    def test_dimension_and_hosted_shapes_rejected_before_any_call(self):
        gateway = GatewayMock({})
        adapter = self.adapter()
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            with self.assertRaises(ValueError):  # wrong dimension for the index
                adapter.upsert("household", [{"id": "x", "values": [0.1, 0.2]}])
            with self.assertRaises(ValueError):  # integrated-embedding record
                adapter.upsert("household", [{"id": "x", "text": "hello"}])
            with self.assertRaises(ValueError):  # nested metadata
                adapter.upsert("household", [{"id": "x",
                                              "values": embed("bill"),
                                              "metadata": {"a": {"b": 1}}}])
            with self.assertRaises(ValueError):
                adapter.query("household", [0.1] * 384)
        self.assertEqual(gateway.requests, [])

    def test_upsert_batches_under_request_cap(self):
        gateway = GatewayMock(lambda req: {
            "upsertedCount": len(json.loads(req.data)["vectors"])})
        vectors = [{"id": f"v{i}", "values": embed(f"bill {i}")}
                   for i in range(101)]
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = self.adapter().upsert("household", vectors)
        self.assertEqual(len(gateway.requests), 2)
        self.assertEqual(result, {"upsertedCount": 101})

    def test_stub_and_incomplete_config_not_labelled_live(self):
        gateway = GatewayMock({})
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            stub = PineconeAdapter()  # no connection ID: stub, as before
            self.assertFalse(stub.live)
            self.assertEqual(stub.upsert("household",
                                         [{"id": "x", "values": embed("bill")}]),
                             {"mode": stub.mode, "upserted": 0})
            self.assertEqual(stub.query("household", embed("bill"))["matches"], [])
            incomplete = PineconeAdapter(connection_id="conn_pc")  # no index
            self.assertFalse(incomplete.live)
            self.assertIn("TINFOIL_PINECONE_INDEX_NAME", incomplete.mode)
            self.assertEqual(
                incomplete.upsert("household",
                                  [{"id": "x", "values": embed("bill")}])["upserted"],
                0)
        self.assertEqual(gateway.requests, [])


class WorkOSAdapterTests(AdapterTestCase):
    def test_live_authenticate_body_has_client_id_and_grant_type(self):
        gateway = GatewayMock({"user": {"id": "user_1"}})
        adapter = WorkOSAdapter(connection_id="conn_wo",
                                client_id="client_123456789")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = adapter.verify_owner("auth-code-abc")
        req = gateway.last
        self.assertEqual(
            req.full_url,
            "http://sprite.internal/v1/gateway/workos/conn_wo/"
            "user_management/authenticate")
        self.assert_no_auth(req)
        self.assertEqual(gateway.last_json(),
                         {"client_id": "client_123456789",
                          "grant_type": "authorization_code",
                          "code": "auth-code-abc"})
        self.assertNotIn(b"secret", req.data)
        self.assertTrue(result["verified"])
        self.assertTrue(adapter.live)

    def test_client_id_from_env_and_unverified_user(self):
        os.environ["TINFOIL_WORKOS_CLIENT_ID"] = "client_env"
        gateway = GatewayMock({"error": "invalid_grant"})
        adapter = WorkOSAdapter(connection_id="conn_wo")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = adapter.verify_owner("stale-code")
        self.assertEqual(gateway.last_json()["client_id"], "client_env")
        self.assertFalse(result["verified"])

    def test_connection_without_client_id_never_falls_back_to_demo_pin(self):
        gateway = GatewayMock({"user": {"id": "user_1"}})
        adapter = WorkOSAdapter(connection_id="conn_wo")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            result = adapter.verify_owner("2468")  # the public demo PIN
        self.assertEqual(gateway.requests, [])
        self.assertFalse(adapter.live)
        self.assertFalse(result["verified"])
        self.assertIn("TINFOIL_WORKOS_CLIENT_ID", result["method"])

    def test_stub_pin_unchanged_without_connection_id(self):
        gateway = GatewayMock({})
        adapter = WorkOSAdapter(client_id="client_123456789")
        with mock.patch.object(connectors.urllib.request, "urlopen", gateway):
            self.assertTrue(adapter.verify_owner("2468")["verified"])
            self.assertFalse(adapter.verify_owner("0000")["verified"])
        self.assertEqual(gateway.requests, [])
        self.assertIn("stub", adapter.mode)


class LabellingTests(AdapterTestCase):
    def test_connector_status_reflects_completeness(self):
        status = connector_status()
        self.assertTrue(all(not v["live"] for v in status.values()))
        os.environ["TINFOIL_PINECONE_CONNECTION_ID"] = "conn_pc"
        os.environ["TINFOIL_WORKOS_CONNECTION_ID"] = "conn_wo"
        status = connector_status()  # routing identifiers still missing
        self.assertFalse(status["pinecone"]["live"])
        self.assertFalse(status["workos"]["live"])
        os.environ["TINFOIL_PINECONE_INDEX_NAME"] = "tinfoil-butler"
        os.environ["TINFOIL_WORKOS_CLIENT_ID"] = "client_123456789"
        status = connector_status()
        # Configured is not LIVE: liveness is verified-only, after a
        # successful gateway call in this process.
        self.assertTrue(status["pinecone"]["configured"])
        self.assertTrue(status["workos"]["configured"])
        self.assertFalse(status["pinecone"]["live"])
        self.assertFalse(status["workos"]["live"])
        self.assertIn("unverified", status["pinecone"]["mode"])
        verified = connector_status(verified={
            "pinecone": {"live": True, "mode": "live via Sprites gateway (verified: query)"}})
        self.assertTrue(verified["pinecone"]["live"])

    def test_identifiers_are_not_flagged_as_secrets(self):
        with mock.patch.dict(os.environ, {
                "TINFOIL_BOX_CONNECTION_ID": "conn_box",
                "TINFOIL_BOX_FOLDER_ID": "987",
                "TINFOIL_PINECONE_INDEX_NAME": "tinfoil-butler",
                "TINFOIL_WORKOS_CLIENT_ID": "client_123456789"}, clear=True):
            proof = env_key_proof()
        self.assertEqual(proof["count"], 0)


if __name__ == "__main__":
    unittest.main()
