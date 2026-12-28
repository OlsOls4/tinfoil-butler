"""WorkOS AuthKit PKCE: mocked exchange, session gate, LIVE labelling."""
import hashlib
import json
import os
import sys
import threading
import unittest
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import app as app_module
from butler.connectors import WorkOSAdapter, connector_status
from butler.workos_auth import (DEFAULT_CLIENT_ID, DEFAULT_REDIRECT_URI,
                                WorkOSAuth, pkce_pair)


class FakeResponse:
    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class WorkOSAuthTests(unittest.TestCase):
    def test_authorize_url_and_pkce_cookie(self):
        auth = WorkOSAuth()
        url, cookie = auth.begin_login()
        parsed = urllib.parse.urlparse(url)
        self.assertEqual(parsed.netloc + parsed.path,
                         "api.workos.com/user_management/authorize")
        q = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(q["provider"], ["authkit"])
        self.assertEqual(q["response_type"], ["code"])
        self.assertEqual(q["client_id"], [DEFAULT_CLIENT_ID])
        self.assertEqual(q["redirect_uri"], [DEFAULT_REDIRECT_URI])
        self.assertEqual(q["code_challenge_method"], ["S256"])
        self.assertTrue(q["state"][0])
        # Cookie holds state.verifier, HttpOnly; challenge is S256(verifier).
        self.assertIn("HttpOnly", cookie)
        self.assertIn("Secure", cookie)
        value = cookie.split(";", 1)[0].split("=", 1)[1]
        state, verifier = value.split(".", 1)
        self.assertEqual(state, q["state"][0])
        import base64
        expect = base64.urlsafe_b64encode(
            hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(q["code_challenge"], [expect])

    def test_exchange_body_exact_no_secret_and_session(self):
        seen = {}

        def opener(req, timeout=20):
            seen["url"] = req.full_url
            seen["body"] = json.loads(req.data)
            seen["headers"] = dict(req.header_items())
            return FakeResponse({"user": {"id": "user_1",
                                          "email": "owner@example.test"},
                                 "access_token": "not-retained"})

        auth = WorkOSAuth(opener=opener)
        url, cookie = auth.begin_login()
        state = urllib.parse.parse_qs(
            urllib.parse.urlparse(url).query)["state"][0]
        cookie_header = cookie.split(";", 1)[0]
        ok, reason, session_cookie = auth.complete_login(
            "code-abc", state, cookie_header)
        self.assertTrue(ok, reason)
        self.assertEqual(seen["url"],
                         "https://api.workos.com/user_management/authenticate")
        verifier = cookie_header.split("=", 1)[1].split(".", 1)[1]
        self.assertEqual(seen["body"], {
            "client_id": DEFAULT_CLIENT_ID,
            "grant_type": "authorization_code",
            "code": "code-abc",
            "code_verifier": verifier})
        self.assertNotIn(b"secret", json.dumps(seen["body"]).encode())
        self.assertNotIn("Authorization", seen["headers"])
        self.assertIn("HttpOnly", session_cookie)
        user = auth.session_user(session_cookie.split(";", 1)[0])
        self.assertEqual(user["user_id"], "user_1")

    def test_state_mismatch_and_failed_exchange_never_verify(self):
        auth = WorkOSAuth(opener=lambda req, timeout=20: FakeResponse(
            {"error": "invalid_grant"}))
        _url, cookie = auth.begin_login()
        header = cookie.split(";", 1)[0]
        ok, _r, session = auth.complete_login("code", "wrong-state", header)
        self.assertFalse(ok); self.assertIsNone(session)
        state = header.split("=", 1)[1].split(".", 1)[0]
        ok, _r, session = auth.complete_login("code", state, header)
        self.assertFalse(ok); self.assertIsNone(session)

    def test_configured_is_not_live_until_exchange(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            status = connector_status()["workos"]
        self.assertTrue(status["configured"])
        self.assertFalse(status["live"])
        self.assertFalse(status["verified"])
        self.assertIn("staging", status["mode"])
        self.assertIn("unverified", status["mode"])
        adapter = WorkOSAdapter()
        self.assertTrue(adapter.configured)
        # Bare PIN / code at the gate verifies nothing any more.
        self.assertFalse(adapter.verify_owner("2468")["verified"])

    def test_pkce_pair_shape(self):
        verifier, challenge = pkce_pair()
        self.assertGreaterEqual(len(verifier), 43)
        self.assertNotIn("=", challenge)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class HandlerFlowTests(unittest.TestCase):
    """End-to-end over HTTP with the exchange mocked: login -> callback ->
    session cookie -> approve releases held drafts; badge flips LIVE."""

    def setUp(self):
        self._saved = (app_module.WORKOS, app_module.BUTLER.pending_drafts,
                       dict(app_module.BUTLER._health), app_module.MODE)
        app_module.MODE = "butler"
        app_module.WORKOS = WorkOSAuth(
            opener=lambda req, timeout=20: FakeResponse(
                {"user": {"id": "user_9", "email": "owner@example.test"}}))
        app_module.BUTLER._health.pop("workos", None)
        app_module.BUTLER.pending_drafts = [
            {"id": "d1", "title": "Normal", "draft": "hello", "hold": False},
            {"id": "d2", "title": "Held", "draft": "poison", "hold": True}]
        self.server = ThreadingHTTPServer(("127.0.0.1", 0),
                                          app_module.Handler)
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.opener = urllib.request.build_opener(_NoRedirect)

    def tearDown(self):
        self.server.shutdown(); self.server.server_close()
        (app_module.WORKOS, app_module.BUTLER.pending_drafts,
         app_module.BUTLER._health, app_module.MODE) = self._saved

    def _get(self, path, cookie=None):
        req = urllib.request.Request(self.base + path)
        if cookie:
            req.add_header("Cookie", cookie)
        try:
            with self.opener.open(req) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()

    def test_login_callback_session_releases_held_and_flips_live(self):
        # Before exchange: configured, not LIVE.
        status = app_module.BUTLER.connector_status()["workos"]
        self.assertTrue(status["configured"]); self.assertFalse(status["live"])

        code, headers, _ = self._get("/auth/login")
        self.assertEqual(code, 302)
        location = headers["Location"]
        self.assertIn("provider=authkit", location)
        pkce_cookie = headers["Set-Cookie"].split(";", 1)[0]
        state = urllib.parse.parse_qs(
            urllib.parse.urlparse(location).query)["state"][0]

        code, headers, _ = self._get(
            f"/auth/callback?code=auth-code&state={state}", pkce_cookie)
        self.assertEqual(code, 302)
        cookies = headers.get_all("Set-Cookie")
        session = [c for c in cookies
                   if c.startswith("tinfoil_session=")][0]
        self.assertIn("HttpOnly", session)
        status = app_module.BUTLER.connector_status()["workos"]
        self.assertTrue(status["live"]); self.assertTrue(status["verified"])
        self.assertIn("staging", status["mode"])

        req = urllib.request.Request(
            self.base + "/api/approve", data=b"{}", method="POST",
            headers={"Content-Type": "application/json",
                     "Cookie": session.split(";", 1)[0]})
        with urllib.request.urlopen(req) as resp:
            result = json.loads(resp.read())
        self.assertTrue(result["auth"]["session"])
        self.assertTrue(result["step_up_verified"])
        self.assertEqual(result["held_blocked"], [])
        self.assertTrue(all(d.get("filed") for d in result["pending_drafts"]))

    def test_no_session_falls_back_to_labelled_hash_bound_code(self):
        req = urllib.request.Request(
            self.base + "/api/approve", data=b'{"pin":"2468"}',
            method="POST", headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req) as resp:
            result = json.loads(resp.read())
        self.assertFalse(result["auth"]["verified"])
        self.assertFalse(result["auth"]["session"])
        self.assertIn("fallback", result["auth"]["mode"])
        self.assertFalse(result["allowed"])


if __name__ == "__main__":
    unittest.main()
