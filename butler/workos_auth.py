"""WorkOS AuthKit owner sign-in via OAuth 2.0 authorization code + PKCE.

This is a *public-client* flow: the client ID below is a public identifier
(WorkOS **staging** environment), not a secret, and no client secret / API
key is read, stored or sent by this process. The browser is redirected to
AuthKit; the one-time code returns to ``/auth/callback`` and is exchanged
directly with WorkOS together with the PKCE ``code_verifier`` (kept only in
an HttpOnly cookie for the duration of the round-trip). A successful
exchange creates an opaque, server-side session referenced by an HttpOnly
cookie; the WorkOS access token itself is deliberately not retained.

LIVE labelling follows the house rule: configured (client ID present) is
not LIVE — the badge flips only after a successful code exchange in this
process (see ``Butler.mark_workos_verified``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import time
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie

# Public identifiers for the deployed demo's WorkOS *staging* environment.
# Overridable by env for other deployments; never secrets.
DEFAULT_CLIENT_ID = "client_01MAYHT54D5M9S5WR6CJK9G5Q3"
DEFAULT_REDIRECT_URI = "https://tinfoil-butler-capmh.sprites.app/auth/callback"
AUTHORIZE_URL = "https://api.workos.com/user_management/authorize"
AUTHENTICATE_URL = "https://api.workos.com/user_management/authenticate"

PKCE_COOKIE = "tinfoil_pkce"
SESSION_COOKIE = "tinfoil_session"
PKCE_TTL_SECONDS = 600
SESSION_TTL_SECONDS = 12 * 60 * 60


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def pkce_pair() -> tuple[str, str]:
    """(code_verifier, S256 code_challenge) per RFC 7636."""
    verifier = _b64url(secrets.token_bytes(32))  # 43 chars, unreserved set
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


class WorkOSAuth:
    """AuthKit PKCE flow + in-memory owner sessions (per process)."""

    def __init__(self, client_id: str | None = None,
                 redirect_uri: str | None = None, opener=None,
                 clock=time.time):
        self.client_id = (client_id
                          or os.environ.get("TINFOIL_WORKOS_CLIENT_ID")
                          or DEFAULT_CLIENT_ID)
        self.redirect_uri = (redirect_uri
                             or os.environ.get("TINFOIL_WORKOS_REDIRECT_URI")
                             or DEFAULT_REDIRECT_URI)
        self._opener = opener or urllib.request.urlopen
        self.clock = clock
        # sha256(session token) -> {"user_id", "email", "expires"}
        self._sessions: dict[str, dict] = {}

    @property
    def configured(self) -> bool:
        return bool(self.client_id and self.redirect_uri)

    @property
    def mode(self) -> str:
        if self.configured:
            return ("configured — WorkOS AuthKit PKCE (staging, public "
                    "client ID, no secret on Sprite); unverified until a "
                    "successful code exchange this process")
        return "local stub — WorkOS AuthKit not configured"

    # -- authorize leg -----------------------------------------------------
    def begin_login(self) -> tuple[str, str]:
        """Return (authorize_url, Set-Cookie value holding verifier+state)."""
        verifier, challenge = pkce_pair()
        state = _b64url(secrets.token_bytes(24))
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "provider": "authkit",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
        }
        url = AUTHORIZE_URL + "?" + urllib.parse.urlencode(params)
        cookie = self._cookie(PKCE_COOKIE, f"{state}.{verifier}",
                              PKCE_TTL_SECONDS)
        return url, cookie

    # -- callback leg ------------------------------------------------------
    def exchange_code(self, code: str, code_verifier: str) -> dict:
        """Exchange the authorization code. Body is exactly the public-client
        PKCE shape — no client_secret, no Authorization header."""
        body = json.dumps({
            "client_id": self.client_id,
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": code_verifier,
        }).encode()
        req = urllib.request.Request(
            AUTHENTICATE_URL, data=body, method="POST",
            headers={"Content-Type": "application/json"})
        with self._opener(req, timeout=20) as resp:
            return json.loads(resp.read())

    def complete_login(self, code: str, state: str,
                       cookie_header: str | None) -> tuple[bool, str, str | None]:
        """Validate state against the PKCE cookie, exchange, open session.

        Returns (ok, reason, session Set-Cookie value or None)."""
        raw = _cookie_value(cookie_header, PKCE_COOKIE)
        if not code:
            return False, "missing authorization code", None
        if not raw or "." not in raw:
            return False, "missing PKCE cookie — start sign-in again", None
        expected_state, verifier = raw.split(".", 1)
        if not state or not secrets.compare_digest(state, expected_state):
            return False, "state mismatch — sign-in refused (possible CSRF)", None
        try:
            result = self.exchange_code(code, verifier)
        except Exception as exc:  # HTTP/network/shape — degrade, never crash
            code_attr = getattr(exc, "code", None)
            why = f"HTTP {code_attr}" if code_attr else type(exc).__name__
            return False, f"WorkOS code exchange failed ({why})", None
        user = result.get("user") if isinstance(result, dict) else None
        if not user or not user.get("id"):
            return False, "WorkOS exchange returned no user — not verified", None
        token = _b64url(secrets.token_bytes(32))
        self._sessions[hashlib.sha256(token.encode()).hexdigest()] = {
            "user_id": str(user["id"]),
            "email": str(user.get("email") or ""),
            "expires": self.clock() + SESSION_TTL_SECONDS,
        }
        return True, "WorkOS AuthKit sign-in verified (staging)", \
            self._cookie(SESSION_COOKIE, token, SESSION_TTL_SECONDS)

    # -- sessions ----------------------------------------------------------
    def session_user(self, cookie_header: str | None) -> dict | None:
        token = _cookie_value(cookie_header, SESSION_COOKIE)
        if not token:
            return None
        key = hashlib.sha256(token.encode()).hexdigest()
        record = self._sessions.get(key)
        if not record:
            return None
        if self.clock() > record["expires"]:
            del self._sessions[key]
            return None
        return {"user_id": record["user_id"], "email": record["email"]}

    def clear_cookie(self, name: str) -> str:
        return self._cookie(name, "", 0)

    def _cookie(self, name: str, value: str, max_age: int) -> str:
        parts = [f"{name}={value}", "Path=/", f"Max-Age={max_age}",
                 "HttpOnly", "SameSite=Lax"]
        if self.redirect_uri.startswith("https://"):
            parts.append("Secure")
        return "; ".join(parts)


def _cookie_value(cookie_header: str | None, name: str) -> str | None:
    if not cookie_header:
        return None
    jar = SimpleCookie()
    try:
        jar.load(cookie_header)
    except Exception:
        return None
    morsel = jar.get(name)
    return morsel.value if morsel else None
