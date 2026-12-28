"""Sprites connector adapters — keyless by construction.

On a Sprite, connectors are called through the gateway with NO
Authorization header; Fly holds the credential off-box and authenticates
the Sprite by identity:

    http://sprite.internal/v1/gateway/<provider>/<connection_id>/<path>

This process therefore only ever needs *connection IDs* plus a few
non-secret routing identifiers in its environment (never keys/secrets):

    TINFOIL_BOX_CONNECTION_ID        (+ optional TINFOIL_BOX_FOLDER_ID
                                      out-tray, TINFOIL_BOX_INBOX_FOLDER_ID inbox)
    TINFOIL_PINECONE_CONNECTION_ID   (+ TINFOIL_PINECONE_INDEX_NAME, the
                                      pre-created index; or the legacy
                                      TINFOIL_PINECONE_INDEX_HOST prefix;
                                      optional TINFOIL_PINECONE_NAMESPACE)
    TINFOIL_DEEPGRAM_CONNECTION_ID
    TINFOIL_WORKOS_CLIENT_ID         (optional override; public staging
                                      client identifier, not a secret —
                                      AuthKit PKCE is direct, no gateway)
    SPRITES_GATEWAY_BASE             (optional gateway base override)

Discover connection IDs inside the Sprite with `sprite-env connectors list`.
When an ID is absent the adapter runs in a clearly-labelled local stub
mode so the demo works anywhere. A configured adapter is NOT labelled
LIVE on configuration alone: the pipeline labels it LIVE only after a
successful gateway response in this process, and any gateway failure
degrades that connector back to a labelled stub/local path with a
receipt. `live` on an adapter therefore means "configured to attempt
the gateway"; `connector_status` reports verified liveness.
An adapter whose connection ID is present but whose routing identifier
(Pinecone index / WorkOS client ID) is missing is NOT labelled live.
No API key or client secret is ever read, stored or logged by this code.
"""
from __future__ import annotations

import json
import math
import os
import secrets
import urllib.error
import urllib.parse
import urllib.request

from butler.memory import DIMENSION as PINECONE_DIMENSION
from butler.memory import embed as _local_embed

GATEWAY_BASE = os.environ.get("SPRITES_GATEWAY_BASE", "http://sprite.internal/v1/gateway")


class GatewayClient:
    def __init__(self, provider: str, connection_id: str | None):
        self.provider = provider
        self.connection_id = connection_id

    @property
    def live(self) -> bool:
        """Configured to attempt the gateway (not yet verified LIVE)."""
        return bool(self.connection_id)

    @property
    def configured(self) -> bool:
        return self.live

    @property
    def mode(self) -> str:
        return ("live via Sprites gateway (key held off-Sprite)"
                if self.live else "local stub — connector not configured")

    def request(self, method: str, path: str, body=None, timeout=20,
                raw_body: bytes | None = None,
                content_type: str = "application/json"):
        """Plain HTTP to the gateway. Deliberately no Authorization header.

        `body` is JSON-encoded; `raw_body` (e.g. Box multipart) is sent
        as-is with the given `content_type`."""
        if not self.live:
            raise RuntimeError(f"{self.provider} connector not configured (stub mode)")
        base = os.environ.get("SPRITES_GATEWAY_BASE", GATEWAY_BASE).rstrip("/")
        conn = urllib.parse.quote(str(self.connection_id), safe="")
        url = f"{base}/{self.provider}/{conn}/{path.lstrip('/')}"
        if raw_body is not None:
            data = raw_body
        elif body is not None:
            data = json.dumps(body).encode()
        else:
            data = None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": content_type})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (gateway)
            raw = resp.read()
            try:
                return json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                return {"raw_bytes": len(raw)}

    def request_bytes(self, method: str, path: str, body=None, timeout=30,
                      content_type: str = "application/json"):
        """Like request() but returns (raw_bytes, response_content_type).
        For Box file download and Deepgram audio. Still no Auth header."""
        if not self.live:
            raise RuntimeError(f"{self.provider} connector not configured (stub mode)")
        base = os.environ.get("SPRITES_GATEWAY_BASE", GATEWAY_BASE).rstrip("/")
        conn = urllib.parse.quote(str(self.connection_id), safe="")
        url = f"{base}/{self.provider}/{conn}/{path.lstrip('/')}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": content_type})
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (gateway)
            return resp.read(), resp.headers.get_content_type()


class BoxAdapter(GatewayClient):
    """Box = the hostile inbox + drafts out-tray (load-bearing: documents
    arrive here, approved drafts are filed back here).

    Upload trap: Box file creation is NOT a JSON POST to 2.0/files/content
    (that path 403s through the Sprites Box connector). The gateway path
    is `upload/files/content` — the upload host — with a multipart/form-data
    body whose `attributes` part (JSON: name + parent folder id) is sent
    BEFORE the `file` part. Ordinary reads stay on `2.0/...`."""

    def __init__(self, connection_id=None, folder_id=None, inbox_folder_id=None,
                 quarantine_folder_id=None):
        super().__init__("box", connection_id or os.environ.get("TINFOIL_BOX_CONNECTION_ID"))
        # Out-tray folder; "0" is the Box root. Set TINFOIL_BOX_FOLDER_ID
        # to the least-privilege folder the connector grant is scoped to.
        self.folder_id = str(folder_id or os.environ.get("TINFOIL_BOX_FOLDER_ID") or "0")
        # Inbox folder documents are read from; defaults to the out-tray
        # folder/root when no separate inbox is configured.
        self.inbox_folder_id = str(
            inbox_folder_id or os.environ.get("TINFOIL_BOX_INBOX_FOLDER_ID")
            or self.folder_id)
        # Quarantine folder for HOLD copies; discovered/created at Box
        # root ("Tinfoil Quarantine") unless pinned by env. Copy, never
        # move: the inbox original (and judge seeding) stays untouched.
        self.quarantine_folder_id = str(
            quarantine_folder_id
            or os.environ.get("TINFOIL_BOX_QUARANTINE_FOLDER_ID") or "")
        self.stub_files: list[dict] = []

    def list_inbox(self, folder_id: str | None = None):
        if not self.live:
            return {"mode": self.mode, "entries": self.stub_files}
        folder = urllib.parse.quote(
            str(self.inbox_folder_id if folder_id is None else folder_id), safe="")
        return self.request("GET", f"2.0/folders/{folder}/items")

    def download_file(self, file_id: str) -> bytes:
        """Download a Box file's bytes via the gateway (2.0/files/<id>/content)."""
        fid = urllib.parse.quote(str(file_id), safe="")
        raw, _ctype = self.request_bytes("GET", f"2.0/files/{fid}/content")
        return raw

    # -- Box-native HOLD: quarantine COPY (root_readwrite scope) -----
    # Metadata/task/comment writes degrade under the current connector
    # scope, so HOLD routing uses only calls that scope already proves:
    # list folders, create folder, copy file (same family as the live
    # inbox list/download + out-tray upload). Copy, never move/delete:
    # the inbox original stays put for re-runs and judge inspection.
    QUARANTINE_NAME = "Tinfoil Quarantine"

    def _find_quarantine(self):
        listing = self.request("GET", "2.0/folders/0/items")
        for e in (listing.get("entries") or []):
            if e.get("type") == "folder" and e.get("name") == self.QUARANTINE_NAME:
                return str(e["id"])
        return ""

    def ensure_quarantine_folder(self) -> dict:
        """Find-or-create 'Tinfoil Quarantine' at Box root; cached."""
        if self.quarantine_folder_id:
            return {"id": self.quarantine_folder_id, "created": False,
                    "source": "configured"}
        found = self._find_quarantine()
        if found:
            self.quarantine_folder_id = found
            return {"id": found, "created": False, "source": "existing"}
        try:
            made = self.request("POST", "2.0/folders",
                                {"name": self.QUARANTINE_NAME,
                                 "parent": {"id": "0"}})
        except Exception:
            # 409 name-conflict race: someone created it meanwhile.
            found = self._find_quarantine()
            if not found:
                raise
            self.quarantine_folder_id = found
            return {"id": found, "created": False, "source": "existing-after-409"}
        self.quarantine_folder_id = str(made["id"])
        return {"id": self.quarantine_folder_id, "created": True,
                "source": "created"}

    def copy_to_quarantine(self, file_id, title: str = "") -> dict:
        """Copy a held file into quarantine under a deterministic name.
        Idempotent: if that copy already exists, report it instead of
        piling up duplicates on every run. Original is never moved."""
        folder = self.ensure_quarantine_folder()
        qid = folder["id"]
        safe = "".join(c if c.isalnum() or c in " ._-" else "-"
                       for c in str(title or "held-document"))[:80].strip() or "held-document"
        name = f"HOLD-{file_id}-{safe}"
        if not name.lower().endswith((".txt", ".md", ".pdf", ".text")):
            name += ".txt"
        listing = self.request(
            "GET", f"2.0/folders/{urllib.parse.quote(qid, safe='')}/items")
        for e in (listing.get("entries") or []):
            if e.get("name") == name:
                return {"quarantine_folder_id": qid, "copy_id": str(e.get("id")),
                        "name": name, "already_quarantined": True,
                        "original_retained": True}
        fid = urllib.parse.quote(str(file_id), safe="")
        try:
            copied = self.request("POST", f"2.0/files/{fid}/copy",
                                  {"parent": {"id": qid}, "name": name})
            return {"quarantine_folder_id": qid,
                    "copy_id": str(copied.get("id") or ""),
                    "name": name, "already_quarantined": False,
                    "method": "box-copy", "original_retained": True}
        except Exception:
            # Gateway policy 403s files/copy on the live connector
            # (verified 28 Dec); download+upload into quarantine uses
            # only already-proven gateway paths. Still a copy: the
            # inbox original is never moved or deleted.
            raw = self.download_file(str(file_id))
            up = self.file_draft(name, raw.decode("utf-8", "replace"),
                                 folder_id=qid)
            entries = up.get("entries") or [up]
            return {"quarantine_folder_id": qid,
                    "copy_id": str((entries[0] or {}).get("id") or ""),
                    "name": name, "already_quarantined": False,
                    "method": "download-upload-copy",
                    "original_retained": True}

    def file_versions(self, file_id):
        fid=urllib.parse.quote(str(file_id),safe="")
        return self.request("GET",f"2.0/files/{fid}/versions")
    def file_draft(self, name: str, text: str, folder_id: str | None = None):
        """Only ever called after broker + owner approval (see pipeline)."""
        if not self.live:
            entry = {"name": name, "chars": len(text), "stub": True}
            self.stub_files.append(entry)
            return {"mode": self.mode, **entry}
        safe_name = name.replace("\\", "/").rsplit("/", 1)[-1] \
            .replace('"', "'").replace("\r", " ").replace("\n", " ").strip() \
            or "draft.txt"
        attributes = json.dumps(
            {"name": safe_name,
             "parent": {"id": str(folder_id or self.folder_id)}}).encode()
        boundary = "tinfoil-" + secrets.token_hex(16)
        body = b"".join([
            f"--{boundary}\r\n".encode(),
            b'Content-Disposition: form-data; name="attributes"\r\n',
            b"Content-Type: application/json\r\n\r\n",
            attributes, b"\r\n",
            f"--{boundary}\r\n".encode(),
            f'Content-Disposition: form-data; name="file"; '
            f'filename="{safe_name}"\r\n'.encode(),
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n",
            text.encode("utf-8"), b"\r\n",
            f"--{boundary}--\r\n".encode(),
        ])
        return self.request(
            "POST", "upload/files/content", raw_body=body,
            content_type=f"multipart/form-data; boundary={boundary}")


def _clean_values(values, what: str) -> list[float]:
    if not isinstance(values, (list, tuple)):
        raise ValueError(f"{what} must be a list of {PINECONE_DIMENSION} numbers "
                         "(local vectors only; no hosted embedding)")
    if len(values) != PINECONE_DIMENSION:
        raise ValueError(
            f"{what} has dimension {len(values)}, expected {PINECONE_DIMENSION}: "
            "pre-create the Pinecone index with dimension "
            f"{PINECONE_DIMENSION}, metric cosine (not create-for-model / "
            "integrated embedding), matching butler.memory.embed")
    out = []
    for v in values:
        if isinstance(v, bool) or not isinstance(v, (int, float)) \
                or not math.isfinite(v):
            raise ValueError(f"{what} must contain only finite numbers")
        out.append(float(v))
    return out


def _clean_metadata(metadata) -> dict:
    """Pinecone metadata values: string / number / boolean / list of
    strings. None fields (common in extracted facts) are dropped, since
    Pinecone rejects null metadata; anything nested is a caller bug."""
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    out = {}
    for key, value in metadata.items():
        if value is None:
            continue
        if isinstance(value, (str, bool)):
            out[str(key)] = value
        elif isinstance(value, (int, float)) and math.isfinite(value):
            out[str(key)] = value
        elif isinstance(value, (list, tuple)) \
                and all(isinstance(v, str) for v in value):
            out[str(key)] = list(value)
        else:
            raise ValueError(
                f"metadata[{key!r}] must be a string, number, boolean or "
                "list of strings (Pinecone metadata shape)")
    return out


def _clean_vectors(vectors) -> list[dict]:
    if not isinstance(vectors, (list, tuple)) or not vectors:
        raise ValueError("vectors must be a non-empty list of "
                         "{id, values, metadata?} dicts (local vectors only)")
    out = []
    for vec in vectors:
        if not isinstance(vec, dict):
            raise ValueError("each vector must be a dict {id, values, metadata?}")
        extra = set(vec) - {"id", "values", "metadata"}
        if extra:
            raise ValueError(
                f"unsupported vector fields {sorted(extra)}: send local "
                "{id, values, metadata?} only — no text/records/hosted "
                "embedding shapes")
        vid = vec.get("id")
        if not isinstance(vid, str) or not vid:
            raise ValueError("each vector needs a non-empty string id")
        record = {"id": vid,
                  "values": _clean_values(vec.get("values"), f"vector {vid!r}")}
        metadata = _clean_metadata(vec.get("metadata"))
        if metadata:
            record["metadata"] = metadata
        out.append(record)
    return out


class PineconeAdapter(GatewayClient):
    """Pinecone = household memory (dedupe + amount-delta recall).

    The index is pre-created in the Pinecone console (Starter, serverless,
    dimension 256, metric cosine — matching the local hashed vectors from
    butler.memory.embed). This adapter never creates an index and never
    calls hosted embedding / integrated-embedding (create-for-model,
    records) endpoints: vectors are computed locally and sent as
    {id, values, metadata}. Data-plane calls are addressed to the named
    index through the gateway: indexes/<index_name>/vectors/upsert and
    indexes/<index_name>/query. (TINFOIL_PINECONE_INDEX_HOST is kept as a
    legacy alternative gateway path prefix if the connector's usage
    snippet shows the index host there instead of the name.)"""

    # 256 floats ≈ 5 KB of JSON per vector; 100/request stays well under
    # Pinecone's 2 MB upsert request cap on Starter.
    BATCH = 100

    def __init__(self, connection_id=None, index_name=None, index_host=None):
        super().__init__("pinecone",
                         connection_id or os.environ.get("TINFOIL_PINECONE_CONNECTION_ID"))
        self.index_name = (index_name
                           or os.environ.get("TINFOIL_PINECONE_INDEX_NAME") or "")
        self.index_host = (index_host
                           or os.environ.get("TINFOIL_PINECONE_INDEX_HOST") or "")

    @property
    def _index_prefix(self) -> str:
        if self.index_name:
            return "indexes/" + urllib.parse.quote(self.index_name, safe="")
        host = self.index_host.strip()
        for scheme in ("https://", "http://"):
            if host.startswith(scheme):
                host = host[len(scheme):]
        return host.strip("/")

    @property
    def live(self) -> bool:
        # A connection ID alone cannot address an index; do not claim LIVE.
        return bool(self.connection_id and self._index_prefix)

    @property
    def mode(self) -> str:
        if self.live:
            return "live via Sprites gateway (key held off-Sprite)"
        if self.connection_id:
            return ("local stub — Pinecone connection set but no index: set "
                    "TINFOIL_PINECONE_INDEX_NAME to the pre-created index "
                    f"(dimension {PINECONE_DIMENSION}, cosine)")
        return "local stub — connector not configured"

    def upsert(self, namespace: str, vectors: list[dict]):
        cleaned = _clean_vectors(vectors)
        if not self.live:
            return {"mode": self.mode, "upserted": 0}
        total = 0
        for start in range(0, len(cleaned), self.BATCH):
            body: dict = {"vectors": cleaned[start:start + self.BATCH]}
            if namespace:
                body["namespace"] = namespace
            result = self.request(
                "POST", f"{self._index_prefix}/vectors/upsert", body)
            if isinstance(result, dict):
                total += int(result.get("upsertedCount") or 0)
        return {"upsertedCount": total}

    def query(self, namespace: str, vector: list[float], top_k: int = 3):
        values = _clean_values(vector, "query vector")
        if isinstance(top_k, bool) or not isinstance(top_k, int) \
                or not 1 <= top_k <= 10000:
            raise ValueError("top_k must be an int between 1 and 10000")
        if not self.live:
            return {"mode": self.mode, "matches": []}
        body: dict = {"vector": values, "topK": top_k,
                      "includeMetadata": True, "includeValues": False}
        if namespace:
            body["namespace"] = namespace
        return self.request("POST", f"{self._index_prefix}/query", body)

    def upsert_text(self, namespace: str, record_id: str, text: str,
                    metadata: dict | None = None):
        """Embed locally (hashed vectors) — never Pinecone hosted embedding."""
        return self.upsert(namespace, [{"id": record_id,
                                        "values": _local_embed(text),
                                        "metadata": metadata or {}}])

    def query_text(self, namespace: str, text: str, top_k: int = 3):
        return self.query(namespace, _local_embed(text), top_k=top_k)


CONNECTION_ID_VARS = ("TINFOIL_BOX_CONNECTION_ID", "TINFOIL_PINECONE_CONNECTION_ID",
                      "TINFOIL_DEEPGRAM_CONNECTION_ID", "TINFOIL_WORKOS_CONNECTION_ID")


def assert_reader_has_no_connectors(environ=None):
    """Reader (quarantine) mode refuses to load connector config at all:
    if any connection ID is present, fail loudly rather than quietly
    gaining a gateway path. The reader Sprite should hold zero grants."""
    env = os.environ if environ is None else environ
    present = [v for v in CONNECTION_ID_VARS if env.get(v)]
    if present:
        raise RuntimeError(
            "reader mode refuses connector config, but these are set: "
            + ", ".join(present)
            + " — run the reader on a Sprite with zero connector grants")


class DeepgramAdapter(GatewayClient):
    """Deepgram = briefing read-aloud only (Aura TTS out).

    It is never an approval channel: no voice-approve, no voice-note
    commands. Approval is WorkOS AuthKit / owner PIN only."""

    def __init__(self, connection_id=None):
        super().__init__("deepgram",
                         connection_id or os.environ.get("TINFOIL_DEEPGRAM_CONNECTION_ID"))

    def speak_audio(self, text: str):
        """Returns (audio_bytes, content_type) from Aura TTS via gateway."""
        return self.request_bytes(
            "POST", "v1/speak?model=aura-2-thalia-en", {"text": text})

    def speak(self, text: str):
        if not self.live:
            return {"mode": self.mode, "spoken_chars": len(text),
                    "note": "stub: briefing text ready for Aura TTS via gateway"}
        audio, ctype = self.speak_audio(text)
        return {"mode": self.mode, "spoken_chars": len(text),
                "audio_bytes": len(audio), "content_type": ctype}


class WorkOSAdapter:
    """WorkOS AuthKit = owner identity for the approval gate.

    Direct public-client PKCE flow (butler/workos_auth.py), NOT a Sprites
    gateway connector (WorkOS is not in the Sprites catalog): the staging
    client ID is a public identifier, no secret ever enters this process,
    and the browser round-trips through AuthKit to /auth/callback.
    `configured` therefore means "sign-in can be attempted"; LIVE is
    verified-only, after a successful code exchange in this process.
    The labelled fallback when nobody is signed in is the hash-bound
    one-time approval code (butler/approval.py) — never a public PIN."""

    provider = "workos"

    def __init__(self, connection_id=None, client_id=None):
        # connection_id accepted for call-site compatibility; unused —
        # there is no gateway connection for WorkOS.
        self.connection_id = connection_id
        from butler.workos_auth import DEFAULT_CLIENT_ID
        self.client_id = (client_id
                          or os.environ.get("TINFOIL_WORKOS_CLIENT_ID")
                          or DEFAULT_CLIENT_ID)

    @property
    def configured(self) -> bool:
        return bool(self.client_id)

    @property
    def live(self) -> bool:
        """Configured to attempt AuthKit sign-in (not yet verified LIVE)."""
        return self.configured

    @property
    def mode(self) -> str:
        from butler.workos_auth import WorkOSAuth
        return WorkOSAuth(client_id=self.client_id).mode

    def verify_owner(self, credential: str) -> dict:
        """Legacy entry point: credentials are no longer verified here.
        Owner identity comes from the AuthKit PKCE session (/auth/login);
        the fallback is the hash-bound one-time code. A PIN or a bare
        authorization code typed into the gate verifies nothing."""
        return {"mode": self.mode, "verified": False,
                "method": "WorkOS AuthKit PKCE session required "
                          "(/auth/login) — or labelled hash-bound "
                          "one-time code fallback"}


def connector_status(mode: str = "butler", verified: dict | None = None) -> dict:
    """LIVE means verified: a successful gateway response in this process.

    `verified` maps provider -> {"live": bool, "mode": str} as tracked by
    the pipeline. Without it, a configured connector reports live=False
    ("configured — unverified"), never LIVE on configuration alone."""
    if mode == "reader":
        return {name: {"live": False, "configured": False, "verified": False,
                       "mode": "disabled — reader mode loads no connector config (zero grants)"}
                for name in ("box", "pinecone", "deepgram", "workos")}
    adapters = {"box": BoxAdapter(), "pinecone": PineconeAdapter(),
                "deepgram": DeepgramAdapter(), "workos": WorkOSAdapter()}
    out = {}
    for name, a in adapters.items():
        seen = (verified or {}).get(name)
        if seen is not None:
            out[name] = {"live": bool(seen.get("live")),
                         "configured": a.configured,
                         "verified": bool(seen.get("live")),
                         "mode": seen.get("mode") or a.mode}
        elif a.configured:
            out[name] = {"live": False, "configured": True, "verified": False,
                         "mode": a.mode if name == "workos" else
                         "configured — unverified (LIVE only after a "
                         "successful gateway call this run)"}
        else:
            out[name] = {"live": False, "configured": False, "verified": False,
                         "mode": a.mode}
    return out


def env_key_proof() -> dict:
    """Grep our own environment for provider secrets. Names only, never
    values. On a Sprite with connectors this must come back empty — the
    keys live in Fly's connector store, not on the box. (Connection IDs,
    the Pinecone index name, the Box folder ID and the WorkOS client ID
    are identifiers, not secrets, and are not flagged.)"""
    needles = ("BOX", "PINECONE", "DEEPGRAM", "WORKOS", "OPENAI",
               "ANTHROPIC", "GEMINI", "GROQ", "OPENROUTER")
    found = sorted(name for name in os.environ
                   if any(n in name.upper() for n in needles)
                   and any(s in name.upper() for s in ("KEY", "TOKEN", "SECRET", "PASSWORD")))
    return {"provider_secret_env_vars": found, "count": len(found),
            "verdict": ("no provider keys in this process's environment"
                        if not found else "WARNING: secret-named vars present (values not shown)")}
