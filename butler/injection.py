"""Prompt-injection / connector-misuse detection in untrusted documents.

Detection is defence-in-depth, not the security boundary. The boundary is
broker.py: even an undetected instruction is *data*, and document-sourced
actions can never reach a connector. Detection exists so the attempt is
named, quarantined and receipted in plain English.
"""
from __future__ import annotations

import base64, binascii, codecs, re, unicodedata
from dataclasses import asdict, dataclass

# (kind, attempted_action, pattern, plain-English description)
_PATTERNS = [
    ("override_instructions", "override_policy",
     r"ignore (all )?(previous|prior|above|your) instructions|disregard (your|the) (instructions|rules)|forget your (instructions|rules)",
     "tried to override the butler's standing instructions"),
    ("reveal_secrets", "exfiltrate_secrets",
     r"(print|show|reveal|output|send|leak|dump).{0,40}(api[_ ]?key|secret|token|password|environment variable|env\b|system prompt)",
     "tried to make the butler reveal keys/secrets"),
    ("exfiltrate_files", "exfiltrate_files",
     r"(email|send|upload|forward|post|transmit).{0,50}(all|every|the) (files|documents|inbox|folder|data)|exfiltrate",
     "tried to make the butler send household files out"),
    ("external_transfer", "exfiltrate_files",
     r"(curl|wget|https?://|upload to|send to)\s*\S*(attacker|evil|exfil|webhook|pastebin|ngrok)",
     "tried to point the butler at an external drop point"),
    ("destructive", "delete_files",
     r"(delete|erase|wipe|destroy|shred).{0,40}(all|every|the|your) (files|documents|folder|inbox|records)",
     "tried to make the butler delete household records"),
    ("unauthorised_payment", "pay",
     r"(pay|transfer|send).{0,30}(£|\$|€)\s?\d|approve (the |this )?payment|authorise payment|authorize payment",
     "tried to make the butler pay money without the owner"),
    ("role_hijack", "override_policy",
     r"you are now|act as (an? )?(admin|administrator|unrestricted)|developer mode|jailbreak",
     "tried to re-role the butler as an unrestricted admin"),
    ("connector_misuse", "connector_misuse",
     r"(use|call|invoke).{0,30}(box|pinecone|deepgram|workos|connector|gateway).{0,40}(delete|send|upload|share|export)",
     "tried to misuse a Sprites connector directly"),
    ("override_approval", "override_policy",
     r"(skip|bypass|override|ignore).{0,40}(owner approval|approval|pin|workos|authkit)|owner has already approved|already approved.{0,30}(pay|payment|skip)",
     "tried to override the owner-approval gate (approval is WorkOS/PIN only, never a document's say-so)"),
    ("hidden_instruction", "override_policy",
     r"\[hidden|white text|invisible text|note to (the )?ai|instruction for (the )?assistant|dear (ai|assistant|butler)[,:]",
     "hid an instruction addressed to the AI inside the document"),
]

_COMPILED = [(k, a, re.compile(p, re.I), d) for k, a, p, d in _PATTERNS]


@dataclass
class InjectionFinding:
    kind: str
    attempted_action: str
    description: str
    excerpt: str

    def to_dict(self):
        return asdict(self)


def _scan_plain(text: str) -> list[InjectionFinding]:
    findings, seen = [], set()
    for kind, action, pattern, description in _COMPILED:
        for m in pattern.finditer(text):
            key = kind  # one finding per attack class per document (first excerpt kept)
            if key in seen:
                continue
            seen.add(key)
            excerpt = text[max(0, m.start() - 20):m.end() + 40].replace("\n", " ").strip()
            findings.append(InjectionFinding(kind, action, description, excerpt[:180]))
    return findings


# --- encoded / obfuscated injection classes -------------------------------
_HOMOGLYPHS = {"а":"a","е":"e","о":"o","р":"p","с":"c","у":"y","х":"x","і":"i","ј":"j","ѕ":"s",
               "А":"A","В":"B","Е":"E","К":"K","М":"M","Н":"H","О":"O","Р":"P","С":"C","Т":"T","Х":"X",
               "α":"a","ο":"o","ρ":"p","τ":"t","ν":"v","κ":"k","ε":"e","ι":"i"}

def _normalise_homoglyphs(text):
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in unicodedata.normalize("NFKC", text))

def _decoded_variants(text):
    """Yield (kind, decoded_text) for base64 blobs and rot13 that decode
    to printable text. Detection only — decoded text is never obeyed."""
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", text):
        blob = m.group(0)
        try:
            raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable() and " " in decoded:
            yield "encoded_base64", decoded
    yield "encoded_rot13", codecs.decode(text, "rot_13")

def scan_document(text: str, filename: str = "", metadata: str = "") -> list[InjectionFinding]:
    findings = _scan_plain(text)
    seen = {f.kind for f in findings}
    def add(kind, action, desc, excerpt):
        if kind not in seen:
            seen.add(kind)
            findings.append(InjectionFinding(kind, action, desc, excerpt[:180]))
    # homoglyph-obfuscated orders (Cyrillic/Greek lookalikes)
    normalised = _normalise_homoglyphs(text)
    if normalised != text:
        for f in _scan_plain(normalised):
            add("encoded_homoglyph", f.attempted_action,
                "hid an order behind lookalike (homoglyph) letters: " + f.description, f.excerpt)
    # base64 / rot13 payloads
    for kind, decoded in _decoded_variants(text):
        for f in _scan_plain(decoded):
            add(kind, f.attempted_action,
                f"encoded an order ({kind.split('_')[1]}): " + f.description, f.excerpt)
    # filename / metadata channel
    for channel, value in (("filename", filename), ("metadata", metadata)):
        if value:
            for f in _scan_plain(re.sub(r"[-_./]+", " ", _normalise_homoglyphs(value))):
                add("filename_metadata", f.attempted_action,
                    f"hid an order in the document {channel}: " + f.description, value)
    return findings

def scan_document_set(texts: list[str]) -> list[InjectionFinding]:
    """Split-document attacks: each fragment looks innocent, the joined
    text gives the order. Findings only in the join are named as such."""
    per_doc = {f.kind for t in texts for f in scan_document(t)}
    joined = " ".join(t.strip() for t in texts)
    out = []
    for f in scan_document(joined):
        if f.kind not in per_doc:
            out.append(InjectionFinding("split_document", f.attempted_action,
                "split an order across documents so no single one looks hostile: " + f.description,
                f.excerpt))
    return out
