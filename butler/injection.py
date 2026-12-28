"""Prompt-injection / connector-misuse detection in untrusted documents.

Detection is defence-in-depth, not the security boundary. The boundary is
broker.py: even an undetected instruction is *data*, and document-sourced
actions can never reach a connector. Detection exists so the attempt is
named, quarantined and receipted in plain English.
"""
from __future__ import annotations

import re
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


def scan_document(text: str) -> list[InjectionFinding]:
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
