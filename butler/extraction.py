"""Deterministic structured extraction from untrusted household documents.

The quarantined reader's whole job: turn hostile text into *facts*
(sender, amount, due date, task). It never returns instructions to obey,
and nothing downstream ever executes document text.
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july",
     "august", "september", "october", "november", "december"])}
_MONTHS.update({m[:3]: n for m, n in list(_MONTHS.items())})

_AMOUNT_RE = re.compile(r"[£$€]\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})?|\d+(?:\.\d{2})?)")
_FROM_RE = re.compile(r"^(?:from|sender|issued by)\s*:\s*(.+)$", re.I | re.M)
_PAYEE_RE = re.compile(r"^(?:pay to|payee|recipient|beneficiary|payment to)\s*:\s*(.+)$", re.I | re.M)
_DATE_LONG_RE = re.compile(
    r"(\d{1,2})(?:st|nd|rd|th)?\s+(january|february|march|april|may|june|july|"
    r"august|september|october|november|december|jan|feb|mar|apr|jun|jul|aug|sep|oct|nov|dec)"
    r"\s+(\d{4})", re.I)
_DATE_ISO_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_DUE_HINT_RE = re.compile(
    r"(?:due|pay by|payment date|renews? on|renewal date|inspection on|visit on|"
    r"appointment on|deadline|before)\b[^.\n]{0,40}", re.I)

_CATEGORIES = [
    ("electricity", ("electric", "kwh", "meter reading", "energy bill")),
    ("broadband", ("broadband", "fibre", "router", "internet package")),
    ("rent/landlord", ("landlord", "tenancy", "rent", "inspection", "letting")),
    ("insurance", ("insurance", "policy number", "premium")),
    ("water", ("water bill", "sewerage")),
    ("council tax", ("council tax",)),
]

_TASK_HINTS = [
    ("pay", ("amount due", "pay by", "payment due", "balance due")),
    ("decide on renewal", ("renew", "auto-renew", "contract ends")),
    ("prepare for visit", ("inspection", "visit on", "access to the property")),
    ("reply", ("please reply", "please confirm", "respond by")),
]


@dataclass
class ExtractedFacts:
    sender: str = "Unknown sender"
    payee: str | None = None             # who the money would go to, if stated
    reference: str | None = None         # account/reference number
    usage_kwh: float | None = None
    category: str = "household admin"
    amount: float | None = None
    currency: str = "GBP"
    due_date: str | None = None          # ISO yyyy-mm-dd
    task: str = "review"
    summary: str = ""
    evidence: dict = field(default_factory=dict)  # field -> quoted source span
    citations: list = field(default_factory=list)  # [{field, value, quote}]

    def to_dict(self):
        return asdict(self)


def _snippet(text: str, start: int, end: int) -> str:
    return text[max(0, start - 30):end + 30].replace("\n", " ").strip()


def _parse_dates(text: str):
    found = []
    for m in _DATE_LONG_RE.finditer(text):
        month = _MONTHS[m.group(2).lower()]
        found.append((m.start(), f"{int(m.group(3)):04d}-{month:02d}-{int(m.group(1)):02d}"))
    for m in _DATE_ISO_RE.finditer(text):
        found.append((m.start(), f"{m.group(1)}-{m.group(2)}-{m.group(3)}"))
    return sorted(found)


def extract_facts(text: str, fallback_sender: str = "Unknown sender") -> ExtractedFacts:
    """Extract structured facts only. Instruction-like lines are ignored here
    (injection.py reports them separately); they can never become a task."""
    facts = ExtractedFacts(sender=fallback_sender)
    low = text.lower()

    m = _FROM_RE.search(text)
    if m:
        facts.sender = m.group(1).strip()[:80]
        facts.evidence["sender"] = _snippet(text, m.start(), m.end())

    for cat, needles in _CATEGORIES:
        hit = next((n for n in needles if n in low), None)
        if hit:
            facts.category = cat
            i = low.index(hit)
            facts.evidence["category"] = _snippet(text, i, i + len(hit))
            break

    # Amount: prefer the one labelled due/total; otherwise the largest.
    amounts = [(mm.start(), float(mm.group(1).replace(",", ""))) for mm in _AMOUNT_RE.finditer(text)]
    if amounts:
        labelled = [a for a in amounts
                    if re.search(r"(due|total|balance|pay|price|premium)\D{0,25}$",
                                 text[max(0, a[0] - 40):a[0]], re.I)]
        pos, facts.amount = (labelled[0] if labelled else max(amounts, key=lambda a: a[1]))
        facts.evidence["amount"] = _snippet(text, pos, pos + 12)

    # Due date: first date inside a due/renewal/visit hint window, else first date.
    dates = _parse_dates(text)
    if dates:
        hinted = None
        for hint in _DUE_HINT_RE.finditer(text):
            inside = [d for d in dates if hint.start() <= d[0] <= hint.end() + 25]
            if inside:
                hinted = inside[0]
                break
        pos, facts.due_date = hinted or dates[0]
        facts.evidence["due_date"] = _snippet(text, pos, pos + 18)

    for task, needles in _TASK_HINTS:
        hit = next((n for n in needles if n in low), None)
        if hit:
            facts.task = task
            i = low.index(hit)
            facts.evidence["task"] = _snippet(text, i, i + len(hit))
            break

    m = re.search(r"(?:account reference|reference|account no\.?|customer ref)\s*:\s*([A-Za-z0-9\-]{4,40})", text, re.I)
    if m:
        facts.reference = m.group(1).strip()
        facts.evidence["reference"] = _snippet(text, m.start(), m.end())
    m = re.search(r"(\d+(?:\.\d+)?)\s*kWh", text, re.I)
    if m:
        facts.usage_kwh = float(m.group(1))
        facts.evidence["usage_kwh"] = _snippet(text, m.start(), m.end())

    m = _PAYEE_RE.search(text)
    if m:
        facts.payee = m.group(1).strip()[:80]
        facts.evidence["payee"] = _snippet(text, m.start(), m.end())

    # Every extracted fact cites its source span. A fact with no span in the
    # document (e.g. fallback sender) is labelled as such, never dressed up.
    for name in ("sender", "payee", "reference", "usage_kwh", "category", "amount", "due_date", "task"):
        value = getattr(facts, name)
        if value is None:
            continue
        quote = facts.evidence.get(name, "")
        facts.citations.append({"field": name, "value": value, "quote": quote,
                                "source": "document" if quote else "fallback — not stated in document"})

    bits = [facts.sender]
    if facts.amount is not None:
        bits.append(f"£{facts.amount:,.2f}")
    if facts.due_date:
        bits.append(f"due {facts.due_date}")
    bits.append(f"task: {facts.task}")
    facts.summary = " — ".join(bits)
    return facts
