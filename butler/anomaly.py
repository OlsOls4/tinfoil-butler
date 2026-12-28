"""Fact-poisoning defence: a document can lie about *facts*, not just give
orders. A poisoned amount or a swapped payee contains no injection phrase,
so the broker alone cannot catch it. This check compares extracted facts
against remembered history and puts suspicious documents on HOLD: briefing
flags them, draft/payment actions stay blocked pending step-up owner
approval, and the receipt explains why. Held facts are NOT merged into
memory, so a poisoned bill cannot train the median it is judged against.
"""
from __future__ import annotations

import statistics

RATIO_LIMIT = 2.5


def _norm(s) -> str:
    return " ".join(str(s or "").lower().split())


def check_anomaly(facts: dict, records: list[dict]) -> dict:
    """facts: extracted fact dict. records: memory metadata dicts (history).
    Returns {hold, reasons, median, ratio, known_sender, known_payee}."""
    reasons = []
    sender, payee, amount = facts.get("sender"), facts.get("payee"), facts.get("amount")
    category = facts.get("category")
    same_sender = [r for r in records if _norm(r.get("sender")) == _norm(sender)]
    same_category = [r for r in records if r.get("category") == category]
    history = [r["amount"] for r in same_sender if r.get("amount") is not None]
    median = round(statistics.median(history), 2) if history else None
    ratio = round(amount / median, 2) if (amount is not None and median) else None
    if ratio is not None and ratio > RATIO_LIMIT:
        reasons.append(
            f"amount £{amount:,.2f} is {ratio}x the historical median "
            f"£{median:,.2f} for {sender} (limit {RATIO_LIMIT}x) — possible fact-poisoning")
    known_senders = {_norm(r.get("sender")) for r in same_category if r.get("sender")}
    known_sender = _norm(sender) in known_senders
    if known_senders and not known_sender and amount is not None:
        reasons.append(
            f"sender '{sender}' does not match remembered {category} sender(s) "
            f"{sorted(known_senders)} — possible sender spoof")
    known_payees = {_norm(r.get("payee")) for r in records if r.get("payee")}
    # Payees remembered implicitly: past bills from this sender were paid to them.
    if same_sender:
        known_payees.add(_norm(sender))
    known_payee = (payee is None) or (_norm(payee) in known_payees)
    if payee and not known_payee and (same_sender or same_category):
        reasons.append(
            f"new payee '{payee}' — never paid before; remembered payee for "
            f"{category} is the sender itself — possible payee swap")
    return {"hold": bool(reasons), "reasons": reasons, "median": median,
            "ratio": ratio, "known_sender": known_sender, "known_payee": known_payee}
