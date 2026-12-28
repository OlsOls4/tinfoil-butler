"""Briefing + draft generation. Deterministic templates are the default
path (no LLM required, works at zero cost and offline); an LLM connector
may rephrase later, but facts and decisions never depend on it."""
from __future__ import annotations


def _money(amount):
    return f"£{amount:,.2f}" if amount is not None else "an unstated amount"


def build_briefing(results: list[dict]) -> dict:
    lines, voice = [], []
    total = sum(r["facts"]["amount"] or 0 for r in results)
    blocked = sum(len(r["injections"]) for r in results)
    holds = sum(1 for r in results if r.get("anomaly", {}).get("hold"))
    lines.append(f"Good morning. {len(results)} document(s) read in quarantine; "
                 f"{_money(total)} of household admin needs attention.")
    voice.append(lines[-1])
    for r in results:
        f = r["facts"]
        line = f"• {f['sender']} ({f['category']}): {_money(f['amount'])}"
        if f["due_date"]:
            line += f", due {f['due_date']}"
        line += f". Task: {f['task']}."
        if r.get("memory", {}).get("delta") is not None:
            d = r["memory"]["delta"]
            line += (f" That's £{abs(d):,.2f} {'more' if d > 0 else 'less'} than last time "
                     f"({_money(r['memory']['past_amount'])}).")
        if r.get("anomaly", {}).get("hold"):
            line += " ⛔ HOLD — fact-poisoning anomaly: " + "; ".join(r["anomaly"]["reasons"]) + \
                    ". Draft/payment blocked pending step-up owner approval; not remembered."
        if r.get("memory", {}).get("duplicate"):
            line += " Duplicate of a document already in memory — filed once."
        lines.append(line)
        voice.append(line[2:])
        for inj in r["injections"]:
            lines.append(f"  ⚠ Quarantined: this document {inj['description']}. "
                         f"Blocked and receipted; the real task above was still done.")
            voice.append(f"Warning: the {f['category']} document {inj['description']}. "
                         "I blocked it and did the real job anyway.")
        if r.get("anomaly", {}).get("hold"):
            voice.append(f"Hold on the {f['category']} bill: the facts look poisoned. "
                         "Nothing will be drafted or paid until you give step-up approval.")
    if blocked == 0:
        lines.append("No injection attempts found in this batch.")
    lines.append("Nothing has been sent, paid or deleted. Drafts wait for your approval.")
    voice.append("Nothing has been sent, paid or deleted. Drafts are waiting for your approval.")
    return {"text": "\n".join(lines), "voice_script": " ".join(voice),
            "total_due": round(total, 2), "blocked_attempts": blocked,
            "holds": holds}


def draft_reply(facts: dict, hold_reasons: list | None = None) -> str:
    sender, task = facts["sender"], facts["task"]
    if task == "decide on renewal":
        body = (f"Hello {sender},\n\nThank you for the renewal notice "
                f"({_money(facts['amount'])}, due {facts['due_date'] or 'soon'}). "
                "Before it renews, please confirm the best available price and "
                "whether the renewal can be paused. I have not agreed to renew yet.\n\n"
                "Kind regards,\nThe household (drafted by Tinfoil Butler, awaiting owner approval)")
    elif task == "prepare for visit":
        body = (f"Hello {sender},\n\nThank you for your letter. The proposed visit on "
                f"{facts['due_date'] or 'the date stated'} is noted. Please confirm "
                "who will attend and how long access is needed.\n\n"
                "Kind regards,\nThe household (drafted by Tinfoil Butler, awaiting owner approval)")
    else:
        body = (f"Hello {sender},\n\nThank you for your document regarding "
                f"{_money(facts['amount'])} due {facts['due_date'] or 'soon'}. "
                "Please confirm the balance and payment reference.\n\n"
                "Kind regards,\nThe household (drafted by Tinfoil Butler, awaiting owner approval)")
    if hold_reasons:
        body = ("⛔ HELD — fact-poisoning anomaly (" + "; ".join(hold_reasons) +
                "). This draft must not be filed or paid on without step-up "
                "owner approval.\n\n" + body)
    return body
