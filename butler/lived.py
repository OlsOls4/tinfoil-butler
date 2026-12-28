"""Lived-ledger status: only what this process can verify, plus
operator-configured Sprite facts (env/defaults, labelled as configured,
with the command to verify them on the Sprite)."""
from __future__ import annotations
import datetime, os, statistics

def next_automation_run(now=None, hour=7):
    now=now or datetime.datetime.now(datetime.timezone.utc)
    nxt=now.replace(hour=hour,minute=0,second=0,microsecond=0)
    if nxt<=now: nxt+=datetime.timedelta(days=1)
    return nxt

def lived_status(receipts, memory_records=0, environ=None, now=None):
    env=os.environ if environ is None else environ
    checkpoint=env.get("TINFOIL_SPRITE_CHECKPOINT","pre-council-batch")
    automation=env.get("TINFOIL_SPRITE_AUTOMATION","morning-briefing")
    nxt=next_automation_run(now)
    kinds={}
    for r in receipts: kinds[r.get("kind","?")]=kinds.get(r.get("kind","?"),0)+1
    first=receipts[0].get("at") if receipts else None
    return {
      "receipts_chained": len(receipts),
      "receipt_kinds": kinds,
      "memory_records": memory_records,
      "first_receipt_at": (datetime.datetime.fromtimestamp(first,datetime.timezone.utc).isoformat() if first else None),
      "sprite_checkpoint": {"label":checkpoint,
        "claim":"configured label — real Sprite checkpoint created 28 Dec 2026",
        "verify":"sprite-env checkpoint list"},
      "automation": {"name":automation,"schedule":"07:00 UTC daily",
        "next_run_utc":nxt.isoformat(),
        "claim":"configured — Sprite automation runs the morning briefing",
        "verify":"sprite-env automation list"},
      "honest":"receipts/memory counted live in this process; checkpoint/automation are operator-configured Sprite facts with verify commands, not probed from inside the app",
    }

def memory_timeline(records_meta, pinecone_matches=None):
    """Timeline from local memory metadata merged with Pinecone recall
    metadata (deduped), + next-bill forecast per sender (median amount,
    median interval). Forecast labelled estimate."""
    rows=[]; seen=set()
    def add(m,backend):
        if not isinstance(m,dict) or m.get("amount") is None: return
        key=(m.get("sender"),m.get("amount"),m.get("due_date"))
        if key in seen: return
        seen.add(key)
        rows.append({"sender":m.get("sender"),"category":m.get("category"),
                     "amount":m.get("amount"),"due_date":m.get("due_date"),
                     "payee":m.get("payee"),"backend":backend,
                     "synthetic_seed":bool(m.get("synthetic_seed"))})
    for m in records_meta: add(m,"local")
    for m in (pinecone_matches or []):
        add(m.get("metadata") if isinstance(m,dict) else None,"pinecone")
    rows.sort(key=lambda r:r["due_date"] or "")
    forecasts=[]
    by={}
    for r in rows: by.setdefault(r["sender"],[]).append(r)
    for sender,rs in by.items():
        if len(rs)<2: continue
        dates=[]
        for r in rs:
            try: dates.append(datetime.date.fromisoformat(str(r["due_date"])[:10]))
            except Exception: pass
        interval=None
        if len(dates)>=2:
            gaps=[(b-a).days for a,b in zip(sorted(dates),sorted(dates)[1:]) if (b-a).days>0]
            if gaps: interval=int(statistics.median(gaps))
        forecasts.append({"sender":sender,
          "forecast_amount":round(statistics.median([r["amount"] for r in rs]),2),
          "interval_days":interval,
          "next_due_estimate":((max(dates)+datetime.timedelta(days=interval)).isoformat()
                               if dates and interval else None),
          "basis":f"median of {len(rs)} remembered bills — estimate, not a bill"})
    return {"timeline":rows,"forecasts":forecasts,
            "backends":sorted({r["backend"] for r in rows})}
