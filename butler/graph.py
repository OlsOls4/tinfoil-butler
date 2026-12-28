"""Fraud graph / contradiction engine.

Documents that individually look plausible can contradict each other.
This builds a small entity graph (document - sender - payee - reference)
and names contradictions in plain English. Deterministic, no model:
same reference with different amount/payee, same usage different amount,
exact duplicates, and spoof clusters (lookalike senders / one category
arriving from several senders paying several payees)."""
from __future__ import annotations
import html, re
from difflib import SequenceMatcher

def _norm(s): return " ".join(str(s or "").lower().split())
def _money(n): return f"\u00a3{n:,.2f}" if isinstance(n,(int,float)) else str(n)

def build_graph(results: list[dict]) -> dict:
    nodes, edges, contradictions = {}, [], []
    def node(nid, kind, label, hold=False):
        nodes.setdefault(nid, {"id":nid,"kind":kind,"label":label,"hold":hold})
        if hold: nodes[nid]["hold"]=True
    docs=[]
    for r in results:
        f=r.get("facts") or {}; did="doc:"+str(r.get("id"))
        docs.append((r,f)); node(did,"document",r.get("title") or r.get("id"), bool(r.get("hold")))
        for kind,key in (("sender","sender"),("payee","payee"),("reference","reference")):
            if f.get(key):
                nid=f"{kind}:{_norm(f[key])}"; node(nid,kind,str(f[key]))
                edges.append({"from":did,"to":nid,"kind":kind})
    def contra(kind, severity, text, ids):
        contradictions.append({"kind":kind,"severity":severity,"text":text,"documents":ids})
    # same reference, different amount or payee
    by_ref={}
    for r,f in docs:
        if f.get("reference"): by_ref.setdefault(_norm(f["reference"]),[]).append((r,f))
    for ref,group in by_ref.items():
        if len(group)<2: continue
        amounts={f.get("amount") for _,f in group if f.get("amount") is not None}
        payees={_norm(f.get("payee") or f.get("sender")) for _,f in group}
        ids=[r["id"] for r,_ in group]
        if len(amounts)>1:
            contra("same_reference_different_amount","high",
              f"Same account reference ({group[0][1]['reference']}) but different amounts: "
              + " vs ".join(_money(a) for a in sorted(amounts)) + ". One of these bills is lying.", ids)
        if len(payees)>1:
            contra("same_reference_different_payee","high",
              f"Same account reference ({group[0][1]['reference']}) but the money would go to different payees: "
              + ", ".join(sorted(str(f.get('payee') or f.get('sender')) for _,f in group)) + ".", ids)
        if len(amounts)==1 and len(payees)==1 and len({f.get('due_date') for _,f in group})==1:
            contra("duplicate","medium",
              f"Duplicate: {len(group)} documents for reference {group[0][1]['reference']} ask for the same "
              f"{_money(next(iter(amounts)))} — paying both would double-pay.", ids)
    # same usage, different amount
    by_usage={}
    for r,f in docs:
        if f.get("usage_kwh") is not None: by_usage.setdefault(f["usage_kwh"],[]).append((r,f))
    for usage,group in by_usage.items():
        amounts={f.get("amount") for _,f in group if f.get("amount") is not None}
        if len(group)>1 and len(amounts)>1:
            contra("same_usage_different_amount","high",
              f"Same usage ({usage:g} kWh) billed at different amounts: "
              + " vs ".join(_money(a) for a in sorted(amounts)) + ". Identical usage cannot cost both.", [r["id"] for r,_ in group])
    # spoof cluster: lookalike sender names, or one category many senders/payees
    senders=sorted({str(f.get("sender")) for _,f in docs if f.get("sender")})
    for i,a in enumerate(senders):
        for b in senders[i+1:]:
            if _norm(a)!=_norm(b) and SequenceMatcher(None,_norm(a),_norm(b)).ratio()>=0.72:
                contra("spoof_cluster","high",
                  f"Lookalike senders: '{a}' and '{b}' are similar enough to be a spoof pair — check which one you actually pay.",
                  [r["id"] for r,f in docs if f.get("sender") in (a,b)])
    by_cat={}
    for r,f in docs: by_cat.setdefault(f.get("category"),[]).append((r,f))
    for cat,group in by_cat.items():
        ss={_norm(f.get("sender")) for _,f in group}; pp={_norm(f.get("payee")) for _,f in group if f.get("payee")}
        if cat and cat!="household admin" and len(group)>1 and len(ss)>1 and pp:
            contra("spoof_cluster","medium",
              f"{cat} documents arrive from {len(ss)} different senders and name a separate payee — a classic spoof cluster shape.",
              [r["id"] for r,_ in group])
    return {"nodes":list(nodes.values()),"edges":edges,"contradictions":contradictions,
            "summary":(f"{len(contradictions)} contradiction(s) across {len(docs)} documents"
                       if contradictions else f"No contradictions across {len(docs)} documents")}

def graph_svg(graph: dict, width=880, height=340) -> str:
    """Deterministic ledger-style SVG: documents left, entities right."""
    docs=[n for n in graph["nodes"] if n["kind"]=="document"]
    ents=[n for n in graph["nodes"] if n["kind"]!="document"]
    pos={}
    def place(items,x):
        if not items: return
        step=(height-60)/max(len(items),1)
        for i,n in enumerate(items): pos[n["id"]]=(x,40+step*i+step/2)
    place(docs,190); place(ents,width-210)
    bad={d for c in graph["contradictions"] for d in c["documents"]}
    out=[f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" aria-label="Fraud graph">',
         f'<rect width="{width}" height="{height}" fill="#ffffff"/>']
    for e in graph["edges"]:
        if e["from"] in pos and e["to"] in pos:
            x1,y1=pos[e["from"]]; x2,y2=pos[e["to"]]
            out.append(f'<line x1="{x1}" y1="{y1:.0f}" x2="{x2}" y2="{y2:.0f}" stroke="#ddd9e8" stroke-width="2"/>')
    for n in graph["nodes"]:
        if n["id"] not in pos: continue
        x,y=pos[n["id"]]; label=html.escape(str(n["label"]))[:34]
        danger=n.get("hold") or n["id"][4:] in bad
        fill="#b42318" if danger else "#211b33"
        anchor="end" if n["kind"]=="document" else "start"; tx=x-14 if anchor=="end" else x+14
        out.append(f'<circle cx="{x}" cy="{y:.0f}" r="7" fill="{fill}"/>'
                   f'<text x="{tx}" y="{y+5:.0f}" text-anchor="{anchor}" font-family="sans-serif" font-size="15" fill="#211b33">{label}</text>'
                   f'<text x="{tx}" y="{y+22:.0f}" text-anchor="{anchor}" font-family="sans-serif" font-size="11" fill="#59536b">{html.escape(n["kind"].upper())}</text>')
    out.append("</svg>"); return "".join(out)
