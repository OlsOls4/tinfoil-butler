"""Hash-bound one-time approval codes.

Replaces the bare public demo PIN: a code is issued for the exact set
of pending drafts (bound to their content hash), expires in 10 minutes,
works once, and locks after 5 wrong attempts. Knowing a code from a
previous batch — or the old public PIN — approves nothing. In
production the code is delivered out-of-band (WorkOS AuthKit); in this
demo it is shown in the UI and labelled as such."""
from __future__ import annotations
import hashlib, secrets, time

TTL_SECONDS=600; MAX_ATTEMPTS=5; ISSUE_LIMIT=10

def draft_set_hash(drafts: list[dict], held: bool) -> str:
    parts=sorted(f"{d['id']}:{hashlib.sha256(str(d.get('draft','')).encode()).hexdigest()}"
                 for d in drafts if bool(d.get("hold"))==held and not d.get("filed"))
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:24] if parts else ""

class ApprovalCodes:
    def __init__(self, clock=time.time):
        self.clock=clock; self._codes={}; self._issued=[]
    def issue(self, drafts: list[dict]) -> dict:
        now=self.clock()
        self._issued=[t for t in self._issued if now-t<60]
        if len(self._issued)>=ISSUE_LIMIT:
            return {"ok":False,"reason":"rate limit: too many codes issued in the last minute"}
        self._issued.append(now); out={"ok":True,"expires_in":TTL_SECONDS,
          "delivery":"demo: shown here — production delivers out-of-band (WorkOS AuthKit)"}
        for label,held in (("code",False),("step_up_code",True)):
            bound=draft_set_hash(drafts,held)
            if not bound: out[label]=None; continue
            code="-".join(secrets.token_hex(2).upper() for _ in range(2))
            self._codes[label]={"hash":hashlib.sha256((code+bound).encode()).hexdigest(),
                                "bound":bound,"expires":now+TTL_SECONDS,"attempts":0,"used":False}
            out[label]=code; out[label+"_bound_to"]=bound
        return out
    def verify(self, label: str, code: str, drafts: list[dict]) -> dict:
        rec=self._codes.get(label)
        if not rec: return {"verified":False,"reason":"no code issued — issue one first"}
        if rec["used"]: return {"verified":False,"reason":"code already used (one-time)"}
        if self.clock()>rec["expires"]: return {"verified":False,"reason":"code expired — issue a fresh one"}
        if rec["attempts"]>=MAX_ATTEMPTS: return {"verified":False,"reason":"code locked after too many attempts"}
        bound=draft_set_hash(drafts, label=="step_up_code")
        if bound!=rec["bound"]:
            return {"verified":False,"reason":"drafts changed since the code was issued — code no longer matches"}
        rec["attempts"]+=1
        ok=secrets.compare_digest(hashlib.sha256((str(code).strip().upper()+bound).encode()).hexdigest(), rec["hash"])
        if ok: rec["used"]=True
        return {"verified":ok,"reason":"hash-bound one-time code accepted" if ok else "wrong code"}
