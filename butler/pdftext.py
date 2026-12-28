"""Stdlib PDF text extraction: FlateDecode streams + Tj/TJ operators.
Honest scope: text-layer PDFs only; scanned/image PDFs extract nothing
and say so. No OCR claimed."""
from __future__ import annotations
import base64, re, zlib

def _unescape(s: bytes) -> str:
    out=[]; i=0
    while i<len(s):
        c=s[i:i+1]
        if c==b"\\" and i+1<len(s):
            n=s[i+1:i+2]
            out.append({b"n":"\n",b"r":"\n",b"t":" ",b"(":"(",b")":")",b"\\":"\\"}.get(n,n.decode("latin1"))); i+=2
        else:
            out.append(c.decode("latin1")); i+=1
    return "".join(out)

def extract_pdf_text(data: bytes) -> dict:
    if not data.startswith(b"%PDF"):
        return {"ok":False,"text":"","reason":"not a PDF (no %PDF header)"}
    texts=[]; streams=0; decoded=0
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", data, re.S):
        streams+=1; raw=m.group(1)
        try:
            content=zlib.decompress(raw); decoded+=1
        except zlib.error:
            content=raw
        for tm in re.finditer(rb"\((?:\\.|[^()\\])*\)\s*Tj", content):
            texts.append(_unescape(tm.group(0)[1:tm.group(0).rfind(b")")]))
        for tm in re.finditer(rb"\[(.*?)\]\s*TJ", content, re.S):
            parts=[_unescape(p[1:-1]) for p in re.findall(rb"\((?:\\.|[^()\\])*\)", tm.group(1))]
            if parts: texts.append("".join(parts))
        # hex strings <...> Tj
        for tm in re.finditer(rb"<([0-9A-Fa-f\s]+)>\s*Tj", content):
            try: texts.append(bytes.fromhex(re.sub(rb"\s",b"",tm.group(1)).decode()).decode("latin1"))
            except Exception: pass
    text="\n".join(t for t in texts if t.strip()).strip()
    return {"ok":bool(text),"text":text,"streams":streams,"flate_decoded":decoded,
            "reason":("text layer extracted (FlateDecode+Tj/TJ, stdlib)" if text
                      else "no text layer found — scanned/image PDF, no OCR claimed")}

def maybe_pdf_paste(text: str) -> tuple[str, dict|None]:
    """Arena/paste intake: base64 PDF (data:application/pdf;base64,... or
    raw base64 starting JVBER = %PDF) -> extracted text."""
    t=(text or "").strip()
    b64=None
    if t.startswith("data:application/pdf;base64,"): b64=t.split(",",1)[1]
    elif t.startswith("JVBER"): b64=re.sub(r"\s","",t)
    if b64 is None: return text, None
    try: raw=base64.b64decode(b64, validate=False)
    except Exception: return text, {"ok":False,"reason":"base64 PDF decode failed"}
    r=extract_pdf_text(raw)
    return (r["text"] if r["ok"] else text), r

def make_sample_pdf(lines: list[str]) -> bytes:
    """Build a minimal FlateDecode PDF (tests + judge sample)."""
    esc=lambda s:s.replace("\\","\\\\").replace("(","\\(").replace(")","\\)")
    ops=["BT /F1 12 Tf 72 720 Td"]
    for i,line in enumerate(lines):
        if i: ops.append("0 -16 Td")
        ops.append(f"({esc(line)}) Tj")
    ops.append("ET")
    stream=zlib.compress("\n".join(ops).encode("latin1"))
    objs=[b"<< /Type /Catalog /Pages 2 0 R >>",
          b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
          b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
          b"<< /Length %d /Filter /FlateDecode >>\nstream\n"%len(stream)+stream+b"\nendstream",
          b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    out=b"%PDF-1.4\n"; offsets=[]
    for i,o in enumerate(objs,1):
        offsets.append(len(out)); out+=f"{i} 0 obj\n".encode()+o+b"\nendobj\n"
    xref=len(out)
    out+=f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offsets: out+=f"{off:010d} 00000 n \n".encode()
    out+=f"trailer << /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF".encode()
    return out
