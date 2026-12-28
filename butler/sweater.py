"""Deterministic fair-isle sweater generator.

The pattern is seeded by the receipt-ledger hash, so every household
gets its own sweater and the same ledger always knits the same one.
Pure SVG, no assets: download it, wear it (metaphorically)."""
from __future__ import annotations
import hashlib, html

PALETTES=[("#8f1111","#0d5c2e","#ffd400","#fff8e7"),("#1a237e","#ff00a8","#00bcd4","#fff176"),
          ("#4a0072","#b8860b","#76ff03","#fce4ec"),("#7a0c0c","#1a237e","#ff80bf","#e0f7fa")]

def sweater_svg(seed: str, width=720, height=520) -> str:
    digest=hashlib.sha256(str(seed).encode()).digest()
    pal=PALETTES[digest[0]%len(PALETTES)]
    cols,rows=24,14; cw=(width-160)/cols; rh=(height-170)/rows
    cells=[]
    for r in range(rows):
        for c in range(cols):
            b=digest[(r*cols+c)%len(digest)] ^ (r*31+c*17)
            # mirror horizontally: fair-isle symmetry
            mc=min(c,cols-1-c); b=digest[(r*cols+mc)%len(digest)] ^ (r*31+mc*17)
            colour=pal[b%len(pal)] if b%5 else pal[3]
            x=80+c*cw; y=90+r*rh
            if b%7==0:
                cells.append(f'<path d="M{x+cw/2:.0f} {y+2:.0f} L{x+cw-2:.0f} {y+rh/2:.0f} L{x+cw/2:.0f} {y+rh-2:.0f} L{x+2:.0f} {y+rh/2:.0f} Z" fill="{colour}"/>')
            else:
                cells.append(f'<rect x="{x:.0f}" y="{y:.0f}" width="{cw-1:.0f}" height="{rh-1:.0f}" fill="{colour}"/>')
    short=html.escape(str(seed)[:16])
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" role="img" '
      f'aria-label="Generated fair-isle sweater">'
      f'<rect width="{width}" height="{height}" fill="{pal[3]}"/>'
      # sleeves + body silhouette
      f'<path d="M80 90 L20 210 L90 240 L90 {height-60} L{width-90} {height-60} L{width-90} 240 L{width-20} 210 L{width-80} 90 '
      f'Q{width//2} 150 80 90 Z" fill="{pal[0]}"/>'
      + "".join(cells) +
      f'<text x="{width//2}" y="{height-24}" text-anchor="middle" font-family="monospace" font-size="15" fill="#211b33">'
      f'knitted from receipt {short}</text></svg>')
