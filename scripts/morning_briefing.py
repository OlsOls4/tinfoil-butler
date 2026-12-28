#!/usr/bin/env python3
"""Cron morning briefing: same pipeline, no browser needed.

On the butler Sprite:  0 7 * * *  cd ~/tinfoil-butler && python3 scripts/morning_briefing.py >> briefing.log 2>&1

Memory + receipts persist in --state-dir (default ./state) across restarts;
each run appends a dated receipt to the ledger and a dated section to
briefing.txt (append, never overwrite — the lived-in history is the proof).
Deepgram, when configured, only reads the briefing aloud; it never approves.
"""
import argparse
import datetime
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from app import load_samples  # noqa: E402
from butler.pipeline import Butler  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description="Tinfoil Butler morning briefing")
    parser.add_argument("--state-dir",
                        default=os.environ.get("TINFOIL_STATE_DIR", "state"))
    parser.add_argument("--mode", choices=("reader", "butler"), default="butler")
    args = parser.parse_args()
    today = datetime.date.today().isoformat()
    butler = Butler(mode=args.mode, state_dir=args.state_dir)
    # Box inbox when configured (labelled sample fallback otherwise).
    run = butler.run(load_samples(), use_box_inbox=True)
    text = run["briefing"]["text"]
    receipt = butler.ledger.record(
        "morning_briefing",
        {"date": today, "mode": args.mode,
         "documents": len(run["results"]),
         "blocked_attempts": run["briefing"]["blocked_attempts"],
         "holds": run["briefing"]["holds"],
         "total_due": run["briefing"]["total_due"]})
    with open("briefing.txt", "a", encoding="utf-8") as fh:
        fh.write(f"\n=== Morning briefing {today} (receipt #{receipt['seq']} "
                 f"{receipt['hash']}) ===\n{text}\n")
    print(f"=== Morning briefing {today} (receipt #{receipt['seq']}) ===")
    print(text)
    if args.mode == "butler":
        voice = butler.read_aloud(run["briefing"]["voice_script"])
        if voice["live"] and voice["audio"]:
            with open("briefing-audio.mp3", "wb") as fh:
                fh.write(voice["audio"])
            print(f"\n[Deepgram read-aloud only: {voice['mode']}; "
                  f"audio written to briefing-audio.mp3]")
        else:
            print(f"\n[Deepgram read-aloud only: {voice['mode']}]")
    else:
        print("\n[reader mode: no gateway calls made]")


if __name__ == "__main__":
    main()
