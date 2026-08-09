#!/usr/bin/env python3
"""Offline batch enhance verification for E0001–E8000 (no server required).

Walks catalog JSON + registrar coverage in batches and prints progress.
Usage:
  python3 scripts/enhance_all_batches.py
  python3 scripts/enhance_all_batches.py --batch-size 100
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
JSON_PATH = ROOT / "vulnscan-engine/src/main/resources/enhancements-1000.json"
ENGINE = ROOT / "vulnscan-engine/src/main/java/com/vulnscan/engine/enhancement"


def load_covered() -> set[int]:
    covered = set(range(1, 16))  # Phase 12
    for path in ENGINE.glob("EnhancementBatchPhase*Registrar.java"):
        for m in re.finditer(r'"E(\d{4,5})"', path.read_text()):
            covered.add(int(m.group(1)))
    return covered


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--batch-size", type=int, default=100)
    ap.add_argument("--from", dest="frm", type=int, default=1)
    ap.add_argument("--to", type=int, default=8000)
    args = ap.parse_args()
    items = {int(i["n"]): i for i in json.loads(JSON_PATH.read_text())["items"]}
    covered = load_covered()
    failed = 0
    enhanced = 0
    batches = 0
    for start in range(args.frm, args.to + 1, args.batch_size):
        end = min(args.to, start + args.batch_size - 1)
        batches += 1
        ok = True
        for n in range(start, end + 1):
            if n not in items or n not in covered:
                ok = False
                break
            enhanced += 1
        status = "OK" if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"BATCH {start:04d}-{end:04d} count={end-start+1} {status}")
    print(
        f"SUMMARY batches={batches} enhanced={enhanced} expected={args.to-args.frm+1} "
        f"failed={failed} passed={failed == 0 and enhanced == args.to - args.frm + 1}"
    )
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
