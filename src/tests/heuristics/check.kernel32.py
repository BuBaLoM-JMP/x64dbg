from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check the heuristics summary for a real Windows module.")
    parser.add_argument("--log", required=True)
    parser.add_argument("--userdir", required=True)
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--artifacts-dir", required=True)
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    log_path = Path(args.log)
    text = log_path.read_text(encoding="utf-8", errors="replace") if log_path.is_file() else ""

    summaries = re.findall(r"\[heuristics\] summary: (.+)", text)
    if not summaries:
        print("missing '[heuristics] summary' line", file=sys.stderr)
        return 1
    values = {key: int(value) for key, value in re.findall(r"(\w+)=(\d+)", summaries[-1])}
    if values.get("reachable_insns", 0) < 1000:
        print(f"too few reachable instructions in kernel32: {summaries[-1]}", file=sys.stderr)
        return 1
    if values.get("anchors", 0) < 100:
        print(f"too few anchors in kernel32: {summaries[-1]}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
