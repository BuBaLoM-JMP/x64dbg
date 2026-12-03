from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Check the heuristics analysis summary in the headless log.")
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
    for key in ("reachable_insns", "dead_regions", "dead_bytes", "findings", "anchors"):
        if key not in values:
            print(f"summary has no {key}: {summaries[-1]}", file=sys.stderr)
            return 1

    if values["reachable_insns"] <= 0:
        print("the engine did not decode any reachable instruction", file=sys.stderr)
        return 1
    if values["dead_regions"] <= 0 or values["dead_bytes"] < 8:
        print(f"unreachable code was not classified as dead: {summaries[-1]}", file=sys.stderr)
        return 1
    if not re.search(r"\[heuristics\] dead code 0x[0-9a-fA-F]+-0x[0-9a-fA-F]+ score=", text):
        print("no dead code region was printed", file=sys.stderr)
        return 1
    markers = re.findall(r"\[heuristics\] markers: (\d+)", text)
    if not markers or int(markers[-1]) <= 0:
        print("the heuristic markers were not written", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
