from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral_scanner.engine import scan_path, summarize_findings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", default=".")
    parser.add_argument("--runs", type=int, default=3)
    args = parser.parse_args()

    times = []
    last_summary = {}
    for index in range(args.runs):
        start = time.perf_counter()
        findings = scan_path(args.path)
        elapsed = time.perf_counter() - start
        times.append(elapsed)
        last_summary = summarize_findings(findings)
        print(f"run={index + 1} seconds={elapsed:.4f} findings={last_summary['total']}")
    mean = sum(times) / len(times)
    print(f"mean_seconds={mean:.4f}")
    print(last_summary)


if __name__ == "__main__":
    main()
