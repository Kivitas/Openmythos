from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral_scanner.engine import scan_path, summarize_findings
from mistral_scanner.reports import write_report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("path")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--output", default=None)
    args = parser.parse_args()

    findings = scan_path(args.path)
    summary = summarize_findings(findings)
    if args.output:
        written = write_report(args.output, findings, args.path)
        print(f"report={written}")
    if args.format == "json":
        print(json.dumps({"summary": summary, "findings": [finding.to_dict() for finding in findings]}, indent=2))
        return
    print(f"total={summary['total']} critical={summary['critical']} high={summary['high']} medium={summary['medium']} low={summary['low']}")
    for finding in findings:
        print(f"{finding.severity.upper()} {finding.category} {finding.file}:{finding.line} {finding.title}")


if __name__ == "__main__":
    main()
