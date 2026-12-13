from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from mistral_scanner.engine import SEVERITY_ORDER, scan_path_with_cycles, summarize_findings
from mistral_scanner.reports import write_report


def _positive_integer(raw: str) -> int:
    value = int(raw)
    if value < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def _terminal_text(value: str) -> str:
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in value)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Review a local file or folder with Openmythos static checks.")
    parser.add_argument("path", type=Path, help="file or folder to review")
    parser.add_argument("--format", choices=("text", "json"), default="text", help="stdout format")
    parser.add_argument("--output", type=Path, help="write a separate report using the filename extension")
    parser.add_argument("--no-cache", action="store_true", help="scan without reading or writing the findings cache")
    parser.add_argument("--workers", type=_positive_integer, help="maximum number of scan workers")
    parser.add_argument("--fail-on", choices=tuple(SEVERITY_ORDER), help="exit 1 if a finding meets this severity or higher")
    parser.add_argument("--trust-project-rules", action="store_true", help="enable custom regex rules from a trusted project's .openmythos.toml")
    parser.add_argument("--git-forensics", action="store_true", help="include Git blame metadata for a trusted local repository")
    args = parser.parse_args(argv)

    try:
        target = args.path.expanduser().resolve(strict=True)
        if not (target.is_file() or target.is_dir()):
            parser.error("path must be a regular file or folder")
        output = args.output.expanduser().resolve() if args.output else None
        if output == target:
            parser.error("output path must differ from the scan target")
        result = scan_path_with_cycles(
            target,
            use_cache=not args.no_cache,
            workers=args.workers,
            allow_custom_rules=args.trust_project_rules,
            git_forensics=args.git_forensics,
        )
        cycles = [cycle.to_dict() for cycle in result.cycles]
        if output:
            written = write_report(output, result.findings, target, static_cycles=cycles)
            print(f"report={_terminal_text(str(written))}", file=sys.stderr)
    except (OSError, RuntimeError) as exc:
        parser.error(_terminal_text(str(exc)))

    summary = summarize_findings(result.findings)
    if args.format == "json":
        print(json.dumps({
            "summary": summary,
            "findings": [finding.to_dict() for finding in result.findings],
            "scanned_files": result.scanned_files,
            "cache_hits": result.cache_hits,
        }, indent=2))
    else:
        print(" ".join(f"{key}={summary[key]}" for key in ("total", *SEVERITY_ORDER)))
        for finding in result.findings:
            print(_terminal_text(
                f"{finding.severity.upper()} {finding.category} {finding.file}:{finding.line} {finding.title}"
            ))

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        return int(any(summary[severity] and rank <= threshold for severity, rank in SEVERITY_ORDER.items()))
    return 0
