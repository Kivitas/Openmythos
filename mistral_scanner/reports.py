from __future__ import annotations

import hashlib
import html
import json
import os
import re
from collections import Counter
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile
from textwrap import TextWrapper, indent
from urllib.parse import quote_from_bytes

from mistral_scanner.engine import SEVERITY_ORDER, Finding, summarize_findings


DISCLAIMER = "This is only a theoretical representation of how Clause Mythos might work."
COPYRIGHT = "Copyright \u00a9 2026 kivitas"
FIX_LIST_LIMIT = 30
EVIDENCE_LIMIT = 80
MARKDOWN_ENTITIES = str.maketrans({char: f"&#{ord(char)};" for char in r"\`*_{}[]()<>#+!|~&"})
CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _visible_controls(value: str) -> str:
    return CONTROL_CHARACTERS.sub(lambda match: f"\\x{ord(match[0]):02x}", value)


def _single_line(value: str) -> str:
    return _visible_controls(value).replace("\r", r"\r").replace("\n", r"\n").replace("\t", r"\t")


def _markdown_value(value: str) -> str:
    return _single_line(value).translate(MARKDOWN_ENTITIES)


def _markdown_block(value: str) -> list[str]:
    longest_run = max((len(run) for run in re.findall(r"`+", value)), default=0)
    fence = "`" * max(3, longest_run + 1)
    return [fence, _visible_controls(value), fence, ""]


def finding_dicts(findings: list[Finding]) -> list[dict]:
    return [finding.to_dict() for finding in findings]


def priority_findings(findings: list[Finding], limit: int = 20) -> list[Finding]:
    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_ORDER.get(finding.severity.lower(), 99),
            -finding.confidence,
            finding.file,
            finding.line,
            finding.title,
        ),
    )[:limit]


def _category_counts(findings: list[Finding]) -> dict[str, int]:
    return dict(sorted(Counter(finding.category for finding in findings).items()))


def _summary_rows(findings: list[Finding]) -> list[tuple[str, str]]:
    counts = summarize_findings(findings)
    groups = {finding.dedupe_group for finding in findings if finding.dedupe_group}
    severity_mix = ", ".join(f"{name} {count}" for name, count in counts.items() if name != "total")
    category_mix = ", ".join(f"{name} {count}" for name, count in _category_counts(findings).items())
    return [
        ("Total findings", str(counts["total"])),
        ("Critical/high findings", str(counts["critical"] + counts["high"])),
        ("Severity breakdown", severity_mix),
        ("Category breakdown", category_mix or "None"),
        ("Zero-day-class candidates", str(sum(finding.category == "zero-day-risk" for finding in findings))),
        ("Deduplication groups", str(len(groups))),
    ]


def executive_summary(findings: list[Finding]) -> list[str]:
    return [
        "## Executive Summary",
        "",
        *(f"- {label}: {_markdown_value(value)}" for label, value in _summary_rows(findings)),
        "- Scanner confidence is evidence-based static confidence, not proof of exploitability.",
        "",
    ]


def developer_fix_list(findings: list[Finding]) -> list[str]:
    lines = ["## Developer Fix List", ""]
    if not findings:
        return lines + ["No findings to review.", ""]
    for finding in priority_findings(findings, FIX_LIST_LIMIT):
        lines.append(
            f"- **{_markdown_value(finding.severity.upper())}** "
            f"{_markdown_value(finding.file)}:{_markdown_value(str(finding.line))} — "
            f"{_markdown_value(finding.title)}. {_markdown_value(finding.suggestion)}"
        )
    lines.append("")
    if len(findings) > FIX_LIST_LIMIT:
        lines.extend([f"Showing the {FIX_LIST_LIMIT} highest-priority findings.", ""])
    return lines


def evidence_appendix(findings: list[Finding]) -> list[str]:
    lines = ["## Evidence Appendix", ""]
    if len(findings) > EVIDENCE_LIMIT:
        lines.extend([f"Showing evidence for the {EVIDENCE_LIMIT} highest-priority findings.", ""])
    for index, finding in enumerate(priority_findings(findings, EVIDENCE_LIMIT), start=1):
        lines.extend([
            f"### {index}. {_markdown_value(finding.title)}",
            "",
            f"- Severity: {_markdown_value(finding.severity)}",
            f"- Category: {_markdown_value(finding.category)}",
            f"- File: {_markdown_value(finding.file)}",
            f"- Line: {_markdown_value(str(finding.line))}",
            f"- Engine: {_markdown_value(finding.engine)}",
            f"- Confidence: {finding.confidence:.2f}",
            f"- Evidence level: {_markdown_value(finding.evidence_level)}",
            f"- Deduplication group: {_markdown_value(finding.dedupe_group)}",
            f"- Occurrences: {_markdown_value(str(finding.occurrences))}",
            f"- Detail: {_markdown_value(finding.detail)}",
            f"- Suggestion: {_markdown_value(finding.suggestion)}",
            "",
        ])
        if finding.evidence:
            lines.extend(["Evidence", "", *_markdown_block(finding.evidence)])
    return lines


def markdown_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    lines = [
        "# Openmythos Report",
        "",
        COPYRIGHT,
        "",
        DISCLAIMER,
        "",
        f"Target: {_markdown_value(str(Path(target).expanduser()))}",
        "",
    ]
    lines.extend(executive_summary(findings))
    if analysis:
        lines.extend(["## Openmythos Analysis", "", *_markdown_block(analysis)])
    lines.extend(developer_fix_list(findings))
    if findings:
        lines.extend(["## Findings", "", "| Severity | Category | File | Line | Finding |", "|---|---|---|---:|---|"])
        for finding in findings:
            cells = [finding.severity, finding.category, finding.file, str(finding.line), finding.title]
            lines.append("| " + " | ".join(_markdown_value(cell) for cell in cells) + " |")
        lines.append("")
        lines.extend(evidence_appendix(findings))
    return "\n".join(lines)


def html_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    fix_items = "\n".join(
        f"<li><strong>{html.escape(f.severity.upper())}</strong> "
        f"<code>{html.escape(_single_line(f.file))}:{html.escape(str(f.line))}</code> — {html.escape(f.title)}. "
        f"{html.escape(f.suggestion)}</li>"
        for f in priority_findings(findings, FIX_LIST_LIMIT)
    )
    evidence_items = "\n".join(
        f"<li><strong>{html.escape(f.title)}</strong> "
        f"<code>{html.escape(_single_line(f.file))}:{html.escape(str(f.line))}</code>"
        f"<p>{html.escape(f.detail)}</p>"
        f"<p>Engine: {html.escape(f.engine)} · Confidence: {f.confidence:.2f} · "
        f"Evidence level: {html.escape(f.evidence_level)} · "
        f"Group: {html.escape(f.dedupe_group)} · Occurrences: {html.escape(str(f.occurrences))}</p>"
        f"<pre><code>{html.escape(_visible_controls(f.evidence))}</code></pre></li>"
        for f in priority_findings(findings, EVIDENCE_LIMIT)
    )
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(finding.severity)}</td>"
        f"<td>{html.escape(finding.category)}</td>"
        f"<td><code>{html.escape(_single_line(finding.file))}</code></td>"
        f"<td>{html.escape(str(finding.line))}</td>"
        f"<td>{html.escape(finding.title)}</td>"
        f"<td>{html.escape(finding.suggestion)}</td>"
        "</tr>"
        for finding in findings
    )
    summary_items = "\n".join(
        f"<li>{label}: {html.escape(_single_line(value))}</li>"
        for label, value in _summary_rows(findings)
    )
    analysis_block = f"<h2>Openmythos Analysis</h2><pre>{html.escape(_visible_controls(analysis))}</pre>" if analysis else ""
    fix_list = f"<ul>{fix_items}</ul>" if fix_items else "<p>No findings to review.</p>"
    fix_note = f"<p>Showing the {FIX_LIST_LIMIT} highest-priority findings.</p>" if len(findings) > FIX_LIST_LIMIT else ""
    evidence_note = f"<p>Showing evidence for the {EVIDENCE_LIMIT} highest-priority findings.</p>" if len(findings) > EVIDENCE_LIMIT else ""
    findings_block = f"""<h2 id="findings">Findings</h2>
<div class="table-scroll" tabindex="0" role="region" aria-labelledby="findings">
<table>
<thead><tr><th scope="col">Severity</th><th scope="col">Category</th><th scope="col">File</th><th scope="col">Line</th><th scope="col">Finding</th><th scope="col">Suggestion</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
</div>
<h2>Evidence Appendix</h2>
{evidence_note}
<ol>{evidence_items}</ol>""" if findings else ""
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Openmythos Report</title>
<style>
body {{ background: #c0c0c0; color: #000; font-family: Tahoma, Arial, sans-serif; }}
h1 {{ color: #800000; }}
.panel {{ border: 2px outset #fff; background: #d4d0c8; padding: 12px; overflow-wrap: anywhere; }}
.table-scroll {{ overflow-x: auto; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; }}
th, td {{ border: 1px solid #808080; padding: 6px; text-align: left; }}
th {{ background: #000080; color: #fff; }}
pre {{ white-space: pre-wrap; background: #fff; border: 1px solid #808080; padding: 8px; }}
</style>
</head>
<body>
<main class="panel">
<h1>Openmythos Report</h1>
<p>{html.escape(COPYRIGHT)}</p>
<p>{html.escape(DISCLAIMER)}</p>
<p><b>Target:</b> {html.escape(_single_line(str(Path(target).expanduser())))}</p>
<h2>Executive Summary</h2>
<ul>
{summary_items}
<li>Static confidence is evidence score, not proof of exploitability.</li>
</ul>
{analysis_block}
<h2>Developer Fix List</h2>
{fix_list}
{fix_note}
{findings_block}
</main>
</body>
</html>
"""


def _text_field(label: str, value: str) -> str:
    content = indent(_visible_controls(value), "      ")
    return f"   {label}\n{content}"


def text_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    lines = [
        "Openmythos Report",
        "=" * 40,
        COPYRIGHT,
        DISCLAIMER,
        "",
        f"Target: {_single_line(str(Path(target).expanduser()))}",
        "",
    ]
    if analysis:
        lines.extend([
            "Openmythos Analysis",
            "-" * 20,
            _visible_controls(analysis),
            ""
        ])
    lines.extend([
        "Executive Summary",
        "-" * 20,
        *(f"{label}: {_single_line(value)}" for label, value in _summary_rows(findings)),
        ""
    ])
    lines.extend(["Developer Fix List", "-" * 20])
    for finding in priority_findings(findings, FIX_LIST_LIMIT):
        lines.append(
            f"- {_single_line(finding.severity.upper())} {_single_line(finding.file)}:{_single_line(str(finding.line))} "
            f"{_single_line(finding.title)} | {_single_line(finding.suggestion)}"
        )
    if not findings:
        return "\n".join([*lines, "No findings to review.", ""])
    if len(findings) > FIX_LIST_LIMIT:
        lines.append(f"Showing the {FIX_LIST_LIMIT} highest-priority findings.")
    lines.append("")
    lines.extend([
        "Findings List",
        "-" * 20,
    ])
    for index, finding in enumerate(findings, start=1):
        lines.extend([
            f"{index}. {_single_line(finding.title)} [{_single_line(finding.severity.upper())}]",
            f"   Category  : {_single_line(finding.category)}",
            f"   File      : {_single_line(finding.file)}",
            f"   Line      : {_single_line(str(finding.line))}",
            f"   Engine    : {_single_line(finding.engine)}",
            f"   Confidence: {finding.confidence:.2f}",
            f"   Evidence level: {_single_line(finding.evidence_level)}",
            f"   Group     : {_single_line(finding.dedupe_group)}",
            f"   Occurs    : {_single_line(str(finding.occurrences))}",
            _text_field("Detail", finding.detail),
            _text_field("Suggestion", finding.suggestion),
            _text_field("Evidence", finding.evidence),
            ""
        ])
    return "\n".join(lines)


class SimplePDFWriter:
    def __init__(self) -> None:
        self.objects: list[bytes] = []

    def add_object(self, content: bytes) -> int:
        self.objects.append(content)
        return len(self.objects)

    def build(self) -> bytes:
        buffer = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for obj_id, content in enumerate(self.objects, start=1):
            offsets.append(len(buffer))
            buffer.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            buffer.extend(content)
            buffer.extend(b"\nendobj\n")

        xref_offset = len(buffer)
        buffer.extend(f"xref\n0 {len(self.objects) + 1}\n".encode("ascii"))
        buffer.extend(b"0000000000 65535 f \n")
        for offset in offsets:
            buffer.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        buffer.extend(
            f"trailer\n<< /Size {len(self.objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        )
        return bytes(buffer)


def pdf_report(findings: list[Finding], target: str | Path, analysis: str = "") -> bytes:
    # Courier uses WinAnsi, so represent other characters with their Unicode escapes.
    content = text_report(findings, target, analysis).encode("cp1252", errors="backslashreplace").decode("cp1252")
    wrapper = TextWrapper(width=80, tabsize=4)
    wrapped_lines = []
    for line in content.splitlines():
        wrapped_lines.extend(wrapper.wrap(line) or [""])

    lines_per_page = 55
    pages = [
        wrapped_lines[start:start + lines_per_page]
        for start in range(0, len(wrapped_lines), lines_per_page)
    ]
    kids = " ".join(f"{5 + index * 2} 0 R" for index in range(len(pages)))

    pdf = SimplePDFWriter()
    pdf.add_object(b"<< /Type /Catalog /Pages 2 0 R >>")
    pdf.add_object(f"<< /Type /Pages /Kids [{kids}] /Count {len(pages)} >>".encode("ascii"))
    pdf.add_object(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    for lines in pages:
        stream_parts = [b"BT", b"/F1 10 Tf", b"12 TL", b"50 790 Td"]
        for line in lines:
            escaped = line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            stream_parts.append(b"(" + escaped.encode("cp1252") + b") Tj T*")
        stream_parts.append(b"ET")
        stream = b"\n".join(stream_parts)
        content_id = pdf.add_object(
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"
        )
        pdf.add_object(
            (
                "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842]"
                f" /Contents {content_id} 0 R /Resources << /Font << /F1 3 0 R >> >> >>"
            ).encode("ascii")
        )
    return pdf.build()


def sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }.get(severity.lower(), "warning")


def _sarif_rule_id(finding: Finding) -> str:
    identity = (finding.engine, finding.category, finding.title)
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", ".".join(identity))
    digest = hashlib.sha256(json.dumps(identity).encode("ascii")).hexdigest()[:16]
    return f"{slug[:163]}.{digest}"


def _sarif_artifact_location(file: str) -> dict[str, str]:
    windows_path = PureWindowsPath(file)
    if windows_path.is_absolute() and windows_path.drive:
        return {"uri": windows_path.as_uri()}
    path = Path(file)
    if path.is_absolute():
        return {"uri": path.as_uri()}
    uri = quote_from_bytes(os.fsencode(file.replace("\\", "/")), safe="/")
    return {"uri": uri, "uriBaseId": "SRCROOT"}


def sarif_report(findings: list[Finding], target: str | Path, analysis: str = "") -> dict:
    root = Path(target).expanduser().resolve()
    if root.is_file():
        root = root.parent
    root_uri = root.as_uri()
    if not root_uri.endswith("/"):
        root_uri += "/"

    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rule_id = _sarif_rule_id(finding)
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.detail},
            "help": {"text": finding.suggestion},
            "properties": {
                "category": finding.category,
            },
        })
        result = {
            "ruleId": rule_id,
            "level": sarif_level(finding.severity),
            "message": {
                "text": f"{finding.title}. {finding.detail} Fix: {finding.suggestion}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": _sarif_artifact_location(finding.file),
                    "region": {"startLine": max(1, int(finding.line or 1))},
                }
            }],
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
                "engine": finding.engine,
                "confidence": finding.confidence,
                "evidenceLevel": finding.evidence_level,
                "occurrences": finding.occurrences,
                "evidence": finding.evidence,
            },
        }
        if finding.dedupe_group:
            result["partialFingerprints"] = {"openmythosDeduplicationGroup": finding.dedupe_group}
        results.append(result)
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Openmythos",
                    "informationUri": "https://github.com/Kivitas/Openmythos",
                    "rules": list(rules.values()),
                }
            },
            "originalUriBaseIds": {
                "SRCROOT": {"uri": root_uri}
            },
            "invocations": [{
                "executionSuccessful": True,
                "properties": {"analysis": analysis[:4000]},
            }],
            "results": results,
        }],
    }


def _write_atomic(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(dir=path.parent, prefix=".openmythos-report-", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_report(
    path: str | Path,
    findings: list[Finding],
    target: str | Path,
    analysis: str = "",
    static_cycles: list[dict] | None = None,
    ai_cycles: list[dict] | None = None,
) -> Path:
    resolved = Path(path)
    suffix = resolved.suffix.lower()
    if suffix == ".pdf":
        content = pdf_report(findings, target, analysis)
    else:
        if suffix == ".json":
            payload = {
                "copyright": COPYRIGHT,
                "disclaimer": DISCLAIMER,
                "target": str(Path(target).expanduser()),
                "summary": summarize_findings(findings),
                "category_summary": _category_counts(findings),
                "executive_summary": executive_summary(findings),
                "developer_fix_list": finding_dicts(priority_findings(findings, FIX_LIST_LIMIT)),
                "analysis": analysis,
                "static_cycles": static_cycles or [],
                "ai_cycles": ai_cycles or [],
                "findings": finding_dicts(findings),
            }
            rendered = json.dumps(payload, indent=2)
        elif suffix == ".sarif":
            rendered = json.dumps(sarif_report(findings, target, analysis), indent=2)
        elif suffix in {".html", ".htm"}:
            rendered = html_report(findings, target, analysis)
        elif suffix == ".txt":
            rendered = text_report(findings, target, analysis)
        else:
            rendered = markdown_report(findings, target, analysis)
        content = rendered.encode("utf-8", errors="backslashreplace")
    _write_atomic(resolved, content)
    return resolved
