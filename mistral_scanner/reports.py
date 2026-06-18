from __future__ import annotations

import html
import json
from pathlib import Path

from mistral_scanner.engine import Finding, summarize_findings


DISCLAIMER = "This is only a theoretical representation of how Clause Mythos might work."
COPYRIGHT = "Copyright \u00a9 2026 kivitas"


def finding_dicts(findings: list[Finding]) -> list[dict]:
    return [finding.to_dict() for finding in findings]


def priority_findings(findings: list[Finding], limit: int = 20) -> list[Finding]:
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(findings, key=lambda f: (order.get(f.severity, 99), -float(getattr(f, "confidence", 0)), f.file, f.line))[:limit]


def executive_summary(findings: list[Finding]) -> list[str]:
    counts = summarize_findings(findings)
    zero_day = sum(1 for finding in findings if finding.category == "zero-day-risk")
    groups = len({finding.dedupe_group for finding in findings if finding.dedupe_group})
    return [
        "## Executive Summary",
        "",
        f"- Total findings: {counts['total']}",
        f"- Critical/high findings: {counts.get('critical', 0) + counts.get('high', 0)}",
        f"- Zero-day-class candidates: {zero_day}",
        f"- Deduplication groups: {groups}",
        "- Scanner confidence is evidence-based static confidence, not proof of exploitability.",
        "",
    ]


def developer_fix_list(findings: list[Finding]) -> list[str]:
    lines = ["## Developer Fix List", ""]
    for finding in priority_findings(findings, 30):
        lines.append(
            f"- [{finding.severity.upper()}] `{finding.file}:{finding.line}` - "
            f"{finding.title}; fix: {finding.suggestion}"
        )
    lines.append("")
    return lines


def evidence_appendix(findings: list[Finding]) -> list[str]:
    lines = ["## Evidence Appendix", ""]
    for index, finding in enumerate(priority_findings(findings, 80), start=1):
        lines.extend([
            f"### {index}. {finding.title}",
            "",
            f"- Severity: {finding.severity}",
            f"- Category: {finding.category}",
            f"- File: `{finding.file}`",
            f"- Line: {finding.line}",
            f"- Engine: {finding.engine}",
            f"- Confidence: {getattr(finding, 'confidence', 0):.2f}",
            f"- Evidence level: {getattr(finding, 'evidence_level', '')}",
            f"- Deduplication group: {getattr(finding, 'dedupe_group', '')}",
            f"- Occurrences: {getattr(finding, 'occurrences', 1)}",
            f"- Evidence: `{finding.evidence}`",
            "",
        ])
    return lines


def markdown_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    counts = summarize_findings(findings)
    lines = [
        "# Openmythos Report",
        "",
        COPYRIGHT,
        "",
        DISCLAIMER,
        "",
        f"Target: `{Path(target).expanduser()}`",
        "",
        f"Total findings: {counts['total']}",
        "",
    ]
    lines.extend(executive_summary(findings))
    if analysis:
        lines.extend(["## Openmythos Analysis", "", analysis, ""])
    lines.extend(developer_fix_list(findings))
    lines.extend(["| Severity | Category | File | Line | Finding |", "|---|---|---|---:|---|"])
    for finding in findings:
        lines.append(
            f"| {finding.severity} | {finding.category} | `{finding.file}` | {finding.line} | {finding.title} |"
        )
    lines.append("")
    lines.extend(evidence_appendix(findings))
    return "\n".join(lines)


def html_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    fix_items = "\n".join(
        f"<li><b>{html.escape(f.severity.upper())}</b> "
        f"<code>{html.escape(f.file)}:{f.line}</code> - {html.escape(f.title)}; "
        f"{html.escape(f.suggestion)}</li>"
        for f in priority_findings(findings, 30)
    )
    evidence_items = "\n".join(
        f"<li><b>{html.escape(f.title)}</b> "
        f"confidence={getattr(f, 'confidence', 0):.2f}, evidence={html.escape(getattr(f, 'evidence_level', ''))}, "
        f"group={html.escape(getattr(f, 'dedupe_group', ''))}, occurrences={getattr(f, 'occurrences', 1)}<br>"
        f"<code>{html.escape(f.file)}:{f.line}</code><br><code>{html.escape(f.evidence)}</code></li>"
        for f in priority_findings(findings, 80)
    )
    rows = "\n".join(
        "<tr>"
        f"<td>{html.escape(finding.severity)}</td>"
        f"<td>{html.escape(finding.category)}</td>"
        f"<td>{html.escape(finding.file)}</td>"
        f"<td>{finding.line}</td>"
        f"<td>{html.escape(finding.title)}</td>"
        f"<td>{html.escape(finding.suggestion)}</td>"
        "</tr>"
        for finding in findings
    )
    counts = summarize_findings(findings)
    analysis_block = f"<h2>Openmythos Analysis</h2><pre>{html.escape(analysis)}</pre>" if analysis else ""
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>Openmythos Report</title>
<style>
body {{ background: #c0c0c0; color: #000; font-family: Tahoma, Arial, sans-serif; }}
h1 {{ color: #800000; }}
.panel {{ border: 2px outset #fff; background: #d4d0c8; padding: 12px; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; }}
th, td {{ border: 1px solid #808080; padding: 6px; text-align: left; }}
th {{ background: #000080; color: #fff; }}
pre {{ white-space: pre-wrap; background: #fff; border: 1px solid #808080; padding: 8px; }}
</style>
</head>
<body>
<div class="panel">
<h1>{html.escape(COPYRIGHT)}</h1>
<p>{html.escape(DISCLAIMER)}</p>
<p><b>Target:</b> {html.escape(str(Path(target).expanduser()))}</p>
<p><b>Total findings:</b> {counts["total"]}</p>
<h2>Executive Summary</h2>
<ul>
<li>Critical/high findings: {counts.get("critical", 0) + counts.get("high", 0)}</li>
<li>Zero-day-class candidates: {sum(1 for finding in findings if finding.category == "zero-day-risk")}</li>
<li>Deduplication groups: {len({finding.dedupe_group for finding in findings if finding.dedupe_group})}</li>
<li>Static confidence is evidence score, not proof of exploitability.</li>
</ul>
{analysis_block}
<h2>Developer Fix List</h2>
<ul>{fix_items}</ul>
<table>
<thead><tr><th>Severity</th><th>Category</th><th>File</th><th>Line</th><th>Finding</th><th>Suggestion</th></tr></thead>
<tbody>
{rows}
</tbody>
</table>
<h2>Evidence Appendix</h2>
<ul>{evidence_items}</ul>
</div>
</body>
</html>
"""


def text_report(findings: list[Finding], target: str | Path, analysis: str = "") -> str:
    counts = summarize_findings(findings)
    lines = [
        "Openmythos Report",
        "=" * 40,
        COPYRIGHT,
        DISCLAIMER,
        "",
        f"Target: {Path(target).expanduser()}",
        f"Total findings: {counts['total']}",
        "",
    ]
    if analysis:
        lines.extend([
            "Openmythos Analysis",
            "-" * 20,
            analysis,
            ""
        ])
    lines.extend([
        "Executive Summary",
        "-" * 20,
        f"Critical/high: {counts.get('critical', 0) + counts.get('high', 0)}",
        f"Zero-day-class candidates: {sum(1 for finding in findings if finding.category == 'zero-day-risk')}",
        f"Deduplication groups: {len({finding.dedupe_group for finding in findings if finding.dedupe_group})}",
        ""
    ])
    lines.extend(["Developer Fix List", "-" * 20])
    for finding in priority_findings(findings, 30):
        lines.append(f"- {finding.severity.upper()} {finding.file}:{finding.line} {finding.title} | {finding.suggestion}")
    lines.append("")
    lines.extend([
        "Findings List",
        "-" * 20,
    ])
    for index, finding in enumerate(findings, start=1):
        lines.extend([
            f"{index}. {finding.title} [{finding.severity.upper()}]",
            f"   Category  : {finding.category}",
            f"   File      : {finding.file}",
            f"   Line      : {finding.line}",
            f"   Confidence: {getattr(finding, 'confidence', 0):.2f}",
            f"   Evidence level: {getattr(finding, 'evidence_level', '')}",
            f"   Group     : {getattr(finding, 'dedupe_group', '')}",
            f"   Occurs    : {getattr(finding, 'occurrences', 1)}",
            f"   Detail    : {finding.detail}",
            f"   Suggestion: {finding.suggestion}",
            f"   Evidence  : {finding.evidence}",
            ""
        ])
    return "\n".join(lines)


class SimplePDFWriter:
    def __init__(self):
        self.objects = []
        self.offsets = []
        self.buffer = bytearray()

    def add_object(self, content: bytes) -> int:
        obj_id = len(self.objects) + 1
        self.objects.append((obj_id, content))
        return obj_id

    def build(self) -> bytes:
        self.buffer.extend(b"%PDF-1.4\n")
        
        for obj_id, content in self.objects:
            self.offsets.append(len(self.buffer))
            self.buffer.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            self.buffer.extend(content)
            self.buffer.extend(b"\nendobj\n")
            
        xref_offset = len(self.buffer)
        self.buffer.extend(b"xref\n")
        self.buffer.extend(f"0 {len(self.objects) + 1}\n".encode("ascii"))
        self.buffer.extend(b"0000000000 65535 f \n")
        for offset in self.offsets:
            self.buffer.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
            
        self.buffer.extend(b"trailer\n")
        self.buffer.extend(f"<< /Size {len(self.objects) + 1} /Root 1 0 R >>\n".encode("ascii"))
        self.buffer.extend(b"startxref\n")
        self.buffer.extend(f"{xref_offset}\n".encode("ascii"))
        self.buffer.extend(b"%%EOF\n")
        return bytes(self.buffer)


def pdf_report(findings: list[Finding], target: str | Path, analysis: str = "") -> bytes:
    text_content = text_report(findings, target, analysis)
    
    pages = []
    current_page_lines = []
    
    def wrap_text(text: str, max_chars: int = 80) -> list[str]:
        words = text.split(" ")
        lines = []
        current_line = []
        for word in words:
            if "\n" in word:
                parts = word.split("\n")
                for i, part in enumerate(parts):
                    if i > 0:
                        lines.append(" ".join(current_line))
                        current_line = []
                    current_line.append(part)
            else:
                if sum(len(w) + 1 for w in current_line) + len(word) > max_chars:
                    lines.append(" ".join(current_line))
                    current_line = [word]
                else:
                    current_line.append(word)
        if current_line:
            lines.append(" ".join(current_line))
        return lines

    raw_lines = text_content.splitlines()
    wrapped_lines = []
    for line in raw_lines:
        if not line:
            wrapped_lines.append("")
        else:
            wrapped_lines.extend(wrap_text(line, 80))

    lines_per_page = 55
    for line in wrapped_lines:
        current_page_lines.append(line)
        if len(current_page_lines) >= lines_per_page:
            pages.append(current_page_lines)
            current_page_lines = []
    if current_page_lines:
        pages.append(current_page_lines)
        
    pdf = SimplePDFWriter()
    catalog_id = 1
    pages_tree_id = 2
    font_id = 3
    next_id = 4
    
    page_content_ids = []
    page_ids = []
    
    for page_lines in pages:
        stream_parts = [
            b"BT",
            b"/F1 10 Tf",
            b"12 TL",
            b"50 790 Td"
        ]
        for line in page_lines:
            escaped = (
                line.replace("\\", "\\\\")
                    .replace("(", "\\(")
                    .replace(")", "\\)")
            )
            encoded = escaped.encode("latin1", errors="replace")
            stream_parts.append(b"(" + encoded + b") Tj T*")
        stream_parts.append(b"ET")
        
        stream_bytes = b"\n".join(stream_parts)
        content_obj = f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii") + stream_bytes + b"\nendstream"
        
        content_id = next_id
        next_id += 1
        page_content_ids.append((content_id, content_obj))
        
        page_id = next_id
        next_id += 1
        page_ids.append(page_id)
        
    catalog_obj = f"<< /Type /Catalog /Pages {pages_tree_id} 0 R >>".encode("ascii")
    kids_str = " ".join(f"{pid} 0 R" for pid in page_ids)
    pages_tree_obj = f"<< /Type /Pages /Kids [{kids_str}] /Count {len(page_ids)} >>".encode("ascii")
    font_content = b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>"
    
    pdf.add_object(catalog_obj)
    pdf.add_object(pages_tree_obj)
    pdf.add_object(font_content)
    
    for i, page_id in enumerate(page_ids):
        content_id, content_bytes = page_content_ids[i]
        pdf.add_object(content_bytes)
        page_obj = f"<< /Type /Page /Parent {pages_tree_id} 0 R /MediaBox [0 0 595 842] /Contents {content_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> >>".encode("ascii")
        pdf.add_object(page_obj)
        
    return pdf.build()


def sarif_level(severity: str) -> str:
    return {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }.get(severity.lower(), "warning")


def sarif_report(findings: list[Finding], target: str | Path, analysis: str = "") -> dict:
    rules: dict[str, dict] = {}
    results = []
    for finding in findings:
        rule_id = f"{finding.engine}.{finding.category}.{finding.title}".replace(" ", "_")[:180]
        rules.setdefault(rule_id, {
            "id": rule_id,
            "name": finding.title,
            "shortDescription": {"text": finding.title},
            "fullDescription": {"text": finding.detail},
            "help": {"text": finding.suggestion},
            "properties": {
                "category": finding.category,
                "confidence": getattr(finding, "confidence", 0),
                "evidenceLevel": getattr(finding, "evidenceLevel", ""),
            },
        })
        results.append({
            "ruleId": rule_id,
            "level": sarif_level(finding.severity),
            "message": {
                "text": f"{finding.title}. {finding.detail} Fix: {finding.suggestion}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.file.replace("\\", "/")},
                    "region": {"startLine": max(1, int(finding.line or 1))},
                }
            }],
            "partialFingerprints": {
                "openmythosDeduplicationGroup": getattr(finding, "dedupe_group", ""),
            },
            "properties": {
                "severity": finding.severity,
                "category": finding.category,
                "engine": finding.engine,
                "confidence": getattr(finding, "confidence", 0),
                "evidenceLevel": getattr(finding, "evidenceLevel", ""),
                "occurrences": getattr(finding, "occurrences", 1),
                "evidence": finding.evidence,
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Openmythos",
                    "informationUri": "https://github.com/kivitas",
                    "rules": list(rules.values()),
                }
            },
            "originalUriBaseIds": {
                "SRCROOT": {"uri": Path(target).expanduser().resolve().as_uri() + "/"}
            },
            "invocations": [{
                "executionSuccessful": True,
                "properties": {"analysis": analysis[:4000]},
            }],
            "results": results,
        }],
    }


def write_report(
    path: str | Path,
    findings: list[Finding],
    target: str | Path,
    analysis: str = "",
    static_cycles: list[dict] | None = None,
    ai_cycles: list[dict] | None = None,
) -> Path:
    resolved = Path(path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    suffix = resolved.suffix.lower()
    if suffix == ".json":
        payload = {
            "copyright": COPYRIGHT,
            "disclaimer": DISCLAIMER,
            "target": str(Path(target).expanduser()),
            "summary": summarize_findings(findings),
            "executive_summary": executive_summary(findings),
            "developer_fix_list": [finding.to_dict() for finding in priority_findings(findings, 30)],
            "analysis": analysis,
            "static_cycles": static_cycles or [],
            "ai_cycles": ai_cycles or [],
            "findings": finding_dicts(findings),
        }
        resolved.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    elif suffix == ".sarif":
        resolved.write_text(json.dumps(sarif_report(findings, target, analysis), indent=2), encoding="utf-8")
    elif suffix in {".html", ".htm"}:
        resolved.write_text(html_report(findings, target, analysis), encoding="utf-8")
    elif suffix == ".txt":
        resolved.write_text(text_report(findings, target, analysis), encoding="utf-8")
    elif suffix == ".pdf":
        resolved.write_bytes(pdf_report(findings, target, analysis))
    else:
        resolved.write_text(markdown_report(findings, target, analysis), encoding="utf-8")
    return resolved
