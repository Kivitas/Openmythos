"""Prepare bounded scanner metadata for defensive model-assisted review."""

from __future__ import annotations

import json
import math
import re
from collections import defaultdict, deque

from mistral_scanner.credentials import redact_credentials

MAX_PROMPT_FINDINGS = 24
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_EVIDENCE_ORDER = {
    "validated_static": 0, "artifact": 1, "line_evidence": 2,
    "pattern": 3, "weak_pattern": 4,
}
_EMAIL = re.compile(r"[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}")
_PERSONAL_NUMBER = re.compile(
    r"(?<!\w)(?:\d{3}-\d{2}-\d{4}|(?:\d[ -]?){12,18}\d|"
    r"(?:\+\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4})(?!\w)"
)
_ABSOLUTE_PATH = re.compile(r"(?<![\w:/])(?:[A-Za-z]:[\\/]|/|\\\\)[^\s\"'<>]+")
_SENSITIVE_CATEGORIES = {"sensitive", "privacy", "phishing"}


def safe_text(value: object, limit: int, *, multiline: bool = False) -> str:
    if not isinstance(value, str) or len(value) > 50_000:
        return ""
    text = redact_credentials(value)
    text = _EMAIL.sub("[redacted email]", text)
    text = _PERSONAL_NUMBER.sub("[redacted number]", text)
    text = _ABSOLUTE_PATH.sub("[redacted path]", text)
    text = "".join(
        char if char.isprintable() or (multiline and char == "\n") else " "
        for char in text
    ).strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1].rstrip() + "…"


def _relative_location(value: object) -> str:
    if not isinstance(value, str):
        return ""
    path = value.replace("\\", "/")
    if path.startswith("/") or ":" in path or ".." in path.split("/"):
        return ""
    return safe_text(path, 180)


def _positive_int(value: object, default: int) -> int:
    if type(value) is int:
        return value if value > 0 else default
    if isinstance(value, str) and len(value) < 16 and value.isascii() and value.isdecimal():
        return int(value) or default
    return default


def _confidence(value: object) -> float:
    try:
        confidence = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    return min(1.0, max(0.0, confidence)) if math.isfinite(confidence) else 0.0


def prepare_findings(findings: list[dict], *, include_evidence: bool = False) -> list[dict]:
    """Group repeated findings and interleave categories within each severity."""
    groups = defaultdict(list)
    for finding in findings:
        if finding.get("false_positive") is True:
            continue
        severity = str(finding.get("severity", "")).lower()
        category = safe_text(finding.get("category"), 40).lower() or "uncategorized"
        file = _relative_location(finding.get("file"))
        title = safe_text(finding.get("title"), 160) or "Unnamed finding"
        evidence_level = str(finding.get("evidence_level", "")).lower()
        row = {
            "severity": severity if severity in SEVERITY_ORDER else "unknown",
            "category": category,
            "file": file,
            "line": _positive_int(finding.get("line"), 0),
            "title": title,
            "confidence": _confidence(finding.get("confidence")),
            "evidence_level": evidence_level if evidence_level in _EVIDENCE_ORDER else "unspecified",
            "occurrences": min(_positive_int(finding.get("occurrences"), 1), 1_000_000),
            "suggestion": safe_text(finding.get("suggestion"), 220),
        }
        if include_evidence and category not in _SENSITIVE_CATEGORIES:
            evidence = safe_text(finding.get("evidence"), 220)
            if evidence:
                row["evidence"] = evidence
        group = finding.get("dedupe_group")
        if isinstance(group, str) and group:
            group_key = (category, group)
        elif file:
            group_key = (category, file, title)
        else:
            group_key = (category, title, row["line"])
        groups[group_key].append(row)

    def rank(row: dict) -> tuple:
        return (
            SEVERITY_ORDER.get(row["severity"], len(SEVERITY_ORDER)),
            _EVIDENCE_ORDER.get(row["evidence_level"], len(_EVIDENCE_ORDER)),
            -row["confidence"],
            row["file"],
            row["line"],
            row["category"],
            row["title"],
            row["suggestion"],
            row.get("evidence", ""),
        )

    representatives = []
    for rows in groups.values():
        representative = min(rows, key=rank)
        representative["occurrences"] = sum(row["occurrences"] for row in rows)
        representatives.append(representative)

    tiers = defaultdict(dict)
    for row in sorted(representatives, key=rank):
        buckets = tiers[row["severity"]]
        buckets.setdefault(row["category"], deque()).append(row)
    ordered = []
    for buckets in tiers.values():
        while buckets:
            for category in list(buckets):
                queue = buckets[category]
                ordered.append(queue.popleft())
                if not queue:
                    del buckets[category]
    return ordered


def format_evidence(findings: list[dict], *, limit: int = MAX_PROMPT_FINDINGS) -> str:
    """Render evidence as one bounded JSON record per finding."""
    if not findings:
        return "No findings available for this review."
    selected = findings[:max(0, min(limit, MAX_PROMPT_FINDINGS))]
    lines = [json.dumps(finding, ensure_ascii=False) for finding in selected]
    omitted = len(findings) - len(selected)
    if omitted:
        lines.append(f"{omitted} additional finding groups omitted from this pass.")
    return "\n".join(lines)
