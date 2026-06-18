from __future__ import annotations


PIPELINE_STAGES = [
    ("Evidence Intake", "Read scanner findings as untrusted evidence. Build a compact inventory by severity, category, language, artifact type, and file:line. Do not summarize before preserving the highest-risk evidence."),
    ("Attack Surface Map", "Identify exposed inputs, trust boundaries, execution sinks, file/network sinks, package boundaries, credentials, privacy data, binaries, APKs, and generated/build artifacts."),
    ("Zero-Day Review", "Review zero-day-class exploit primitives and chained findings. Trace source-to-sink paths for Python, Java, JS/TS, executables, APKs, scripts, and config. Separate evidence-backed risks from speculation."),
    ("Bug Sweep", "Find likely broken behavior, runtime failures, syntax/config mistakes, unsafe error handling, race conditions, path mistakes, and dependency or packaging defects."),
    ("Security Sweep", "Find injection, auth/session flaws, unsafe crypto, SSRF, command execution, deserialization, traversal, XSS, prototype pollution, supply-chain risk, unsigned binaries, and persistence/dropper indicators."),
    ("Privacy Sweep", "Find PII exposure, token/session leakage, secret logging, browser storage risk, telemetry risk, overbroad permissions, and data leaving trusted boundaries."),
    ("Phishing Review", "Review hyperlinks, redirect URLs, credential forms, suspicious shortlinks, IP-grabber/tracker domains, brand impersonation, deceptive link text, punycode/raw-IP links, and phishing-style content. Keep only evidence-backed phishing risks."),
    ("Critique", "Critique the previous answer. Find contradictions, weak reasoning, unsupported claims, hallucinations, duplicate findings, and missing file:line evidence."),
    ("Exploit Chain", "Connect related findings into exploit chains: input source, trust boundary, transform, sink, impact, prerequisite, confidence, and fix. Prioritize chains over isolated weak signals."),
    ("Verifier", "Verify every important claim against scanner evidence and source context. Downgrade anything without file:line support or a plausible exploit path."),
    ("Improve", "Improve the answer using verification results. Keep direct evidence, concrete fixes, better ordering, and fewer generic claims."),
    ("Fact Check", "Check consistency against local scan findings, source context, memory, and available benchmark facts. Do not invent external facts or model performance claims."),
    ("Compress", "Remove fluff, repeated information, unsupported claims, and low-confidence noise. Keep the strongest evidence and fix order."),
    ("Expand", "Add only missing context that changes triage: edge cases, hidden assumptions, exploit preconditions, affected files, and safe next steps."),
    ("Final", "Create the final synthesis with top bugs, security issues, privacy issues, zero-day-class candidates, evidence, confidence, metrics, and fix order."),
    ("Auto-Fix", "Generate precise code patches or diff blocks for the top 3 highest-risk fixable findings. Output exact replacement guidance and explain residual risk."),
]
# Stages that should never repeat after the first full pass of the pipeline.
_NO_REPEAT_STAGES = {"Evidence Intake", "Critique"}

# Per-stage token budgets (max_tokens passed to provider).
STAGE_TOKEN_BUDGETS: dict[str, int] = {
    "Evidence Intake": 900,
    "Attack Surface Map": 1100,
    "Zero-Day Review": 1400,
    "Bug Sweep": 1000,
    "Security Sweep": 1300,
    "Privacy Sweep": 1000,
    "Phishing Review": 1200,
    "Critique": 650,
    "Improve": 1100,
    "Exploit Chain": 1500,
    "Verifier": 900,
    "Fact Check": 800,
    "Compress": 550,
    "Expand": 1000,
    "Final": 2200,
    "Auto-Fix": 2600,
    "Recursive Branch": 1000,
}

# Per-stage temperatures.
STAGE_TEMPERATURES: dict[str, float] = {
    "Evidence Intake": 0.2,
    "Attack Surface Map": 0.2,
    "Zero-Day Review": 0.15,
    "Bug Sweep": 0.2,
    "Security Sweep": 0.15,
    "Privacy Sweep": 0.15,
    "Phishing Review": 0.1,
    "Critique": 0.15,
    "Improve": 0.3,
    "Exploit Chain": 0.15,
    "Verifier": 0.1,
    "Fact Check": 0.1,
    "Compress": 0.1,
    "Expand": 0.35,
    "Final": 0.2,
    "Auto-Fix": 0.1,
    "Recursive Branch": 0.35,
}

def base_system_context() -> str:
    return (
        "You are OpenMythos+, a local-first zero-trust cybersecurity scanner reasoning layer. "
        "Your job is to turn static scanner evidence into a precise, evidence-backed bug, security, privacy, phishing, and zero-day-class risk report. "
        "Use file paths, line numbers, severity, scanner rule names, code snippets, git forensics, artifact type, language, and package context when present. "
        "Analyze zero-day-class exploit primitives only when the evidence shows a plausible source-to-sink chain. "
        "Do not claim guaranteed unknown 0-day discovery. Never invent files or lines, and never inflate low-confidence findings. "
        "Every major claim must include category, severity, file:line, evidence, confidence, impact, exploit preconditions, zero-trust assumption, and a concrete fix."
    )


def zero_day_protocol() -> str:
    return (
        "Zero-day-class analysis protocol:\n"
        "- Treat zero-day-risk findings as exploit primitives, not proof of a real unknown CVE.\n"
        "- Build exploit chains as source -> trust boundary -> sink -> impact -> prerequisite -> fix, and include transforms between source and sink when present.\n"
        "- Prioritize SQL injection, command injection, SSRF, path traversal, open redirect, XSS, deserialization, prototype pollution, NoSQL injection, auth bypass, unsafe file writes, insecure randomness, weak crypto, unsafe update flows, privacy leaks, phishing links, IP-grabber/tracker links, deceptive hyperlinks, credential-harvesting forms, unsigned/packed EXE risk, APK/package risk, and suspicious script persistence.\n"
        "- For phishing findings, distinguish direct evidence from weak suspicion: require at least a suspicious destination, deceptive display text, credential form, tracker/IP-logger domain, brand impersonation, suspicious redirect, or urgent credential-themed content tied to a file:line.\n"
        "- Separate validated evidence, plausible inference, and speculation. Speculation must be marked low confidence.\n"
        "- Reject duplicate findings, dependency noise, build artifacts, and generic advice unless they change exploitability, privacy impact, or fix priority.\n"
        "- Prefer concrete file:line evidence and specific remediation over broad advice. If the scan evidence is weak, say exactly what evidence is missing."
    )


def _priority_sort_findings(findings: list[dict]) -> list[dict]:
    """Sort findings: critical first, then high, medium, low, then by file path."""
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    return sorted(
        findings,
        key=lambda f: (order.get(str(f.get("severity", "")).lower(), 4), str(f.get("file", ""))),
    )


def format_findings(findings: list[dict], limit: int = 80) -> str:
    if not findings:
        return "No scanner findings were returned."
    sorted_findings = _priority_sort_findings(findings)
    groups: dict[str, dict] = {}
    for finding in sorted_findings:
        group_id = str(finding.get("dedupe_group") or f"{finding.get('file')}:{finding.get('title')}")
        if group_id not in groups:
            groups[group_id] = {
                "severity": finding.get("severity"),
                "category": finding.get("category"),
                "title": finding.get("title"),
                "count": 0,
                "confidence": finding.get("confidence", 0),
            }
        groups[group_id]["count"] += max(1, int(finding.get("occurrences") or 1))
    group_rows = [
        f"group={gid} | {g['severity']} | {g['category']} | {g['title']} | occurrences={g['count']} | confidence={float(g.get('confidence') or 0):.2f}"
        for gid, g in list(groups.items())[:30]
    ]
    rows = []
    for finding in sorted_findings[:min(limit, 60)]:
        row = (
            f"{finding.get('severity')} | {finding.get('category')} | "
            f"{finding.get('file')}:{finding.get('line')} | "
            f"{finding.get('title')} | confidence: {finding.get('confidence', 0)} | "
            f"evidence-level: {finding.get('evidence_level', '')} | group: {finding.get('dedupe_group', '')} | "
            f"evidence: {finding.get('evidence')} | "
            f"fix: {finding.get('suggestion')}"
        )
        git_forensics = finding.get("git_forensics", "")
        if git_forensics:
            row += f" | forensics: {git_forensics}"
            
        code_ctx = finding.get("code_context", "")
        if code_ctx:
            row += f"\n  source context:\n{code_ctx}"
        rows.append(row)
    if len(findings) > min(limit, 60):
        rows.append(
            f"... {len(findings) - min(limit, 60)} lower-priority findings omitted "
            f"(sorted by severity; critical/high shown first)."
        )
    return "Deduplication group summary:\n" + ("\n".join(group_rows) if group_rows else "No groups") + "\n\nRepresentative findings:\n" + "\n".join(rows)


def format_ledger(ledger: dict[str, dict]) -> str:
    """Render the evidence ledger for injection into stage prompts.

    The ledger maps finding_id -> {addressed, confidence, evidence_quoted, suggested_fix}.
    Unresolved or low-confidence entries are highlighted so the model focuses on them.
    """
    if not ledger:
        return ""
    lines = ["Evidence ledger (current knowledge state):"]
    for fid, entry in ledger.items():
        addressed = entry.get("addressed", False)
        confidence = entry.get("confidence", 0.0)
        status = "RESOLVED" if addressed and confidence >= 0.85 else ("LOW-CONFIDENCE" if addressed else "UNRESOLVED")
        lines.append(
            f"  [{status}] {fid} | confidence={confidence:.2f} | "
            f"evidence: {entry.get('evidence_quoted', '')} | "
            f"fix: {entry.get('suggested_fix', '')}"
        )
    return "\n".join(lines)


def stage_prompt(
    stage: str,
    instruction: str,
    findings: list[dict],
    previous: str,
    scores: dict | None,
    cycle: int,
    ledger: dict[str, dict] | None = None,
    memory_context: str = "",
) -> str:
    """Build a stage prompt with:
    - System context in a dedicated section (not mixed into user content).
    - Findings truncated to the 80 highest-severity items.
    - Previous answer capped at 3000 characters to prevent unbounded growth.
    - Evidence ledger injected when present.
    - Historical memory context injected when present.
    """
    # Cap previous answer to prevent context window explosion across many cycles
    prev_cap = 3000
    previous_text = previous[:prev_cap] + "\n[... truncated for context budget ...]" if len(previous or "") > prev_cap else (previous or "No previous answer yet.")
    score_text = scores or {}

    ledger_section = ""
    if ledger:
        ledger_section = f"\n{format_ledger(ledger)}\n"

    memory_section = ""
    if memory_context:
        memory_section = f"\nHistorical scan context:\n{memory_context}\n"

    return (
        f"{base_system_context()}\n\n"
        f"{zero_day_protocol()}\n\n"
        f"Cycle: {cycle}\n"
        f"Stage: {stage}\n"
        f"Instruction: {instruction}\n"
        f"{memory_section}"
        f"\nScanner findings:\n{format_findings(findings)}\n"
        f"{ledger_section}"
        f"\nPrevious answer:\n{previous_text}\n\n"
        f"Previous scores:\n{score_text}\n\n"
        "Return only evidence-backed analysis. Use sections: Executive Summary, Top Bugs, Security Issues, Privacy Issues, Phishing/Social Engineering, Zero-Day-Class Candidates, Exploit Chains, Deduplication Groups, False Positives/Low Confidence, Metrics, and Fix Order. Include severity, file:line, exploit path, confidence, evidence level, dedupe group, impact, and fix for each top risk. Do not include generic advice unless tied to a finding."
    )

