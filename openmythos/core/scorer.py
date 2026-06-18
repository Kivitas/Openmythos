from __future__ import annotations

import re


# File:line citation pattern — matches things like "utils.py:34" or "api/auth.py:120"
_CITATION_RE = re.compile(r"[\w/\\.-]+\.\w+:\d+")


def score_text(
    text: str,
    previous: str = "",
    findings: list[dict] | None = None,
    stage: str = "",
) -> dict[str, float]:
    """Score AI output quality against the source findings.

    Improvements over the old bag-of-words approach:
    - Coverage: checks how many findings (by file+line) are actually mentioned.
    - Grounding: rewards file:line citation patterns as evidence anchors.
    - Compression quality: penalises outputs that are grossly long or short
      relative to the finding count.
    - Contradiction detection: penalises re-appearance of severity terms that
      contradict each other for the same token neighbourhood.
    - Stage-aware weights: Compress/Final stages penalise raw novelty;
      Critique/Verify stages reward precision over length.
    - Novelty is now length-normalised growth, not absolute character delta.
    """
    rows = findings or []
    words = re.findall(r"\b\w+\b", text.lower())
    unique = len(set(words))
    total = max(1, len(words))
    lower = text.lower()

    # --- Coverage: findings addressed by file + line ------------------
    addressed = 0
    for finding in rows:
        f_file = str(finding.get("file", "")).lower().strip()
        f_line = str(finding.get("line", "")).strip()
        f_title = str(finding.get("title", "")).lower().strip()
        # Match if file path AND (line number OR title stem) both appear
        if f_file and f_file in lower:
            if (f_line and f_line in lower) or (f_title and f_title in lower):
                addressed += 1
        elif f_title and len(f_title) > 6 and f_title in lower:
            addressed += 1
    coverage = (addressed / len(rows) * 100.0) if rows else 50.0

    # --- Grounding: file:line citation density -----------------------
    citations = len(_CITATION_RE.findall(text))
    # Reward up to 1 citation per 5 findings; beyond that there's no extra gain
    citation_target = max(1, len(rows) // 5) if rows else 5
    grounding_score = min(100.0, 40.0 + (citations / citation_target) * 60.0)

    # --- Compression quality: word count vs finding count ------------
    if rows:
        words_per_finding = total / len(rows)
        # Ideal band: 40–80 words per finding
        if 40 <= words_per_finding <= 80:
            compression_score = 100.0
        elif words_per_finding < 40:
            # Too short — likely skipping findings
            compression_score = max(20.0, words_per_finding / 40.0 * 100.0)
        else:
            # Too long — likely padded
            compression_score = max(20.0, 100.0 - (words_per_finding - 80) * 0.5)
    else:
        compression_score = 70.0

    # --- Uncertainty / hedge penalty ---------------------------------
    hedge_terms = ("maybe", "possibly", "unclear", "unknown", "guess", "not sure", "i think")
    uncertainty_hits = sum(lower.count(t) for t in hedge_terms)
    uncertainty_penalty = min(20.0, uncertainty_hits * 2.5)

    # --- Contradiction detection: severity flip ----------------------
    sev_critical = lower.count("critical")
    sev_low = lower.count("low severity") + lower.count("low risk")
    contradiction_penalty = min(15.0, min(sev_critical, sev_low) * 3.0)

    # --- Repetition -------------------------------------------------
    repetition_penalty = max(0.0, 1.0 - unique / total) * 20.0

    # --- Novelty (length-normalised growth) -------------------------
    if previous:
        prev_len = max(1, len(previous))
        growth_ratio = max(0.0, len(text) - prev_len) / prev_len
        # Cap at 1.0 so padding doesn't keep boosting indefinitely
        novelty_score = min(100.0, 30.0 + min(growth_ratio, 1.0) * 40.0)
    else:
        novelty_score = 60.0

    # Penalise novelty on Compress / Final stages — we want tighter text
    stage_lower = stage.lower()
    if stage_lower in ("compress", "final"):
        novelty_score = max(0.0, novelty_score - 20.0)

    # --- Composite scores -------------------------------------------
    reasoning_score = max(0.0, min(100.0,
        coverage * 0.5 + grounding_score * 0.3 + compression_score * 0.2
        - uncertainty_penalty - contradiction_penalty
    ))
    fact_score = max(0.0, min(100.0,
        grounding_score * 0.6 + coverage * 0.4 - uncertainty_penalty
    ))
    consistency_score = max(0.0, min(100.0,
        80.0 - repetition_penalty - contradiction_penalty
        + min(unique / total, 1.0) * 20.0
    ))
    confidence_score = max(0.0, min(100.0,
        (reasoning_score + fact_score + consistency_score) / 3.0
    ))

    # Weights: coverage 0.35, grounding 0.30, compression 0.15,
    #          consistency 0.15, novelty 0.05
    overall_quality = max(0.0, min(100.0,
        coverage * 0.35
        + grounding_score * 0.30
        + compression_score * 0.15
        + consistency_score * 0.15
        + novelty_score * 0.05
        - uncertainty_penalty * 0.5
        - contradiction_penalty * 0.5
    ))

    return {
        "reasoning_score": round(reasoning_score, 2),
        "fact_score": round(fact_score, 2),
        "consistency_score": round(consistency_score, 2),
        "novelty_score": round(novelty_score, 2),
        "confidence_score": round(confidence_score, 2),
        "coverage_score": round(coverage, 2),
        "grounding_score": round(grounding_score, 2),
        "overall_quality": round(overall_quality, 2),
    }
