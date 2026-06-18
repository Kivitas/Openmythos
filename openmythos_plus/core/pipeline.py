from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from openmythos_plus.core.cache import load_cached, save_cached
from openmythos_plus.core.memory_engine import MemoryEngine
from openmythos_plus.core.prompts import (
    PIPELINE_STAGES,
    STAGE_TEMPERATURES,
    STAGE_TOKEN_BUDGETS,
    _NO_REPEAT_STAGES,
    stage_prompt,
)
from openmythos_plus.core.scorer import score_text
from openmythos_plus.providers.base import BaseProvider


STRATEGY_LIMITS = {
    "Fast": 1,
    "Balanced": 24,
    "Deep": 36,
    "Research": 60,
    "Recursive": 100,
}

# Confidence threshold above which a finding is considered resolved and dropped
# from subsequent cycle prompts.
_FINDING_RESOLVED_THRESHOLD = 0.85


@dataclass
class StageResult:
    cycle: int
    stage: str
    text: str
    scores: dict[str, float]
    improvement: float
    provider: str
    model: str
    cached: bool = False
    tokens_used: int = 0


@dataclass
class PipelineConfig:
    strategy: str = "Balanced"
    max_cycles: int = 0
    max_branches: int = 3
    quality_threshold: float = 1.0
    max_tokens: int = 900
    temperature: float = 0.2
    use_cache: bool = True
    use_stage_budgets: bool = True   # Use per-stage token/temperature tables

    def normalized_cycles(self, findings: list[dict] | None = None) -> int:
        rows = findings or []
        total = len(rows)
        high = sum(1 for item in rows if item.get("severity") in {"critical", "high"})
        medium = sum(1 for item in rows if item.get("severity") == "medium")
        strategy_cap = STRATEGY_LIMITS.get(self.strategy, STRATEGY_LIMITS["Balanced"])
        if self.max_cycles and self.max_cycles > 0:
            return max(1, min(100, min(int(self.max_cycles), strategy_cap)))
        if self.strategy == "Fast":
            decided = 1
        elif self.strategy == "Balanced":
            decided = 24
        elif self.strategy == "Deep":
            decided = 24 + min(8, high // 15) + min(4, total // 800)
        elif self.strategy == "Research":
            decided = 30 + min(16, high // 10) + min(14, total // 500)
        else:
            decided = 10 + min(45, high // 8) + min(45, total // 300)
        return max(1, min(100, min(decided, strategy_cap)))


@dataclass
class PipelineResult:
    final_text: str
    stages: list[StageResult] = field(default_factory=list)
    final_scores: dict[str, float] = field(default_factory=dict)
    stopped_reason: str = ""
    total_tokens_used: int = 0


def _make_finding_id(finding: dict, index: int) -> str:
    """Stable identifier for a finding: file:line or title-based fallback."""
    f = str(finding.get("file", "")).strip()
    line = str(finding.get("line", "")).strip()
    if f and line:
        return f"{f}:{line}"
    title = str(finding.get("title", "")).strip()
    return title if title else f"finding_{index}"


def _build_initial_ledger(findings: list[dict]) -> dict[str, dict]:
    """Create an empty evidence ledger from the findings list."""
    return {
        _make_finding_id(f, i): {
            "addressed": False,
            "confidence": 0.0,
            "evidence_quoted": "",
            "suggested_fix": str(f.get("suggestion", "")),
        }
        for i, f in enumerate(findings)
    }


def _update_ledger(ledger: dict[str, dict], text: str, findings: list[dict]) -> dict[str, dict]:
    """Update ledger entries based on evidence present in the current cycle output.

    A finding is considered 'addressed' if both its file path and line number
    (or title) appear in the output.  Confidence grows incrementally each
    cycle to avoid over-rewarding a single mention.
    """
    lower = text.lower()
    for i, finding in enumerate(findings):
        fid = _make_finding_id(finding, i)
        if fid not in ledger:
            continue
        entry = ledger[fid]
        f_file = str(finding.get("file", "")).lower().strip()
        f_line = str(finding.get("line", "")).strip()
        f_title = str(finding.get("title", "")).lower().strip()
        # Check for meaningful mention
        mentioned = False
        if f_file and f_file in lower:
            if (f_line and f_line in lower) or (f_title and len(f_title) > 6 and f_title in lower):
                mentioned = True
        elif f_title and len(f_title) > 6 and f_title in lower:
            mentioned = True
        if mentioned:
            entry["addressed"] = True
            # Confidence grows by 0.25 per cycle it's mentioned, capped at 1.0
            entry["confidence"] = min(1.0, entry["confidence"] + 0.25)
    return ledger


def _active_findings(findings: list[dict], ledger: dict[str, dict]) -> list[dict]:
    """Return only the findings not yet resolved to full confidence.
    Resolved findings are still passed for context but this list drives
    the 'focus' instruction injected into later-cycle prompts.
    """
    result = []
    for i, f in enumerate(findings):
        fid = _make_finding_id(f, i)
        entry = ledger.get(fid, {})
        if not entry.get("addressed") or entry.get("confidence", 0.0) < _FINDING_RESOLVED_THRESHOLD:
            result.append(f)
    return result


def _read_file_context(base_path: str | Path, rel_path: str, line_no: int, context_lines: int = 5) -> str:
    """Read source code surrounding a finding to give the LLM concrete context.

    Returns a formatted snippet with line numbers and an arrow marking the
    finding line.  Returns empty string on any I/O error.
    """
    try:
        full = Path(base_path) / rel_path
        if not full.is_file() or full.stat().st_size > 500_000:
            return ""
        lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        start = max(0, line_no - context_lines - 1)
        end = min(len(lines), line_no + context_lines)
        snippet = []
        for i in range(start, end):
            marker = "=>" if i == line_no - 1 else "  "
            snippet.append(f"{marker} {i + 1:4d} | {lines[i][:120]}")
        return "\n".join(snippet)
    except Exception:
        return ""


def _enrich_findings_with_code_context(
    findings: list[dict], base_path: str | Path, max_enriched: int = 40
) -> None:
    """Attach source code context to the highest-severity findings in-place."""
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranked = sorted(
        range(len(findings)),
        key=lambda i: severity_order.get(str(findings[i].get("severity", "")).lower(), 5),
    )
    enriched = 0
    for idx in ranked:
        if enriched >= max_enriched:
            break
        f = findings[idx]
        if f.get("code_context"):
            continue
        rel = str(f.get("file", ""))
        line = int(f.get("line", 0))
        if rel and line > 0:
            ctx = _read_file_context(base_path, rel, line)
            if ctx:
                f["code_context"] = ctx
                enriched += 1


class CognitivePipeline:
    def __init__(
        self,
        provider: BaseProvider,
        config: PipelineConfig | None = None,
        progress: Callable[[str], None] | None = None,
    ):
        self.provider = provider
        self.config = config or PipelineConfig()
        self.progress = progress
        self.memory = MemoryEngine()

    def _stage_params(self, stage: str) -> tuple[int, float]:
        """Return (max_tokens, temperature) for a stage.

        Falls back to config defaults when stage_budgets are disabled or
        the stage name isn't in the tables.
        """
        if not self.config.use_stage_budgets:
            return self.config.max_tokens, self.config.temperature
        tokens = STAGE_TOKEN_BUDGETS.get(stage, self.config.max_tokens)
        temp = STAGE_TEMPERATURES.get(stage, self.config.temperature)
        return tokens, temp

    def _memory_context(self) -> str:
        """Pull recent scan events from the memory engine for prompt injection."""
        events = self.memory.recent_project_events(limit=5)
        if not events:
            return ""
        lines = []
        for ev in events:
            n = ev.get("findings", 0)
            q = ev.get("scores", {}).get("overall_quality", 0)
            lines.append(f"Previous scan: {n} findings, quality {q:.1f}")
        return "\n".join(lines)

    def run(self, findings: list[dict], context: str = "", base_path: str | Path | None = None) -> PipelineResult:
        # Enrich findings with source code context when base_path is available
        if base_path:
            _enrich_findings_with_code_context(findings, base_path)
        previous = context
        previous_score: dict[str, float] = {"overall_quality": 0.0}
        stages: list[StageResult] = []
        cycles = self.config.normalized_cycles(findings)
        total_tokens = 0
        stopped_reason = "completed configured cycles"
        memory_ctx = self._memory_context()

        # Evidence ledger tracks per-finding confidence across cycles
        ledger = _build_initial_ledger(findings)

        # Best-result tracking so _finalize always returns the peak output
        best_text = previous
        best_score = 0.0

        if self.config.strategy == "Recursive" and findings:
            branch_text, branch_scores = self._recursive_branches(findings, memory_ctx)
            previous = branch_text
            previous_score = branch_scores
            best_text = branch_text
            best_score = branch_scores.get("overall_quality", 0.0)
            ledger = _update_ledger(ledger, branch_text, findings)

        # Track stage names that should run once per scan
        seen_stages: set[str] = set()
        stage_index = 0
        cycle = 0

        while cycle < cycles:
            raw_stage, instruction = PIPELINE_STAGES[stage_index % len(PIPELINE_STAGES)]

            # Skip no-repeat stages after the first full pass
            if raw_stage in _NO_REPEAT_STAGES and raw_stage in seen_stages:
                stage_index += 1
                continue

            stage = raw_stage
            seen_stages.add(stage)
            cycle += 1

            if self.progress:
                self.progress(f"{stage} pass {cycle}/{cycles}")

            prompt_findings = findings
            if cycle > 1:
                active_findings = _active_findings(findings, ledger)
                if active_findings:
                    prompt_findings = active_findings

            max_tokens, temperature = self._stage_params(stage)
            prompt = stage_prompt(
                stage,
                instruction,
                prompt_findings,
                previous,
                previous_score,
                cycle,
                ledger=ledger,
                memory_context=memory_ctx,
            )

            cached_text = (
                load_cached(
                    prompt,
                    self.provider.name,
                    self.provider.model,
                    strategy=self.config.strategy,
                    cycle=cycle,
                )
                if self.config.use_cache
                else None
            )

            if cached_text is None:
                response = self.provider.generate(
                    prompt, max_tokens=max_tokens, temperature=temperature
                )
                text = response.text.strip()
                total_tokens += response.tokens_used
                if self.config.use_cache:
                    save_cached(
                        prompt,
                        response.provider,
                        response.model,
                        text,
                        strategy=self.config.strategy,
                        cycle=cycle,
                    )
                cached = False
                provider_name = response.provider
                model_name = response.model
                tokens_used = response.tokens_used
            else:
                text = cached_text.strip()
                cached = True
                provider_name = self.provider.name
                model_name = self.provider.model
                tokens_used = 0

            scores = score_text(text, previous, findings=findings, stage=stage)
            improvement = scores["overall_quality"] - previous_score.get("overall_quality", 0.0)

            # Track the best output across all cycles
            if scores["overall_quality"] > best_score:
                best_score = scores["overall_quality"]
                best_text = text

            stages.append(
                StageResult(
                    cycle=cycle,
                    stage=stage,
                    text=text,
                    scores=scores,
                    improvement=round(improvement, 2),
                    provider=provider_name,
                    model=model_name,
                    cached=cached,
                    tokens_used=tokens_used,
                )
            )

            # Update evidence ledger with this cycle's output
            ledger = _update_ledger(ledger, text, findings)

            previous = text
            previous_score = scores
            stage_index += 1

            # --- Early stopping ---
            # Requires: past the first full pass, improvement below threshold,
            # AND nearly all findings resolved in the ledger.
            active = _active_findings(findings, ledger)
            resolved_ratio = 1.0 - (len(active) / max(1, len(findings)))
            if (
                cycle >= len(PIPELINE_STAGES)
                and improvement < self.config.quality_threshold
                and resolved_ratio >= 0.9
            ):
                stopped_reason = (
                    f"early stop: improvement={improvement:.2f} < threshold={self.config.quality_threshold:.2f}, "
                    f"{resolved_ratio:.0%} findings resolved"
                )
                break

        # Use the best-scored output, not just the last one
        final_text = self._finalize(findings, best_text, stages)
        final_scores = score_text(final_text, best_text, findings=findings, stage="Final")

        self.memory.append_project_event(
            {
                "kind": "scan_pipeline",
                "provider": self.provider.name,
                "model": self.provider.model,
                "findings": len(findings),
                "stages": len(stages),
                "scores": final_scores,
                "total_tokens": total_tokens,
                "stopped_reason": stopped_reason,
            }
        )
        return PipelineResult(
            final_text=final_text,
            stages=stages,
            final_scores=final_scores,
            stopped_reason=stopped_reason,
            total_tokens_used=total_tokens,
        )

    def _finalize(self, findings: list[dict], text: str, stages: list[StageResult]) -> str:
        total = len(findings)
        high = sum(1 for item in findings if item.get("severity") in {"critical", "high"})
        categories = {
            "bug": sum(1 for item in findings if item.get("category") == "bug"),
            "security": sum(1 for item in findings if item.get("category") == "security"),
            "privacy": sum(1 for item in findings if item.get("category") == "privacy"),
            "phishing": sum(1 for item in findings if item.get("category") == "phishing"),
            "sensitive": sum(1 for item in findings if item.get("category") == "sensitive"),
            "zero-day-risk": sum(1 for item in findings if item.get("category") == "zero-day-risk"),
        }
        best_stage = max(stages, key=lambda s: s.scores.get("overall_quality", 0.0)) if stages else None
        best_quality = best_stage.scores.get("overall_quality", 0) if best_stage else 0
        header = [
            "OpenMythos+ Multi-Pass Scan Result",
            "",
            "Mode: zero-trust evidence review",
            f"Findings analyzed: {total}",
            f"Critical/high findings: {high}",
            f"Bug findings: {categories['bug']}",
            f"Security findings: {categories['security']}",
            f"Privacy findings: {categories['privacy']}",
            f"Phishing findings: {categories['phishing']}",
            f"Sensitive-data findings: {categories['sensitive']}",
            f"Zero-day-class candidates: {categories['zero-day-risk']}",
            f"Best quality score: {best_quality}",
            "",
            text.strip(),
        ]
        return "\n".join(header).strip()

    def _recursive_branches(
        self, findings: list[dict], memory_ctx: str = ""
    ) -> tuple[str, dict[str, float]]:
        roles = [
            "zero-day exploit-chain reviewer",
            "security researcher",
            "privacy reviewer",
            "bug triager",
            "dependency auditor",
            "exploit verifier",
            "fix planner",
        ]
        # Silently cap but at least warn via progress callback
        branch_count = max(1, min(int(self.config.max_branches), len(roles)))
        if self.config.max_branches > len(roles) and self.progress:
            self.progress(
                f"Warning: max_branches={self.config.max_branches} exceeds available roles ({len(roles)}); capped at {len(roles)}."
            )

        branch_outputs: list[tuple[str, dict[str, float]]] = []
        max_tokens, temperature = self._stage_params("Recursive Branch")

        for index in range(branch_count):
            role = roles[index]
            prompt = stage_prompt(
                "Recursive Branch",
                f"Analyze the findings as a {role}. Produce evidence-backed risks only.",
                findings,
                "",
                {"overall_quality": 0.0},
                index + 1,
                memory_context=memory_ctx,
            )
            cached_text = (
                load_cached(
                    prompt,
                    self.provider.name,
                    self.provider.model,
                    strategy=self.config.strategy,
                    cycle=index + 1,
                )
                if self.config.use_cache
                else None
            )
            if cached_text is None:
                response = self.provider.generate(
                    prompt, max_tokens=max_tokens, temperature=temperature
                )
                text = response.text.strip()
                if self.config.use_cache:
                    save_cached(
                        prompt,
                        response.provider,
                        response.model,
                        text,
                        strategy=self.config.strategy,
                        cycle=index + 1,
                    )
            else:
                text = cached_text.strip()
            scores = score_text(text, "", findings=findings, stage="Recursive Branch")
            branch_outputs.append((text, scores))

        # Synthesise branches: merge all branch outputs into a unified analysis
        if len(branch_outputs) > 1:
            combined_text = "\n\n---\n\n".join(
                f"[Branch {i+1} - {roles[i]}]:\n{text}"
                for i, (text, _scores) in enumerate(branch_outputs)
            )
            synthesis_prompt = stage_prompt(
                "Recursive Branch",
                "Synthesize these multiple expert branch analyses into a single, unified security assessment. "
                "Preserve the strongest evidence from each branch. Remove duplicates. "
                "Rank findings by real-world exploitability.",
                findings,
                combined_text,
                {"overall_quality": 0.0},
                branch_count + 1,
                memory_context=memory_ctx,
            )
            response = self.provider.generate(
                synthesis_prompt, max_tokens=max_tokens, temperature=0.3
            )
            synthesis_text = response.text.strip()
            synthesis_scores = score_text(synthesis_text, combined_text, findings=findings, stage="Recursive Branch")
            return synthesis_text, synthesis_scores
        else:
            best_text, best_scores = branch_outputs[0]
            return best_text, best_scores

    def _unresolved_count(self, findings: list[dict], text: str) -> int:
        """Count findings not addressed in the output.

        Matches by file path + (line number OR title), handling plurals and
        case differences.  Much more robust than the old exact-substring check.
        """
        lower = text.lower()
        unresolved = 0
        for finding in findings:
            f_file = str(finding.get("file", "")).lower().strip()
            f_line = str(finding.get("line", "")).strip()
            f_title = str(finding.get("title", "")).lower().strip()
            mentioned = False
            if f_file and f_file in lower:
                if (f_line and f_line in lower) or (f_title and len(f_title) > 6 and f_title in lower):
                    mentioned = True
            elif f_title and len(f_title) > 6 and f_title in lower:
                mentioned = True
            if not mentioned:
                unresolved += 1
        return unresolved
