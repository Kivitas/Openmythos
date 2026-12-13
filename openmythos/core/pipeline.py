from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from openmythos.core.cache import load_cached, save_cached
from openmythos.core.evidence import MAX_PROMPT_FINDINGS, prepare_findings, safe_text
from openmythos.core.memory_engine import MemoryEngine
from openmythos.core.prompts import (
    PIPELINE_STAGES,
    STAGE_TEMPERATURES,
    STAGE_TOKEN_BUDGETS,
    _NO_REPEAT_STAGES,
    stage_prompt,
)
from openmythos.core.scorer import score_text
from openmythos.providers.base import BaseProvider


STRATEGY_LIMITS = {
    "Fast": 1,
    "Balanced": 24,
    "Deep": 36,
    "Research": 60,
    "Recursive": 100,
}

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
    use_stage_budgets: bool = True

    def normalized_cycles(self, findings: list[dict] | None = None) -> int:
        rows = findings or []
        total = len(rows)
        high = sum(1 for item in rows if item.get("severity") in {"critical", "high"})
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


def _location(finding: dict) -> str:
    if finding["file"] and finding["line"]:
        return f"{finding['file']}:{finding['line']}"
    return finding["title"]


def _record_citations(
    cited: set[int], findings: list[dict], reviewed: list[int], response: str
) -> None:
    """Mark an exact location reference as coverage, without changing confidence."""
    for index in reviewed:
        finding = findings[index]
        file = re.escape(finding["file"])
        line = finding["line"]
        if file and line and re.search(
            rf"(?<![\w./\\-]){file}(?::|\s+line\s+){line}(?!\w)",
            response,
            flags=re.IGNORECASE,
        ):
            cited.add(index)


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
            if not isinstance(ev, dict):
                continue
            count = ev.get("findings")
            scores = ev.get("scores")
            quality = scores.get("overall_quality") if isinstance(scores, dict) else None
            if type(count) is int and 0 <= count <= 1_000_000_000:
                if type(quality) in (float, int) and 0 <= quality <= 100:
                    lines.append(f"Previous scan: {count} findings, quality {quality:.1f}")
                else:
                    lines.append(f"Previous scan: {count} findings")
        return "\n".join(lines)

    def run(
        self,
        findings: list[dict],
        context: str = "",
        base_path: str | Path | None = None,
    ) -> PipelineResult:
        """Review scanner metadata without opening files referenced by the findings."""
        include_evidence = self.provider.name == "local"
        evidence = prepare_findings(findings, include_evidence=include_evidence)
        # base_path remains accepted for existing callers. Hosted reviews start
        # from scanner metadata instead of caller-supplied local context.
        previous = (
            safe_text(context, 3000, multiline=True)
            if include_evidence and context != str(base_path)
            else ""
        )
        previous_score: dict[str, float] = {"overall_quality": 0.0}
        stages: list[StageResult] = []
        cycles = self.config.normalized_cycles(findings)
        total_tokens = 0
        stopped_reason = "completed configured cycles"
        memory_ctx = self._memory_context()
        cited: set[int] = set()
        submitted: set[int] = set()
        all_indexes = list(range(len(evidence)))
        best_text = previous
        best_score = 0.0

        if self.config.strategy == "Recursive" and evidence:
            branch_text, branch_scores = self._recursive_branches(evidence, memory_ctx)
            previous = best_text = branch_text
            previous_score = branch_scores
            best_score = branch_scores.get("overall_quality", 0.0)
            reviewed = all_indexes[:MAX_PROMPT_FINDINGS]
            submitted.update(reviewed)
            _record_citations(cited, evidence, reviewed, branch_text)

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

            pending = [index for index in all_indexes if index not in cited]
            # Keep the highest-priority pending groups visible while reserving
            # room for groups that have not appeared in an earlier pass.
            priority = pending[:MAX_PROMPT_FINDINGS // 2]
            priority_set = set(priority)
            unseen = [i for i in pending if i not in submitted and i not in priority_set]
            later = [i for i in pending if i in submitted and i not in priority_set]
            ordered = priority + unseen + later if pending else all_indexes
            reviewed = ordered[:MAX_PROMPT_FINDINGS]
            prompt_findings = [evidence[index] for index in ordered]
            ledger = {
                str(index): {
                    "location": _location(evidence[index]),
                    "addressed": index in cited,
                }
                for index in reviewed
            }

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
                prepared_findings=True,
            )
            submitted.update(reviewed)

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
                        self.provider.name,
                        self.provider.model,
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

            scores = score_text(text, previous, findings=evidence, stage=stage)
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

            _record_citations(cited, evidence, reviewed, text)
            previous = text
            previous_score = scores
            stage_index += 1

            coverage = len(cited) / len(evidence) if evidence else 1.0
            if (
                cycle >= len(PIPELINE_STAGES)
                and improvement < self.config.quality_threshold
                and coverage >= 0.9
            ):
                stopped_reason = (
                    f"early stop: improvement={improvement:.2f} < threshold={self.config.quality_threshold:.2f}, "
                    f"{coverage:.0%} finding groups cited"
                )
                break

        # Use the best-scored output, not just the last one
        final_text = self._finalize(findings, best_text, stages, len(submitted), len(cited))
        final_scores = score_text(best_text, findings=evidence, stage="Final")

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

    def _finalize(
        self,
        findings: list[dict],
        text: str,
        stages: list[StageResult],
        submitted: int,
        cited: int,
    ) -> str:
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
            "Openmythos Multi-Pass Scan Result",
            "",
            "Mode: defensive evidence review",
            f"Static findings: {total}",
            f"Finding groups in model context: {submitted}",
            f"Finding groups cited by the model: {cited}",
            f"Critical/high findings: {high}",
            f"Bug findings: {categories['bug']}",
            f"Security findings: {categories['security']}",
            f"Privacy findings: {categories['privacy']}",
            f"Phishing findings: {categories['phishing']}",
            f"Sensitive-data findings: {categories['sensitive']}",
            f"High-risk static signals: {categories['zero-day-risk']}",
            f"Best quality score: {best_quality}",
            "",
            text.strip(),
        ]
        return "\n".join(header).strip()

    def _recursive_branches(
        self, findings: list[dict], memory_ctx: str = ""
    ) -> tuple[str, dict[str, float]]:
        roles = [
            "security remediation reviewer",
            "application configuration reviewer",
            "privacy reviewer",
            "bug triager",
            "dependency auditor",
            "evidence reviewer",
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
                prepared_findings=True,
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
                        self.provider.name,
                        self.provider.model,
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
                "Rank fixes by evidence strength and potential impact.",
                findings,
                combined_text,
                {"overall_quality": 0.0},
                branch_count + 1,
                memory_context=memory_ctx,
                prepared_findings=True,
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
