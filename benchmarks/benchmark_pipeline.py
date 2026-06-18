from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral_scanner.engine import scan_path
from openmythos import CognitivePipeline, PipelineConfig
from openmythos.providers.base import BaseProvider, ProviderResponse


class BenchProvider(BaseProvider):
    name = "benchmark"

    def generate(self, prompt: str, max_tokens: int = 800, temperature: float = 0.2) -> ProviderResponse:
        lines = [line for line in prompt.splitlines() if "|" in line][:20]
        text = "Evidence-backed benchmark response.\n" + "\n".join(lines)
        return ProviderResponse(text=text, provider=self.name, model="deterministic")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", default=".")
    parser.add_argument("--strategy", default="Fast")
    args = parser.parse_args()

    findings = scan_path(args.path)
    provider = BenchProvider(model="deterministic")
    start = time.perf_counter()
    result = CognitivePipeline(provider, PipelineConfig(strategy=args.strategy)).run([finding.to_dict() for finding in findings])
    elapsed = time.perf_counter() - start
    print(f"seconds={elapsed:.4f}")
    print(result.stopped_reason)
    print(result.final_scores)


if __name__ == "__main__":
    main()
