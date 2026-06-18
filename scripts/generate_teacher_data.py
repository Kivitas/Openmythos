from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mistral.huggingface import load_huggingface_mistral


def load_teacher_config(path: str | Path) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load_seed_tasks(config: dict, path: str | None) -> list[str]:
    if path is None:
        return list(config.get("seed_tasks") or [])
    rows = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        rows.append(value.get("prompt") or value.get("task") or value.get("text") or line)
    return rows


def build_prompt(task: str) -> str:
    return (
        "Create one concise cybersecurity training example for a local code and log scanner.\n"
        "Return only the answer text with label, risk, explanation, evidence, and suggested_fix.\n\n"
        f"Task: {task}"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="configs/mistral_teacher.json")
    parser.add_argument("--seeds", default=None)
    parser.add_argument("--output", default=None)
    parser.add_argument("--model", default=None)
    parser.add_argument("--count", type=int, default=None)
    parser.add_argument("--token", default=None)
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()

    config = load_teacher_config(args.config)
    model_ref = args.model or config.get("local_model_dir") or config.get("teacher_model_id")
    output = Path(args.output or config.get("default_output", "data/mistral_teacher_cybersec.jsonl"))
    output.parent.mkdir(parents=True, exist_ok=True)
    tasks = load_seed_tasks(config, args.seeds)
    if args.count is not None:
        tasks = tasks[: args.count]
    if not tasks:
        raise ValueError("No seed tasks were provided")

    teacher = load_huggingface_mistral(
        model_ref,
        token=args.token,
        local_files_only=args.local_files_only,
    )
    max_new_tokens = int(config.get("max_new_tokens", 512))
    temperature = float(config.get("temperature", 0.7))
    top_p = float(config.get("top_p", 0.9))

    with output.open("a", encoding="utf-8") as handle:
        for task in tasks:
            response = teacher.generate(
                build_prompt(task),
                max_new_tokens=max_new_tokens,
                temperature=temperature,
                top_p=top_p,
            )
            row = {"prompt": task, "response": response.strip(), "source": "mistral_teacher"}
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
            print(f"wrote: {task}")

    print(f"saved {len(tasks)} examples to {output}")


if __name__ == "__main__":
    main()
