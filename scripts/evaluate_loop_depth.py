from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import torch
import torch.nn.functional as F

from mistral.checkpointing import build_model_from_checkpoint, latest_checkpoint
from mistral.paths import CHECKPOINT_DIR
from mistral.tokenizer import MistralTokenizer


def resolve_checkpoint(value: str) -> Path:
    if value == "latest":
        found = latest_checkpoint(CHECKPOINT_DIR)
        if found is None:
            raise FileNotFoundError(f"No checkpoints found in {CHECKPOINT_DIR}")
        return found
    return Path(value).expanduser()


def load_examples(path: str | Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines() if line.strip()]


def row_parts(row: dict) -> tuple[str, str]:
    prompt = row.get("prompt") or row.get("input") or row.get("log") or row.get("event") or row.get("text") or ""
    response = row.get("response") or row.get("output") or row.get("label") or ""
    return str(prompt), str(response)


def loss_for_example(model, tokenizer, prompt: str, response: str, n_loops: int, device: torch.device, max_len: int) -> float:
    prefix = f"### Cybersecurity input\n{prompt}\n\n### Analysis\n"
    prefix_ids = tokenizer.encode(prefix)
    full_ids = tokenizer.encode(prefix + response)
    if len(full_ids) < 2:
        return float("nan")
    ids = full_ids[: max_len + 1]
    x = torch.tensor([ids[:-1]], dtype=torch.long, device=device)
    y = torch.tensor([ids[1:]], dtype=torch.long, device=device)
    mask_start = max(0, min(len(prefix_ids) - 1, y.shape[1] - 1))
    weights = torch.zeros_like(y, dtype=torch.bool)
    weights[:, mask_start:] = True
    with torch.no_grad():
        logits = model(x, n_loops=n_loops)
        losses = F.cross_entropy(logits.reshape(-1, logits.shape[-1]), y.reshape(-1), reduction="none").view_as(y)
    selected = losses[weights]
    return float(selected.mean().item()) if selected.numel() else float("nan")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkpoint", default="latest")
    parser.add_argument("--data", default="data/cybersec_examples.sample.jsonl")
    parser.add_argument("--tokenizer", default=None)
    parser.add_argument("--loops", default="1,4,8,16")
    parser.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()

    device = torch.device(args.device)
    checkpoint = resolve_checkpoint(args.checkpoint)
    model, cfg, payload = build_model_from_checkpoint(checkpoint, map_location=device)
    model.to(device)
    model.eval()
    tokenizer = MistralTokenizer(args.tokenizer, local_files_only=args.local_files_only)
    examples = load_examples(args.data)
    loops = [int(value.strip()) for value in args.loops.split(",") if value.strip()]
    print(f"checkpoint={checkpoint} step={payload.get('step', 'unknown')} examples={len(examples)}")

    for n_loops in loops:
        values = []
        for row in examples:
            prompt, response = row_parts(row)
            values.append(loss_for_example(model, tokenizer, prompt, response, n_loops, device, cfg.max_seq_len))
        clean = [value for value in values if not math.isnan(value)]
        mean_loss = sum(clean) / len(clean) if clean else float("nan")
        ppl = math.exp(mean_loss) if clean and mean_loss < 20 else float("inf")
        print(f"n_loops={n_loops} loss={mean_loss:.4f} ppl={ppl:.2f}")


if __name__ == "__main__":
    main()
