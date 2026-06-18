from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import torch

from mistral.checkpointing import build_model_from_checkpoint, latest_checkpoint
from mistral.config_io import load_config
from mistral.main import Mistral
from mistral.paths import CHECKPOINT_DIR
from mistral.tokenizer import MistralTokenizer


def resolve_checkpoint(value: str | None) -> Path | None:
    if value is None:
        return None
    if value == "latest":
        found = latest_checkpoint(CHECKPOINT_DIR)
        if found is None:
            raise FileNotFoundError(f"No checkpoints found in {CHECKPOINT_DIR}")
        return found
    return Path(value).expanduser()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkpoint", default="latest")
    parser.add_argument("--config", default="configs/tiny.json")
    parser.add_argument("--tokenizer", default=None)
    parser.add_argument("--prompt", default=None)
    parser.add_argument("--n-loops", type=int, default=24)
    parser.add_argument("--max-new-tokens", type=int, default=96)
    parser.add_argument("--temperature", type=float, default=0.8)
    parser.add_argument("--top-k", type=int, default=50)
    parser.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()

    prompt = args.prompt or input("Prompt: ")
    checkpoint = resolve_checkpoint(args.checkpoint)
    device = torch.device(args.device)

    tokenizer = MistralTokenizer(args.tokenizer, local_files_only=args.local_files_only)

    if checkpoint is not None and checkpoint.is_file():
        model, cfg, payload = build_model_from_checkpoint(checkpoint, map_location=device)
        step = payload.get("step", "unknown")
        print(f"Loaded checkpoint {checkpoint} at step {step}")
    else:
        cfg = load_config(args.config)
        cfg.vocab_size = tokenizer.vocab_size
        model = Mistral(cfg)
        print("No checkpoint loaded. This model has random weights.")

    model.to(device)
    model.eval()
    ids = tokenizer.encode(prompt)
    input_ids = torch.tensor([ids], dtype=torch.long, device=device)
    output = model.generate(
        input_ids,
        max_new_tokens=args.max_new_tokens,
        n_loops=args.n_loops,
        temperature=args.temperature,
        top_k=args.top_k,
    )
    generated = output[0].detach().cpu().tolist()
    print(tokenizer.decode(generated))


if __name__ == "__main__":
    main()
