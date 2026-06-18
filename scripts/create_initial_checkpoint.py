from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import torch

from mistral.checkpointing import save_model_checkpoint
from mistral.config_io import load_config
from mistral.main import Mistral


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="configs/tiny.json")
    parser.add_argument("--output", default="checkpoints/openmythos_tiny_init.pt")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args()

    torch.manual_seed(args.seed)
    cfg = load_config(args.config)
    model = Mistral(cfg)
    path = save_model_checkpoint(args.output, model, cfg, step=0, extra={"seed": args.seed, "kind": "parcae_stable_init"})
    print(path)


if __name__ == "__main__":
    main()
