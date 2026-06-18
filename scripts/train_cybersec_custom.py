from __future__ import annotations

import argparse
import itertools
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import torch
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset, random_split

from mistral.checkpointing import latest_checkpoint, load_model_checkpoint, save_model_checkpoint
from mistral.config_io import load_config
from mistral.main import Mistral
from mistral.paths import CHECKPOINT_DIR
from mistral.tokenizer import MistralTokenizer


class CybersecJsonlDataset(Dataset):
    def __init__(self, path: str | Path, tokenizer: MistralTokenizer, seq_len: int):
        self.path = Path(path)
        self.tokenizer = tokenizer
        self.seq_len = seq_len
        self.rows = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not self.rows:
            raise ValueError(f"No JSONL rows found in {self.path}")

    def __len__(self) -> int:
        return len(self.rows)

    def __getitem__(self, index: int) -> dict[str, torch.Tensor]:
        row = self.rows[index]
        text = self.format_row(row)
        ids = self.tokenizer.encode(text)
        eos_id = self.tokenizer.tokenizer.eos_token_id or 2
        ids = (ids + [eos_id])[: self.seq_len + 1]
        pad_id = self.tokenizer.tokenizer.pad_token_id or eos_id
        pad_count = self.seq_len + 1 - len(ids)
        if pad_count > 0:
            ids = ids + [pad_id] * pad_count
        x = torch.tensor(ids[:-1], dtype=torch.long)
        y = torch.tensor(ids[1:], dtype=torch.long)
        if pad_count > 0:
            y[-pad_count:] = -100
        return {"x": x, "y": y}

    @staticmethod
    def format_row(row: dict[str, Any]) -> str:
        prompt = row.get("prompt") or row.get("input") or row.get("log") or row.get("event") or row.get("text") or ""
        response = row.get("response") or row.get("output") or row.get("label") or ""
        if row.get("explanation") and row.get("explanation") not in str(response):
            response = f"{response}\nexplanation: {row['explanation']}".strip()
        return f"### Cybersecurity input\n{prompt}\n\n### Analysis\n{response}".strip()


def resolve_resume(value: str | None) -> Path | None:
    if value is None or value.lower() == "none":
        return None
    if value == "latest":
        return latest_checkpoint(CHECKPOINT_DIR)
    return Path(value).expanduser()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--data", default="data/cybersec_examples.sample.jsonl")
    parser.add_argument("--config", default="configs/cybersec.json")
    parser.add_argument("--output", default=str(CHECKPOINT_DIR))
    parser.add_argument("--resume", default="none")
    parser.add_argument("--tokenizer", default=None)
    parser.add_argument("--steps", type=int, default=100)
    parser.add_argument("--batch-size", type=int, default=1)
    parser.add_argument("--seq-len", type=int, default=None)
    parser.add_argument("--lr", type=float, default=3e-4)
    parser.add_argument("--n-loops", type=int, default=24)
    parser.add_argument("--warmup-ratio", type=float, default=0.1)
    parser.add_argument("--val-fraction", type=float, default=0.1)
    parser.add_argument("--num-workers", type=int, default=0)
    parser.add_argument("--save-every", type=int, default=25)
    parser.add_argument("--device", default="cuda" if torch.cuda.is_available() else "cpu")
    parser.add_argument("--local-files-only", action="store_true")
    args = parser.parse_args()

    device = torch.device(args.device)
    tokenizer = MistralTokenizer(args.tokenizer, local_files_only=args.local_files_only)
    cfg = load_config(args.config)
    cfg.vocab_size = tokenizer.vocab_size
    if args.seq_len is not None:
        cfg.max_seq_len = args.seq_len
    dataset = CybersecJsonlDataset(args.data, tokenizer, cfg.max_seq_len)
    val_size = int(len(dataset) * max(0.0, min(0.5, args.val_fraction)))
    train_size = len(dataset) - val_size
    if val_size > 0:
        train_data, val_data = random_split(dataset, [train_size, val_size], generator=torch.Generator().manual_seed(42))
    else:
        train_data, val_data = dataset, None
    pin_memory = device.type == "cuda"
    loader = DataLoader(train_data, batch_size=args.batch_size, shuffle=True, num_workers=args.num_workers, pin_memory=pin_memory)
    val_loader = DataLoader(val_data, batch_size=args.batch_size, shuffle=False, num_workers=args.num_workers, pin_memory=pin_memory) if val_data is not None else None
    model = Mistral(cfg).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=0.01)
    warmup_steps = max(1, int(args.steps * max(0.0, min(0.5, args.warmup_ratio))))

    def lr_factor(step_index: int) -> float:
        if step_index < warmup_steps:
            return max(1e-3, (step_index + 1) / warmup_steps)
        progress = (step_index - warmup_steps) / max(1, args.steps - warmup_steps)
        return 0.1 + 0.9 * 0.5 * (1.0 + math.cos(math.pi * min(1.0, progress)))

    scheduler = torch.optim.lr_scheduler.LambdaLR(optimizer, lr_factor)
    start_step = 0

    resume_path = resolve_resume(args.resume)
    if resume_path is not None and resume_path.is_file():
        payload, _ = load_model_checkpoint(resume_path, model, optimizer, map_location=device, strict=False)
        start_step = int(payload.get("step", 0))
        print(f"Resumed from {resume_path} at step {start_step}")

    model.train()
    output_dir = Path(args.output)
    data_iter = itertools.cycle(loader)

    for step in range(start_step + 1, start_step + args.steps + 1):
        batch = next(data_iter)
        x = batch["x"].to(device)
        y = batch["y"].to(device)
        optimizer.zero_grad(set_to_none=True)
        logits = model(x, n_loops=args.n_loops)
        loss = F.cross_entropy(logits.reshape(-1, cfg.vocab_size), y.reshape(-1), ignore_index=-100)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
        optimizer.step()
        scheduler.step()
        if step % args.save_every == 0 or step == start_step + args.steps:
            path = output_dir / f"step_{step:07d}.pt"
            extra = {"data": str(Path(args.data).resolve()), "lr": scheduler.get_last_lr()[0], "n_loops": args.n_loops}
            if val_loader is not None:
                model.eval()
                val_losses = []
                with torch.no_grad():
                    for batch_index, val_batch in enumerate(val_loader):
                        if batch_index >= 10:
                            break
                        vx = val_batch["x"].to(device)
                        vy = val_batch["y"].to(device)
                        vlogits = model(vx, n_loops=args.n_loops)
                        vloss = F.cross_entropy(vlogits.reshape(-1, cfg.vocab_size), vy.reshape(-1), ignore_index=-100)
                        val_losses.append(float(vloss.item()))
                model.train()
                if val_losses:
                    extra["val_loss"] = sum(val_losses) / len(val_losses)
            save_model_checkpoint(path, model, cfg, step, optimizer, extra)
            val_text = f" val_loss={extra['val_loss']:.4f}" if "val_loss" in extra else ""
            print(f"step={step} loss={loss.item():.4f}{val_text} lr={scheduler.get_last_lr()[0]:.2e} saved={path}")
        else:
            print(f"step={step} loss={loss.item():.4f} lr={scheduler.get_last_lr()[0]:.2e}")


if __name__ == "__main__":
    main()
