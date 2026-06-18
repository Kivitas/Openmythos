from __future__ import annotations

import argparse
import os
import sys

from mistral.huggingface import DEFAULT_HF_MODEL_ID, load_huggingface_mistral
from mistral.paths import DEFAULT_LOCAL_MODEL_DIR


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default=None)
    parser.add_argument("--prompt", default=None)
    parser.add_argument("--max-new-tokens", type=int, default=256)
    parser.add_argument("--temperature", type=float, default=0.7)
    parser.add_argument("--top-p", type=float, default=0.95)
    parser.add_argument("--token", default=os.environ.get("HF_TOKEN"))
    parser.add_argument("--local-files-only", action="store_true")
    parser.add_argument("--use-hub", action="store_true")
    parser.add_argument("--device-map", default="auto")
    parser.add_argument("--dtype", default="auto")
    parser.add_argument("--include-prompt", action="store_true")
    args = parser.parse_args()
    model_ref = args.model
    if model_ref is None and args.use_hub:
        model_ref = DEFAULT_HF_MODEL_ID
    if model_ref is None:
        model_ref = DEFAULT_LOCAL_MODEL_DIR
    try:
        runner = load_huggingface_mistral(
            model_id_or_path=model_ref,
            token=args.token,
            local_files_only=True if args.local_files_only else None,
            device_map=args.device_map,
            torch_dtype=args.dtype,
        )
    except FileNotFoundError as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(2)
    if args.prompt:
        print(
            runner.generate(
                args.prompt,
                max_new_tokens=args.max_new_tokens,
                temperature=args.temperature,
                top_p=args.top_p,
                include_prompt=args.include_prompt,
            )
        )
        return
    while True:
        try:
            prompt = input("mistral> ").strip()
        except EOFError:
            break
        if not prompt:
            continue
        if prompt.lower() in {"exit", "quit"}:
            break
        print(
            runner.generate(
                prompt,
                max_new_tokens=args.max_new_tokens,
                temperature=args.temperature,
                top_p=args.top_p,
                include_prompt=args.include_prompt,
            )
        )


if __name__ == "__main__":
    main()
