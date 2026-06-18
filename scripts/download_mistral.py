from __future__ import annotations

import argparse
import os

from mistral.huggingface import DEFAULT_HF_MODEL_ID, download_mistral_weights
from mistral.paths import DEFAULT_LOCAL_MODEL_DIR


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-id", default=DEFAULT_HF_MODEL_ID)
    parser.add_argument("--local-dir", default=str(DEFAULT_LOCAL_MODEL_DIR))
    parser.add_argument("--token", default=os.environ.get("HF_TOKEN"))
    args = parser.parse_args()
    path = download_mistral_weights(
        model_id=args.model_id,
        local_dir=args.local_dir,
        token=args.token,
    )
    print(path)


if __name__ == "__main__":
    main()
