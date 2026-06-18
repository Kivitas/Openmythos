from transformers import AutoTokenizer
from mistral.paths import DEFAULT_LOCAL_MODEL_DIR, TOKENIZER_MODEL_ID, has_tokenizer_files
DEFAULT_MODEL_ID = TOKENIZER_MODEL_ID

class MistralTokenizer:

    def __init__(self, model_id: str | None=None, local_files_only: bool | None=None):
        has_local = has_tokenizer_files(DEFAULT_LOCAL_MODEL_DIR)
        model_ref = model_id or (str(DEFAULT_LOCAL_MODEL_DIR) if has_local else DEFAULT_MODEL_ID)
        local_only = has_local if local_files_only is None and model_id is None else bool(local_files_only) if local_files_only is not None else False
        self.tokenizer = AutoTokenizer.from_pretrained(model_ref, local_files_only=local_only)
        if self.tokenizer.pad_token is None and self.tokenizer.eos_token is not None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

    @property
    def vocab_size(self) -> int:
        return self.tokenizer.vocab_size

    def encode(self, text: str) -> list[int]:
        return self.tokenizer.encode(text, add_special_tokens=True)

    def decode(self, token_ids: list[int]) -> str:
        return self.tokenizer.decode(token_ids, skip_special_tokens=True)
