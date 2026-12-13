from mistral.main import (
    ACTHalting,
    Expert,
    GQAttention,
    LoRAAdapter,
    LTIInjection,
    Mistral,
    MistralConfig,
    MistralLatentAttention,
    MixtralFFN,
    RecurrentBlock,
    RMSNorm,
    TransformerBlock,
    apply_rope,
    loop_index_embedding,
    precompute_rope_freqs,
)
from mistral.paths import (
    CHECKPOINT_DIR,
    DEFAULT_HF_MODEL_ID,
    DEFAULT_LOCAL_MODEL_DIR,
    MODELS_ROOT,
    PROJECT_ROOT,
)
from mistral.variants import (
    mistral_1b,
    mistral_1t,
    mistral_3b,
    mistral_7b,
    mistral_10b,
    mistral_50b,
    mistral_100b,
    mistral_500b,
)

MistralCyberAI = Mistral
MistralAIDetector = Mistral

__all__ = [
    "MistralConfig", "MistralCyberAI", "MistralAIDetector", "RMSNorm", "GQAttention",
    "MistralLatentAttention", "Expert", "MixtralFFN", "LoRAAdapter", "TransformerBlock",
    "LTIInjection", "ACTHalting", "RecurrentBlock", "Mistral", "precompute_rope_freqs",
    "apply_rope", "loop_index_embedding", "mistral_1b", "mistral_3b", "mistral_7b",
    "mistral_10b", "mistral_50b", "mistral_100b", "mistral_500b", "mistral_1t",
    "MistralTokenizer", "DEFAULT_HF_MODEL_ID", "HuggingFaceMistral",
    "download_mistral_weights", "load_huggingface_mistral", "PROJECT_ROOT", "MODELS_ROOT",
    "DEFAULT_LOCAL_MODEL_DIR", "CHECKPOINT_DIR",
]


def __getattr__(name: str):
    if name == "MistralTokenizer":
        from mistral.tokenizer import MistralTokenizer

        return MistralTokenizer
    if name in {"HuggingFaceMistral", "download_mistral_weights", "load_huggingface_mistral"}:
        from mistral import huggingface

        return getattr(huggingface, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
