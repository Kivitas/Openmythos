from mistral.main import MistralConfig


def _cfg(**kwargs) -> MistralConfig:
    kwargs.setdefault("max_loop_iters", 24)
    kwargs.setdefault("act_threshold", 0.99)
    kwargs.setdefault("rope_theta", 500000.0)
    return MistralConfig(**kwargs)


def mistral_1b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=2048, n_heads=16, n_kv_heads=4, max_seq_len=4096, prelude_layers=2, coda_layers=2, attn_type="mistral_latent", kv_lora_rank=256, q_lora_rank=1536, qk_rope_head_dim=32, qk_nope_head_dim=64, v_head_dim=64, n_experts=64, n_shared_experts=2, n_experts_per_tok=4, expert_dim=768, lora_rank=8)


def mistral_3b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=3072, n_heads=24, n_kv_heads=6, max_seq_len=4096, prelude_layers=2, coda_layers=2, attn_type="mistral_latent", kv_lora_rank=384, q_lora_rank=2304, qk_rope_head_dim=32, qk_nope_head_dim=96, v_head_dim=96, n_experts=64, n_shared_experts=2, n_experts_per_tok=4, expert_dim=1024, lora_rank=8)


def mistral_7b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=4096, n_heads=32, n_kv_heads=8, max_seq_len=8192, prelude_layers=2, coda_layers=2, attn_type="mistral_latent", kv_lora_rank=512, q_lora_rank=3072, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=96, n_shared_experts=2, n_experts_per_tok=4, expert_dim=1536, lora_rank=16)


def mistral_10b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=4096, n_heads=32, n_kv_heads=8, max_seq_len=8192, prelude_layers=2, coda_layers=2, attn_type="mistral_latent", kv_lora_rank=512, q_lora_rank=3072, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=128, n_shared_experts=2, n_experts_per_tok=4, expert_dim=1792, lora_rank=16)


def mistral_50b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=6144, n_heads=48, n_kv_heads=8, max_seq_len=8192, max_loop_iters=32, prelude_layers=3, coda_layers=3, attn_type="mistral_latent", kv_lora_rank=768, q_lora_rank=4608, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=256, n_shared_experts=4, n_experts_per_tok=4, expert_dim=3072, lora_rank=32)


def mistral_100b() -> MistralConfig:
    return _cfg(vocab_size=32000, dim=8192, n_heads=64, n_kv_heads=8, max_seq_len=1000000, max_loop_iters=32, prelude_layers=4, coda_layers=4, attn_type="mistral_latent", kv_lora_rank=1024, q_lora_rank=6144, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=256, n_shared_experts=4, n_experts_per_tok=8, expert_dim=4096, rope_theta=1000000.0, lora_rank=64, max_output_tokens=131072)


def mistral_500b() -> MistralConfig:
    return _cfg(vocab_size=100000, dim=12288, n_heads=96, n_kv_heads=16, max_seq_len=1000000, max_loop_iters=48, prelude_layers=4, coda_layers=4, attn_type="mistral_latent", kv_lora_rank=1536, q_lora_rank=9216, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=512, n_shared_experts=8, n_experts_per_tok=8, expert_dim=6144, rope_theta=1000000.0, lora_rank=128, max_output_tokens=131072)


def mistral_1t() -> MistralConfig:
    return _cfg(vocab_size=100000, dim=16384, n_heads=128, n_kv_heads=16, max_seq_len=1000000, max_loop_iters=64, prelude_layers=6, coda_layers=6, attn_type="mistral_latent", kv_lora_rank=2048, q_lora_rank=12288, qk_rope_head_dim=64, qk_nope_head_dim=128, v_head_dim=128, n_experts=512, n_shared_experts=8, n_experts_per_tok=8, expert_dim=8192, rope_theta=2000000.0, lora_rank=256, max_output_tokens=131072)
