from __future__ import annotations

from dataclasses import dataclass
import math
from typing import Optional

import torch
import torch.nn as nn
import torch.nn.functional as F

try:
    from flash_attn import flash_attn_func
    _HAS_FLASH_ATTN = True
except (ImportError, OSError):
    _HAS_FLASH_ATTN = False


@dataclass
class MistralConfig:
    vocab_size: int = 32000
    dim: int = 2048
    n_heads: int = 16
    n_kv_heads: int = 4
    max_seq_len: int = 4096
    max_loop_iters: int = 24
    prelude_layers: int = 2
    coda_layers: int = 2
    attn_type: str = "mistral_latent"
    kv_lora_rank: int = 512
    q_lora_rank: int = 1536
    qk_rope_head_dim: int = 64
    qk_nope_head_dim: int = 128
    v_head_dim: int = 128
    n_experts: int = 64
    n_shared_experts: int = 2
    n_experts_per_tok: int = 4
    expert_dim: int = 512
    act_threshold: float = 0.99
    rope_theta: float = 500000.0
    lora_rank: int = 16
    max_output_tokens: int = 4096
    dropout: float = 0.0
    moe_router_temperature: float = 0.7
    moe_shared_expert_init: float = -0.35

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        positive_dimensions = (
            "vocab_size", "dim", "n_heads", "n_kv_heads", "max_seq_len",
            "max_loop_iters", "kv_lora_rank", "q_lora_rank", "qk_rope_head_dim",
            "v_head_dim", "n_experts", "n_experts_per_tok", "expert_dim", "lora_rank",
        )
        nonnegative_dimensions = (
            "prelude_layers", "coda_layers", "n_shared_experts", "max_output_tokens",
            "qk_nope_head_dim",
        )
        for names, minimum in ((positive_dimensions, 1), (nonnegative_dimensions, 0)):
            for name in names:
                value = getattr(self, name)
                if type(value) is not int or value < minimum:
                    raise ValueError(f"{name} must be an integer greater than or equal to {minimum}")

        if self.attn_type not in ("gqa", "mistral_latent"):
            raise ValueError("attn_type must be 'gqa' or 'mistral_latent'")
        if self.attn_type == "gqa":
            if self.n_heads % self.n_kv_heads:
                raise ValueError("n_heads must be divisible by n_kv_heads for GQA")
            if self.dim % (2 * self.n_heads):
                raise ValueError("dim must be divisible by twice n_heads for GQA RoPE")
        if self.qk_rope_head_dim % 2:
            raise ValueError("qk_rope_head_dim must be even")
        if self.n_experts_per_tok > self.n_experts:
            raise ValueError("n_experts_per_tok cannot exceed n_experts")

        for name in ("act_threshold", "rope_theta", "dropout", "moe_router_temperature", "moe_shared_expert_init"):
            value = getattr(self, name)
            if type(value) not in (int, float) or not math.isfinite(value):
                raise ValueError(f"{name} must be a finite number")
        if not 0 < self.act_threshold <= 1:
            raise ValueError("act_threshold must be greater than 0 and at most 1")
        if not 0 <= self.dropout <= 1:
            raise ValueError("dropout must be between 0 and 1")
        if self.rope_theta <= 0 or self.moe_router_temperature <= 0:
            raise ValueError("rope_theta and moe_router_temperature must be positive")


class RMSNorm(nn.Module):
    def __init__(self, dim: int, eps: float = 1e-6):
        super().__init__()
        self.eps = eps
        self.weight = nn.Parameter(torch.ones(dim))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        values = x.float() if x.dtype in (torch.float16, torch.bfloat16) else x
        rms = values.square().mean(-1, keepdim=True).add(self.eps).rsqrt()
        return (values * rms).to(x.dtype) * self.weight


def precompute_rope_freqs(dim: int, max_len: int, theta: float = 500000.0) -> torch.Tensor:
    freqs = 1.0 / theta ** (torch.arange(0, dim, 2, dtype=torch.float32) / dim)
    t = torch.arange(max_len, dtype=torch.float32)
    freqs = torch.outer(t, freqs)
    return torch.polar(torch.ones_like(freqs), freqs)


def apply_rope(x: torch.Tensor, freqs_cis: torch.Tensor) -> torch.Tensor:
    freqs = freqs_cis.unsqueeze(0).unsqueeze(2)
    even = x[..., ::2]
    odd = x[..., 1::2]
    rotated_even = even * freqs.real - odd * freqs.imag
    rotated_odd = odd * freqs.real + even * freqs.imag
    return torch.stack((rotated_even, rotated_odd), dim=-1).flatten(-2).to(x.dtype)


class GQAttention(nn.Module):
    def __init__(self, cfg: MistralConfig):
        super().__init__()
        self.n_heads    = cfg.n_heads
        self.n_kv_heads = cfg.n_kv_heads
        self.head_dim   = cfg.dim // cfg.n_heads
        self.groups     = cfg.n_heads // cfg.n_kv_heads
        self.wq = nn.Linear(cfg.dim, cfg.n_heads * self.head_dim, bias=False)
        self.wk = nn.Linear(cfg.dim, cfg.n_kv_heads * self.head_dim, bias=False)
        self.wv = nn.Linear(cfg.dim, cfg.n_kv_heads * self.head_dim, bias=False)
        self.wo = nn.Linear(cfg.n_heads * self.head_dim, cfg.dim, bias=False)
        self.dropout_p = cfg.dropout

    def forward(
        self,
        x: torch.Tensor,
        freqs_cis: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
        kv_cache: Optional[dict] = None,
        cache_key: str = "default",
    ) -> torch.Tensor:
        B, T, _ = x.shape
        q = self.wq(x).view(B, T, self.n_heads, self.head_dim)
        k = self.wk(x).view(B, T, self.n_kv_heads, self.head_dim)
        v = self.wv(x).view(B, T, self.n_kv_heads, self.head_dim)
        rope_freqs = freqs_cis[:T]
        q = apply_rope(q, rope_freqs)
        k = apply_rope(k, rope_freqs)
        if kv_cache is not None:
            if cache_key in kv_cache:
                k = torch.cat([kv_cache[cache_key]["k"], k], dim=1)
                v = torch.cat([kv_cache[cache_key]["v"], v], dim=1)
            kv_cache[cache_key] = {"k": k.detach(), "v": v.detach()}
        # Keep masks on SDPA so caller-supplied and cached masks retain their semantics.
        if (
            _HAS_FLASH_ATTN
            and q.is_cuda
            and q.dtype in (torch.float16, torch.bfloat16)
            and self.head_dim <= 256
            and mask is None
            and torch.cuda.get_device_capability(q.device)[0] >= 8
        ):
            out = flash_attn_func(q, k, v,
                                  dropout_p=self.dropout_p if self.training else 0.0,
                                  causal=False)
            out = out.contiguous().view(B, T, -1)
        else:
            k = k.repeat_interleave(self.groups, dim=2)
            v = v.repeat_interleave(self.groups, dim=2)
            q, k, v = q.transpose(1, 2), k.transpose(1, 2), v.transpose(1, 2)
            dropout_p = self.dropout_p if self.training else 0.0
            if hasattr(F, "scaled_dot_product_attention"):
                out = F.scaled_dot_product_attention(q, k, v, attn_mask=mask,
                                                     dropout_p=dropout_p, is_causal=False)
            else:
                scale = self.head_dim ** -0.5
                attn  = torch.matmul(q, k.transpose(-2, -1)) * scale
                if mask is not None:
                    attn = attn + mask
                attn = F.dropout(F.softmax(attn, dim=-1), p=dropout_p, training=self.training)
                out  = torch.matmul(attn, v)
            out = out.transpose(1, 2).contiguous().view(B, T, -1)
        return self.wo(out)


class MistralLatentAttention(nn.Module):
    def __init__(self, cfg: MistralConfig):
        super().__init__()
        self.n_heads      = cfg.n_heads
        self.kv_lora_rank = cfg.kv_lora_rank
        self.qk_rope_dim  = cfg.qk_rope_head_dim
        self.qk_nope_dim  = cfg.qk_nope_head_dim
        self.v_dim        = cfg.v_head_dim
        self.q_head_dim   = cfg.qk_nope_head_dim + cfg.qk_rope_head_dim
        self.q_down    = nn.Linear(cfg.dim, cfg.q_lora_rank, bias=False)
        self.q_norm    = RMSNorm(cfg.q_lora_rank)
        self.q_up_nope = nn.Linear(cfg.q_lora_rank, cfg.n_heads * cfg.qk_nope_head_dim, bias=False)
        self.q_up_rope = nn.Linear(cfg.q_lora_rank, cfg.n_heads * cfg.qk_rope_head_dim, bias=False)
        self.kv_down   = nn.Linear(cfg.dim, cfg.kv_lora_rank + cfg.n_heads * cfg.qk_rope_head_dim, bias=False)
        self.kv_norm   = RMSNorm(cfg.kv_lora_rank)
        self.kv_up     = nn.Linear(cfg.kv_lora_rank,
                                   cfg.n_heads * (cfg.qk_nope_head_dim + cfg.v_head_dim), bias=False)
        self.wo        = nn.Linear(cfg.n_heads * cfg.v_head_dim, cfg.dim, bias=False)
        self.attn_drop = nn.Dropout(cfg.dropout)

    def forward(
        self,
        x: torch.Tensor,
        freqs_cis: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
        kv_cache: Optional[dict] = None,
        cache_key: str = "default",
    ) -> torch.Tensor:
        B, T, _ = x.shape
        c_q    = self.q_norm(self.q_down(x))
        q_nope = self.q_up_nope(c_q).view(B, T, self.n_heads, self.qk_nope_dim)
        q_rope = self.q_up_rope(c_q).view(B, T, self.n_heads, self.qk_rope_dim)
        rope_freqs = freqs_cis[:T]
        q_rope = apply_rope(q_rope, rope_freqs)
        q      = torch.cat([q_nope, q_rope], dim=-1)
        kv_raw = self.kv_down(x)
        c_kv   = kv_raw[..., :self.kv_lora_rank]
        k_rope = kv_raw[..., self.kv_lora_rank:].view(B, T, self.n_heads, self.qk_rope_dim)
        k_rope = apply_rope(k_rope, rope_freqs)
        if kv_cache is not None:
            if cache_key in kv_cache:
                c_kv   = torch.cat([kv_cache[cache_key]["c_kv"],   c_kv],   dim=1)
                k_rope = torch.cat([kv_cache[cache_key]["k_rope"], k_rope], dim=1)
                cached_latent = c_kv.detach()
            else:
                # The projection slice would keep the unsliced key projection alive.
                cached_latent = c_kv.detach().clone(memory_format=torch.contiguous_format)
            kv_cache[cache_key] = {"c_kv": cached_latent, "k_rope": k_rope.detach()}
        S  = c_kv.shape[1]
        kv = self.kv_up(self.kv_norm(c_kv)).view(
            B, S, self.n_heads, self.qk_nope_dim + self.v_dim)
        k_nope = kv[..., :self.qk_nope_dim]
        v      = kv[..., self.qk_nope_dim:]
        k      = torch.cat([k_nope, k_rope], dim=-1)
        q, k, v = q.transpose(1, 2), k.transpose(1, 2), v.transpose(1, 2)
        dropout_p = self.attn_drop.p if self.training else 0.0
        if hasattr(F, "scaled_dot_product_attention"):
            out = F.scaled_dot_product_attention(q, k, v, attn_mask=mask,
                                                 dropout_p=dropout_p, is_causal=False)
        else:
            scale = self.q_head_dim ** -0.5
            attn  = torch.matmul(q, k.transpose(-2, -1)) * scale
            if mask is not None:
                attn = attn + mask
            attn = F.dropout(F.softmax(attn, dim=-1), p=dropout_p, training=self.training)
            out  = torch.matmul(attn, v)
        out = out.transpose(1, 2).contiguous().view(B, T, -1)
        return self.wo(out)


class Expert(nn.Module):
    def __init__(self, dim: int, expert_dim: int):
        super().__init__()
        self.gate = nn.Linear(dim, expert_dim, bias=False)
        self.up   = nn.Linear(dim, expert_dim, bias=False)
        self.down = nn.Linear(expert_dim, dim,  bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.down(F.silu(self.gate(x)) * self.up(x))


class MixtralFFN(nn.Module):
    def __init__(self, cfg: MistralConfig):
        super().__init__()
        self.n_experts = cfg.n_experts
        self.n_shared  = cfg.n_shared_experts
        self.topk      = max(1, min(cfg.n_experts_per_tok, cfg.n_experts))

        self.router = nn.Linear(cfg.dim, cfg.n_experts, bias=False)
        router_prior = torch.linspace(-0.03, 0.03, cfg.n_experts)
        self.router_bias = nn.Parameter(router_prior)
        self.router_temperature = max(float(cfg.moe_router_temperature), 1e-3)
        self.shared_gate = nn.Parameter(torch.tensor(float(cfg.moe_shared_expert_init)))
        self.router_norm = RMSNorm(cfg.dim)

        self.routed_experts = nn.ModuleList(
            [Expert(cfg.dim, cfg.expert_dim) for _ in range(cfg.n_experts)])
        self.shared_experts = nn.ModuleList(
            [Expert(cfg.dim, cfg.expert_dim) for _ in range(self.n_shared)])

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        B, T, D = x.shape
        flat = self.router_norm(x).reshape(B * T, D)
        expert_in = x.reshape(B * T, D)

        logits = (self.router(flat).float() + self.router_bias.float()) / self.router_temperature
        topk_logits, topk_idx = logits.topk(self.topk, dim=-1)
        topk_scores = F.softmax(topk_logits, dim=-1)
        topk_scores = topk_scores / topk_scores.sum(dim=-1, keepdim=True).clamp_min(1e-6)
        topk_scores = topk_scores.to(expert_in.dtype)

        out = torch.zeros_like(expert_in)
        for k in range(self.topk):
            expert_ids = topk_idx[:, k]
            token_scores = topk_scores[:, k, None]
            for expert_id in torch.unique(expert_ids):
                eid = int(expert_id.item())
                mask = expert_ids == eid
                out[mask] = out[mask] + token_scores[mask] * self.routed_experts[eid](expert_in[mask])

        if self.n_shared:
            shared_out = torch.zeros_like(expert_in)
            for shared in self.shared_experts:
                shared_out = shared_out + shared(expert_in)
            out = out + torch.sigmoid(self.shared_gate).to(flat.dtype) * shared_out / self.n_shared

        return out.view(B, T, D)


def loop_index_embedding(
    h: torch.Tensor,
    loop_t: int,
    theta: float = 10000.0,
    loop_dim: Optional[int] = None,
) -> torch.Tensor:
    dim = h.shape[-1]
    effective_dim = max(1, min(int(loop_dim or dim), dim))
    positions = torch.arange(dim, device=h.device, dtype=torch.float32)
    phase_positions = torch.remainder(positions, effective_dim)
    freqs = theta ** -(phase_positions / effective_dim)
    angles = torch.as_tensor(loop_t + 1, device=h.device, dtype=torch.float32) * freqs
    emb = torch.where((positions % 2) == 0, angles.sin(), angles.cos()).to(h.dtype)
    amplitude = min(0.125, 1.0 / math.sqrt(effective_dim))
    emb = emb * amplitude
    return h + emb.view(1, 1, dim)


class LoRAAdapter(nn.Module):
    def __init__(self, dim: int, rank: int, max_loops: int):
        super().__init__()
        self.down  = nn.Linear(dim, rank, bias=False)
        self.B     = nn.Parameter(torch.randn(rank, dim) * 0.02)
        self.scale = nn.Embedding(max_loops, rank)

    def forward(self, x: torch.Tensor, loop_t: int) -> torch.Tensor:
        max_t = self.scale.num_embeddings - 1
        t_idx = min(loop_t, max_t)
        s     = self.scale(torch.tensor(t_idx, device=x.device))
        down  = self.down(x) * s
        return down @ self.B


class TransformerBlock(nn.Module):
    def __init__(self, cfg: MistralConfig, use_moe: bool = False):
        super().__init__()
        self.attn_norm  = RMSNorm(cfg.dim)
        self.ffn_norm   = RMSNorm(cfg.dim)
        self.attn       = (MistralLatentAttention(cfg)
                           if cfg.attn_type == "mistral_latent"
                           else GQAttention(cfg))
        dense_hidden = ((cfg.dim * 8 // 3) + 255) // 256 * 256
        self.ffn        = MixtralFFN(cfg) if use_moe else Expert(cfg.dim, dense_hidden)
        self.resid_drop = nn.Dropout(cfg.dropout)

    def forward(
        self,
        x: torch.Tensor,
        freqs_cis: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
        kv_cache: Optional[dict] = None,
        cache_key: str = "default",
    ) -> torch.Tensor:
        x = x + self.resid_drop(self.attn(self.attn_norm(x), freqs_cis, mask, kv_cache, cache_key))
        x = x + self.resid_drop(self.ffn(self.ffn_norm(x)))
        return x


class LTIInjection(nn.Module):
    def __init__(self, dim: int):
        super().__init__()
        self.log_decay   = nn.Parameter(torch.full((dim,), -4.0))
        self.log_dt      = nn.Parameter(torch.full((1,), -0.5))
        self.input_gate  = nn.Parameter(torch.full((dim,), -0.75))
        self.output_gate = nn.Parameter(torch.full((dim,), 0.35))
        self.mix_gate    = nn.Parameter(torch.full((dim,), -1.0))
        self.input_norm  = RMSNorm(dim)
        self.output_norm = RMSNorm(dim)

    def get_A(self) -> torch.Tensor:
        decay = F.softplus(self.log_decay).clamp(1e-4, 32.0)
        dt    = F.softplus(self.log_dt).clamp(1e-4, 32.0)
        return torch.exp(-(dt * decay).clamp(1e-4, 32.0))

    def forward(
        self,
        h: torch.Tensor,
        e: torch.Tensor,
        transformer_out: torch.Tensor,
    ) -> torch.Tensor:
        A             = self.get_A()
        residual_gain = 1.0 - A
        input_gain    = residual_gain * torch.sigmoid(self.input_gate)
        output_gain   = residual_gain * torch.sigmoid(self.output_gate)
        candidate = input_gain * self.input_norm(e) + output_gain * self.output_norm(transformer_out)
        mixed = A * h + torch.sigmoid(self.mix_gate) * candidate
        return torch.nan_to_num(mixed)


class ACTHalting(nn.Module):
    def __init__(self, dim: int):
        super().__init__()
        self.norm = RMSNorm(dim)
        self.halt = nn.Linear(dim, 1)
        self.reset_parameters()

    def reset_parameters(self) -> None:
        nn.init.normal_(self.halt.weight, std=0.005)
        nn.init.constant_(self.halt.bias, -5.0)

    def forward(self, h: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.halt(self.norm(h))).squeeze(-1)


class RecurrentBlock(nn.Module):
    def __init__(self, cfg: MistralConfig):
        super().__init__()
        self.cfg       = cfg
        self.block     = TransformerBlock(cfg, use_moe=True)
        self.injection = LTIInjection(cfg.dim)
        self.act       = ACTHalting(cfg.dim)
        self.lora      = LoRAAdapter(cfg.dim, cfg.lora_rank, cfg.max_loop_iters)
        self.norm      = RMSNorm(cfg.dim)

    def forward(
        self,
        h: torch.Tensor,
        e: torch.Tensor,
        freqs_cis: torch.Tensor,
        mask: Optional[torch.Tensor] = None,
        n_loops: Optional[int] = None,
        kv_cache: Optional[dict] = None,
    ) -> torch.Tensor:
        cached_depth = 0 if kv_cache is None else sum(
            key.startswith("recurrent_shared_") for key in kv_cache
        )
        if n_loops is None:
            n_loops = cached_depth or (
                int(torch.randint(1, self.cfg.max_loop_iters + 1, (1,), device=h.device).item())
                if self.training
                else self.cfg.max_loop_iters
            )
        n_loops = max(1, min(int(n_loops), self.cfg.max_loop_iters))
        if cached_depth and n_loops != cached_depth:
            raise ValueError("n_loops must remain constant when reusing a KV cache")

        B, T, D = h.shape
        halted       = torch.zeros(B, T, device=h.device, dtype=torch.bool)
        cumulative_p = torch.zeros(B, T, device=h.device)
        h_out        = torch.zeros_like(h)

        for t in range(n_loops):
            h_loop   = loop_index_embedding(h, t, loop_dim=max(16, min(D, self.cfg.lora_rank * 4)))
            combined = self.norm(h_loop + e)

            trans_out = self.block(combined, freqs_cis, mask, kv_cache,
                                   cache_key=f"recurrent_shared_{t}")
            trans_out = trans_out + self.lora(trans_out, t)
            h         = self.injection(h, e, trans_out)

            p             = self.act(h)
            still_running = ~halted
            remainder     = (1.0 - cumulative_p).clamp(min=0.0)
            weight        = torch.where(
                cumulative_p + p >= self.cfg.act_threshold, remainder, p)
            weight        = weight * still_running.float()
            h_out         = h_out + weight.unsqueeze(-1) * h
            cumulative_p  = cumulative_p + p * still_running.float()
            halted        = halted | (cumulative_p >= self.cfg.act_threshold)

            if halted.all() and kv_cache is None:
                break

        still_running = ~halted
        if still_running.any():
            remainder = (1.0 - cumulative_p).clamp(min=0.0) * still_running.float()
            h_out = h_out + remainder.unsqueeze(-1) * h

        return h_out.to(h.dtype)


class Mistral(nn.Module):
    def __init__(self, cfg: MistralConfig):
        super().__init__()
        cfg.validate()
        self.cfg   = cfg
        self.embed = nn.Embedding(cfg.vocab_size, cfg.dim)

        freqs_gqa = precompute_rope_freqs(cfg.dim // cfg.n_heads, cfg.max_seq_len, cfg.rope_theta)
        self.register_buffer("freqs_cis", freqs_gqa)
        freqs_la  = precompute_rope_freqs(cfg.qk_rope_head_dim, cfg.max_seq_len, cfg.rope_theta)
        self.register_buffer("freqs_cis_mistral_latent", freqs_la)

        self.prelude   = nn.ModuleList(
            [TransformerBlock(cfg, use_moe=False) for _ in range(cfg.prelude_layers)])
        self.recurrent = RecurrentBlock(cfg)
        self.coda      = nn.ModuleList(
            [TransformerBlock(cfg, use_moe=False) for _ in range(cfg.coda_layers)])
        self.norm = RMSNorm(cfg.dim)
        self.head = nn.Linear(cfg.dim, cfg.vocab_size, bias=False)
        self.head.weight = self.embed.weight
        self._init_weights()

    def load_state_dict(self, state_dict, strict: bool = True, assign: bool = False):
        result = super().load_state_dict(state_dict, strict=strict, assign=assign)
        self.head.weight = self.embed.weight
        return result

    def _apply(self, fn, recurse: bool = True):
        rotary_buffers = (self.freqs_cis, self.freqs_cis_mistral_latent)

        def convert(tensor):
            if all(tensor is not buffer for buffer in rotary_buffers):
                return fn(tensor)
            # Apply device moves while preserving both phases across real dtype casts.
            parts = fn(torch.view_as_real(tensor))
            if parts.dtype in (torch.float16, torch.bfloat16):
                return tensor.to(parts.device)
            return torch.view_as_complex(parts)

        return super()._apply(convert, recurse=recurse)

    def _init_weights(self) -> None:
        for m in self.modules():
            if isinstance(m, nn.Linear):
                nn.init.normal_(m.weight, std=0.02)
            elif isinstance(m, nn.Embedding):
                nn.init.normal_(m.weight, std=0.02)
        for m in self.modules():
            if isinstance(m, ACTHalting):
                m.reset_parameters()

    @staticmethod
    def _causal_mask(seq_len: int, device: torch.device, dtype: torch.dtype, prefix_len: int = 0) -> torch.Tensor:
        shape = (1, 1, seq_len, prefix_len + seq_len)
        mask = torch.full(shape, float("-inf"), device=device, dtype=dtype)
        return torch.triu(mask, diagonal=prefix_len + 1)

    def _validate_input(self, input_ids: torch.Tensor, start_pos: int) -> int:
        if input_ids.ndim != 2 or not input_ids.numel():
            raise ValueError("input_ids must have shape (batch, sequence) with a nonempty batch and sequence")
        if type(start_pos) is not int or start_pos < 0:
            raise ValueError("start_pos must be a nonnegative integer")
        seq_len = input_ids.shape[1]
        if start_pos + seq_len > self.cfg.max_seq_len:
            raise ValueError(f"Input ending at position {start_pos + seq_len} exceeds max_seq_len={self.cfg.max_seq_len}")
        return seq_len

    def forward(
        self,
        input_ids: torch.Tensor,
        n_loops: Optional[int] = None,
        kv_cache: Optional[dict] = None,
        start_pos: int = 0,
    ) -> torch.Tensor:
        T      = self._validate_input(input_ids, start_pos)
        device = input_ids.device
        x      = self.embed(input_ids)

        freqs_cis = (
            self.freqs_cis_mistral_latent
            if self.cfg.attn_type == "mistral_latent"
            else self.freqs_cis
        )[start_pos : start_pos + T]

        prefix_len = start_pos if kv_cache is not None else 0
        if kv_cache is not None:
            entry = kv_cache.get("recurrent_shared_0")
            key = "c_kv" if self.cfg.attn_type == "mistral_latent" else "k"
            cached = entry.get(key) if entry is not None else None
            expected_shape = (input_ids.shape[0], prefix_len)
            actual_shape = cached.shape[:2] if cached is not None else (input_ids.shape[0], 0)
            if actual_shape != expected_shape:
                raise ValueError("start_pos and input batch must match the KV cache")

        mask = self._causal_mask(T, device, x.dtype, prefix_len) if T > 1 else None

        working_cache = kv_cache.copy() if kv_cache is not None else None
        for i, layer in enumerate(self.prelude):
            x = layer(x, freqs_cis, mask, working_cache, cache_key=f"prelude_{i}")

        e = x
        x = self.recurrent(x, e, freqs_cis, mask, n_loops, working_cache)

        for i, layer in enumerate(self.coda):
            x = layer(x, freqs_cis, mask, working_cache, cache_key=f"coda_{i}")

        logits = self.head(self.norm(x))
        if kv_cache is not None:
            kv_cache.update(working_cache)
        return logits

    @torch.no_grad()
    def generate(
        self,
        input_ids: torch.Tensor,
        max_new_tokens: int = 64,
        n_loops: int = 24,
        temperature: float = 1.0,
        top_k: int = 50,
        top_p: float = 0.95,
    ) -> torch.Tensor:
        """Generate up to the output and context limits, using greedy decoding at zero temperature."""
        kv_cache: dict = {}
        prompt_len = self._validate_input(input_ids, 0)
        if type(max_new_tokens) is not int or max_new_tokens < 0:
            raise ValueError("max_new_tokens must be a nonnegative integer")
        if not math.isfinite(temperature) or temperature < 0:
            raise ValueError("temperature must be a finite nonnegative number")
        if type(top_k) is not int or top_k < 0:
            raise ValueError("top_k must be a nonnegative integer")
        if not 0 <= top_p <= 1:
            raise ValueError("top_p must be between 0 and 1")
        max_new_tokens = min(max_new_tokens, self.cfg.max_output_tokens, self.cfg.max_seq_len - prompt_len)

        for step in range(max_new_tokens):
            cur_ids   = input_ids if step == 0 else input_ids[:, -1:]
            start_pos = 0 if step == 0 else prompt_len + step - 1
            logits    = self.forward(cur_ids, n_loops=n_loops,
                                     kv_cache=kv_cache, start_pos=start_pos)
            logits    = logits[:, -1, :].float()
            if temperature == 0:
                next_tok = logits.argmax(dim=-1, keepdim=True)
            else:
                logits = (logits - logits.amax(dim=-1, keepdim=True)) / max(temperature, 1e-5)
                if top_k > 0:
                    v, _ = logits.topk(min(top_k, logits.size(-1)))
                    logits[logits < v[:, -1:]] = float("-inf")

                if 0.0 < top_p < 1.0:
                    sorted_logits, sorted_idx = torch.sort(logits, descending=True)
                    sorted_probs = F.softmax(sorted_logits, dim=-1)
                    cumprobs = torch.cumsum(sorted_probs, dim=-1)
                    remove = cumprobs > top_p
                    remove[:, 1:] = remove[:, :-1].clone()
                    remove[:, 0] = False
                    sorted_logits[remove] = float("-inf")
                    logits = torch.zeros_like(logits).scatter_(1, sorted_idx, sorted_logits)

                probs = F.softmax(logits, dim=-1)
                next_tok = torch.multinomial(probs, num_samples=1)
            input_ids = torch.cat([input_ids, next_tok], dim=1)

        return input_ids



