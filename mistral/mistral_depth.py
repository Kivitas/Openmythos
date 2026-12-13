from __future__ import annotations
import math
from dataclasses import dataclass
from typing import List, Optional, Tuple
import torch
import torch.nn as nn
import torch.nn.functional as F

from mistral.main import RMSNorm

@dataclass
class MistralDepthConfig:
    vocab_size: int = 32000
    d_model: int = 2048
    n_layers: int = 24
    n_heads_q: int = 16
    n_heads_kv: int = 8
    head_dim: int = 128
    max_seq_len: int = 4096
    rope_base: float = 10000.0
    attn_dropout: float = 0.0
    norm_eps: float = 1e-06
    n_shared_experts: int = 2
    n_routed_experts: int = 64
    n_activated_experts: int = 6
    expert_hidden_dim: int = 704
    moe_balance_alpha: float = 0.001
    moe_score_func: str = 'softmax'
    moe_n_groups: int = 1
    moe_topk_groups: int = 1
    moe_route_scale: float = 1.0

class RotaryEmbedding(nn.Module):

    def __init__(self, dim: int, max_seq_len: int=8192, base: float=10000.0) -> None:
        super().__init__()
        self.dim = dim
        inv_freq = 1.0 / base ** (torch.arange(0, dim, 2).float() / dim)
        self.register_buffer('inv_freq', inv_freq, persistent=False)
        self._build_cache(max_seq_len)

    def _build_cache(self, seq_len: int) -> None:
        t = torch.arange(seq_len, device=self.inv_freq.device, dtype=self.inv_freq.dtype)
        freqs = torch.einsum('i,j->ij', t, self.inv_freq)
        emb = torch.cat([freqs, freqs], dim=-1)
        self.register_buffer('_cos', emb.cos()[None, None], persistent=False)
        self.register_buffer('_sin', emb.sin()[None, None], persistent=False)

    def forward(self, seq_len: int) -> Tuple[torch.Tensor, torch.Tensor]:
        if seq_len > self._cos.shape[2]:
            self._build_cache(seq_len * 2)
        return (self._cos[:, :, :seq_len], self._sin[:, :, :seq_len])

def _rotate_half(x: torch.Tensor) -> torch.Tensor:
    half = x.shape[-1] // 2
    return torch.cat([-x[..., half:], x[..., :half]], dim=-1)

def apply_rotary_emb(x: torch.Tensor, cos: torch.Tensor, sin: torch.Tensor) -> torch.Tensor:
    return (x * cos + _rotate_half(x) * sin).to(x.dtype)

class MistralExpert(nn.Module):

    def __init__(self, d_model: int, hidden_dim: int) -> None:
        super().__init__()
        self.w1 = nn.Linear(d_model, hidden_dim, bias=False)
        self.w3 = nn.Linear(d_model, hidden_dim, bias=False)
        self.w2 = nn.Linear(hidden_dim, d_model, bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.w2(F.silu(self.w1(x)) * self.w3(x))

class MistralGate(nn.Module):

    def __init__(self, d_model: int, n_routed_experts: int, n_activated: int, score_func: str='softmax', n_groups: int=1, topk_groups: int=1, route_scale: float=1.0, use_bias: bool=False) -> None:
        super().__init__()
        self.n_routed_experts = n_routed_experts
        self.n_activated = n_activated
        self.score_func = score_func
        self.n_groups = n_groups
        self.topk_groups = topk_groups
        self.route_scale = route_scale
        self.weight = nn.Parameter(torch.empty(n_routed_experts, d_model))
        nn.init.kaiming_uniform_(self.weight, a=math.sqrt(5))
        self.bias: Optional[nn.Parameter] = nn.Parameter(torch.zeros(n_routed_experts, dtype=torch.float32)) if use_bias else None

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor]:
        logits = F.linear(x, self.weight)
        if self.score_func == 'softmax':
            scores = logits.softmax(dim=-1, dtype=torch.float32)
        else:
            scores = logits.sigmoid().to(torch.float32)
        original_scores = scores
        routing = scores
        if self.bias is not None:
            routing = routing + self.bias
        if self.n_groups > 1:
            g = routing.view(x.size(0), self.n_groups, -1)
            if self.bias is None:
                group_scores = g.amax(dim=-1)
            else:
                group_scores = g.topk(2, dim=-1)[0].sum(dim=-1)
            _, top_groups = group_scores.topk(self.topk_groups, dim=-1)
            mask = torch.ones(x.size(0), self.n_groups, dtype=torch.bool, device=x.device).scatter_(1, top_groups, False)
            routing = g.masked_fill(mask.unsqueeze(-1), float('-inf')).flatten(1)
        _, indices = routing.topk(self.n_activated, dim=-1)
        weights = original_scores.gather(1, indices)
        if self.score_func == 'sigmoid':
            weights = weights / weights.sum(dim=-1, keepdim=True).clamp(min=1e-09)
        weights = (weights * self.route_scale).to(x.dtype)
        return (weights, indices, original_scores)

class MistralMoE(nn.Module):

    def __init__(self, cfg: MistralDepthConfig) -> None:
        super().__init__()
        self.d_model = cfg.d_model
        self.n_routed_experts = cfg.n_routed_experts
        self.n_activated_experts = cfg.n_activated_experts
        self.moe_balance_alpha = cfg.moe_balance_alpha
        shared_hidden = cfg.n_shared_experts * cfg.expert_hidden_dim
        self.shared_experts = _SharedFFN(cfg.d_model, shared_hidden)
        self.gate = MistralGate(d_model=cfg.d_model, n_routed_experts=cfg.n_routed_experts, n_activated=cfg.n_activated_experts, score_func=cfg.moe_score_func, n_groups=cfg.moe_n_groups, topk_groups=cfg.moe_topk_groups, route_scale=cfg.moe_route_scale, use_bias=False)
        self.experts = nn.ModuleList([MistralExpert(cfg.d_model, cfg.expert_hidden_dim) for _ in range(cfg.n_routed_experts)])

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, Optional[torch.Tensor]]:
        shape = x.shape
        x_flat = x.view(-1, self.d_model)
        n_tokens = x_flat.size(0)
        z = self.shared_experts(x_flat)
        weights, indices, scores = self.gate(x_flat)
        y = torch.zeros_like(x_flat)
        counts = torch.bincount(indices.flatten(), minlength=self.n_routed_experts)
        for i, expert in enumerate(self.experts):
            if counts[i].item() == 0:
                continue
            tok_idx, rank_in_k = torch.where(indices == i)
            y[tok_idx] += expert(x_flat[tok_idx]) * weights[tok_idx, rank_in_k, None]
        output = (y + z).view(shape)
        balance_loss: Optional[torch.Tensor] = None
        if self.training and self.moe_balance_alpha > 0.0:
            balance_loss = self._balance_loss(indices, scores, n_tokens)
        return (output, balance_loss)

    def _balance_loss(self, indices: torch.Tensor, scores: torch.Tensor, n_tokens: int) -> torch.Tensor:
        Nr, K = (self.n_routed_experts, self.n_activated_experts)
        counts = torch.zeros(Nr, dtype=torch.float32, device=indices.device)
        counts.scatter_add_(0, indices.flatten(), torch.ones(indices.numel(), dtype=torch.float32, device=indices.device))
        f = counts * (Nr / (K * n_tokens))
        P = scores.mean(dim=0)
        return (f * P).sum()

class _SharedFFN(nn.Module):

    def __init__(self, d_model: int, hidden_dim: int) -> None:
        super().__init__()
        self.w1 = nn.Linear(d_model, hidden_dim, bias=False)
        self.w3 = nn.Linear(d_model, hidden_dim, bias=False)
        self.w2 = nn.Linear(hidden_dim, d_model, bias=False)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.w2(F.silu(self.w1(x)) * self.w3(x))

class MistralDepthAttention(nn.Module):

    def __init__(self, cfg: MistralDepthConfig) -> None:
        super().__init__()
        if cfg.n_heads_q % cfg.n_heads_kv != 0:
            raise ValueError(f'n_heads_q ({cfg.n_heads_q}) must be divisible by n_heads_kv ({cfg.n_heads_kv}) for GQA.')
        self.n_heads_q = cfg.n_heads_q
        self.n_heads_kv = cfg.n_heads_kv
        self.head_dim = cfg.head_dim
        self.gqa_group = cfg.n_heads_q // cfg.n_heads_kv
        self.scale = cfg.head_dim ** (-0.5)
        self.dropout = cfg.attn_dropout
        inner_q = cfg.n_heads_q * cfg.head_dim
        inner_kv = cfg.n_heads_kv * cfg.head_dim
        self.q_proj = nn.Linear(cfg.d_model, inner_q, bias=False)
        self.k_proj = nn.Linear(cfg.d_model, inner_kv, bias=False)
        self.v_proj = nn.Linear(cfg.d_model, inner_kv, bias=False)
        self.o_proj = nn.Linear(inner_q, cfg.d_model, bias=False)

    def _expand_kv(self, kv: torch.Tensor) -> torch.Tensor:
        if self.gqa_group == 1:
            return kv
        return kv.repeat_interleave(self.gqa_group, dim=1)

    def forward(self, x: torch.Tensor, depth_k_cache: List[torch.Tensor], depth_v_cache: List[torch.Tensor], cos: torch.Tensor, sin: torch.Tensor) -> torch.Tensor:
        B, T, D = x.shape
        Hq, Hk, d = (self.n_heads_q, self.n_heads_kv, self.head_dim)
        Q = self.q_proj(x).view(B, T, Hq, d).transpose(1, 2)
        K = self.k_proj(x).view(B, T, Hk, d).transpose(1, 2)
        V = self.v_proj(x).view(B, T, Hk, d).transpose(1, 2)
        Q = apply_rotary_emb(Q, cos, sin)
        K = apply_rotary_emb(K, cos, sin)
        K_e = self._expand_kv(K)
        V_e = self._expand_kv(V)
        L = len(depth_k_cache)
        if L == 0:
            out = F.scaled_dot_product_attention(Q, K_e, V_e, is_causal=True, dropout_p=self.dropout if self.training else 0.0, scale=self.scale)
        else:
            seq_logits = torch.matmul(Q, K_e.transpose(-2, -1)) * self.scale
            causal_mask = torch.triu(torch.full((T, T), float('-inf'), device=x.device, dtype=Q.dtype), diagonal=1)
            seq_logits = seq_logits + causal_mask
            K_depth = torch.stack(depth_k_cache, dim=2).permute(0, 1, 3, 2, 4)
            V_depth = torch.stack(depth_v_cache, dim=2).permute(0, 1, 3, 2, 4)
            K_depth_e = self._expand_kv(K_depth)
            V_depth_e = self._expand_kv(V_depth)
            depth_logits = torch.einsum('bhid,bhild->bhil', Q, K_depth_e) * self.scale
            combined = torch.cat([seq_logits, depth_logits], dim=-1)
            weights = F.softmax(combined, dim=-1)
            if self.training and self.dropout > 0.0:
                weights = F.dropout(weights, p=self.dropout)
            seq_contrib = torch.matmul(weights[:, :, :, :T], V_e)
            depth_contrib = torch.einsum('bhil,bhild->bhid', weights[:, :, :, T:], V_depth_e)
            out = seq_contrib + depth_contrib
        out = out.transpose(1, 2).reshape(B, T, Hq * d)
        return self.o_proj(out)

class MistralDepthBlock(nn.Module):

    def __init__(self, cfg: MistralDepthConfig) -> None:
        super().__init__()
        inner_kv = cfg.n_heads_kv * cfg.head_dim
        self.attn = MistralDepthAttention(cfg)
        self.moe = MistralMoE(cfg)
        self.norm_attn = RMSNorm(cfg.d_model, cfg.norm_eps)
        self.norm_ffn = RMSNorm(cfg.d_model, cfg.norm_eps)
        self.k_write = nn.Linear(cfg.d_model, inner_kv, bias=False)
        self.v_write = nn.Linear(cfg.d_model, inner_kv, bias=False)
        self._n_heads_kv = cfg.n_heads_kv
        self._head_dim = cfg.head_dim

    def forward(self, x: torch.Tensor, depth_k_cache: List[torch.Tensor], depth_v_cache: List[torch.Tensor], cos: torch.Tensor, sin: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor, torch.Tensor, Optional[torch.Tensor]]:
        B, T, _ = x.shape
        x = self.norm_attn(x + self.attn(x, depth_k_cache, depth_v_cache, cos, sin))
        moe_out, balance_loss = self.moe(x)
        x = self.norm_ffn(x + moe_out)
        k_write = self.k_write(x).view(B, T, self._n_heads_kv, self._head_dim).transpose(1, 2)
        v_write = self.v_write(x).view(B, T, self._n_heads_kv, self._head_dim).transpose(1, 2)
        k_write = apply_rotary_emb(k_write, cos, sin)
        return (x, k_write, v_write, balance_loss)

class MistralDepthModel(nn.Module):

    def __init__(self, cfg: MistralDepthConfig) -> None:
        super().__init__()
        self.cfg = cfg
        self.embed = nn.Embedding(cfg.vocab_size, cfg.d_model)
        self.rope = RotaryEmbedding(cfg.head_dim, cfg.max_seq_len, cfg.rope_base)
        self.blocks = nn.ModuleList([MistralDepthBlock(cfg) for _ in range(cfg.n_layers)])
        self.norm_out = RMSNorm(cfg.d_model, cfg.norm_eps)
        self.lm_head = nn.Linear(cfg.d_model, cfg.vocab_size, bias=False)
        self.lm_head.weight = self.embed.weight
        self._init_weights()

    def _init_weights(self) -> None:
        for m in self.modules():
            if isinstance(m, (nn.Linear, nn.Embedding)):
                nn.init.normal_(m.weight, mean=0.0, std=0.02)
            elif isinstance(m, MistralGate):
                nn.init.kaiming_uniform_(m.weight, a=math.sqrt(5))

    def forward(self, input_ids: torch.Tensor, labels: Optional[torch.Tensor]=None) -> Tuple[torch.Tensor, Optional[torch.Tensor]]:
        if input_ids.ndim != 2 or not input_ids.numel():
            raise ValueError('input_ids must have a nonempty batch and sequence.')
        T = input_ids.shape[1]
        if T > self.cfg.max_seq_len:
            raise ValueError(f'Sequence length {T} exceeds max_seq_len={self.cfg.max_seq_len}.')
        if labels is not None and labels.shape != input_ids.shape:
            raise ValueError('labels must have the same shape as input_ids.')
        x = self.embed(input_ids)
        cos, sin = self.rope(T)
        depth_k_cache: List[torch.Tensor] = []
        depth_v_cache: List[torch.Tensor] = []
        balance_losses: List[torch.Tensor] = []
        for block in self.blocks:
            x, k_write, v_write, bal = block(x, depth_k_cache, depth_v_cache, cos, sin)
            depth_k_cache.append(k_write)
            depth_v_cache.append(v_write)
            if bal is not None:
                balance_losses.append(bal)
        x = self.norm_out(x)
        logits = self.lm_head(x)
        loss: Optional[torch.Tensor] = None
        if labels is not None:
            token_count = labels.ne(-100).sum().clamp_min(1)
            loss_logits = logits.float() if logits.dtype in (torch.float16, torch.bfloat16) else logits
            lm_loss = F.cross_entropy(
                loss_logits.reshape(-1, self.cfg.vocab_size),
                labels.reshape(-1),
                ignore_index=-100,
                reduction='sum',
            ) / token_count
            if balance_losses and self.cfg.moe_balance_alpha > 0.0:
                avg_balance = torch.stack(balance_losses).mean()
                loss = lm_loss + self.cfg.moe_balance_alpha * avg_balance
            else:
                loss = lm_loss
        return (logits, loss)

    def num_parameters(self, trainable_only: bool=False) -> int:
        params = self.parameters() if not trainable_only else (p for p in self.parameters() if p.requires_grad)
        return sum((p.numel() for p in params))

    def extra_repr(self) -> str:
        c = self.cfg
        return f'vocab={c.vocab_size}, d_model={c.d_model}, layers={c.n_layers}, heads={c.n_heads_q}/{c.n_heads_kv} (GQA), experts=shared×{c.n_shared_experts}+routed×{c.n_routed_experts}(top-{c.n_activated_experts}), params={self.num_parameters():,}'
