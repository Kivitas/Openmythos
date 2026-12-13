import pytest

torch = pytest.importorskip("torch")
from mistral.main import ACTHalting, Expert, GQAttention, LTIInjection, LoRAAdapter, MistralLatentAttention, MixtralFFN, MistralConfig, Mistral, RecurrentBlock, RMSNorm, TransformerBlock, apply_rope, loop_index_embedding, precompute_rope_freqs
B, T = (2, 8)

def gqa_cfg(**overrides) -> MistralConfig:
    defaults = dict(vocab_size=200, dim=64, n_heads=4, n_kv_heads=2, max_seq_len=32, max_loop_iters=3, prelude_layers=1, coda_layers=1, attn_type='gqa', n_experts=4, n_shared_experts=1, n_experts_per_tok=2, expert_dim=16, act_threshold=0.99, lora_rank=4, kv_lora_rank=16, q_lora_rank=32, qk_rope_head_dim=8, qk_nope_head_dim=8, v_head_dim=8)
    defaults.update(overrides)
    return MistralConfig(**defaults)

def mistral_latent_cfg(**overrides) -> MistralConfig:
    return gqa_cfg(attn_type='mistral_latent', **overrides)

class TestRMSNorm:

    def test_output_shape(self):
        norm = RMSNorm(64)
        x = torch.randn(2, 8, 64)
        assert norm(x).shape == x.shape

    def test_unit_rms(self):
        norm = RMSNorm(64)
        torch.nn.init.ones_(norm.weight)
        x = torch.randn(4, 64)
        out = norm(x)
        rms = out.pow(2).mean(-1).sqrt()
        assert torch.allclose(rms, torch.ones_like(rms), atol=0.0001)

    def test_learnable_weight(self):
        norm = RMSNorm(8)
        assert norm.weight.requires_grad

class TestRoPE:

    def test_precompute_shape(self):
        freqs = precompute_rope_freqs(dim=16, max_len=32)
        assert freqs.shape == (32, 8)
        assert freqs.is_complex()

    def test_apply_rope_shape(self):
        freqs = precompute_rope_freqs(dim=16, max_len=32)
        x = torch.randn(B, T, 4, 16)
        out = apply_rope(x, freqs[:T])
        assert out.shape == x.shape

    def test_apply_rope_preserves_norm(self):
        freqs = precompute_rope_freqs(dim=16, max_len=32)
        x = torch.randn(B, T, 4, 16)
        out = apply_rope(x, freqs[:T])
        assert torch.allclose(x.norm(dim=-1), out.norm(dim=-1), atol=1e-05)

    def test_different_positions_differ(self):
        freqs = precompute_rope_freqs(dim=16, max_len=32)
        x = torch.ones(1, 2, 1, 16)
        out = apply_rope(x, freqs[:2])
        assert not torch.allclose(out[0, 0], out[0, 1])

class TestRoPEExtended:

    def test_position_zero_is_unit_phasor(self):
        freqs = precompute_rope_freqs(dim=16, max_len=8)
        expected = torch.ones(8, dtype=torch.complex64)
        assert torch.allclose(freqs[0], expected, atol=1e-06)

    def test_all_phasors_have_unit_magnitude(self):
        freqs = precompute_rope_freqs(dim=16, max_len=32)
        assert torch.allclose(freqs.abs(), torch.ones_like(freqs.abs()), atol=1e-06)

    def test_angles_equal_outer_product(self):
        dim, max_len, theta = (8, 6, 500000.0)
        freqs = precompute_rope_freqs(dim=dim, max_len=max_len, theta=theta)
        base = 1.0 / theta ** (torch.arange(0, dim, 2, dtype=torch.float32) / dim)
        t = torch.arange(max_len, dtype=torch.float32)
        expected = torch.polar(torch.ones(max_len, dim // 2), torch.outer(t, base))
        assert torch.allclose(freqs.real, expected.real, atol=1e-06)
        assert torch.allclose(freqs.imag, expected.imag, atol=1e-06)

    def test_higher_theta_produces_smaller_angles(self):
        dim, max_len = (16, 8)
        freqs_fast = precompute_rope_freqs(dim=dim, max_len=max_len, theta=100.0)
        freqs_slow = precompute_rope_freqs(dim=dim, max_len=max_len, theta=500000.0)
        assert (freqs_fast[1, 1:].angle().abs() > freqs_slow[1, 1:].angle().abs()).all()

    def test_default_theta_matches_explicit(self):
        f1 = precompute_rope_freqs(16, 8)
        f2 = precompute_rope_freqs(16, 8, theta=500000.0)
        assert torch.allclose(f1.real, f2.real) and torch.allclose(f1.imag, f2.imag)

    def test_position_zero_is_identity(self):
        freqs = precompute_rope_freqs(dim=16, max_len=8)
        x = torch.randn(2, 1, 4, 16)
        out = apply_rope(x, freqs[:1])
        assert torch.allclose(x, out, atol=1e-06)

    def test_dtype_float32_preserved(self):
        freqs = precompute_rope_freqs(dim=16, max_len=16)
        x = torch.randn(1, 4, 2, 16).float()
        assert apply_rope(x, freqs[:4]).dtype == torch.float32

    def test_dtype_float16_preserved(self):
        freqs = precompute_rope_freqs(dim=16, max_len=16)
        x = torch.randn(1, 4, 2, 16).half()
        assert apply_rope(x, freqs[:4]).dtype == torch.float16

    def test_inverse_rotation_recovers_input(self):
        dim = 16
        freqs = precompute_rope_freqs(dim=dim, max_len=8)
        x = torch.randn(2, 4, 3, dim)
        rotated = apply_rope(x, freqs[:4])
        xc = torch.view_as_complex(rotated.float().reshape(*rotated.shape[:-1], -1, 2))
        inv = freqs.conj()[:4].unsqueeze(0).unsqueeze(2)
        recovered = torch.view_as_real(xc * inv).flatten(-2).to(x.dtype)
        assert torch.allclose(x, recovered, atol=1e-05)

    def test_batch_independence(self):
        dim = 16
        freqs = precompute_rope_freqs(dim=dim, max_len=16)
        torch.manual_seed(7)
        x_a = torch.randn(1, 4, 2, dim)
        x_b = torch.randn(1, 4, 2, dim)
        solo = apply_rope(x_a, freqs[:4])
        batched = apply_rope(torch.cat([x_a, x_b], dim=0), freqs[:4])[:1]
        assert torch.allclose(solo, batched, atol=1e-06)

    def test_head_independence(self):
        dim = 16
        freqs = precompute_rope_freqs(dim=dim, max_len=8)
        x = torch.randn(1, 4, 1, dim).expand(1, 4, 3, dim).contiguous()
        out = apply_rope(x, freqs[:4])
        assert torch.allclose(out[:, :, 0], out[:, :, 1], atol=1e-06)
        assert torch.allclose(out[:, :, 1], out[:, :, 2], atol=1e-06)

    def test_relative_position_property(self):
        dim, max_len = (16, 32)
        freqs = precompute_rope_freqs(dim=dim, max_len=max_len)
        torch.manual_seed(42)
        q = torch.randn(1, 1, 1, dim)
        k = torch.randn(1, 1, 1, dim)

        def rope_at(tensor, pos):
            seq = torch.zeros(1, pos + 1, 1, dim)
            seq[0, pos] = tensor[0, 0]
            return apply_rope(seq, freqs[:pos + 1])[:, pos:pos + 1]
        dot_3_9 = (rope_at(q, 3) * rope_at(k, 9)).sum()
        dot_1_7 = (rope_at(q, 1) * rope_at(k, 7)).sum()
        assert torch.allclose(dot_3_9, dot_1_7, atol=1e-05)

    def test_max_len_boundary(self):
        max_len = 10
        freqs = precompute_rope_freqs(dim=8, max_len=max_len)
        x = torch.randn(1, max_len, 2, 8)
        out = apply_rope(x, freqs)
        assert out.shape == x.shape
        assert not torch.isnan(out).any()

    def test_exceeds_max_len_raises(self):
        freqs = precompute_rope_freqs(dim=8, max_len=4)
        x = torch.randn(1, 8, 2, 8)
        with pytest.raises(RuntimeError):
            apply_rope(x, freqs)

class TestGQAttention:

    def setup_method(self):
        self.cfg = gqa_cfg()
        self.freqs = precompute_rope_freqs(self.cfg.dim // self.cfg.n_heads, self.cfg.max_seq_len)
        self.attn = GQAttention(self.cfg)

    def test_output_shape(self):
        x = torch.randn(B, T, self.cfg.dim)
        out = self.attn(x, self.freqs)
        assert out.shape == (B, T, self.cfg.dim)

    def test_kv_cache_accumulates(self):
        cache = {}
        x = torch.randn(B, T, self.cfg.dim)
        self.attn(x, self.freqs, kv_cache=cache, cache_key='layer0')
        assert 'layer0' in cache
        k_len = cache['layer0']['k'].shape[1]
        self.attn(x, self.freqs, kv_cache=cache, cache_key='layer0')
        assert cache['layer0']['k'].shape[1] == k_len + T

    def test_with_causal_mask(self):
        x = torch.randn(B, T, self.cfg.dim)
        mask = torch.full((1, 1, T, T), float('-inf'))
        mask = torch.triu(mask, diagonal=1)
        out = self.attn(x, self.freqs, mask=mask)
        assert out.shape == (B, T, self.cfg.dim)

class TestMistralLatentAttention:

    def setup_method(self):
        self.cfg = mistral_latent_cfg()
        self.freqs = precompute_rope_freqs(self.cfg.qk_rope_head_dim, self.cfg.max_seq_len)
        self.attn = MistralLatentAttention(self.cfg)

    def test_output_shape(self):
        x = torch.randn(B, T, self.cfg.dim)
        out = self.attn(x, self.freqs)
        assert out.shape == (B, T, self.cfg.dim)

    def test_cache_stores_compressed_kv(self):
        cache = {}
        x = torch.randn(B, T, self.cfg.dim)
        self.attn(x, self.freqs, kv_cache=cache, cache_key='mistral_latent0')
        assert 'c_kv' in cache['mistral_latent0']
        assert 'k_rope' in cache['mistral_latent0']
        assert cache['mistral_latent0']['c_kv'].shape[-1] == self.cfg.kv_lora_rank

    def test_cache_accumulates_across_steps(self):
        cache = {}
        x = torch.randn(B, T, self.cfg.dim)
        self.attn(x, self.freqs, kv_cache=cache, cache_key='mistral_latent0')
        first_len = cache['mistral_latent0']['c_kv'].shape[1]
        self.attn(x, self.freqs, kv_cache=cache, cache_key='mistral_latent0')
        assert cache['mistral_latent0']['c_kv'].shape[1] == first_len + T

    def test_with_causal_mask(self):
        x = torch.randn(B, T, self.cfg.dim)
        mask = torch.triu(torch.full((1, 1, T, T), float('-inf')), diagonal=1)
        out = self.attn(x, self.freqs, mask=mask)
        assert out.shape == (B, T, self.cfg.dim)

class TestExpert:

    def test_output_shape(self):
        expert = Expert(dim=64, expert_dim=32)
        x = torch.randn(B, T, 64)
        assert expert(x).shape == (B, T, 64)

    def test_flat_input(self):
        expert = Expert(dim=32, expert_dim=16)
        x = torch.randn(5, 32)
        assert expert(x).shape == (5, 32)

class TestMixtralFFN:

    def setup_method(self):
        self.cfg = gqa_cfg()
        self.moe = MixtralFFN(self.cfg)

    def test_output_shape(self):
        x = torch.randn(B, T, self.cfg.dim)
        assert self.moe(x).shape == (B, T, self.cfg.dim)

    def test_router_bias_trainable(self):
        param_names = {n for n, _ in self.moe.named_parameters()}
        assert 'router_bias' in param_names
        assert self.moe.router_bias.requires_grad

    def test_shared_experts_always_fire(self):
        for exp in self.moe.routed_experts:
            for p in exp.parameters():
                p.data.zero_()
        x = torch.randn(B, T, self.cfg.dim)
        out = self.moe(x)
        assert out.abs().sum() > 0

class TestLoopIndexEmbedding:

    def test_output_shape(self):
        h = torch.randn(B, T, 64)
        out = loop_index_embedding(h, loop_t=0, loop_dim=8)
        assert out.shape == h.shape

    def test_different_iterations_differ(self):
        h = torch.zeros(1, 1, 64)
        out0 = loop_index_embedding(h, loop_t=0, loop_dim=8)
        out1 = loop_index_embedding(h, loop_t=1, loop_dim=8)
        assert not torch.allclose(out0, out1)

    def test_all_dims_receive_loop_signal(self):
        h = torch.zeros(1, 1, 64)
        out = loop_index_embedding(h, loop_t=3, loop_dim=8)
        assert torch.count_nonzero(out).item() == out.numel()

class TestLoRAAdapter:

    def setup_method(self):
        self.lora = LoRAAdapter(dim=64, rank=8, max_loops=10)

    def test_output_shape(self):
        x = torch.randn(B, T, 64)
        out = self.lora(x, loop_t=0)
        assert out.shape == (B, T, 64)

    def test_different_loops_differ(self):
        x = torch.randn(B, T, 64)
        out0 = self.lora(x, loop_t=0)
        out1 = self.lora(x, loop_t=1)
        assert not torch.allclose(out0, out1)

class TestTransformerBlock:

    def test_gqa_output_shape(self):
        cfg = gqa_cfg()
        block = TransformerBlock(cfg, use_moe=False)
        freqs = precompute_rope_freqs(cfg.dim // cfg.n_heads, cfg.max_seq_len)
        x = torch.randn(B, T, cfg.dim)
        assert block(x, freqs).shape == (B, T, cfg.dim)

    def test_mistral_latent_output_shape(self):
        cfg = mistral_latent_cfg()
        block = TransformerBlock(cfg, use_moe=False)
        freqs = precompute_rope_freqs(cfg.qk_rope_head_dim, cfg.max_seq_len)
        x = torch.randn(B, T, cfg.dim)
        assert block(x, freqs).shape == (B, T, cfg.dim)

    def test_moe_block_output_shape(self):
        cfg = gqa_cfg()
        block = TransformerBlock(cfg, use_moe=True)
        freqs = precompute_rope_freqs(cfg.dim // cfg.n_heads, cfg.max_seq_len)
        x = torch.randn(B, T, cfg.dim)
        assert block(x, freqs).shape == (B, T, cfg.dim)

    def test_attn_type_selection(self):
        assert isinstance(TransformerBlock(gqa_cfg()).attn, GQAttention)
        assert isinstance(TransformerBlock(mistral_latent_cfg()).attn, MistralLatentAttention)

class TestLTIInjection:

    def setup_method(self):
        self.inj = LTIInjection(dim=64)

    def test_output_shape(self):
        h = torch.randn(B, T, 64)
        e = torch.randn(B, T, 64)
        t = torch.randn(B, T, 64)
        assert self.inj(h, e, t).shape == (B, T, 64)

    def test_spectral_radius_lt_1(self):
        A = self.inj.get_A()
        assert A.max().item() < 1.0

    def test_spectral_radius_gt_0(self):
        A = self.inj.get_A()
        assert A.min().item() > 0.0

    def test_spectral_radius_stable_after_large_grad_step(self):
        opt = torch.optim.SGD(self.inj.parameters(), lr=1000.0)
        h = torch.randn(B, T, 64)
        e = torch.randn(B, T, 64)
        t = torch.randn(B, T, 64)
        loss = self.inj(h, e, t).sum()
        loss.backward()
        opt.step()
        A = self.inj.get_A()
        assert A.max().item() < 1.0

class TestACTHalting:

    def setup_method(self):
        self.act = ACTHalting(dim=64)

    def test_output_shape(self):
        h = torch.randn(B, T, 64)
        p = self.act(h)
        assert p.shape == (B, T)

    def test_values_in_01(self):
        h = torch.randn(B, T, 64)
        p = self.act(h)
        assert p.min().item() >= 0.0
        assert p.max().item() <= 1.0

    def test_continue_biased_initialization(self):
        h = torch.zeros(B, T, 64)
        p = self.act(h)
        assert p.mean().item() < 0.03

class TestRecurrentBlock:

    def setup_method(self):
        self.cfg = gqa_cfg()
        self.block = RecurrentBlock(self.cfg)
        self.freqs = precompute_rope_freqs(self.cfg.dim // self.cfg.n_heads, self.cfg.max_seq_len)

    def test_output_shape(self):
        h = torch.randn(B, T, self.cfg.dim)
        e = torch.randn(B, T, self.cfg.dim)
        out = self.block(h, e, self.freqs)
        assert out.shape == (B, T, self.cfg.dim)

    def test_more_loops_changes_output(self):
        h = torch.randn(B, T, self.cfg.dim)
        e = torch.randn(B, T, self.cfg.dim)
        out1 = self.block(h.clone(), e.clone(), self.freqs, n_loops=1)
        out3 = self.block(h.clone(), e.clone(), self.freqs, n_loops=3)
        assert not torch.allclose(out1, out3)

    def test_single_loop_runs(self):
        h = torch.randn(B, T, self.cfg.dim)
        e = torch.randn(B, T, self.cfg.dim)
        out = self.block(h, e, self.freqs, n_loops=1)
        assert out.shape == (B, T, self.cfg.dim)

class TestMistralGQA:

    def setup_method(self):
        self.cfg = gqa_cfg()
        self.model = Mistral(self.cfg)
        self.ids = torch.randint(0, self.cfg.vocab_size, (B, T))

    def test_forward_shape(self):
        logits = self.model(self.ids)
        assert logits.shape == (B, T, self.cfg.vocab_size)

    def test_forward_no_nan(self):
        logits = self.model(self.ids)
        assert not torch.isnan(logits).any()

    def test_generate_shape(self):
        out = self.model.generate(self.ids, max_new_tokens=4, n_loops=2)
        assert out.shape == (B, T + 4)

    def test_weight_tying(self):
        assert self.model.head.weight is self.model.embed.weight

    def test_act_bias_survives_model_init(self):
        expected = torch.full_like(self.model.recurrent.act.halt.bias, -5.0)
        assert torch.allclose(self.model.recurrent.act.halt.bias, expected)
        assert self.model.recurrent.act.halt.weight.std().item() < 0.01

    def test_lti_spectral_radius(self):
        A = self.model.recurrent.injection.get_A()
        assert A.max().item() < 1.0

    def test_depth_extrapolation_changes_output(self):
        logits_shallow = self.model(self.ids, n_loops=1)
        logits_deep = self.model(self.ids, n_loops=3)
        assert not torch.allclose(logits_shallow, logits_deep)

    def test_kv_cache_generate_matches_no_cache(self):
        torch.manual_seed(0)
        prompt = torch.randint(0, self.cfg.vocab_size, (1, T))
        with torch.no_grad():
            logits_no_cache = self.model(prompt, n_loops=2)[:, -1, :]
            cache = {}
            logits_cached = self.model(prompt, n_loops=2, kv_cache=cache)[:, -1, :]
        assert torch.allclose(logits_no_cache, logits_cached, atol=0.0001)

    def test_single_token_forward(self):
        single = torch.randint(0, self.cfg.vocab_size, (B, 1))
        logits = self.model(single)
        assert logits.shape == (B, 1, self.cfg.vocab_size)

class TestMistralLatent:

    def setup_method(self):
        self.cfg = mistral_latent_cfg()
        self.model = Mistral(self.cfg)
        self.ids = torch.randint(0, self.cfg.vocab_size, (B, T))

    def test_forward_shape(self):
        logits = self.model(self.ids)
        assert logits.shape == (B, T, self.cfg.vocab_size)

    def test_forward_no_nan(self):
        assert not torch.isnan(self.model(self.ids)).any()

    def test_generate_shape(self):
        out = self.model.generate(self.ids, max_new_tokens=4, n_loops=2)
        assert out.shape == (B, T + 4)

    def test_lti_spectral_radius(self):
        A = self.model.recurrent.injection.get_A()
        assert A.max().item() < 1.0

    def test_mistral_latent_cache_is_compressed(self):
        cache = {}
        with torch.no_grad():
            self.model(self.ids, kv_cache=cache)
        mistral_latent_entries = {k: v for k, v in cache.items() if 'c_kv' in v}
        assert len(mistral_latent_entries) > 0
        for entry in mistral_latent_entries.values():
            assert entry['c_kv'].shape[-1] == self.cfg.kv_lora_rank

class TestAttnTypeSwap:

    def test_gqa_and_mistral_latent_produce_different_outputs(self):
        cfg_gqa = gqa_cfg()
        cfg_mistral_latent = mistral_latent_cfg()
        ids = torch.randint(0, cfg_gqa.vocab_size, (B, T))
        logits_gqa = Mistral(cfg_gqa)(ids)
        logits_mistral_latent = Mistral(cfg_mistral_latent)(ids)
        assert not torch.allclose(logits_gqa, logits_mistral_latent)

    def test_both_modes_produce_valid_shapes(self):
        ids = torch.randint(0, 200, (B, T))
        for attn_type in ('gqa', 'mistral_latent'):
            cfg = gqa_cfg(attn_type=attn_type)
            logits = Mistral(cfg)(ids)
            assert logits.shape == (B, T, cfg.vocab_size)

    def test_mistral_latent_fewer_kv_cache_bytes(self):
        ids = torch.randint(0, 200, (1, T))
        cache_gqa, cache_mistral_latent = ({}, {})
        with torch.no_grad():
            Mistral(gqa_cfg()).eval()(ids, kv_cache=cache_gqa)
            Mistral(mistral_latent_cfg(kv_lora_rank=8)).eval()(ids, kv_cache=cache_mistral_latent)

        def cache_bytes(cache):
            return sum(t.untyped_storage().nbytes() for entry in cache.values() for t in entry.values())
        assert cache_bytes(cache_mistral_latent) < cache_bytes(cache_gqa)


@pytest.mark.parametrize("make_config", [gqa_cfg, mistral_latent_cfg])
def test_chunked_cached_inference_matches_full_sequence(make_config):
    cfg = make_config(kv_lora_rank=15)
    model = Mistral(cfg).eval()
    ids = torch.randint(0, cfg.vocab_size, (2, 8))
    cache = {}
    with torch.inference_mode():
        full = model(ids)
        prefill = model(ids[:, :3], kv_cache=cache)
        chunk = model(ids[:, 3:7], start_pos=3, kv_cache=cache)
        final_token = model(ids[:, 7:], start_pos=7, kv_cache=cache)
    torch.testing.assert_close(torch.cat((prefill, chunk, final_token), dim=1), full)


@pytest.mark.parametrize("dtype", [torch.float16, torch.bfloat16])
def test_inference_preserves_rope_and_output_dtype(dtype):
    cfg = mistral_latent_cfg(kv_lora_rank=15)
    model = Mistral(cfg).eval()
    original_frequencies = model.freqs_cis_mistral_latent.clone()
    model.to(dtype=dtype)
    ids = torch.randint(0, cfg.vocab_size, (1, 3))
    with torch.inference_mode():
        output = model(ids)
    assert output.dtype == dtype
    assert torch.isfinite(output).all()
    torch.testing.assert_close(model.freqs_cis_mistral_latent, original_frequencies)


def test_generation_respects_limits_and_zero_temperature():
    cfg = gqa_cfg(max_seq_len=5, max_output_tokens=2)
    model = Mistral(cfg).eval()
    prompt = torch.tensor([[1, 2]])
    with torch.inference_mode():
        expected = model(prompt)[:, -1].argmax(dim=-1)
        result = model.generate(prompt, max_new_tokens=50, temperature=0)
    assert result.shape == (1, 4)
    torch.testing.assert_close(result[:, 2], expected)
    assert model.generate(result, max_new_tokens=50).shape == (1, 5)


def test_forward_reports_context_and_cache_errors():
    model = Mistral(gqa_cfg(max_seq_len=3)).eval()
    with pytest.raises(ValueError, match="max_seq_len=3"):
        model(torch.ones((1, 4), dtype=torch.long))
    with pytest.raises(ValueError, match="match the KV cache"):
        model(torch.ones((1, 1), dtype=torch.long), kv_cache={}, start_pos=1)


def test_cache_remains_usable_after_loop_depth_error():
    model = Mistral(gqa_cfg()).eval()
    first, second = torch.tensor([[1]]), torch.tensor([[2]])
    cache = {}
    with torch.inference_mode():
        model(first, n_loops=1, kv_cache=cache)
        with pytest.raises(ValueError, match="n_loops must remain constant"):
            model(second, n_loops=2, start_pos=1, kv_cache=cache)
        for entry in cache.values():
            assert entry["k"].shape[1] == 1
        result = model(second, start_pos=1, kv_cache=cache)
        expected = model(torch.cat((first, second), dim=1), n_loops=1)[:, -1:]
    torch.testing.assert_close(result, expected)


@pytest.mark.parametrize(
    "override, message",
    [
        ({"attn_type": "invalid"}, "attn_type"),
        ({"max_loop_iters": 0}, "max_loop_iters"),
        ({"n_kv_heads": 3}, "n_heads.*divisible"),
        ({"dropout": float("nan")}, "dropout"),
    ],
)
def test_config_rejects_invalid_model_parameters(override, message):
    with pytest.raises(ValueError, match=message):
        gqa_cfg(**override)


def test_config_file_checks_structure_and_typos(tmp_path):
    from mistral.config_io import load_config, save_config

    path = tmp_path / "config.json"
    cfg = gqa_cfg()
    assert load_config(save_config(cfg, path)) == cfg
    path.write_text('{"dropuot": 0.1}', encoding="utf-8")
    with pytest.raises(ValueError, match="config.json.*dropuot"):
        load_config(path)
    path.write_text("null", encoding="utf-8")
    with pytest.raises(ValueError, match="JSON object"):
        load_config(path)


def test_checkpoint_order_and_legacy_payload(tmp_path):
    from mistral.checkpointing import build_model_from_checkpoint, latest_checkpoint, save_model_checkpoint
    from mistral.config_io import config_to_dict

    cfg = gqa_cfg()
    model = Mistral(cfg)
    save_model_checkpoint(tmp_path / "step_9.pt", model, cfg, 9)
    legacy = tmp_path / "step_10.pt"
    torch.save({"state_dict": model.state_dict(), "config": config_to_dict(cfg)}, legacy)
    (tmp_path / "step_latest.pt").touch()
    (tmp_path / "step_200.pt").mkdir()

    assert latest_checkpoint(tmp_path) == legacy
    loaded, loaded_cfg, _ = build_model_from_checkpoint(legacy)
    assert loaded_cfg == cfg
    assert loaded.head.weight is loaded.embed.weight
    torch.testing.assert_close(loaded.embed.weight, model.embed.weight)


def test_failed_checkpoint_save_preserves_original(tmp_path, monkeypatch):
    from mistral.checkpointing import save_model_checkpoint

    cfg = gqa_cfg()
    model = Mistral(cfg)
    path = save_model_checkpoint(tmp_path / "step_1.pt", model, cfg, 1)
    original = path.read_bytes()

    def interrupted_save(payload, handle):
        handle.write(b"incomplete")
        raise OSError("interrupted")

    monkeypatch.setattr(torch, "save", interrupted_save)
    with pytest.raises(OSError, match="interrupted"):
        save_model_checkpoint(path, model, cfg, 1)
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == original


def test_depth_model_handles_ignored_labels_and_noncontiguous_inputs():
    from mistral.mistral_depth import MistralDepthConfig, MistralDepthModel

    cfg = MistralDepthConfig(
        vocab_size=32, d_model=16, n_layers=2, n_heads_q=4, n_heads_kv=2,
        head_dim=4, n_routed_experts=2, n_activated_experts=1, expert_hidden_dim=8,
        max_seq_len=4,
    )
    model = MistralDepthModel(cfg).eval()
    ids = torch.tensor([[1, 2], [3, 4], [5, 6]]).T
    labels = torch.full((3, 2), -100).T
    logits, loss = model(ids, labels=labels)
    assert logits.shape == (2, 3, 32)
    assert loss == 0
    loss.backward()


if __name__ == '__main__':
    pytest.main([__file__, '--verbose'])


