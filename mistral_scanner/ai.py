from __future__ import annotations

import logging
import os
import shutil
import tarfile
from pathlib import Path
from typing import Any

from mistral_scanner.engine import Finding, summarize_findings, user_data_dir

log = logging.getLogger(__name__)

MODEL_ARCHIVE_SUFFIXES = (".tar", ".tar.gz", ".tgz")


def build_summary_prompt(findings: list[Finding]) -> str:
    counts = summarize_findings(findings)
    rows = []
    groups: dict[str, dict[str, Any]] = {}
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ordered = sorted(
        findings,
        key=lambda item: (
            severity_order.get(item.severity.lower(), 5),
            -float(getattr(item, "confidence", 0)),
            item.category,
            item.file,
            item.line,
        ),
    )
    for finding in ordered:
        group = finding.dedupe_group or f"{finding.file}:{finding.title}"
        if group not in groups:
            groups[group] = {
                "severity": finding.severity,
                "category": finding.category,
                "title": finding.title,
                "count": 0,
                "confidence": getattr(finding, "confidence", 0),
                "sample": finding,
            }
        groups[group]["count"] += max(1, int(getattr(finding, "occurrences", 1)))
    group_summary = "\n".join(
        f"{g['severity']} | {g['category']} | {g['title']} | occurrences={g['count']} | confidence={g['confidence']:.2f}"
        for g in list(groups.values())[:40]
    )
    for finding in ordered[:50]:
        rows.append(
            f"{finding.severity} | {finding.category} | {finding.file}:{finding.line} | "
            f"{finding.title} | confidence: {getattr(finding, 'confidence', 0):.2f} | "
            f"evidence-level: {getattr(finding, 'evidence_level', '')} | evidence: {finding.evidence} | fix: {finding.suggestion}"
        )
    joined = "\n".join(rows) if rows else "No findings."
    return (
        "Analyze these local static scanner findings for a software developer using zero-trust reasoning.\n"
        "Prioritize real bugs, exploitable security issues, privacy issues, dependency risks, binary/script risks, and zero-day-class exploit primitives.\n"
        "Do not claim guaranteed unknown 0-day discovery. Mark weak evidence as low confidence.\n"
        "For each important issue include severity, category, file:line, evidence, source-to-sink or exploit path when possible, confidence, impact, and concrete fix.\n"
        "Separate confirmed evidence, validated static inference, plausible inference, duplicate groups, and false-positive risk.\n"
        "Return sections: Executive Summary, Top Risks, Bugs, Security, Privacy, Zero-Day-Class Candidates, Exploit Chains, Deduplication Groups, Developer Fix List, Evidence Appendix, and Metrics.\n"
        f"Counts: {counts}\n\nDeduplication groups:\n{group_summary or 'None'}\n\nRepresentative findings:\n{joined}"
    )


def _detect_best_device() -> str:
    """Detect the best available compute device for model inference.

    Priority order:
    1. CUDA/ROCm GPU (NVIDIA or AMD)
    2. Intel XPU (Iris Xe, Arc, Data Center GPUs via intel_extension_for_pytorch)
    3. NPU (Neural Processing Unit via intel_npu_acceleration_library or OpenVINO)
    4. DirectML (Windows GPU fallback: AMD, Intel, NVIDIA via torch-directml)
    5. CPU (always available)
    """
    import torch

    if os.environ.get("OPENMYTHOS_CPU_SAFE_MODE", "").lower() in {"1", "true", "yes", "on"}:
        log.info("CPU safe mode enabled")
        return "cpu"

    # 1. NVIDIA CUDA or AMD ROCm. PyTorch exposes both through torch.cuda.
    if torch.cuda.is_available():
        name = torch.cuda.get_device_name(0)
        if getattr(torch.version, "hip", None):
            log.info("Using AMD ROCm GPU: %s", name)
        else:
            log.info("Using NVIDIA CUDA GPU: %s", name)
        return "cuda"

    # 2. Intel XPU (covers Iris Xe iGPU, Arc dGPU, Flex/Max)
    try:
        import intel_extension_for_pytorch  # noqa: F401
        if hasattr(torch, "xpu") and torch.xpu.is_available():
            name = torch.xpu.get_device_name(0)
            log.info("Using Intel XPU: %s", name)
            return "xpu"
    except ImportError:
        pass

    # 3. NPU (Intel NPU / Qualcomm Hexagon / other NPU via OpenVINO)
    try:
        import openvino  # noqa: F401
        log.info("OpenVINO detected; NPU offload available at model load time")
        return "npu_openvino"
    except ImportError:
        pass
    try:
        import intel_npu_acceleration_library  # noqa: F401
        log.info("Intel NPU acceleration library detected")
        return "npu_intel"
    except ImportError:
        pass

    # 4. DirectML (Windows GPU fallback for AMD/Intel/NVIDIA)
    try:
        import torch_directml  # noqa: F401
        log.info("Using DirectML GPU backend")
        return "directml"
    except ImportError:
        pass

    # 5. CPU fallback
    log.info("No GPU/NPU detected; using CPU")
    return "cpu"


def _resolve_dtype(device: str):
    """Pick the optimal torch dtype for the detected device."""
    import torch

    if device == "cuda":
        try:
            if torch.cuda.is_bf16_supported():
                return torch.bfloat16
        except (AttributeError, RuntimeError):
            log.debug("bf16 support check failed", exc_info=True)
        return torch.float16
    if device == "xpu":
        return torch.float16
    # CPU / NPU / DirectML use float32 for maximum compatibility
    return torch.float32


def _has_safetensors(model_dir: Path) -> bool:
    return (
        any(model_dir.glob("*.safetensors"))
        or (model_dir / "model.safetensors.index.json").is_file()
    )


def is_model_archive(path: str | Path) -> bool:
    return Path(path).name.lower().endswith(MODEL_ARCHIVE_SUFFIXES)


def _archive_cache_dir(archive: Path) -> Path:
    import hashlib

    stat = archive.stat()
    seed = f"{archive.resolve()}:{stat.st_size}:{getattr(stat, 'st_mtime_ns', int(stat.st_mtime * 1_000_000_000))}"
    digest = hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:20]
    return user_data_dir() / "model_archives" / digest


def _is_safe_tar_member(member: tarfile.TarInfo) -> bool:
    name = member.name.replace("\\", "/")
    parts = [part for part in name.split("/") if part]
    if not parts or name.startswith("/") or any(part in {"..", "."} for part in parts):
        return False
    return member.isdir() or member.isfile()


def _safe_extract_model_tar(archive: Path, destination: Path) -> None:
    temp = destination.with_name(destination.name + ".extracting")
    shutil.rmtree(temp, ignore_errors=True)
    temp.mkdir(parents=True, exist_ok=True)
    temp_root = temp.resolve()
    with tarfile.open(archive, "r:*") as tar:
        for member in tar.getmembers():
            if not _is_safe_tar_member(member):
                continue
            relative_name = member.name.replace("\\", "/")
            target = temp / relative_name
            resolved_target = target.resolve()
            if temp_root not in (resolved_target, *resolved_target.parents):
                continue
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            source = tar.extractfile(member)
            if source is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source, target.open("wb") as out:
                shutil.copyfileobj(source, out)
    shutil.rmtree(destination, ignore_errors=True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temp.replace(destination)


def _find_extracted_model_root(root: Path) -> Path:
    dirs = [root]
    try:
        dirs.extend(path for path in root.rglob("*") if path.is_dir())
    except OSError:
        return root
    for path in dirs:
        if (path / "config.json").is_file():
            return path
    for path in dirs:
        if any(path.glob("*.gguf")):
            return path
    return root


def resolve_local_model_source(model_dir: str | Path, *, extract_archives: bool = True) -> Path:
    resolved = Path(model_dir).expanduser()
    if resolved.is_file() and is_model_archive(resolved):
        if not extract_archives:
            return resolved
        cache_dir = _archive_cache_dir(resolved)
        marker = cache_dir / ".openmythos_archive_ready"
        if not marker.is_file():
            _safe_extract_model_tar(resolved, cache_dir)
            marker.write_text(str(resolved), encoding="utf-8")
        return _find_extracted_model_root(cache_dir)
    return resolved


def is_local_model_source_ready(model_dir: str | Path, *, extract_archives: bool = True) -> bool:
    source = Path(model_dir).expanduser()
    if source.is_file() and is_model_archive(source) and not extract_archives:
        return True
    resolved = resolve_local_model_source(model_dir, extract_archives=extract_archives)
    return resolved.is_dir() and (
        (resolved / "config.json").is_file()
        or any(resolved.glob("*.gguf"))
    )


def estimate_model_memory(model_dir: str | Path, quantization_bits: int = 16) -> dict[str, float | str]:
    resolved = resolve_local_model_source(model_dir)
    weight_bytes = 0
    for pattern in ("*.safetensors", "*.bin", "*.gguf"):
        for path in resolved.glob(pattern):
            try:
                weight_bytes += path.stat().st_size
            except OSError:
                pass
    if weight_bytes == 0:
        return {"weights_gb": 0.0, "estimated_ram_gb": 0.0, "mode": "missing"}
    factor = 1.35
    if quantization_bits <= 4:
        factor = 1.15
    elif quantization_bits <= 8:
        factor = 1.25
    return {
        "weights_gb": round(weight_bytes / (1024 ** 3), 2),
        "estimated_ram_gb": round((weight_bytes * factor) / (1024 ** 3), 2),
        "mode": f"{quantization_bits}-bit estimate",
    }


class GGUFLoadedModel:
    def __init__(self, path: Path):
        try:
            from llama_cpp import Llama
        except ImportError as exc:
            raise RuntimeError("GGUF model found, but llama-cpp-python is not installed. Install it with: pip install llama-cpp-python") from exc
        threads = max(1, int(os.environ.get("OPENMYTHOS_LLAMA_THREADS", str(os.cpu_count() or 2))))
        ctx = max(1024, int(os.environ.get("OPENMYTHOS_LLAMA_CONTEXT", "4096")))
        self.path = path
        self.model = Llama(model_path=str(path), n_ctx=ctx, n_threads=threads, verbose=False)

    def generate(self, prompt: str, max_new_tokens: int = 512, temperature: float = 0.2) -> str:
        result = self.model(
            prompt,
            max_tokens=max_new_tokens,
            temperature=temperature,
            top_p=0.9,
            stop=["</s>", "[/INST]"],
        )
        return str(result["choices"][0]["text"]).strip()


def _load_causal_lm_with_fallback(model_cls: Any, model_dir: Path, kwargs: dict[str, Any]) -> Any:
    drop_sets = (
        (),
        ("attn_implementation",),
        ("quantization_config",),
        ("attn_implementation", "quantization_config"),
        ("attn_implementation", "quantization_config", "use_safetensors"),
    )
    seen: set[tuple[str, ...]] = set()
    errors: list[str] = []
    for drop in drop_sets:
        key = tuple(sorted(drop))
        if key in seen:
            continue
        seen.add(key)
        attempt = dict(kwargs)
        for item in drop:
            attempt.pop(item, None)
        try:
            return model_cls.from_pretrained(str(model_dir), **attempt)
        except Exception as exc:
            errors.append(f"drop={drop or 'none'}: {exc}")
    raise RuntimeError("Could not load local transformer weights. " + " | ".join(errors))


def load_local_mistral(model_dir: str | Path) -> Any:
    """Load the tokenizer and model once, return them as a (tokenizer, model) tuple.

    Optimisations applied:
    - Automatic device detection (NVIDIA CUDA / AMD ROCm > XPU/Iris Xe > NPU > DirectML > CPU)
    - Optimal dtype per device (bf16/fp16 on GPU, fp32 on CPU)
    - low_cpu_mem_usage to reduce peak RAM during loading
    - trust_remote_code for custom model architectures
    - pad_token fallback to eos_token
    """
    resolved = resolve_local_model_source(model_dir)
    gguf_files = sorted(resolved.glob("*.gguf"))
    if gguf_files:
        log.info("Loading GGUF model via llama.cpp: %s", gguf_files[0])
        return GGUFLoadedModel(gguf_files[0])

    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    device = _detect_best_device()
    dtype = _resolve_dtype(device)

    log.info("Loading model from %s (device=%s, dtype=%s)", resolved, device, dtype)

    tokenizer = AutoTokenizer.from_pretrained(
        str(resolved),
        local_files_only=True,
        trust_remote_code=True,
        use_fast=True,
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    # Handle special device backends
    if device == "npu_openvino":
        # Use Optimum-Intel OpenVINO backend for NPU offload
        try:
            from optimum.intel import OVModelForCausalLM
            model = OVModelForCausalLM.from_pretrained(
                str(resolved),
                local_files_only=True,
                trust_remote_code=True,
            )
            log.info("Loaded via OpenVINO for NPU offload")
            return (tokenizer, model)
        except Exception as exc:
            log.warning("OpenVINO load failed (%s), falling back to PyTorch CPU", exc)
            device = "cpu"
            dtype = torch.float32

    if device == "npu_intel":
        try:
            import intel_npu_acceleration_library
            model = AutoModelForCausalLM.from_pretrained(
                str(resolved),
                device_map="auto",
                torch_dtype=dtype,
                local_files_only=True,
                low_cpu_mem_usage=True,
                trust_remote_code=True,
            )
            model = intel_npu_acceleration_library.compile(model, dtype=dtype)
            log.info("Compiled model for Intel NPU")
            return (tokenizer, model)
        except Exception as exc:
            log.warning("Intel NPU compile failed (%s), falling back to CPU", exc)
            device = "cpu"
            dtype = torch.float32

    if device == "directml":
        try:
            import torch_directml
            dml_device = torch_directml.device()
            model = AutoModelForCausalLM.from_pretrained(
                str(resolved),
                torch_dtype=dtype,
                local_files_only=True,
                low_cpu_mem_usage=True,
                trust_remote_code=True,
            ).to(dml_device)
            log.info("Model moved to DirectML device")
            return (tokenizer, model)
        except Exception as exc:
            log.warning("DirectML load failed (%s), falling back to CPU", exc)
            device = "cpu"
            dtype = torch.float32

    # Standard PyTorch load path (NVIDIA CUDA / AMD ROCm, XPU, CPU)
    device_map = "auto" if device in ("cuda", "xpu") else None
    is_rocm = bool(getattr(torch.version, "hip", None))

    # Check for bitsandbytes for 4-bit quantization.
    quantization_config = None
    quant_mode = os.environ.get("OPENMYTHOS_QUANTIZATION", "4bit").lower()
    if quant_mode in {"4bit", "4", "nf4"} and device in ("cuda", "xpu") and not is_rocm:
        try:
            import bitsandbytes  # noqa: F401
            from transformers import BitsAndBytesConfig
            quantization_config = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_compute_dtype=dtype,
                bnb_4bit_use_double_quant=True,
                bnb_4bit_quant_type="nf4"
            )
            log.info("Enabled 4-bit Quantization via bitsandbytes")
        except ImportError:
            pass

    # Prefer Flash Attention on supported NVIDIA CUDA, otherwise use PyTorch SDPA.
    attn_implementation = None
    if device == "cuda" and not is_rocm:
        try:
            import flash_attn  # noqa: F401
            attn_implementation = "flash_attention_2"
            log.info("Enabled Flash Attention 2")
        except ImportError:
            pass
    if attn_implementation is None and device in ("cuda", "xpu"):
        if hasattr(torch.nn.functional, "scaled_dot_product_attention"):
            attn_implementation = "sdpa"
            log.info("Enabled PyTorch SDPA attention")

    kwargs = {
        "device_map": device_map,
        "torch_dtype": dtype,
        "local_files_only": True,
        "low_cpu_mem_usage": True,
        "trust_remote_code": True,
    }
    if _has_safetensors(resolved):
        kwargs["use_safetensors"] = True
    if quantization_config:
        kwargs["quantization_config"] = quantization_config
    if attn_implementation:
        kwargs["attn_implementation"] = attn_implementation

    model = _load_causal_lm_with_fallback(AutoModelForCausalLM, resolved, kwargs)
    if device_map is None:
        model = model.to(device)
    if hasattr(model, "config"):
        model.config.use_cache = True
    if hasattr(model, "generation_config"):
        model.generation_config.pad_token_id = tokenizer.pad_token_id
        model.generation_config.eos_token_id = tokenizer.eos_token_id
    model.eval()
    log.info("Model loaded successfully on %s", device)
    return (tokenizer, model)


def _format_instruct_prompt(tokenizer: Any, prompt: str) -> str:
    """Wrap the prompt using the tokenizer's chat template if available,
    otherwise fall back to Mistral instruct tags."""
    # Try chat template first
    if hasattr(tokenizer, "chat_template") and tokenizer.chat_template:
        try:
            messages = [{"role": "user", "content": prompt}]
            formatted = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )
            return formatted
        except (AttributeError, TypeError, ValueError, RuntimeError):
            log.debug("Tokenizer chat template formatting failed", exc_info=True)
    return f"<s>[INST] {prompt} [/INST]"


def generate_with_loaded_model(
    loaded: Any,
    prompt: str,
    max_new_tokens: int = 512,
    temperature: float = 0.2,
) -> str:
    """Generate text using an already-loaded (tokenizer, model) tuple.

    Applies chat template formatting and supports temperature-controlled
    sampling for creative vs deterministic output.
    """
    if isinstance(loaded, GGUFLoadedModel):
        formatted_prompt = f"<s>[INST] {prompt} [/INST]"
        return loaded.generate(formatted_prompt, max_new_tokens=max_new_tokens, temperature=temperature)

    import torch

    tokenizer, model = loaded
    formatted_prompt = _format_instruct_prompt(tokenizer, prompt)

    device = next(model.parameters()).device if hasattr(model, 'parameters') else "cpu"
    inputs = tokenizer(formatted_prompt, return_tensors="pt")
    inputs = {k: v.to(device) for k, v in inputs.items()}
    prompt_len = inputs["input_ids"].shape[-1]

    gen_kwargs = {
        "max_new_tokens": max_new_tokens,
        "pad_token_id": tokenizer.pad_token_id,
        "eos_token_id": tokenizer.eos_token_id,
        "use_cache": True,
        "repetition_penalty": 1.05,
        "no_repeat_ngram_size": 3,
    }
    if temperature > 0.01:
        gen_kwargs["do_sample"] = True
        gen_kwargs["temperature"] = temperature
        gen_kwargs["top_p"] = 0.95
        gen_kwargs["top_k"] = 50
    else:
        gen_kwargs["do_sample"] = False

    with torch.no_grad():
        output = model.generate(**inputs, **gen_kwargs)

    # Decode only the newly generated tokens
    new_tokens = output[0][prompt_len:]
    text = tokenizer.decode(new_tokens, skip_special_tokens=True).strip()
    return text


def explain_with_local_mistral(
    findings: list[Finding],
    model_dir: str | Path = "models/mistral",
    max_new_tokens: int = 512,
) -> str:
    loaded = load_local_mistral(model_dir)
    return generate_with_loaded_model(loaded, build_summary_prompt(findings), max_new_tokens)


def explain_prompt_with_local_mistral(
    prompt: str,
    model_dir: str | Path = "models/mistral",
    max_new_tokens: int = 512,
) -> str:
    """Legacy single-call function. Loads model fresh on every call.
    Prefer load_local_mistral() + generate_with_loaded_model() for pipelines."""
    loaded = load_local_mistral(model_dir)
    return generate_with_loaded_model(loaded, prompt, max_new_tokens)
