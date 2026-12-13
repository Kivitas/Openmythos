from __future__ import annotations

import base64
import io
import json
import os
import runpy
import stat
import sys
import urllib.error
from email.message import Message
from types import SimpleNamespace

import pytest

from openmythos.providers import http
from openmythos.providers.anthropic_provider import AnthropicProvider
from openmythos.providers.factory import build_provider
from openmythos.providers.gemini_provider import GeminiProvider
from openmythos.providers.openai_provider import OpenAIProvider
from openmythos.providers.openrouter_provider import (
    OpenRouterProvider,
    fetch_openrouter_models,
)
from openmythos.settings import DEFAULT_MODELS, OpenmythosSettings


def test_opt_out_keeps_credentials_in_memory_only(tmp_path, monkeypatch):
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    path = tmp_path / "settings.json"
    settings = OpenmythosSettings(
        provider="mistral", save_keys=False, api_keys={"mistral": "session-key"}
    )
    settings.save(path)

    assert settings.api_key() == "session-key"
    assert "session-key" not in path.read_text()
    assert not (tmp_path / ".credentials.key").exists()
    reloaded = OpenmythosSettings.load(path)
    assert reloaded.save_keys is False
    assert reloaded.api_key() == ""


def test_settings_protect_explicit_key_and_skip_environment_key(tmp_path, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "environment-key")
    path = tmp_path / "settings.json"
    settings = OpenmythosSettings(provider="openrouter", pipeline_max_tokens=2000)
    settings.api_keys["openrouter"] = "router-secret"
    settings.save(path)
    persisted = json.loads(path.read_text())

    keys = persisted["encrypted_api_keys"]
    assert set(keys) == {"openrouter"}
    assert "router-secret" not in path.read_text()
    assert "router-secret" not in repr(settings)
    if sys.platform != "win32":
        assert keys["openrouter"].startswith("fernet:")
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / ".credentials.key").stat().st_mode) == 0o600

    loaded = OpenmythosSettings.load(path)
    assert loaded.api_key() == "router-secret"
    assert loaded.api_keys["openai"] == "environment-key"
    assert loaded.pipeline_max_tokens == 2000


def test_legacy_credentials_migrate_and_corrupt_entry_uses_environment(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("OPENMYTHOS_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "environment-key")
    original = b"legacy-key"
    key = b"openmythos-local"
    encoded = base64.b64encode(
        bytes(value ^ key[index % len(key)] for index, value in enumerate(original))
    ).decode()
    path = tmp_path / "settings.json"
    path.write_text(
        json.dumps(
            {
                "provider": "openai",
                "model": "gpt-5-mini",
                "encrypted_api_keys": {"openai": f"local:{encoded}", "anthropic": 123},
            }
        )
    )

    settings = OpenmythosSettings.load(path)
    assert settings.api_key() == original.decode()
    assert settings.model == "gpt-5-mini"
    assert settings.api_keys["anthropic"] == "environment-key"
    settings.save(path)
    data = json.loads(path.read_text())
    assert set(data["encrypted_api_keys"]) == {"openai"}
    assert not data["encrypted_api_keys"]["openai"].startswith("local:")


def test_malformed_settings_use_defaults_and_validate_fields(tmp_path):
    path = tmp_path / "settings.json"
    for content in ("not JSON", "[1, 2, 3]"):
        path.write_text(content)
        assert OpenmythosSettings.load(path).provider == "local"
    path.write_text(
        '{"provider":" OpenAI ","model":null,"max_cycles":"10","max_branches":[],'
        '"quality_threshold":NaN,"pipeline_max_tokens":40000,"pipeline_temperature":-1}'
    )
    settings = OpenmythosSettings.load(path)
    assert settings.provider == "openai"
    assert settings.model == DEFAULT_MODELS["openai"]
    assert settings.max_cycles == 10
    assert settings.max_branches == 3
    assert settings.quality_threshold == 1.0
    assert settings.pipeline_max_tokens == 16000
    assert settings.pipeline_temperature == 0.0


def test_failed_settings_replace_keeps_previous_file(tmp_path, monkeypatch):
    path = tmp_path / "settings.json"
    OpenmythosSettings(save_keys=False).save(path)
    before = path.read_bytes()

    def fail_replace(source, destination):
        raise OSError("simulated replace error")

    monkeypatch.setattr(type(path), "replace", fail_replace)
    with pytest.raises(OSError):
        OpenmythosSettings(provider="gemini", save_keys=False).save(path)
    assert path.read_bytes() == before
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX key file access")
def test_insecure_key_file_is_not_used(tmp_path, monkeypatch):
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    path = tmp_path / "settings.json"
    settings = OpenmythosSettings(provider="openrouter", api_keys={"openrouter": "key"})
    settings.save(path)
    os.chmod(tmp_path / ".credentials.key", 0o644)
    settings = OpenmythosSettings.load(path)
    assert settings.api_key() == ""


def test_transport_retries_with_retry_after_and_hides_error_body(monkeypatch):
    headers = Message()
    headers["Retry-After"] = "1"
    events = iter(
        [
            urllib.error.HTTPError(
                "https://example.com", 429, "hidden", headers, io.BytesIO(b"hidden")
            ),
            urllib.error.HTTPError(
                "https://example.com", 401, "secret", headers, io.BytesIO(b"secret")
            ),
        ]
    )
    delays = []

    def open_request(request, timeout):
        assert request.get_method() == "POST"
        raise next(events)

    def build_opener(handler):
        assert handler().redirect_request(None, None, 302, "", None, "https://example.org") is None
        return SimpleNamespace(open=open_request)

    monkeypatch.setattr(http.urllib.request, "build_opener", build_opener)
    monkeypatch.setattr(http.time, "sleep", delays.append)
    with pytest.raises(http.ProviderHTTPError) as error:
        http.post_json("https://example.com", {"Authorization": "Bearer secret"}, {})
    assert delays == [1.0]
    assert error.value.status == 401
    assert "secret" not in str(error.value)
    assert error.value.__suppress_context__


@pytest.mark.parametrize("body", [b"not JSON", b"[]", b"null"])
def test_transport_rejects_invalid_provider_responses(monkeypatch, body):
    monkeypatch.setattr(
        http.urllib.request,
        "build_opener",
        lambda _handler: SimpleNamespace(open=lambda request, timeout: io.BytesIO(body)),
    )
    with pytest.raises(RuntimeError, match="The provider returned"):
        http.get_json("https://example.com")


def test_provider_https_initialization_does_not_block_static_mode(monkeypatch):
    def fail_opener(*_handlers):
        raise FileNotFoundError("local certificate path")

    monkeypatch.setattr(http.urllib.request, "build_opener", fail_opener)
    module = runpy.run_path(http.__file__)
    with pytest.raises(RuntimeError, match="Could not initialize verified HTTPS") as error:
        module["get_json"]("https://example.com")
    assert "local certificate path" not in str(error.value)


def test_gemini_only_falls_back_on_missing_model(monkeypatch):
    requests = []

    def respond(url, headers, payload):
        assert "?" not in url
        assert headers["x-goog-api-key"] == "key"
        requests.append(url)
        if len(requests) == 1:
            raise http.ProviderHTTPError(404)
        return {
            "candidates": [
                {"content": {"parts": [{"text": "hidden", "thought": True}, {"text": "ok"}]}}
            ],
            "usageMetadata": {"promptTokenCount": 5, "candidatesTokenCount": None},
        }

    monkeypatch.setattr("openmythos.providers.gemini_provider.post_json", respond)
    result = GeminiProvider("missing-model", "key").generate("hello")
    assert len(requests) == 2
    assert result.model == DEFAULT_MODELS["gemini"]
    assert result.text == "ok"
    assert result.tokens_used == 5

    def denied(*_args):
        requests.append("denied")
        raise http.ProviderHTTPError(401)

    monkeypatch.setattr("openmythos.providers.gemini_provider.post_json", denied)
    with pytest.raises(http.ProviderHTTPError, match="HTTP 401"):
        GeminiProvider("missing-model", "key").generate("hello")
    assert requests.count("denied") == 1


@pytest.mark.parametrize(
    ("provider", "module", "data"),
    [
        (OpenAIProvider, "openai_provider", {"output_text": "ok"}),
        (AnthropicProvider, "anthropic_provider", {"content": [{"type": "text", "text": "ok"}]}),
        (
            GeminiProvider,
            "gemini_provider",
            {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
        ),
    ],
)
def test_latest_models_omit_unsupported_temperature(monkeypatch, provider, module, data):
    def respond(url, headers, payload):
        assert "temperature" not in payload.get("generationConfig", payload)
        return data

    monkeypatch.setattr(f"openmythos.providers.{module}.post_json", respond)
    instance = provider(DEFAULT_MODELS[provider.name], "key")
    assert instance.generate("hello").text == "ok"


def test_openrouter_generation_reports_routed_model(monkeypatch):
    settings = OpenmythosSettings(provider="openrouter", api_keys={"openrouter": "key"})
    provider = build_provider(settings)
    assert isinstance(provider, OpenRouterProvider)

    def respond(url, headers, payload):
        assert url == "https://openrouter.ai/api/v1/chat/completions"
        assert headers["Authorization"] == "Bearer key"
        assert payload["model"] == "openrouter/auto"
        assert payload["messages"] == [{"role": "user", "content": "hello"}]
        return {
            "model": "example/actual-model",
            "choices": [{"message": {"content": [{"type": "text", "text": "ok"}]}}],
            "usage": {"prompt_tokens": 2, "completion_tokens": 4},
        }

    monkeypatch.setattr("openmythos.providers.openrouter_provider.post_json", respond)
    response = provider.generate("hello")
    assert (response.text, response.model, response.provider, response.tokens_used) == (
        "ok",
        "example/actual-model",
        "openrouter",
        6,
    )


def test_openrouter_catalog_filters_nonchat_and_sorts_models(monkeypatch):
    text_model = {"input_modalities": ["text"], "output_modalities": ["text"]}
    image_model = {"input_modalities": ["text"], "output_modalities": ["image"]}

    def catalog(url):
        assert url == "https://openrouter.ai/api/v1/models"
        return {
            "data": [
                {"id": "a/old", "created": 1, "architecture": text_model},
                {"id": "b/image", "created": 3, "architecture": image_model},
                {
                    "id": "b/only:batch",
                    "created": 4,
                    "architecture": text_model,
                    "endpoints": ["/api/v1/batches"],
                },
                {"id": "a/new", "created": 2, "architecture": text_model},
                {"id": "a/new", "created": 2, "architecture": text_model},
                None,
            ]
        }

    monkeypatch.setattr("openmythos.providers.openrouter_provider.get_json", catalog)
    assert fetch_openrouter_models() == ("a/new", "a/old")
