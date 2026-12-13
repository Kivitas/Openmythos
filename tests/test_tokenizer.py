import pytest

pytest.importorskip("torch")
transformers = pytest.importorskip("transformers")
tokenizers = pytest.importorskip("tokenizers")

import mistral.tokenizer as tokenizer_module
from mistral.tokenizer import MistralTokenizer


@pytest.fixture(scope="module")
def tokenizer_dir(tmp_path_factory):
    directory = tmp_path_factory.mktemp("tokenizer")
    words = "Hello , world ! The quick brown fox jumps over the lazy dog . Mistral is a recurrent depth transformer".split()
    vocabulary = {word: index for index, word in enumerate(["[UNK]", "[EOS]", *words])}
    tokenizer = tokenizers.Tokenizer(tokenizers.models.WordLevel(vocabulary, unk_token="[UNK]"))
    tokenizer.pre_tokenizer = tokenizers.pre_tokenizers.Whitespace()
    tokenizer.decoder = tokenizers.decoders.WordPiece(prefix="##", cleanup=True)
    tokenizer.post_processor = tokenizers.processors.TemplateProcessing(
        single="$A [EOS]", special_tokens=[("[EOS]", vocabulary["[EOS]"])]
    )
    transformers.PreTrainedTokenizerFast(
        tokenizer_object=tokenizer, unk_token="[UNK]", eos_token="[EOS]"
    ).save_pretrained(directory)
    return directory


@pytest.fixture(scope="module")
def tokenizer(tokenizer_dir):
    return MistralTokenizer(tokenizer_dir)


def test_uses_existing_local_tokenizer(tokenizer):
    assert tokenizer.vocab_size == tokenizer.tokenizer.vocab_size
    assert tokenizer.tokenizer.pad_token == tokenizer.tokenizer.eos_token


def test_tokenizer_roundtrip(tokenizer):
    original = "The quick brown fox jumps over the lazy dog."
    ids = tokenizer.encode(original)
    assert ids
    assert all(isinstance(item, int) for item in ids)
    assert tokenizer.decode(ids) == original


def test_encodes_empty_and_long_text(tokenizer):
    assert isinstance(tokenizer.encode(""), list)
    assert len(tokenizer.encode("Mistral is a recurrent depth transformer. " * 100)) > 100


def test_prefers_default_directory_when_tokenizer_exists(tokenizer_dir, monkeypatch):
    monkeypatch.setattr(tokenizer_module, "DEFAULT_LOCAL_MODEL_DIR", tokenizer_dir)
    assert MistralTokenizer().tokenizer.name_or_path == str(tokenizer_dir)


def test_incomplete_default_directory_keeps_remote_reference(tmp_path, tokenizer, monkeypatch):
    missing_assets = tmp_path / "incomplete"
    missing_assets.mkdir()
    (missing_assets / "tokenizer_config.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(tokenizer_module, "DEFAULT_LOCAL_MODEL_DIR", missing_assets)
    monkeypatch.setattr(tokenizer_module, "HF_CACHE_DIR", tmp_path / "cache")

    def fake_loader(model_ref, **kwargs):
        assert model_ref == tokenizer_module.DEFAULT_MODEL_ID
        assert kwargs == {"cache_dir": str(tmp_path / "cache"), "local_files_only": True}
        return tokenizer.tokenizer

    monkeypatch.setattr(tokenizer_module.AutoTokenizer, "from_pretrained", fake_loader)
    assert MistralTokenizer(local_files_only=True).tokenizer is tokenizer.tokenizer


def test_missing_explicit_path_raises_local_error(tmp_path):
    from mistral.huggingface import resolve_model_reference

    missing_path = tmp_path / "missing"
    with pytest.raises(FileNotFoundError, match="missing"):
        MistralTokenizer(missing_path)
    with pytest.raises(FileNotFoundError, match="missing"):
        resolve_model_reference(missing_path)
