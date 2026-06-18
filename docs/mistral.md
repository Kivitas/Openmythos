# Mistral API

`mistral` is the project package. The core recurrent-depth transformer behavior is unchanged.

## Main Classes

| Name | Purpose |
|---|---|
| `MistralConfig` | Model configuration dataclass |
| `Mistral` | Core recurrent-depth transformer model |
| `MistralAIDetector` | Cybersecurity AI detection alias for `Mistral` |
| `MistralCyberAI` | Cybersecurity AI alias for `Mistral` |
| `MistralTokenizer` | Hugging Face tokenizer wrapper |

## Example

```python
from mistral import MistralAIDetector, MistralConfig

cfg = MistralConfig()
model = MistralAIDetector(cfg)
```
