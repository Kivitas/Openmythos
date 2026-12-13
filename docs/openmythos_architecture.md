# Openmythos architecture

Openmythos has a static scanning path, an optional model-assisted review path, and an experimental local recurrent model. The desktop app and CLI share the same static engine and report writers.

```mermaid
flowchart LR
    Desktop["Desktop app"] --> Scan["Static scanner"]
    CLI["Static CLI"] --> Scan
    Scan <--> Cache["Local findings cache"]
    Scan --> Findings["Ranked static findings"]
    Findings --> Reports["Report exports"]
    Findings --> Prepare["Evidence selection and redaction"]
    Prepare --> Review["Optional model-assisted review"]
    Review --> Local["Local model"]
    Review --> Hosted["Selected hosted provider"]
    Review --> Reports
```

## Code map

| Path | Responsibility |
| --- | --- |
| `apps/mistral_scanner_gui.py` | Qt desktop, scan workers, findings review, settings, and model selection |
| `mistral_scanner/cli.py` | Static CLI and severity-based exit codes |
| `mistral_scanner/engine.py` | File selection, static checks, cache, deduplication, and severity summaries |
| `mistral_scanner/credentials.py` | Literal credential detection and redaction |
| `mistral_scanner/reports.py` | Markdown, HTML, JSON, TXT, PDF, and SARIF exports |
| `mistral_scanner/ai.py` | Local Hugging Face, archive, and GGUF inference |
| `openmythos/core/` | Evidence preparation, staged prompts, scoring, and model response cache |
| `openmythos/providers/` | Local, OpenAI, Anthropic, Gemini, Mistral, and OpenRouter adapters |
| `openmythos/settings.py` and `openmythos/secure_store.py` | Configuration and credential persistence |
| `mistral/` | Experimental recurrent transformer, configuration, checkpointing, and tokenizer |

## Static scans

The engine walks supported files under the selected root, skips generated directories, and bounds text reads. Project exclusions are local to each invocation. Custom regex rules and Git blame metadata require explicit opt-in, since those operations use configuration from the local checkout.

Each worker returns findings for one file. Cached rows contain file metadata and raw static findings with recognized credentials masked. The scan context includes the text size limit and any enabled custom rules. A changed context, changed file, or invalid cache entry causes a fresh scan. Temporary files and atomic replacements keep interrupted cache or report writes from exposing partial JSON.

The aggregate pass groups repeated findings, calibrates confidence from the evidence available, and sorts the results by severity, file, and line. Reports preserve locations and remediation guidance for manual review.

## AI-assisted review

A scan starts with static results. When enabled, the AI review prepares a limited set of evidence, prioritizing severe findings with stronger support and reducing repeated entries. Credential and personal fields are sanitized before prompts are built. Preventing repeated low-value finding groups from filling the context gives the model room to cover distinct issues.

The review runs a configured number of stages for triage, evidence checking, confidence assessment, and synthesis. Scores and stopping conditions help bound repeat passes. The stages work on the scan's evidence and model responses. Model claims should be verified against the source before fixes are applied.

A hosted provider receives prompts over HTTPS. Local inference uses the selected model on the machine. The static CLI uses neither path. Saved API keys are protected by DPAPI on Windows or an owner-only local key with authenticated encryption on other platforms. Environment keys remain runtime-only.

## Recurrent model experiments

The `mistral/` model is separate from the desktop's provider adapters. It supports grouped-query and compressed latent attention, repeated blocks, local checkpoints, and incremental generation. The stability changes were inspired by [Parcae: Scaling Laws for Stable Looped Language Models](https://arxiv.org/html/2604.12946) by Hayden Prairie, Zachary Novack, Taylor Berg-Kirkpatrick, and Daniel Y. Fu.

See the [model notes](mistral.md) for experiments and the [dataset guide](datasets.md) for data preparation.
