# Openmythos

Openmythos is a local-first static scanner for reviewing your code, configuration, and checked-in files. The desktop app, **Openmythos+**, also offers optional AI-assisted triage with a local model or a hosted provider.

Copyright (C) 2026 kivitas.

## Quick start

Clone this repository and create a Python 3.10+ virtual environment. Activate it with the command for your shell.

```sh
git clone https://github.com/Kivitas/Openmythos.git
cd Openmythos
python -m venv .venv
```

| Shell | Activate |
| --- | --- |
| Bash or zsh | `source .venv/bin/activate` |
| PowerShell | `.\.venv\Scripts\Activate.ps1` |
| Windows Command Prompt | `.venv\Scripts\activate.bat` |

Install the desktop dependencies and launch the app from the checkout.

```sh
python -m pip install -r requirements-light.txt
python apps/mistral_scanner_gui.py
```

Choose a folder, start a static scan, and select a finding to review its location, confidence, and suggested fix. Use filters to narrow the results and export a report for follow-up. A static scan needs no credentials or model weights.

See the [setup guide](setup.md) for platform-specific steps and [installation guide](INSTALLATION.md) for full local inference, PyInstaller builds, and GPU notes. The repository ships source and build tooling. Locally built executables are unsigned unless you sign them.

## Command line

Install the package for the lightweight command-line entry point. Use the script directly if you already have a checkout with its dependencies.

```sh
python -m pip install .
openmythos-scan ./src --format json --output review.sarif --fail-on high
python scripts/scan_project.py ./src --no-cache
```

| Option | Behavior |
| --- | --- |
| `--format json` | Writes summary, findings, scanned-file count, and cache-hit count to stdout. |
| `--output PATH` | Writes a separate report. Supported extensions include Markdown, HTML, JSON, PDF, TXT, and SARIF. |
| `--fail-on high` | Returns exit code 1 when a finding reaches the chosen severity or higher. A successful scan with no threshold match returns 0. Argument and I/O errors return 2. |
| `--no-cache` | Performs a fresh scan without reading or writing the findings cache. |
| `--workers N` | Caps the number of scan workers. |
| `--trust-project-rules` | Runs custom regex rules from the selected project's configuration. Review this configuration before enabling it. |
| `--git-forensics` | Adds Git blame metadata for a trusted local checkout. |

The report location goes to stderr, so the JSON stream remains usable by other tools. Exported JSON also includes the static scan pass history. SARIF can be imported into code-scanning tools. The current SARIF rule IDs include a stable identity hash, which may change how older findings map to a baseline.

## Detection and review

The static scanner checks source and configuration for likely bugs, unsafe patterns, exposed credentials, privacy issues, suspicious links, dependency configuration, and checked-in binaries. Findings are leads for review. Confidence scores reflect the available evidence and cannot confirm an incident or guarantee coverage.

Credential checks recognize literal assignments in source, JSON, YAML, and environment files, along with provider-specific token shapes and private key headers. Reference values and common placeholders are filtered. Recognized credential evidence is masked before it reaches caches and exports. Review any report for sensitive filenames, personal information, or other source excerpts before sharing.

Supported files are processed in parallel. The findings cache reuses results for unchanged files and invalidates entries when relevant scan settings change. Project rules and directory exclusions are scoped to the selected project. A `.openmythos.toml` can contain directory names to skip and optional custom rules.

```toml
skip_dirs = ["generated_docs"]

[[custom_rules]]
title = "Review marker"
severity = "info"
category = "maintainability"
regex = "REVIEW_BEFORE_RELEASE"
suggestion = "Review this note before releasing."
```

## AI providers and model selection

Open **Settings**, choose a provider, and select a recommended model or enter a supported model ID. Enable AI analysis for a scan when you want a model-generated summary and remediation guidance. Select `openrouter/auto` for automatic OpenRouter routing or use **Refresh models** for recent OpenRouter catalog entries.

| Provider | Credential |
| --- | --- |
| Local | A compatible Hugging Face model folder, GGUF file, or model archive |
| OpenAI | `OPENAI_API_KEY` |
| Anthropic | `ANTHROPIC_API_KEY` |
| Gemini | `GEMINI_API_KEY` |
| Mistral | `MISTRAL_API_KEY` |
| OpenRouter | `OPENROUTER_API_KEY` |

Environment credentials are used at runtime. If you choose to save manually entered keys, Windows uses DPAPI and other platforms use encrypted settings with an owner-only `.credentials.key` stored alongside the settings file. Treat both files as sensitive.

The model receives a prioritized subset of sanitized evidence. Hosted reviews use finding metadata and fix guidance without raw source excerpts. Local reviews can use a bounded, redacted excerpt for findings outside sensitive categories. Hosted providers receive prompts over the network, and OpenRouter may route requests to another provider. Use **Local** for model-assisted review of projects that must stay on the machine and static scanning for an offline review without a model. Inspect AI conclusions against the original findings.

For local inference, follow the [local-model installation steps](INSTALLATION.md#2-put-local-mistral-weights-in-the-local-folder). The [model architecture notes](docs/mistral.md) describe the separate experimental recurrent architecture.

## Work on Openmythos

- [Architecture and data flow](docs/openmythos_architecture.md)
- [Overhaul plan and verification](docs/overhaul-plan.md)
- [Platform setup and troubleshooting](setup.md)
- [Installation, packaging, and path settings](INSTALLATION.md)
- [Dataset notes](docs/datasets.md)
- [License](LICENSE)

```sh
python -m pip install '.[desktop]' pytest
QT_QPA_PLATFORM=offscreen python -m pytest -q
python evals/evaluate_scanner.py
```

Set `QT_QPA_PLATFORM=offscreen` in your shell before running tests on a headless machine. Install compatible CPU or GPU Torch and Transformers to run the optional local-model tests. The evaluator writes its metrics to `benchmarks/results/latest_metrics.json`.

Desktop and model runtime dependencies are optional for package installations. Use `.[desktop]` for Qt, `.[local]` for Hugging Face inference, and `.[gguf]` for GGUF inference. The requirements files retain the full and lightweight source-build profiles.
