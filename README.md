# Openmythos

Openmythos is a local-first cybersecurity scanner with optional AI-assisted multi-pass analysis.

The desktop app displays the product name as `Openmythos+`. The GitHub repository, source package, folder names, and build outputs use `Openmythos` or `openmythos` for GitHub and packaging compatibility.

Copyright (C) 2026 kivitas.

## What It Does

Openmythos scans folders and codebases for:

- Bugs and risky code patterns
- Security issues
- Privacy leaks
- API keys, passwords, tokens, credentials, and sensitive data
- Suspicious links, phishing-like content, and risky URLs
- SQL injection, command injection, HTML injection, path traversal, unsafe deserialization, and related code risks
- Suspicious dependency scripts
- Binary, APK, BAT, EXE, DLL, and unsigned executable risks
- Zero-day-class exploit primitives and exploit-chain candidates
- Repeated or duplicate findings through grouping and deduplication

Static scanning works without an AI model or API key.

AI chat and multi-pass AI analysis require one of these:

- A local Mistral-family model folder
- A supported local model archive
- An API key for OpenAI, Anthropic, Gemini, or Mistral

## Important AI Note

Openmythos does not ship commercial model weights in this repository. You provide your own model or API key.

For local multi-pass analysis, download a Mistral-family model with at least 7B parameters and place it in:

```text
models/mistral
```

Mistral 7B reference: [https://mistral.ai/news/announcing-mistral-7b/](https://mistral.ai/news/announcing-mistral-7b/)

You can also select a full model archive in Settings:

```text
.tar
.tar.gz
.tgz
```

Openmythos can extract the archive into the local app cache before running local AI analysis.

## Quick Links

- [Installation](INSTALLATION.md)
- [Setup guide](setup.md)
- [Architecture](docs/openmythos_architecture.md)
- [Scanner GUI source](apps/mistral_scanner_gui.py)
- [Static scanner engine](mistral_scanner/engine.py)
- [Core AI pipeline](openmythos/core/pipeline.py)

## Why You Build It Yourself

### Developer says:

I am too poor to afford a digitally signed certificate right now. :)

So instead of downloading a random unsigned `.exe`, `.app`, or Linux executable from the internet and getting yelled at by Windows SmartScreen or macOS Gatekeeper, you can build Openmythos yourself from source.

If a company is testing this product: the developer is open to being rescued from the certificate-budget lifestyle. Job emails are welcome, and the inbox is waiting with suspiciously professional enthusiasm.

Building locally does not magically make the app signed. A real code-signing certificate is still the correct long-term fix for publisher warnings. But building from source gives users a cleaner trust path than downloading an unsigned binary from GitHub.

Built binaries are intentionally not committed.

## Requirements

- Python 3.10 or newer
- Git, or a downloaded ZIP copy of the project
- Internet access for installing dependencies
- Optional: API key for OpenAI, Anthropic, Gemini, or Mistral
- Optional: local Mistral-family 7B+ model, GGUF file, or model archive

## Download The Project

From GitHub:

1. Click the green **Code** button.
2. Choose **Download ZIP**.
3. Extract the ZIP.
4. Open a terminal in the extracted folder.

Or use Git:

```bash
git clone <paste-your-github-url-here>
cd Openmythos
```

## Windows Setup

### Step 1: Open Command Prompt

Open the extracted `Openmythos` folder in File Explorer.

Click the address bar at the top of File Explorer, type:

```text
cmd
```

Then press **Enter**. Command Prompt should open inside the project folder.

If Command Prompt opens somewhere else, copy the full folder path from File Explorer and run:

```bat
cd /d "C:\Users\YourName\Downloads\Openmythos"
```

Replace the example path with the real folder path on your computer. Keep the quotation marks if the path contains spaces.

### Step 2: Create The Python Environment

Paste this into Command Prompt:

```bat
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
```

After activation, the command line usually starts with `(.venv)`.

### Step 3: Install Requirements

For the full local AI build, paste:

```bat
python -m pip install -r requirements.txt
python -m pip install -r requirements-exe.txt
```

For a smaller build that only supports static scanning and API providers, paste this instead:

```bat
python -m pip install -r requirements-light.txt
python -m pip install -r requirements-exe.txt
```

### Step 4: Test The App Before Building

Run:

```bat
python apps\mistral_scanner_gui.py
```

If the GUI opens, close it before building.

### Step 5: Build The Windows EXE

Full build:

```bat
python scripts\build_desktop.py
```

Lightweight build:

```bat
set OPENMYTHOS_LIGHTWEIGHT_EXE=1
python scripts\build_desktop.py
```

### Step 6: Open The Built EXE

The Windows executable is created in the project root:

```text
openmythos.exe
```

Double-click `openmythos.exe` to test it. If Windows shows an unknown publisher warning, that is expected for a self-built unsigned app.

If the app is open while rebuilding, close it first and run the build command again.

## macOS Setup

### Step 1: Open Terminal In The Project Folder

Open the extracted `Openmythos` folder in Finder.

Right-click the folder and choose **New Terminal at Folder**.

If Terminal opens somewhere else, run:

```bash
cd "/Users/yourname/Downloads/Openmythos"
```

Replace the example path with the real folder path on your Mac. Keep the quotation marks if the path contains spaces.

### Step 2: Create The Python Environment

Paste this into Terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
```

After activation, the command line usually starts with `(.venv)`.

### Step 3: Install Requirements

For the full local AI build, paste:

```bash
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
```

For a smaller build that only supports static scanning and API providers, paste this instead:

```bash
python3 -m pip install -r requirements-light.txt
python3 -m pip install -r requirements-exe.txt
```

Apple Silicon users should use a native arm64 Python. If a dependency needs compilation, install Xcode command line tools:

```bash
xcode-select --install
```

### Step 4: Test The App Before Building

Run:

```bash
python3 apps/mistral_scanner_gui.py
```

If the GUI opens, close it before building.

### Step 5: Build The macOS App

Full build:

```bash
python3 scripts/build_desktop.py
```

Lightweight build:

```bash
OPENMYTHOS_LIGHTWEIGHT_EXE=1 python3 scripts/build_desktop.py
```

### Step 6: Open The Built App

The macOS app bundle is created here:

```text
dist/Openmythos.app
```

Open it from Finder, or run:

```bash
open dist/Openmythos.app
```

macOS may still warn about unsigned apps. Right-click and choose **Open**, or run from source.

## Linux Setup

### Step 1: Open A Terminal

Open Terminal in the extracted `Openmythos` folder.

If Terminal opens somewhere else, run:

```bash
cd "/home/yourname/Downloads/Openmythos"
```

Replace the example path with the real folder path on your computer.

### Step 2: Install Python And Qt/XCB Support

Debian or Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip libxcb-cursor0
```

Fedora:

```bash
sudo dnf install python3 python3-pip python3-virtualenv xcb-util-cursor
```

Arch:

```bash
sudo pacman -S python python-pip xcb-util-cursor
```

### Step 3: Create The Python Environment

Paste this into Terminal:

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
```

After activation, the command line usually starts with `(.venv)`.

### Step 4: Install Requirements

For the full local AI build, paste:

```bash
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
```

For a smaller build that only supports static scanning and API providers, paste this instead:

```bash
python3 -m pip install -r requirements-light.txt
python3 -m pip install -r requirements-exe.txt
```

### Step 5: Test The App Before Building

Run:

```bash
python3 apps/mistral_scanner_gui.py
```

If the GUI opens, close it before building.

### Step 6: Build The Linux Executable

Full build:

```bash
python3 scripts/build_desktop.py
```

Lightweight build:

```bash
OPENMYTHOS_LIGHTWEIGHT_EXE=1 python3 scripts/build_desktop.py
```

### Step 7: Run The Built Executable

The Linux executable is created here:

```text
dist/openmythos
```

Run it with:

```bash
./dist/openmythos
```

Linux does not use `.exe`. AppImage, Flatpak, `.deb`, and `.rpm` packaging are separate steps.

## Dependency Profiles

Full local AI install:

```bash
python -m pip install -r requirements.txt
python -m pip install -r requirements-exe.txt
```

This installs the GUI and local model stack, including PyQt6, Torch, Transformers, Accelerate, Safetensors, SentencePiece, Hugging Face Hub, and `llama-cpp-python`.

Lightweight static/API install:

```bash
python -m pip install -r requirements-light.txt
```

Use the lightweight profile if you only want static scanning and API providers. It does not install the full local Torch/Transformers stack.

## Build Modes

Use full build when you want local model support bundled into the app:

```bash
python scripts/build_desktop.py
```

Use lightweight build when you want a smaller executable for static scanning and API-provider scanning:

Windows CMD:

```bat
python -m pip install -r requirements-light.txt
set OPENMYTHOS_LIGHTWEIGHT_EXE=1
python scripts\build_desktop.py
```

Windows PowerShell:

```powershell
python -m pip install -r requirements-light.txt
$env:OPENMYTHOS_LIGHTWEIGHT_EXE="1"
python scripts\build_desktop.py
```

macOS/Linux:

```bash
python3 -m pip install -r requirements-light.txt
OPENMYTHOS_LIGHTWEIGHT_EXE=1 python3 scripts/build_desktop.py
```

The lightweight build is smaller and starts faster. It still supports static scanning and API providers. Local Hugging Face or GGUF inference needs the full local-model dependencies.

## Local Model Setup

Default local model directory:

```text
models/mistral
```

Supported local model options:

- Hugging Face Transformers model folder
- GGUF model file through `llama-cpp-python`
- `.tar`, `.tar.gz`, or `.tgz` model archive selected in Settings

A Hugging Face model folder usually contains files like:

```text
models/mistral/config.json
models/mistral/tokenizer.json
models/mistral/tokenizer.model
models/mistral/model.safetensors.index.json
models/mistral/model-00001-of-00003.safetensors
```

GGUF example:

```text
models/mistral/your-model.Q4_K_M.gguf
```

Optional GGUF runtime install:

```bash
python -m pip install --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu llama-cpp-python
```

Download helper:

```bash
python scripts/download_mistral.py
```

If Hugging Face asks for authentication:

```bash
huggingface-cli login
```

Do not commit Hugging Face tokens, API keys, downloaded model weights, or archives.

## CPU Safe Mode

For low-end PCs:

Windows CMD:

```bat
set OPENMYTHOS_CPU_SAFE_MODE=1
python apps\mistral_scanner_gui.py
```

PowerShell:

```powershell
$env:OPENMYTHOS_CPU_SAFE_MODE="1"
python apps\mistral_scanner_gui.py
```

macOS/Linux:

```bash
OPENMYTHOS_CPU_SAFE_MODE=1 python3 apps/mistral_scanner_gui.py
```

## API Key Setup

Open the app, go to **Settings**, and enter one of:

- OpenAI API key
- Anthropic API key
- Gemini API key
- Mistral API key

Environment variables are also supported:

```text
OPENAI_API_KEY
ANTHROPIC_API_KEY
GEMINI_API_KEY
MISTRAL_API_KEY
```

If the Local provider is selected but no local model is available, Openmythos can fall back to a configured API provider. If no API key and no local model are available, static scanning still works, but AI chat and AI multi-pass analysis are disabled.

## Configurable Paths

Set these environment variables to move files without editing code:

```text
OPENMYTHOS_CONFIG_DIR
OPENMYTHOS_SETTINGS
OPENMYTHOS_CACHE_DIR
OPENMYTHOS_PROJECT_ROOT
OPENMYTHOS_MODEL_DIR
OPENMYTHOS_MODELS_ROOT
OPENMYTHOS_CHECKPOINT_DIR
OPENMYTHOS_HF_CACHE_DIR
MISTRAL_MODEL_DIR
MISTRAL_MODELS_ROOT
MISTRAL_CHECKPOINT_DIR
MISTRAL_HF_CACHE_DIR
MISTRAL_HF_MODEL_ID
MISTRAL_TOKENIZER_MODEL_ID
```

Windows PowerShell example:

```powershell
$env:OPENMYTHOS_MODEL_DIR="D:\models\mistral"
$env:OPENMYTHOS_CACHE_DIR="D:\openmythos_cache"
python apps\mistral_scanner_gui.py
```

macOS/Linux example:

```bash
OPENMYTHOS_MODEL_DIR="$HOME/models/mistral" python3 apps/mistral_scanner_gui.py
```

## Scanner Workflow

1. Open `Openmythos+`.
2. Choose a folder.
3. Leave multi-pass AI analysis off for static-only scanning, or enable it for AI refinement.
4. Click **Deep Scan**.
5. Review findings by severity, category, evidence, confidence, and file.
6. Use filters, deduplication groups, scan history, false-positive marking, and report exports.

The scanner caches SHA-256 file fingerprints so unchanged files can be skipped after the first scan. Static scanning is parallelized. Large folders are deduplicated to reduce repeated findings.

## Reports

Openmythos can export:

- Markdown report
- HTML report
- JSON report
- PDF report
- TXT report
- SARIF report for GitHub code scanning

Reports include:

- Executive summary
- Developer fix list
- Severity breakdown
- Category breakdown
- Evidence appendix
- Static scan cycles
- AI multi-pass loop log when AI analysis is enabled

## Benchmarks

Run:

```bash
python evals/evaluate_scanner.py
```

Benchmark output:

```text
benchmarks/results/latest_metrics.json
```

Metrics include:

- Precision
- Recall
- F1 score
- Finding count
- False positive behavior on benchmark files
- Severity/category distribution

If benchmark metrics show `Not benchmarked`, run the evaluator first.

## Custom Recurrent Model Experiments

Train a tiny test configuration:

```bash
python scripts/train_cybersec_custom.py --config configs/tiny.json --data data/cybersec_examples.sample.jsonl --steps 10 --n-loops 24
```

Run the custom recurrent model:

```bash
python scripts/run_custom_model.py --checkpoint latest --prompt "Analyze suspicious encoded PowerShell activity." --n-loops 24
```

Compare loop depth:

```bash
python scripts/evaluate_loop_depth.py --checkpoint latest --data data/cybersec_examples.sample.jsonl --loops 1,4,8,16,24
```

Generate teacher examples from a local model:

```bash
python scripts/generate_teacher_data.py --config configs/mistral_teacher.json --local-files-only
```

## Architecture

Openmythos is built as a local-first scanner plus optional reasoning layer. The static scanner produces evidence-backed findings first. The AI layer is used for refinement, grouping, verification, and explanation.

This is only a theoretical representation of how Clause Mythos might work.

The recurrent-depth stability ideas are inspired by [Parcae: Scaling Laws For Stable Looped Language Models](https://arxiv.org/html/2604.12946) by Hayden Prairie, Zachary Novack, Taylor Berg-Kirkpatrick, and Daniel Y. Fu.

```mermaid
flowchart TD
    A["Folder selected in GUI"] --> B["File discovery"]
    B --> C["Hash cache"]
    C --> D["Changed-file static scan"]
    D --> E["Pattern, secret, privacy, dependency, binary, APK, and zero-day-class checks"]
    E --> F["Finding normalization"]
    F --> G["Deduplication groups"]
    G --> H["Confidence and evidence scoring"]
    H --> I{"Multi-pass AI enabled?"}
    I -- "No" --> J["Static cycle report"]
    I -- "Yes" --> K["Provider selection"]
    K --> L["Local model, model archive, GGUF, OpenAI, Anthropic, Gemini, or Mistral"]
    L --> M["Recursive reasoning tree"]
    M --> N["Critic agent"]
    N --> O["Verifier agent"]
    O --> P["Dynamic stop check"]
    P -- "More useful findings" --> M
    P -- "No meaningful improvement" --> Q["Final synthesis"]
    J --> R["GUI table and exports"]
    Q --> R
```

### Source Layout

```text
Openmythos
|
+-- apps/
|   +-- mistral_scanner_gui.py
|
+-- mistral_scanner/
|   +-- engine.py
|   +-- ai.py
|   +-- reports.py
|
+-- openmythos/
|   +-- core/
|   |   +-- cache.py
|   |   +-- memory_engine.py
|   |   +-- pipeline.py
|   |   +-- prompts.py
|   |   +-- scorer.py
|   |
|   +-- providers/
|       +-- local_provider.py
|       +-- openai_provider.py
|       +-- anthropic_provider.py
|       +-- gemini_provider.py
|       +-- mistral_provider.py
|
+-- mistral/
|   +-- main.py
|   +-- tokenizer.py
|   +-- checkpointing.py
|   +-- config_io.py
|
+-- benchmarks/
+-- configs/
+-- docs/
+-- evals/
+-- scripts/
+-- tests/
```

### Static Scanner Layer

The static scanner is the first source of truth. It runs without API keys or model files.

It checks:

- Code injection sinks
- SQL injection patterns
- Command execution patterns
- HTML and DOM injection patterns
- Path traversal patterns
- Unsafe deserialization patterns
- Hardcoded secrets and credentials
- Password-like values
- API-key-like values
- Privacy data
- Phishing-like links
- Risky URLs and suspicious link structures
- Dependency install scripts
- Unsigned executable indicators
- BAT, EXE, DLL, APK, and archive risks
- Zero-day-class exploit primitives

Static findings include severity, category, file path, line number, finding title, evidence, confidence score, fix guidance, and deduplication group.

### Multi-Pass Reasoning Layer

The AI layer does not replace static scanning. It reviews the scanner evidence and tries to improve the report.

The intended loop is:

```text
Draft
-> Critique
-> Improve
-> Verify
-> Improve
-> Fact Check
-> Improve
-> Compress
-> Expand
-> Final
```

Each loop must add value. If confidence stops improving or no meaningful new evidence is found, the loop stops.

### Recursive Reasoning Tree

Instead of repeating the same prompt many times, Openmythos can split analysis into branches:

```text
Finding set
|
+-- Security branch
|   +-- injection risks
|   +-- execution risks
|
+-- Privacy branch
|   +-- credentials
|   +-- personal data
|
+-- Dependency branch
|   +-- install scripts
|   +-- suspicious packages
|
+-- Binary branch
    +-- unsigned executables
    +-- packed or suspicious artifacts
```

Branches are scored, weak branches are discarded, and strong branches are merged into the final report.

### Provider Layer

Openmythos supports these providers:

- Local Hugging Face model folder
- Local GGUF model through `llama-cpp-python`
- Local `.tar`, `.tar.gz`, or `.tgz` model archive
- OpenAI API
- Anthropic API
- Gemini API
- Mistral API

If no local model and no API key are available, the app still performs static scanning. AI chat and AI multi-pass analysis are disabled until a provider is configured.

### Local Model Layer

Local model discovery checks:

```text
models/mistral
OPENMYTHOS_MODEL_DIR
MISTRAL_MODEL_DIR
selected model archive from Settings
```

Low-end systems can use:

- GGUF models
- CPU safe mode
- Lightweight static/API build
- Smaller prompts per batch
- Hash caching
- Changed-file scanning

### Quality System

Openmythos tracks:

- Confidence score
- Evidence strength
- Reasoning score
- Fact score
- Consistency score
- Novelty score
- Overall quality
- Deduplication groups
- Precision, recall, and F1 when benchmarks are run

### Reports

The report system can export:

- Executive summary
- Developer fix list
- SARIF for GitHub code scanning
- Evidence appendix
- Static cycle log
- AI loop log
- Markdown, HTML, JSON, PDF, and TXT reports

The longer architecture document is available at [docs/openmythos_architecture.md](docs/openmythos_architecture.md).
