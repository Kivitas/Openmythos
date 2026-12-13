# Installation

> [!IMPORTANT]
> To run the AI analysis features completely, use a local **Mistral-family 7B+ model** in `models/mistral`, select a `.tar`, `.tar.gz`, or `.tgz` model archive in Settings, or use an **API key** from Gemini, OpenAI, Mistral, Anthropic, or OpenRouter.

## Why You Build It Yourself

### Developer says:

I am too poor to afford a digitally signed certificate right now. :)

So instead of downloading a random unsigned `.exe`, `.app`, or Linux executable from the internet and getting yelled at by Windows SmartScreen or macOS Gatekeeper, you can build Openmythos yourself from source.

If a company is testing this product: the developer is open to being rescued from the certificate-budget lifestyle. Job emails are welcome, and the inbox is waiting with suspiciously professional enthusiasm.

This helps because the app is created on your own machine. It does not magically make the app signed. A proper code-signing certificate is still the real fix for publisher warnings, but local builds are a cleaner trust path than downloading an unsigned binary from GitHub.

Do not upload `openmythos.exe` to GitHub unless you intentionally want to distribute a built binary. The source code is enough.

## Quick Build From Source

### Windows

```bat
python -m venv .venv
.venv\Scripts\activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-exe.txt
python scripts\build_desktop.py
```

The Windows build appears in the project root:

```text
openmythos.exe
```

### macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
python3 scripts/build_desktop.py
```

The macOS app bundle appears here:

```text
dist/Openmythos.app
```

### Linux

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
python3 scripts/build_desktop.py
```

The Linux executable appears here:

```text
dist/openmythos
```

Linux does not use `.exe`. If you want AppImage, Flatpak, `.deb`, or `.rpm`, that is a separate packaging step.

## Run Without Building

```bash
python apps/mistral_scanner_gui.py
```

On Windows, use:

```bat
python apps\mistral_scanner_gui.py
```

## Common Build Notes

- Built PyInstaller one-file apps can look packed to static scanners because they bundle Python and app files into one executable.
- Unsigned local builds can still trigger OS warnings. Building locally improves trust, but it is not the same as code signing.
- If the app is open while rebuilding, close it and run the build command again.
- Static scanning works without an API key or local model.
- AI chat and multi-pass AI analysis require either a configured API key, a local Hugging Face-compatible model folder, or a selected model archive.
- Later scans reuse cached findings for unchanged files and rescan when files or relevant settings change.

## Dependency Profiles

For a command-line install without Qt or a model runtime, run `python -m pip install .`
from the checkout, then run `openmythos-scan --help`. The package provides optional
`desktop`, `local`, `gguf`, and `training` extras.

Full local AI install:

```bash
python -m pip install -r requirements.txt
python -m pip install -r requirements-exe.txt
```

This installs PyQt6, Torch, Transformers, Accelerate, Safetensors, SentencePiece, Hugging Face Hub, and `llama-cpp-python`. The requirements file includes the prebuilt CPU wheel index for `llama-cpp-python` so Windows users normally do not need Visual Studio Build Tools just to use GGUF.

Lightweight static/API install:

```bash
python -m pip install -r requirements-light.txt
```

Use lightweight mode if you only want static scanning and API providers. It does not bundle Torch, Transformers, or `llama-cpp-python`.

Platform notes:

- Windows: use Python 3.10, 3.11, or 3.12. If `llama-cpp-python` tries to compile instead of downloading a wheel, run `python -m pip install --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu llama-cpp-python`.
- macOS: install Xcode command line tools with `xcode-select --install` if a package needs compilation. Apple Silicon users should use a native arm64 Python.
- Linux: install Python venv support and the [Qt system libraries](setup.md#2-install-python-and-qt-system-support). If a package compiles locally, install your distro's `build-essential`, `cmake`, and Python development headers.
- GPU Torch builds change by platform and driver. For NVIDIA CUDA, AMD ROCm, or Apple acceleration, use the official PyTorch install selector after creating the virtual environment.

## Build Modes

Full local-model build:

```bash
python scripts/build_desktop.py
```

Lightweight static/API build without Torch or Transformers bundled:

```bat
python -m pip install -r requirements-light.txt
set OPENMYTHOS_LIGHTWEIGHT_EXE=1
python scripts\build_desktop.py
```

PowerShell (Windows):

```powershell
$env:OPENMYTHOS_LIGHTWEIGHT_EXE="1"
python scripts\build_desktop.py
```

Bash (macOS/Linux):

```bash
python3 -m pip install -r requirements-light.txt
OPENMYTHOS_LIGHTWEIGHT_EXE=1 python3 scripts/build_desktop.py
```

The lightweight build is smaller and starts faster. It still supports static scanning and API providers. Local Hugging Face or GGUF inference needs the full Python environment or a full build with the relevant local-model packages installed.

## 1. Create Environment

```powershell
cd Openmythos
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -U pip
pip install -r requirements.txt
pip install -e .
```

## 2. Put Local Mistral Weights In The Local Folder

Use this folder:

```text
models/mistral
```

Download any Hugging Face-compatible Mistral-family instruct model with at least 7B parameters and place the files directly inside `models/mistral`. The default tested option is `mistralai/Mistral-7B-Instruct-v0.3`.

Mistral's original 7B announcement is here: [mistral.ai/news/announcing-mistral-7b](https://mistral.ai/news/announcing-mistral-7b/).

The folder should contain files like:

```text
models/mistral/config.json
models/mistral/tokenizer.json
models/mistral/tokenizer.model
models/mistral/model.safetensors.index.json
models/mistral/model-00001-of-00003.safetensors
```

GGUF low-end option:

```text
models/mistral/your-model.Q4_K_M.gguf
```

Optional GGUF runtime:

```bash
python -m pip install --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu llama-cpp-python
```

Archive option:

```text
your-mistral-model.tar
your-mistral-model.tar.gz
your-mistral-model.tgz
```

If your model download is a `.tar`, `.tar.gz`, or `.tgz` file, you do not have to extract it manually. Open Settings, click `Archive...`, select the full archive, and Openmythos will extract it into its app cache before local multi-pass analysis.

CPU safe mode:

```bat
set OPENMYTHOS_CPU_SAFE_MODE=1
```

PowerShell:

```powershell
$env:OPENMYTHOS_CPU_SAFE_MODE="1"
```

You can also download through the included script:

```powershell
python scripts\download_mistral.py
```

If Hugging Face asks for authentication:

```powershell
huggingface-cli login
```

If Hugging Face requires a token, pass your own token locally. Do not save token values in this repository.

## 3. Run Local Model

```powershell
python scripts\chat_mistral.py --prompt "Explain suspicious PowerShell encoded command activity."
```

## 4. Configurable Paths

Set these environment variables to move files without editing code:

```powershell
$env:OPENMYTHOS_CONFIG_DIR="D:\openmythos_config"
$env:OPENMYTHOS_SETTINGS="D:\openmythos_config\settings.json"
$env:OPENMYTHOS_CACHE_DIR="D:\openmythos_cache"
$env:OPENMYTHOS_PROJECT_ROOT="D:\openmythos"
$env:OPENMYTHOS_MODEL_DIR="D:\models\mistral"
$env:OPENMYTHOS_MODELS_ROOT="D:\models"
$env:OPENMYTHOS_CHECKPOINT_DIR="D:\openmythos_checkpoints"
$env:OPENMYTHOS_HF_CACHE_DIR="D:\hf_cache"
$env:MISTRAL_MODEL_DIR="D:\models\mistral"
$env:MISTRAL_MODELS_ROOT="D:\models"
$env:MISTRAL_CHECKPOINT_DIR="D:\openmythos_checkpoints"
$env:MISTRAL_HF_CACHE_DIR="D:\hf_cache"
$env:MISTRAL_HF_MODEL_ID="mistralai/Mistral-7B-Instruct-v0.3"
$env:MISTRAL_TOKENIZER_MODEL_ID="mistralai/Mistral-7B-Instruct-v0.3"
```

## 5. Provider API Keys

In **Settings**, choose OpenAI, Anthropic, Gemini, Mistral, or OpenRouter and select a current recommendation or enter an available model ID. OpenRouter supports `openrouter/auto` and a refreshable model catalog.

You can supply a runtime key with `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `MISTRAL_API_KEY`, or `OPENROUTER_API_KEY`. Environment keys are never written to settings. To persist manually entered keys, enable key saving. Windows uses DPAPI. On other platforms, keep the settings file and its owner-only `.credentials.key` together and private.

Enable AI analysis explicitly to send sanitized finding evidence to your chosen model. Select Local if project data must stay on the machine.

## 6. Custom Recurrent Cybersecurity Training

Use the smaller configs first unless you have a strong GPU:

```powershell
python scripts\train_cybersec_custom.py --config configs\tiny.json --data data\cybersec_examples.sample.jsonl --steps 10 --n-loops 24
```

Run the custom recurrent model:

```powershell
python scripts\run_custom_model.py --checkpoint latest --prompt "Analyze suspicious encoded PowerShell activity." --n-loops 24
```

Compare loop depth:

```powershell
python scripts\evaluate_loop_depth.py --checkpoint latest --data data\cybersec_examples.sample.jsonl --loops 1,4,8,16,24
```

Generate teacher examples from the local Mistral model:

```powershell
python scripts\generate_teacher_data.py --config configs\mistral_teacher.json --local-files-only
```

## 7. Scanner GUI And Desktop Builds

Run the GUI directly:

```powershell
python apps\mistral_scanner_gui.py
```

Build the desktop app for the current platform:

```powershell
pip install -r requirements-exe.txt
python scripts\build_desktop.py
```

On Windows, open the executable from the project root:

```text
openmythos.exe
```

On macOS, open `dist/Openmythos.app`. On Linux, run `dist/openmythos`.

The GUI lets users pick a folder and scan for bugs, security problems, privacy patterns, secrets, suspicious dependency behavior, and unsafe code patterns. The scanner can run rule-only on low-end PCs or use the multi-pass Openmythos pipeline with Local, OpenAI, Anthropic, Gemini, Mistral, or OpenRouter providers.

Local model loading prioritizes NVIDIA CUDA and AMD ROCm first, then Intel XPU, NPU/OpenVINO, DirectML, and CPU.

## Benchmarks And Reports

Run the scanner benchmark:

```bash
python evals/evaluate_scanner.py
```

The benchmark writes `benchmarks/results/latest_metrics.json` with precision, recall, and F1. Reports can be exported as Markdown, HTML, JSON, PDF, TXT, or SARIF for GitHub code scanning. Static and AI cycle logs are included in exported reports so reviewers can see what each scan cycle found, refined, deduplicated, and verified.
