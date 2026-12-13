# Openmythos Setup

# Why You Build It Yourself

## Developer says:

I am too poor to afford a digitally signed certificate right now. :)

So instead of downloading a random unsigned `.exe`, `.app`, or Linux executable from the internet and getting yelled at by Windows SmartScreen or macOS Gatekeeper, you can build Openmythos yourself from source.

If a company is testing this product: the developer is open to being rescued from the certificate-budget lifestyle. Job emails are welcome, and the inbox is waiting with suspiciously professional enthusiasm.

This helps because the app is created on your own machine. It does not magically make the app "signed." A proper code-signing certificate is still the real fix for publisher warnings, but local builds are a cleaner trust path than downloading an unsigned binary from GitHub.

Do not upload `openmythos.exe` to GitHub unless you intentionally want to distribute a built binary. The source code is enough.

## Requirements

- Python 3.10 or newer
- Git, or a downloaded ZIP copy of the project
- Internet access for installing Python packages
- Optional: API keys or a local model if you want AI-powered analysis

## Windows

### 1. Download the project

Click the green **Code** button on GitHub, choose **Download ZIP**, and extract it.

Or use Git:

```bat
git clone https://github.com/Kivitas/Openmythos.git
cd Openmythos
```

### 2. Open Command Prompt in the folder

Open the extracted folder, click the address bar in File Explorer, type:

```bat
cmd
```

Then press **Enter**.

### 3. Create a virtual environment

```bat
python -m venv .venv
.venv\Scripts\activate
```

### 4. Install dependencies

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m pip install -r requirements-exe.txt
```

`requirements.txt` installs the full local-model runtime: Torch, Transformers, and `llama-cpp-python`. It also uses the prebuilt CPU wheel index for `llama-cpp-python` so most Windows users do not need compiler tools.

### 5. Run from source

```bat
python apps\mistral_scanner_gui.py
```

### 6. Build your own Windows EXE

```bat
python scripts\build_desktop.py
```

The built app will be:

```text
openmythos.exe
```

If the file is open while rebuilding, close Openmythos and run the build command again.

## macOS

### 1. Download the project

Click the green **Code** button on GitHub, choose **Download ZIP**, and extract it.

Or use Git:

```bash
git clone https://github.com/Kivitas/Openmythos.git
cd Openmythos
```

### 2. Open Terminal in the project folder

In Finder, right-click the project folder and choose **New Terminal at Folder**.

### 3. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
```

Apple Silicon users should use a native arm64 Python. If a package needs local compilation, install Xcode command line tools with `xcode-select --install`.

### 5. Run from source

```bash
python3 apps/mistral_scanner_gui.py
```

### 6. Build your own macOS app

```bash
python3 scripts/build_desktop.py
```

The app bundle will be inside:

```text
dist/Openmythos.app
```

macOS may still warn about unsigned apps. If that happens, right-click the app and choose **Open**, or run from source instead.

## Linux

### 1. Download the project

Use Git:

```bash
git clone https://github.com/Kivitas/Openmythos.git
cd Openmythos
```

Or download and extract the ZIP from GitHub.

### 2. Install Python and Qt system support

Debian or Ubuntu:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-pip libegl1 libgl1 libxcb-cursor0 libxkbcommon0
```

Fedora:

```bash
sudo dnf install python3 python3-pip python3-virtualenv xcb-util-cursor
```

Arch:

```bash
sudo pacman -S python python-pip xcb-util-cursor
```

### 3. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 4. Install dependencies

```bash
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -m pip install -r requirements-exe.txt
```

If a dependency needs local compilation, install your distro's build tools, CMake, and Python development headers.

### 5. Run from source

```bash
python3 apps/mistral_scanner_gui.py
```

### 6. Build your own Linux executable

```bash
python3 scripts/build_desktop.py
```

The Linux executable will be:

```text
dist/openmythos
```

Linux does not use `.exe`. If you want an AppImage, Flatpak, or `.deb`, that is a separate packaging step.

## Optional AI Setup

Openmythos can run static scans without an API key or local model.

For AI-assisted multi-pass analysis, use one of these:

- Add an OpenAI, Anthropic, Gemini, Mistral, or OpenRouter API key in Settings
- Put a local model in the configured local model folder
- Select a `.tar`, `.tar.gz`, or `.tgz` model archive in Settings

If no API key or local model exists, the app should still perform static scanning, but AI chat and AI analysis will not be available.

## Speed And Low-End PC Options

Openmythos caches static findings for unchanged files and processes supported files in parallel.

For a smaller static/API build:

```bash
python -m pip install -r requirements-light.txt
OPENMYTHOS_LIGHTWEIGHT_EXE=1 python scripts/build_desktop.py
```

Windows CMD:

```bat
set OPENMYTHOS_LIGHTWEIGHT_EXE=1
python scripts\build_desktop.py
```

CPU safe mode:

```bash
OPENMYTHOS_CPU_SAFE_MODE=1 python apps/mistral_scanner_gui.py
```

Local low-end model mode supports GGUF files through `llama-cpp-python`:

```bash
python -m pip install --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu llama-cpp-python
```

Put a `.gguf` file in your configured local model folder, use a Hugging Face Transformers model folder, or select a full `.tar`, `.tar.gz`, or `.tgz` model archive with Settings -> Archive. Openmythos extracts archives into its local app cache when local AI analysis starts. API providers work without local weights.

For GPU-specific Torch builds, use the official PyTorch install selector for your operating system and driver. The default requirements are meant to be portable first.

Mistral 7B reference: [mistral.ai/news/announcing-mistral-7b](https://mistral.ai/news/announcing-mistral-7b/).

## Benchmarks And GitHub Reports

Run:

```bash
python evals/evaluate_scanner.py
```

This writes `benchmarks/results/latest_metrics.json` with precision, recall, and F1. The app can export SARIF for GitHub code scanning along with Markdown, HTML, JSON, PDF, and TXT reports.

## Common Problems

### `python` is not recognized

Reinstall Python and check **Add Python to PATH** during installation.

### PyQt6 fails on Linux

Install the Qt system libraries listed above for your distro, then reinstall the Python dependencies.

### SmartScreen or Gatekeeper still appears

That can still happen because the app is unsigned. Building locally reduces the "downloaded random unsigned executable" problem, but it does not replace real code signing.

### Build output looks suspicious to the scanner

PyInstaller one-file apps can look packed because they bundle Python and app files into one executable. This is normal for PyInstaller, but signed release builds are still better.
