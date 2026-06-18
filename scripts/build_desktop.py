from __future__ import annotations

from importlib.util import find_spec
import os
import platform
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRYPOINT = ROOT / "apps" / "mistral_scanner_gui.py"
ASSETS_DIR = ROOT / "assets"
WINDOWS_ICON = ASSETS_DIR / "openmythos_logo.ico"
VERSION_FILE = ROOT / "build_assets" / "windows_version_info.txt"
OPTIONAL_LOCAL_MODEL_IMPORTS = (
    "torch",
    "transformers",
    "accelerate",
    "safetensors",
    "sentencepiece",
    "huggingface_hub",
    "llama_cpp",
)
REQUIRED_FULL_MODEL_IMPORTS = ("torch", "transformers", "llama_cpp")
HEAVY_LOCAL_MODEL_MODULES = OPTIONAL_LOCAL_MODEL_IMPORTS + (
    "bitsandbytes",
    "flash_attn",
    "optimum",
    "openvino",
    "torch_directml",
    "intel_extension_for_pytorch",
    "intel_npu_acceleration_library",
)


def data_arg() -> str:
    separator = ";" if platform.system() == "Windows" else ":"
    return f"{ASSETS_DIR}{separator}assets"


def build_args() -> list[str]:
    system = platform.system()
    lightweight = os.environ.get("OPENMYTHOS_LIGHTWEIGHT_EXE", "").lower() in {"1", "true", "yes", "on"}
    dist_dir = ROOT / "dist"
    build_dir = ROOT / "build"
    args = [
        "--noconfirm",
        "--clean",
        "--windowed",
        "--paths",
        str(ROOT),
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(build_dir),
        "--specpath",
        str(ROOT),
        "--add-data",
        data_arg(),
    ]
    if system == "Windows":
        args.extend(["--onefile", "--name", "openmythos"])
        if VERSION_FILE.is_file():
            args.extend(["--version-file", str(VERSION_FILE)])
        if WINDOWS_ICON.is_file():
            args.extend(["--icon", str(WINDOWS_ICON)])
    elif system == "Darwin":
        args.extend(["--name", "Openmythos", "--osx-bundle-identifier", "com.kivitas.openmythos"])
    else:
        args.extend(["--onefile", "--name", "openmythos"])
    if lightweight:
        for module_name in HEAVY_LOCAL_MODEL_MODULES:
            args.extend(["--exclude-module", module_name])
    else:
        for module_name in OPTIONAL_LOCAL_MODEL_IMPORTS:
            if find_spec(module_name) is not None:
                args.extend(["--hidden-import", module_name])
        if find_spec("llama_cpp") is not None:
            args.extend(["--collect-all", "llama_cpp"])
    args.append(str(ENTRYPOINT))
    return args


def main() -> int:
    lightweight = os.environ.get("OPENMYTHOS_LIGHTWEIGHT_EXE", "").lower() in {"1", "true", "yes", "on"}
    if not lightweight:
        missing = [name for name in REQUIRED_FULL_MODEL_IMPORTS if find_spec(name) is None]
        if missing:
            print("Full local-model build is missing dependencies: " + ", ".join(missing))
            print("Install them with: python -m pip install -r requirements.txt -r requirements-exe.txt")
            print("If llama-cpp-python tries to compile, use the prebuilt CPU wheel index already listed in requirements.txt.")
            print("For a static/API-only build, set OPENMYTHOS_LIGHTWEIGHT_EXE=1 and install requirements-light.txt.")
            return 4
    try:
        import PyInstaller.__main__
    except ImportError:
        print("PyInstaller is not installed. Run: python -m pip install pyinstaller")
        return 1

    PyInstaller.__main__.run(build_args())

    system = platform.system()
    if system == "Windows":
        staged_exe = ROOT / "dist" / "openmythos.exe"
        final_exe = ROOT / "openmythos.exe"
        if not staged_exe.exists():
            print(f"Build failed: expected {staged_exe}")
            return 2
        if final_exe.exists():
            try:
                final_exe.unlink()
            except PermissionError:
                print(f"Build created {staged_exe}, but {final_exe.name} is open. Close it and rerun the build.")
                return 3
        shutil.move(str(staged_exe), str(final_exe))
        shutil.rmtree(ROOT / "dist", ignore_errors=True)
        print(f"exe={final_exe}")
    elif system == "Darwin":
        print(f"app={ROOT / 'dist' / 'Openmythos.app'}")
    else:
        print(f"executable={ROOT / 'dist' / 'openmythos'}")

    shutil.rmtree(ROOT / "build", ignore_errors=True)
    spec_file = ROOT / ("Openmythos.spec" if system == "Darwin" else "openmythos.spec")
    if spec_file.exists():
        spec_file.unlink()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


