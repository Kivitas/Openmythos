from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import ipaddress
import json
import math
import os
import re
import struct
import subprocess
import sys
import time
import tomllib
import urllib.parse
import zipfile
from collections import Counter
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Iterable


@dataclass
class Finding:
    severity: str
    category: str
    file: str
    line: int
    title: str
    detail: str
    suggestion: str
    evidence: str
    engine: str
    git_forensics: str = ""
    confidence: float = 0.75
    evidence_level: str = "pattern"
    dedupe_group: str = ""
    occurrences: int = 1
    false_positive: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class StaticCycleResult:
    cycle: int
    stage: str
    findings_before: int
    findings_after: int
    added: int
    critical: int
    high: int
    medium: int
    low: int
    info: int
    details: list[str]

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    findings: list[Finding]
    cycles: list[StaticCycleResult]
    scanned_files: int = 0
    cache_hits: int = 0


FINDING_FIELDS = {field.name for field in fields(Finding)}


def finding_from_dict(data: dict) -> Finding:
    clean = {key: value for key, value in data.items() if key in FINDING_FIELDS}
    return Finding(**clean)


def hidden_subprocess_kwargs() -> dict:
    if not sys.platform.startswith("win"):
        return {}
    startupinfo = subprocess.STARTUPINFO()
    startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startupinfo.wShowWindow = 0
    return {
        "startupinfo": startupinfo,
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0),
    }


SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".angular",
    ".parcel-cache",
    "coverage",
    "vendor",
    "vendor-chunks",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    "models",
    "checkpoints",
    "target",
    ".fingerprint",
    "incremental",
    "deps",
    "out",
    "output",
    ".gradle",
    ".cargo",
    "generated",
    "__generated__",
    ".dart_tool",
    ".flutter-plugins",
}

TEXT_EXTENSIONS = {
    # Core Languages
    ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cs", ".go", ".rs", ".php", ".rb",
    ".sh", ".ps1", ".bat", ".cmd", ".reg", ".json", ".toml", ".yaml", ".yml", ".ini", ".cfg",
    ".conf", ".env", ".txt", ".md", ".xml", ".html", ".css", ".sql", ".properties",
    ".cpp", ".c", ".h", ".hpp", ".swift", ".kt", ".gradle", ".vue", ".svelte", ".m",
    ".mm", ".dart", ".tf", ".hcl",

    # Extended Languages & Configs
    ".cc", ".cxx", ".hxx", ".hh", ".inc", ".inl", ".ipp", ".tpp", ".rc", ".asm", ".s", ".mac",
    ".pl", ".pm", ".t", ".pod", ".lua", ".vbs", ".wsf", ".scpt", ".applescript", ".bash", ".zsh",
    ".fish", ".ksh", ".csh", ".tcsh", ".awk", ".sed", ".m4", ".mak", ".mk", ".cmake",
    ".xsl", ".xslt", ".xsd", ".dtd", ".svg", ".plist", ".resx", ".strings",
    ".json5", ".hjson", ".inf", ".csv", ".tsv", ".psv", ".markdown", ".mdown", ".mkdn", ".mkd",
    ".rst", ".adoc", ".asciidoc", ".tex", ".latex", ".sty", ".cls", ".bib", ".texi", ".texinfo",
    ".log", ".err", ".out", ".msg", ".rtf", ".sgml", ".htm", ".xhtml", ".shtml", ".jhtml", ".phtml",
    ".php3", ".php4", ".php5", ".phps", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx", ".ascx",
    ".do", ".action", ".cfm", ".cfc", ".gsp", ".vfp", ".cmp", ".app", ".evt", ".intf",
    ".trigger", ".page", ".component", ".wxs", ".wxi", ".wxl", ".nsi", ".nsh", ".iss",
    ".spec", ".nuspec", ".pom", ".ivy", ".bzl", ".gni", ".gn", ".ninja",
    ".dockerfile", ".vagrantfile", ".tfvars", ".nomad", ".job",
    ".pkr.hcl", ".auto.tfvars", ".tf.json", ".tfvars.json", ".tfstate", ".tfstate.backup",
    ".ansible", ".playbook", ".roles", ".tasks", ".handlers", ".vars", ".defaults", ".meta",
    ".chef", ".recipe", ".cookbook", ".attribute", ".resource", ".provider", ".library", ".ohai",
    ".puppet", ".pp", ".epp", ".salt", ".sls", ".jinja", ".jinja2", ".j2", ".twig", ".mustache",
    ".hbs", ".handlebars", ".ejs", ".pug", ".jade", ".haml", ".slim", ".liquid", ".njk", ".nunjucks",
    ".smarty", ".tpl", ".tt", ".tt2", ".tt3", ".mako", ".genshi", ".kid", ".chameleon",
    ".pt", ".zpt", ".metal", ".tal", ".tales", ".phpt", ".blade.php", ".latte",
    ".volt", ".zephir", ".zep", ".cbl", ".cob", ".cpy", ".f", ".for", ".f90", ".f95", ".f03", ".f08",
    ".ada", ".adb", ".ads", ".cl", ".lisp", ".lsp", ".scm", ".ss", ".rkt", ".el", ".r", ".rda",
    ".scala", ".sc", ".sbt", ".erl", ".hrl", ".ex", ".exs", ".eex", ".leex", ".heex", ".ml", ".mli",
    ".fs", ".fsi", ".fsx", ".fsscript", ".hs", ".lhs", ".purs", ".elm", ".clj", ".cljs", ".cljc", ".edn",
    ".groovy", ".gvy", ".gy", ".gsh", ".kts", ".ceylon", ".jl", ".nim", ".nimble", ".cr",
    ".vala", ".vapi", ".d", ".di", ".zig", ".v", ".sv", ".svh", ".vhd", ".vhdl", ".ucf", ".qsf",
    ".sdc", ".xdc", ".tcl", ".bas", ".frm", ".vba", ".dsr", ".prg", ".fox",
    ".cdx", ".dbf", ".fpt", ".mat", ".fig", ".mlx", ".sci", ".sce", ".tst",
    ".dem", ".pas", ".dpr", ".dpk", ".dfm", ".fmx", ".lpr", ".lfm", ".lrs", ".i",
    ".ddl", ".dml", ".pks", ".pkb", ".prc", ".fnc", ".trg", ".vw",
    ".tab", ".idx", ".seq", ".syn", ".grt", ".spc", ".bdy", ".tpb", ".tps", ".typ", ".tyb", ".plb",
    ".pls", ".cql", ".hql", ".pig", ".avsc", ".avdl", ".avpr", ".thrift", ".proto", ".capnp",
    ".fbs", ".graphql", ".gql", ".sol", ".vy", ".leo", ".clar", ".teal", ".move", ".sui", ".aptos",
    ".cairo", ".zinc", ".yul", ".huff", ".fe", ".sw", ".mod", ".sum", ".work", ".rlib",
    ".rmeta", ".wasm", ".wat", ".wast", ".wasi", ".wit", ".witx", ".wgsl", ".glsl", ".vert",
    ".frag", ".geom", ".tesc", ".tese", ".comp", ".hlsl", ".fx", ".fxh", ".cg", ".cginc", ".shader",
    ".gd", ".gdscript", ".tscn", ".tres", ".gml", ".yy", ".yyp",
}

BINARY_EXTENSIONS = {
    ".jar", ".exe", ".dll", ".so", ".dylib", ".png", ".jpg", ".jpeg", ".gif",
    ".pdf", ".zip", ".tar", ".gz", ".7z", ".rar", ".bin", ".class", ".apk",
    ".aab", ".msi", ".scr", ".sys", ".ocx"
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
STATIC_REFINEMENT_MAX_PASSES = 4
SCAN_CACHE_VERSION = 4
SCAN_CACHE_TTL_SECONDS = int(os.environ.get("OPENMYTHOS_SCAN_CACHE_TTL_SECONDS", str(14 * 24 * 60 * 60)))
SCAN_CACHE_MAX_FILES = int(os.environ.get("OPENMYTHOS_SCAN_CACHE_MAX_FILES", "250000"))
SCAN_CACHE_MAX_MB = int(os.environ.get("OPENMYTHOS_SCAN_CACHE_MAX_MB", "256"))


def user_data_dir() -> Path:
    raw = os.environ.get("OPENMYTHOS_DATA_DIR")
    if raw:
        return Path(raw).expanduser()
    if sys.platform.startswith("win"):
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata) / "Openmythos"
    return Path.home() / ".openmythos"


def scan_cache_path(base: Path) -> Path:
    digest = hashlib.sha256(str(base).lower().encode("utf-8", errors="replace")).hexdigest()[:24]
    return user_data_dir() / "scan_cache" / f"{digest}.json"


def file_sha256(path: Path, limit: int = 16_777_216) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            remaining = limit
            while remaining > 0:
                chunk = handle.read(min(1_048_576, remaining))
                if not chunk:
                    break
                h.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return ""
    return h.hexdigest()


def file_fingerprint(path: Path, *, full: bool = True) -> dict:
    """Return a fingerprint dict for path.

    When *full* is False (fast path) we skip the SHA-256 hash and return only
    size + mtime_ns.  The cache comparison layer uses the same strategy: it
    first compares the cheap fields, and only falls through to a full hash when
    those differ.
    """
    try:
        stat = path.stat()
    except OSError:
        return {"size": -1, "mtime_ns": -1, "sha256": ""}
    fp: dict = {
        "size": int(stat.st_size),
        "mtime_ns": int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1_000_000_000))),
        "sha256": "",
    }
    if full:
        fp["sha256"] = file_sha256(path)
    return fp


def _fingerprint_matches_cache(path: Path, cached_fp: dict) -> tuple[bool, dict]:
    """Two-phase fingerprint check.

    Phase 1: compare size + mtime_ns (free – already in stat).  If they match
    the cache we skip the SHA-256 read entirely and return the cached dict
    unchanged.

    Phase 2: only when cheap fields differ do we compute the full SHA-256 and
    compare that too (handles mtime clock skew / FAT timestamps).

    Returns (is_cache_hit, actual_fingerprint_dict).
    """
    try:
        stat = path.stat()
    except OSError:
        return False, {"size": -1, "mtime_ns": -1, "sha256": ""}

    size = int(stat.st_size)
    mtime_ns = int(getattr(stat, "st_mtime_ns", int(stat.st_mtime * 1_000_000_000)))

    # Phase 1 – free check
    if cached_fp.get("size") == size and cached_fp.get("mtime_ns") == mtime_ns:
        return True, cached_fp

    # Phase 2 – size or mtime changed; compute SHA to confirm
    sha = file_sha256(path)
    actual = {"size": size, "mtime_ns": mtime_ns, "sha256": sha}
    if sha and cached_fp.get("sha256") == sha:
        return True, actual

    return False, actual


def load_scan_cache(base: Path) -> dict:
    path = scan_cache_path(base)
    if not path.is_file():
        return {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
    try:
        if path.stat().st_size > SCAN_CACHE_MAX_MB * 1024 * 1024:
            return {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
    if data.get("version") != SCAN_CACHE_VERSION:
        return {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
    created_at = float(data.get("created_at") or 0)
    if SCAN_CACHE_TTL_SECONDS > 0 and time.time() - created_at > SCAN_CACHE_TTL_SECONDS:
        return {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
    files = data.get("files")
    if not isinstance(files, dict):
        data["files"] = {}
    return data


def save_scan_cache(base: Path, cache: dict) -> None:
    files = cache.get("files")
    if not isinstance(files, dict):
        return
    if len(files) > SCAN_CACHE_MAX_FILES:
        newest = sorted(files.items(), key=lambda item: item[1].get("seen_at", 0), reverse=True)
        cache["files"] = dict(newest[:SCAN_CACHE_MAX_FILES])
    path = scan_cache_path(base)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cache, indent=2), encoding="utf-8")
    except OSError:
        return


def apply_finding_quality(findings: list[Finding]) -> None:
    for finding in findings:
        sev = finding.severity.lower()
        engine = finding.engine.lower()
        evidence = (finding.evidence or "").strip()
        if not finding.dedupe_group:
            seed = f"{finding.category}|{finding.title}|{finding.file}|{finding.line}"
            finding.dedupe_group = hashlib.sha256(seed.encode("utf-8", errors="replace")).hexdigest()[:12]
        if not finding.evidence_level or finding.evidence_level == "pattern":
            if engine in {"python_ast", "jsts_taint", "java_taint", "binary_signature", "apk_signature", "apk_manifest", "static_refinement"}:
                finding.evidence_level = "validated_static"
            elif engine.startswith("binary") or engine.startswith("apk"):
                finding.evidence_level = "artifact"
            elif evidence:
                finding.evidence_level = "line_evidence"
            else:
                finding.evidence_level = "weak_pattern"
        base = {"critical": 0.9, "high": 0.82, "medium": 0.68, "low": 0.55, "info": 0.45}.get(sev, 0.6)
        if finding.evidence_level in {"validated_static", "artifact"}:
            base += 0.07
        if finding.category == "zero-day-risk":
            base -= 0.04
        if not evidence:
            base -= 0.12
        finding.confidence = max(0.05, min(0.99, round(base, 2)))


@dataclass(frozen=True)
class StaticRule:
    severity: str
    category: str
    title: str
    pattern: re.Pattern
    suggestion: str
    suffixes: tuple[str, ...] = ()


PATTERNS = [
    (
        "critical",
        "sensitive",
        "Private key material",
        re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |PRIVATE )?PRIVATE KEY-----"),
        "Remove the private key from the repository and rotate the exposed key.",
    ),
    (
        "critical",
        "sensitive",
        "AWS access key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "Remove the key, rotate it in AWS, and load credentials from a secret manager.",
    ),
    (
        "critical",
        "sensitive",
        "AWS secret access key",
        re.compile(r"(?i)aws[_\-\s]*secret[_\-\s]*(?:access[_\-\s]*)?key\s*[:=]\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
        "Remove and rotate the AWS secret key immediately. Use IAM roles or a secrets manager.",
    ),
    (
        "high",
        "sensitive",
        "Hardcoded credential",
        re.compile(r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"\n]{8,}['\"]"),
        "Move the value into environment variables or a secret manager and rotate it if real.",
    ),
    (
        "high",
        "sensitive",
        "Unquoted environment secret",
        re.compile(r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD|AUTH|CREDENTIAL|CLIENT[_-]?SECRET|PRIVATE[_-]?KEY)[A-Z0-9_]*\s*=\s*(?!['\"]?(?:changeme|change_me|example|sample|test|testing|dummy|placeholder|replace-me|replace_me|your[_-]?value|none|null|false|true)['\"]?\s*$)[^\s#'\";]{8,}"),
        "Move unquoted environment secrets into a local-only secrets manager or runtime environment and rotate them if real.",
    ),
    (
        "high",
        "sensitive",
        "Authorization bearer secret",
        re.compile(r"(?i)\bAuthorization\s*[:=]\s*['\"]?Bearer\s+[A-Za-z0-9._~+/\-=]{20,}"),
        "Do not commit bearer tokens. Revoke the token if real and inject it at runtime.",
    ),
    (
        "high",
        "sensitive",
        "Basic auth credential",
        re.compile(r"(?i)\bAuthorization\s*[:=]\s*['\"]?Basic\s+[A-Za-z0-9+/=]{16,}"),
        "Do not commit Basic auth credentials. Rotate the credential and load it from a secret store.",
    ),
    (
        "high",
        "sensitive",
        "JWT-like token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
        "Treat committed JWT-like tokens as sensitive session material and rotate or invalidate them.",
    ),
    (
        "high",
        "sensitive",
        "NPM auth token",
        re.compile(r"(?im)^\s*(?://[^:\s]+/)?[:_]?_authToken\s*=\s*[A-Za-z0-9._~+/\-=]{16,}\s*$"),
        "Revoke the npm token and keep registry credentials in local user config or CI secrets.",
    ),
    (
        "high",
        "sensitive",
        "OAuth client secret",
        re.compile(r"(?i)\b(client[_-]?secret|oauth[_-]?secret)\b\s*[:=]\s*['\"][^'\"\n]{12,}['\"]"),
        "Move OAuth client secrets into a secret manager and rotate the value if it was committed.",
    ),
    (
        "medium",
        "sensitive",
        "Sensitive URL query parameter",
        re.compile(r"(?i)https?://[^\s'\"<>]+[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?token|password|secret|signature)=[^&\s'\"<>]{8,}"),
        "Remove secrets from URLs; use headers or secure runtime configuration and rotate exposed values.",
    ),
    (
        "high",
        "sensitive",
        "Netrc password entry",
        re.compile(r"(?is)\bmachine\s+\S+\s+login\s+\S+\s+password\s+\S{8,}"),
        "Remove committed netrc credentials and store them in local-only credential storage.",
    ),
    (
        "high",
        "sensitive",
        "GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
        "Revoke the token and replace it with a scoped secret from a secret manager.",
    ),
    (
        "high",
        "sensitive",
        "OpenAI API key",
        re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
        "Revoke the key if real and keep API keys outside source control.",
    ),
    (
        "high",
        "sensitive",
        "Anthropic API key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{30,}\b"),
        "Revoke the Anthropic key and store it in a secrets manager.",
    ),
    (
        "high",
        "sensitive",
        "Google/Gemini API key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "Restrict or revoke the Google API key and load it from environment variables.",
    ),
    (
        "high",
        "sensitive",
        "Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"),
        "Revoke the Slack token and load it securely from environment variables.",
    ),
    (
        "high",
        "sensitive",
        "Slack webhook URL",
        re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{44,}"),
        "Revoke the Slack webhook URL and treat it as a secret.",
    ),
    (
        "high",
        "sensitive",
        "Stripe API key",
        re.compile(r"\b[rs]k_(?:live|test)_[0-9a-zA-Z]{24,}\b"),
        "Revoke the Stripe key in the dashboard and store it in a secrets manager.",
    ),
    (
        "high",
        "sensitive",
        "Twilio API key or SID",
        re.compile(r"\b(?:AC|SK)[a-f0-9]{32}\b"),
        "Revoke the Twilio credential and load it from environment variables.",
    ),
    (
        "high",
        "sensitive",
        "SendGrid API key",
        re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
        "Revoke the SendGrid key and replace it with an environment variable.",
    ),
    (
        "high",
        "sensitive",
        "Mailgun API key",
        re.compile(r"\bkey-[0-9a-zA-Z]{32}\b"),
        "Revoke the Mailgun key and load it securely.",
    ),
    (
        "high",
        "sensitive",
        "HuggingFace token",
        re.compile(r"\bhf_[A-Za-z0-9]{34,}\b"),
        "Revoke the HuggingFace token and store it outside source control.",
    ),
    (
        "high",
        "sensitive",
        "Azure storage connection string",
        re.compile(r"(?i)AccountKey=[A-Za-z0-9+/=]{60,}"),
        "Rotate the Azure key and load the connection string from a secret manager.",
    ),
    (
        "critical",
        "sensitive",
        "GCP service account private key",
        re.compile(r'"private_key"\s*:\s*"-----BEGIN RSA PRIVATE KEY-----'),
        "Remove the GCP service account JSON and use workload identity federation instead.",
    ),
    (
        "high",
        "sensitive",
        "JWT signing secret",
        re.compile(r"(?i)\b(jwt[_-]?(?:secret|key)|signing[_-]?key)\b\s*[:=]\s*['\"][^'\"\n]{12,}['\"]"),
        "Move JWT signing keys into a secret manager, rotate the value, and verify token invalidation behavior.",
    ),
    (
        "high",
        "sensitive",
        "Database connection string with credentials",
        re.compile(r"(?i)(mysql|postgres|postgresql|mongodb|redis|mssql|oracle|sqlite)\+?://[^:\s]+:[^@\s]{3,}@"),
        "Remove embedded credentials from connection strings and use a secrets manager.",
    ),
    (
        "high",
        "sensitive",
        "Hardcoded password assignment",
        re.compile(r"(?i)\b(password|passwd|pwd)\s*[:=]\s*['\"][^'\"\n]{6,}['\"]"),
        "Move passwords into environment variables or a vault. Never hardcode credentials.",
    ),
    (
        "high",
        "sensitive",
        "Private key material in variable",
        re.compile(r"(?i)(private[_-]?key|rsa[_-]?key|ssh[_-]?key)\s*[:=]\s*['\"][^'\"\n]{40,}['\"]"),
        "Remove private keys from code and load them from a secure key store.",
    ),
    (
        "high",
        "privacy",
        "Bearer token logged or printed",
        re.compile(r"(?i)\b(?:print|console\.log|logger\.(?:info|debug|warning|error)|log\.)\s*\([^)]*\b(?:authorization|bearer|api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|auth[_-]?token|jwt|cookie|password|secret)\b[^)]*\)"),
        "Do not log authorization headers, cookies, bearer tokens, or session material.",
    ),
    (
        "medium",
        "privacy",
        "Email address",
        re.compile(r"(?<![\w./\\-])[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![\w.-])"),
        "Check whether personal data belongs in this repository and redact it if unnecessary.",
    ),
    (
        "medium",
        "privacy",
        "US Social Security number pattern",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "Remove or tokenize regulated personal data before committing files.",
    ),
    (
        "medium",
        "privacy",
        "Payment card-like number",
        re.compile(r"(?<![A-Fa-f0-9])(?:\d[ -]?){12}\d(?:[ -]?\d){0,6}(?![A-Fa-f0-9])"),
        "Verify whether this is payment data and remove it unless storage is explicitly approved.",
    ),
    (
        "high",
        "security",
        "Command execution",
        re.compile(r"\b(?:os\.(?:system|popen)|subprocess\.(?:getoutput|getstatusoutput)|child_process\.exec)\s*\("),
        "Validate inputs, avoid shell execution, and use argument arrays with restricted commands.",
    ),
    (
        "high",
        "security",
        "Dynamic code execution",
        re.compile(r"(?<!\.)\b(?:eval|exec)\s*\("),
        "Replace dynamic execution with a parser or fixed command map.",
    ),
    (
        "high",
        "security",
        "Possible SQL Injection",
        re.compile(r"(?i)\b(?:SELECT|UPDATE|DELETE|INSERT INTO)\s+.*(?:%s|\{\}|%d|\+)\b"),
        "Use parameterized queries instead of string formatting or concatenation.",
    ),
    (
        "high",
        "security",
        "TLS verification disabled",
        re.compile(r"verify\s*=\s*False"),
        "Enable certificate verification and configure trusted certificates instead.",
    ),
    (
        "medium",
        "security",
        "Unsafe deserialization",
        re.compile(r"\b(?:pickle\.loads?|yaml\.load)\s*\("),
        "Use safe loaders or signed trusted data only.",
    ),
    (
        "medium",
        "security",
        "Weak cryptographic hash",
        re.compile(r"(?i)\bMessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]\s*\)"),
        "Use SHA-256 or stronger algorithms for integrity, and a password-hashing KDF for passwords.",
    ),
    (
        "high",
        "security",
        "Unsafe archive extraction",
        re.compile(r"\.(?:extractall|extract)\s*\("),
        "Validate archive member paths before extraction to prevent Zip Slip/path traversal.",
    ),
    (
        "high",
        "zero-day-risk",
        "Potential NoSQL injection primitive",
        re.compile(r"(?i)\b(?:findOne|find|updateOne|deleteOne|aggregate)\s*\([^)]*(?:req\.|request\.|params|query|body)"),
        "Validate and schema-filter user input before passing it into NoSQL query objects.",
    ),
    (
        "high",
        "zero-day-risk",
        "Potential prototype pollution primitive",
        re.compile(r"(?i)\b(?:merge|extend|defaultsDeep|set)\s*\([^)]*(?:req\.body|request\.body|payload|params)"),
        "Reject __proto__, constructor, and prototype keys before deep merge or object assignment.",
    ),
    (
        "medium",
        "security",
        "HTML injection sink",
        re.compile(r"(?:\.\s*(?:innerHTML|outerHTML)\s*=|\bdocument\.write\s*\(|\bdangerouslySetInnerHTML\s*[:=])"),
        "Sanitize untrusted content or use safe DOM/text rendering APIs.",
    ),
    (
        "medium",
        "bug",
        "Debug mode enabled",
        re.compile(r"\bDEBUG\s*=\s*True\b|\"debug\"\s*:\s*true"),
        "Disable debug mode outside local development.",
    ),
    (
        "medium",
        "security",
        "Wildcard network bind",
        re.compile(r"0\.0\.0\.0"),
        "Confirm the service should be reachable on every interface and add access controls.",
    ),
    (
        "low",
        "security",
        "Long base64-like blob",
        re.compile(r"\b[A-Za-z0-9+/]{120,}={0,2}\b"),
        "Review encoded blobs for secrets, payloads, or committed generated artifacts.",
    ),
]


ADVANCED_STATIC_RULES = [
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential zero-day-class SSRF primitive",
        re.compile(r"\b(?:fetch|axios\.(?:get|post|put|request)|request|got)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|ctx\.request)", re.I),
        "Do not fetch user-controlled URLs directly. Validate scheme/host, deny private networks, and use an allowlist.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential zero-day-class SQL injection primitive",
        re.compile(r"(?is)\b(?:query|execute)\s*\(\s*(?:`[^`]*(?:SELECT|UPDATE|DELETE|INSERT|WITH)[^`]*\$\{\s*(?:req|request|ctx)\.|['\"][^'\"]*(?:SELECT|UPDATE|DELETE|INSERT|WITH)[^'\"]*['\"]\s*\+\s*(?:req|request|ctx)\.)"),
        "Use parameterized queries and keep request data out of query strings.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential path traversal primitive",
        re.compile(r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream)|res\.sendFile)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params))", re.I),
        "Normalize paths, reject traversal, and restrict file access to an allowlisted base directory.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential command injection primitive",
        re.compile(r"\b(?:child_process\.)?(?:exec|execSync)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|process\.argv)", re.I),
        "Avoid shell execution with user-controlled data. Use fixed commands with argument arrays.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential JS/TS code injection primitive",
        re.compile(r"\b(?:eval|Function)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|ctx\.request|process\.argv)", re.I),
        "Do not evaluate user-controlled JavaScript. Replace dynamic code execution with a fixed dispatch table.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential JS/TS unsafe deserialization primitive",
        re.compile(r"\b(?:unserialize|deserialize|yaml\.load|BSON\.deserialize)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:query|body|params)|ctx\.request)", re.I),
        "Do not deserialize user-controlled payloads without schema validation, type allowlists, and size limits.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential prototype pollution primitive",
        re.compile(r"\b(?:Object\.assign|merge|defaultsDeep|set)\s*\([^;\n]*(?:req\.body|req\.query|request\.body|request\.query)", re.I),
        "Do not merge untrusted objects into application state. Reject __proto__, constructor, and prototype keys.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential NoSQL injection primitive",
        re.compile(r"\b(?:findOne|find|updateOne|updateMany|deleteOne|deleteMany)\s*\(\s*(?:req\.body|req\.query|request\.body|request\.query)", re.I),
        "Validate request objects and build explicit Mongo filters instead of passing raw user objects.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "security",
        "Open CORS with credentials",
        re.compile(r"cors\s*\(\s*\{[^}]*origin\s*:\s*['\"]\*['\"][^}]*credentials\s*:\s*true", re.I | re.S),
        "Never combine wildcard origins with credentials. Use an explicit trusted-origin allowlist.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential open redirect primitive",
        re.compile(r"\b(?:res\.redirect|redirect)\s*\([^;\n]*(?:req\.(?:query|body|params)|request\.(?:args|GET|POST|query))", re.I),
        "Validate redirect destinations against relative paths or a trusted host allowlist.",
        (".py", ".js", ".jsx", ".ts", ".tsx", ".php", ".java"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential Python dynamic code execution primitive",
        re.compile(r"\b(?:eval|exec|compile)\s*\([^;\n]*(?:request\.(?:args|form|json|GET|POST)|input\s*\(|sys\.argv)", re.I),
        "Do not execute user-controlled Python code. Use fixed operations or a constrained parser.",
        (".py",),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential Python SSRF primitive",
        re.compile(r"\b(?:requests\.(?:get|post|put|patch|delete|request)|urllib\.request\.urlopen|httpx\.(?:get|post|request))\s*\([^;\n]*(?:request\.(?:args|form|json|GET|POST)|input\s*\()", re.I),
        "Validate user-controlled URLs, block private IP ranges, and use an allowlist.",
        (".py",),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential Python server-side template injection primitive",
        re.compile(r"\brender_template_string\s*\([^;\n]*(?:request\.|input\s*\()", re.I),
        "Do not render user-controlled strings as templates. Use fixed template files and escaped variables.",
        (".py",),
    ),
    StaticRule(
        "high",
        "security",
        "JWT signature verification disabled",
        re.compile(r"verify_signature\s*['\"]?\s*[:=]\s*False|options\s*=\s*\{[^}]*verify_signature[^}]*False", re.I | re.S),
        "Always verify token signatures and restrict accepted algorithms.",
        (".py",),
    ),
    StaticRule(
        "high",
        "security",
        "Jinja autoescape disabled",
        re.compile(r"\bEnvironment\s*\([^)]*autoescape\s*=\s*False", re.I | re.S),
        "Keep autoescape enabled for HTML templates and only mark trusted content safe.",
        (".py",),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential Java SQL injection primitive",
        re.compile(r"\bexecute(?:Query|Update)?\s*\([^;\n]*\+[^;\n]*(?:getParameter|getHeader|getQueryString)", re.I),
        "Use PreparedStatement parameters instead of concatenating request data into SQL.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential Java SSRF primitive",
        re.compile(r"\bnew\s+URL\s*\([^;\n]*(?:getParameter|getHeader|getQueryString)", re.I),
        "Validate URL scheme/host and block private network targets before opening connections.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential Java path traversal primitive",
        re.compile(r"\b(?:Files\.(?:readAllBytes|write|newInputStream)|Paths\.get|new\s+File)\s*\([^;\n]*(?:getParameter|getHeader|getQueryString)", re.I),
        "Normalize and constrain file paths to a safe application-owned directory.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "high",
        "security",
        "Java deserialization entrypoint",
        re.compile(r"\bObjectInputStream\b[\s\S]{0,240}\breadObject\s*\(", re.I),
        "Avoid native deserialization for untrusted data or enforce strict type allowlists and signatures.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "medium",
        "security",
        "XML parser may allow XXE",
        re.compile(r"\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(", re.I),
        "Disable DTDs and external entities or use hardened XML parsing defaults.",
        (".java", ".kt", ".xml"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential Java expression injection primitive",
        re.compile(r"\bparseExpression\s*\([^;\n]*(?:getParameter|getHeader|getQueryString)", re.I),
        "Do not parse user-controlled expression language input.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Potential Java reflection injection primitive",
        re.compile(r"\b(?:Class\.forName|loadClass|getMethod|getDeclaredMethod)\s*\([^;\n]*(?:getParameter|getHeader|getQueryString)", re.I),
        "Do not resolve classes or methods from request-controlled values. Use explicit allowlists.",
        (".java", ".jsp", ".jspx"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential PHP SQL injection primitive",
        re.compile(r"\b(?:query|exec)\s*\(\s*['\"][^'\"]*(?:SELECT|UPDATE|DELETE|INSERT)[^'\"]*['\"]\s*\.\s*\$_(?:GET|POST|REQUEST)", re.I),
        "Use prepared statements and bound parameters.",
        (".php", ".phtml"),
    ),
    StaticRule(
        "critical",
        "zero-day-risk",
        "Potential PHP file inclusion primitive",
        re.compile(r"\b(?:include|require|include_once|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST)", re.I),
        "Never include user-controlled paths. Use fixed routing maps.",
        (".php", ".phtml"),
    ),
    StaticRule(
        "critical",
        "security",
        "Cloud metadata endpoint access",
        re.compile(r"\b169\.254\.169\.254\b|\bmetadata\.google\.internal\b", re.I),
        "Review metadata endpoint access for SSRF exposure and require IMDSv2 or equivalent protections.",
    ),
    StaticRule(
        "high",
        "security",
        "Privileged container setting",
        re.compile(r"\b(?:privileged|allowPrivilegeEscalation|hostNetwork|hostPID|hostIPC)\s*[:=]\s*true\b", re.I),
        "Disable privileged container settings unless explicitly required and isolated.",
        (".yaml", ".yml", ".json", ".tf"),
    ),
    StaticRule(
        "high",
        "security",
        "Public infrastructure exposure",
        re.compile(r"\b(?:cidr_blocks|source_ranges|allowed_ips)\s*=\s*\[[^\]]*['\"]0\.0\.0\.0/0['\"]", re.I | re.S),
        "Restrict public ingress to trusted networks and required ports only.",
        (".tf", ".hcl"),
    ),
    StaticRule(
        "medium",
        "supply-chain",
        "Shell download pipeline",
        re.compile(r"\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sh|bash|powershell|pwsh)\b", re.I),
        "Avoid piping downloaded content directly into a shell. Pin and verify artifacts first.",
        (".sh", ".ps1", ".bat", ".cmd", ".dockerfile", ".md", ".txt"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Encoded PowerShell execution",
        re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b[^;\n]{0,240}\s-(?:enc|encodedcommand)\b", re.I),
        "Block encoded PowerShell launch paths unless explicitly approved and signed.",
        (".bat", ".cmd", ".ps1", ".vbs", ".wsf"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Certutil download execution primitive",
        re.compile(r"\bcertutil(?:\.exe)?\b[^;\n]{0,240}(?:-urlcache|-split|-f)[^;\n]{0,240}https?://", re.I),
        "Avoid certutil download flows. Use signed, pinned update mechanisms.",
        (".bat", ".cmd", ".ps1", ".vbs", ".wsf"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "Bitsadmin download primitive",
        re.compile(r"\bbitsadmin(?:\.exe)?\b[^;\n]{0,240}/transfer[^;\n]{0,240}https?://", re.I),
        "Avoid bitsadmin download flows and verify downloaded artifacts before use.",
        (".bat", ".cmd", ".ps1"),
    ),
    StaticRule(
        "high",
        "zero-day-risk",
        "MSHTA remote execution primitive",
        re.compile(r"\bmshta(?:\.exe)?\b[^;\n]{0,240}https?://", re.I),
        "Block remote HTA execution and replace with signed deployment tooling.",
        (".bat", ".cmd", ".ps1", ".vbs", ".wsf"),
    ),
    StaticRule(
        "high",
        "security",
        "Windows autorun persistence",
        re.compile(r"\breg(?:\.exe)?\s+add\s+['\"]?HK(?:CU|LM)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", re.I),
        "Review autorun persistence. Require explicit user approval and signed binaries.",
        (".bat", ".cmd", ".ps1", ".reg"),
    ),
    StaticRule(
        "high",
        "security",
        "Scheduled task persistence",
        re.compile(r"\bschtasks(?:\.exe)?\b[^;\n]{0,240}/create\b", re.I),
        "Review scheduled task creation and restrict to signed, expected maintenance tasks.",
        (".bat", ".cmd", ".ps1", ".vbs", ".wsf"),
    ),
    StaticRule(
        "high",
        "security",
        "Defense evasion log clearing",
        re.compile(r"\b(?:wevtutil\s+cl|Clear-EventLog|Remove-EventLog)\b", re.I),
        "Remove log clearing from scripts unless it is a documented administrative workflow.",
        (".bat", ".cmd", ".ps1"),
    ),
    StaticRule(
        "high",
        "security",
        "Shadow copy deletion",
        re.compile(r"\b(?:vssadmin\s+delete\s+shadows|wmic\s+shadowcopy\s+delete|bcdedit\s+/set\s+\{?default\}?\s+recoveryenabled\s+no)\b", re.I),
        "Treat backup deletion as destructive behavior and require explicit authorization.",
        (".bat", ".cmd", ".ps1"),
    ),
    StaticRule(
        "medium",
        "privacy",
        "Python sensitive data logged",
        re.compile(r"\b(?:print|logging\.(?:debug|info|warning|error|exception)|logger\.(?:debug|info|warning|error|exception))\s*\([^;\n]*(?:password|secret|authorization|cookie|ssn|email|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|session[_-]?token|jwt)", re.I),
        "Remove sensitive logging or redact privacy/security fields before writing logs.",
        (".py",),
    ),
    StaticRule(
        "medium",
        "bug",
        "Python exception swallowed",
        re.compile(r"(?m)^\s*except(?:\s+Exception|\s*)?\s*:\s*\n\s*pass\b"),
        "Log or handle the exception explicitly so real failures are not hidden.",
        (".py",),
    ),
    StaticRule(
        "high",
        "security",
        "JavaScript JWT decoded without verification",
        re.compile(r"\bjwt\.decode\s*\(", re.I),
        "Use jwt.verify with strict algorithm and issuer/audience validation.",
        (".js", ".jsx", ".ts", ".tsx"),
    ),
    StaticRule(
        "medium",
        "privacy",
        "Cookie missing secure flags",
        re.compile(r"\b(?:res\.cookie|setCookie|cookies\.set|response\.setHeader\s*\(\s*['\"]Set-Cookie['\"])[^;\n]*(?:secure\s*:\s*false|httpOnly\s*:\s*false|SameSite=None)", re.I),
        "Set Secure, HttpOnly, and SameSite flags appropriately for sensitive cookies.",
        (".js", ".jsx", ".ts", ".tsx", ".py", ".java"),
    ),
    StaticRule(
        "medium",
        "bug",
        "Java exception swallowed",
        re.compile(r"\bcatch\s*\([^)]*\)\s*\{\s*(?://[^\n]*)?\s*\}", re.I),
        "Handle or log the exception explicitly so real failures are not hidden.",
        (".java", ".jsp", ".jspx"),
    ),
]


def iter_files(root: str | Path, max_size: int = 2_000_000) -> Iterable[Path]:
    """Walk *root* skipping SKIP_DIRS at the scandir level (no descent into them).

    Files are yielded without size-checking here; callers use should_scan_file().
    Using os.scandir + an explicit stack avoids the overhead of os.walk building
    full DirEntry lists before we can prune.
    """
    base = Path(root).expanduser().resolve()
    if base.is_file():
        yield base
        return

    skip_lower = {d.lower() for d in SKIP_DIRS}

    stack = [base]
    while stack:
        current = stack.pop()
        try:
            entries = list(os.scandir(current))
        except OSError:
            continue
        for entry in entries:
            name_lower = entry.name.lower()
            if name_lower in skip_lower:
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                yield Path(entry.path)


def should_scan_file(path: Path, max_size: int) -> bool:
    name = path.name.lower()
    if name.endswith((".min.js", ".bundle.js", ".chunk.js", ".map")):
        return False
    if path.name.startswith(".") and path.suffix == "":
        return True
    if path.suffix.lower() not in TEXT_EXTENSIONS:
        return False
    try:
        return path.stat().st_size <= max_size
    except OSError:
        return False


def read_text(path: Path) -> str | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    for encoding in ("utf-8", "utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# PERF: line_for_index – build a line-start index once per file so all
# per-match line lookups are O(log n) via bisect instead of O(n) each.
# ---------------------------------------------------------------------------
def _build_line_index(text: str) -> list[int]:
    """Return a sorted list of character offsets where each line starts."""
    import bisect as _bisect  # noqa: F401 – used by callers via module ref
    starts = [0]
    idx = text.find("\n")
    while idx != -1:
        starts.append(idx + 1)
        idx = text.find("\n", idx + 1)
    return starts


def line_for_index(text: str, index: int, _line_starts: list[int] | None = None) -> int:
    """Return the 1-based line number for *index* inside *text*.

    If *_line_starts* is provided (pre-built via _build_line_index) the lookup
    is O(log n); otherwise falls back to O(n) count for backwards compat.
    """
    if _line_starts is not None:
        import bisect
        return bisect.bisect_right(_line_starts, index)
    return text.count("\n", 0, index) + 1


def line_text(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:240]
    return ""


# ---------------------------------------------------------------------------
# PERF: line_text_fast – avoid re-splitting the whole file for every match.
# Pre-split once per file and use the cached list.
# ---------------------------------------------------------------------------
def _split_lines(text: str) -> list[str]:
    return text.splitlines()


def line_text_fast(lines: list[str], line: int) -> str:
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:240]
    return ""


def calculate_shannon_entropy(data: str) -> float:
    """Return the Shannon entropy of *data* in bits per character (O(n))."""
    if not data:
        return 0.0
    length = len(data)
    entropy = 0.0
    for count in Counter(data).values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy


def is_luhn_valid(value: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", value)]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for index, digit in enumerate(digits):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


NON_EMAIL_TLDS = {
    "png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "bmp", "avif",
    "json", "js", "jsx", "ts", "tsx", "css", "map", "xml", "html",
    "md", "txt", "csv", "toml", "yaml", "yml", "lock", "log",
}


EMAIL_CONTEXT_WORDS = {
    "email", "e-mail", "mail", "mailto", "contact", "author", "owner",
    "support", "admin", "user", "username", "account", "reply-to", "from",
}


PAYMENT_CONTEXT_WORDS = {
    "card", "credit", "debit", "payment", "pan", "visa", "mastercard",
    "amex", "discover", "cc", "billing", "stripe", "checkout",
}

PHISHING_CONTEXT_WORDS = {
    "login", "log in", "signin", "sign in", "password", "passcode", "2fa",
    "mfa", "otp", "verify", "verification", "confirm", "account", "wallet",
    "seed phrase", "recovery phrase", "private key", "restore", "suspended",
    "locked", "limited", "expired", "security alert", "unusual activity",
    "invoice", "payment", "refund", "claim", "airdrop", "reward", "urgent",
    "immediately", "within 24 hours", "click here", "update billing",
}

PHISHING_BRANDS = {
    "apple", "google", "microsoft", "office365", "outlook", "paypal",
    "amazon", "meta", "facebook", "instagram", "discord", "steam",
    "coinbase", "binance", "metamask", "ledger", "chase", "bankofamerica",
    "wellsfargo", "dropbox", "docusign", "github",
}

OFFICIAL_BRAND_DOMAINS = {
    "apple": {"apple.com"},
    "google": {"google.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "office365.com"},
    "office365": {"office.com", "office365.com", "microsoft.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com"},
    "meta": {"meta.com", "facebook.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "discord": {"discord.com", "discordapp.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "metamask": {"metamask.io"},
    "ledger": {"ledger.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com"},
    "github": {"github.com"},
}

URL_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rebrand.ly",
    "ow.ly", "is.gd", "s.id", "shorturl.at", "tiny.cc", "buff.ly",
    "lnkd.in", "rb.gy", "soo.gd",
}

IP_LOGGER_DOMAINS = {
    "grabify.link", "iplogger.org", "iplogger.com", "iplogger.info",
    "iplogger.ru", "2no.co", "yip.su", "blasze.com", "whatstheirip.com",
}

SUSPICIOUS_LINK_TLDS = {
    "zip", "mov", "click", "top", "xyz", "icu", "quest", "country",
    "cam", "work", "rest", "monster", "support", "review",
}

URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>'\"`)\]}]+")
MARKDOWN_LINK_RE = re.compile(r"\[([^\]\n]{2,160})\]\((https?://[^)\s]+)\)", re.I)
HTML_LINK_RE = re.compile(r"<a\b[^>]*href\s*=\s*['\"](https?://[^'\">]+)['\"][^>]*>(.*?)</a>", re.I | re.S)
FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.I | re.S)
ACTION_RE = re.compile(r"\baction\s*=\s*['\"]([^'\">]+)['\"]", re.I)
PASSWORD_INPUT_RE = re.compile(r"<input\b[^>]*type\s*=\s*['\"]?password['\"]?", re.I)


def is_likely_email(value: str, evidence: str) -> bool:
    local, _, domain = value.partition("@")
    labels = domain.lower().split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    if tld in NON_EMAIL_TLDS:
        return False
    if any(not label or label.startswith("-") or label.endswith("-") for label in labels):
        return False
    if re.search(r"[/\\]", value):
        return False
    lower_evidence = evidence.lower()
    if re.search(r"[@][23]x\.(?:png|jpg|jpeg|webp|svg|ico)\b", lower_evidence):
        return False
    if re.search(r"(?:src|href|icon|image|asset|path|file|url)\s*[:=]", lower_evidence) and tld in NON_EMAIL_TLDS:
        return False
    if any(word in lower_evidence for word in EMAIL_CONTEXT_WORDS):
        return True
    if re.search(r"\b[A-Za-z][A-Za-z0-9._%+-]{1,63}@[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z][A-Za-z0-9-]*)+\b", value):
        return True
    return False


def is_likely_payment_card(value: str, evidence: str) -> bool:
    if not is_luhn_valid(value):
        return False
    digits = re.sub(r"\D", "", value)
    if not 13 <= len(digits) <= 19:
        return False
    issuer_like = (
        digits.startswith("4")
        or digits[:2] in {"34", "37", "51", "52", "53", "54", "55", "65"}
        or 2221 <= int(digits[:4]) <= 2720
        or 300 <= int(digits[:3]) <= 305
        or digits[:2] in {"36", "38", "39"}
        or digits[:4] == "6011"
    )
    has_separator = bool(re.search(r"[ -]", value.strip()))
    has_context = any(word in evidence.lower() for word in PAYMENT_CONTEXT_WORDS)
    return issuer_like and (has_separator or has_context)


def normalize_hostname(host: str) -> str:
    host = (host or "").strip().strip(".").lower()
    if host.startswith("www."):
        host = host[4:]
    return host


def registered_domain(host: str) -> str:
    host = normalize_hostname(host)
    labels = [label for label in host.split(".") if label]
    if len(labels) <= 2:
        return host
    if labels[-2] in {"co", "com", "org", "net", "ac", "gov"} and labels[-1] in {"uk", "au", "in", "jp", "br"}:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def hostname_from_url(url: str) -> str:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return ""
    return normalize_hostname(parsed.hostname or "")


def hostname_matches(host: str, domains: set[str]) -> bool:
    host = normalize_hostname(host)
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def is_public_ip_hostname(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved)


def context_has_phishing_language(text: str) -> bool:
    lower = text.lower()
    hits = sum(1 for word in PHISHING_CONTEXT_WORDS if word in lower)
    credential_hit = any(word in lower for word in ("password", "passcode", "otp", "seed phrase", "private key", "wallet", "login", "sign in", "verify"))
    pressure_hit = any(word in lower for word in ("urgent", "immediately", "within 24 hours", "suspended", "locked", "expired", "unusual activity", "security alert"))
    return hits >= 3 or (credential_hit and pressure_hit)


def context_window(text: str, start: int, end: int, radius: int = 300) -> str:
    return text[max(0, start - radius):min(len(text), end + radius)]


def visible_text_domain(value: str) -> str:
    cleaned = re.sub(r"<[^>]+>", "", value or "")
    cleaned = html_unescape(cleaned).strip().lower()
    if not cleaned:
        return ""
    match = re.search(r"(?:https?://)?(?:www\.)?([a-z0-9][a-z0-9.-]+\.[a-z]{2,24})", cleaned, re.I)
    return registered_domain(match.group(1)) if match else ""


def html_unescape(value: str) -> str:
    return (
        value.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
    )


def brand_impersonation_signal(host: str, context: str) -> str:
    host = normalize_hostname(host)
    reg = registered_domain(host)
    lower_context = context.lower()
    for brand in PHISHING_BRANDS:
        official = OFFICIAL_BRAND_DOMAINS.get(brand, set())
        if reg in official or hostname_matches(host, official):
            continue
        labels = re.split(r"[\W_]+", host)
        brand_in_host = any(brand == label or (len(brand) >= 5 and brand in label) for label in labels)
        brand_in_context = brand in lower_context
        if brand_in_host and (brand_in_context or context_has_phishing_language(context)):
            return brand
    return ""


def url_path_has_auth_terms(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    value = f"{parsed.path} {parsed.query} {parsed.fragment}".lower()
    return any(word in value for word in ("login", "signin", "verify", "account", "wallet", "password", "reset", "auth", "secure", "billing", "invoice"))


def url_has_nested_redirect(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url)
        query = urllib.parse.parse_qs(parsed.query)
    except ValueError:
        return False
    redirect_keys = {"url", "u", "redirect", "redirect_uri", "return", "returnurl", "next", "continue", "target", "dest", "destination"}
    for key, values in query.items():
        if key.lower() in redirect_keys and any(str(value).lower().startswith(("http://", "https://")) for value in values):
            return True
    return False


def append_link_finding(findings: list[Finding], rel: str, line: int, severity: str, title: str, detail: str, suggestion: str, evidence: str) -> None:
    findings.append(
        Finding(
            severity=severity,
            category="phishing",
            file=rel,
            line=line,
            title=title,
            detail=detail,
            suggestion=suggestion,
            evidence=evidence[:240],
            engine="link_phishing",
        )
    )


def add_url_risk_findings(findings: list[Finding], rel: str, text: str, url: str, start: int, end: int, evidence: str, link_text: str = "", _line_starts: list[int] | None = None) -> None:
    host = hostname_from_url(url)
    if not host:
        return
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return
    line = line_for_index(text, start, _line_starts)
    reg = registered_domain(host)
    context = context_window(text, start, end)
    context_suspicious = context_has_phishing_language(context)
    auth_path = url_path_has_auth_terms(url)
    details: list[str] = []
    score = 0

    if parsed.username or parsed.password:
        append_link_finding(
            findings,
            rel,
            line,
            "high",
            "Credential-bearing URL",
            "The URL embeds credentials before the host, which can leak passwords or tokens and hide the real destination.",
            "Remove credentials from URLs and rotate the exposed value if real.",
            evidence,
        )
        score += 3
        details.append("credentials embedded in URL")

    if hostname_matches(host, IP_LOGGER_DOMAINS):
        append_link_finding(
            findings,
            rel,
            line,
            "high",
            "IP-grabber or tracking link",
            f"The URL points to {reg}, a domain commonly used to collect visitor IP/location metadata.",
            "Remove the link unless tracking is explicitly approved and disclosed. Use a trusted analytics endpoint if needed.",
            evidence,
        )
        score += 4
        details.append("known IP logger/tracker domain")

    if reg in URL_SHORTENER_DOMAINS and (context_suspicious or auth_path):
        score += 2
        details.append("URL shortener used near phishing-style text")

    if is_public_ip_hostname(host) and (context_suspicious or auth_path):
        score += 2
        details.append("public raw-IP URL used with authentication or urgency context")

    if "xn--" in host and (context_suspicious or auth_path):
        score += 2
        details.append("punycode hostname near authentication or urgency context")

    if url_has_nested_redirect(url):
        score += 2
        details.append("nested redirect parameter points to another URL")

    brand = brand_impersonation_signal(host, context)
    if brand:
        score += 3
        details.append(f"domain appears to impersonate {brand}")

    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    if tld in SUSPICIOUS_LINK_TLDS and (context_suspicious or auth_path):
        score += 1
        details.append(f"suspicious TLD .{tld} with phishing-style context")

    visible_domain = visible_text_domain(link_text)
    href_domain = registered_domain(host)
    if visible_domain and href_domain and visible_domain != href_domain:
        append_link_finding(
            findings,
            rel,
            line,
            "high",
            "Deceptive hyperlink destination",
            f"The visible link text names {visible_domain}, but the actual href goes to {href_domain}.",
            "Make visible link text match the destination or remove the deceptive link.",
            evidence,
        )
        score += 3
        details.append("visible link domain does not match href domain")

    if context_suspicious and auth_path:
        score += 2
        details.append("urgent or credential-themed context surrounds an auth-themed URL")

    if score >= 4 and details:
        severity = "high" if score >= 5 else "medium"
        append_link_finding(
            findings,
            rel,
            line,
            severity,
            "Phishing-like hyperlink",
            "Multiple link signals suggest phishing or credential-harvesting risk: " + "; ".join(details[:6]) + ".",
            "Verify ownership of the destination, remove deceptive or unnecessary links, and require a trusted allowlist for user-facing auth links.",
            evidence,
        )


def add_link_phishing_findings(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    _line_starts: list[int] | None = None,
    _split: list[str] | None = None,
) -> None:
    normalized_rel = rel.replace("\\", "/")
    if normalized_rel == "mistral_scanner/engine.py":
        return
    seen_urls: set[tuple[str, int]] = set()
    for match in URL_RE.finditer(text):
        url = match.group(0).rstrip(".,;:!?")
        line = line_for_index(text, match.start(), _line_starts)
        key = (url, line)
        if key in seen_urls:
            continue
        seen_urls.add(key)
        evidence = line_text_fast(_split, line) if _split else line_text(text, line)
        add_url_risk_findings(findings, rel, text, url, match.start(), match.end(), evidence, _line_starts=_line_starts)

    for match in MARKDOWN_LINK_RE.finditer(text):
        link_text, url = match.group(1), match.group(2).rstrip(".,;:!?")
        line = line_for_index(text, match.start(), _line_starts)
        evidence = line_text_fast(_split, line) if _split else line_text(text, line)
        add_url_risk_findings(findings, rel, text, url, match.start(), match.end(), evidence, link_text=link_text, _line_starts=_line_starts)

    for match in HTML_LINK_RE.finditer(text):
        url, link_text = match.group(1).rstrip(".,;:!?"), match.group(2)
        line = line_for_index(text, match.start(), _line_starts)
        evidence = line_text_fast(_split, line) if _split else line_text(text, line)
        add_url_risk_findings(findings, rel, text, url, match.start(), match.end(), evidence, link_text=link_text, _line_starts=_line_starts)

    for match in FORM_RE.finditer(text):
        form = match.group(0)
        if not PASSWORD_INPUT_RE.search(form):
            continue
        action = ACTION_RE.search(form)
        if not action:
            continue
        target = html_unescape(action.group(1)).strip()
        if not target.lower().startswith(("http://", "https://")):
            continue
        line = line_for_index(text, match.start(), _line_starts)
        evidence = line_text_fast(_split, line) if _split else line_text(text, line)
        severity = "high" if target.lower().startswith("http://") or context_has_phishing_language(form) else "medium"
        append_link_finding(
            findings,
            rel,
            line,
            severity,
            "Credential form posts to absolute URL",
            "A form containing a password field posts credentials to an absolute URL, which is a phishing or credential-exfiltration risk if the destination is not explicitly trusted.",
            "Post credentials only to a trusted same-origin endpoint over HTTPS and verify the destination against an allowlist.",
            evidence,
        )


def bytes_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    entropy = 0.0
    length = len(data)
    for count in counts:
        if count:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


def read_binary_prefix(path: Path, limit: int = 8_388_608) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def parse_pe_info(data: bytes) -> dict:
    info = {
        "is_pe": False,
        "has_certificate": False,
        "high_entropy_sections": [],
        "machine": "",
    }
    if len(data) < 0x40 or data[:2] != b"MZ":
        return info
    try:
        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b"PE\0\0":
            return info
        file_header = pe_offset + 4
        machine, number_of_sections, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, file_header)
        optional_header = file_header + 20
        if optional_header + optional_size > len(data):
            return info
        magic = struct.unpack_from("<H", data, optional_header)[0]
        data_dir_offset = optional_header + (112 if magic == 0x20B else 96)
        if data_dir_offset + 40 <= len(data):
            cert_offset, cert_size = struct.unpack_from("<II", data, data_dir_offset + 4 * 8)
            info["has_certificate"] = bool(cert_offset and cert_size)
        machine_names = {
            0x014C: "x86",
            0x8664: "x64",
            0x01C0: "ARM",
            0xAA64: "ARM64",
        }
        info["machine"] = machine_names.get(machine, hex(machine))
        section_table = optional_header + optional_size
        for index in range(number_of_sections):
            section_offset = section_table + index * 40
            if section_offset + 40 > len(data):
                break
            name = data[section_offset:section_offset + 8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            raw_size, raw_pointer = struct.unpack_from("<II", data, section_offset + 16)
            if raw_size > 2048 and raw_pointer + raw_size <= len(data):
                entropy = bytes_entropy(data[raw_pointer:raw_pointer + raw_size])
                if entropy >= 7.2:
                    info["high_entropy_sections"].append((name or f"section_{index}", entropy))
        info["is_pe"] = True
    except (OSError, struct.error, ValueError):
        pass
    return info


def authenticode_status(path: Path) -> tuple[str, str]:
    quoted = str(path).replace("'", "''")
    command = (
        "$s=Get-AuthenticodeSignature -LiteralPath '" + quoted + "';"
        "Write-Output ($s.Status.ToString() + '|' + $s.StatusMessage)"
    )
    for shell in ("powershell", "pwsh"):
        try:
            result = subprocess.run(
                [shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command],
                capture_output=True,
                text=True,
                timeout=4,
                **hidden_subprocess_kwargs(),
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if result.returncode == 0 and result.stdout.strip():
            status, _, message = result.stdout.strip().partition("|")
            return status.strip(), message.strip()
    return "", ""


def add_windows_binary_findings(path: Path, rel: str, suffix: str, findings: list[Finding]) -> None:
    data = read_binary_prefix(path)
    pe_info = parse_pe_info(data)
    status, status_message = authenticode_status(path)
    executable_label = "Windows executable binary" if suffix in {".exe", ".scr"} else "Windows loadable binary"
    findings.append(Finding("medium", "security", rel, 1, "Committed executable binary", f"{executable_label} committed to source control.", "Remove binaries from source control or publish signed release artifacts.", suffix, "binary"))
    unsigned = False
    if status == "Valid":
        pass
    elif status in {"NotSigned", "UnknownError"}:
        unsigned = True
    elif status:
        findings.append(Finding("high", "security", rel, 1, "Invalid executable signature", f"Authenticode status: {status}. {status_message}", "Rebuild and sign the artifact with a trusted certificate, or remove it from the scanned project.", status, "binary_signature"))
    elif pe_info["is_pe"] and not pe_info["has_certificate"]:
        unsigned = True
    if unsigned:
        findings.append(Finding("high", "security", rel, 1, "Unsigned Windows executable", "No valid Authenticode signature was found.", "Sign release binaries and reject unsigned executable artifacts from trusted workflows.", status or "no embedded certificate", "binary_signature"))
    if suffix in {".exe", ".dll", ".scr", ".sys", ".ocx"} and data and not pe_info["is_pe"]:
        findings.append(Finding("high", "security", rel, 1, "Executable extension is not a valid PE file", "The file extension indicates executable content but the PE header is invalid.", "Review whether this is masquerading content or a damaged artifact.", suffix, "binary"))
    high_entropy_sections = pe_info.get("high_entropy_sections") or []
    if high_entropy_sections:
        evidence = ", ".join(f"{name}:{entropy:.2f}" for name, entropy in high_entropy_sections[:5])
        findings.append(Finding("medium", "zero-day-risk", rel, 1, "Packed or obfuscated PE section", "One or more PE sections have very high entropy, often seen in packed or encrypted payloads.", "Unpack and review the binary, verify provenance, and require a trusted signature.", evidence, "binary_static"))
    lowered = data.lower()
    injection_hits = [token for token in (b"virtualalloc", b"writeprocessmemory", b"createremotethread", b"ntmapviewofsection", b"queueuserapc") if token in lowered]
    network_hits = [token for token in (b"urldownloadtofile", b"winhttp", b"wininet", b"http://", b"https://") if token in lowered]
    execution_hits = [token for token in (b"powershell", b"cmd.exe", b"wscript", b"rundll32", b"mshta") if token in lowered]
    if len(injection_hits) >= 2:
        evidence = ", ".join(token.decode("ascii", errors="ignore") for token in injection_hits[:5])
        findings.append(Finding("high", "zero-day-risk", rel, 1, "Potential PE process injection capability", "The binary contains multiple process-injection API indicators.", "Treat as high-risk until reverse engineered and provenance is verified.", evidence, "binary_static"))
    if network_hits and execution_hits:
        evidence = ", ".join(token.decode("ascii", errors="ignore") for token in (network_hits + execution_hits)[:6])
        findings.append(Finding("high", "zero-day-risk", rel, 1, "Downloader-like PE behavior", "The binary contains both network and execution indicators.", "Verify the binary, block unsigned downloaders, and inspect runtime behavior in a sandbox.", evidence, "binary_static"))


def apk_signature_schemes(path: Path, names: list[str]) -> set[str]:
    schemes: set[str] = set()
    upper_names = [name.upper() for name in names]
    if any(name.startswith("META-INF/") and name.endswith((".RSA", ".DSA", ".EC")) for name in upper_names):
        schemes.add("v1")
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            tail_size = min(size, 65557)
            handle.seek(size - tail_size)
            tail = handle.read(tail_size)
            eocd_index = tail.rfind(b"PK\x05\x06")
            if eocd_index < 0 or eocd_index + 22 > len(tail):
                return schemes
            central_offset = struct.unpack_from("<I", tail, eocd_index + 16)[0]
            if central_offset < 24:
                return schemes
            handle.seek(central_offset - 24)
            footer = handle.read(24)
            if len(footer) != 24 or footer[8:] != b"APK Sig Block 42":
                return schemes
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            block_start = central_offset - block_size - 8
            if block_start < 0:
                return schemes
            handle.seek(block_start)
            block = handle.read(block_size + 8)
        if len(block) < 32 or struct.unpack_from("<Q", block, 0)[0] != block_size:
            return schemes
        offset = 8
        end = len(block) - 24
        ids = {
            0x7109871A: "v2",
            0xF05368C0: "v3",
            0x1B93AD61: "v3.1",
        }
        while offset + 12 <= end:
            pair_size = struct.unpack_from("<Q", block, offset)[0]
            if pair_size < 4 or offset + 8 + pair_size > end:
                break
            pair_id = struct.unpack_from("<I", block, offset + 8)[0]
            if pair_id in ids:
                schemes.add(ids[pair_id])
            offset += 8 + pair_size
    except (OSError, struct.error, ValueError):
        pass
    return schemes


def decode_manifest_text(data: bytes) -> str:
    candidates = []
    for encoding in ("utf-8", "utf-16le", "utf-16be", "latin-1"):
        try:
            decoded = data.decode(encoding, errors="ignore")
        except LookupError:
            continue
        candidates.append(decoded)
        if "android.permission." in decoded or "manifest" in decoded:
            return decoded
    return max(candidates, key=len, default="")


DANGEROUS_ANDROID_PERMISSIONS = {
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
}


HIGH_RISK_ANDROID_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
}


def add_android_package_findings(path: Path, rel: str, suffix: str, findings: list[Finding]) -> None:
    findings.append(Finding("medium", "security", rel, 1, "Android application package", f"{suffix.upper()[1:]} package committed to source control.", "Review package provenance, signing, and permissions before distribution.", suffix, "apk_static"))
    try:
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            manifest_data = archive.read("AndroidManifest.xml") if "AndroidManifest.xml" in names else b""
    except (OSError, zipfile.BadZipFile, KeyError):
        findings.append(Finding("high", "security", rel, 1, "Invalid Android package archive", "The package could not be parsed as a valid ZIP archive.", "Reject malformed Android packages unless intentionally fuzzing.", suffix, "apk_static"))
        return
    schemes = apk_signature_schemes(path, names)
    if not schemes:
        findings.append(Finding("high", "security", rel, 1, "Unsigned APK", "No APK signing scheme was detected.", "Sign APKs with modern v2/v3 signing and reject unsigned packages.", "no APK signature", "apk_signature"))
    elif schemes == {"v1"}:
        findings.append(Finding("medium", "security", rel, 1, "APK uses v1-only signing", "Only legacy JAR signing was detected.", "Use APK Signature Scheme v2 or v3 in addition to v1 when compatibility requires it.", ",".join(sorted(schemes)), "apk_signature"))
    dex_files = [name for name in names if re.fullmatch(r"classes(?:\d*)\.dex", Path(name).name)]
    native_libs = [name for name in names if name.startswith("lib/") and name.endswith(".so")]
    if len(dex_files) > 1:
        findings.append(Finding("info", "security", rel, 1, "Multi-dex APK", f"{len(dex_files)} DEX files detected.", "Include every DEX file in review and decompilation workflows.", ", ".join(dex_files[:5]), "apk_static"))
    if native_libs:
        findings.append(Finding("medium", "zero-day-risk", rel, 1, "APK contains native libraries", f"{len(native_libs)} native libraries detected.", "Review native code for memory corruption, JNI exposure, and unsafe exported entrypoints.", ", ".join(native_libs[:5]), "apk_static"))
    manifest_text = decode_manifest_text(manifest_data)
    permissions = set(re.findall(r"android\.permission\.[A-Z0-9_]+", manifest_text))
    dangerous = sorted(permissions & DANGEROUS_ANDROID_PERMISSIONS)
    high_risk = sorted(permissions & HIGH_RISK_ANDROID_PERMISSIONS)
    if dangerous:
        findings.append(Finding("medium", "privacy", rel, 1, "APK requests dangerous permissions", f"{len(dangerous)} dangerous Android permissions detected.", "Verify the permissions are necessary and exposed data is protected.", ", ".join(dangerous[:8]), "apk_manifest"))
    if high_risk:
        findings.append(Finding("high", "zero-day-risk", rel, 1, "APK requests high-risk permissions", f"{len(high_risk)} high-risk Android permissions detected.", "Review install, overlay, package visibility, and accessibility capabilities before trusting the APK.", ", ".join(high_risk[:8]), "apk_manifest"))
    if re.search(r"android:debuggable\s*=\s*['\"]true['\"]", manifest_text, re.I):
        findings.append(Finding("high", "security", rel, 1, "Debuggable APK", "The manifest enables android:debuggable.", "Disable debuggable builds before release.", "android:debuggable=true", "apk_manifest"))
    if re.search(r"usesCleartextTraffic\s*=\s*['\"]true['\"]", manifest_text, re.I):
        findings.append(Finding("medium", "security", rel, 1, "APK permits cleartext traffic", "The manifest allows cleartext network traffic.", "Disable cleartext traffic or restrict it with a network security config.", "usesCleartextTraffic=true", "apk_manifest"))
    exported = re.findall(r"<(?:activity|service|receiver|provider)\b[^>]*android:exported\s*=\s*['\"]true['\"][^>]*>", manifest_text, flags=re.I)
    exported_without_permission = [tag for tag in exported if "android:permission" not in tag]
    if exported_without_permission:
        findings.append(Finding("high", "zero-day-risk", rel, 1, "Exported APK component without permission", f"{len(exported_without_permission)} exported components do not show a protecting permission.", "Restrict exported components or enforce signature-level permissions.", exported_without_permission[0][:240], "apk_manifest"))


def add_binary_findings(path: Path, rel: str, findings: list[Finding]) -> None:
    suffix = path.suffix.lower()
    if suffix in {".exe", ".dll", ".scr", ".sys", ".ocx", ".msi"}:
        add_windows_binary_findings(path, rel, suffix, findings)
        return
    if suffix in {".apk", ".aab"}:
        add_android_package_findings(path, rel, suffix, findings)
        return
    if suffix in {".jar", ".so", ".dylib", ".class", ".bin"}:
        findings.append(Finding("medium", "security", rel, 1, "Committed executable binary", "Binary executable committed to source control.", "Remove binaries and rely on signed build artifacts.", suffix, "binary"))
        return
    findings.append(Finding("info", "privacy", rel, 1, "Committed media/binary file", "Binary/media file detected.", "Ensure no sensitive info is present.", suffix, "binary"))


def add_pattern_findings(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    _line_starts: list[int] | None = None,
    _split: list[str] | None = None,
) -> None:
    normalized_rel = rel.replace("\\", "/")
    for severity, category, title, pattern, suggestion in PATTERNS:
        for match in pattern.finditer(text):
            line = line_for_index(text, match.start(), _line_starts)
            evidence = line_text_fast(_split, line) if _split else line_text(text, line)
            if normalized_rel == "mistral_scanner/engine.py" and title in {"HTML injection sink", "Dynamic code execution", "Command execution"}:
                continue
            if "re.compile(" in evidence or "ast_finding(" in evidence:
                continue
            if "write_text(" in evidence or "writeText(" in evidence:
                continue
            if title == "Email address" and not is_likely_email(match.group(0), evidence):
                continue
            if title == "Payment card-like number" and not is_likely_payment_card(match.group(0), evidence):
                continue

            if title == "Long base64-like blob":
                blob = match.group(0)
                entropy_score = calculate_shannon_entropy(blob)
                if entropy_score < 4.5:
                    continue
                title = "High Entropy Base64 Secret"
                severity = "high"
                suggestion = f"Entropy score: {entropy_score:.2f}. This is highly likely to be a hardcoded credential, JWT, or private key. Remove it immediately."

            findings.append(
                Finding(
                    severity=severity,
                    category=category,
                    file=rel,
                    line=line,
                    title=title,
                    detail=f"{title} matched scanner rule {pattern.pattern[:80]}",
                    suggestion=suggestion,
                    evidence=evidence,
                    engine="pattern",
                )
            )


def add_advanced_static_findings(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    _line_starts: list[int] | None = None,
    _split: list[str] | None = None,
) -> None:
    suffix = path.suffix.lower()
    normalized_rel = rel.replace("\\", "/")
    for rule in ADVANCED_STATIC_RULES:
        if rule.suffixes and suffix not in rule.suffixes:
            continue
        for match in rule.pattern.finditer(text):
            line = line_for_index(text, match.start(), _line_starts)
            evidence = line_text_fast(_split, line) if _split else line_text(text, line)
            if normalized_rel == "mistral_scanner/engine.py":
                continue
            if "StaticRule(" in evidence or "ADVANCED_STATIC_RULES" in evidence:
                continue
            if "re.compile(" in evidence or "write_text(" in evidence or "writeText(" in evidence:
                continue
            findings.append(
                Finding(
                    severity=rule.severity,
                    category=rule.category,
                    file=rel,
                    line=line,
                    title=rule.title,
                    detail=f"{rule.title} matched advanced static rule {rule.pattern.pattern[:80]}",
                    suggestion=rule.suggestion,
                    evidence=evidence,
                    engine="advanced_static",
                )
            )


def add_text_static_finding(findings: list[Finding], rel: str, line: int, severity: str, category: str, title: str, detail: str, suggestion: str, evidence: str, engine: str) -> None:
    findings.append(
        Finding(
            severity=severity,
            category=category,
            file=rel,
            line=line,
            title=title,
            detail=detail,
            suggestion=suggestion,
            evidence=evidence[:240],
            engine=engine,
        )
    )


# ---------------------------------------------------------------------------
# PERF: taint propagation – replace O(n²) re.search-per-name loops with a
# single compiled union pattern.  Building one pattern from all tainted names
# and running it once per assignment is O(n) in the number of assignments
# rather than O(names × assignments).
# ---------------------------------------------------------------------------
def _tainted_regex(tainted: set[str]) -> re.Pattern | None:
    if not tainted:
        return None
    escaped = [re.escape(name) for name in sorted(tainted, key=len, reverse=True)]
    return re.compile(r"\b(?:" + "|".join(escaped) + r")\b")


def collect_jsts_tainted_names(text: str) -> set[str]:
    tainted: set[str] = set()
    source_patterns = [
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:req|request)\.(?:query|body|params|headers|cookies)\b",
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*ctx\.request\.(?:query|body|params|headers)\b",
        r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*process\.argv\b",
    ]
    for pattern in source_patterns:
        tainted.update(match.group(1) for match in re.finditer(pattern, text, re.I))

    # Propagation: one compiled union regex per pass – O(assignments) not O(names×assignments)
    assign_re = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
    changed = True
    while changed and len(tainted) < 200:
        changed = False
        pat = _tainted_regex(tainted)
        if pat is None:
            break
        for match in assign_re.finditer(text):
            name, expr = match.group(1), match.group(2)
            if name not in tainted and pat.search(expr):
                tainted.add(name)
                changed = True
                # Rebuild regex lazily – done outside inner loop
    return tainted


def collect_java_tainted_names(text: str) -> set[str]:
    tainted: set[str] = set()
    for match in re.finditer(r"\b(?:String|var|Object|Path|File|URI|URL)\s+([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*(?:getParameter|getHeader|getQueryString|getInputStream|getReader)\s*\(", text):
        tainted.add(match.group(1))

    assign_re = re.compile(r"\b(?:String|var|Object|Path|File|URI|URL)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
    changed = True
    while changed and len(tainted) < 200:
        changed = False
        pat = _tainted_regex(tainted)
        if pat is None:
            break
        for match in assign_re.finditer(text):
            name, expr = match.group(1), match.group(2)
            if name not in tainted and pat.search(expr):
                tainted.add(name)
                changed = True
    return tainted


def has_tainted_name(expr: str, tainted: set[str]) -> bool:
    pat = _tainted_regex(tainted)
    return bool(pat and pat.search(expr))


def add_jsts_taint_findings(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    _line_starts: list[int] | None = None,
    _split: list[str] | None = None,
) -> None:
    if path.suffix.lower() not in {".js", ".jsx", ".ts", ".tsx"}:
        return
    tainted = collect_jsts_tainted_names(text)
    if not tainted:
        return
    taint_pat = _tainted_regex(tainted)
    sink_rules = [
        ("critical", "Potential JS/TS SQL injection primitive", r"\b(?:query|execute|raw|knex\.raw)\s*\(([^;\n]+)", "Use parameterized queries and avoid concatenating request data into SQL."),
        ("critical", "Potential JS/TS command injection primitive", r"\b(?:exec|execSync|child_process\.exec|child_process\.execSync)\s*\(([^;\n]+)", "Use fixed commands with argument arrays and avoid shell execution."),
        ("critical", "Potential JS/TS SSRF primitive", r"\b(?:fetch|axios\.(?:get|post|put|request)|got|request|http\.request|https\.request)\s*\(([^;\n]+)", "Validate scheme and host, deny private networks, and use outbound allowlists."),
        ("high", "Potential JS/TS path traversal primitive", r"\b(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream)|res\.sendFile|path\.join)\s*\(([^;\n]+)", "Normalize and constrain paths to an application-owned base directory."),
        ("high", "Potential JS/TS open redirect primitive", r"\b(?:res\.redirect|reply\.redirect|redirect)\s*\(([^;\n]+)", "Restrict redirects to relative paths or trusted hosts."),
        ("high", "Potential JS/TS reflected XSS primitive", r"\b(?:res\.send|res\.end|innerHTML\s*=|dangerouslySetInnerHTML)\s*\(?([^;\n]+)", "Encode untrusted HTML and use safe text rendering APIs."),
        ("high", "Potential JS/TS NoSQL injection primitive", r"\b(?:findOne|find|updateOne|updateMany|deleteOne|deleteMany)\s*\(([^;\n]+)", "Validate Mongo filters and construct explicit query objects."),
    ]
    for severity, title, pattern, suggestion in sink_rules:
        for match in re.finditer(pattern, text, re.I):
            expr = match.group(1)
            if not taint_pat or not taint_pat.search(expr):
                continue
            line = line_for_index(text, match.start(), _line_starts)
            evidence = line_text_fast(_split, line) if _split else line_text(text, line)
            add_text_static_finding(findings, rel, line, severity, "zero-day-risk", title, f"{title} reached with tainted request-derived data.", suggestion, evidence, "jsts_taint")
    for match in re.finditer(r"\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*(?:token|secret|password|jwt|session)[^'\"]*['\"][^;\n]*,\s*([^;\n]+)", text, re.I):
        line = line_for_index(text, match.start(), _line_starts)
        add_text_static_finding(findings, rel, line, "medium", "privacy", "Browser storage contains sensitive token", "Sensitive values stored in browser storage are exposed to XSS and extensions.", "Prefer HttpOnly Secure SameSite cookies or short-lived memory-only tokens.", line_text_fast(_split, line) if _split else line_text(text, line), "jsts_privacy")
    for match in re.finditer(r"\bconsole\.(?:log|debug|info|error)\s*\([^;\n]*(?:password|secret|authorization|cookie|ssn|email|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|session[_-]?token|jwt)", text, re.I):
        line = line_for_index(text, match.start(), _line_starts)
        add_text_static_finding(findings, rel, line, "medium", "privacy", "Sensitive data logged", "The code appears to log sensitive data.", "Remove sensitive logging and redact security/privacy values.", line_text_fast(_split, line) if _split else line_text(text, line), "jsts_privacy")
    for match in re.finditer(r"\bMath\.random\s*\(\s*\)[^;\n]*(?:token|secret|password|nonce|session|otp|csrf)", text, re.I):
        line = line_for_index(text, match.start(), _line_starts)
        add_text_static_finding(findings, rel, line, "high", "security", "Insecure randomness for security value", "Math.random is not cryptographically secure.", "Use crypto.getRandomValues or a server-side CSPRNG.", line_text_fast(_split, line) if _split else line_text(text, line), "jsts_security")


def add_java_taint_findings(
    path: Path,
    rel: str,
    text: str,
    findings: list[Finding],
    _line_starts: list[int] | None = None,
    _split: list[str] | None = None,
) -> None:
    if path.suffix.lower() not in {".java", ".jsp", ".jspx"}:
        return
    tainted = collect_java_tainted_names(text)
    if not tainted:
        return
    taint_pat = _tainted_regex(tainted)
    sink_rules = [
        ("critical", "Potential Java SQL injection primitive", r"\bexecute(?:Query|Update|LargeUpdate)?\s*\(([^;\n]+)", "Use PreparedStatement with bind parameters."),
        ("critical", "Potential Java command injection primitive", r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder)\s*\(([^;\n]+)", "Use fixed commands with validated argument lists."),
        ("critical", "Potential Java SSRF primitive", r"\b(?:new\s+URL|URI\.create|HttpClient\.newHttpClient\(\)\.send)\s*\(([^;\n]+)", "Validate URL scheme and host and deny private network targets."),
        ("high", "Potential Java path traversal primitive", r"\b(?:Files\.(?:readAllBytes|write|newInputStream|newOutputStream)|Paths\.get|new\s+File)\s*\(([^;\n]+)", "Normalize paths and constrain access to a trusted base directory."),
        ("high", "Potential Java open redirect primitive", r"\b(?:sendRedirect|redirect:)\s*\(?([^;\n]+)", "Restrict redirects to relative paths or trusted hosts."),
        ("high", "Potential Java expression injection primitive", r"\b(?:parseExpression|eval|compile)\s*\(([^;\n]+)", "Never parse or evaluate user-controlled expressions."),
    ]
    for severity, title, pattern, suggestion in sink_rules:
        for match in re.finditer(pattern, text, re.I):
            expr = match.group(1)
            if not taint_pat or not taint_pat.search(expr):
                continue
            line = line_for_index(text, match.start(), _line_starts)
            evidence = line_text_fast(_split, line) if _split else line_text(text, line)
            add_text_static_finding(findings, rel, line, severity, "zero-day-risk", title, f"{title} reached with tainted request-derived data.", suggestion, evidence, "java_taint")
    for match in re.finditer(r"\bSystem\.out\.print(?:ln)?\s*\([^;\n]*(?:password|secret|authorization|cookie|ssn|email|api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|session[_-]?token|jwt)", text, re.I):
        line = line_for_index(text, match.start(), _line_starts)
        add_text_static_finding(findings, rel, line, "medium", "privacy", "Sensitive data logged", "The code appears to log sensitive data.", "Remove sensitive logging and redact security/privacy values.", line_text_fast(_split, line) if _split else line_text(text, line), "java_privacy")
    for match in re.finditer(r"\bnew\s+Random\s*\(\s*\)[^;\n]*(?:token|secret|password|nonce|session|otp|csrf)", text, re.I):
        line = line_for_index(text, match.start(), _line_starts)
        add_text_static_finding(findings, rel, line, "high", "security", "Insecure randomness for security value", "java.util.Random is not cryptographically secure.", "Use SecureRandom for security-sensitive values.", line_text_fast(_split, line) if _split else line_text(text, line), "java_security")


UNTRUSTED_PYTHON_PATTERNS = (
    "request.args",
    "request.form",
    "request.json",
    "request.get_json",
    "request.GET",
    "request.POST",
    "request.headers",
    "request.cookies",
    "sys.argv",
    "input(",
)


def node_source(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except Exception:
        return ""


def expr_has_untrusted(node: ast.AST | None, tainted_names: set[str] | None = None) -> bool:
    if node is None:
        return False
    tainted_names = tainted_names or set()
    source = node_source(node)
    if any(token in source for token in UNTRUSTED_PYTHON_PATTERNS):
        return True
    if isinstance(node, ast.Name) and node.id in tainted_names:
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
        return True
    for child in ast.walk(node):
        if isinstance(child, ast.Name) and child.id in tainted_names:
            return True
    return False


def assignment_targets(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, (ast.Tuple, ast.List)):
        names: list[str] = []
        for item in node.elts:
            names.extend(assignment_targets(item))
        return names
    return []


def collect_tainted_names(tree: ast.AST) -> set[str]:
    tainted: set[str] = set()
    changed = True
    passes = 0
    while changed and passes < 4:
        changed = False
        passes += 1
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and expr_has_untrusted(node.value, tainted):
                for target in node.targets:
                    for name in assignment_targets(target):
                        if name not in tainted:
                            tainted.add(name)
                            changed = True
            elif isinstance(node, ast.AnnAssign) and expr_has_untrusted(node.value, tainted):
                for name in assignment_targets(node.target):
                    if name not in tainted:
                        tainted.add(name)
                        changed = True
            elif isinstance(node, ast.AugAssign) and expr_has_untrusted(node.value, tainted):
                for name in assignment_targets(node.target):
                    if name not in tainted:
                        tainted.add(name)
                        changed = True
    return tainted


def first_arg(node: ast.Call) -> ast.AST | None:
    if node.args:
        return node.args[0]
    for keyword in node.keywords:
        if keyword.arg in {"url", "file", "path", "filename", "location", "command", "cmd", "sql", "query"}:
            return keyword.value
    return None


def keyword_arg(node: ast.Call, name: str) -> ast.AST | None:
    for keyword in node.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def node_snippet(text: str, node: ast.AST) -> str:
    segment = ast.get_source_segment(text, node)
    if segment:
        return " ".join(segment.strip().split())[:240]
    return ""


def is_string_built_from_input(node: ast.AST | None, tainted_names: set[str]) -> bool:
    if node is None:
        return False
    if isinstance(node, (ast.JoinedStr, ast.BinOp)):
        return expr_has_untrusted(node, tainted_names)
    return expr_has_untrusted(node, tainted_names)


def add_python_findings(path: Path, rel: str, text: str, findings: list[Finding]) -> None:
    try:
        tree = ast.parse(text, filename=str(path))
    except SyntaxError as exc:
        findings.append(
            Finding(
                severity="high",
                category="bug",
                file=rel,
                line=exc.lineno or 1,
                title="Python syntax error",
                detail=exc.msg,
                suggestion="Fix the syntax error before running or shipping this code.",
                evidence=(exc.text or "").strip(),
                engine="syntax",
            )
        )
        return

    tainted_names = collect_tainted_names(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            full_name = node_source(node.func)

            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec", "compile"}:
                findings.append(ast_finding(rel, node, "high", "security", "Dynamic Python execution", "Replace dynamic execution with explicit parsing or a fixed dispatch table."))
            if full_name in {"pickle.load", "pickle.loads"}:
                findings.append(ast_finding(rel, node, "medium", "security", "Pickle deserialization", "Only deserialize trusted signed data or replace pickle with a safe format."))
            if full_name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"} and has_keyword_bool(node, "shell", True):
                findings.append(ast_finding(rel, node, "high", "security", "Subprocess shell enabled", "Pass arguments as a list and keep shell=False."))
            if full_name in {"yaml.load", "yaml.unsafe_load"} and not has_safe_loader(node):
                findings.append(ast_finding(rel, node, "medium", "security", "Unsafe YAML load", "Use yaml.safe_load or pass SafeLoader explicitly."))
            if full_name in {"hashlib.md5", "hashlib.sha1"}:
                findings.append(ast_finding(rel, node, "medium", "security", "Weak cryptographic hash", "Use a modern hashing algorithm like SHA-256."))
            if full_name == "xml.etree.ElementTree.parse":
                findings.append(ast_finding(rel, node, "high", "security", "Unsafe XML parsing (XXE)", "Use defusedxml to prevent XML External Entity (XXE) attacks."))

            if full_name.startswith("requests.") or (isinstance(node.func, ast.Name) and node.func.id in {"get", "post", "put", "patch", "delete", "request"} and "requests" in text):
                if has_keyword_bool(node, "verify", False):
                    findings.append(ast_finding(rel, node, "high", "security", "TLS verification disabled", "Remove verify=False and configure trusted certificates."))

            first = first_arg(node)
            if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec", "compile"} and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python dynamic code execution primitive", "Do not execute user-controlled Python code. Use a constrained parser or fixed operation map.", node_snippet(text, node)))
            if full_name in {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"} and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python command injection primitive", "Avoid shell execution with user-controlled input. Use a fixed command and argument arrays.", node_snippet(text, node)))
            if full_name in {"subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"} and has_keyword_bool(node, "shell", True):
                if any(expr_has_untrusted(arg, tainted_names) for arg in node.args) or expr_has_untrusted(keyword_arg(node, "args"), tainted_names):
                    findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python command injection primitive", "Keep shell=False and never concatenate request data into shell commands.", node_snippet(text, node)))
            if (
                full_name.startswith(("requests.", "httpx."))
                or full_name in {"urllib.request.urlopen", "urlopen"}
            ) and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python SSRF primitive", "Validate scheme and host, block private IP ranges, and use an allowlist before outbound requests.", node_snippet(text, node)))
            if full_name.endswith((".execute", ".executemany")) or full_name in {"execute", "executemany"}:
                if is_string_built_from_input(first, tainted_names):
                    findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python SQL injection primitive", "Use parameterized SQL and keep request data out of query strings.", node_snippet(text, node)))
            if full_name in {"open", "Path", "send_file", "FileResponse"} and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "high", "zero-day-risk", "Potential Python path traversal primitive", "Normalize and constrain file paths to a trusted base directory.", node_snippet(text, node)))
            if full_name.endswith(".open") and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "high", "zero-day-risk", "Potential Python path traversal primitive", "Normalize and constrain file paths to a trusted base directory.", node_snippet(text, node)))
            if full_name == "render_template_string" and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "critical", "zero-day-risk", "Potential Python server-side template injection primitive", "Use fixed template files and escaped variables instead of rendering user-controlled templates.", node_snippet(text, node)))
            if full_name == "redirect" and expr_has_untrusted(first, tainted_names):
                findings.append(ast_finding(rel, node, "high", "zero-day-risk", "Potential Python open redirect primitive", "Restrict redirects to relative paths or trusted hosts.", node_snippet(text, node)))
            if full_name.endswith(".update") and any(expr_has_untrusted(arg, tainted_names) for arg in node.args):
                findings.append(ast_finding(rel, node, "medium", "zero-day-risk", "Potential Python mass-assignment primitive", "Map allowed fields explicitly instead of updating objects from raw request data.", node_snippet(text, node)))
            if full_name == "setattr" and any(expr_has_untrusted(arg, tainted_names) for arg in node.args[1:]):
                findings.append(ast_finding(rel, node, "medium", "zero-day-risk", "Potential Python mass-assignment primitive", "Only set explicitly allowed attributes from user input.", node_snippet(text, node)))


def call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = call_name(node.value)
        return f"{parent}.{node.attr}" if parent else ""
    return ""


def has_keyword_bool(node: ast.Call, name: str, value: bool) -> bool:
    for keyword in node.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant) and keyword.value.value is value:
            return True
    return False


def has_safe_loader(node: ast.Call) -> bool:
    for keyword in node.keywords:
        if keyword.arg == "Loader" and "SafeLoader" in ast.unparse(keyword.value):
            return True
    return False


def ast_finding(rel: str, node: ast.AST, severity: str, category: str, title: str, suggestion: str, evidence: str = "") -> Finding:
    return Finding(
        severity=severity,
        category=category,
        file=rel,
        line=getattr(node, "lineno", 1),
        title=title,
        detail=title,
        suggestion=suggestion,
        evidence=evidence,
        engine="python_ast",
    )


def add_structured_findings(path: Path, rel: str, text: str, findings: list[Finding]) -> None:
    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            findings.append(Finding("medium", "bug", rel, exc.lineno, "Invalid JSON", exc.msg, "Fix invalid JSON before relying on this file.", line_text(text, exc.lineno), "syntax"))
            return
        if path.name == "package.json":
            scan_package_json(rel, data, findings)
    if suffix == ".toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            findings.append(Finding("medium", "bug", rel, 1, "Invalid TOML", str(exc), "Fix invalid TOML before relying on this file.", "", "syntax"))
            return
        if path.name == "pyproject.toml":
            scan_pyproject(rel, data, findings, text)
    if path.name.lower() in {"requirements.txt", "requirements-dev.txt", "requirements-test.txt"}:
        scan_requirements(rel, text, findings)


def scan_requirements(rel: str, text: str, findings: list[Finding]) -> None:
    for index, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        if "://" in line or line.startswith("git+"):
            findings.append(Finding("medium", "dependency", rel, index, "Remote dependency source", "Dependency is loaded from a URL or git source.", "Pin to a trusted release artifact when possible.", line, "dependency"))
        if not any(op in line for op in ("==", "===", "@", ">=", "<=")):
            findings.append(Finding("low", "dependency", rel, index, "Unpinned Python dependency", "Dependency version is not bounded or pinned.", "Pin versions for reproducible scans and builds.", line, "dependency"))
        elif ">=" in line or "<=" in line:
            findings.append(Finding("info", "dependency", rel, index, "Broad Python dependency range", "Dependency uses >= or <= bounds rather than an exact pin.", "Pin versions exactly for production releases.", line, "dependency"))


def scan_package_json(rel: str, data: dict, findings: list[Finding]) -> None:
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, version in deps.items():
            value = str(version)
            if value in {"*", "latest"} or value.startswith(("http:", "https:", "git+")):
                findings.append(Finding("medium", "dependency", rel, 1, "Risky JavaScript dependency version", f"{name} uses {value}.", "Pin dependencies to trusted versions.", f"{name}: {value}", "dependency"))
    scripts = data.get("scripts") or {}
    if isinstance(scripts, dict):
        for name, script in scripts.items():
            if re.search(r"\b(?:curl|wget|powershell|Invoke-WebRequest|cmd\.exe)\b", str(script), re.I):
                findings.append(Finding("medium", "dependency", rel, 1, "Install script downloads or executes commands", f"Script {name} may execute external commands.", "Review script behavior before installation or CI use.", str(script), "dependency"))


def dependency_line_number(text: str, name_or_value: str) -> int:
    needle = name_or_value.split("[", 1)[0].split("=", 1)[0].strip().strip('"').strip("'")
    for index, raw in enumerate(text.splitlines(), start=1):
        if needle and needle in raw:
            return index
    return 1


def scan_pyproject(rel: str, data: dict, findings: list[Finding], text: str = "") -> None:
    poetry = ((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
    project = (data.get("project") or {}).get("dependencies") or []
    if isinstance(poetry, dict):
        for name, value in poetry.items():
            if name.lower() == "python":
                continue
            raw = str(value)
            if raw in {"*", "latest"} or raw.startswith((">=", "^", "~")):
                line = dependency_line_number(text, str(name))
                findings.append(Finding("low", "dependency", rel, line, "Broad Python dependency range", f"{name} uses {raw}.", "Use locked builds for releases and scanner distribution.", f"{name}: {raw}", "dependency"))
    if isinstance(project, list):
        for raw in project:
            value = str(raw)
            if "==" not in value:
                line = dependency_line_number(text, value)
                findings.append(Finding("low", "dependency", rel, line, "Broad Python dependency range", value, "Use locked builds for releases and scanner distribution.", value, "dependency"))


def deduplicate_findings(findings: list[Finding], max_per_file_title: int = 3) -> list[Finding]:
    from collections import defaultdict
    counts: dict[tuple[str, str], int] = defaultdict(int)
    totals: dict[tuple[str, str], int] = defaultdict(int)
    giant_totals: dict[tuple[str, str, str, str], int] = defaultdict(int)
    for finding in findings:
        file_parts = finding.file.replace("\\", "/").split("/")
        file_family = "/".join(file_parts[:3]) if len(file_parts) > 4 else finding.file
        totals[(finding.file, finding.title)] += 1
        giant_totals[(file_family, finding.category, finding.severity, finding.title)] += 1

    result: list[Finding] = []
    summary_added: set[tuple[str, str]] = set()
    for f in findings:
        file_parts = f.file.replace("\\", "/").split("/")
        file_family = "/".join(file_parts[:3]) if len(file_parts) > 4 else f.file
        family_key = (file_family, f.category, f.severity, f.title)
        if giant_totals[family_key] > 200:
            f.dedupe_group = hashlib.sha256("|".join(family_key).encode("utf-8", errors="replace")).hexdigest()[:12]
            f.occurrences = giant_totals[family_key]
        key = (f.file, f.title)
        counts[key] += 1
        f.occurrences = max(f.occurrences, totals[key])
        if not f.dedupe_group:
            f.dedupe_group = hashlib.sha256(f"{f.file}|{f.title}".encode("utf-8", errors="replace")).hexdigest()[:12]
        if counts[key] <= max_per_file_title:
            result.append(f)
        elif key not in summary_added:
            summary_added.add(key)
            total = totals[key]
            result.append(Finding(
                severity=f.severity,
                category=f.category,
                file=f.file,
                line=f.line,
                title=f.title,
                detail=f"Collapsed: {total} occurrences of '{f.title}' in this file. Showing first {max_per_file_title}.",
                suggestion=f.suggestion,
                evidence=f"(+{total - max_per_file_title} more matches not shown)",
                engine=f.engine,
                confidence=f.confidence,
                evidence_level=f.evidence_level,
                dedupe_group=f.dedupe_group,
                occurrences=total,
            ))
    return result


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = summarize_findings(findings)
    return {name: int(counts.get(name, 0)) for name in SEVERITY_ORDER}


def top_values(values: Iterable[str], limit: int = 5) -> str:
    ranked = Counter(v for v in values if v).most_common(limit)
    return ", ".join(f"{name}={count}" for name, count in ranked) if ranked else "none"


def top_finding_lines(findings: list[Finding], limit: int = 8) -> list[str]:
    ranked = sorted(
        findings,
        key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), -float(getattr(item, "confidence", 0)), item.file, item.line, item.title),
    )
    return [
        f"{finding.severity.upper()} {finding.file}:{finding.line} - {finding.title}"
        for finding in ranked[:limit]
    ]


def cycle_result(cycle: int, stage: str, before: int, after: int, findings: list[Finding], details: list[str]) -> StaticCycleResult:
    counts = severity_counts(findings)
    return StaticCycleResult(
        cycle=cycle,
        stage=stage,
        findings_before=before,
        findings_after=after,
        added=max(0, after - before),
        critical=counts["critical"],
        high=counts["high"],
        medium=counts["medium"],
        low=counts["low"],
        info=counts["info"],
        details=details or ["No new evidence was added in this cycle."],
    )


def static_cycle_report(cycles: list[StaticCycleResult]) -> str:
    if not cycles:
        return ""
    lines = ["Static Scan Cycle Log", ""]
    for cycle in cycles:
        lines.extend([
            f"Cycle {cycle.cycle}: {cycle.stage}",
            f"Findings: {cycle.findings_before} -> {cycle.findings_after} (added {cycle.added})",
            f"Severity: critical={cycle.critical}, high={cycle.high}, medium={cycle.medium}, low={cycle.low}, info={cycle.info}",
        ])
        for detail in cycle.details:
            lines.append(f"- {detail}")
        lines.append("")
    return "\n".join(lines).strip()


def add_refinement_finding(
    findings: list[Finding],
    existing: set[tuple[str, str]],
    file: str,
    line: int,
    severity: str,
    title: str,
    detail: str,
    suggestion: str,
    evidence: str,
    added_details: list[str] | None = None,
) -> bool:
    key = (file, title)
    if key in existing:
        return False
    existing.add(key)
    findings.append(
        Finding(
            severity=severity,
            category="zero-day-risk",
            file=file,
            line=line,
            title=title,
            detail=detail,
            suggestion=suggestion,
            evidence=evidence[:240],
            engine="static_refinement",
        )
    )
    if added_details is not None:
        added_details.append(f"{severity.upper()} {file}:{line} - {title}. {detail}")
    return True


def refine_static_findings(findings: list[Finding], cycle_log: list[StaticCycleResult] | None = None, start_cycle: int = 2) -> list[Finding]:
    from collections import defaultdict
    existing = {(finding.file, finding.title) for finding in findings}
    cycle = start_cycle
    for pass_index in range(1, STATIC_REFINEMENT_MAX_PASSES + 1):
        grouped: dict[str, list[Finding]] = defaultdict(list)
        for finding in findings:
            grouped[finding.file].append(finding)
        before = len(findings)
        changed = False
        added_details: list[str] = []
        for file, items in grouped.items():
            titles = {item.title for item in items}
            categories = {item.category for item in items}
            line = min((item.line for item in items if item.line > 0), default=1)
            severe = [item for item in items if item.severity in {"critical", "high"}]
            zero_day = [item for item in items if item.category == "zero-day-risk"]
            evidence = "; ".join(sorted(titles))
            if "Cloud metadata endpoint access" in titles and any("SSRF" in title for title in titles):
                changed |= add_refinement_finding(findings, existing, file, line, "critical", "Cloud metadata SSRF exploit chain", f"Static refinement pass {pass_index} linked SSRF behavior with cloud metadata endpoint access.", "Block metadata IP ranges, require IMDSv2 where applicable, and validate outbound destinations with an allowlist.", evidence, added_details)
            if "Unsigned Windows executable" in titles and "Packed or obfuscated PE section" in titles:
                changed |= add_refinement_finding(findings, existing, file, line, "critical", "Unsigned packed executable", f"Static refinement pass {pass_index} linked missing signature and packed/obfuscated PE content.", "Treat as untrusted until provenance, signature, and unpacked behavior are verified.", evidence, added_details)
            if "Unsigned Windows executable" in titles and ({"Potential PE process injection capability", "Downloader-like PE behavior"} & titles):
                changed |= add_refinement_finding(findings, existing, file, line, "critical", "Unsigned executable with active malware primitives", f"Static refinement pass {pass_index} linked an unsigned executable with injection or downloader indicators.", "Quarantine the artifact and inspect it in a sandbox before allowing execution.", evidence, added_details)
            if "Unsigned APK" in titles and ({"APK requests high-risk permissions", "Exported APK component without permission", "Debuggable APK", "APK contains native libraries"} & titles):
                changed |= add_refinement_finding(findings, existing, file, line, "critical", "Unsigned high-risk APK package", f"Static refinement pass {pass_index} linked unsigned APK packaging with high-risk Android capabilities.", "Reject the package unless it is signed, reproducible, and reviewed against its manifest and native code.", evidence, added_details)
            script_indicators = {"Encoded PowerShell execution", "Certutil download execution primitive", "Bitsadmin download primitive", "MSHTA remote execution primitive"}
            persistence_or_evasion = {"Windows autorun persistence", "Scheduled task persistence", "Defense evasion log clearing", "Shadow copy deletion"}
            if (script_indicators & titles) and (persistence_or_evasion & titles):
                changed |= add_refinement_finding(findings, existing, file, line, "critical", "Script dropper persistence chain", f"Static refinement pass {pass_index} linked download or encoded execution with persistence/evasion behavior.", "Block the script, require signed deployment logic, and review every downloaded artifact.", evidence, added_details)
            if len(severe) >= 3 and len(zero_day) >= 2 and "security" in categories:
                changed |= add_refinement_finding(findings, existing, file, line, "high", "Static zero-day exploit-chain candidate", f"Static refinement pass {pass_index} found multiple severe exploit primitives in the same artifact.", "Review this file as a chain, not isolated warnings. Validate sources, sinks, trust boundaries, and runtime exposure.", evidence, added_details)
        if cycle_log is not None:
            details = added_details if added_details else [f"Correlated {len(grouped)} files and found no new exploit-chain combinations."]
            cycle_log.append(cycle_result(cycle, f"Static correlation pass {pass_index}", before, len(findings), findings, details[:40]))
            cycle += 1
        if not changed:
            break
    return findings


def enrich_with_git_forensics(findings: list[Finding], base_path: Path) -> None:
    """Batch git blame – one subprocess per file containing critical/high findings."""
    from collections import defaultdict
    from datetime import datetime

    targets: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for f in findings:
        if f.severity in ("critical", "high") and f.line > 0:
            targets[(f.file, f.line)].append(f)

    if not targets:
        return

    files_to_lines: dict[str, set[int]] = defaultdict(set)
    for file, line in targets:
        files_to_lines[file].add(line)

    for rel_file, lines in files_to_lines.items():
        full_file = base_path / rel_file
        if not full_file.is_file():
            continue
        try:
            res = subprocess.run(
                ["git", "blame", "--incremental", str(full_file)],
                cwd=str(base_path),
                capture_output=True,
                text=True,
                timeout=6,
                **hidden_subprocess_kwargs(),
            )
        except Exception:
            continue

        if res.returncode != 0 or not res.stdout:
            continue

        # Parse incremental blame output into line->label mapping
        line_info: dict[int, str] = {}
        current_final_start = 0
        current_count = 0
        current_author = "Unknown"
        current_date = "Unknown"
        block_open = False

        for raw_line in res.stdout.splitlines():
            parts = raw_line.split()
            if len(parts) == 4 and len(parts[0]) == 40 and all(p.isdigit() for p in parts[1:]):
                # New block header
                current_final_start = int(parts[2])
                current_count = int(parts[3])
                current_author = "Unknown"
                current_date = "Unknown"
                block_open = True
            elif raw_line.startswith("author "):
                current_author = raw_line[7:].strip()
            elif raw_line.startswith("author-time "):
                try:
                    current_date = datetime.fromtimestamp(int(raw_line[12:].strip())).strftime("%Y-%m-%d")
                except Exception:
                    pass
            elif raw_line.startswith("filename ") and block_open:
                # End of block – assign label to covered lines
                label = f"Introduced by {current_author} on {current_date}"
                for ln in range(current_final_start, current_final_start + current_count):
                    if ln in lines:
                        line_info[ln] = label
                block_open = False

        for (file, line), file_findings in targets.items():
            if file == rel_file and line in line_info:
                for f in file_findings:
                    f.git_forensics = line_info[line]


_LOADED_CONFIGS: set[str] = set()


def _load_config(base_path: Path) -> None:
    config_file = base_path / ".openmythos.toml"
    if not config_file.is_file():
        return
    config_key = str(config_file.resolve())
    if config_key in _LOADED_CONFIGS:
        return
    _LOADED_CONFIGS.add(config_key)
    try:
        data = tomllib.loads(config_file.read_text(encoding="utf-8", errors="replace"))
        if "skip_dirs" in data and isinstance(data["skip_dirs"], list):
            for d in data["skip_dirs"]:
                SKIP_DIRS.add(str(d).lower())
        if "custom_rules" in data and isinstance(data["custom_rules"], list):
            for rule in data["custom_rules"]:
                severity = rule.get("severity", "medium")
                category = rule.get("category", "custom")
                title = rule.get("title", "Custom rule violation")
                regex_str = rule.get("regex")
                suggestion = rule.get("suggestion", "Review code matching custom regex.")
                if regex_str:
                    try:
                        pat = re.compile(regex_str)
                        PATTERNS.append((severity, category, title, pat, suggestion))
                    except re.error:
                        pass
    except Exception:
        pass


def scan_file_for_findings(path: Path, base: Path, max_size: int = 2_000_000) -> list[Finding]:
    rel = str(path.resolve().relative_to(base) if base.is_dir() else path.name)
    suffix = path.suffix.lower()
    findings: list[Finding] = []

    if suffix in BINARY_EXTENSIONS:
        add_binary_findings(path, rel, findings)
        apply_finding_quality(findings)
        return findings

    if not should_scan_file(path, max_size):
        return findings

    text = read_text(path)
    if text is None:
        return findings

    # ---------------------------------------------------------------------------
    # PERF: build line index and split-lines once per file so all per-match
    # helpers reuse them instead of re-scanning the whole text each time.
    # ---------------------------------------------------------------------------
    _ls = _build_line_index(text)
    _sl = _split_lines(text)

    add_pattern_findings(path, rel, text, findings, _ls, _sl)
    add_link_phishing_findings(path, rel, text, findings, _ls, _sl)
    add_advanced_static_findings(path, rel, text, findings, _ls, _sl)
    add_jsts_taint_findings(path, rel, text, findings, _ls, _sl)
    add_java_taint_findings(path, rel, text, findings, _ls, _sl)
    if suffix == ".py":
        add_python_findings(path, rel, text, findings)
    add_structured_findings(path, rel, text, findings)
    apply_finding_quality(findings)
    return findings


def _scan_cached_file(path: Path, base: Path, cache: dict, max_size: int, only_changed: bool = False) -> tuple[str, dict, list[Finding], bool]:
    rel = str(path.resolve().relative_to(base) if base.is_dir() else path.name)
    cached = (cache.get("files") or {}).get(rel)

    if cached:
        cached_fp = cached.get("fingerprint") or {}
        is_hit, actual_fp = _fingerprint_matches_cache(path, cached_fp)
        if is_hit:
            cached_findings = [finding_from_dict(item) for item in cached.get("findings", []) if isinstance(item, dict)]
            apply_finding_quality(cached_findings)
            return rel, actual_fp, cached_findings, True
        fresh = scan_file_for_findings(path, base, max_size=max_size)
        return rel, actual_fp, fresh, False

    # No cache entry – use cheap mtime+size fingerprint first, compute SHA only after scan
    # so the file is read only once (by read_text inside scan_file_for_findings).
    fp = file_fingerprint(path, full=False)
    fresh = scan_file_for_findings(path, base, max_size=max_size)
    # Upgrade fingerprint with SHA now that we've already read the file
    fp["sha256"] = file_sha256(path)
    return rel, fp, fresh, False


def scan_path(
    root: str | Path,
    max_size: int = 2_000_000,
    deduplicate: bool = True,
    use_cache: bool = True,
    only_changed: bool = False,
    workers: int | None = None,
) -> list[Finding]:
    return scan_path_with_cycles(
        root,
        max_size=max_size,
        deduplicate=deduplicate,
        use_cache=use_cache,
        only_changed=only_changed,
        workers=workers,
    ).findings


def scan_path_with_cycles(
    root: str | Path,
    max_size: int = 2_000_000,
    deduplicate: bool = True,
    use_cache: bool = True,
    only_changed: bool = False,
    workers: int | None = None,
) -> ScanResult:
    base = Path(root).expanduser().resolve()
    _load_config(base)

    # ---------------------------------------------------------------------------
    # PERF: collect paths lazily – we only materialise them into a list so the
    # worker pool can distribute the work.  iter_files itself never descends into
    # SKIP_DIRS so this is already fast.
    # ---------------------------------------------------------------------------
    paths = list(iter_files(base, max_size=max_size))
    cache = load_scan_cache(base) if use_cache else {"version": SCAN_CACHE_VERSION, "created_at": time.time(), "files": {}}
    cache.setdefault("files", {})

    cpu = os.cpu_count() or 2
    worker_count = workers or max(4, min(cpu * 2, 32))

    findings: list[Finding] = []
    updates: list[tuple[str, dict, list[Finding]]] = []
    cycles: list[StaticCycleResult] = []

    if len(paths) <= 1 or worker_count <= 1:
        results = [_scan_cached_file(path, base, cache, max_size, only_changed) for path in paths]
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(_scan_cached_file, path, base, cache, max_size, only_changed)
                for path in paths
            ]
            results = [future.result() for future in concurrent.futures.as_completed(futures)]

    for rel, fp, file_findings, _cache_hit in results:
        findings.extend(file_findings)
        updates.append((rel, fp, file_findings))

    cache_hits = sum(1 for item in results if item[3])
    cycles.append(cycle_result(
        1,
        "Static collection",
        0,
        len(findings),
        findings,
        [
            f"Scanned {len(paths)} files with {worker_count} worker(s).",
            f"Cache hits: {cache_hits}; changed or uncached files: {len(paths) - cache_hits}.",
            f"Top engines: {top_values(f.engine for f in findings)}.",
            f"Top categories: {top_values(f.category for f in findings)}.",
            *top_finding_lines(findings, 10),
        ],
    ))

    findings = refine_static_findings(findings, cycles, start_cycle=2)
    apply_finding_quality(findings)
    quality_cycle = len(cycles) + 1
    cycles.append(cycle_result(
        quality_cycle,
        "Static confidence calibration",
        len(findings),
        len(findings),
        findings,
        [
            "Applied evidence level, confidence, and severity calibration to every finding.",
            f"Evidence levels: {top_values(f.evidence_level for f in findings)}.",
            *top_finding_lines(findings, 8),
        ],
    ))

    if deduplicate:
        before_dedupe = len(findings)
        findings = deduplicate_findings(findings)
        cycles.append(cycle_result(
            len(cycles) + 1,
            "Static deduplication groups",
            before_dedupe,
            len(findings),
            findings,
            [
                f"Collapsed duplicate file/title findings into {len({f.dedupe_group for f in findings if f.dedupe_group})} groups.",
                "Repeated generated/vendor-style findings are summarized instead of flooding the table.",
            ],
        ))

    enrich_with_git_forensics(findings, base)
    apply_finding_quality(findings)
    cycles.append(cycle_result(
        len(cycles) + 1,
        "Static final verification",
        len(findings),
        len(findings),
        findings,
        [
            "Added git forensics where available and re-applied final quality scoring.",
            f"Final severity mix: {', '.join(f'{key}={value}' for key, value in summarize_findings(findings).items() if key != 'total')}.",
            *top_finding_lines(findings, 12),
        ],
    ))

    if use_cache:
        now = time.time()
        for rel, fp, file_findings in updates:
            cache["files"][rel] = {
                "fingerprint": fp,
                "seen_at": now,
                "findings": [finding.to_dict() for finding in file_findings],
            }
        cache["created_at"] = cache.get("created_at") or now
        cache["last_scan_at"] = now
        save_scan_cache(base, cache)

    sorted_findings = sorted(findings, key=lambda item: (SEVERITY_ORDER.get(item.severity, 99), item.file, item.line, item.title))
    return ScanResult(sorted_findings, cycles, scanned_files=len(paths), cache_hits=cache_hits)


def summarize_findings(findings: list[Finding]) -> dict[str, int]:
    counts = {key: 0 for key in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    counts["total"] = len(findings)
    return counts
