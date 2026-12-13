"""Identify literal credentials in local files and mask their values."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass(frozen=True)
class LiteralCredential:
    name: str
    start: int
    end: int
    title: str
    severity: str = "high"


_NAME = r"[A-Za-z_][A-Za-z0-9_.-]*"
_QUOTED_ASSIGNMENT = re.compile(
    rf"(?<![\w.-])(?P<key_quote>['\"]?)(?P<name>{_NAME})(?P=key_quote)"
    r"[ \t]*(?:=|:)[ \t]*(?P<quote>['\"])"
    r"(?P<value>(?:\\[^\r\n]|(?!(?P=quote))[^\\\r\n])*)(?P=quote)"
)
_UNQUOTED_ASSIGNMENT = re.compile(
    rf"(?m)^[ \t]*(?:(?:export|-)[ \t]+)?(?P<name>{_NAME})"
    r"[ \t]*(?P<separator>=|:)[ \t]*(?P<value>[^\s'\";,]+)"
    r"[ \t]*(?:[#;].*)?$"
)
_SECRET_NAME = re.compile(
    r"(?:^|_)(?:api_?key|access_key|secret_access_key|app_key|account_key|"
    r"(?:private|secret|signing|encryption|jwt|rsa|ssh|session|cookie)_key|"
    r"secret|token|password|passwd|pwd|credentials?)$"
)
_CAMEL_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_PLACEHOLDERS = {
    "changeme", "change_me", "dummy", "example", "false", "n_a", "none", "null",
    "placeholder", "redacted", "replace_me", "sample", "test", "testing", "todo", "true",
}
_PLACEHOLDER_LABEL = re.compile(
    r"(?:your|insert|enter|replace)(?:_[a-z0-9]+)*_(?:key|token|secret|password|value|here)"
)
_RUNTIME_REFERENCE = re.compile(
    r"\$(?:[A-Za-z_][\w.]*|\{[A-Za-z_][\w.]*\})|"
    r"\$?\{\{[^{}]+\}\}|(?:env|op|vault|secret|secretsmanager|ssm)://\S+|"
    r"arn:aws[^:]*:(?:secretsmanager|ssm):\S+",
    re.IGNORECASE,
)
_KEY_FILE = re.compile(r"\S+\.(?:pem|key|p12|pfx|pub)", re.IGNORECASE)
_PEM_BLOCK = re.compile(
    r"-----BEGIN (?P<kind>(?:[A-Z0-9]+ )*PRIVATE KEY)-----"
    r".*?(?:-----END (?P=kind)-----|\Z)",
    re.DOTALL,
)
_URL_USERINFO = re.compile(r"(?i)https?://[^\s/@'\"<>]+:[^\s/@'\"<>]+@")


def allows_unquoted_assignments(path: Path) -> bool:
    name = path.name.lower()
    config_suffixes = {
        ".cfg", ".conf", ".env", ".ini", ".properties", ".sh", ".yaml", ".yml",
    }
    return (
        name in {".env", ".envrc"}
        or name.startswith(".env.")
        or path.suffix.lower() in config_suffixes
    )


def is_placeholder(value: str) -> bool:
    value = value.strip().strip("<[]> ").casefold()
    normalized = value.replace("-", "_").replace(" ", "_")
    return (
        not value
        or normalized in _PLACEHOLDERS
        or _PLACEHOLDER_LABEL.fullmatch(normalized) is not None
        or re.fullmatch(r"(?:x{6,}|\*{3,}|\.{3,})", value) is not None
    )


def iter_literal_credentials(
    text: str, *, allow_unquoted: bool = False
) -> Iterator[LiteralCredential]:
    """Recognize named, literal values without resolving runtime references."""
    patterns = (_QUOTED_ASSIGNMENT,)
    if allow_unquoted:
        patterns += (_UNQUOTED_ASSIGNMENT,)
    for pattern in patterns:
        for match in pattern.finditer(text):
            name = match["name"]
            normalized = _CAMEL_BOUNDARY.sub("_", name).replace("-", "_").replace(".", "_").lower()
            if not _SECRET_NAME.search(normalized):
                continue
            value = match["value"].strip()
            is_password = normalized.rsplit("_", 1)[-1] in {"password", "passwd", "pwd"}
            if len(value) < (6 if is_password else 8) or is_placeholder(value):
                continue
            if _RUNTIME_REFERENCE.fullmatch(value):
                continue
            if normalized.endswith(("private_key", "rsa_key", "ssh_key")) and _KEY_FILE.fullmatch(value):
                continue
            if value.startswith("-----BEGIN "):
                continue  # The PEM signature provides the more specific finding.

            title = "Hardcoded password assignment" if is_password else "Hardcoded credential"
            severity = "high"
            if normalized.endswith(("aws_secret_access_key", "aws_secret_key")):
                title, severity = "AWS secret access key", "critical"
            elif pattern is _UNQUOTED_ASSIGNMENT and match["separator"] == "=":
                title = "Unquoted environment secret"
            elif normalized.endswith(("client_secret", "oauth_secret")):
                title = "OAuth client secret"
            elif normalized.endswith(("jwt_secret", "jwt_key", "signing_key")):
                title = "JWT signing secret"
            yield LiteralCredential(name, *match.span("value"), title, severity)


def redact_credentials(text: str) -> str:
    """Mask known credential shapes and assignments, preserving line breaks."""
    spans = [(match.start, match.end) for match in iter_literal_credentials(text, allow_unquoted=True)]
    for pattern in (_PEM_BLOCK, _URL_USERINFO, *(rule[3] for rule in CREDENTIAL_PATTERNS)):
        spans.extend(match.span() for match in pattern.finditer(text))
    if not spans:
        return text

    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))

    output = []
    cursor = 0
    for start, end in merged:
        output.extend((text[cursor:start], "[REDACTED]", "\n" * text.count("\n", start, end)))
        cursor = end
    output.append(text[cursor:])
    return "".join(output)


CREDENTIAL_PATTERNS = (
    (
        "critical",
        "sensitive",
        "Private key material",
        re.compile(r"-----BEGIN (?:(?:RSA|DSA|EC|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----"),
        "Remove the private key from the repository and rotate the exposed key.",
    ),
    (
        "medium",
        "sensitive",
        "AWS access key identifier",
        re.compile(r"\b(?:AKIA(?!IOSFODNN7EXAMPLE\b)|ASIA)[0-9A-Z]{16}\b"),
        "Check for the matching secret access key or session token and rotate exposed credentials.",
    ),
    (
        "high",
        "sensitive",
        "Authorization bearer secret",
        re.compile(r"(?i)\bAuthorization['\"]?[ \t]*[:=][ \t]*['\"]?Bearer[ \t]+[A-Za-z0-9._~+/\-=]{20,}"),
        "Do not commit bearer tokens. Revoke the token if real and inject it at runtime.",
    ),
    (
        "high",
        "sensitive",
        "Basic auth credential",
        re.compile(r"(?i)\bAuthorization['\"]?[ \t]*[:=][ \t]*['\"]?Basic[ \t]+[A-Za-z0-9+/=]{16,}"),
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
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        "Revoke the token and replace it with a scoped secret from a secret manager.",
    ),
    (
        "high",
        "sensitive",
        "GitLab personal access token",
        re.compile(r"(?<![\w-])glpat-[A-Za-z0-9_-]{20,}(?![\w-])"),
        "Revoke the GitLab token and replace it with a scoped, expiring credential.",
    ),
    (
        "high",
        "sensitive",
        "OpenRouter API key",
        re.compile(r"(?<![\w-])sk-or-v1-[A-Fa-f0-9]{64}(?![\w-])"),
        "Revoke the OpenRouter key and load its replacement from a secret manager.",
    ),
    (
        "high",
        "sensitive",
        "NPM access token",
        re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
        "Revoke the npm token and use a scoped credential or trusted publishing.",
    ),
    (
        "high",
        "sensitive",
        "Docker Hub personal access token",
        re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{20,}(?![\w-])"),
        "Revoke the Docker Hub token and store its replacement outside source control.",
    ),
    (
        "high",
        "sensitive",
        "OpenAI API key",
        re.compile(r"(?<![\w-])sk-(?:(?:proj|svcacct)-[A-Za-z0-9_-]{25,}|[A-Za-z0-9]{20,})(?![\w-])"),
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
        "Database connection string with credentials",
        re.compile(r"(?i)\b(?:mysql|postgres(?:ql)?|mongodb|rediss?|mssql|oracle)(?:\+[\w.-]+)?://[^:/@\s]+:[^@/\s]+@"),
        "Remove embedded credentials from connection strings and use a secrets manager.",
    ),
)
