import json

from mistral_scanner.credentials import redact_credentials
from mistral_scanner.engine import scan_path


def test_literal_credentials_in_structured_and_environment_files(tmp_path, monkeypatch):
    data_dir = tmp_path / "app-data"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setenv("OPENMYTHOS_DATA_DIR", str(data_dir))
    values = ("synthetic-cred-614", "synthetic-cred-527", "synthetic-cred-238")
    (project / "settings.json").write_text(json.dumps({"clientSecret": values[0]}), encoding="utf-8")
    (project / "config.yaml").write_text(f"db-password: {values[1]} # deployment setting\n", encoding="utf-8")
    (project / ".env.production").write_text(f"SERVICE_TOKEN={values[2]}\n", encoding="utf-8")

    findings = scan_path(project)
    rows = {(item.file, item.line, item.title) for item in findings if item.category == "sensitive"}
    assert rows == {
        ("settings.json", 1, "OAuth client secret"),
        ("config.yaml", 1, "Hardcoded password assignment"),
        (".env.production", 1, "Unquoted environment secret"),
    }
    assert all("[REDACTED]" in item.evidence for item in findings)
    cached_findings = scan_path(project)
    assert findings == cached_findings
    encoded = json.dumps([item.to_dict() for item in cached_findings])
    assert all(value not in encoded for value in values)
    for cache_file in data_dir.rglob("*.json"):
        assert all(value not in cache_file.read_text(encoding="utf-8") for value in values)


def test_sample_values_references_and_nonsecret_options_are_ignored(tmp_path):
    (tmp_path / ".env.example").write_text(
        'CLIENT_SECRET="your-client-secret-here"\n'
        "DB_PASSWORD=change_me # fill in locally\n"
        "SERVICE_API_KEY=${SERVICE_API_KEY}\n"
        'DEPLOYMENT_TOKEN="${{ secrets.DEPLOYMENT_TOKEN }}"\n'
        "JWT_SECRET=vault://services/config/signing-key\n"
        "TOKEN_ENDPOINT=https://id.example.test/oauth/token\n"
        "COOKIE_SECRET_FILE=/var/run/secrets/session\n"
        "PRIVATE_KEY=/run/secrets/tls.key\n"
        "TWILIO_ACCOUNT_SID=AC" + "a" * 32 + "\n",
        encoding="utf-8",
    )
    assert not any(item.category == "sensitive" for item in scan_path(tmp_path, use_cache=False))


def test_current_token_formats_are_distinct_and_redacted(tmp_path):
    tokens = {
        "OpenRouter API key": "sk-or-v1-" + "1234abcd" * 8,
        "GitHub token": "github_pat_" + "A" * 22 + "_" + "z" * 59,
        "GitLab personal access token": "glpat-" + "Za09_" * 4,
        "NPM access token": "npm_" + "a1B" * 12,
        "Docker Hub personal access token": "dckr_pat_" + "Xy8" * 9,
    }
    source = tmp_path / "sample.txt"
    source.write_text("\n".join(tokens.values()), encoding="utf-8")
    findings = scan_path(source, use_cache=False)
    assert {item.title for item in findings if item.category == "sensitive"} == set(tokens)
    assert all(token not in item.evidence for token in tokens.values() for item in findings)


def test_private_key_format_and_multiline_redaction(tmp_path):
    sample = (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        "synthetic-key-material-does-not-decrypt\n"
        "-----END ENCRYPTED PRIVATE KEY-----\n"
    )
    source = tmp_path / "example.pem"
    source.write_text(sample, encoding="utf-8")
    findings = scan_path(source, use_cache=False)
    assert [(item.title, item.line) for item in findings] == [("Private key material", 1)]
    redacted = redact_credentials(sample + "line after key\n")
    assert redacted.splitlines() == ["[REDACTED]", "", "", "line after key"]


def test_credential_evidence_is_masked_for_other_findings_on_same_line(tmp_path):
    marker = "a1B2c3D4e5F6g7H8i9J0g1A2"
    source = tmp_path / "settings.py"
    source.write_text(f'print({{"Authorization": "Bearer {marker}"}})\n', encoding="utf-8")
    findings = scan_path(source, use_cache=False)
    assert {finding.title for finding in findings} >= {
        "Authorization bearer secret", "Bearer token logged or printed",
    }
    assert all(marker not in finding.evidence for finding in findings)
    assert marker not in redact_credentials(source.read_text(encoding="utf-8"))


def test_session_cookie_flags_focus_on_insecure_settings(tmp_path):
    (tmp_path / "settings.py").write_text("SESSION_COOKIE_HTTPONLY = False\n", encoding="utf-8")
    (tmp_path / "app.js").write_text(
        'res.cookie("session", value, { secure: true, httpOnly: true, sameSite: "None" });\n'
        'res.cookie("session", value, { secure: false, httpOnly: true });\n',
        encoding="utf-8",
    )
    findings = scan_path(tmp_path, use_cache=False)
    rows = {(item.file, item.line, item.title) for item in findings if item.category == "privacy"}
    assert rows == {
        ("settings.py", 1, "Session cookie protection disabled"),
        ("app.js", 2, "Cookie missing secure flags"),
    }
