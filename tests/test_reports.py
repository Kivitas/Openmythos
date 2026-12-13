import json
import re
from dataclasses import replace
from pathlib import Path

import pytest

from mistral_scanner import reports
from mistral_scanner.engine import Finding


@pytest.fixture
def finding() -> Finding:
    return Finding(
        severity="high",
        category="security",
        file="src/space # file.py",
        line=17,
        title="Review access controls",
        detail="Confirm that the operation is authorized.",
        suggestion="Check authorization before changing data.",
        evidence="update_record()",
        engine="static",
        confidence=0.85,
        evidence_level="line_evidence",
        dedupe_group="field-check",
    )


def test_markdown_escapes_table_cells_and_keeps_evidence_literal(finding: Finding):
    finding = replace(finding, file="src/one`|file.py", title="<b>Look</b>\nNext", evidence="```\n<b>Example</b>")

    rendered = reports.markdown_report([finding], ".", "##### Plain analysis\n````")

    row = next(line for line in rendered.splitlines() if line.startswith("| high |"))
    assert row.count("|") == 6
    assert "one&#96;&#124;file.py" in row
    assert "&#60;b&#62;Look" in row
    assert "<b>Look</b>" not in rendered
    assert "\n````\n```\n<b>Example</b>\n````\n" in rendered
    assert "\n`````\n##### Plain analysis\n````\n`````\n" in rendered


def test_html_shows_source_text_as_inert_evidence(finding: Finding):
    markup = "<b>Sample input</b>"
    rendered = reports.html_report([replace(finding, evidence=markup)], markup, markup)

    assert "<h1>Openmythos Report</h1>" in rendered
    assert 'scope="col"' in rendered
    assert markup not in rendered
    assert "<pre><code>&lt;b&gt;Sample input&lt;/b&gt;</code></pre>" in rendered


def test_sarif_resolves_single_file_target_and_reports_evidence_metadata(tmp_path: Path, finding: Finding):
    target = tmp_path / "space # file.py"
    target.touch()
    finding = replace(finding, file=target.name)

    run = reports.sarif_report([finding], target)["runs"][0]
    result = run["results"][0]
    physical = result["locations"][0]["physicalLocation"]

    assert run["originalUriBaseIds"]["SRCROOT"]["uri"] == tmp_path.as_uri() + "/"
    assert physical["artifactLocation"] == {"uri": "space%20%23%20file.py", "uriBaseId": "SRCROOT"}
    assert physical["region"] == {"startLine": 17}
    assert result["properties"]["evidenceLevel"] == "line_evidence"
    assert result["partialFingerprints"]["openmythosDeduplicationGroup"] == "field-check"


def test_sarif_rules_stay_distinct_with_long_shared_titles(tmp_path: Path, finding: Finding):
    shared_title = "Very long title " * 20
    first = replace(finding, title=shared_title + "First", file=r"C:\src\a b.py", dedupe_group="")
    second = replace(finding, title=shared_title + "Second")
    run = reports.sarif_report([first, second, first], tmp_path)["runs"][0]
    first_result, second_result, repeated = run["results"]

    assert first_result["ruleId"] != second_result["ruleId"]
    assert first_result["ruleId"] == repeated["ruleId"]
    assert len(first_result["ruleId"]) <= 180
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert "partialFingerprints" not in first_result
    assert first_result["locations"][0]["physicalLocation"]["artifactLocation"] == {"uri": "file:///C:/src/a%20b.py"}


def test_pdf_wraps_long_tokens_and_rebuilds_consistent_xrefs(finding: Finding):
    report = reports.pdf_report([replace(finding, evidence="z" * 900 + " café 雪")], ".")

    assert b"z" * 81 not in report
    assert b"caf\xe9" in report
    assert rb"\\u96ea" in report
    xref = int(re.search(rb"startxref\n(\d+)\n", report)[1])
    assert report[xref:].startswith(b"xref\n")

    writer = reports.SimplePDFWriter()
    writer.add_object(b"<< /Type /Catalog >>")
    assert writer.build() == writer.build()


def test_export_keeps_original_file_when_replace_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / "report.json"
    path.write_text("original", encoding="utf-8")

    def fail_replace(source: Path, destination: Path):
        assert json.loads(source.read_text(encoding="utf-8"))["summary"]["total"] == 0
        assert destination == path
        raise PermissionError("destination unavailable")

    monkeypatch.setattr(reports.os, "replace", fail_replace)
    with pytest.raises(PermissionError, match="destination unavailable"):
        reports.write_report(path, [], tmp_path)

    assert path.read_text(encoding="utf-8") == "original"
    assert list(tmp_path.iterdir()) == [path]
