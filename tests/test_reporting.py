"""Unit and integration tests for JSON and HTML report generation and CLI integration."""

import json
from pathlib import Path
import pytest
from typer.testing import CliRunner

from datasecure import __version__
from datasecure.cli.main import app
from datasecure.core.exceptions import DataSecureError
from datasecure.core.models import Finding, ScanResult, ScanSummary, Severity
from datasecure.reporting import (
    generate_html_report,
    generate_json_report,
    load_scan_result_from_json,
    write_report,
)

runner = CliRunner()


def _make_sample_result() -> ScanResult:
    findings = [
        Finding(
            id="DS-SRC-001",
            name="Unsafe Object Deserialization",
            severity=Severity.CRITICAL,
            category="source_code",
            file_path="src/load.py",
            line_number=12,
            evidence="Call to pickle.load() <script>alert('xss')</script>",
            explanation="Allows arbitrary code execution.",
            remediation="Use SafeTensors instead.",
            is_heuristic=False,
        ),
        Finding(
            id="DS-DATA-007",
            name="Duplicate Dataset Records Detected",
            severity=Severity.LOW,
            category="dataset",
            file_path="data/train.csv",
            evidence="Found 3 duplicate record(s)",
            explanation="Duplicate rows cause overfitting.",
            remediation="Deduplicate rows.",
            is_heuristic=True,
        ),
    ]
    summary = ScanSummary.from_findings(findings, scanned_targets=4, duration=0.42)
    return ScanResult(project_path="/tmp/demo_project", findings=findings, summary=summary)


def test_generate_and_reload_json_report(temp_dir):
    result = _make_sample_result()
    json_str = generate_json_report(result)
    parsed = json.loads(json_str)

    assert parsed["tool"] == "DataSecure"
    assert parsed["version"] == __version__
    assert parsed["summary"]["critical_count"] == 1
    assert parsed["summary"]["low_count"] == 1
    assert len(parsed["findings"]) == 2

    out_path = temp_dir / "nested" / "report.json"
    write_report(result, "json", out_path)
    assert out_path.is_file()

    reloaded = load_scan_result_from_json(out_path)
    assert reloaded.project_path == "/tmp/demo_project"
    assert reloaded.summary.total_findings == 2
    assert reloaded.findings[0].severity == Severity.CRITICAL


def test_generate_html_report_escapes_untrusted_content():
    result = _make_sample_result()
    html_str = generate_html_report(result)

    assert "<!DOCTYPE html>" in html_str
    assert "DataSecure AI Security Report" in html_str
    assert "Unsafe Object Deserialization" in html_str
    assert "Use SafeTensors instead." in html_str
    assert "HEURISTIC" in html_str
    # Verify XSS payload in evidence is HTML-escaped
    assert "<script>alert('xss')</script>" not in html_str
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_str


def test_generate_html_report_empty_findings():
    summary = ScanSummary.from_findings([], scanned_targets=3, duration=0.05)
    result = ScanResult(project_path="/tmp/clean", findings=[], summary=summary)
    html_str = generate_html_report(result)
    assert "No Security Issues Detected" in html_str


def test_load_scan_result_error_handling(temp_dir):
    with pytest.raises(DataSecureError, match="does not exist"):
        load_scan_result_from_json(temp_dir / "missing.json")

    bad_file = temp_dir / "bad.json"
    bad_file.write_text("[1, 2, 3]", encoding="utf-8")
    with pytest.raises(DataSecureError, match="must contain a JSON object"):
        load_scan_result_from_json(bad_file)


def test_cli_scan_json_and_report_html_pipeline(temp_dir):
    vuln_py = temp_dir / "app.py"
    vuln_py.write_text("import pickle\npickle.load(open('m.pkl', 'rb'))\n", encoding="utf-8")

    json_out = temp_dir / "scan.json"
    html_out = temp_dir / "report.html"

    # Scan exports JSON and triggers exit code 1 because CRITICAL > HIGH
    scan_res = runner.invoke(
        app,
        ["scan", str(temp_dir), "--format", "json", "--output", str(json_out), "--fail-on", "HIGH", "--quiet"],
    )
    assert scan_res.exit_code == 1
    assert json_out.is_file()
    data = json.loads(json_out.read_text(encoding="utf-8"))
    assert data["summary"]["critical_count"] == 1

    # Convert JSON scan report to HTML using `datasecure report`
    rep_res = runner.invoke(
        app,
        ["report", "--input", str(json_out), "--format", "html", "--output", str(html_out)],
    )
    assert rep_res.exit_code == 0
    assert html_out.is_file()
    html_content = html_out.read_text(encoding="utf-8")
    assert "Unsafe Object Deserialization" in html_content


def test_cli_scan_stdout_json_is_clean(temp_dir):
    clean_py = temp_dir / "clean.py"
    clean_py.write_text("print('ok')\n", encoding="utf-8")

    res = runner.invoke(app, ["scan", str(temp_dir), "--format", "json"])
    assert res.exit_code == 0
    # Must be pure valid JSON on stdout without banner noise
    parsed = json.loads(res.stdout)
    assert parsed["summary"]["total_findings"] == 0


def test_cli_scan_invalid_format(temp_dir):
    res = runner.invoke(app, ["scan", str(temp_dir), "--format", "xml"])
    assert res.exit_code == 2
    assert "Unsupported format" in res.stderr or "Unsupported format" in res.stdout


def test_cli_report_missing_input_file(temp_dir):
    res = runner.invoke(app, ["report", "--input", str(temp_dir / "nope.json")])
    assert res.exit_code == 2
    assert "does not exist" in res.stderr or "does not exist" in res.stdout


def test_cli_scan_console_output_file_is_plain_text_with_full_summary(temp_dir):
    vuln_py = temp_dir / "app.py"
    raw_secret = "sk-proj-consoleOutputSecretKey1234567890"
    vuln_py.write_text(
        f"import pickle\napi_key = '{raw_secret}'\npickle.load(open('m.pkl', 'rb'))\n",
        encoding="utf-8",
    )
    txt_out = temp_dir / "report.txt"

    res = runner.invoke(
        app,
        [
            "scan",
            str(temp_dir),
            "--format",
            "console",
            "--output",
            str(txt_out),
            "--fail-on",
            "HIGH",
            "--quiet",
        ],
    )
    assert res.exit_code == 1
    assert txt_out.is_file()
    content = txt_out.read_text(encoding="utf-8")

    # Must not contain ANSI escape codes
    assert "\033[" not in content
    # Must contain finding details and redacted secret
    assert "DS-SRC-001" in content
    assert "DS-SRC-004" in content
    assert raw_secret not in content
    # Must contain full severity breakdown summary
    assert "SCAN SUMMARY" in content
    assert "2 Critical" in content
    assert "0 High" in content
    assert "0 Medium" in content
    assert "0 Low" in content
    assert "0 Info" in content


def test_cli_scan_console_output_clean_project_exits_zero(temp_dir):
    clean_py = temp_dir / "clean.py"
    clean_py.write_text("x = 1\n", encoding="utf-8")
    txt_out = temp_dir / "clean_report.txt"

    res = runner.invoke(
        app,
        ["scan", str(temp_dir), "--format", "console", "--output", str(txt_out)],
    )
    assert res.exit_code == 0
    content = txt_out.read_text(encoding="utf-8")
    assert "\033[" not in content
    assert "Findings (0): 0 Critical | 0 High | 0 Medium | 0 Low | 0 Info" in content
