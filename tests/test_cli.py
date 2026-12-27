import json

import pytest

from cybersentinel_mailsleuth.cli import main


def test_cli_writes_json_report(monkeypatch, tmp_path):
    source = tmp_path / "sample.eml"
    output = tmp_path / "report.json"
    source.write_text("From: sender@example.com\nSubject: Test\n\nHello")
    monkeypatch.setattr(
        "sys.argv",
        ["cs-mailsleuth", str(source), "--output", str(output)],
    )
    assert main() == 0
    report = json.loads(output.read_text())
    assert report["subject"] == "Test"
    assert report["tool"] == "CyberSentinel MailSleuth"


def test_cli_reports_missing_input_file(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("sys.argv", ["cs-mailsleuth", str(tmp_path / "missing.eml")])
    assert main() == 1
    assert "Error reading email sample" in capsys.readouterr().err


def test_cli_rejects_empty_email(monkeypatch, tmp_path):
    source = tmp_path / "empty.eml"
    source.write_bytes(b"")
    monkeypatch.setattr("sys.argv", ["cs-mailsleuth", str(source)])
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2


def test_cli_module_entrypoint(monkeypatch):
    import runpy

    monkeypatch.setattr("cybersentinel_mailsleuth.cli.main", lambda: 5)
    with pytest.raises(SystemExit) as exc_info:
        runpy.run_module("cybersentinel_mailsleuth.__main__", run_name="__main__")
    assert exc_info.value.code == 5


def test_cli_writes_normalized_integration_report(monkeypatch, tmp_path):
    source = tmp_path / "sample.eml"
    output = tmp_path / "integration.json"
    source.write_text(
        "From: sender@example.test\\nSubject: Integration\\n\\n"
        "Visit https://suspicious.example.test/login"
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "cs-mailsleuth", str(source),
            "--integration-output", str(output),
            "--case-id", "CASE-2026-001",
        ],
    )
    assert main() == 0
    report = json.loads(output.read_text())
    assert report["schema_version"] == "1.0"
    assert report["report_type"] == "email_analysis"
    assert report["tool_version"] == "0.1.0"
    assert report["case_id"] == "CASE-2026-001"
    assert all("rule_id" in finding for finding in report["findings"])
    assert report["data"]["subject"] == "Integration"


def test_cli_requires_integration_output_for_case_id(monkeypatch, tmp_path):
    source = tmp_path / "sample.eml"
    source.write_text("From: sender@example.test\\n\\nHello")
    monkeypatch.setattr(
        "sys.argv", ["cs-mailsleuth", str(source), "--case-id", "CASE-1"]
    )
    with pytest.raises(SystemExit) as exc_info:
        main()
    assert exc_info.value.code == 2
