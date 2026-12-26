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
