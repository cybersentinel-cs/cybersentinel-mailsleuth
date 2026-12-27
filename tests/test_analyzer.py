from email import policy
from email.message import EmailMessage
from email.parser import BytesParser

from cybersentinel_mailsleuth.analyzer import analyze_email


def make_message(raw: str) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw.encode())


def test_analyze_headers_and_reply_to_mismatch():
    message = make_message(
        "From: Billing <billing@example.com>\n"
        "Reply-To: help@attacker.test\n"
        "Return-Path: <bounce@example.com>\n"
        "Subject: Invoice\n"
        "Message-ID: <abc@example.com>\n"
        "Received: from mx.example.com\n"
        "\nPlease review."
    )
    report = analyze_email(message, "invoice.eml")
    assert report.sender_domain == "example.com"
    assert report.received_count == 1
    assert report.source_file == "invoice.eml"
    assert any(item.code == "reply-to-domain-mismatch" for item in report.findings)


def test_extract_urls_from_plain_text_and_html():
    message = make_message(
        "From: sender@example.com\n"
        "Subject: Links\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/alternative; boundary=x\n"
        "\n--x\nContent-Type: text/plain; charset=utf-8\n\n"
        "Visit https://example.test/path.\n"
        "--x\nContent-Type: text/html; charset=utf-8\n\n"
        '<a href="https://bit.ly/example">click</a>'
        "--x--\n"
    )
    report = analyze_email(message)
    assert {item.host for item in report.urls} == {"example.test", "bit.ly"}
    assert any(item.code == "url-shortener" for item in report.findings)


def test_detect_url_ip_literal_and_userinfo():
    message = make_message(
        "From: sender@example.com\nSubject: URL\n\n"
        "https://user:pass@192.0.2.10/login"
    )
    report = analyze_email(message)
    assert report.urls[0].has_ip_literal
    assert report.urls[0].has_userinfo
    codes = {item.code for item in report.findings}
    assert "url-ip-literal" in codes
    assert "url-userinfo" in codes


def test_hash_attachment_without_executing_it():
    message = make_message(
        "From: sender@example.com\n"
        "Subject: File\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=x\n"
        "\n--x\nContent-Type: text/plain\n\nSee attached.\n"
        "--x\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="sample.bin"\n'
        "Content-Transfer-Encoding: base64\n\n"
        "aGVsbG8=\n--x--\n"
    )
    report = analyze_email(message)
    assert len(report.attachments) == 1
    assert report.attachments[0].filename == "sample.bin"
    assert report.attachments[0].size_bytes == 5
    assert report.attachments[0].sha256 == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_parse_authentication_results_as_untrusted_claims():
    message = make_message(
        "From: sender@example.com\n"
        "Authentication-Results: mx.example; spf=fail; dkim=pass; dmarc=fail\n"
        "\nMessage"
    )
    report = analyze_email(message)
    assert report.authentication_claims["spf"] == ["fail"]
    assert report.authentication_claims["dkim"] == ["pass"]
    assert report.authentication_claims["dmarc"] == ["fail"]
    assert report.risk_level in {"medium", "high", "critical"}
    assert any(item.code == "spf-authentication-failure" for item in report.findings)


def test_missing_authentication_results_is_reported():
    report = analyze_email(make_message("From: sender@example.com\n\nHello"))
    assert any(
        item.code == "authentication-results-missing"
        for item in report.findings
    )


def test_duplicate_urls_are_deduplicated():
    message = make_message(
        "From: sender@example.com\n\n"
        "https://example.test https://example.test"
    )
    report = analyze_email(message)
    assert len(report.urls) == 1



def test_detect_return_path_domain_mismatch_as_low_severity():
    message = make_message(
        "From: sender@example.com\n"
        "Return-Path: <bounce@mailer.test>\n\nHello"
    )
    report = analyze_email(message)
    finding = next(
        item for item in report.findings
        if item.code == "return-path-domain-mismatch"
    )
    assert finding.severity == "low"


def test_flag_high_risk_attachment_extension():
    message = make_message(
        "From: sender@example.com\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=x\n"
        "\n--x\nContent-Type: text/plain\n\nSee attached.\n"
        "--x\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="invoice.exe"\n'
        "Content-Transfer-Encoding: base64\n\n"
        "aGVsbG8=\n--x--\n"
    )
    report = analyze_email(message)
    assert report.attachments[0].extension == ".exe"
    assert report.attachments[0].risk == "high"
    assert any(
        item.code == "high-risk-attachment-extension"
        for item in report.findings
    )


def test_flag_macro_enabled_document_for_review():
    message = make_message(
        "From: sender@example.com\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=x\n"
        "\n--x\nContent-Type: text/plain\n\nSee attached.\n"
        "--x\nContent-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="report.docm"\n'
        "Content-Transfer-Encoding: base64\n\n"
        "aGVsbG8=\n--x--\n"
    )
    report = analyze_email(message)
    assert report.attachments[0].risk == "medium"
    assert any(
        item.code == "review-attachment-extension"
        for item in report.findings
    )


def test_detect_internationalized_domain_in_url():
    message = make_message(
        "From: sender@example.com\n\n"
        "https://раураl.example/login"
    )
    report = analyze_email(message)
    assert report.urls[0].is_idn
    assert any(item.code == "url-idn-host" for item in report.findings)



def test_detect_duplicate_critical_headers():
    message = make_message(
        "From: first@example.com\n"
        "From: second@example.com\n"
        "Subject: Duplicate sender\n\nBody"
    )
    report = analyze_email(message)
    assert "from" in report.duplicate_headers
    assert any(item.code == "duplicate-critical-header" for item in report.findings)


def test_detect_nested_mime_attachment_and_record_depth():
    message = make_message(
        "From: sender@example.com\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=outer\n\n"
        "--outer\n"
        "Content-Type: multipart/related; boundary=inner\n\n"
        "--inner\nContent-Type: text/plain\n\nNested body\n"
        "--inner\n"
        "Content-Type: application/octet-stream\n"
        'Content-Disposition: attachment; filename="nested.exe"\n'
        "Content-Transfer-Encoding: base64\n\naGVsbG8=\n"
        "--inner--\n--outer--\n"
    )
    report = analyze_email(message)
    assert report.mime_part_count >= 4
    assert report.max_mime_depth >= 2
    assert report.attachments[0].mime_depth >= 2
    assert any(item.code == "nested-attachment" for item in report.findings)


def test_report_mime_part_limit_when_structure_is_truncated(monkeypatch):
    import cybersentinel_mailsleuth.analyzer as analyzer

    monkeypatch.setattr(analyzer, "_MAX_MIME_PARTS", 2)
    message = make_message(
        "From: sender@example.com\n"
        "MIME-Version: 1.0\n"
        "Content-Type: multipart/mixed; boundary=x\n\n"
        "--x\nContent-Type: text/plain\n\nOne\n"
        "--x\nContent-Type: text/plain\n\nTwo\n"
        "--x--\n"
    )
    report = analyze_email(message)
    assert report.mime_part_limit_reached is True
    assert report.mime_part_count == 2
    assert any(item.code == "mime-part-limit-reached" for item in report.findings)


def test_detect_defanged_urls_without_rewriting_reported_value():
    message = make_message(
        "From: sender@example.com\nSubject: IOC\n\n"
        "hxxps://malicious[.]example/login and http://evil(.)test/path"
    )
    report = analyze_email(message)
    assert len(report.urls) == 2
    assert all(item.is_defanged for item in report.urls)
    assert {item.host for item in report.urls} == {"malicious.example", "evil.test"}
    assert any(item.url.startswith("hxxp") for item in report.urls)
    assert any(item.code == "defanged-url-present" for item in report.findings)


def test_detect_defanged_url_in_html_href():
    message = make_message(
        "From: sender@example.com\n"
        "MIME-Version: 1.0\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        '<a href="hxxp://phish{.}example/login">Review</a>'
    )
    report = analyze_email(message)
    assert report.urls[0].is_defanged
    assert report.urls[0].host == "phish.example"


def test_report_uses_common_cybersentinel_envelope():
    report = analyze_email(make_message("From: analyst@example.test\\n\\nHello"))
    payload = report.to_dict()
    assert payload["report_schema_version"] == "1.0"
    assert payload["report_type"] == "email_analysis"
    assert payload["tool"] == "CyberSentinel MailSleuth"
    assert payload["generated_at"]


def test_integration_report_normalizes_findings_and_observables():
    report = analyze_email(
        make_message(
            "From: sender@example.test\\nSubject: Review\\n\\n"
            "Visit https://suspicious.example.test/login"
        )
    )
    payload = report.to_integration_dict(case_id="CASE-42")
    assert payload["schema_version"] == "1.0"
    assert payload["case_id"] == "CASE-42"
    assert payload["findings"]
    assert all(
        {"rule_id", "title", "description", "severity"} <= finding.keys()
        for finding in payload["findings"]
    )
    assert {"type": "domain", "value": "suspicious.example.test"} in payload["observables"]


def test_integration_report_rejects_invalid_case_id():
    import pytest

    report = analyze_email(make_message("From: sender@example.test\\n\\nHello"))
    with pytest.raises(ValueError, match="Case ID"):
        report.to_integration_dict(case_id="  ")
