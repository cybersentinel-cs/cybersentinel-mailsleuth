"""Structured email analysis models."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone


@dataclass
class Finding:
    """One explainable email-analysis observation."""

    code: str
    severity: str
    title: str
    detail: str


@dataclass
class URLIndicator:
    """A URL extracted without contacting its destination."""

    url: str
    host: str | None
    scheme: str | None
    has_ip_literal: bool = False
    has_userinfo: bool = False
    is_shortener: bool = False
    is_idn: bool = False
    is_defanged: bool = False


@dataclass
class AttachmentIndicator:
    """Metadata and digest for an attachment; the file is never executed."""

    filename: str
    content_type: str
    size_bytes: int
    sha256: str
    extension: str = ""
    risk: str = "low"
    mime_depth: int = 0


@dataclass
class EmailAnalysisReport:
    """Complete offline email analysis report."""

    source_file: str
    subject: str
    sender: str
    sender_domain: str | None
    reply_to: str
    return_path: str
    message_id: str
    date: str
    received_count: int
    authentication_claims: dict[str, list[str]] = field(default_factory=dict)
    urls: list[URLIndicator] = field(default_factory=list)
    attachments: list[AttachmentIndicator] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    mime_part_count: int = 0
    max_mime_depth: int = 0
    mime_part_limit_reached: bool = False
    parser_defects: list[str] = field(default_factory=list)
    duplicate_headers: list[str] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "low"
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str = "CyberSentinel MailSleuth"
    version: str = "0.1.0"

    def to_dict(self) -> dict:
        """Return the existing MailSleuth report format for backward compatibility."""
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "email_analysis"
        return payload

    def to_integration_dict(self, case_id: str | None = None) -> dict:
        """Return a normalized suite report while preserving the native report in data."""
        if case_id is not None:
            if (
                not isinstance(case_id, str)
                or not case_id.strip()
                or len(case_id) > 128
                or any(ord(character) < 32 for character in case_id)
            ):
                raise ValueError("Case ID must be 1-128 printable characters.")

        severity_map = {
            "informational": "info",
            "info": "info",
            "low": "low",
            "medium": "medium",
            "moderate": "medium",
            "high": "high",
            "critical": "critical",
        }
        normalized_findings = [
            {
                "rule_id": item.code,
                "title": item.title,
                "description": item.detail,
                "severity": severity_map.get(item.severity.lower(), "unknown"),
            }
            for item in self.findings
        ]
        observables = [
            {"type": "domain", "value": item.host}
            for item in self.urls
            if item.host
        ]
        observables.extend(
            {"type": "file_hash", "value": item.sha256}
            for item in self.attachments
            if item.sha256
        )
        payload = {
            "schema_version": "1.0",
            "report_type": "email_analysis",
            "tool": self.tool,
            "tool_version": self.version,
            "generated_at": self.generated_at,
            "summary": {
                "risk_score": self.risk_score,
                "risk_level": self.risk_level,
                "finding_count": len(normalized_findings),
                "url_count": len(self.urls),
                "attachment_count": len(self.attachments),
            },
            "findings": normalized_findings,
            "provenance": {
                "execution_mode": "offline",
                "source_name": self.source_file,
            },
            "observables": observables,
            "data": self.to_dict(),
        }
        if case_id is not None:
            payload["case_id"] = case_id
        return payload
