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
        """Convert the report into the CyberSentinel common report envelope."""
        payload = asdict(self)
        payload["report_schema_version"] = "1.0"
        payload["report_type"] = "email_analysis"
        return payload
