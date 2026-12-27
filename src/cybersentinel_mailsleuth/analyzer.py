"""Offline email indicator extraction and explainable triage."""

import hashlib
import ipaddress
import re
from email.message import EmailMessage, Message
from email.utils import parseaddr
from html.parser import HTMLParser
from itertools import islice
from pathlib import PurePosixPath
from urllib.parse import urlsplit

from cybersentinel_mailsleuth.models import (
    AttachmentIndicator,
    EmailAnalysisReport,
    Finding,
    URLIndicator,
)

_URL_PATTERN = re.compile(r"(?:https?|hxxps?)://[^\s<>\"']+", re.IGNORECASE)
_AUTH_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)
_SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly"
}
_HIGH_RISK_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".pif", ".js", ".jse", ".vbs",
    ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1", ".lnk", ".msi",
    ".jar", ".reg",
}
_MEDIUM_RISK_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm", ".iso", ".img", ".zip", ".rar", ".7z",
}
_MAX_ATTACHMENTS = 100
_MAX_MIME_PARTS = 500


class _LinkParser(HTMLParser):
    """Collect link-bearing HTML attributes without loading remote resources."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if key.lower() in {"href", "src"} and value:
                self.links.append(value)


def _address_domain(value: str) -> str | None:
    address = parseaddr(value)[1]
    if "@" not in address:
        return None
    domain = address.rsplit("@", 1)[1].strip().rstrip(".").lower()
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError:
        return domain


def _walk_mime(message: EmailMessage) -> tuple[list[tuple[Message, int]], bool]:
    """Walk MIME parts iteratively with a strict part-count bound."""
    parts: list[tuple[Message, int]] = []
    pending = [(message, 0)]
    while pending and len(parts) < _MAX_MIME_PARTS:
        part, depth = pending.pop()
        parts.append((part, depth))
        if part.is_multipart():
            remaining = _MAX_MIME_PARTS - len(parts) + 1
            children = list(islice(part.iter_parts(), remaining))
            pending.extend((child, depth + 1) for child in reversed(children))
    return parts, bool(pending)


def _normalize_defanged_url(value: str) -> tuple[str, bool]:
    """Normalize common defanged URL markers for parsing, without visiting them."""
    normalized = re.sub(r"(?i)^hxxps://", "https://", value)
    normalized = re.sub(r"(?i)^hxxp://", "http://", normalized)
    normalized = re.sub(r"(?i)\[\.\]|\(\.\)|\{\.\}", ".", normalized)
    return normalized, normalized != value


def _extract_urls(parts: list[tuple[Message, int]]) -> list[URLIndicator]:
    found: dict[str, URLIndicator] = {}
    for part, _depth in parts:
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        try:
            raw_payload = part.get_payload(decode=True)
            if raw_payload is not None and part.get_content_charset() is None:
                content = raw_payload.decode("utf-8", errors="replace")
            else:
                content = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            payload = part.get_payload(decode=True)
            if payload is None:
                raw_payload = part.get_payload()
                content = raw_payload if isinstance(raw_payload, str) else ""
            else:
                content = payload.decode(
                    part.get_content_charset() or "utf-8", errors="replace"
                )
        if not isinstance(content, str):
            continue
        candidates = _URL_PATTERN.findall(content)
        if part.get_content_type() == "text/html":
            parser = _LinkParser()
            parser.feed(content)
            candidates.extend(parser.links)
        for candidate in candidates:
            url = candidate.rstrip(".,;:!?)]}")
            if not url.lower().startswith(("http://", "https://", "hxxp://", "hxxps://")):
                continue
            normalized_url, is_defanged = _normalize_defanged_url(url)
            try:
                parsed = urlsplit(normalized_url)
                host = parsed.hostname
                has_ip = False
                is_idn = False
                if host:
                    try:
                        ipaddress.ip_address(host)
                        has_ip = True
                    except ValueError:
                        pass
                    try:
                        ascii_host = host.encode("idna").decode("ascii")
                        is_idn = ascii_host.lower() != host.lower()
                    except UnicodeError:
                        is_idn = True
                indicator = URLIndicator(
                    url=url,
                    host=host.lower() if host else None,
                    scheme=parsed.scheme.lower() or None,
                    has_ip_literal=has_ip,
                    has_userinfo=parsed.username is not None or parsed.password is not None,
                    is_shortener=(host or "").lower() in _SHORTENERS,
                    is_idn=is_idn,
                    is_defanged=is_defanged,
                )
            except ValueError:
                continue
            found.setdefault(url, indicator)
    return sorted(found.values(), key=lambda item: item.url)


def _extract_attachments(parts: list[tuple[Message, int]]) -> list[AttachmentIndicator]:
    attachments: list[AttachmentIndicator] = []
    for part, depth in parts:
        if len(attachments) >= _MAX_ATTACHMENTS:
            break
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename and part.get_content_disposition() != "attachment":
            continue
        payload = part.get_payload(decode=True) or b""
        safe_name = (filename or "unnamed-attachment").replace("\\", "/")
        extension = PurePosixPath(safe_name).suffix.lower()
        risk = (
            "high" if extension in _HIGH_RISK_EXTENSIONS
            else "medium" if extension in _MEDIUM_RISK_EXTENSIONS
            else "low"
        )
        attachments.append(
            AttachmentIndicator(
                filename=filename or "unnamed-attachment",
                content_type=part.get_content_type(),
                size_bytes=len(payload),
                sha256=hashlib.sha256(payload).hexdigest(),
                extension=extension,
                risk=risk,
                mime_depth=depth,
            )
        )
    return attachments


def _authentication_claims(message: EmailMessage) -> dict[str, list[str]]:
    claims: dict[str, list[str]] = {"spf": [], "dkim": [], "dmarc": []}
    for header in message.get_all("Authentication-Results", []):
        for method, result in _AUTH_PATTERN.findall(str(header)):
            claims[method.lower()].append(result.lower())
    return claims


def _add_finding(
    findings: list[Finding], code: str, severity: str, title: str, detail: str
) -> None:
    findings.append(Finding(code, severity, title, detail))


def analyze_email(message: EmailMessage, source_file: str = "<memory>") -> EmailAnalysisReport:
    """Analyze headers, URLs, and attachment metadata without contacting external systems."""
    sender = str(message.get("From", ""))
    reply_to = str(message.get("Reply-To", ""))
    return_path = str(message.get("Return-Path", ""))
    sender_domain = _address_domain(sender)
    reply_domain = _address_domain(reply_to)
    return_domain = _address_domain(return_path)
    claims = _authentication_claims(message)
    mime_parts, mime_limit_reached = _walk_mime(message)
    urls = _extract_urls(mime_parts)
    attachments = _extract_attachments(mime_parts)
    parser_defects = sorted({
        type(defect).__name__ for part, _depth in mime_parts for defect in part.defects
    })
    critical_headers = ("From", "Reply-To", "Return-Path", "Subject", "Message-ID", "Date")
    duplicate_headers = [
        header.lower() for header in critical_headers
        if len(message.get_all(header, [])) > 1
    ]
    findings: list[Finding] = []

    if duplicate_headers:
        _add_finding(
            findings, "duplicate-critical-header", "high",
            "Duplicate message headers detected",
            "Multiple instances were found for: " + ", ".join(duplicate_headers) + ".",
        )
    if parser_defects:
        _add_finding(
            findings, "mime-parser-defects", "medium", "MIME parsing defects detected",
            "Parser reported: " + ", ".join(parser_defects) + ". Review the raw message structure.",
        )
    if mime_limit_reached:
        _add_finding(
            findings, "mime-part-limit-reached", "medium", "MIME part limit reached",
            f"Analysis stopped after {_MAX_MIME_PARTS} MIME parts; results may be incomplete.",
        )
    if any(item.mime_depth > 1 for item in attachments):
        _add_finding(
            findings, "nested-attachment", "medium", "Nested MIME attachment detected",
            "At least one attachment is nested inside another multipart message structure.",
        )

    if sender_domain and reply_domain and sender_domain != reply_domain:
        _add_finding(
            findings,
            "reply-to-domain-mismatch",
            "medium",
            "From and Reply-To domains differ",
            f"From uses {sender_domain}, while Reply-To uses {reply_domain}.",
        )

    if sender_domain and return_domain and sender_domain != return_domain:
        _add_finding(
            findings,
            "return-path-domain-mismatch",
            "low",
            "From and Return-Path domains differ",
            "The envelope sender domain differs from the visible From domain. "
            "This can be legitimate for mailing services and should be reviewed in context.",
        )

    for method, results in claims.items():
        if "fail" in results or "permerror" in results:
            _add_finding(
                findings,
                f"{method}-authentication-failure",
                "high",
                f"{method.upper()} failure reported",
                "The message contains an Authentication-Results failure claim. "
                "This header is untrusted and was not independently verified.",
            )
        elif "softfail" in results or "temperror" in results:
            _add_finding(
                findings,
                f"{method}-authentication-warning",
                "medium",
                f"{method.upper()} warning reported",
                "The message contains a non-passing Authentication-Results claim. "
                "This header is untrusted and was not independently verified.",
            )

    if not any(claims.values()):
        _add_finding(
            findings,
            "authentication-results-missing",
            "info",
            "No Authentication-Results claims found",
            "No SPF, DKIM, or DMARC result was present in Authentication-Results headers.",
        )

    for url in urls:
        if url.has_userinfo:
            _add_finding(
                findings, "url-userinfo", "high", "URL contains user information",
                f"The URL for {url.host or 'an unknown host'} contains embedded user information."
            )
        if url.has_ip_literal:
            _add_finding(
                findings, "url-ip-literal", "medium", "URL uses an IP address",
                f"The URL uses the IP literal {url.host}.",
            )
        if url.is_idn:
            _add_finding(
                findings, "url-idn-host", "medium", "URL uses an internationalized domain",
                f"The URL host {url.host} contains non-ASCII characters.",
            )
        if url.is_defanged:
            _add_finding(
                findings, "defanged-url-present", "low", "Defanged URL indicator found",
                f"A defanged URL was found: {url.url}. It was normalized only for parsing.",
            )
        if url.is_shortener:
            _add_finding(
                findings, "url-shortener", "medium", "URL uses a link shortener",
                f"The URL uses the shortening service {url.host}.",
            )

    if urls:
        _add_finding(
            findings, "urls-present", "info", "URLs found in message",
            f"Extracted {len(urls)} unique HTTP(S) URL(s). No URL was visited.",
        )
    if attachments:
        _add_finding(
            findings, "attachments-present", "info", "Attachments present",
            f"Inventoried {len(attachments)} attachment(s); content was hashed but not executed.",
        )
    for attachment in attachments:
        if attachment.risk == "high":
            _add_finding(
                findings,
                "high-risk-attachment-extension",
                "high",
                "Potentially executable attachment type",
                f"{attachment.filename} uses the high-risk extension {attachment.extension}. "
                "The attachment was not opened or executed.",
            )
        elif attachment.risk == "medium":
            _add_finding(
                findings,
                "review-attachment-extension",
                "medium",
                "Attachment type requires review",
                f"{attachment.filename} uses the extension {attachment.extension}, "
                "which can contain macros or packaged content.",
            )

    weights = {"critical": 25, "high": 20, "medium": 10, "low": 5, "info": 0}
    score = min(100, sum(weights[item.severity] for item in findings))
    level = "critical" if score >= 70 else "high" if score >= 40 else (
        "medium" if score >= 20 else "low"
    )

    return EmailAnalysisReport(
        source_file=source_file,
        subject=str(message.get("Subject", "")),
        sender=sender,
        sender_domain=sender_domain,
        reply_to=reply_to,
        return_path=return_path,
        message_id=str(message.get("Message-ID", "")),
        date=str(message.get("Date", "")),
        received_count=len(message.get_all("Received", [])),
        authentication_claims=claims,
        urls=urls,
        attachments=attachments,
        mime_part_count=len(mime_parts),
        max_mime_depth=max((depth for _part, depth in mime_parts), default=0),
        mime_part_limit_reached=mime_limit_reached,
        parser_defects=parser_defects,
        duplicate_headers=duplicate_headers,
        findings=findings,
        risk_score=score,
        risk_level=level,
    )
