# Changelog

All notable changes to CyberSentinel MailSleuth are documented here.

## [Unreleased]

### Added
- Opt-in normalized suite integration report export with analyst-assigned case IDs; native JSON output remains backward-compatible.

### Added
- Defanged URL recognition for common hxxp schemes and bracketed-dot notation, with normalized host analysis and original indicator preservation.
- Duplicate critical-header detection and MIME parser-defect reporting.
- Bounded MIME tree traversal with part count, nesting depth, and truncation indicators.
- Nested attachment detection and MIME depth metadata for attachment records.

## [0.1.0] - 2026-12-26

### Added
- Offline RFC 5322 email parsing with a bounded input size.
- Header review and sender/reply-to domain comparison.
- URL extraction without network access.
- Attachment metadata inventory and SHA-256 hashing.
- Untrusted SPF, DKIM, and DMARC Authentication-Results claim parsing.
- Explainable findings, heuristic risk scoring, JSON reports, and CI.
- Extension-based attachment triage, Return-Path comparison, and IDN URL indicators.
