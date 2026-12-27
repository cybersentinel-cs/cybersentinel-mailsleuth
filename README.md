# CyberSentinel MailSleuth

**CyberSentinel MailSleuth** is an offline suspicious email and phishing analysis toolkit for defenders, SOC analysts, and incident responders.

## Initial capabilities

- Parse RFC 5322 email messages from `.eml` files.
- Review sender, reply-to, return-path, subject, and routing headers.
- Extract URLs from plain-text and HTML message bodies without opening them.
- Inventory attachments with content type, size, SHA-256 hashes, and extension-based review indicators.
- Compare visible From and envelope Return-Path domains.
- Flag internationalized-domain URLs and potentially executable attachment extensions.
- Review SPF, DKIM, and DMARC claims in Authentication-Results headers.
- Detect duplicate critical headers, parser defects, nested MIME attachments, and truncated MIME structures.
- Identify common defanged URL forms (`hxxp://`, `hxxps://`, `[.]`, `(.)`, and `{.}`) without opening or rewriting the reported indicator.
- Record MIME part count and nesting depth in reports.
- Produce explainable findings and a heuristic risk score.
- Export the existing native JSON report or an opt-in normalized suite integration report with `--integration-output` and an optional analyst-assigned `--case-id`.

## Safety and privacy

MailSleuth is offline by design. It does not visit URLs, resolve domains, download remote content, execute attachments, or submit samples to third-party services. Authentication-Results headers are untrusted message content and are not independently verified. Treat email samples and reports as sensitive evidence.

## Installation

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
pytest
ruff check .
```

## Usage

```bash
cs-mailsleuth suspicious-message.eml
cs-mailsleuth suspicious-message.eml --output analysis.json
cs-mailsleuth suspicious-message.eml --integration-output case-report.json --case-id CASE-2026-001
```

## Suite integration

The `--integration-output` option exports the draft CyberSentinel report envelope (schema 1.0) while retaining the native MailSleuth report under `data`. The existing `--output` format is unchanged. Case IDs are analyst-assigned and are included only when explicitly supplied. The integration format is defined in the [suite integration contract](https://github.com/cybersentinel-cs/cybersentinel-loghunter/blob/main/docs/INTEGRATION_ARCHITECTURE.md) and [JSON Schema](https://github.com/cybersentinel-cs/cybersentinel-loghunter/blob/main/schemas/integration-report.schema.json).

## Analysis limits

- Maximum input size: 25 MiB.
- MIME traversal is bounded to 500 parts and attachment inventory to 100 attachments.
- The tool reports observable indicators, not a definitive phishing verdict.
- URL extraction is static; URLs are never fetched.
- Attachment hashes identify content but do not establish whether a file is malicious.
- Attachment extension labels are triage hints only; the tool does not inspect file contents or determine actual executability.
- Authentication results are parsed as claims from the message headers and may be forged.

Only analyze email samples you are authorized to handle. Follow your organization's evidence-handling, privacy, and retention procedures.

## Project status

Version 0.1.0 — Alpha. Initial offline message parsing, indicator extraction, and explainable triage.

## License

MIT. See [LICENSE](LICENSE).
