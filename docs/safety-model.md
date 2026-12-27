# Safety and Evidence-Handling Model

MailSleuth is an offline parser and triage aid.

## Network isolation

- No URL is opened or fetched.
- No DNS lookup is performed.
- No remote reputation service is contacted.
- No external resources referenced by HTML are loaded.

## MIME structure handling

MIME traversal is limited to 500 parts and attachment inventory to 100 items. Reports include part count, maximum nesting depth, parser defect names, duplicate critical headers, and whether the part limit was reached. Nested attachments and duplicate critical headers are review indicators, not proof of malicious intent. A truncated report must be treated as incomplete.

## Attachment handling

- Attachments are enumerated as metadata and hashed with SHA-256.
- Attachment contents are never executed, previewed, or extracted to disk.
- A digest identifies bytes; it does not prove whether an attachment is benign or malicious.
- Extension-based risk labels are static heuristics. Filenames can be misleading, and the actual content is not inspected.

## Authentication headers

Authentication-Results, Received, and Return-Path headers are part of the submitted message and can be forged. A From/Return-Path mismatch is a low-severity review hint because legitimate mailing systems often use separate envelope domains. MailSleuth reports SPF, DKIM, and DMARC values as claims found in the sample. It does not cryptographically verify the message or establish that the headers were added by a trusted mail server.

## Risk scoring

The risk score is a transparent heuristic based on observed indicators. It is not a calibrated probability, a definitive phishing verdict, or a substitute for incident-response procedures.

## Privacy

Email samples can contain personal data, credentials, internal addresses, and confidential business information. Restrict access to samples and reports, use approved storage, and follow retention requirements.
