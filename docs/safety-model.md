# Safety and Evidence-Handling Model

MailSleuth is an offline parser and triage aid.

## Network isolation

- No URL is opened or fetched.
- No DNS lookup is performed.
- No remote reputation service is contacted.
- No external resources referenced by HTML are loaded.

## Attachment handling

- Attachments are enumerated as metadata and hashed with SHA-256.
- Attachment contents are never executed, previewed, or extracted to disk.
- A digest identifies bytes; it does not prove whether an attachment is benign or malicious.

## Authentication headers

Authentication-Results and Received headers are part of the submitted message and can be forged. MailSleuth reports SPF, DKIM, and DMARC values as claims found in the sample. It does not cryptographically verify the message or establish that the headers were added by a trusted mail server.

## Risk scoring

The risk score is a transparent heuristic based on observed indicators. It is not a calibrated probability, a definitive phishing verdict, or a substitute for incident-response procedures.

## Privacy

Email samples can contain personal data, credentials, internal addresses, and confidential business information. Restrict access to samples and reports, use approved storage, and follow retention requirements.
