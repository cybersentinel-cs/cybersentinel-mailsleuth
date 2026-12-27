"""Command-line interface for CyberSentinel MailSleuth."""

import argparse
import json
import sys
from pathlib import Path

from cybersentinel_mailsleuth import __version__
from cybersentinel_mailsleuth.analyzer import analyze_email
from cybersentinel_mailsleuth.parser import MAX_MESSAGE_BYTES, EmailParseError, parse_email


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cs-mailsleuth",
        description="Offline suspicious email and phishing analysis.",
        epilog="Analyze only email samples you are authorized to handle.",
    )
    parser.add_argument("email_file", type=Path, help="Path to an RFC 5322 .eml file.")
    parser.add_argument(
        "--output", type=Path, help="Write the native JSON analysis to this file."
    )
    parser.add_argument(
        "--integration-output",
        type=Path,
        help="Write a normalized CyberSentinel suite integration report.",
    )
    parser.add_argument(
        "--case-id",
        help="Attach an analyst-assigned case ID to the integration report.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.case_id and not args.integration_output:
        parser.error("--case-id requires --integration-output.")

    try:
        with args.email_file.open("rb") as handle:
            raw = handle.read(MAX_MESSAGE_BYTES + 1)
    except OSError as exc:
        print(f"Error reading email sample: {exc}", file=sys.stderr)
        return 1

    try:
        message = parse_email(raw)
    except EmailParseError as exc:
        parser.error(str(exc))

    report = analyze_email(message, source_file=args.email_file.name)
    if args.output:
        try:
            rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\\n"
            args.output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"Error writing report: {exc}", file=sys.stderr)
            return 1
    elif not args.integration_output:
        rendered = json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\\n"
        sys.stdout.write(rendered)

    if args.integration_output:
        try:
            integration = report.to_integration_dict(case_id=args.case_id)
            rendered = json.dumps(integration, indent=2, ensure_ascii=False) + "\\n"
            args.integration_output.write_text(rendered, encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"Error writing integration report: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
