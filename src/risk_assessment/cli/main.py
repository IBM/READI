"""CLI entry point and subcommand implementations."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from risk_assessment.cli.mask import mask_files
from risk_assessment.cli.report import build_compliance_report
from risk_assessment.cli.scan import build_scan_report, iter_text_files


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    """Add arguments shared by all subcommands."""
    parser.add_argument("path", type=Path, help="File or directory to process")
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output file (defaults to stdout for JSON, <path>.masked for mask)",
    )
    parser.add_argument(
        "-t",
        "--detection-type",
        choices=["phi", "pii"],
        default="phi",
        help="Detection type: phi (default) or pii",
    )


def build_parser() -> argparse.ArgumentParser:
    """Construct the argument parser for the readi CLI."""
    parser = argparse.ArgumentParser(
        prog="readi",
        description="READI: batch PII/PHI scanning, masking and risk reporting",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="Detect PII/PHI in files")
    _add_common_arguments(scan)
    scan.add_argument(
        "-f",
        "--format",
        choices=["json", "summary"],
        default="summary",
        help="Output format (default: summary)",
    )

    mask = subparsers.add_parser("mask", help="Apply masking to detected entities")
    _add_common_arguments(mask)
    mask.add_argument(
        "--action",
        choices=["redact", "tag", "synthetic"],
        default="redact",
        help="Masking action (default: redact)",
    )

    report = subparsers.add_parser("report", help="Emit a compliance report")
    _add_common_arguments(report)
    report.add_argument(
        "--population-size",
        type=int,
        default=None,
        help="Population size for uniqueness estimation (enables risk report)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.

    Args:
        argv: Command-line arguments (defaults to ``sys.argv[1:]``).

    Returns:
        Process exit code (0 on success, 1 on error).
    """
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scan":
            return _cmd_scan(args)
        if args.command == "mask":
            return _cmd_mask(args)
        if args.command == "report":
            return _cmd_report(args)
    except Exception as e:
        print(f"readi: error: {e}", file=sys.stderr)
        return 1

    parser.print_help()
    return 1


def _cmd_scan(args: argparse.Namespace) -> int:
    """Handle the ``readi scan`` subcommand."""
    files = list(iter_text_files(args.path))
    if not files:
        print(f"readi: no text files found in {args.path}", file=sys.stderr)
        return 1

    report = build_scan_report(files, args.detection_type)

    if args.format == "json":
        _write_json(report.to_dict(), args.output)
    else:
        _print_summary(report, files)

    return 0


def _cmd_mask(args: argparse.Namespace) -> int:
    """Handle the ``readi mask`` subcommand."""
    files = list(iter_text_files(args.path))
    if not files:
        print(f"readi: no text files found in {args.path}", file=sys.stderr)
        return 1

    output_dir = args.output if args.output is not None else None
    masked_count = mask_files(files, args.detection_type, args.action, output_dir)
    print(f"readi: masked {masked_count} file(s)")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    """Handle the ``readi report`` subcommand."""
    files = list(iter_text_files(args.path))
    if not files:
        print(f"readi: no text files found in {args.path}", file=sys.stderr)
        return 1

    report = build_compliance_report(files, args.detection_type, args.population_size)
    _write_json(report.to_dict(), args.output)
    return 0


def _write_json(data: dict, output: Path | None) -> None:
    """Write JSON to a file or stdout."""
    text = json.dumps(data, indent=2, default=str)
    if output is not None:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
        print(f"readi: wrote {output}")
    else:
        print(text)


def _print_summary(report, files: list[Path]) -> None:
    """Print a human-readable summary to stdout."""
    print(f"Scanned {len(files)} file(s)\n")

    if not report.documents:
        print("No entities detected.")
        return

    for doc in report.documents:
        if not doc.entity_counts:
            continue
        print(f"  {doc.document_id}:")
        for entity_type, count in doc.entity_counts.items():
            print(f"    {entity_type}: {count}")
        print()

    total = sum(len(d.entities) for d in report.documents)
    print(f"Total: {total} entit(ies) across {len(report.documents)} document(s)")
