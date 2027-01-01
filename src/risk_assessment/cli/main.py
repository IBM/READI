"""CLI entry point and subcommand implementations."""

from __future__ import annotations

import argparse
import json
import os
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
    action_group = mask.add_mutually_exclusive_group()
    action_group.add_argument(
        "--action",
        choices=["redact", "tag", "synthetic"],
        default="redact",
        help="Masking action (default: redact)",
    )
    action_group.add_argument(
        "--play",
        type=Path,
        default=None,
        help="Play policy JSON to apply instead of --action",
    )
    mask.add_argument(
        "--vault",
        type=Path,
        default=None,
        help="Vault file for Play policies using the 'vault' disguise",
    )
    mask.add_argument(
        "--key-env",
        default=None,
        help="Environment variable with a base64-encoded 256-bit key for keyed disguises",
    )

    play = subparsers.add_parser("play", help="Validate and inspect Play policies")
    play_subparsers = play.add_subparsers(dest="play_command", required=True)
    validate = play_subparsers.add_parser("validate", help="Validate a Play policy file")
    validate.add_argument("path", type=Path, help="Play policy JSON")
    play_subparsers.add_parser("disguises", help="List built-in disguises")

    report = subparsers.add_parser("report", help="Emit a compliance report")
    _add_common_arguments(report)
    report.add_argument(
        "--population-size",
        type=int,
        default=None,
        help="Population size for uniqueness estimation (enables risk report)",
    )

    discover = subparsers.add_parser(
        "discover",
        help="Discover PII/PHI in databases and warehouses",
    )
    discover.add_argument(
        "--url",
        default=None,
        help="SQLAlchemy database URL (defaults to READI_DATABASE_URL)",
    )
    discover.add_argument("--sample-size", type=int, default=100, help="Rows sampled per table")
    discover.add_argument(
        "--sample-threshold",
        type=float,
        default=0.1,
        help="Minimum fraction of sampled values matching a PII type",
    )
    discover.add_argument("--include-schema", action="append", default=[], help="Schema pattern to include")
    discover.add_argument("--exclude-schema", action="append", default=[], help="Schema pattern to exclude")
    discover.add_argument("--include-table", action="append", default=[], help="Table pattern to include")
    discover.add_argument("--exclude-table", action="append", default=[], help="Table pattern to exclude")
    discover.add_argument(
        "--metadata-only",
        action="store_true",
        help="Classify column names without reading table rows",
    )
    discover.add_argument(
        "--rescan",
        action="store_true",
        help="Ignore incremental state and re-sample every column",
    )
    discover.add_argument("--state", type=Path, default=None, help="Incremental scan state file")
    discover.add_argument("--platform", default=None, help="DataHub platform name (defaults to dialect)")
    discover.add_argument("--environment", default="PROD", help="DataHub environment tag")
    discover.add_argument("--datahub-tags", type=Path, default=None, help="Write DataHub tags JSON")
    discover.add_argument("--amundsen-tags", type=Path, default=None, help="Write Amundsen tags JSON")
    discover.add_argument("-o", "--output", type=Path, default=None, help="Report JSON path (default: stdout)")

    ingest = subparsers.add_parser("ingest", help="Redact PII/PHI in PDF, Office, email and text documents")
    ingest_subparsers = ingest.add_subparsers(dest="ingest_command", required=True)
    ingest_redact = ingest_subparsers.add_parser("redact", help="Redact a document or directory")
    ingest_redact.add_argument("path", type=Path, help="File or directory to redact")
    ingest_redact.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output file or directory (defaults to <name>.redacted<suffix>)",
    )
    ingest_redact.add_argument(
        "-t",
        "--detection-type",
        choices=["phi", "pii"],
        default="phi",
        help="Detection type: phi (default) or pii",
    )
    ingest_redact.add_argument(
        "--action",
        choices=["redact", "tag", "synthetic"],
        default="redact",
        help="Masking action (default: redact)",
    )
    ingest_redact.add_argument(
        "--json",
        action="store_true",
        help="Emit a JSON report to stdout",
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
        if args.command == "play":
            return _cmd_play(args)
        if args.command == "discover":
            return _cmd_discover(args)
        if args.command == "ingest":
            return _cmd_ingest(args)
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
    masked_count = mask_files(
        files,
        args.detection_type,
        args.action,
        output_dir,
        play_path=args.play,
        vault_path=args.vault,
        key_env=args.key_env,
    )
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


def _cmd_discover(args: argparse.Namespace) -> int:
    """Handle the ``readi discover`` subcommand."""
    from risk_assessment.discovery import (
        DatabaseScanner,
        ScanConfig,
        to_amundsen_tags,
        to_datahub_tags,
    )

    url = args.url or os.environ.get("READI_DATABASE_URL")
    if not url:
        print("readi: --url or READI_DATABASE_URL is required", file=sys.stderr)
        return 1

    config = ScanConfig(
        sample_size=args.sample_size,
        sample_threshold=args.sample_threshold,
        include_schemas=tuple(args.include_schema),
        exclude_schemas=tuple(args.exclude_schema),
        include_tables=tuple(args.include_table),
        exclude_tables=tuple(args.exclude_table),
        metadata_only=args.metadata_only,
        rescan=args.rescan,
        state_path=args.state,
    )
    report = DatabaseScanner(url, config).scan()
    _write_json(report.to_dict(), args.output)

    if args.datahub_tags is not None:
        _write_json(
            to_datahub_tags(report, platform=args.platform, environment=args.environment),
            args.datahub_tags,
        )
    if args.amundsen_tags is not None:
        _write_json(to_amundsen_tags(report), args.amundsen_tags)
    return 0


def _cmd_ingest(args: argparse.Namespace) -> int:
    """Handle the ``readi ingest redact`` subcommand."""
    from risk_assessment.ingestion.batch import redact_path
    from risk_assessment.ingestion.redactor import AnalyzerDetector

    if args.ingest_command != "redact":
        return 1

    result = redact_path(
        args.path,
        args.output,
        detector=AnalyzerDetector(args.detection_type),
        action=args.action,
    )
    if args.json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        for document in result.documents:
            print(f"readi: redacted {document.source} -> {document.output_path}")
        for error in result.errors:
            print(f"readi: {error.path}: {error.error}", file=sys.stderr)
    return 1 if result.errors else 0


def _cmd_play(args: argparse.Namespace) -> int:
    """Handle the ``readi play`` subcommands."""
    from risk_assessment.masking.play import DisguiseRegistry, Play, PlayError

    if args.play_command == "validate":
        try:
            Play.from_file(args.path)
        except PlayError as err:
            print(f"readi: invalid Play policy: {err}", file=sys.stderr)
            return 1
        print(f"readi: {args.path} is a valid Play policy")
        return 0

    if args.play_command == "disguises":
        for name, capabilities in DisguiseRegistry.with_defaults().describe().items():
            print(
                f"{name:24} reversible={capabilities.reversible!s:5} "
                f"repeatable={capabilities.repeatable!s:5} role={capabilities.requires_role}",
            )
        return 0

    return 1


def _write_json(data: object, output: Path | None) -> None:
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
