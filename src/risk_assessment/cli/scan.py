"""File discovery and scan-report construction for the CLI."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from risk_assessment.reporting.scan import EntityFinding, ScanReport

if TYPE_CHECKING:
    from risk_assessment.readi.analyzer import READIAnalyzer

TEXT_EXTENSIONS = {".txt", ".md", ".csv", ".json", ".tsv", ".log", ".xml", ".html", ".yaml", ".yml"}


def iter_text_files(path: Path) -> list[Path]:
    """Yield all scannable text files under ``path``.

    Args:
        path: A file or directory.  Directories are walked recursively;
            files are included only if their extension is in
            :data:`TEXT_EXTENSIONS`.

    Returns:
        Sorted list of matching file paths.
    """
    if path.is_file():
        return [path] if path.suffix.lower() in TEXT_EXTENSIONS or path.suffix == "" else []

    if not path.is_dir():
        return []

    return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in TEXT_EXTENSIONS)


def build_scan_report(files: list[Path], detection_type: str = "phi") -> ScanReport:
    """Run the analyzer over each file and build a scan report.

    Args:
        files: Files to scan.
        detection_type: ``"phi"`` or ``"pii"``.

    Returns:
        A :class:`ScanReport` with one document per file.
    """

    analyzer = _make_analyzer(detection_type)
    report = ScanReport()

    for file_path in files:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        entities = analyzer.detect(text)
        findings = [
            EntityFinding(
                entity_type=e.entity_type,
                text=text[e.start : e.end],
                start=e.start,
                end=e.end,
                confidence=e.confidence,
                sources=sorted(e.source) if e.source else [],
            )
            for e in entities
        ]
        report.add_document(str(file_path), findings)

    return report


def _make_analyzer(detection_type: str) -> READIAnalyzer:
    """Construct a READIAnalyzer for the given detection type string."""
    from risk_assessment.readi.analyzer import READIAnalyzer

    dt = READIAnalyzer.DetectionType.PII if detection_type == "pii" else READIAnalyzer.DetectionType.PHI
    return READIAnalyzer(detection_type=dt)
