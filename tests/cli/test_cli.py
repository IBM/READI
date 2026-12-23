"""Tests for the readi CLI."""

import json
from pathlib import Path

import pytest

from risk_assessment.cli.main import build_parser, main
from risk_assessment.cli.scan import iter_text_files

# ---------------------------------------------------------------------------
# File discovery
# ---------------------------------------------------------------------------


class TestIterTextFiles:
    def test_single_file(self, tmp_path: Path):
        f = tmp_path / "doc.txt"
        f.write_text("hello")
        assert iter_text_files(f) == [f]

    def test_directory(self, tmp_path: Path):
        (tmp_path / "a.txt").write_text("a")
        (tmp_path / "b.md").write_text("b")
        (tmp_path / "c.pdf").write_text("c")
        files = iter_text_files(tmp_path)
        names = [f.name for f in files]
        assert "a.txt" in names
        assert "b.md" in names
        assert "c.pdf" not in names

    def test_recursive(self, tmp_path: Path):
        sub = tmp_path / "sub"
        sub.mkdir()
        (sub / "nested.txt").write_text("n")
        files = iter_text_files(tmp_path)
        assert any(f.name == "nested.txt" for f in files)

    def test_nonexistent(self, tmp_path: Path):
        assert iter_text_files(tmp_path / "nope") == []

    def test_unsupported_extension(self, tmp_path: Path):
        f = tmp_path / "img.png"
        f.write_bytes(b"\x89PNG")
        assert iter_text_files(f) == []


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


class TestParser:
    def test_scan_command(self, tmp_path: Path):
        parser = build_parser()
        args = parser.parse_args(["scan", str(tmp_path)])
        assert args.command == "scan"
        assert args.path == tmp_path
        assert args.format == "summary"

    def test_scan_json(self, tmp_path: Path):
        parser = build_parser()
        args = parser.parse_args(["scan", str(tmp_path), "-f", "json"])
        assert args.format == "json"

    def test_mask_command(self, tmp_path: Path):
        parser = build_parser()
        args = parser.parse_args(["mask", str(tmp_path), "--action", "synthetic"])
        assert args.command == "mask"
        assert args.action == "synthetic"

    def test_report_command(self, tmp_path: Path):
        parser = build_parser()
        args = parser.parse_args(["report", str(tmp_path), "--population-size", "10000"])
        assert args.command == "report"
        assert args.population_size == 10000

    def test_detection_type(self, tmp_path: Path):
        parser = build_parser()
        args = parser.parse_args(["scan", str(tmp_path), "-t", "pii"])
        assert args.detection_type == "pii"

    def test_missing_command(self):
        parser = build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args([])


# ---------------------------------------------------------------------------
# CLI integration (uses the real analyzer; may be slow on first run)
# ---------------------------------------------------------------------------


@pytest.fixture()
def sample_dir(tmp_path: Path) -> Path:
    """Create a directory with one text file containing obvious PII."""
    d = tmp_path / "docs"
    d.mkdir()
    (d / "note.txt").write_text(
        "Patient John Doe has email john.doe@example.com and SSN 123-45-6789. "
        "Contact him at 555-123-4567 or visit https://example.com.",
        encoding="utf-8",
    )
    return d


class TestCliIntegration:
    def test_scan_summary(self, sample_dir: Path, capsys):
        exit_code = main(["scan", str(sample_dir)])
        assert exit_code == 0
        output = capsys.readouterr().out
        assert "Scanned 1 file(s)" in output

    def test_scan_json(self, sample_dir: Path, tmp_path: Path, capsys):
        out = tmp_path / "scan.json"
        exit_code = main(["scan", str(sample_dir), "-f", "json", "-o", str(out)])
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert "schema_version" in data
        assert "documents" in data

    def test_mask_redact(self, sample_dir: Path, capsys):
        exit_code = main(["mask", str(sample_dir), "--action", "redact"])
        assert exit_code == 0
        masked = sample_dir / "note.txt.masked"
        assert masked.exists()
        original = (sample_dir / "note.txt").read_text()
        masked_text = masked.read_text()
        assert masked_text != original

    def test_report(self, sample_dir: Path, tmp_path: Path, capsys):
        out = tmp_path / "report.json"
        exit_code = main(["report", str(sample_dir), "-o", str(out)])
        assert exit_code == 0
        data = json.loads(out.read_text())
        assert "schema_version" in data
        assert data["scan"] is not None

    def test_no_files(self, tmp_path: Path, capsys):
        empty = tmp_path / "empty"
        empty.mkdir()
        exit_code = main(["scan", str(empty)])
        assert exit_code == 1
