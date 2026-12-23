"""File masking for the CLI."""

from __future__ import annotations

from pathlib import Path

from risk_assessment.cli.scan import _make_analyzer


def mask_files(
    files: list[Path],
    detection_type: str = "phi",
    action: str = "redact",
    output_dir: Path | None = None,
) -> int:
    """Mask detected entities in files and write the results.

    Args:
        files: Files to mask.
        detection_type: ``"phi"`` or ``"pii"``.
        action: Masking action: ``"redact"``, ``"tag"``, or ``"synthetic"``.
        output_dir: Directory for masked files.  When ``None``, masked
            files are written next to the originals with a ``.masked``
            suffix.

    Returns:
        Number of files successfully masked.
    """
    from risk_assessment.masking.actions import (
        redact_factory,
        synthetic_substitution_factory,
        tagging_factory,
    )

    analyzer = _make_analyzer(detection_type)

    if action == "synthetic":
        mask_fn = synthetic_substitution_factory()
    elif action == "tag":
        mask_fn = tagging_factory()
    else:
        mask_fn = redact_factory()

    count = 0
    for file_path in files:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        entities = analyzer.detect(text)

        # Apply in reverse span order to preserve offsets
        for entity in sorted(entities, key=lambda e: e.start, reverse=True):
            entity_text = text[entity.start : entity.end]
            replacement = mask_fn(entity.entity_type, entity_text)
            text = text[: entity.start] + replacement + text[entity.end :]

        if output_dir is not None:
            out = output_dir / file_path.name
            output_dir.mkdir(parents=True, exist_ok=True)
        else:
            out = file_path.with_suffix(file_path.suffix + ".masked")

        out.write_text(text, encoding="utf-8")
        count += 1

    return count
