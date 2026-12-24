"""File masking for the CLI."""

from __future__ import annotations

from pathlib import Path

from risk_assessment.cli.scan import _make_analyzer


def mask_files(
    files: list[Path],
    detection_type: str = "phi",
    action: str = "redact",
    output_dir: Path | None = None,
    *,
    play_path: Path | None = None,
    vault_path: Path | None = None,
    key_env: str | None = None,
) -> int:
    """Mask detected entities in files and write the results.

    Args:
        files: Files to mask.
        detection_type: ``"phi"`` or ``"pii"``.
        action: Masking action: ``"redact"``, ``"tag"``, or ``"synthetic"``.
        output_dir: Directory for masked files.  When ``None``, masked
            files are written next to the originals with a ``.masked``
            suffix.
        play_path: Play policy to apply instead of ``action``.
        vault_path: Vault file for policies that use the ``vault`` disguise.
        key_env: Environment variable holding a base64-encoded 256-bit key
            for keyed disguises.

    Returns:
        Number of files successfully masked.
    """
    if play_path is not None:
        return _mask_files_with_play(files, play_path, vault_path, key_env, detection_type, output_dir)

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

        _write_masked(file_path, text, output_dir)
        count += 1

    return count


def _mask_files_with_play(
    files: list[Path],
    play_path: Path,
    vault_path: Path | None,
    key_env: str | None,
    detection_type: str,
    output_dir: Path | None,
) -> int:
    from risk_assessment.masking.play import Play, PlayState, key_from_env

    bindings: dict[str, object] = {}
    if vault_path is not None:
        from risk_assessment.masking.vault import EncryptedFileVault

        bindings["vault"] = EncryptedFileVault(vault_path)
    key = key_from_env(key_env) if key_env is not None else None
    play = Play.from_file(play_path, bindings=bindings)
    state = PlayState(key=key)

    count = 0
    for file_path in files:
        text = file_path.read_text(encoding="utf-8", errors="replace")
        masked = play.run(
            text,
            metadata={"detection_type": detection_type, "source": str(file_path)},
            state=state,
            document_id=str(file_path),
        )
        _write_masked(file_path, masked, output_dir)
        count += 1
    return count


def _write_masked(file_path: Path, text: str, output_dir: Path | None) -> None:
    if output_dir is not None:
        out = output_dir / file_path.name
        output_dir.mkdir(parents=True, exist_ok=True)
    else:
        out = file_path.with_suffix(file_path.suffix + ".masked")
    out.write_text(text, encoding="utf-8")
