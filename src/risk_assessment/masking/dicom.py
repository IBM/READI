"""DICOM header and burned-in pixel redaction.

Header scrubbing follows the spirit of the DICOM PS3.15 de-identification
profiles: configurable tag actions, private-tag removal, and deterministic UID
replacement so study/series relationships survive.  Burned-in pixel text is
redacted through the same OCR/entity pipeline as
:mod:`risk_assessment.masking.image`.

Install the optional dependencies with::

    pip install "readi-privacy[dicom]"

Add the ``image`` extra as well when burned-in annotation redaction is needed.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING, Any

from risk_assessment.classification.unstructured import Entity
from risk_assessment.masking.image import (
    ImageRedactionResult,
    ImageRedactor,
    OCRBackend,
)

if TYPE_CHECKING:
    from pydicom.dataset import Dataset
else:
    Dataset = Any

try:
    from pydicom.datadict import keyword_for_tag, tag_for_keyword
    from pydicom.tag import Tag
except ImportError:
    keyword_for_tag = None
    tag_for_keyword = None
    Tag = None


class DicomRedactionError(RuntimeError):
    """Raised when a DICOM object cannot be redacted safely."""


class DicomTagAction(Enum):
    """Action applied to a DICOM header element."""

    REMOVE = "remove"
    EMPTY = "empty"
    REPLACE = "replace"
    HASH = "hash"
    KEEP = "keep"


@dataclass(frozen=True, slots=True)
class DicomTagRule:
    """Redaction rule for one DICOM tag or keyword."""

    tag: str
    action: DicomTagAction
    replacement: Any = None
    entity_type: str | None = None


@dataclass(frozen=True, slots=True)
class DicomTagChange:
    """A header change, recorded without the original sensitive value."""

    tag: str
    keyword: str
    action: DicomTagAction
    entity_type: str

    def to_dict(self) -> dict[str, str]:
        """Serialise to a JSON-compatible dictionary."""
        return {
            "tag": self.tag,
            "keyword": self.keyword,
            "action": self.action.value,
            "entity_type": self.entity_type,
        }


DEFAULT_DICOM_RULES: tuple[DicomTagRule, ...] = (
    DicomTagRule("PatientName", DicomTagAction.REMOVE),
    DicomTagRule("PatientID", DicomTagAction.REPLACE, "ANONYMOUS"),
    DicomTagRule("PatientBirthDate", DicomTagAction.EMPTY),
    DicomTagRule("PatientAddress", DicomTagAction.REMOVE),
    DicomTagRule("PatientTelephoneNumbers", DicomTagAction.REMOVE),
    DicomTagRule("PatientMotherBirthName", DicomTagAction.REMOVE),
    DicomTagRule("OtherPatientIDs", DicomTagAction.REMOVE),
    DicomTagRule("OtherPatientNames", DicomTagAction.REMOVE),
    DicomTagRule("InstitutionName", DicomTagAction.REMOVE),
    DicomTagRule("InstitutionAddress", DicomTagAction.REMOVE),
    DicomTagRule("ReferringPhysicianName", DicomTagAction.REMOVE),
    DicomTagRule("PerformingPhysicianName", DicomTagAction.REMOVE),
    DicomTagRule("OperatorsName", DicomTagAction.REMOVE),
    DicomTagRule("AccessionNumber", DicomTagAction.EMPTY),
    DicomTagRule("StudyID", DicomTagAction.EMPTY),
    DicomTagRule("StudyDate", DicomTagAction.EMPTY),
    DicomTagRule("SeriesDate", DicomTagAction.EMPTY),
    DicomTagRule("AcquisitionDate", DicomTagAction.EMPTY),
    DicomTagRule("ContentDate", DicomTagAction.EMPTY),
    DicomTagRule("StudyTime", DicomTagAction.EMPTY),
    DicomTagRule("SeriesTime", DicomTagAction.EMPTY),
    DicomTagRule("AcquisitionTime", DicomTagAction.EMPTY),
    DicomTagRule("ContentTime", DicomTagAction.EMPTY),
    DicomTagRule("StudyDescription", DicomTagAction.REMOVE),
    DicomTagRule("SeriesDescription", DicomTagAction.REMOVE),
    DicomTagRule("ProtocolName", DicomTagAction.REMOVE),
    DicomTagRule("ImageComments", DicomTagAction.REMOVE),
    DicomTagRule("DeviceSerialNumber", DicomTagAction.REMOVE),
    DicomTagRule("StationName", DicomTagAction.REMOVE),
    DicomTagRule("StudyInstanceUID", DicomTagAction.HASH),
    DicomTagRule("SeriesInstanceUID", DicomTagAction.HASH),
    DicomTagRule("SOPInstanceUID", DicomTagAction.HASH),
    DicomTagRule("FrameOfReferenceUID", DicomTagAction.HASH),
)


@dataclass(frozen=True, slots=True)
class DicomHeaderPolicy:
    """Configurable DICOM header de-identification policy."""

    rules: tuple[DicomTagRule, ...] = DEFAULT_DICOM_RULES
    remove_private: bool = True

    def apply(self, dataset: Dataset) -> tuple[DicomTagChange, ...]:
        """Apply the policy to *dataset* in place and return the changes."""
        _require_pydicom()
        assert keyword_for_tag is not None
        changes: list[DicomTagChange] = []
        for rule in self.rules:
            tag = _resolve_tag(rule.tag)
            if tag not in dataset:
                continue
            keyword = keyword_for_tag(tag) or rule.tag
            entity_type = rule.entity_type or keyword
            element = dataset[tag]

            if rule.action is DicomTagAction.REMOVE:
                del dataset[tag]
            elif rule.action is DicomTagAction.EMPTY:
                element.value = ""
            elif rule.action is DicomTagAction.REPLACE:
                element.value = rule.replacement if rule.replacement is not None else "ANONYMOUS"
            elif rule.action is DicomTagAction.HASH:
                element.value = _hash_element(element)
            elif rule.action is DicomTagAction.KEEP:
                pass

            changes.append(
                DicomTagChange(
                    tag=str(tag),
                    keyword=keyword,
                    action=rule.action,
                    entity_type=entity_type,
                )
            )

        if self.remove_private:
            dataset.remove_private_tags()
        return tuple(changes)


@dataclass(frozen=True, slots=True)
class DicomRedactionResult:
    """Redacted DICOM dataset and metadata about the changes."""

    dataset: Any
    header_changes: tuple[DicomTagChange, ...]
    pixel_results: tuple[ImageRedactionResult, ...] = ()

    def to_dict(self, *, include_text: bool = False) -> dict[str, Any]:
        """Serialise metadata, optionally including sensitive OCR text."""
        payload: dict[str, Any] = {
            "header_changes": [change.to_dict() for change in self.header_changes],
            "pixel_results": [result.to_dict(include_text=include_text) for result in self.pixel_results],
        }
        return payload


class DicomRedactor:
    """Scrub DICOM header fields and optionally redact burned-in pixels.

    Args:
        header_policy: Header de-identification policy.  Defaults to
            :data:`DEFAULT_DICOM_RULES`.
        ocr: OCR backend used when ``redact_burned_in`` is true.
        detector: Entity detector used when ``redact_burned_in`` is true.
        image_policy: Optional entity-type to masking-action mapping for
            burned-in text.
        default_image_action: Fallback action for burned-in entities.
        mask_value: Pixel value written into redacted regions.
        min_confidence: Minimum OCR confidence for burned-in text.
        exclude_entity_types: Entity types to leave unmasked in pixels.
        redact_burned_in: Whether to OCR and redact pixel data.  Requires
            both ``ocr`` and ``detector``.
    """

    def __init__(
        self,
        *,
        header_policy: DicomHeaderPolicy | None = None,
        ocr: OCRBackend | None = None,
        detector: Callable[[str], Sequence[Entity]] | None = None,
        image_policy: dict[str, Callable[[str, str], str]] | None = None,
        default_image_action: Callable[[str, str], str] | None = None,
        mask_value: int = 0,
        min_confidence: float = 0.0,
        exclude_entity_types: frozenset[str] = frozenset(),
        redact_burned_in: bool = False,
    ) -> None:
        _require_pydicom()
        if redact_burned_in and (ocr is None or detector is None):
            raise ValueError("redact_burned_in requires both ocr and detector")

        self.header_policy = header_policy if header_policy is not None else DicomHeaderPolicy()
        self._image_redactor: ImageRedactor | None = None
        if redact_burned_in:
            assert ocr is not None and detector is not None
            self._image_redactor = ImageRedactor(
                detector=detector,
                ocr=ocr,
                policy=image_policy,
                default_action=default_image_action,
                mask_value=mask_value,
                min_confidence=min_confidence,
                exclude_entity_types=exclude_entity_types,
            )

    def redact(self, dataset: Dataset) -> DicomRedactionResult:
        """Return a redacted copy of *dataset*."""
        _require_pydicom()
        redacted = copy.deepcopy(dataset)
        header_changes = self.header_policy.apply(redacted)
        pixel_results: list[ImageRedactionResult] = []

        if self._image_redactor is not None:
            if "PixelData" not in redacted:
                raise DicomRedactionError("Burned-in redaction requested but the dataset has no PixelData")
            try:
                pixels = redacted.pixel_array
            except Exception as err:
                raise DicomRedactionError(f"Unable to decode DICOM pixel data: {err}") from err

            frames = self._split_frames(redacted, pixels)
            masked_frames = []
            for frame in frames:
                result = self._image_redactor.redact_array(frame)
                pixel_results.append(result)
                masked_frames.append(result.image)
            masked = masked_frames[0] if len(masked_frames) == 1 else _stack_frames(masked_frames)
            redacted.PixelData = _to_bytes(masked)

        redacted.PatientIdentityRemoved = "YES"
        redacted.DeidentificationMethod = "READI de-identification"
        return DicomRedactionResult(
            dataset=redacted,
            header_changes=header_changes,
            pixel_results=tuple(pixel_results),
        )

    def redact_file(self, source: str | Path, destination: str | Path) -> DicomRedactionResult:
        """Read, redact, and write a DICOM file."""
        _require_pydicom()
        from pydicom import dcmread

        result = self.redact(dcmread(source))
        result.dataset.save_as(destination, enforce_file_format=True)
        return result

    @staticmethod
    def _split_frames(dataset: Dataset, pixels: Any) -> list[Any]:
        frame_count = int(getattr(dataset, "NumberOfFrames", 1) or 1)
        if frame_count == 1 and getattr(pixels, "ndim", 0) == 4:
            frame_count = int(pixels.shape[0])
        if frame_count > 1:
            if pixels.ndim < 3:
                raise DicomRedactionError("Multi-frame pixel data has an unexpected shape")
            return [pixels[index] for index in range(frame_count)]
        return [pixels]


def _resolve_tag(tag: str) -> Any:
    _require_pydicom()
    assert Tag is not None and tag_for_keyword is not None
    if "," in tag:
        return Tag(tag)
    resolved = tag_for_keyword(tag)
    if resolved is None:
        raise ValueError(f"Unknown DICOM tag or keyword: {tag!r}")
    return Tag(resolved)


def _hash_element(element: Any) -> str:
    value = str(element.value)
    if getattr(element, "VR", None) == "UI":
        return _hash_uid(value)
    return _hash_text(value)


def _hash_uid(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).digest()
    return f"2.25.{int.from_bytes(digest[:16], 'big')}"


def _hash_text(value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest().upper()
    return f"ANON-{digest[:12]}"


def _stack_frames(frames: Sequence[Any]) -> Any:
    import numpy as np

    return np.stack(frames)


def _to_bytes(array: Any) -> bytes:
    import numpy as np

    return np.ascontiguousarray(array).tobytes()


def _require_pydicom() -> None:
    if Tag is None or keyword_for_tag is None or tag_for_keyword is None:
        raise ImportError(
            'pydicom is required for DICOM redaction. Install it with: pip install "readi-privacy[dicom]"'
        )


__all__ = [
    "DEFAULT_DICOM_RULES",
    "DicomHeaderPolicy",
    "DicomRedactionError",
    "DicomRedactionResult",
    "DicomRedactor",
    "DicomTagAction",
    "DicomTagChange",
    "DicomTagRule",
]
