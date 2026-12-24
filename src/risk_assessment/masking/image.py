"""OCR-backed image redaction using the existing entity and action model.

The module is intentionally independent of any OCR engine.  An
:class:`OCRBackend` returns text spans with bounding boxes; a detector maps
the reconstructed text to :class:`~risk_assessment.classification.unstructured.Entity`
objects; and the existing masking actions decide the replacement recorded for
each region.  Pixels covered by a detected entity are redacted.

Install the optional dependencies with::

    pip install "readi-privacy[image]"

The default OCR backend uses RapidOCR with ONNX Runtime.  A custom backend can
be supplied for testing or for a different OCR engine.
"""

from __future__ import annotations

import io
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

import numpy as np
from numpy.typing import NDArray

from risk_assessment.classification.unstructured import Entity
from risk_assessment.masking.actions import redact_factory

if TYPE_CHECKING:
    from PIL import Image as PILImageModule
else:
    try:
        from PIL import Image as PILImageModule
    except ImportError:
        PILImageModule = None


@dataclass(frozen=True, slots=True)
class BoundingBox:
    """Axis-aligned pixel region using half-open ``(x0, y0, x1, y1)`` bounds."""

    x0: int
    y0: int
    x1: int
    y1: int

    def __post_init__(self) -> None:
        if self.x0 < 0 or self.y0 < 0:
            raise ValueError("bounding box coordinates must be non-negative")
        if self.x1 <= self.x0 or self.y1 <= self.y0:
            raise ValueError("bounding box must have positive width and height")

    @property
    def width(self) -> int:
        """Width in pixels."""
        return self.x1 - self.x0

    @property
    def height(self) -> int:
        """Height in pixels."""
        return self.y1 - self.y0

    def union(self, other: BoundingBox) -> BoundingBox:
        """Return the smallest box containing both regions."""
        return BoundingBox(
            min(self.x0, other.x0),
            min(self.y0, other.y0),
            max(self.x1, other.x1),
            max(self.y1, other.y1),
        )

    def clamp(self, width: int, height: int) -> BoundingBox | None:
        """Clip to an image of ``width`` x ``height``, or return ``None``."""
        x0 = min(max(self.x0, 0), width)
        y0 = min(max(self.y0, 0), height)
        x1 = min(max(self.x1, 0), width)
        y1 = min(max(self.y1, 0), height)
        if x1 <= x0 or y1 <= y0:
            return None
        return BoundingBox(x0, y0, x1, y1)

    def as_tuple(self) -> tuple[int, int, int, int]:
        """Return ``(x0, y0, x1, y1)``."""
        return self.x0, self.y0, self.x1, self.y1

    def to_dict(self) -> dict[str, int]:
        """Serialise to a JSON-compatible dictionary."""
        return {"x0": self.x0, "y0": self.y0, "x1": self.x1, "y1": self.y1}


@dataclass(frozen=True, slots=True)
class OCRSpan:
    """One OCR text fragment and its pixel location."""

    text: str
    bbox: BoundingBox
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-compatible dictionary."""
        return {"text": self.text, "bbox": self.bbox.to_dict(), "confidence": self.confidence}


@dataclass(frozen=True, slots=True)
class ImageEntity:
    """A detected entity, its pixel region, and the action's replacement."""

    entity: Entity
    bbox: BoundingBox
    replacement: str

    @property
    def entity_type(self) -> str:
        """Entity type of the wrapped detection."""
        return self.entity.entity_type

    def to_dict(self) -> dict[str, Any]:
        """Serialise without the original OCR text."""
        return {
            "entity_type": self.entity.entity_type,
            "start": self.entity.start,
            "end": self.entity.end,
            "confidence": self.entity.confidence,
            "source": sorted(self.entity.source),
            "bbox": self.bbox.to_dict(),
            "replacement": self.replacement,
        }


@dataclass(frozen=True, slots=True)
class ImageRedactionResult:
    """Redacted image plus the regions that were masked."""

    image: Any
    text: str
    entities: tuple[ImageEntity, ...]

    @property
    def regions(self) -> tuple[BoundingBox, ...]:
        """Pixel regions masked in the image."""
        return tuple(entity.bbox for entity in self.entities)

    def to_dict(self, *, include_text: bool = False) -> dict[str, Any]:
        """Serialise metadata, optionally including the sensitive OCR text."""
        payload: dict[str, Any] = {
            "entities": [entity.to_dict() for entity in self.entities],
            "regions": [region.to_dict() for region in self.regions],
        }
        if include_text:
            payload["text"] = self.text
        return payload


@runtime_checkable
class OCRBackend(Protocol):
    """OCR engine contract used by :class:`ImageRedactor`."""

    def recognize(self, image: Any) -> Sequence[OCRSpan]:
        """Return text spans and bounding boxes for *image*."""
        raise NotImplementedError()


class RapidOCRBackend:
    """OCR backend backed by RapidOCR and ONNX Runtime."""

    def __init__(self, **engine_kwargs: Any) -> None:
        try:
            from rapidocr import RapidOCR
        except ImportError as err:
            raise ImportError(
                'RapidOCR is required for image redaction. Install it with: pip install "readi-privacy[image]"'
            ) from err
        self._engine = RapidOCR(**engine_kwargs)

    def recognize(self, image: Any) -> Sequence[OCRSpan]:
        """Run RapidOCR and normalize its output to :class:`OCRSpan` objects."""
        return _parse_rapidocr_result(self._engine(image))


class ImageRedactor:
    """Detect entities in OCR text and redact their pixel regions.

    Args:
        detector: Callable returning entities for the reconstructed OCR text.
        ocr: OCR backend producing text spans and bounding boxes.
        policy: Optional mapping from entity type to an existing masking action.
        default_action: Action used for entity types absent from ``policy``.
        mask_value: Pixel value written into redacted regions.  Defaults to 0
            (black for the supported image modes).
        min_confidence: Minimum OCR confidence for a span to be used.
        exclude_entity_types: Entity types to leave unmasked.
    """

    def __init__(
        self,
        detector: Callable[[str], Sequence[Entity]],
        *,
        ocr: OCRBackend,
        policy: Mapping[str, Callable[[str, str], str]] | None = None,
        default_action: Callable[[str, str], str] | None = None,
        mask_value: int = 0,
        min_confidence: float = 0.0,
        exclude_entity_types: frozenset[str] = frozenset(),
    ) -> None:
        self.detector = detector
        self.ocr = ocr
        self.policy = dict(policy or {})
        self.default_action = default_action if default_action is not None else redact_factory()
        self.mask_value = mask_value
        self.min_confidence = min_confidence
        self.exclude_entity_types = exclude_entity_types

    def redact(self, image: Any) -> ImageRedactionResult:
        """Redact a PIL image, numpy array, path, or encoded image bytes."""
        if isinstance(image, np.ndarray):
            return self.redact_array(image)
        if isinstance(image, (str, Path)):
            self._require_pillow()
            with PILImageModule.open(image) as opened:
                return self._redact_pil(opened)
        if isinstance(image, bytes):
            self._require_pillow()
            with PILImageModule.open(io.BytesIO(image)) as opened:
                return self._redact_pil(opened)
        if PILImageModule is not None and isinstance(image, PILImageModule.Image):
            return self._redact_pil(image)
        raise TypeError("image must be a numpy array, PIL image, path, or encoded bytes")

    def redact_array(self, image: NDArray[Any]) -> ImageRedactionResult:
        """Redact a 2-D grayscale or 3-D color numpy array."""
        if image.ndim not in (2, 3):
            raise ValueError("image array must be 2-D grayscale or 3-D color")

        array = np.array(image, copy=True)
        spans = tuple(
            span for span in self.ocr.recognize(array) if span.text and span.confidence >= self.min_confidence
        )
        text, ranges = self._join_spans(spans)
        regions: list[ImageEntity] = []

        for entity in self.detector(text):
            if entity.entity_type in self.exclude_entity_types:
                continue
            if entity.start < 0 or entity.end > len(text) or entity.start >= entity.end:
                raise ValueError(f"Entity span {entity.start}:{entity.end} is outside the OCR text")

            overlapping = [span for start, end, span in ranges if entity.start < end and entity.end > start]
            if not overlapping:
                continue

            bbox = overlapping[0].bbox
            for span in overlapping[1:]:
                bbox = bbox.union(span.bbox)
            clamped = bbox.clamp(array.shape[1], array.shape[0])
            if clamped is None:
                continue

            entity_text = text[entity.start : entity.end]
            action = self.policy.get(entity.entity_type, self.default_action)
            replacement = action(entity.entity_type, entity_text)
            self._mask(array, clamped)
            regions.append(ImageEntity(entity=entity, bbox=clamped, replacement=replacement))

        return ImageRedactionResult(image=array, text=text, entities=tuple(regions))

    @staticmethod
    def _join_spans(spans: Sequence[OCRSpan]) -> tuple[str, list[tuple[int, int, OCRSpan]]]:
        parts: list[str] = []
        ranges: list[tuple[int, int, OCRSpan]] = []
        cursor = 0
        for span in spans:
            if parts:
                parts.append(" ")
                cursor += 1
            start = cursor
            parts.append(span.text)
            cursor += len(span.text)
            ranges.append((start, cursor, span))
        return "".join(parts), ranges

    def _mask(self, array: NDArray[Any], bbox: BoundingBox) -> None:
        array[bbox.y0 : bbox.y1, bbox.x0 : bbox.x1] = self.mask_value

    def _redact_pil(self, image: Any) -> ImageRedactionResult:
        self._require_pillow()
        converted = image
        if converted.mode not in {"L", "RGB", "RGBA"}:
            converted = converted.convert("RGBA" if "A" in converted.getbands() else "RGB")
        array = np.array(converted)
        result = self.redact_array(array)
        return ImageRedactionResult(
            image=PILImageModule.fromarray(result.image, mode=converted.mode),
            text=result.text,
            entities=result.entities,
        )

    @staticmethod
    def _require_pillow() -> None:
        if PILImageModule is None:
            raise ImportError(
                'Pillow is required for PIL image support. Install it with: pip install "readi-privacy[image]"'
            )


def _bbox_from_points(points: Any) -> BoundingBox:
    coordinates = np.asarray(points, dtype=float).reshape(-1, 2)
    x0 = int(np.floor(coordinates[:, 0].min()))
    y0 = int(np.floor(coordinates[:, 1].min()))
    x1 = int(np.ceil(coordinates[:, 0].max()))
    y1 = int(np.ceil(coordinates[:, 1].max()))
    return BoundingBox(x0, y0, max(x0 + 1, x1), max(y0 + 1, y1))


def _parse_rapidocr_result(result: Any) -> tuple[OCRSpan, ...]:
    """Normalize current and legacy RapidOCR result shapes."""
    if result is None:
        return ()

    if isinstance(result, tuple):
        entries = result[0] if result else ()
        if not entries:
            return ()
        return tuple(OCRSpan(str(text), _bbox_from_points(box), float(score)) for box, text, score in entries)

    boxes = getattr(result, "boxes", None)
    texts = getattr(result, "txts", None) or ()
    scores = getattr(result, "scores", None) or ()
    if boxes is None:
        return ()

    spans: list[OCRSpan] = []
    for index, text in enumerate(texts):
        score = scores[index] if index < len(scores) else 1.0
        spans.append(OCRSpan(str(text), _bbox_from_points(boxes[index]), float(score)))
    return tuple(spans)


__all__ = [
    "BoundingBox",
    "ImageEntity",
    "ImageRedactionResult",
    "ImageRedactor",
    "OCRBackend",
    "OCRSpan",
    "RapidOCRBackend",
]
