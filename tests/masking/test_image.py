"""Tests for OCR-backed image redaction."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from risk_assessment.classification.unstructured import Entity
from risk_assessment.masking.actions import redact_factory
from risk_assessment.masking.image import (
    BoundingBox,
    ImageRedactor,
    OCRSpan,
    RapidOCRBackend,
)


class FakeOCR:
    def __init__(self, spans: list[OCRSpan]) -> None:
        self._spans = spans

    def recognize(self, image: Any) -> list[OCRSpan]:
        return self._spans


class FakeDetector:
    def __init__(self, entities: list[Entity]) -> None:
        self._entities = entities

    def __call__(self, text: str) -> list[Entity]:
        return self._entities


def _spans() -> list[OCRSpan]:
    return [
        OCRSpan("John", BoundingBox(1, 1, 5, 5), 0.99),
        OCRSpan("Doe", BoundingBox(6, 1, 10, 5), 0.98),
        OCRSpan("a@b.com", BoundingBox(1, 6, 9, 9), 0.97),
    ]


def _entities() -> list[Entity]:
    return [
        Entity(0, 8, "Person", frozenset({"FAKE"})),
        Entity(9, 16, "Email", frozenset({"FAKE"})),
    ]


def test_redacts_detected_regions_and_preserves_other_pixels() -> None:
    image = np.full((10, 20), 255, dtype=np.uint8)
    redactor = ImageRedactor(
        FakeDetector(_entities()),
        ocr=FakeOCR(_spans()),
        policy={"Person": redact_factory(), "Email": redact_factory()},
    )

    result = redactor.redact(image)

    assert result.text == "John Doe a@b.com"
    assert [entity.entity_type for entity in result.entities] == ["Person", "Email"]
    assert [entity.replacement for entity in result.entities] == ["XXX", "XXX"]
    assert result.entities[0].bbox == BoundingBox(1, 1, 10, 5)
    assert np.all(result.image[1:5, 1:10] == 0)
    assert np.all(result.image[6:9, 1:9] == 0)
    assert result.image[0, 0] == 255
    assert result.image[9, 19] == 255


def test_excluded_entity_types_are_not_masked() -> None:
    image = np.full((10, 20), 255, dtype=np.uint8)
    redactor = ImageRedactor(
        FakeDetector(_entities()),
        ocr=FakeOCR(_spans()),
        exclude_entity_types=frozenset({"Email"}),
    )

    result = redactor.redact(image)

    assert [entity.entity_type for entity in result.entities] == ["Person"]
    assert np.all(result.image[6:9, 1:9] == 255)


def test_min_confidence_filters_ocr_spans() -> None:
    spans = [
        OCRSpan("John", BoundingBox(1, 1, 5, 5), 0.5),
        OCRSpan("a@b.com", BoundingBox(1, 6, 9, 9), 0.95),
    ]
    redactor = ImageRedactor(
        FakeDetector([Entity(0, 7, "Email", frozenset({"FAKE"}))]),
        ocr=FakeOCR(spans),
        min_confidence=0.9,
    )

    result = redactor.redact(np.full((10, 20), 255, dtype=np.uint8))

    assert result.text == "a@b.com"
    assert [entity.entity_type for entity in result.entities] == ["Email"]


def test_entity_span_outside_ocr_text_raises() -> None:
    redactor = ImageRedactor(
        FakeDetector([Entity(0, 99, "Person", frozenset({"FAKE"}))]),
        ocr=FakeOCR(_spans()),
    )

    with pytest.raises(ValueError, match="outside the OCR text"):
        redactor.redact(np.full((10, 20), 255, dtype=np.uint8))


def test_pil_image_roundtrip() -> None:
    Image = pytest.importorskip("PIL.Image")
    image = Image.new("RGB", (20, 10), "white")
    redactor = ImageRedactor(FakeDetector(_entities()), ocr=FakeOCR(_spans()))

    result = redactor.redact(image)

    assert result.image.mode == "RGB"
    assert result.image.getpixel((2, 2)) == (0, 0, 0)
    assert result.image.getpixel((19, 9)) == (255, 255, 255)


def test_rapidocr_backend_parses_current_output(mocker) -> None:
    pytest.importorskip("rapidocr")
    output = SimpleNamespace(
        boxes=np.array([[[1, 1], [5, 1], [5, 5], [1, 5]]]),
        txts=("hello",),
        scores=(0.91,),
    )
    engine = mocker.Mock(return_value=output)
    mocker.patch("rapidocr.RapidOCR", return_value=engine)

    spans = RapidOCRBackend().recognize(np.zeros((8, 8), dtype=np.uint8))

    assert len(spans) == 1
    assert spans[0].text == "hello"
    assert spans[0].bbox == BoundingBox(1, 1, 5, 5)
    assert spans[0].confidence == pytest.approx(0.91)


def test_image_redaction_result_omits_text_by_default() -> None:
    redactor = ImageRedactor(FakeDetector(_entities()), ocr=FakeOCR(_spans()))

    result = redactor.redact(np.full((10, 20), 255, dtype=np.uint8))
    payload = result.to_dict()

    assert "text" not in payload
    assert payload["entities"][0]["entity_type"] == "Person"
    assert result.to_dict(include_text=True)["text"] == "John Doe a@b.com"
