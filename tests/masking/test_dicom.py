"""Tests for DICOM header and burned-in pixel redaction."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from risk_assessment.classification.unstructured import Entity
from risk_assessment.masking.actions import redact_factory
from risk_assessment.masking.dicom import (
    DEFAULT_DICOM_RULES,
    DicomHeaderPolicy,
    DicomRedactionError,
    DicomRedactor,
    DicomTagAction,
    DicomTagRule,
)
from risk_assessment.masking.image import BoundingBox, OCRSpan

pydicom = pytest.importorskip("pydicom")
Dataset = pydicom.dataset.Dataset
FileMetaDataset = pydicom.dataset.FileMetaDataset
ExplicitVRLittleEndian = pydicom.uid.ExplicitVRLittleEndian
UID = pydicom.uid.UID
generate_uid = pydicom.uid.generate_uid


class FakeOCR:
    def __init__(self, spans: list[OCRSpan]) -> None:
        self._spans = spans

    def recognize(self, image: Any) -> list[OCRSpan]:
        return self._spans


def _make_dataset(*, frames: int = 1, with_pixels: bool = True) -> Dataset:
    dataset = Dataset()
    dataset.file_meta = FileMetaDataset()
    dataset.file_meta.TransferSyntaxUID = ExplicitVRLittleEndian
    dataset.file_meta.MediaStorageSOPClassUID = UID("1.2.840.10008.5.1.4.1.1.7")
    dataset.file_meta.MediaStorageSOPInstanceUID = generate_uid()
    dataset.SOPClassUID = dataset.file_meta.MediaStorageSOPClassUID
    dataset.SOPInstanceUID = dataset.file_meta.MediaStorageSOPInstanceUID
    dataset.StudyInstanceUID = generate_uid()
    dataset.SeriesInstanceUID = generate_uid()
    dataset.PatientName = "Doe^John"
    dataset.PatientID = "12345"
    dataset.PatientBirthDate = "19800101"
    dataset.InstitutionName = "Example Hospital"
    dataset.StudyDate = "20240101"
    dataset.AccessionNumber = "ACC-1"
    dataset.add_new(0x00090010, "LO", "PRIVATE")

    if with_pixels:
        dataset.Rows = 16
        dataset.Columns = 16
        dataset.SamplesPerPixel = 1
        dataset.PhotometricInterpretation = "MONOCHROME2"
        dataset.BitsAllocated = 8
        dataset.BitsStored = 8
        dataset.HighBit = 7
        dataset.PixelRepresentation = 0
        if frames > 1:
            dataset.NumberOfFrames = frames
            pixels = np.full((frames, 16, 16), 255, dtype=np.uint8)
        else:
            pixels = np.full((16, 16), 255, dtype=np.uint8)
        dataset.PixelData = pixels.tobytes()
    return dataset


def _burned_in_detector(text: str) -> list[Entity]:
    return [Entity(0, len(text), "PatientName", frozenset({"FAKE"}))]


def test_header_redaction_scrubs_phi_and_preserves_input() -> None:
    dataset = _make_dataset()
    original_uid = dataset.StudyInstanceUID

    result = DicomRedactor().redact(dataset)

    assert dataset.PatientName == "Doe^John"
    assert "PatientName" not in result.dataset
    assert result.dataset.PatientID == "ANONYMOUS"
    assert result.dataset.PatientBirthDate == ""
    assert "InstitutionName" not in result.dataset
    assert 0x00090010 not in result.dataset
    assert result.dataset.StudyInstanceUID.startswith("2.25.")
    assert result.dataset.StudyInstanceUID != original_uid
    assert result.dataset.PatientIdentityRemoved == "YES"
    assert result.dataset.DeidentificationMethod == "READI de-identification"

    changes = {change.keyword: change for change in result.header_changes}
    assert changes["PatientName"].action is DicomTagAction.REMOVE
    assert changes["StudyInstanceUID"].action is DicomTagAction.HASH
    assert "Doe^John" not in json.dumps(result.to_dict())


def test_uid_hashing_is_deterministic() -> None:
    dataset = _make_dataset()

    first = DicomRedactor().redact(dataset)
    second = DicomRedactor().redact(dataset)

    assert first.dataset.StudyInstanceUID == second.dataset.StudyInstanceUID
    assert first.dataset.SeriesInstanceUID == second.dataset.SeriesInstanceUID


def test_custom_header_policy_can_keep_tags_and_private_data() -> None:
    policy = DicomHeaderPolicy(
        rules=(DicomTagRule("PatientID", DicomTagAction.KEEP),),
        remove_private=False,
    )

    result = DicomRedactor(header_policy=policy).redact(_make_dataset())

    assert result.dataset.PatientID == "12345"
    assert result.dataset.PatientName == "Doe^John"
    assert 0x00090010 in result.dataset


def test_header_hash_rule_for_non_uid_value() -> None:
    policy = DicomHeaderPolicy(
        rules=(DicomTagRule("PatientID", DicomTagAction.HASH),),
        remove_private=False,
    )

    result = DicomRedactor(header_policy=policy).redact(_make_dataset())

    assert result.dataset.PatientID.startswith("ANON-")
    assert result.dataset.PatientID != "12345"


def test_burned_in_pixel_redaction_masks_detected_region() -> None:
    dataset = _make_dataset()
    redactor = DicomRedactor(
        redact_burned_in=True,
        ocr=FakeOCR([OCRSpan("John", BoundingBox(2, 2, 6, 6), 0.99)]),
        detector=_burned_in_detector,
        image_policy={"PatientName": redact_factory()},
    )

    result = redactor.redact(dataset)

    assert len(result.pixel_results) == 1
    assert result.pixel_results[0].entities[0].replacement == "XXX"
    pixels = result.dataset.pixel_array
    assert np.all(pixels[2:6, 2:6] == 0)
    assert pixels[0, 0] == 255
    assert np.all(dataset.pixel_array == 255)


def test_multiframe_pixel_redaction() -> None:
    dataset = _make_dataset(frames=2)
    redactor = DicomRedactor(
        redact_burned_in=True,
        ocr=FakeOCR([OCRSpan("John", BoundingBox(2, 2, 6, 6), 0.99)]),
        detector=_burned_in_detector,
    )

    result = redactor.redact(dataset)

    assert len(result.pixel_results) == 2
    assert result.dataset.pixel_array.shape == (2, 16, 16)
    assert np.all(result.dataset.pixel_array[:, 2:6, 2:6] == 0)


def test_burned_in_redaction_requires_ocr_and_detector() -> None:
    with pytest.raises(ValueError, match="requires both ocr and detector"):
        DicomRedactor(redact_burned_in=True)


def test_burned_in_redaction_without_pixel_data_raises() -> None:
    dataset = _make_dataset(with_pixels=False)
    redactor = DicomRedactor(
        redact_burned_in=True,
        ocr=FakeOCR([]),
        detector=_burned_in_detector,
    )

    with pytest.raises(DicomRedactionError, match="no PixelData"):
        redactor.redact(dataset)


def test_redact_file_roundtrip(tmp_path: Path) -> None:
    source = tmp_path / "input.dcm"
    destination = tmp_path / "redacted.dcm"
    _make_dataset().save_as(source, enforce_file_format=True)

    DicomRedactor().redact_file(source, destination)

    redacted = pydicom.dcmread(destination)
    assert "PatientName" not in redacted
    assert redacted.PatientIdentityRemoved == "YES"


def test_default_rules_include_patient_and_uid_tags() -> None:
    tags = {rule.tag for rule in DEFAULT_DICOM_RULES}

    assert {"PatientName", "PatientID", "InstitutionName", "StudyInstanceUID"} <= tags
