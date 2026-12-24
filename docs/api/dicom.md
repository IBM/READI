# DICOM redaction

`risk_assessment.masking.dicom` scrubs DICOM header fields and, optionally,
burned-in pixel text. Header rules follow the spirit of the DICOM PS3.15
basic de-identification profile and are configurable.

Install the optional dependency:

```bash
pip install "readi-privacy[dicom]"
```

Add the `image` extra when burned-in annotation redaction is needed:

```bash
pip install "readi-privacy[dicom,image]"
```

## Header-only redaction

```python
from risk_assessment.masking.dicom import DicomRedactor

redactor = DicomRedactor()
result = redactor.redact_file("input.dcm", "redacted.dcm")

for change in result.header_changes:
    print(change.keyword, change.action.value)
```

The input dataset is not mutated; `result.dataset` is a redacted copy.
`redact(dataset)` is available when the dataset is already in memory.

Default header behavior includes:

| Data | Default action |
|------|----------------|
| Patient name, address, phone, institution, physician, and free-text description tags | Remove |
| Patient ID | Replace with `ANONYMOUS` |
| Birth, study, series, acquisition, and content dates/times | Empty |
| Study, series, SOP instance, and frame-of-reference UIDs | Deterministic `2.25.*` hash |
| Private tags | Remove |

The redactor also sets `PatientIdentityRemoved=YES` and a
`DeidentificationMethod` value. UID hashing preserves equality relationships
without retaining the original UID.

## Burned-in pixel redaction

```python
from risk_assessment.masking.actions import redact_factory
from risk_assessment.masking.dicom import DicomRedactor
from risk_assessment.masking.image import RapidOCRBackend
from risk_assessment.readi.analyzer import READIAnalyzer

analyzer = READIAnalyzer()
redactor = DicomRedactor(
    redact_burned_in=True,
    ocr=RapidOCRBackend(),
    detector=analyzer.detect,
    image_policy={"Person": redact_factory(), "PatientName": redact_factory()},
)
result = redactor.redact_file("input.dcm", "redacted.dcm")
```

Multi-frame grayscale and color pixel data are processed frame by frame.
Compressed transfer syntaxes require a compatible pydicom pixel-data handler.

## Custom header policy

```python
from risk_assessment.masking.dicom import (
    DicomHeaderPolicy,
    DicomRedactor,
    DicomTagAction,
    DicomTagRule,
)

policy = DicomHeaderPolicy(
    rules=(
        DicomTagRule("PatientID", DicomTagAction.KEEP),
        DicomTagRule("PatientName", DicomTagAction.REPLACE, "ANONYMOUS"),
    ),
    remove_private=False,
)
result = DicomRedactor(header_policy=policy).redact(dataset)
```

## Limitations

This is a configurable de-identification aid, not a certification of DICOM
PS3.15 conformance. Review the selected profile, retained tags, and downstream
requirements before using it on clinical data.

Burned-in redaction only masks regions found by the OCR/detector pipeline. It
does not prove that all burned-in text was removed, and
`BurnedInAnnotation` is intentionally left unchanged; verify the output and
update that tag according to your local policy.
