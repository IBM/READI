# Image redaction

`risk_assessment.masking.image` redacts PII regions in screenshots and scans.
OCR produces text spans with bounding boxes, a detector maps the reconstructed
text to READI `Entity` objects, and the existing masking actions decide the
replacement recorded for each region. Pixels covered by a detected entity are
masked.

Install the optional dependencies:

```bash
pip install "readi-privacy[image]"
```

This installs RapidOCR, ONNX Runtime, and Pillow. The first OCR run may download
model artifacts.

## Basic usage

```python
from risk_assessment.masking.actions import redact_factory, tagging_factory
from risk_assessment.masking.image import ImageRedactor, RapidOCRBackend
from risk_assessment.readi.analyzer import READIAnalyzer

analyzer = READIAnalyzer()
redactor = ImageRedactor(
    analyzer.detect,
    ocr=RapidOCRBackend(),
    policy={
        "Email": redact_factory(),
        "Person": tagging_factory(),
    },
)

result = redactor.redact("scan.png")
result.image.save("scan-redacted.png")

for region in result.entities:
    print(region.entity_type, region.bbox, region.replacement)
```

`ImageRedactor.redact` accepts a numpy array, PIL image, path, or encoded image
bytes. Numpy input returns a numpy array; PIL/path/bytes input returns a PIL
image. `redact_array` is available when a numpy result is always desired.

## Custom OCR and detectors

An OCR backend only needs a `recognize(image)` method returning `OCRSpan`
objects. A detector is any callable returning `Entity` objects for the
reconstructed text.

```python
from risk_assessment.masking.image import BoundingBox, ImageRedactor, OCRSpan


class MyOCR:
    def recognize(self, image):
        return [OCRSpan("a@b.com", BoundingBox(10, 20, 90, 40), confidence=0.99)]


def detector(text):
    return [Entity(0, len(text), "Email", frozenset({"CUSTOM"}))]


redactor = ImageRedactor(detector, ocr=MyOCR())
result = redactor.redact(image_array)
```

Use `min_confidence` to discard low-confidence OCR spans and
`exclude_entity_types` to leave selected entity types unmasked.

## Result metadata

`ImageRedactionResult.entities` contains the detected `Entity`, its bounding
box, and the replacement produced by the configured action.
`ImageRedactionResult.to_dict()` omits the OCR text by default because it can
contain sensitive data; pass `include_text=True` only when that risk is
acceptable.

Redaction only covers regions found by the OCR/detector pipeline. It does not
prove that an image is free of PII; review detection quality and consider
image-level handling for screenshots with unusual fonts, handwriting, or dense
layouts.
