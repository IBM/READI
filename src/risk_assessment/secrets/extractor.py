"""Entity extractor adapter for the secrets detector pack."""

from __future__ import annotations

from risk_assessment.classification.unstructured import Entity, EntityExtractor
from risk_assessment.secrets.detectors import SecretScanner


class SecretsEntityExtractor(EntityExtractor):
    """Expose secret findings as READI entities.

    This lets a custom ``READIAnalyzer`` include secrets alongside PII/PHI::

        analyzer = READIAnalyzer(
            detection_type=READIAnalyzer.DetectionType.CUSTOM,
            entity_extractors=[SecretsEntityExtractor()],
            aggregator_configuration=AggregatorConfiguration(),
        )

    Args:
        scanner: Optional preconfigured :class:`SecretScanner`.
        type_mapping: Optional mapping from secret types to custom labels.
    """

    def __init__(
        self,
        scanner: SecretScanner | None = None,
        type_mapping: dict[str, str] | None = None,
    ) -> None:
        super().__init__(type_mapping=type_mapping or {})
        self._scanner = scanner or SecretScanner()

    def extract(self, text: str) -> list[Entity]:
        """Return secret findings as entities with source ``SECRETS``."""
        return [
            Entity(
                start=finding.start,
                end=finding.end,
                entity_type=self._convert_type(finding.secret_type),
                source=frozenset({"SECRETS"}),
                confidence=finding.confidence,
            )
            for finding in self._scanner.scan(text)
        ]
