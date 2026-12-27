"""Entity extractor adapter for the recognizer registry."""

from __future__ import annotations

from risk_assessment.classification.unstructured import Entity, EntityExtractor
from risk_assessment.recognizers.registry import RecognizerRegistry


class RecognizerEntityExtractor(EntityExtractor):
    """Expose registry findings as READI entities.

    This lets a custom ``READIAnalyzer`` include SDK recognizers alongside
    the built-in extractors::

        registry = RecognizerRegistry.from_file("recognizers.yaml")
        extractor = RecognizerEntityExtractor(registry)
        analyzer = READIAnalyzer(
            detection_type=READIAnalyzer.DetectionType.CUSTOM,
            entity_extractors=[extractor],
            aggregator_configuration=AggregatorConfiguration(),
        )

    Args:
        registry: Registry to run.
        type_mapping: Optional mapping from recognizer entity types to
            standardized labels.
    """

    def __init__(
        self,
        registry: RecognizerRegistry,
        type_mapping: dict[str, str] | None = None,
    ) -> None:
        super().__init__(type_mapping=type_mapping or {})
        self.registry = registry

    def extract(self, text: str) -> list[Entity]:
        """Run the registry and convert findings to entities."""
        return [
            Entity(
                start=finding.start,
                end=finding.end,
                entity_type=self._convert_type(finding.entity_type),
                source=frozenset({finding.recognizer}),
                confidence=finding.confidence,
            )
            for finding in self.registry.scan(text)
        ]
