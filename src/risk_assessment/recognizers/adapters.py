"""Adapters for regex, dictionary, checksum and NER-backed recognizers."""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence

from risk_assessment.classification.identifiers import Identifier
from risk_assessment.classification.unstructured import Entity, EntityExtractor
from risk_assessment.recognizers.base import Recognizer, RecognizerConfig, RecognizerFinding


class RegexRecognizer(Recognizer):
    """Recognize spans matched by a regular expression."""

    def __init__(
        self,
        config: RecognizerConfig,
        pattern: str | re.Pattern[str],
        *,
        group: int = 0,
        rule: str = "regex",
        flags: int = 0,
    ) -> None:
        super().__init__(config)
        self._pattern = re.compile(pattern, flags) if isinstance(pattern, str) else pattern
        self.group = group
        self.rule = rule

    def recognize(self, text: str) -> list[RecognizerFinding]:
        findings = []
        for match in self._pattern.finditer(text):
            try:
                start, end = match.span(self.group)
            except IndexError:
                continue
            value = match.group(self.group)
            if not value:
                continue
            findings.append(
                RecognizerFinding(
                    entity_type=self.config.entity_type,
                    start=start,
                    end=end,
                    text=value,
                    confidence=self.config.confidence,
                    recognizer=self.config.name,
                    rule=self.rule,
                )
            )
        return findings


class DictionaryRecognizer(Recognizer):
    """Recognize exact dictionary terms."""

    def __init__(
        self,
        config: RecognizerConfig,
        terms: Sequence[str],
        *,
        case_sensitive: bool = False,
        word_boundary: bool = True,
        rule: str = "dictionary",
    ) -> None:
        super().__init__(config)
        if not all(isinstance(term, str) for term in terms):
            raise TypeError("terms must be strings")
        self.rule = rule
        unique_terms = sorted({term for term in terms if term}, key=len, reverse=True)
        if not unique_terms:
            self._pattern: re.Pattern[str] | None = None
        else:
            body = "|".join(re.escape(term) for term in unique_terms)
            body = rf"(?<!\w)(?:{body})(?!\w)" if word_boundary else rf"(?:{body})"
            self._pattern = re.compile(body, 0 if case_sensitive else re.IGNORECASE)

    def recognize(self, text: str) -> list[RecognizerFinding]:
        if self._pattern is None:
            return []
        return [
            RecognizerFinding(
                entity_type=self.config.entity_type,
                start=match.start(),
                end=match.end(),
                text=match.group(0),
                confidence=self.config.confidence,
                recognizer=self.config.name,
                rule=self.rule,
            )
            for match in self._pattern.finditer(text)
        ]


class ChecksumRecognizer(Recognizer):
    """Recognize candidates validated by an existing ``Identifier``.

    This adapts the identifier library's checksum-based detectors (Luhn,
    IBAN, national IDs, …) to the recognizer interface.  ``candidate_pattern``
    finds candidate spans; the identifier decides which are valid.
    """

    def __init__(
        self,
        config: RecognizerConfig,
        identifier: Identifier,
        *,
        candidate_pattern: str | re.Pattern[str] = r"\b[\w-]+\b",
        group: int = 0,
        rule: str | None = None,
    ) -> None:
        super().__init__(config)
        self.identifier = identifier
        self._pattern = re.compile(candidate_pattern) if isinstance(candidate_pattern, str) else candidate_pattern
        self.group = group
        self.rule = rule or type(identifier).__name__

    def recognize(self, text: str) -> list[RecognizerFinding]:
        findings = []
        for match in self._pattern.finditer(text):
            value = match.group(self.group)
            if not value or not self.identifier.is_of_this_type(value):
                continue
            start, end = match.span(self.group)
            findings.append(
                RecognizerFinding(
                    entity_type=self.config.entity_type,
                    start=start,
                    end=end,
                    text=value,
                    confidence=self.config.confidence,
                    recognizer=self.config.name,
                    rule=self.rule,
                )
            )
        return findings


class NERRecognizer(Recognizer):
    """Adapt an existing ``EntityExtractor`` (or callable) as a recognizer.

    Entity types produced by the extractor are preserved; the configured
    ``entity_type`` is only a fallback.  The extractor's source names are
    recorded as supporting context.
    """

    def __init__(
        self,
        config: RecognizerConfig,
        extractor: EntityExtractor | Callable[[str], Sequence[Entity]],
        *,
        rule: str | None = None,
    ) -> None:
        super().__init__(config)
        self.extractor = extractor
        self.rule = rule

    def _extract(self, text: str) -> Sequence[Entity]:
        if isinstance(self.extractor, EntityExtractor):
            return self.extractor.extract(text)
        if callable(self.extractor):
            return self.extractor(text)
        raise TypeError("extractor must be an EntityExtractor or a callable")

    def recognize(self, text: str) -> list[RecognizerFinding]:
        findings = []
        for entity in self._extract(text):
            entity_type = entity.entity_type or self.config.entity_type
            findings.append(
                RecognizerFinding(
                    entity_type=entity_type,
                    start=entity.start,
                    end=entity.end,
                    text=text[entity.start : entity.end],
                    confidence=entity.confidence if entity.confidence is not None else self.config.confidence,
                    recognizer=self.config.name,
                    rule=self.rule or f"ner:{entity_type}",
                    context=", ".join(sorted(entity.source)) if entity.source else None,
                )
            )
        return findings
