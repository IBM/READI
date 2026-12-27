"""Cues: selectors that choose fragments of a payload."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import re2

from risk_assessment.masking.play.css import CssSelector, parse_selector
from risk_assessment.masking.play.csv_span import CsvTable
from risk_assessment.masking.play.errors import PlayConfigurationError
from risk_assessment.masking.play.html_span import HtmlDocument
from risk_assessment.masking.play.jpath import JPath
from risk_assessment.masking.play.json_span import JsonNode
from risk_assessment.masking.play.roles import Role
from risk_assessment.masking.play.state import RunContext, Selection
from risk_assessment.masking.play.xml_span import XmlDocument
from risk_assessment.masking.play.xpath import XPath


class Cue(ABC):
    """Abstract payload selector."""

    @abstractmethod
    def select(self, payload: Any, text: str, context: RunContext) -> list[Selection]:
        """Select fragments of ``payload``."""


class RegexCue(Cue):
    """Select regular-expression matches in text."""

    def __init__(self, pattern: str, *, group: int = 0, entity_type: str | None = None) -> None:
        try:
            self._pattern = re2.compile(pattern)
        except re2.error as err:
            raise PlayConfigurationError(f"Invalid or unsupported regex cue: {err}") from err
        self.group = group
        self.entity_type = entity_type

    def select(self, payload: str, text: str, context: RunContext) -> list[Selection]:
        """Select regex matches."""
        selections = []
        for found in self._pattern.finditer(payload):
            try:
                start, end = found.span(self.group)
            except IndexError as err:
                raise PlayConfigurationError(f"Regex cue has no group {self.group}") from err
            if start < 0 or end < 0:
                continue
            selections.append(
                Selection(start=start, end=end, text=payload[start:end], entity_type=self.entity_type),
            )
        return selections


class RoleCue(Cue):
    """Select members of a Role in text."""

    def __init__(self, role: Role) -> None:
        if not role.searchable:
            raise PlayConfigurationError(f"Role {role.name!r} does not support searching text")
        self.role = role

    def select(self, payload: str, text: str, context: RunContext) -> list[Selection]:
        """Select Role members."""
        return [
            Selection(start=span.start, end=span.end, text=payload[span.start : span.end], entity_type=self.role.name)
            for span in self.role.find(payload)
        ]


class DetectedCue(Cue):
    """Select entities found by a READI analyzer."""

    def __init__(
        self,
        *,
        detection_type: str = "pii",
        entity_types: list[str] | None = None,
        analyzer: Any = None,
    ) -> None:
        if detection_type not in {"pii", "phi"}:
            raise PlayConfigurationError("detected cue detection_type must be 'pii' or 'phi'")
        self.detection_type = detection_type
        self.entity_types = set(entity_types) if entity_types else None
        self._analyzer = analyzer

    def _get_analyzer(self) -> Any:
        if self._analyzer is None:
            from risk_assessment.readi.analyzer import READIAnalyzer

            detection_type = (
                READIAnalyzer.DetectionType.PII if self.detection_type == "pii" else READIAnalyzer.DetectionType.PHI
            )
            self._analyzer = READIAnalyzer(detection_type=detection_type)
        return self._analyzer

    def select(self, payload: str, text: str, context: RunContext) -> list[Selection]:
        """Run the analyzer and select the resulting entity spans."""
        selections = []
        for entity in self._get_analyzer().detect(payload):
            if self.entity_types is not None and entity.entity_type not in self.entity_types:
                continue
            selections.append(
                Selection(
                    start=entity.start,
                    end=entity.end,
                    text=payload[entity.start : entity.end],
                    entity_type=entity.entity_type,
                ),
            )
        return selections


class SecretsCue(Cue):
    """Select secrets and credentials found by the detector pack."""

    def __init__(self, *, entity_types: list[str] | None = None, scanner: Any = None) -> None:
        self.entity_types = set(entity_types) if entity_types else None
        if scanner is None:
            from risk_assessment.secrets import SecretScanner

            scanner = SecretScanner()
        self._scanner = scanner

    def select(self, payload: str, text: str, context: RunContext) -> list[Selection]:
        """Scan the text for secrets and select the matching spans."""
        return [
            Selection(
                start=finding.start,
                end=finding.end,
                text=finding.text,
                entity_type=finding.secret_type,
            )
            for finding in self._scanner.scan(payload)
            if self.entity_types is None or finding.secret_type in self.entity_types
        ]


class JPathCue(Cue):
    """Select JSON values with a JSONPath expression."""

    def __init__(self, expression: str, *, entity_type: str | None = None) -> None:
        self.path = JPath(expression)
        self.entity_type = entity_type

    def select(self, payload: JsonNode, text: str, context: RunContext) -> list[Selection]:
        """Select JSON nodes."""
        return [
            Selection(
                start=node.start,
                end=node.end,
                text=node.raw(text),
                entity_type=self.entity_type,
                meta=node,
            )
            for node in self.path.select(payload)
        ]


class XPathCue(Cue):
    """Select XML elements with an XPath expression."""

    def __init__(self, expression: str, *, entity_type: str | None = None) -> None:
        self.path = XPath(expression)
        self.entity_type = entity_type

    def select(self, payload: XmlDocument, text: str, context: RunContext) -> list[Selection]:
        """Select XML element contents."""
        if not payload.roots:
            return []
        selections = []
        for element in self.path.select(payload.roots[0]):
            if element.cdata_inner is not None:
                start, end = element.cdata_inner
            else:
                start, end = element.inner_start, element.inner_end
            selections.append(
                Selection(
                    start=start,
                    end=end,
                    text=payload.content(element),
                    entity_type=self.entity_type,
                    meta=element,
                ),
            )
        return selections


class CssCue(Cue):
    """Select HTML elements with a CSS selector."""

    def __init__(self, expression: str, *, entity_type: str | None = None) -> None:
        self.selector: CssSelector = parse_selector(expression)
        self.entity_type = entity_type

    def select(self, payload: HtmlDocument, text: str, context: RunContext) -> list[Selection]:
        """Select HTML element contents."""
        return [
            Selection(
                start=node.inner_start,
                end=node.inner_end,
                text=text[node.inner_start : node.inner_end],
                entity_type=self.entity_type,
                meta=node,
            )
            for node in self.selector.select(payload.root)
        ]


class CellCue(Cue):
    """Select cells in a CSV table."""

    def __init__(
        self,
        column: str | int,
        *,
        rows: list[int] | None = None,
        include_header: bool = False,
        entity_type: str | None = None,
    ) -> None:
        self.column = column
        self.rows = set(rows) if rows is not None else None
        self.include_header = include_header
        self.entity_type = entity_type

    def select(self, payload: CsvTable, text: str, context: RunContext) -> list[Selection]:
        """Select CSV cells."""
        try:
            column = payload.column_index(self.column)
        except ValueError as err:
            raise PlayConfigurationError(str(err)) from err
        selections = []
        for row_index, row in enumerate(payload.rows):
            if row_index == 0 and payload.header is not None and not self.include_header:
                continue
            if self.rows is not None and row_index not in self.rows:
                continue
            if column >= len(row):
                continue
            cell = row[column]
            selections.append(
                Selection(
                    start=cell.start,
                    end=cell.end,
                    text=cell.value,
                    entity_type=self.entity_type,
                    meta=cell,
                ),
            )
        return selections
