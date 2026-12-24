"""Scenes: nodes of the Play processing graph."""

from __future__ import annotations

import itertools
import json
from abc import ABC, abstractmethod
from contextlib import contextmanager
from dataclasses import dataclass

from risk_assessment.masking.play.csv_span import CsvParser, format_cell
from risk_assessment.masking.play.cues import CellCue, CssCue, Cue, JPathCue, XPathCue
from risk_assessment.masking.play.directions import Direction
from risk_assessment.masking.play.disguises import Disguise, FabricateDisguise
from risk_assessment.masking.play.errors import PlayConfigurationError, PlayExecutionError
from risk_assessment.masking.play.html_span import parse_html
from risk_assessment.masking.play.json_span import JsonNode, parse_json
from risk_assessment.masking.play.roles import Role
from risk_assessment.masking.play.state import DisguiseContext, RunContext, Selection
from risk_assessment.masking.play.xml_span import parse_xml


@dataclass(slots=True)
class CueBinding:
    """A Cue, the Scene it feeds, and an optional guard."""

    cue: Cue
    scene: Scene
    when: Direction | None = None


class Scene(ABC):
    """Abstract processing node."""

    @abstractmethod
    def run(self, payload: str, context: RunContext) -> str:
        """Process ``payload`` and return the updated value."""


class MaskScene(Scene):
    """Leaf scene that applies a Disguise."""

    def __init__(
        self,
        disguise: Disguise,
        *,
        role: Role | None = None,
        entity_type: str | None = None,
        on_invalid: str = "skip",
        when: Direction | None = None,
        after: Direction | None = None,
        redact_symbol: str = "X",
        redact_size: int = 3,
    ) -> None:
        if on_invalid not in {"skip", "error", "redact", "fabricate"}:
            raise PlayConfigurationError(f"Unknown on_invalid policy {on_invalid!r}")
        self.disguise = disguise
        self.role = role
        self.entity_type = entity_type
        self.on_invalid = on_invalid
        self.when = when
        self.after = after
        self.redact_symbol = redact_symbol
        self.redact_size = redact_size

    def run(self, payload: str, context: RunContext) -> str:
        """Mask one selected value."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload

        entity_type = (
            self.entity_type or context.selection_entity_type or (self.role.name if self.role is not None else "TEXT")
        )
        disguise_context = DisguiseContext(
            entity_type=entity_type,
            text=payload,
            role=self.role,
            state=context.state,
            metadata=context.metadata,
            runtime=context.runtime,
            disguise=self.disguise,
        )

        result = payload
        if self.role is not None and not self.role.match(payload):
            if self.on_invalid == "skip":
                return payload
            if self.on_invalid == "error":
                raise PlayExecutionError(f"Value does not match Role {self.role.name!r}")
            if self.on_invalid == "redact":
                from risk_assessment.masking.actions import redact_factory

                result = redact_factory(symbol=self.redact_symbol, size=self.redact_size)(entity_type, payload)
            else:
                fabricator = (
                    self.disguise if isinstance(self.disguise, FabricateDisguise) else FabricateDisguise(self.role)
                )
                result = fabricator.apply(payload, disguise_context)
        else:
            result = self.disguise.apply(payload, disguise_context)

        if self.after is not None and not self.after.evaluate(context.metadata, len(payload)):
            return payload

        if context.audit is not None:
            context.audit.record(
                row_index=context.document_id,
                entity_type=entity_type,
                original_text=payload,
                replacement_text=result,
                reversible=self.disguise.capabilities.reversible,
            )
        return result


class TextScene(Scene):
    """Free-text scene driven by regex, Role, or analyzer cues."""

    def __init__(self, cues: list[CueBinding], *, when: Direction | None = None) -> None:
        self.cues = cues
        self.when = when

    def run(self, payload: str, context: RunContext) -> str:
        """Select and replace text spans."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload
        replacements: list[tuple[int, int, str]] = []
        for binding in self.cues:
            if binding.when is not None and not binding.when.evaluate(context.metadata, len(payload)):
                continue
            for selection in binding.cue.select(payload, payload, context):
                with _selection_entity(context, selection.entity_type):
                    replacement = binding.scene.run(selection.text, context)
                replacements.append((selection.start, selection.end, replacement))
        return _apply_replacements(payload, replacements)


class JsonScene(Scene):
    """JSON scene driven by JSONPath cues."""

    def __init__(self, cues: list[CueBinding], *, when: Direction | None = None) -> None:
        self.cues = cues
        self.when = when

    def run(self, payload: str, context: RunContext) -> str:
        """Select and replace JSON values while preserving layout."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload
        root = parse_json(payload)
        replacements: list[tuple[int, int, str]] = []
        for binding in self.cues:
            if not isinstance(binding.cue, JPathCue):
                raise PlayConfigurationError("JSON scenes only accept jpath cues")
            if binding.when is not None and not binding.when.evaluate(context.metadata, len(payload)):
                continue
            for selection in binding.cue.select(root, payload, context):
                node = selection.meta
                if not isinstance(node, JsonNode):
                    continue
                child_input = node.value if node.kind == "string" else node.raw(payload)
                with _selection_entity(context, selection.entity_type):
                    result = binding.scene.run(child_input, context)
                if node.kind == "string" or not isinstance(binding.scene, JsonScene):
                    replacement = json.dumps(result, ensure_ascii=False)
                else:
                    replacement = result
                replacements.append((selection.start, selection.end, replacement))
        return _apply_replacements(payload, replacements)


class CsvScene(Scene):
    """CSV scene driven by cell cues."""

    def __init__(
        self,
        cues: list[CueBinding],
        *,
        delimiter: str = ",",
        has_header: bool = False,
        when: Direction | None = None,
    ) -> None:
        self.cues = cues
        self.delimiter = delimiter
        self.has_header = has_header
        self.when = when

    def run(self, payload: str, context: RunContext) -> str:
        """Select and replace CSV cells while preserving layout."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload
        table = CsvParser(payload, delimiter=self.delimiter, has_header=self.has_header).parse()
        replacements: list[tuple[int, int, str]] = []
        for binding in self.cues:
            if not isinstance(binding.cue, CellCue):
                raise PlayConfigurationError("CSV scenes only accept cell cues")
            if binding.when is not None and not binding.when.evaluate(context.metadata, len(payload)):
                continue
            for selection in binding.cue.select(table, payload, context):
                with _selection_entity(context, selection.entity_type):
                    result = binding.scene.run(selection.text, context)
                original_raw = selection.meta.raw if selection.meta is not None else selection.text
                replacements.append(
                    (
                        selection.start,
                        selection.end,
                        format_cell(result, original_raw, self.delimiter),
                    ),
                )
        return _apply_replacements(payload, replacements)


class XmlScene(Scene):
    """XML scene driven by XPath cues."""

    def __init__(self, cues: list[CueBinding], *, when: Direction | None = None) -> None:
        self.cues = cues
        self.when = when

    def run(self, payload: str, context: RunContext) -> str:
        """Select XML element contents and replace them."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload
        document = parse_xml(payload)
        replacements: list[tuple[int, int, str]] = []
        for binding in self.cues:
            if not isinstance(binding.cue, XPathCue):
                raise PlayConfigurationError("XML scenes only accept xpath cues")
            if binding.when is not None and not binding.when.evaluate(context.metadata, len(payload)):
                continue
            for selection in binding.cue.select(document, payload, context):
                with _selection_entity(context, selection.entity_type):
                    result = binding.scene.run(selection.text, context)
                if selection.meta is not None and selection.meta.cdata_inner is not None:
                    result = result.replace("]]>", "]]]]><![CDATA[>")
                replacements.append((selection.start, selection.end, result))
        return _apply_replacements(payload, replacements)


class HtmlScene(Scene):
    """HTML scene driven by CSS cues."""

    def __init__(self, cues: list[CueBinding], *, when: Direction | None = None) -> None:
        self.cues = cues
        self.when = when

    def run(self, payload: str, context: RunContext) -> str:
        """Select HTML element contents and replace them."""
        if self.when is not None and not self.when.evaluate(context.metadata, len(payload)):
            return payload
        document = parse_html(payload)
        replacements: list[tuple[int, int, str]] = []
        for binding in self.cues:
            if not isinstance(binding.cue, CssCue):
                raise PlayConfigurationError("HTML scenes only accept css cues")
            if binding.when is not None and not binding.when.evaluate(context.metadata, len(payload)):
                continue
            for selection in binding.cue.select(document, payload, context):
                with _selection_entity(context, selection.entity_type):
                    result = binding.scene.run(selection.text, context)
                replacements.append((selection.start, selection.end, result))
        return _apply_replacements(payload, replacements)


@contextmanager
def _selection_entity(context: RunContext, entity_type: str | None):
    previous = context.selection_entity_type
    context.selection_entity_type = entity_type
    try:
        yield
    finally:
        context.selection_entity_type = previous


def _apply_replacements(text: str, replacements: list[tuple[int, int, str]]) -> str:
    if not replacements:
        return text
    ordered = sorted(replacements, key=lambda item: (item[0], item[1]))
    for previous, current in itertools.pairwise(ordered):
        if current[0] < previous[1]:
            raise PlayExecutionError("Overlapping selections cannot be masked")
    for start, end, replacement in sorted(replacements, key=lambda item: item[0], reverse=True):
        text = text[:start] + replacement + text[end:]
    return text


def selection_text(selection: Selection) -> str:
    """Return the selected text (helper for tests and custom scenes)."""
    return selection.text


__all__: list[str] = [
    "CsvScene",
    "CueBinding",
    "HtmlScene",
    "JsonScene",
    "MaskScene",
    "Scene",
    "TextScene",
    "XmlScene",
    "selection_text",
]
