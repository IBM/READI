"""XML parsing with source spans, CDATA awareness, and safe defaults."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from xml.parsers import expat

from risk_assessment.masking.play.errors import PlayExecutionError

_FORBIDDEN_DECLARATION = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


@dataclass(slots=True)
class XmlElement:
    """An element in a span-preserving XML tree."""

    name: str
    attributes: dict[str, str]
    start: int
    start_tag_end: int
    parent: XmlElement | None = None
    children: list[XmlElement] = field(default_factory=list)
    end: int = 0
    inner_start: int = 0
    inner_end: int = 0
    cdata_inner: tuple[int, int] | None = None

    def descendants(self) -> list[XmlElement]:
        """Return all descendant elements in document order."""
        found: list[XmlElement] = []
        for child in self.children:
            found.append(child)
            found.extend(child.descendants())
        return found


@dataclass(slots=True)
class XmlDocument:
    """Parsed XML document."""

    roots: list[XmlElement]
    text: str

    def content(self, element: XmlElement) -> str:
        """Return the replaceable content of ``element``."""
        if element.cdata_inner is not None:
            start, end = element.cdata_inner
            return self.text[start:end]
        return self.text[element.inner_start : element.inner_end]


class XmlParser:
    """Expat-based parser that records source spans."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.roots: list[XmlElement] = []
        self._stack: list[XmlElement] = []
        self._self_closing_pending = False

    def parse(self) -> XmlDocument:
        """Parse the document, rejecting DTDs and entity declarations."""
        if _FORBIDDEN_DECLARATION.search(self.text):
            raise PlayExecutionError("XML DTDs and entity declarations are not allowed")
        self._parser = expat.ParserCreate()
        self._parser.StartElementHandler = self._start
        self._parser.EndElementHandler = self._end
        self._parser.ExternalEntityRefHandler = self._external_entity
        try:
            self._parser.Parse(self.text, True)
        except PlayExecutionError:
            raise
        except expat.ExpatError as err:
            raise PlayExecutionError(f"Invalid XML: {err}") from err
        if self._stack:
            raise PlayExecutionError("Invalid XML: unclosed elements")
        document = XmlDocument(self.roots, self.text)
        for root in self.roots:
            self._mark_cdata(root)
        return document

    def _start(self, name: str, attributes: dict[str, str]) -> None:
        start = self._parser.CurrentByteIndex
        tag_end = _find_tag_end(self.text, start)
        raw_tag = self.text[start : tag_end + 1]
        self_closing = raw_tag.endswith("/>")
        element = XmlElement(
            name=name,
            attributes=dict(attributes),
            start=start,
            start_tag_end=tag_end,
            parent=self._stack[-1] if self._stack else None,
            inner_start=tag_end + 1,
        )
        if self._stack:
            self._stack[-1].children.append(element)
        else:
            self.roots.append(element)
        if self_closing:
            element.end = tag_end + 1
            element.inner_end = tag_end + 1
            element.inner_start = tag_end + 1
            self._self_closing_pending = True
        else:
            self._stack.append(element)

    def _end(self, _name: str) -> None:
        if self._self_closing_pending:
            self._self_closing_pending = False
            return
        if not self._stack:
            raise PlayExecutionError("Invalid XML: unexpected closing tag")
        element = self._stack.pop()
        close_start = self._parser.CurrentByteIndex
        element.inner_end = close_start
        element.end = _find_tag_end(self.text, close_start) + 1

    def _external_entity(self, *_args: object) -> int:
        raise PlayExecutionError("External XML entities are not allowed")

    def _mark_cdata(self, element: XmlElement) -> None:
        inner = self.text[element.inner_start : element.inner_end]
        stripped = inner.strip()
        if (
            stripped.startswith("<![CDATA[")
            and stripped.endswith("]]>")
            and stripped.count("<![CDATA[") == 1
            and stripped.count("]]>") == 1
        ):
            leading = len(inner) - len(inner.lstrip())
            trailing = len(inner) - len(inner.rstrip())
            element.cdata_inner = (
                element.inner_start + leading + len("<![CDATA["),
                element.inner_end - trailing - len("]]>"),
            )
        for child in element.children:
            self._mark_cdata(child)


def _find_tag_end(text: str, start: int) -> int:
    quote: str | None = None
    position = start
    while position < len(text):
        char = text[position]
        if quote is not None:
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif char == ">":
            return position
        position += 1
    raise PlayExecutionError("Unterminated XML tag")


def parse_xml(text: str) -> XmlDocument:
    """Parse ``text`` into a span-preserving XML tree."""
    return XmlParser(text).parse()
