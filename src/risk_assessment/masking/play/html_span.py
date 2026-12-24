"""HTML parsing with source spans, built on the standard library."""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser

from risk_assessment.masking.play.errors import PlayExecutionError

_VOID_ELEMENTS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}


@dataclass(slots=True)
class HtmlNode:
    """An element in a span-preserving HTML tree."""

    tag: str
    attributes: dict[str, str]
    start: int
    end: int
    inner_start: int
    inner_end: int
    parent: HtmlNode | None = None
    children: list[HtmlNode] = field(default_factory=list)

    def descendants(self) -> list[HtmlNode]:
        """Return all descendant elements in document order."""
        found: list[HtmlNode] = []
        for child in self.children:
            found.append(child)
            found.extend(child.descendants())
        return found


@dataclass(slots=True)
class HtmlDocument:
    """Parsed HTML fragment."""

    root: HtmlNode
    text: str


class _TreeBuilder(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__(convert_charrefs=False)
        self.text = text
        self.line_starts = [0]
        for index, char in enumerate(text):
            if char == "\n":
                self.line_starts.append(index + 1)
        self.root = HtmlNode("#document", {}, 0, len(text), 0, len(text))
        self.stack: list[HtmlNode] = [self.root]

    def _offset(self) -> int:
        line, column = self.getpos()
        return self.line_starts[line - 1] + column

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        start = self._offset()
        tag_end = _find_tag_end(self.text, start)
        node = HtmlNode(
            tag=tag,
            attributes={name: value or "" for name, value in attrs},
            start=start,
            end=tag_end + 1,
            inner_start=tag_end + 1,
            inner_end=tag_end + 1,
            parent=self.stack[-1],
        )
        self.stack[-1].children.append(node)
        if tag not in _VOID_ELEMENTS:
            self.stack.append(node)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        start = self._offset()
        tag_end = _find_tag_end(self.text, start)
        node = HtmlNode(
            tag=tag,
            attributes={name: value or "" for name, value in attrs},
            start=start,
            end=tag_end + 1,
            inner_start=tag_end + 1,
            inner_end=tag_end + 1,
            parent=self.stack[-1],
        )
        self.stack[-1].children.append(node)

    def handle_endtag(self, tag: str) -> None:
        match_index = None
        for index in range(len(self.stack) - 1, 0, -1):
            if self.stack[index].tag == tag:
                match_index = index
                break
        if match_index is None:
            return
        close_start = self._offset()
        close_end = _find_tag_end(self.text, close_start) + 1
        while len(self.stack) - 1 >= match_index:
            node = self.stack.pop()
            node.inner_end = close_start
            node.end = close_end

    def finish(self) -> HtmlDocument:
        """Close any unclosed elements and return the document."""
        while len(self.stack) > 1:
            node = self.stack.pop()
            node.inner_end = len(self.text)
            node.end = len(self.text)
        return HtmlDocument(self.root, self.text)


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
    raise PlayExecutionError("Unterminated HTML tag")


def parse_html(text: str) -> HtmlDocument:
    """Parse an HTML fragment into a span-preserving tree."""
    builder = _TreeBuilder(text)
    try:
        builder.feed(text)
        builder.close()
    except PlayExecutionError:
        raise
    except Exception as err:
        raise PlayExecutionError(f"Invalid HTML: {err}") from err
    return builder.finish()
