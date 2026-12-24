"""Edge-case tests for the span-preserving payload parsers."""

from __future__ import annotations

import pytest

from risk_assessment.masking.play import PlayConfigurationError, PlayExecutionError
from risk_assessment.masking.play.csv_span import CsvParser, format_cell
from risk_assessment.masking.play.html_span import parse_html
from risk_assessment.masking.play.json_span import parse_json
from risk_assessment.masking.play.xml_span import parse_xml
from risk_assessment.masking.play.xpath import XPath


class TestJsonParser:
    def test_scalars_and_layout(self) -> None:
        text = '{"a": true, "b": false, "c": null, "d": -1.5e2, "e": [1, "x\\ny", {}]}'
        root = parse_json(text)
        assert root.members["a"].value is True
        assert root.members["b"].value is False
        assert root.members["c"].value is None
        assert root.members["d"].value == -150.0
        assert root.members["e"].children[1].value == "x\ny"
        assert root.members["e"].children[2].kind == "object"
        assert root.raw(text) == text

    @pytest.mark.parametrize(
        "text",
        [
            "",
            "{} trailing",
            '{"a" 1}',
            "{a: 1}",
            '{"a": }',
            "[1,]",
            '"unterminated',
            "tru",
        ],
    )
    def test_invalid_json(self, text: str) -> None:
        with pytest.raises(PlayExecutionError):
            parse_json(text)


class TestCsvParser:
    def test_crlf_and_escaped_quotes(self) -> None:
        table = CsvParser('a,"b""c"\r\n1,2\r\n').parse()
        assert [[cell.value for cell in row] for row in table.rows] == [["a", 'b"c'], ["1", "2"]]

    def test_trailing_delimiter_creates_empty_field(self) -> None:
        table = CsvParser("a,b,").parse()
        assert [cell.value for cell in table.rows[0]] == ["a", "b", ""]

    def test_header_lookup(self) -> None:
        table = CsvParser("name,email\nJohn,j@x.com\n", has_header=True).parse()
        assert table.column_index("email") == 1
        assert table.column_index(0) == 0
        with pytest.raises(ValueError):
            table.column_index("missing")

    def test_no_header_name_lookup_fails(self) -> None:
        table = CsvParser("a,b\n").parse()
        with pytest.raises(ValueError):
            table.column_index("a")

    def test_format_cell(self) -> None:
        assert format_cell("plain", "old") == "plain"
        assert format_cell("a,b", "old") == '"a,b"'
        assert format_cell("a,b", '"old"') == '"a,b"'
        assert format_cell('a"b', "old") == '"a""b"'
        assert format_cell("line\nbreak", "old") == '"line\nbreak"'
        assert format_cell("x", "old", delimiter=";") == "x"
        assert format_cell("a;b", "old", delimiter=";") == '"a;b"'


class TestXmlParser:
    def test_self_closing_and_attributes(self) -> None:
        document = parse_xml('<root a=">"><child/><other x="1"/></root>')
        root = document.roots[0]
        assert root.attributes["a"] == ">"
        assert [child.name for child in root.children] == ["child", "other"]
        assert root.children[0].inner_start == root.children[0].inner_end

    def test_unclosed_xml_rejected(self) -> None:
        with pytest.raises(PlayExecutionError):
            parse_xml("<root><child></root>")

    def test_external_entity_rejected(self) -> None:
        with pytest.raises(PlayExecutionError):
            parse_xml('<!DOCTYPE r [<!ENTITY x SYSTEM "http://example.com/x">]><r>&x;</r>')


class TestXPath:
    def test_descendant_wildcard_and_predicates(self) -> None:
        document = parse_xml('<root><item id="a">1</item><group><item id="b">2</item></group></root>')
        assert len(XPath("//item").select(document.roots[0])) == 2
        assert len(XPath("//*").select(document.roots[0])) == 4
        assert len(XPath("/root/*").select(document.roots[0])) == 2
        assert XPath('//item[@id="b"]').select(document.roots[0])[0].children == []
        assert len(XPath("//item[@id]").select(document.roots[0])) == 2
        assert len(XPath("//item[2]").select(document.roots[0])) == 1

    @pytest.mark.parametrize("expression", ["item", "/", "//", "/root[", "/root[abc]"])
    def test_invalid_xpath(self, expression: str) -> None:
        with pytest.raises(PlayConfigurationError):
            XPath(expression)


class TestHtmlParser:
    def test_void_and_self_closing_elements(self) -> None:
        document = parse_html("<div><br><img src='x'><span/>tail</div>")
        div = document.root.children[0]
        assert [child.tag for child in div.children] == ["br", "img", "span"]
        assert div.children[0].inner_start == div.children[0].inner_end

    def test_unclosed_elements_are_closed_at_eof(self) -> None:
        document = parse_html("<div><p>text")
        div = document.root.children[0]
        assert div.end == len("<div><p>text")
        assert div.children[0].tag == "p"

    def test_attributes_with_gt(self) -> None:
        document = parse_html('<div title="1 > 0">x</div>')
        assert document.root.children[0].attributes["title"] == "1 > 0"
        assert document.root.children[0].inner_start == len('<div title="1 > 0">')
