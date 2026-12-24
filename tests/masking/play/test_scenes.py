"""Tests for Scene execution across payload types."""

from __future__ import annotations

import json

import pytest

from risk_assessment.masking.play import (
    ActionDisguise,
    Capabilities,
    DisguiseRegistry,
    Play,
    PlayExecutionError,
    PlayState,
)
from risk_assessment.reporting.audit import MaskingAuditTrail


def _run(spec: dict, payload: str, **kwargs) -> str:
    return Play.from_dict(spec).run(payload, **kwargs)


class TestTextScene:
    def test_regex_redaction(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": r"[0-9]{3}-[0-9]{2}-[0-9]{4}"},
                        "next": {"scene": "mask", "disguise": {"type": "redact", "symbol": "*", "size": 11}},
                    },
                ],
            },
        }
        assert _run(spec, "SSN: 123-45-6789") == "SSN: ***********"

    def test_entity_type_drives_tag_prefix(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": r"\S+@\S+", "entity_type": "Email"},
                        "next": {"scene": "mask", "disguise": "tag"},
                    },
                ],
            },
        }
        assert _run(spec, "a@b.com") == "EMAIL-1"

    def test_direction_skips_masking(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "x"},
                        "when": {"eq": [{"var": "metadata.env"}, "prod"]},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        assert _run(spec, "x", metadata={"env": "dev"}) == "x"
        assert _run(spec, "x", metadata={"env": "prod"}) == "XXX"

    def test_after_direction_discards_result(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "x"},
                        "next": {
                            "scene": "mask",
                            "disguise": "redact",
                            "after": {"eq": [{"var": "metadata.accept"}, True]},
                        },
                    },
                ],
            },
        }
        assert _run(spec, "x", metadata={"accept": False}) == "x"
        assert _run(spec, "x", metadata={"accept": True}) == "XXX"

    def test_audit_records_decisions(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "secret", "entity_type": "Token"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        audit = MaskingAuditTrail()
        result = Play.from_dict(spec).run("secret", audit=audit, document_id="doc-1")
        assert result == "XXX"
        assert audit.total_decisions == 1
        entry = audit.entries[0]
        assert entry.row_index == "doc-1"
        assert entry.entity_type == "Token"
        assert entry.original_text == "secret"
        assert entry.replacement_text == "XXX"
        assert entry.reversible is False

    def test_audit_marks_reversible_disguises(self) -> None:
        class ReversibleAction:
            __readi_reversible__ = True

            def __call__(self, entity_type: str, text: str) -> str:
                return "PSEUDO"

        registry = DisguiseRegistry.with_defaults()
        registry.register(
            "reversible_test",
            lambda _spec, _runtime: ActionDisguise(
                ReversibleAction(),
                capabilities=Capabilities(reversible=True),
            ),
        )
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "x"},
                        "next": {"scene": "mask", "disguise": "reversible_test"},
                    },
                ],
            },
        }
        audit = MaskingAuditTrail()
        Play.from_dict(spec, registry=registry).run("x", audit=audit)
        assert audit.entries[0].reversible is True


class TestJsonScene:
    def test_preserves_layout(self) -> None:
        payload = '{\n  "user": {"email": "a@b.com", "name": "John"},\n  "items": [1, 2]\n}'
        spec = {
            "root": {
                "scene": "json",
                "cues": [
                    {
                        "select": {"type": "jpath", "expression": "$.user.email", "entity_type": "Email"},
                        "next": {"scene": "mask", "disguise": "tag_hash"},
                    },
                ],
            },
        }
        result = _run(spec, payload)
        assert result.startswith('{\n  "user": {"email": "EMAIL-')
        assert '"name": "John"' in result
        assert result.endswith(',\n  "items": [1, 2]\n}')
        assert json.loads(result)["user"]["name"] == "John"

    def test_wildcard_masks_all_matches(self) -> None:
        spec = {
            "root": {
                "scene": "json",
                "cues": [
                    {
                        "select": {"type": "jpath", "expression": "$.items[*]"},
                        "next": {"scene": "mask", "disguise": {"type": "redact", "size": 1}},
                    },
                ],
            },
        }
        assert json.loads(_run(spec, '{"items": [1, 2, 3]}')) == {"items": ["X", "X", "X"]}

    def test_nested_json_string(self) -> None:
        inner = json.dumps({"field": "abc"})
        payload = json.dumps({"payload": inner})
        spec = {
            "root": {
                "scene": "json",
                "cues": [
                    {
                        "select": {"type": "jpath", "expression": "$.payload"},
                        "next": {
                            "scene": "json",
                            "cues": [
                                {
                                    "select": {"type": "jpath", "expression": "$.field"},
                                    "next": {"scene": "mask", "disguise": "redact"},
                                },
                            ],
                        },
                    },
                ],
            },
        }
        result = json.loads(_run(spec, payload))
        assert json.loads(result["payload"]) == {"field": "XXX"}

    def test_invalid_json_raises(self) -> None:
        spec = {"root": {"scene": "json", "cues": []}}
        with pytest.raises(PlayExecutionError):
            _run(spec, "{not json")


class TestCsvScene:
    def test_header_column(self) -> None:
        spec = {
            "root": {
                "scene": "csv",
                "has_header": True,
                "cues": [
                    {
                        "select": {"type": "cell", "column": "email"},
                        "next": {"scene": "mask", "disguise": "format_preserving_redact"},
                    },
                ],
            },
        }
        payload = "name,email\nJohn,john@example.com\n"
        assert _run(spec, payload) == "name,email\nJohn,XXXX@XXXXXXX.XXX\n"

    def test_quoted_field_keeps_quotes(self) -> None:
        spec = {
            "root": {
                "scene": "csv",
                "has_header": True,
                "cues": [
                    {
                        "select": {"type": "cell", "column": "name"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        payload = 'name,email\n"Doe, John",john@example.com\n'
        assert _run(spec, payload) == 'name,email\n"XXX",john@example.com\n'

    def test_semicolon_delimiter(self) -> None:
        spec = {
            "root": {
                "scene": "csv",
                "delimiter": ";",
                "cues": [
                    {
                        "select": {"type": "cell", "column": 1},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        assert _run(spec, "a;b;c\n") == "a;XXX;c\n"


class TestXmlScene:
    def test_xpath_replacement(self) -> None:
        spec = {
            "root": {
                "scene": "xml",
                "cues": [
                    {
                        "select": {"type": "xpath", "expression": "/root/secret"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        payload = "<root><secret>abc</secret><other>x</other></root>"
        assert _run(spec, payload) == "<root><secret>XXX</secret><other>x</other></root>"

    def test_cdata_content_is_replaced(self) -> None:
        spec = {
            "root": {
                "scene": "xml",
                "cues": [
                    {
                        "select": {"type": "xpath", "expression": "/root/data"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        payload = "<root><data><![CDATA[hello]]></data></root>"
        assert _run(spec, payload) == "<root><data><![CDATA[XXX]]></data></root>"

    def test_dtd_is_rejected(self) -> None:
        spec = {"root": {"scene": "xml", "cues": []}}
        with pytest.raises(PlayExecutionError):
            _run(
                spec, '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
            )

    def test_nested_xml_html_masking(self) -> None:
        payload = (
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<partial-response>\n"
            '<update id="x"><![CDATA[\n'
            '<table border="0"><tbody><tr><td>John</td><td>john doe</td></tr></tbody></table>\n'
            "]]></update>\n"
            "</partial-response>"
        )
        spec = {
            "root": {
                "scene": "xml",
                "cues": [
                    {
                        "select": {"type": "xpath", "expression": "/partial-response/update"},
                        "next": {
                            "scene": "html",
                            "cues": [
                                {
                                    "select": {
                                        "type": "css",
                                        "expression": "table > tbody > tr > td:nth-child(2)",
                                    },
                                    "next": {"scene": "mask", "disguise": {"type": "redact", "symbol": "*", "size": 8}},
                                },
                            ],
                        },
                    },
                ],
            },
        }
        result = _run(spec, payload)
        assert "<td>John</td><td>********</td>" in result
        assert result.startswith('<?xml version="1.0" encoding="utf-8"?>')
        assert "<![CDATA[" in result and "]]>" in result


class TestHtmlScene:
    def test_css_child_and_nth_child(self) -> None:
        payload = "<html><body><table><tbody><tr><td>A</td><td>B</td></tr></tbody></table></body></html>"
        spec = {
            "root": {
                "scene": "html",
                "cues": [
                    {
                        "select": {"type": "css", "expression": "table > tbody > tr > td:nth-child(2)"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        assert _run(spec, payload) == payload.replace("<td>B</td>", "<td>XXX</td>")

    def test_css_class_id_and_first_child(self) -> None:
        payload = '<div id="main"><p class="secret">x</p><p>y</p></div>'
        spec = {
            "root": {
                "scene": "html",
                "cues": [
                    {
                        "select": {"type": "css", "expression": "#main > p.secret:first-child"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        assert _run(spec, payload) == '<div id="main"><p class="secret">XXX</p><p>y</p></div>'


class TestInvalidHandling:
    @staticmethod
    def _spec(on_invalid: str) -> dict:
        return {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "[a-z]+"},
                        "next": {
                            "scene": "mask",
                            "role": {"type": "integer", "min": 0, "max": 9},
                            "disguise": "token",
                            "on_invalid": on_invalid,
                        },
                    },
                ],
            },
        }

    def test_skip(self) -> None:
        assert _run(self._spec("skip"), "abc", state=PlayState(key=b"k" * 32)) == "abc"

    def test_error(self) -> None:
        with pytest.raises(PlayExecutionError):
            _run(self._spec("error"), "abc", state=PlayState(key=b"k" * 32))

    def test_redact(self) -> None:
        assert _run(self._spec("redact"), "abc", state=PlayState(key=b"k" * 32)) == "XXX"

    def test_fabricate(self) -> None:
        result = _run(self._spec("fabricate"), "abc", state=PlayState(key=b"k" * 32))
        assert result.isdigit()


class TestOverlap:
    def test_overlapping_selections_raise(self) -> None:
        spec = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "regex", "pattern": "abc"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                    {
                        "select": {"type": "regex", "pattern": "bcd"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    },
                ],
            },
        }
        with pytest.raises(PlayExecutionError):
            _run(spec, "abcd")
