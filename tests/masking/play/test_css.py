"""Tests for the CSS selector subset."""

from __future__ import annotations

import pytest

from risk_assessment.masking.play import PlayConfigurationError
from risk_assessment.masking.play.css import parse_selector
from risk_assessment.masking.play.html_span import parse_html

HTML = """
<div id="main" data-kind="card">
  <p class="secret first">one</p>
  <p>two</p>
  <ul><li>a</li><li class="secret">b</li></ul>
</div>
"""


@pytest.mark.parametrize(
    ("selector", "expected"),
    [
        ("p", 2),
        ("*", 6),
        ("#main", 1),
        (".secret", 2),
        ("[data-kind]", 1),
        ('[data-kind="card"]', 1),
        ("div p", 2),
        ("div > p", 2),
        ("p:first-child", 1),
        ("p:last-child", 0),
        ("p:nth-child(2)", 1),
        ("ul > li:nth-child(2)", 1),
        (".missing", 0),
    ],
)
def test_css_selectors(selector, expected) -> None:
    document = parse_html(HTML)
    assert len(parse_selector(selector).select(document.root)) == expected


@pytest.mark.parametrize("selector", ["", ">", "p >", "p:", "p:unknown", "p[", "p..x", "#"])
def test_invalid_selectors(selector) -> None:
    with pytest.raises(PlayConfigurationError):
        parse_selector(selector)
