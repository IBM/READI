from __future__ import annotations

from typing import TYPE_CHECKING, Any

from risk_assessment.readi.text_tokenizer import BaseTokenizer

if TYPE_CHECKING:
    from spacy.language import Language
else:
    Language = Any

try:
    from spacy.lang.en import English
except ImportError:
    English = None  # type: ignore[assignment,misc]


class SpacyTokenizer(BaseTokenizer):
    def __init__(self, lang: type[Language] | None = None) -> None:
        if lang is None:
            if English is None:
                raise ImportError(
                    "spaCy is required for SpacyTokenizer. Install with: pip install 'readi-privacy[spacy]'"
                )
            lang = English
        self.lang = lang
        self.tokenizer = self.lang().tokenizer

    def span_tokenize(self, text: str) -> list[tuple[int, int]]:
        tokens = self.tokenizer(text)
        spans: list[tuple[int, int]] = [(token.idx, token.idx + len(token)) for token in tokens]
        return spans
