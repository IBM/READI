"""Tests for external_tokenizers: SpacyTokenizer."""

from risk_assessment.readi.external_tokenizers import SpacyTokenizer

# ---------------------------------------------------------------------------
# SpacyTokenizer
# ---------------------------------------------------------------------------

_TEXT = "Hello world. This is a test."


def test_spacy_tokenizer_returns_list_of_spans():
    spans = SpacyTokenizer().span_tokenize(_TEXT)
    assert isinstance(spans, list)
    assert all(isinstance(s, tuple) and len(s) == 2 for s in spans)


def test_spacy_tokenizer_spans_cover_nonempty_tokens():
    spans = SpacyTokenizer().span_tokenize(_TEXT)
    assert all(_TEXT[s:e] for s, e in spans)


def test_spacy_tokenizer_offsets_are_valid():
    spans = SpacyTokenizer().span_tokenize(_TEXT)
    for start, end in spans:
        assert 0 <= start < end <= len(_TEXT)


def test_spacy_tokenizer_empty_string():
    assert SpacyTokenizer().span_tokenize("") == []


def test_spacy_tokenizer_custom_language():
    from spacy.lang.de import German

    spans = SpacyTokenizer(lang=German).span_tokenize("Hallo Welt.")
    assert len(spans) > 0
