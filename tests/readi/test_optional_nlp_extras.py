"""Tests for clear ImportError messages when optional NLP/ML extras are missing."""

from __future__ import annotations

import builtins
import sys
from typing import Any
from unittest.mock import patch

import pytest

from risk_assessment.classification.unstructured import hf as hf_mod
from risk_assessment.classification.unstructured import spacy as spacy_mod
from risk_assessment.classification.unstructured import spacy_pos as spacy_pos_mod
from risk_assessment.readi import external_tokenizers as ext_tok_mod
from risk_assessment.readi.analyzer import READIAnalyzer
from risk_assessment.readi.text_tokenizer import JapaneseTokenizer, LMTokenizer


def test_hf_extractor_missing_extra_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(hf_mod, "torch", None)
    with pytest.raises(ImportError, match="readi-privacy\\[hf\\]"):
        hf_mod.HFEntityExtractor("some-model")


def test_spacy_extractor_missing_extra_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spacy_mod, "spacy", None)
    with pytest.raises(ImportError, match="readi-privacy\\[spacy\\]"):
        spacy_mod.SpacyEntityExtractor()


def test_spacy_pos_extractor_missing_extra_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spacy_pos_mod, "spacy", None)
    with pytest.raises(ImportError, match="readi-privacy\\[spacy\\]"):
        spacy_pos_mod.SpacyPOSEntityExtractor()


def test_spacy_tokenizer_missing_extra_raises_clear_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ext_tok_mod, "English", None)
    with pytest.raises(ImportError, match="readi-privacy\\[spacy\\]"):
        ext_tok_mod.SpacyTokenizer()


def test_readi_analyzer_pii_missing_spacy_suggests_no_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(spacy_mod, "spacy", None)
    monkeypatch.delitem(sys.modules, "risk_assessment.readi.defaults_pii", raising=False)
    with pytest.raises(ImportError, match="PII_NO_MODEL"):
        READIAnalyzer(detection_type=READIAnalyzer.DetectionType.PII)


def test_lm_tokenizer_missing_transformers_raises_clear_error() -> None:
    real_import = builtins.__import__

    def _blocked_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "transformers":
            raise ImportError("No module named 'transformers'")
        return real_import(name, *args, **kwargs)

    with (
        patch("builtins.__import__", side_effect=_blocked_import),
        pytest.raises(ImportError, match="readi-privacy\\[hf\\]"),
    ):
        LMTokenizer()


def test_japanese_tokenizer_missing_mecab_raises_clear_error() -> None:
    real_import = builtins.__import__

    def _blocked_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "MeCab":
            raise ImportError("No module named 'MeCab'")
        return real_import(name, *args, **kwargs)

    with (
        patch("builtins.__import__", side_effect=_blocked_import),
        pytest.raises(ImportError, match="readi-privacy\\[japanese\\]"),
    ):
        JapaneseTokenizer()
