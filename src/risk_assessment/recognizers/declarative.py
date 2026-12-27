"""Declarative JSON/YAML recognizer definitions."""

from __future__ import annotations

import importlib
from collections.abc import Mapping
from typing import Any

from risk_assessment.recognizers.adapters import (
    ChecksumRecognizer,
    DictionaryRecognizer,
    NERRecognizer,
    RegexRecognizer,
)
from risk_assessment.recognizers.base import (
    ContextRule,
    Recognizer,
    RecognizerConfig,
    RecognizerConfigurationError,
)


def _load_object(path: str) -> Any:
    """Import an object from ``module:attr`` or ``module.attr`` notation."""
    module_name, separator, attribute = path.partition(":")
    if not separator:
        module_name, _, attribute = path.rpartition(".")
    if not module_name or not attribute:
        raise RecognizerConfigurationError(f"Invalid import path: {path!r}")
    try:
        module = importlib.import_module(module_name)
        return getattr(module, attribute)
    except (ImportError, AttributeError) as err:
        raise RecognizerConfigurationError(f"Cannot import {path!r}: {err}") from err


def _context_rule(spec: Any) -> ContextRule:
    if isinstance(spec, str):
        return ContextRule(pattern=spec)
    if not isinstance(spec, Mapping):
        raise RecognizerConfigurationError("context rule must be a string or mapping")
    if "pattern" not in spec:
        raise RecognizerConfigurationError("context rule requires a 'pattern'")
    return ContextRule(
        pattern=str(spec["pattern"]),
        window=int(spec.get("window", 50)),
        boost=float(spec.get("boost", 0.1)),
        required=bool(spec.get("required", False)),
    )


def _string_list(spec: Mapping[str, Any], key: str) -> frozenset[str]:
    value = spec.get(key, [])
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise RecognizerConfigurationError(f"{key} must be a list of strings")
    return frozenset(value)


def _config(spec: Mapping[str, Any]) -> RecognizerConfig:
    name = spec.get("name")
    if not isinstance(name, str) or not name:
        raise RecognizerConfigurationError("recognizer requires a non-empty 'name'")
    return RecognizerConfig(
        name=name,
        entity_type=str(spec.get("entity_type", name)),
        confidence=float(spec.get("confidence", 0.8)),
        context_rules=tuple(_context_rule(rule) for rule in spec.get("context_rules", [])),
        allow_list=_string_list(spec, "allow_list"),
        deny_list=_string_list(spec, "deny_list"),
        calibration=float(spec.get("calibration", 1.0)),
    )


def recognizer_from_dict(spec: Any) -> Recognizer:
    """Build one recognizer from a declarative mapping."""
    if not isinstance(spec, Mapping):
        raise RecognizerConfigurationError("recognizer definition must be a mapping")
    recognizer_type = str(spec.get("type", "")).lower()
    try:
        config = _config(spec)
        if recognizer_type == "regex":
            if "pattern" not in spec:
                raise RecognizerConfigurationError("regex recognizer requires a 'pattern'")
            return RegexRecognizer(
                config,
                str(spec["pattern"]),
                group=int(spec.get("group", 0)),
                rule=str(spec.get("rule", "regex")),
                flags=int(spec.get("flags", 0)),
            )
        if recognizer_type == "dictionary":
            terms = spec.get("terms")
            if not isinstance(terms, list) or not all(isinstance(term, str) for term in terms):
                raise RecognizerConfigurationError("dictionary recognizer requires a string list 'terms'")
            return DictionaryRecognizer(
                config,
                terms,
                case_sensitive=bool(spec.get("case_sensitive", False)),
                word_boundary=bool(spec.get("word_boundary", True)),
            )
        if recognizer_type == "checksum":
            if "identifier" not in spec:
                raise RecognizerConfigurationError("checksum recognizer requires an 'identifier' import path")
            identifier = _load_object(str(spec["identifier"]))
            if isinstance(identifier, type):
                identifier = identifier()
            return ChecksumRecognizer(
                config,
                identifier,
                candidate_pattern=str(spec.get("candidate_pattern", r"\b[\w-]+\b")),
                group=int(spec.get("group", 0)),
                rule=str(spec["rule"]) if "rule" in spec else None,
            )
        if recognizer_type == "ner":
            if "extractor" not in spec:
                raise RecognizerConfigurationError("ner recognizer requires an 'extractor' import path")
            extractor = _load_object(str(spec["extractor"]))
            if isinstance(extractor, type):
                extractor = extractor()
            return NERRecognizer(config, extractor, rule=str(spec["rule"]) if "rule" in spec else None)
        raise RecognizerConfigurationError(f"Unknown recognizer type: {recognizer_type!r}")
    except RecognizerConfigurationError:
        raise
    except Exception as err:
        raise RecognizerConfigurationError(f"Invalid recognizer definition: {err}") from err
