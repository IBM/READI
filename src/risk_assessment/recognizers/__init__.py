r"""Custom recognizer SDK and registry.

Define domain-specific detectors with a small public interface, then run
them directly, through a registry, or as a READI entity extractor::

    from risk_assessment.recognizers import (
        RecognizerConfig,
        RecognizerRegistry,
        RegexRecognizer,
    )

    recognizer = RegexRecognizer(
        RecognizerConfig(name="employee_id", entity_type="EmployeeID"),
        r"\bEMP-\d{6}\b",
    )
    registry = RecognizerRegistry([recognizer])
    findings = registry.scan("employee EMP-123456")

Recognizers can also be declared in JSON/YAML
(:meth:`RecognizerRegistry.from_file`) or discovered from the
``readi.recognizers`` Python entry-point group
(:meth:`RecognizerRegistry.discover`).
"""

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
    RecognizerError,
    RecognizerFinding,
)
from risk_assessment.recognizers.declarative import recognizer_from_dict
from risk_assessment.recognizers.extractor import RecognizerEntityExtractor
from risk_assessment.recognizers.registry import RecognizerRegistry, load_registry, registry_from_dict

__all__ = [
    "ChecksumRecognizer",
    "ContextRule",
    "DictionaryRecognizer",
    "NERRecognizer",
    "Recognizer",
    "RecognizerConfig",
    "RecognizerConfigurationError",
    "RecognizerEntityExtractor",
    "RecognizerError",
    "RecognizerFinding",
    "RecognizerRegistry",
    "RegexRecognizer",
    "load_registry",
    "recognizer_from_dict",
    "registry_from_dict",
]
