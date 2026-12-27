# recognizers

Custom recognizer SDK and registry: define domain-specific detectors with a
small public interface, then run them directly, through a registry, or as a
READI entity extractor.

::: risk_assessment.recognizers

## Defining recognizers

### Python

```python
from risk_assessment.recognizers import (
    RecognizerConfig,
    RecognizerRegistry,
    RegexRecognizer,
)

recognizer = RegexRecognizer(
    RecognizerConfig(
        name="employee_id",
        entity_type="EmployeeID",
        confidence=0.85,
        context_rules=(),  # optional ContextRule objects
    ),
    r"\bEMP-\d{6}\b",
)
registry = RecognizerRegistry([recognizer])
findings = registry.scan("employee EMP-123456")
```

Adapters are provided for regexes (`RegexRecognizer`), dictionaries
(`DictionaryRecognizer`), checksum-validated identifiers
(`ChecksumRecognizer`) and existing NER extractors (`NERRecognizer`).

### JSON/YAML

```yaml
recognizers:
  - name: employee_id
    type: regex
    entity_type: EmployeeID
    pattern: '\bEMP-\d{6}\b'
    confidence: 0.85
    context_rules:
      - pattern: employee
        window: 30
        boost: 0.1
    deny_list:
      - EMP-000000
```

```python
registry = RecognizerRegistry.from_file("recognizers.yaml")
```

### Python entry points

Third-party packages can expose recognizers through the `readi.recognizers`
entry-point group:

```toml
[project.entry-points."readi.recognizers"]
employee_id = "my_package.recognizers:EmployeeIDRecognizer"
```

The entry point may reference a `Recognizer` instance, a `Recognizer`
subclass, or a zero-argument factory. Load them with:

```python
registry = RecognizerRegistry()
registry.discover()
```

### Using recognizers with the analyzer

`RecognizerEntityExtractor` adapts a registry to the `EntityExtractor`
interface, so SDK recognizers can run inside a custom `READIAnalyzer`
alongside the built-in extractors.