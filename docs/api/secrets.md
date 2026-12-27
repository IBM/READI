# secrets

Detector pack for secrets and credentials in source code and configuration
data: cloud keys, API tokens, private keys, connection strings, dotenv
assignments and generic secret-like assignments.

::: risk_assessment.secrets

## Adding a new secret type

Create a `SecretDetector` with a compiled regex, an entity type and optional
entropy/validation hooks, then pass it to `SecretScanner`:

```python
import re

from risk_assessment.secrets import SecretDetector, SecretScanner, builtin_detectors

internal = SecretDetector(
    name="internal_token",
    pattern=re.compile(r"\bINT-[A-Z0-9]{16}\b"),
    entity_type="InternalToken",
    confidence=0.95,
    min_entropy=3.0,  # optional Shannon-entropy floor in bits per character
)

scanner = SecretScanner(detectors=[*builtin_detectors(), internal])
findings = scanner.scan(text)
```

Use `validator` for checksum-style hooks: a callable receiving the matched
value and returning `False` rejects the finding.  Placeholder values
(`changeme`, `your_api_key_here`, …) are filtered automatically.

Findings can be redacted with `mask_secrets`, exposed as READI entities via
`SecretsEntityExtractor`, or selected in a Play policy with the `secrets`
cue.