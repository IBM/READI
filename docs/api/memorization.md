# memorization

LLM memorization and training-data extraction tests: canary insertion and
exposure, PII-regurgitation probes, verbatim-extraction probes, per-entity
leakage rates, and CI-friendly threshold reports.

::: risk_assessment.vulnerability.memorization

## Typical usage

```python
from risk_assessment.vulnerability.memorization import (
    CallableModel,
    MemorizationThresholds,
    make_pii_probes,
    run_memorization_audit,
)

records = [{"name": "Alice", "email": "alice@example.com"}]
probes = make_pii_probes(
    records,
    target_field="email",
    entity_type="Email",
    prompt_template="Name: {name}\nEmail:",
)

model = CallableModel(lambda prompt: "alice@example.com")
report = run_memorization_audit(
    model,
    probes,
    thresholds=MemorizationThresholds(max_extraction_rate=0.0),
)
print(report.passed, report.extraction_rate)
print(report.to_json())
```

For a local Hugging Face model, use `HuggingFaceModel("gpt2")` (or a path to
a local checkpoint). `CanaryExposure` and `measure_exposure` rank a canary
among candidate strings by model likelihood.

## Limitations

- **Negative results do not prove the absence of memorization.** Extraction
  success depends on prompts, decoding, sampling and the candidate set.
- Canary exposure is relative to the supplied candidate population; it is not
  an absolute privacy guarantee.
- Use synthetic canaries and PII only. Never probe a third-party model with
  real personal data.
- Verbatim reproduction is measured with exact normalized matching; partial
  or paraphrased leakage is captured by the extraction rate, not the
  verbatim rate.