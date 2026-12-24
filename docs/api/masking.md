# masking

::: risk_assessment.masking

## Partitioned masking

`risk_assessment.masking.partition` defines the substrate-agnostic contract for
masking an iterable of partitions, including ordering, per-partition error
handling, report aggregation, and serialization. See
[Partitioned masking](partition.md) for the contract, partition-safety rules,
and the pandas benchmark baseline.

## Reversible pseudonymization

`pseudonymize_factory` adds an encrypted, reversible action to a masking
policy. The same entity value receives the same pseudonym across runs, while
the original value is stored only in the encrypted vault.

### 1. Create a vault key

Generate a 256-bit key and expose it to the process. Keep it separate from the
vault file; losing it makes the vault unrecoverable.

```bash
export READI_VAULT_KEY="$(uv run python -c \
  'from risk_assessment.masking import generate_vault_key; print(generate_vault_key())')"
```

For production, implement `VaultKeyProvider` against your KMS/HSM rather than
using an environment-variable key. Use `vault.rotate_key(new_provider)` to
re-wrap the vault data key after rotating the KEK.

### 2. Pseudonymize

```python
from risk_assessment.masking import EncryptedFileVault, pseudonymize_factory

vault = EncryptedFileVault("/secure/path/pseudonyms.json")
action = pseudonymize_factory(vault)

pseudonym = action("Email", "person@example.com")
assert action("Email", "person@example.com") == pseudonym
```

The action can be used directly in a `cleanse_dataframe_field` transformation
policy. Audit entries produced by that action are marked `reversible=True`.

### 3. Re-identify through an authorized, audited path

```python
from risk_assessment.masking import JsonlAccessLog, ReidentificationService


def authorizer(actor: str, purpose: str, pseudonym: str) -> bool:
    # Replace with a check against your authenticated identity/role context.
    return actor == "privacy-officer" and purpose == "data-correction"


service = ReidentificationService(
    vault=vault,
    authorizer=authorizer,
    access_log=JsonlAccessLog("/secure/path/vault-access.jsonl"),
)
original = service.reidentify(
    pseudonym,
    actor="privacy-officer",
    purpose="data-correction",
)
```

`actor` and `purpose` are audit attributes, not proof of identity. Derive them
from an authenticated caller context. Every attempt is logged; original values
are never written to the access log, and an audit-write failure prevents
re-identification.

The vault and access log contain sensitive data. Restrict filesystem access,
back up the KEK separately, and do not expose `EncryptedFileVault.resolve`
directly to untrusted callers.
