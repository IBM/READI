# auth

Optional `security` extra: authenticated multi-tenant API and vault governance.

::: risk_assessment.entry_points.auth.config

::: risk_assessment.entry_points.auth.identity

::: risk_assessment.entry_points.auth.tenancy

## Running

```bash
pip install 'readi-privacy[security]'
export READI_AUTH_API_KEYS="$(cat /path/to/api-keys.json)"
read -rsp "JWT signing value: " READI_AUTH_JWT_SECRET; export READI_AUTH_JWT_SECRET; echo
uvicorn risk_assessment.entry_points.auth.api:app
```

Authenticate with an API key header or a bearer JWT.

## Roles

| Role | Permissions |
| --- | --- |
| `mask` | Detect and mask text; read policies |
| `policy-admin` | Manage policies and vault lifecycle (erase, re-key, cleanup) |
| `reidentify` | Resolve pseudonyms through the audited re-identification endpoint |
| `auditor` | Export the tenant audit trail and vault metadata |

## Tenancy and governance

- Every tenant has an isolated policy store and encrypted vault namespace.
- Vault entries are encrypted at rest with a per-tenant AES-256-GCM key
  derived from `READI_AUTH_VAULT_KEY` (or generated per tenant when unset).
- Vault lifecycle: entry TTL (`READI_AUTH_VAULT_TTL`), erasure
  (`POST /v1/vault/erase`), re-keying (`POST /v1/vault/rekey`), and metadata
  listing (`GET /v1/vault/entries`, never includes originals).
- Per-tenant token-bucket rate limiting (`READI_AUTH_RATE_LIMIT`, requests
  per minute; 0 disables).
- Every authenticated operation is recorded on the tenant's audit trail with
  subject, roles and outcome; export it at `GET /v1/audit`.

## Configuration

| Variable | Purpose |
| --- | --- |
| `READI_AUTH_API_KEYS` | JSON map of API key to `{subject, tenant, roles}` |
| `READI_AUTH_JWT_SECRET` | Shared secret for HS256/HS384/HS512 JWTs |
| `READI_AUTH_JWKS_URL` | OIDC/JWKS endpoint for asymmetric JWT validation |
| `READI_AUTH_JWT_ISSUER` / `READI_AUTH_JWT_AUDIENCE` | Optional claim validation |
| `READI_AUTH_DETECTION_TYPE` | `phi` (default) or `pii` |
| `READI_AUTH_RATE_LIMIT` | Requests per minute per tenant (default 60) |
| `READI_AUTH_VAULT_TTL` | Vault entry TTL in seconds |
| `READI_AUTH_VAULT_KEY` | Base64-encoded 32-byte master key for tenant vaults |
| `READI_AUTH_AUDIT_LOG` | JSONL path for the audit trail |