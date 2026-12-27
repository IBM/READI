# Play masking engine

`risk_assessment.masking.play` is a policy-driven masking engine for text,
JSON, CSV, XML and HTML payloads. A policy is a JSON document compiled into a
graph of **Scenes**. **Cues** select fragments, **Directions** guard execution,
**Roles** describe value domains, and **Disguises** replace the selected values.

The engine is independent of the detection pipeline: a Cue can use a regular
expression, a Role, a READI analyzer, JSONPath, XPath, CSS, or a CSV cell
selector.

## Quick start

```python
from risk_assessment.masking.play import Play, PlayState

play = Play.from_file("policy.json")
masked = play.run(
    payload,
    metadata={"environment": "prod"},
    state=PlayState(key=key_bytes, tweak=b"tenant-42"),
)
```

A Play is reusable across documents and threads. Repeatable disguises keep
their state at the Play level; per-call secrets and metadata are passed to
`run`.

## Policy structure

```json
{
  "version": 1,
  "roles": {
    "ipv4": {"type": "ipv4"},
    "ipv6": {"type": "ipv6"},
    "ip": {"type": "restricted", "roles": ["ipv4", "ipv6"]}
  },
  "root": {
    "scene": "text",
    "cues": [
      {
        "select": {"type": "role", "role": "ip"},
        "next": {
          "scene": "mask",
          "role": "ip",
          "disguise": {"type": "encipher"}
        }
      }
    ]
  }
}
```

Every scene accepts an optional `when` Direction. Cue bindings also accept
`when`; mask scenes additionally accept `after`, which discards the masked
result when false.

### Scenes and Cues

| Scene | Cues | Behaviour |
| --- | --- | --- |
| `text` | `regex`, `role`, `detected`, `secrets` | Replaces selected spans |
| `json` | `jpath` | Replaces selected values, preserving layout |
| `csv` | `cell` | Replaces selected cells, preserving quoting |
| `xml` | `xpath` | Replaces element content, including CDATA |
| `html` | `css` | Replaces element content |
| `mask` | — | Leaf scene applying a Disguise |

`jpath` supports `$.key`, `['key']`, `[index]`, `[*]` and `..key`.
`xpath` supports absolute paths, `//`, `*`, `[n]`, `[@attr]` and
`[@attr='value']`. `css` supports tag, `*`, `#id`, `.class`, `[attr]`,
`[attr=value]`, `:first-child`, `:last-child`, `:nth-child(n)`, descendant and
`>` combinators.

The `detected` Cue uses a READI analyzer. Pass an analyzer instance through
`Play.from_dict(..., bindings={"analyzer": analyzer})` in tests or custom
deployments; otherwise one is constructed lazily from `detection_type`
(`pii` or `phi`).

The `secrets` Cue uses the built-in secrets detector pack.  It accepts an
optional `entity_types` list to restrict matches to specific secret types
(for example `["AWSAccessKeyID", "GitHubToken"]`).  See
[Secrets](secrets.md).

## Roles

Roles describe valid values and, when finite, map them to integer indices.

| Type | Purpose |
| --- | --- |
| `integer` | Non-negative integer range |
| `fixed_string` | Fixed-length string over an alphabet |
| `string_set` | Explicit finite set |
| `regex` | Match/search; indexable when `alphabet` and `max_length` bound it |
| `identifier` | Adapter over a readi `Identifier` (match/search only) |
| `ipv4`, `ipv6` | IP addresses as 32/128-bit integers |
| `composite` | Concatenation, indexed in mixed-radix order |
| `union` | Sum of sub-role domains |
| `restricted` | Union whose transformations stay in the matched sub-role |
| `fixed` | Pinned sub-role that is never transformed |

`ipv4`, `ipv6` and `ip` (restricted IPv4/IPv6) are available without a
definition. Role-backed disguises require a Role with a finite integer
domain; policy compilation rejects the others.

## Disguises

| Type | Reversible | Repeatable | Notes |
| --- | --- | --- | --- |
| `redact` | no | always | Fixed symbol/length |
| `redact_size_preserving` | no | always | Keeps input length |
| `format_preserving_redact` | no | always | Keeps punctuation |
| `tag` | no | per Play | Sequential `TYPE-N` labels |
| `tag_hash` | no | always | Legacy truncated hash label |
| `synthetic` | no | per Play | Faker-backed substitution |
| `random_series` | no | never | Requires `series` binding |
| `vault` | yes | per vault | Requires `vault` binding |
| `identity` | no | always | Pass-through |
| `no_action` | no | always | Legacy: returns the entity type |
| `token` | no | per key | Role-preserving tokenization |
| `encipher` | yes | per key | Role-preserving encryption |
| `seal` | yes | per key | AES-SIV authenticated encryption |
| `fabricate` | no | per key or never | Role-valid fabrication |

Existing masking actions are adapted through `ActionDisguise`, so a policy can
use them by name. Custom Python actions can be registered with
`DisguiseRegistry.register`; JSON policies can only reference registered names.

Bindings are supplied at construction time:

```python
play = Play.from_file("policy.json", bindings={"vault": vault, "series": series})
```

## Directions

Directions are a small JSON-logic-style language. They support `eq`, `ne`,
`gt`, `gte`, `lt`, `lte`, `in`, `and`, `or`, `not`, `truthy` and `exists`, with
operands read from `metadata` or `payload.size`. They cannot call Python code.

## CLI

```bash
readi mask input.txt --play policy.json
readi mask input.txt --play policy.json --key-env READI_PLAY_KEY
readi mask input.txt --play policy.json --vault /secure/vault.json
readi play validate policy.json
readi play disguises
```

`--play` is mutually exclusive with `--action`.

## REST API

- `POST /mask` with an inline `play` or a stored `play_id`
- `PUT /plays/{play_id}` to validate and store a policy
- `GET /plays`, `GET /plays/{play_id}`, `DELETE /plays/{play_id}`

The server resolves keys from `READI_PLAY_KEY` and vaults from
`READI_VAULT_PATH`. Raw keys and vault paths are never accepted in requests.

## Security notes

- XML DTDs, entity declarations and external entities are rejected.
- User-supplied regular expressions are compiled with RE2.
- Directions are data, not executable code.
- `PlayState.key` is excluded from `repr`; do not log policies together with
  runtime state.
- `encipher` is a small Feistel/cycle-walking construction, not a
  NIST-validated module. Prefer `token`, `vault`, or `seal` unless format
  preserving encryption is specifically required.