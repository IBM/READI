# gateway

Optional `gateway` extra: an OpenAI-compatible privacy gateway with
reversible pseudonymization. Requests are pseudonymized before they leave
the trust boundary; responses are deanonymized on the way back using
session-scoped vault mappings.

::: risk_assessment.entry_points.gateway.config

::: risk_assessment.entry_points.gateway.sessions

::: risk_assessment.entry_points.gateway.pseudonymizer

## Running

```bash
pip install 'readi-privacy[gateway]'
read -rsp "OpenAI API key: " OPENAI_API_KEY; export OPENAI_API_KEY; echo
uvicorn risk_assessment.entry_points.gateway.api:app
```

Point any OpenAI-compatible client at `http://localhost:8000/v1`:

```bash
curl http://localhost:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H 'X-READI-Tenant-ID: acme' \
  -d '{"model": "gpt-4", "messages": [{"role": "user", "content": "Email alice@example.com"}]}'
```

The response carries an `X-READI-Session-ID` header. Send it on subsequent
requests to keep the same pseudonym mapping; omit it to start a new session.
`stream: true` is supported, including surrogates split across SSE chunks.

## Configuration

Environment variables:

| Variable | Purpose |
| --- | --- |
| `READI_GATEWAY_UPSTREAM_URL` | Upstream OpenAI-compatible base URL (default `https://api.openai.com/v1`) |
| `READI_GATEWAY_API_KEY` | Upstream bearer token; falls back to `OPENAI_API_KEY` |
| `READI_GATEWAY_DETECTION_TYPE` | `phi` (default) or `pii` |
| `READI_GATEWAY_ENTITY_TYPES` | Comma-separated entity types to pseudonymize (default: all) |
| `READI_GATEWAY_FAIL_CLOSED` | `false` to forward original text when detection fails (default `true`) |
| `READI_GATEWAY_SESSION_TTL` | Session idle TTL in seconds (default 3600) |
| `READI_GATEWAY_TIMEOUT` | Upstream timeout in seconds (default 60) |

Policies can be selected per route, model, or tenant through
`GatewayConfig`. Audit events are emitted as JSON on the
`readi.gateway.audit` logger and never contain request/response text or
pseudonym mappings.