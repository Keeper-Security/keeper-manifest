# Commander Service Mode

`CommanderServiceProvider` talks to Keeper Commander Service Mode REST API v2.
It is a transport alternative to the CLI provider: same capability gaps, no
extra unsupported writes.

## Setup

```bash
keeper server --service-mode --port 4020 --api-key <token>
```

Keeper Manifest defaults to `http://localhost:4020` and sends:

```text
api-key: <token>
```

Async queue endpoints used:

| Step | Endpoint |
|---|---|
| Submit | `POST /api/v2/executecommand-async` |
| Poll | `GET /api/v2/status/<request_id>` |
| Result | `GET /api/v2/result/<request_id>` |

File commands use FILEDATA inline JSON, for example:

```json
{"command":"pam project import --filename=FILEDATA","filedata":{"project":"acme"}}
```

## Keeper Manifest Usage

```bash
export KEEPER_SERVICE_URL='http://localhost:4020'
export KEEPER_SERVICE_API_KEY='<token>'
export KEEPER_SERVICE_TIMEOUT=300

keeper-manifest --provider service plan manifest.yaml
keeper-manifest --provider service apply manifest.yaml --auto-approve
```

`KEEPER_SERVICE_URL` defaults to `http://localhost:4020`.
`KEEPER_SERVICE_API_KEY` is required. `KEEPER_SERVICE_TIMEOUT` defaults to 300
seconds.

## Docker / Terraform Pattern

The Keeper Terraform provider commonly runs Commander Service Mode as a sidecar
or local container, then points clients at the service URL and API key. Use the
same pattern for Keeper Manifest: keep Commander login/config inside the service container,
publish only the service port to the Keeper Manifest host, and inject the API key through
the environment.

## TLS

For production-like use, put Commander Service Mode behind TLS or a local TLS
terminating proxy and set:

```bash
export KEEPER_SERVICE_URL='https://commander-service.example.com'
```

Do not send the API key over an untrusted network without TLS. Rotate the key
like any other operator credential.

## Scope

Service Mode submits Commander commands over HTTP. It does not add new Commander
write or readback capability. Unsupported manifest keys remain plan conflicts
through the same detector used by `CommanderCliProvider`.

**Single api-key, no per-MC/persona scoping (known gap).** Service Mode
authenticates with one api-key bound to one Commander session and is PAM-focused;
it is a transport, not a multi-tenant control plane. Per-MC or per-persona
credential scoping is **not** available today - the roadmap direction is an MCP
front-door, not the Service Mode daemon. For MSP fan-out, re-auth per MC with the
`commander` provider rather than expecting Service Mode to scope by managed company.

Phase F1 coverage is mocked-transport only: request shaping, async polling,
JSON response parsing, 429 retry handling, non-zero command result mapping, and
Keeper UID extraction from service result payloads are unit-tested without a
running daemon. A live Service Mode daemon smoke is still pending before claiming
service-provider live verification.

`keeper-manifest-spec.v1` is not routed through Service Mode in this phase.
Use `--provider commander` for live Vault-backed spec records, or `--provider
mock --state-from <spec.yaml>` for offline plan/diff rehearsal.

## Rate limiting (HTTP 429)

When Service Mode returns HTTP 429, the client retries transient responses using
`Retry-After` (bounded backoff). Commander release tip (#2226) returns JSON bodies
with `error` and `result_code` (e.g. `throttled`, `rate_limited`). After retries
exhaust, `CommanderServiceClient` maps those fields into `CapabilityError.next_action`
(plus a backoff hint) so operators see the service-mode message, not a generic
HTTP string.
