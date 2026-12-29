# Commander Service Mode

`CommanderServiceProvider` uses Commander REST API v2 for a deliberately limited
record-management lane. It is not a replacement for the full `commander` provider.

## Setup

Configure Commander with its supported service commands and enable the async queue:

```bash
keeper service-create -q y -c 'ls,get,whoami,record-add,record-update,rm'
keeper service-start
```

Include `whoami` in the Service Mode `-c` command allowlist so Keeper Manifest can
fail-closed verify the daemon session identity and ownership before mutations.

Complete the service configuration prompts and retain the generated API key securely.
Queue mode is required for the `/api/v2/` endpoints. Keeper Manifest uses the
`api-key` request header; the daemon owns the Keeper login session.

```bash
export KEEPER_SERVICE_URL='http://localhost:4020'
export KEEPER_SERVICE_API_KEY='<service-api-key>'
export KEEPER_SERVICE_TIMEOUT=300

keeper-manifest --provider service --folder-uid FOLDER_UID plan basic-records.yaml
keeper-manifest --provider service --folder-uid FOLDER_UID plan --json --out plan.json basic-records.yaml
keeper-manifest --provider service --folder-uid FOLDER_UID apply --plan plan.json --expected-plan-sha256 <plan_sha256> --auto-approve basic-records.yaml
```

An explicit `--folder-uid` (or `KEEPER_DECLARATIVE_FOLDER`) is required. Discovery
lists records in that folder and reads each record through `get --format=json`.
Malformed or missing readback fails rather than appearing to be an empty tenant.
Commander can return blank output for an empty folder. The adapter accepts that
only after a separate `get` response proves the exact folder identity and its
empty record list (or the native empty shared-folder response). An unknown,
nonempty or unenumerated folder still fails closed.
Folder and record UIDs beginning with `-` cannot be addressed safely by this lane:
Commander Service Mode forbids the `--` argument separator. Use `commander` for those UIDs.
Commander `18.1.11+` also blocks permanent NSF conversion commands (`nsf-convert`,
`nsf-convert-record`, `nsf-convert-folder`) and rejects host `attachments`/`scripts`
file paths inside Service Mode PAM `FILEDATA` imports (`KC-1530`, `KC-1532`); Keeper
Manifest fails closed on both before HTTP submission.

Commander `18.2.1+` further hardens Service Mode: `pam project import`/`extend`/`update`
accept only the request's `FILEDATA` payload (host filesystem paths are rejected,
`KC-1592`), `ksm` passthrough is refused at request time, onboarding and email-config
routes enforce the API key's command list, and startup warns when TLS certificate or key
paths are configured but missing.

For headless Kubernetes or CI deployments without a static `config.json`, Commander
`18.1.11+` supports OIDC federated daemon login (`keepercommander.federated_login`,
configured via `KEEPER_FEDERATED_CONFIG`, `KEEPER_OIDC_TOKEN_FILE`, and
`KEEPER_SERVICE_API_KEY_FILE` alongside `secrets-manager client add --federated
--access-type vault-session --include-data-key`). On Commander `18.2.1+`, the Docker setup
commands (`service-docker-setup`, `service-now-app-setup`, `terraform-app-setup`, and
SailPoint setup) also support `--oidc-*` federated login and Kubernetes manifest
generation (`--kubernetes-namespace`, `--kubernetes-service-account`, `KC-1431`), aligned
with the [Commander Service Mode OIDC documentation](https://docs.keeper.io/keeperpam/secrets-manager/about/federated-identity-with-oauth-oidc/commander-service-mode).
The HTTP API key transport between Keeper Manifest and the Service Mode daemon remains
unchanged.

## Supported record subset

The lane creates, updates and removes basic `login`, `pamMachine`, `pamDatabase`,
`pamDirectory` and `pamUser` records. Supported fields are title, notes, login,
URL, host/port and the flat database type/ID, directory type/ID and operating-system
metadata fields. Record type changes are not supported.
Notes containing a literal backslash followed by `n`, or a NUL character, and
updates whose notes begin with `+`, are rejected before any mutation because
Commander transforms those values. Ordinary notes and actual newlines remain supported.

Creates use `record-add` once per planned record. Updates use incremental
`record-update` field assignments, preserving undeclared fields. Removal uses
`rm --force`, removing the record from the daemon account's vault; it does not
request a global purge. Ownership markers are written and read back. Updates
verify declared readable fields and title, and removals verify absence from the
scoped folder. An HTTP success response alone does not prove a successful mutation.
Fresh preflight rechecks marker manager, version and manifest ownership before
any mutation, so a saved plan cannot overwrite a record whose ownership changed.

Unsupported fields and mixed plans are checked before the first mutation.
Credentials, generated passwords, OTPs, arbitrary custom-field collections,
attachments, PAM configuration/gateway lifecycle, nested users, shared-folder
management, PAM relationships, rotation, connection/tunnel/workflow settings,
MSP fan-out and other manifest families require `--provider commander`.
A PAM record created here is a basic vault record; it does not configure working
PAM connections or rotation. Unsupported manifests become plan conflicts or
capability errors, never whole-project imports or fabricated PAM commands.

## Transport and deployment

| Step | Endpoint |
|---|---|
| Submit | `POST /api/v2/executecommand-async` |
| Poll | `GET /api/v2/status/<request_id>` |
| Result | `GET /api/v2/result/<request_id>` |

The default URL is `http://localhost:4020`; remote hosts require HTTPS. Keep the
Commander credentials/configuration with the daemon, expose only its service
endpoint to the client, and inject the API key through the environment.
Service Mode uses one key bound to one session; it does not provide per-customer
or per-persona credential scoping.

The client bounds successful responses and HTTP error-body reads to 1 MiB, reading
streamed payloads in 64 KiB chunks while enforcing a single execution-local
monotonic operation deadline (`KEEPER_SERVICE_TIMEOUT`, default `300` seconds)
shared across async submission, status polling, backoff waits and result retrieval.
Each HTTP call uses the remaining operation budget and never starts a follow-up
status or result request after the operation deadline expires, raising
`ServiceOperationTimeoutError` (a `CapabilityError` subclass) with redacted
diagnostics (`phase`, `request_id`, `elapsed_seconds`, `timeout_seconds`).
Daemon readiness checks during `service-start` use a separate startup budget
(`_service_start_timeout`) so readiness polling does not consume the command budget.

HTTP 429 responses are the only retried transport failures (up to three attempts);
HTTP 401/5xx, malformed JSON and payload-limit violations fail immediately without
retry sleeps. A finite non-negative `Retry-After` header is honored only when it fits
within the remaining operation deadline; if the requested delay meets or exceeds the
remaining budget, the client fails closed immediately with `ServiceOperationTimeoutError`
instead of sleeping past the deadline. Mutating `POST /api/v2/executecommand-async`
calls retry on HTTP 429 only when the daemon explicitly reports pre-acceptance queue
throttling (`result_code == "rate_limited"` with no `request_id`), preventing duplicate
mutation submission after ambiguous or post-submit timeouts.

Validation is offline: pinned Commander parser, service command-policy and real
typed-field-assignment contracts, simulated daemon round trips, readback failures,
and fail-closed preflight tests. A live daemon/tenant smoke remains outstanding;
these tests do not establish live tenant compatibility.
