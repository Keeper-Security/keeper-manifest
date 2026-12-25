# Local apply locking and durable recovery

`keeper_manifest.core.lock.FileLock` excludes concurrent local writers to one
canonical original manifest. CLI, shim and API apply routes share that lock.
Includes use their first original path, in its original order, as the anchor;
credential-resolved temporary files and envelope children do not own locks.
Spec apply joins the same top-level lifetime. A symlink alias resolves to the
same original source. Different source files remain independent: this is a
single-host, per-source advisory exclusion, not a distributed or resource-wide
lease.

The lock is acquired before fresh planning, reconciliation or mutation and held
through final durable publication. Dry-run takes no mutation lock and writes no
journal or registry. Exceptions and `SystemExit` release the OS lock. The stable
`<source>.keeper-manifest-lock` inode remains in place; release clears its
metadata rather than unlinking it. **Do not remove or replace a held lock file.**

## Acquisition and metadata

Unix uses nonblocking `fcntl.flock`; Windows uses nonblocking `msvcrt.locking`.
An in-process registry also excludes overlapping threads. A held lock fails
immediately with `ApplyLockError`; apply does not queue. Descriptor/path checks
refuse symlinks, nonregular files and hard links.

Bounded JSON metadata records holder, PID, process-start stamp, acquisition and
legacy expiry times, plus an informational short root-content hash. Stale or
corrupt metadata can be replaced only after acquiring the OS lock. Metadata
claiming a live PID with its matching start stamp refuses acquisition.
`KEEPER_MANIFEST_LOCK_MAX_BYTES`, `KEEPER_MANIFEST_LOCK_MAX_DEPTH` and
`KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES` configure the existing limits.

## Journal and registry

Non-dry-run apply captures fresh inputs under the lock using the existing bounded
manifest loader. The full ordered list of consumed input SHA256s includes
repeated paths and merge order. Later pathname reads are not substituted for
those captured bytes. One sibling `<source>.keeper-manifest-journal` holds
version 2 snapshots; each run retains its immutable consumed-input epoch.

A pilot row durably records intent **before** its first supported remote side
effect, including its marker, ACL or bootstrap effects. Successful transport
return is a separate `returned` phase. Only a fresh complete observation of the
exact scoped UID, ownership and requested state permits `verified`. Registry
publication follows verified journal publication. Interruption retains an
unresolved operation; a returned response, old checkpoint membership or missing
search result never authorizes blind replay.

Snapshots use a private sibling temporary file, flush and file `fsync`, atomic
replacement, then directory `fsync`. Reads are bounded, no-follow, regular and
single-link checked. Malformed, torn, unknown-version or inconsistent snapshots
fail closed and remain available for inspection. External backup tools that
hard-link active state files cause this refusal; use an exclusively owned state
location instead of weakening those checks.

Journal defaults are 4 MiB, depth 32, 4,096 events and at most 16 completed runs.
`KEEPER_MANIFEST_JOURNAL_MAX_BYTES`, `_MAX_DEPTH` and `_MAX_EVENTS` configure the
first three limits. Only completed history can be compacted; unresolved intent
is retained. If safe retention cannot fit, publication refuses before another
mutation. A new source digest can begin after prior operations verify, retaining
old epoch provenance. A changed digest with any unresolved operation refuses.
Raw commands, decrypted manifests, secret values and raw responses are not
journal content; operation digests still distinguish the full consumed intent.

`<source>.keeper-manifest-state` stores registry version 2, qualified by durable
logical account/context, collection namespace and manifest reference. These IDs
are resolution data, not authorization or proof that a target still exists.
Verified deletes invalidate the exact mapping; noops cannot resurrect it.
Cross-context resolution requires explicit producer admission. Session generation
and SDK object identity remain live-observation checks, not resource identities.
Legacy version 1 checkpoint files remain readable advisory history. Legacy
unscoped registry rows are quarantined rather than attached to a new tenant.

Registry defaults are 4 MiB, depth 32 and 10,000 rows, configurable with
`KEEPER_MANIFEST_APPLY_STATE_MAX_BYTES`, `_MAX_DEPTH` and `_MAX_ROWS`.

## Recovery coverage and limits

Gateway HA retains the native call-local target guard. A known controller UID
under the same authenticated logical context and consumed source can be
reconciled by fresh controller readback against the current requested capacity,
including before a clean-plan shortcut. A changed UID, source, context,
incomplete observation or different frozen intent refuses; name-only matching
does not authorize a replacement write.

Service CRUD retains its fresh scoped marker/field and delete-absence checks.
Its effective injected client endpoint/key fingerprint partitions credentials,
but cannot prove which account an API key currently addresses. Fresh unbound
Service IDs are invocation-local and are omitted from trusted persistent rows.
Unresolved unbound Service history requires manual reconciliation even when the
endpoint, key and folder are unchanged.

Vault, sharing, PAM lifecycle and spec adapters cover their logical row boundaries.
Fresh verification must use their scoped record, marker, folder, ACL, gateway or
backend readback. Partial sidecar/ACL state, ambiguous creates, unsupported
folder/share absence or lifecycle responses without stable UIDs remain uncertain
and require manual verification; they do not become verified mappings. Other
fresh families retain their existing behavior, but unresolved history requiring
an unsupported observer blocks automatic apply, including clean plans.

Journalled vault shared-folder plan rows support native UID CREATE, UPDATE and
DELETE when fresh native caches prove the exact folder, expected parent,
authenticated owner, defaults and requested members. DELETE requires the
existing allow-delete and empty-folder guards, captures owned identity before
the call, and verifies absence afterward, including deletion of the scope itself.
The existing manifest-level feature restrictions remain in force.

Existing sharing shared-folder defaults and managed grants require available
native ACL authority in a read-only preflight before intent or native/sidecar
writes. Empty native member lists are valid when the exact folder and defaults
are authoritative; missing or foreign folder data cannot be normalized into that
proof. Verification still joins owned sidecars to fresh native permissions and
requested expiration. A sidecar cannot prove that an existing-folder native
command changed defaults. Native mismatch or read loss after an effect retains
uncertainty and requires reconciliation.

Session gateway CREATE through the pinned token/config-only bootstrap refuses
before app/gateway effects, intent or registry changes: even `--config-init b64`
does not return a bound native controller UID. Tokens, client IDs and names are
not controller ownership proof. Initialized gateway UPDATE/DELETE retain their
exact-UID readback contracts; dry-run and non-session compatibility remain.

Direct provider calls without an explicit file-backed session retain their
nonpersistent compatibility behavior. The MCP read/propose service still refuses
apply execution. Final installed-package and canonical gate evidence is separate
from focused adapter tests.
