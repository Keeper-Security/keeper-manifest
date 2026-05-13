# File Locking

Keeper Manifest uses `keeper_manifest/core/lock.py::FileLock` to prevent two local `keeper-manifest apply`
processes from acting on the same manifest at the same time. The lock file
lives next to the manifest as `<manifest>.keeper-manifest-lock`.

## Acquisition Model

Acquisition is atomic:

- Unix uses `fcntl.flock(..., LOCK_EX | LOCK_NB)`.
- Windows uses `msvcrt.locking(..., LK_NBLCK, 1)`.
- Threads in the same Python process are also guarded by an in-process registry,
  because POSIX file locks are process-scoped.

An acquirer either gets the exclusive lock or receives `ApplyLockError`. Keeper Manifest
does not wait or queue behind a held lock.

## Lock Metadata

The lock file contains bounded JSON metadata:

- `holder`: `hostname:pid`
- `pid`: holder process ID
- `pid_start_time`: platform process-start stamp when available
- `acquired_at`: Unix timestamp
- `expires_at`: legacy timeout timestamp
- `manifest_hash`: SHA256 prefix of the manifest content

Metadata reads use `KEEPER_MANIFEST_LOCK_MAX_BYTES` and `KEEPER_MANIFEST_LOCK_MAX_DEPTH`, and manifest
hashing uses `KEEPER_MANIFEST_LOCK_MAX_MANIFEST_BYTES`.

## Stale Cleanup

After the OS lock is acquired, Keeper Manifest inspects any existing metadata. A leftover
lock file is treated as stale when:

- `expires_at` is in the past,
- the recorded PID no longer exists, or
- the recorded PID exists but its current process-start stamp differs from
  `pid_start_time`.

Stale or corrupt metadata is overwritten while the OS lock is held. If metadata
points to a live PID with the same start stamp, acquisition fails closed instead
of stealing the lock.

## Operator Response

If `ApplyLockError` says a lock is held, wait for the active apply to finish.
Remove `<manifest>.keeper-manifest-lock` only after confirming no matching process is still
running. On normal exit and context-manager exceptions, Keeper Manifest releases the OS lock
and removes the lock file.

`keeper-manifest-mcp-server` does not currently take apply locks because it is an
untrusted-tier read/propose service and blocks apply execution.
