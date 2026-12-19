# Outbound email configuration safety

`keeper-email.v1` uses Commander-backed typed records for outbound email
configuration. Secrets are resolved from `keeper-vault:records:<UID>` references.

## Live destination restriction

Omit `folder` when creating a configuration. Live apply currently refuses every
explicit folder destination, including paths and UIDs, before resolving secrets.
Creation without a destination uses the personal vault root.

Commander's email writer accepts a folder UID, not a path, and an unrecognized
destination can silently fall back to root. This integration does not currently
prove destination ownership, so it does not forward explicit destinations.
The schema and offline/dry-run previews can still represent `folder`; that does
not authorize live placement.

## Record identity and ownership

- Discovery checks the native record snapshot as well as Commander list output.
  The list command alone is insufficient because it omits non-owned records.
- Duplicate configuration names, including case-only variants, fail closed.
  A foreign target name also blocks creation or renaming into that name.
- Update and delete require an exact record UID, matching versioned manifest
  metadata, and the native current-account owner flag equal to `True`.
  Editable markers, account-UID hints, and edit permissions are not owner proof.
- Native state is refreshed and checked before secret resolution and each
  update, delete, or metadata write. Missing ownership or incomplete native
  record visibility refuses the operation rather than adopting a record by name.
- Creation tracks the UID returned by the SDK. Reference metadata is written
  only after new-record, ownership, and configuration readback checks.

SDK stdout, stderr, logs, and exception diagnostics are suppressed because they
can contain credentials. Errors identify the failed operation without including
raw output or secret-bearing exception chains.

These checks are local preflight checks, not a server-side ownership transaction.
If ownership or readback fails after a body write, the operation can be partially
applied; inspect and re-plan rather than assuming rollback or replaying blindly.
