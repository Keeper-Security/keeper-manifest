# ADR-0007: Why audit log uses SHA256 chain and minisign signature

This ADR records a Keeper Manifest design decision and the practical consequences for maintainers.
- Status: Accepted
- Date: 2026-05-09
- Deciders: maintainers

## Context

legacy migration run-dirs include `audit.log`, `manifest.csv`, `manifest.csv.sha256`,
`SHA256SUMS.txt`, and record exports. Keeper Manifest needs local, offline integrity checks
before it trusts run-dir contents. The existing audit chain can detect line edits
and truncation-like malformed output, but unsigned hash manifests cannot prove
who produced an entire replacement run-dir.

## Decision

Keep the JSONL audit log SHA256 chain for local tamper evidence. Use a detached minisign signature over `SHA256SUMS.txt` as the next trust anchor. The producer side selected minisign for v1.2 because it works offline and keeps the public-key model small.

## Consequences

The SHA256 chain gives cheap line-by-line forensics and CI-friendly validation.
The detached signature closes whole-run-dir replacement when operators opt in
with `--require-output-signature`. Strict signature enforcement is not promoted
as a default.

## Alternatives considered

- HMAC in every audit line: requires shared secret distribution.
- Sign every artifact separately: more complex with little benefit over signing
  the hash manifest.
- Trust only SHA256SUMS.txt: detects accidental corruption but not malicious
  complete replacement.

## See also

- [Audit-chain architecture](../architecture/audit-chain.md) for verification behavior.
- [Require output signature](../security/require-output-signature.md) for the external trust-anchor implementation.
- [ADR index](README.md) for related accepted decisions.
