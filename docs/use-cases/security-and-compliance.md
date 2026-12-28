---
description: Generate evidence and keep secrets out of manifests.
---

# Security & Compliance

## Security & Compliance - proof, not promises

**Who this is for:** security engineers and compliance owners who need auditable change control.

**What you get:** generated or referenced secrets, structured audit logs, read-only posture reports, and evidence bundles.

### 1. Credentials never sit in your files

Three tiers, from safest to most explicit:

| Tier          | How                                          | When                                                    |
| ------------- | -------------------------------------------- | ------------------------------------------------------- |
| **Generate**  | Typed `password` field with `generate: true` | Default. Nothing sensitive in Git.                      |
| **Sealed**    | `sealed: true` and `--ack-sealed`            | Seed a real value once. Keep it out of normal commits.  |
| **Reference** | Typed field with `value_ksm_ref`             | The value lives in KSM. The manifest only points at it. |

```yaml
records:
  - uid_ref: rec.svc-account
    type: login
    title: "Service Account"
    fields:
      - type: login
        value: ["svc@example.com"]
      - type: password
        generate: true
```

Plaintext credential scanning is fail-closed. If you put a raw secret in a manifest, the command stops.

Vault fields use `value_ksm_ref`, and PAM user/login fields use `password_ksm_ref` or `otp_ksm_ref`. For scoped child-process secret injection, use `keeper-manifest run --identity <ID> --manifest <PATH>`. For thin Commander CLI pass-through, use `keeper-manifest keeper-run [--sanitize-uids] [--json] <COMMAND>...`.

### 2. Every apply is audited

Applies write a structured, hash-chained audit log:

```bash
keeper-manifest audit explain audit.log --summary
```

You get operation counts, a time span, and a line-by-line SHA256 chain.

### 3. Read-only posture reports

Pull redacted reports straight from Commander:

```bash
keeper-manifest report password-report --sanitize-uids
keeper-manifest report compliance-report --node "Acme Corp"
keeper-manifest report nhi-audit --tier-limit 50 --format table
```

### 4. One-command compliance evidence

Describe the evidence you need in a `compliance-bundle.v1` manifest, then render it:

```bash
keeper-manifest bundle acme-soc2-bundle.yaml --dry-run
keeper-manifest bundle acme-soc2-bundle.yaml --output-dir ./evidence-2026Q3
```

### 5. Lock down critical manifests

Add a `lock:` envelope so a manifest or resource refuses edits and deletes:

```yaml
lock:
  mode: enforce
```

Unlock paths are `gitops` and `env_flag`.

### Gotchas

* Audit-policy enforcement is schema-only today.
* Compliance bundles generate evidence. They do not write attestation records.
* Reports are read-only by design.
