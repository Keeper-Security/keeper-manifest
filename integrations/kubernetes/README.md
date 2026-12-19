# Keeper Manifest Kubernetes Integration

> **Versioning:** This Kubernetes adapter follows the keeper-manifest release tag. v0.1.0 of this adapter
> is compatible with keeper-manifest v0.1.0.

Kubernetes operator, ESO, Flux, and ArgoCD prototype assets for Keeper Manifest.

**Status:** Reference implementation - not production. Use these assets for
review, demos, and controlled lab validation until the operator and GitOps
contracts have live hardening evidence.

## Operator reference binding

The `PamEnvironment` operator requires both its ConfigMap and Secret to carry
`keeper.io/pamenvironment-uid: <PamEnvironment metadata.uid>`. The Secret must
also carry `keeper.io/manifest-configmap-uid: <ConfigMap metadata.uid>`.
Create the CR and ConfigMap first, then have trusted deployment automation
annotate the credential Secret. This binds the credential to the exact
server-issued CR and manifest object, rather than accepting a name supplied
by any CR author. Missing or mismatched bindings stop reconciliation before
decoding credentials or invoking `keeper-manifest`, including dry-run.

Restrict write access to the bound Secret and ConfigMap; a principal who can
change their annotations or the bound manifest can redirect an authorized
reconcile. Scope the operator service account to only the needed namespaces
and resource verbs.

## Native record identity and provider selection

`generate-k8s-externalsecret` requires an explicit `keeper_uid` for every record,
encoded as a canonical 16-byte base64url Keeper UID. It never substitutes a
logical `uid_ref`, title, or path. Obtain and independently verify that UID in
the intended Keeper account before generating resources. Generation is offline:
syntax validation is not proof that a record exists or that you own it. Keep
bridge client scopes restricted to the intended UIDs and fields.

The Commander ESO bridge checks that the returned top-level native `record_uid`
exactly matches the requested UID **before** extracting any secret fields.
Missing/mismatched identities are refused. It requests Commander's `--legacy`
JSON projection because ordinary typed JSON merges editable record data over
native metadata in the pinned SDK. This projection uses legacy field names;
typed custom fields can appear as `type:label` (for example `text:env_key`), and
complex typed values may be flattened. Review generated `remoteRef.property`
values against that projection; this generator does not verify field availability.
KSM resolution is separate and unchanged.

The PAM operator explicitly selects `--provider commander` for initial plan,
apply, and post-apply plan, including dry-run. It never relies on the CLI's mock
provider default. Provider/authentication failures therefore stop reconciliation
rather than reporting a successful mock converge.
