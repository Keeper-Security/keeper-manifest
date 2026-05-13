# Deprecated Manifests — Demoview Bridge (pre-2026-05-15)

These three manifests attempted to grant the shared `demoview@augenblik.eu`
account access to all three persona MCs (`acme-fintech`, `acme-saas`,
`acme-healthcare`) via the enterprise-invite path
(`keeper-enterprise.v1` → user invite → wait for accept → role attach).

**Why deprecated**: the invite path required the operator (or Craig) to
manually accept three invitations in the Keeper desktop / mobile app before
the role attach could complete. That violated the hard demo constraint of
"no manual invite acceptance."

**Replacement**: per-MC unique demoview emails under the reserved
`augenblik.eu` domain, bootstrapped directly via `msp-target-admin-bootstrap.v1`:

- `.internal/environments/acme-fintech/11-demoview-bootstrap.yaml` →
  `demoview-fintech@augenblik.eu`
- `.internal/environments/acme-saas/11-demoview-bootstrap.yaml` →
  `demoview-saas@augenblik.eu`
- `.internal/environments/acme-healthcare/11-demoview-bootstrap.yaml` →
  `demoview-healthcare@augenblik.eu`

The bootstrap path uses Commander's `CreateEnterpriseUserCommand` with the
MSP admin's approved-device identity, bypassing email verification entirely
(reserved-domain mechanism). `admin: true` triggers the inline Keeper
Administrator role attach so the user is provisioned directly with the
required privileges.

These deprecated manifests are kept for audit trail. Do not re-apply them.
