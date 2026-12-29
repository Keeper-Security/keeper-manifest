"""Secret scanner bridge models - secret-scanner-bridge.v1.

Bridges GitHub Advanced Security secret-scanning alerts to Keeper PAM rotation.
Trigger: GitHub secret scanning API 2026-03-10 + Cloudflare GHAS partner Apr 14 2026.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class _StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SecretScannerSource(StrEnum):
    github = "github"  # GitHub Advanced Security
    gitlab = "gitlab"  # GitLab Ultimate secret detection
    gitleaks = "gitleaks"  # open-source scanner
    keeper_ss = "keeper_ss"  # Official Keeper Secrets Scanner (ss / keeper-ss)
    keeper_ss_hyphen = "keeper-ss"  # CLI alias for Keeper Secrets Scanner


class RotationSeverity(StrEnum):
    critical = "critical"  # rotate immediately, page on-call
    high = "high"  # rotate within 1 hour
    medium = "medium"  # rotate within 24 hours
    low = "low"  # rotate at next scheduled window


class AlertPatternMapping(_StrictModel):
    """Map a scanner secret type to a Keeper rotation target."""

    secret_type: str = Field(
        ...,
        description="Scanner-native secret type, e.g. 'aws_access_key_id', 'cloudflare_api_token'",
    )
    keeper_uid_ref: str = Field(
        ..., description="Keeper Manifest uid_ref of the credential record to rotate"
    )
    rotation_policy_ref: str | None = Field(
        None, description="Keeper Manifest uid_ref of a rotation-policy.v1 manifest to apply"
    )
    severity: RotationSeverity = RotationSeverity.critical
    auto_rotate: bool = Field(
        True, description="Trigger rotation automatically on alert (vs. create ticket only)"
    )
    notify_slack_channel: str | None = None
    liveness_verified: bool | None = Field(
        default=None,
        description="Whether Keeper Secrets Scanner (`ss`) verified the secret is live/active",
    )
    ai_triage_verdict: str | None = Field(
        default=None,
        description="AI triage classification from Keeper Secrets Scanner (`true_positive`, `test_fixture`, etc.)",
    )
    repositories: list[str] | None = Field(
        default=None,
        description="Optional org/repo allowlist restricting which repositories may trigger this mapping",
    )


class WebhookConfig(_StrictModel):
    path: str = Field("/webhook/secret-scanner", description="HTTP path for the webhook receiver")
    hmac_secret_env: str = Field(
        "SECRET_SCANNER_WEBHOOK_SECRET",
        description="Env var holding HMAC secret for webhook verification",
    )
    port: int = Field(8443, ge=1024, le=65535)


class SecretScannerBridgeManifestV1(_StrictModel):
    """Root model for a secret-scanner-bridge.v1 manifest."""

    model_config = ConfigDict(populate_by_name=True, extra="forbid")

    schema_: str = Field("secret-scanner-bridge.v1", alias="schema")
    name: str
    version: str = "1"
    manager: str = "keeper_manifest"
    source: SecretScannerSource = SecretScannerSource.github
    findings_file: str | None = Field(
        default=None,
        description="Optional SARIF or JSON findings artifact from `ss scan --output sarif`",
    )
    require_liveness_verified: bool = Field(
        default=False,
        description="Only rotate/remediate findings verified live by Keeper Secrets Scanner (`ss`)",
    )
    ai_triage_min_confidence: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="Minimum AI triage confidence score (0.0-1.0) from Keeper Secrets Scanner",
    )
    repos: list[str] = Field(
        default_factory=list, description="GitHub org/repo slugs to watch, e.g. ['acme/backend']"
    )
    mappings: list[AlertPatternMapping] = Field(default_factory=lambda: list())
    webhook: WebhookConfig = Field(default_factory=lambda: WebhookConfig())  # type: ignore[call-arg]
    dry_run_mode: bool = Field(
        False, description="Log alerts without triggering rotation (testing)"
    )

    @model_validator(mode="after")
    def _validate_mapping_repos_subset_of_root(self) -> SecretScannerBridgeManifestV1:
        """Ensure every mapping's repository allowlist is a subset of root ``repos``."""
        root_repos = {item.strip().lower() for item in self.repos if item.strip()}
        if not root_repos:
            return self
        for idx, mapping in enumerate(self.mappings):
            mapping_slugs: list[str] = []
            for key in ("repository", "repo"):
                val = getattr(mapping, key, None)
                if isinstance(val, str) and val.strip():
                    mapping_slugs.append(val.strip().lower())
            for list_key in ("repositories", "repos"):
                items = getattr(mapping, list_key, None)
                if isinstance(items, (list, tuple, set)):
                    mapping_slugs.extend(
                        str(item).strip().lower() for item in items if str(item).strip()
                    )
            outside = sorted(slug for slug in set(mapping_slugs) if slug not in root_repos)
            if outside:
                raise ValueError(
                    f"mappings[{idx}] repositories {outside!r} must be a subset of root repos"
                )
        return self
