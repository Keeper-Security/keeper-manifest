"""Typed models for the Keeper PAM declarative manifest v1.

Mirrors manifests/pam-environment.v1.schema.json from the keeper-pam-declarative
package. Canonical field names match Commander's pam_import README so the
model is a superset-compatible wrapper that round-trips without renames.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    PositiveInt,
    SecretStr,
    SerializeAsAny,
    Tag,
    field_validator,
    model_validator,
)

from keeper_manifest.core.normalize import normalize_rbi_repeatable_connection_list

OnOff = Literal["on", "off"]
Environment = Literal["local", "aws", "azure", "domain", "gcp", "github", "hashicorp", "oci"]
ResourceKind = Literal["pamMachine", "pamDatabase", "pamDirectory", "pamRemoteBrowser"]
UserKind = Literal["pamUser", "login"]
SharedFolderSection = Literal["users", "resources"]
RotationMode = Literal["general", "iam_user", "scripts_only"]


class _Model(BaseModel):
    """Shared model config. Permissive so unknown canonical fields survive."""

    model_config = ConfigDict(extra="allow", populate_by_name=True, str_strip_whitespace=True)


# ----------------------------------------------------------------------------
# leaf blocks


class RotationScheduleOnDemand(_Model):
    type: Literal["on-demand"]


class RotationScheduleCron(_Model):
    type: Literal["CRON"]
    cron: str


RotationSchedule = RotationScheduleOnDemand | RotationScheduleCron


class RotationSettings(_Model):
    rotation: RotationMode
    enabled: OnOff = "on"
    schedule: RotationSchedule | None = None
    password_complexity: str | None = None
    pam_profile: bool = False


class Script(_Model):
    file: str
    script_command: str | None = None
    additional_credentials_uid_refs: list[str] = Field(default_factory=list)


class RotationScript(_Model):
    """One rotation script attachment for a pamUser.

    Maps to ``pam rotation script add <user-uid> --script-uid <uid>``.
    Readback is not available (no ``pam rotation info --format=json`` in
    Commander 17.x).  A plan-time warning NOOP row is emitted when this
    field is present; the attachment step runs unconditionally on apply.
    """

    script_uid: str
    script_name: str | None = None


class SftpBlock(_Model):
    enable_sftp: bool | None = None
    sftp_resource_uid_ref: str | None = None
    sftp_user_credentials_uid_ref: str | None = None
    sftp_root_directory: str | None = None
    sftp_upload_directory: str | None = None
    sftp_keepalive_interval: int | None = None


class PortForward(_Model):
    port: str | int | None = None
    reuse_port: bool | None = None
    use_specified_local_port: bool | None = None
    local_port: str | int | None = None
    allow_keeper_db_proxy: bool | None = None
    allow_keeper_rdp_proxy: bool | None = None
    allow_keeper_ssh_proxy: bool | None = None


class JitSettings(_Model):
    create_ephemeral: bool | None = None
    elevate: bool | None = None
    elevation_method: Literal["group", "role"] | None = None
    elevation_string: str | None = None
    base_distinguished_name: str | None = None
    ephemeral_account_type: Literal["linux", "mac", "windows", "domain"] | None = None
    pam_directory_uid_ref: str | None = None


class WorkflowSettings(_Model):
    """Inline PAM workflow settings for a resource (router-stored, keyed by record UID).

    Maps to ``pam workflow create/update <uid> ...`` on the Commander router.
    All fields are optional; omitting means no workflow enforcement.
    """

    approvals_needed: int | None = None
    checkout_needed: bool | None = None
    start_access_on_approval: bool | None = None
    require_reason: bool | None = None
    require_ticket: bool | None = None
    require_mfa: bool | None = None
    access_length: int | None = None  # minutes
    allowed_days: list[Literal["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]] | None = None
    allowed_from_time: str | None = None  # HH:MM
    allowed_to_time: str | None = None  # HH:MM
    allowed_timezone: str | None = None
    approver_uid_refs: list[str] = Field(default_factory=list)


class SaasPluginConfig(_Model):
    """One SaaS rotation plugin attached to a pamUser.

    ``plugin_name`` identifies the Commander gateway plugin.
    ``config`` is opaque key/value - validated at runtime by the gateway.
    ``config_record_uid`` (optional) is the vault UID of the
    ``saasConfiguration`` / login row used by ``pam action saas set``.
    When omitted, apply uses the inline ``pam saas set --user … --plugin … --json …``
    argv shape for preview/dry-run; live Commander apply requires
    ``config_record_uid`` (or use ``keeper-saas-rotation.v1`` bindings).
    """

    plugin_name: str
    config: dict[str, Any] = Field(default_factory=dict)
    config_record_uid: str | None = None


class AiSettings(_Model):
    risk_levels: dict[str, Any] | None = None


class ConnectionAiSettings(_Model):
    enabled: bool | OnOff | None = None
    session_terminate: bool | OnOff | None = None


class AalBinding(_Model):
    aal_level: Literal["AAL1", "AAL2", "AAL3"] | None = None
    phishing_resistant: bool = False
    hardware_bound: bool = False


class MtlsBinding(_Model):
    cert_san_pattern: str | None = None
    cert_validity_hours: int | None = None
    require_mtls: bool = False


class DpopBinding(_Model):
    dpop_required: bool = False
    nonce_lifetime_seconds: int | None = Field(None, ge=10, le=3600)
    bound_alg: Literal["ES256", "RS256", "EdDSA"] | None = None


class NistIdentityBinding(_Model):
    ial: Literal["IAL1", "IAL2", "IAL3"] | None = None
    fal: Literal["FAL1", "FAL2", "FAL3"] | None = None
    assurance_profile: str | None = None


class RotationWhenPolicy(_Model):
    on_pr_merge: bool = False
    on_login_failure: bool = False
    on_anomaly_score_exceed: float | None = Field(None, ge=0.0, le=1.0)
    cron_override: str | None = None


class DriftPolicy(_Model):
    mode: Literal["report", "auto_apply", "block_pipeline"] = "report"
    max_drift_fields: int = Field(5, ge=1)
    notify_slack: str | None = None
    auto_approve: bool = False


# ----------------------------------------------------------------------------
# options


class CommonOptions(_Model):
    connections: OnOff | None = None
    rotation: OnOff | None = None
    tunneling: OnOff | None = None
    remote_browser_isolation: OnOff | None = None
    graphical_session_recording: OnOff | None = None
    text_session_recording: OnOff | None = None
    ai_threat_detection: OnOff | None = None
    ai_terminate_session_on_detection: OnOff | None = None


class ResourceOptions(CommonOptions):
    jit_settings: JitSettings | None = None
    ai_settings: AiSettings | None = None
    # ``workflow_settings`` stays canonical for apply/diff; this nested alias is
    # accepted for schema parity and promoted during resource validation.
    workflow: WorkflowSettings | None = Field(default=None, exclude=True)


class RbiOptions(_Model):
    remote_browser_isolation: OnOff | None = None
    graphical_session_recording: OnOff | None = None


# ----------------------------------------------------------------------------
# connection blocks


class ConnectionBase(_Model):
    protocol: str | None = None
    port: str | int | None = None
    allow_supply_user: bool | None = None
    administrative_credentials_uid_ref: str | None = None
    launch_credentials_uid_ref: str | None = None
    clear_launch_user: bool | None = None
    autofill_credentials_uid_ref: str | None = None
    scrollback: PositiveInt | None = None
    rotate_on_termination: bool | OnOff | None = None
    ai: ConnectionAiSettings | None = None
    recording_include_keys: bool | None = None
    disable_copy: bool | None = None
    disable_paste: bool | None = None
    ignore_server_cert: bool | None = None
    security: Literal["any", "rdp", "nla", "tls", "vmconnect", "default"] | None = None
    drive_redirection_path: Literal["none", "user", "resource"] | None = None
    sftp: SftpBlock | None = None


class RbiConnection(_Model):
    protocol: Literal["http"] = "http"
    autofill_credentials_uid_ref: str | None = None
    autofill_targets: list[str] | None = None
    allow_url_manipulation: bool | None = None
    allowed_url_patterns: list[str] | None = None
    allowed_resource_url_patterns: list[str] | None = None
    allow_file_uploads: bool | OnOff | None = None
    allow_file_downloads: bool | OnOff | None = None
    session_persistence: Literal["none", "user", "resource"] | None = None
    allow_supply_user: bool | OnOff | Literal["default"] | None = None
    clipboard_buffer_size: Literal["256kb", "1mb", "10mb", "50mb", "default"] | None = None
    recording_include_keys: bool | None = None
    disable_copy: bool | None = None
    disable_paste: bool | None = None
    ignore_server_cert: bool | None = None
    disable_audio: bool | None = None
    audio_bit_depth: int | None = None
    audio_channels: int | None = None
    audio_sample_rate: int | None = None

    @field_validator(
        "autofill_targets",
        "allowed_url_patterns",
        "allowed_resource_url_patterns",
        mode="before",
    )
    @classmethod
    def _coerce_rbi_repeatable_lists(cls, v: Any) -> list[str] | None:
        return normalize_rbi_repeatable_connection_list(v)

    @model_validator(mode="before")
    @classmethod
    def _alias_audio_bps(cls, data: Any) -> Any:
        if isinstance(data, dict) and "audio_bps" in data and "audio_bit_depth" not in data:
            data = dict(data)
            data["audio_bit_depth"] = data.pop("audio_bps")
        return data


class PamSettings(_Model):
    options: ResourceOptions | None = None
    allow_supply_host: bool | None = None
    port_forward: PortForward | None = None
    connection: ConnectionBase | None = None


class RbiPamSettings(_Model):
    options: RbiOptions | None = None
    connection: RbiConnection | None = None


# ----------------------------------------------------------------------------
# shared folders


class SharedFolderPermission(_Model):
    name: str
    manage_users: bool | None = None
    manage_records: bool | None = None
    can_edit: bool | None = None
    can_share: bool | None = None


class SharedFolderBlock(_Model):
    uid_ref: str | None = None
    keeper_uid: str | None = None
    subfolder_path: str | None = None
    name: str | None = None
    manage_users: bool | None = None
    manage_records: bool | None = None
    can_edit: bool | None = None
    can_share: bool | None = None
    permissions: list[SharedFolderPermission] = Field(default_factory=list)


class SharedFoldersBlock(_Model):
    users: SharedFolderBlock | None = None
    resources: SharedFolderBlock | None = None


# ----------------------------------------------------------------------------
# gateway + project


class Gateway(_Model):
    uid_ref: str
    name: str
    notes: str | None = None
    mode: Literal["reference_existing", "create"] = "reference_existing"
    keeper_uid: str | None = None
    ksm_application_name: str | None = None


class Project(_Model):
    uid_ref: str | None = None
    project: str


# ----------------------------------------------------------------------------
# PAM configurations


class _PamConfigBase(_Model):
    uid_ref: str
    environment: Environment
    title: str | None = None
    gateway_uid_ref: str | None = None
    options: CommonOptions | None = None
    port_mapping: list[str] | None = None
    default_rotation_schedule: RotationSchedule | None = None
    scripts: list[dict[str, Any]] | None = None
    attachments: list[str] | None = None

    @model_validator(mode="after")
    def _reject_unsupported_config_sidecars(self) -> _PamConfigBase:
        if self.scripts:
            raise ValueError(
                "pam_configurations[].scripts is unsupported and cannot be planned or applied"
            )
        if self.attachments:
            raise ValueError(
                "pam_configurations[].attachments is unsupported and cannot be planned or applied"
            )
        return self


class PamConfigurationLocal(_PamConfigBase):
    environment: Literal["local"] = "local"
    network_id: str | None = None
    network_cidr: str | None = None


class PamConfigurationAws(_PamConfigBase):
    environment: Literal["aws"] = "aws"
    aws_id: str | None = None
    aws_access_key_id: str | None = None
    aws_secret_access_key: SecretStr | None = None
    aws_region_names: list[str] | None = None


class PamConfigurationAzure(_PamConfigBase):
    environment: Literal["azure"] = "azure"
    az_entra_id: str | None = None
    az_client_id: str | None = None
    az_client_secret: SecretStr | None = None
    az_subscription_id: str | None = None
    az_tenant_id: str | None = None
    az_resource_groups: list[str] | None = None


class PamConfigurationDomain(_PamConfigBase):
    environment: Literal["domain"] = "domain"
    dom_domain_id: str | None = None
    dom_hostname: str | None = None
    dom_port: str | int | None = None
    dom_use_ssl: bool | None = None
    dom_scan_dc_cidr: bool | None = None
    dom_network_cidr: str | None = None
    dom_administrative_credential_uid_ref: str | None = None
    dom_user_match: str | None = None


class PamConfigurationGcp(_PamConfigBase):
    environment: Literal["gcp"] = "gcp"
    gcp_id: str | None = None
    gcp_service_account_key: SecretStr | None = None
    gcp_google_admin_email: str | None = None
    gcp_region_names: list[str] | None = None


class PamConfigurationGithub(_PamConfigBase):
    environment: Literal["github"] = "github"
    github_id: str | None = None
    personal_access_token: SecretStr | None = None
    github_base_url: str | None = None


class PamConfigurationHashicorp(_PamConfigBase):
    environment: Literal["hashicorp"] = "hashicorp"
    hashicorp_id: str | None = None
    vault_base_url: str | None = None
    vault_token: SecretStr | None = None
    vault_namespace: str | None = None
    vault_mount_path: str | None = None


class PamConfigurationOci(_PamConfigBase):
    environment: Literal["oci"] = "oci"
    oci_id: str | None = None
    oci_admin_id: str | None = None
    oci_admin_public_key: str | None = None
    oci_admin_private_key: SecretStr | None = None
    oci_tenancy: str | None = None
    oci_region: str | None = None


class PamConfigurationReference(_Model):
    """Reference an existing PAM configuration by its Keeper UID.

    Use ``mode: reference_existing`` + ``keeper_uid`` to bring an already-created
    PAM configuration into scope as a ``uid_ref`` anchor without managing it.
    This enables industry-specific manifests to reference a shared PAM config
    that was created out-of-band (e.g. via Commander CLI or another manifest).
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    uid_ref: str
    mode: Literal["reference_existing"] = "reference_existing"
    keeper_uid: str
    title: str | None = None


def _pam_config_discriminator(v: Any) -> str:
    if isinstance(v, dict):
        if v.get("mode") == "reference_existing":
            return "reference_existing"
        return v.get("environment") or "local"
    return getattr(v, "environment", "local") or "local"


PamConfiguration = Annotated[
    Annotated[PamConfigurationReference, Tag("reference_existing")]
    | Annotated[PamConfigurationLocal, Tag("local")]
    | Annotated[PamConfigurationAws, Tag("aws")]
    | Annotated[PamConfigurationAzure, Tag("azure")]
    | Annotated[PamConfigurationDomain, Tag("domain")]
    | Annotated[PamConfigurationGcp, Tag("gcp")]
    | Annotated[PamConfigurationGithub, Tag("github")]
    | Annotated[PamConfigurationHashicorp, Tag("hashicorp")]
    | Annotated[PamConfigurationOci, Tag("oci")],
    Discriminator(_pam_config_discriminator),
]


# ----------------------------------------------------------------------------
# users


class PamUser(_Model):
    uid_ref: str | None = None
    type: Literal["pamUser"]
    title: str
    notes: str | None = None
    login: str | None = None
    password: SecretStr | None = None
    generate: bool | None = None
    private_pem_key: SecretStr | None = None
    private_key_ksm_ref: str | None = None
    private_key_env_ref: str | None = None
    private_pem_key_ksm_ref: str | None = None
    private_pem_key_env_ref: str | None = None
    shared_folder: str | None = None
    subfolder_path: str | None = None
    distinguished_name: str | None = None
    connect_database: str | None = None
    managed: bool | None = None
    otp: str | None = None
    attachments: list[str] | None = None
    scripts: list[dict[str, Any]] | None = None
    rotation_settings: RotationSettings | None = None
    saas_plugins: list[SaasPluginConfig] = Field(default_factory=list)
    rotation_scripts: list[RotationScript] = Field(default_factory=list)
    script_archive_record_uid: str | None = None
    pam_profile_uid_ref: str | None = None
    aal_binding: AalBinding | None = None

    @model_validator(mode="after")
    def _reject_unsupported_user_attachments(self) -> PamUser:
        if self.attachments:
            raise ValueError("pamUser.attachments is unsupported and cannot be planned or applied")
        return self


class LoginRecord(_Model):
    uid_ref: str | None = None
    type: Literal["login"]
    title: str
    notes: str | None = None
    login: str | None = None
    password: SecretStr | None = None
    generate: bool | None = None
    otp: str | None = None
    shared_folder: str | None = None
    subfolder_path: str | None = None


User = Annotated[PamUser | LoginRecord, Field(discriminator="type")]


# ----------------------------------------------------------------------------
# resources


class _ResourceBase(_Model):
    uid_ref: str
    title: str
    notes: str | None = None
    pam_configuration_uid_ref: str | None = None
    pam_profile_uid_ref: str | None = None
    shared_folder: SharedFolderSection | None = None
    subfolder_path: str | None = None
    otp: str | None = None
    attachments: list[str] | None = None
    aal_binding: AalBinding | None = None
    mtls_binding: MtlsBinding | None = None
    dpop_binding: DpopBinding | None = None
    nist_identity: NistIdentityBinding | None = None
    rotation_when: RotationWhenPolicy | None = None
    secret_class: str | None = Field(
        None,
        description=(
            "Logical class for this secret, e.g. 'db-prod', 'ci-ephemeral'. "
            "Used by refusal predicates."
        ),
    )
    scripts: list[dict[str, Any]] | None = None
    pam_settings: PamSettings | None = None
    workflow_settings: WorkflowSettings | None = None
    users: list[PamUser] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def _promote_options_workflow(cls, data: Any) -> Any:
        if not isinstance(data, dict) or data.get("workflow_settings") is not None:
            return data
        pam_settings = data.get("pam_settings")
        if not isinstance(pam_settings, dict):
            return data
        options = pam_settings.get("options")
        if not isinstance(options, dict) or options.get("workflow") is None:
            return data
        return {**data, "workflow_settings": options.get("workflow")}

    @model_validator(mode="after")
    def _reject_unsupported_resource_scripts(self) -> _ResourceBase:
        if self.scripts:
            raise ValueError(
                "resources[].scripts is unsupported; attach rotation scripts on "
                "resources[].users[].scripts instead"
            )
        return self


class PamMachine(_ResourceBase):
    type: Literal["pamMachine"]
    host: str | None = None
    port: str | int | None = None
    ssl_verification: bool | None = None
    operating_system: Literal["Windows", "Linux", "macOS"] | None = None
    instance_name: str | None = None
    instance_id: str | None = None
    provider_group: str | None = None
    provider_region: str | None = None


class DatabaseTunnelSettings(_Model):
    """pamDatabase tunnel / KeeperDB Proxy declarative fields (Gateway v1.8.0+).

    Omitted from Commander ``pam project import`` JSON; after apply, run
    ``pam tunnel edit --keeper-db-proxy`` with the live tunnel record UID.
    """

    db_proxy_enabled: bool = False
    db_proxy_uid_ref: str | None = Field(
        None,
        description="uid_ref for the tunnel record to pass to pam tunnel edit --keeper-db-proxy",
    )
    db_proxy_local_port: int | None = Field(None, ge=1024, le=65535)


class PamDatabase(_ResourceBase):
    type: Literal["pamDatabase"]
    database_type: Literal[
        "postgresql",
        "postgresql-flexible",
        "mysql",
        "mysql-flexible",
        "mariadb",
        "mariadb-flexible",
        "mssql",
        "oracle",
        "mongodb",
    ]
    host: str | None = None
    port: str | int | None = None
    use_ssl: bool | None = None
    database_id: str | None = None
    provider_group: str | None = None
    provider_region: str | None = None
    tunnel_settings: DatabaseTunnelSettings | None = None


class PamDirectory(_ResourceBase):
    type: Literal["pamDirectory"]
    directory_type: Literal["active_directory", "openldap", "ldap"]
    host: str | None = None
    port: str | int | None = None
    use_ssl: bool | None = None
    domain_name: str | None = None
    alternative_ips: list[str] | None = None
    directory_id: str | None = None
    user_match: str | None = None
    provider_group: str | None = None
    provider_region: str | None = None


class PamRemoteBrowser(_Model):
    uid_ref: str
    type: Literal["pamRemoteBrowser"]
    title: str
    notes: str | None = None
    url: str
    otp: str | None = None
    pam_configuration_uid_ref: str | None = None
    pam_profile_uid_ref: str | None = None
    shared_folder: SharedFolderSection | None = None
    subfolder_path: str | None = None
    attachments: list[str] | None = None
    pam_settings: RbiPamSettings | None = None

    @model_validator(mode="after")
    def _no_rotation(self) -> PamRemoteBrowser:
        opts = self.pam_settings.options if self.pam_settings else None
        if opts is not None:
            extras = getattr(opts, "__pydantic_extra__", {}) or {}
            if "rotation" in extras:
                raise ValueError("pamRemoteBrowser cannot set rotation")
        return self


Resource = Annotated[
    PamMachine | PamDatabase | PamDirectory | PamRemoteBrowser,
    Field(discriminator="type"),
]


# ----------------------------------------------------------------------------
# manifest


class Manifest(_Model):
    version: Literal["1"]
    name: str
    projects: list[Project] = Field(default_factory=list)
    shared_folders: SharedFoldersBlock | None = None
    gateways: list[Gateway] = Field(default_factory=list)
    pam_configurations: list[Annotated[PamConfiguration, SerializeAsAny()]] = Field(
        default_factory=list
    )
    resources: list[Resource] = Field(default_factory=list)
    users: list[User] = Field(default_factory=list)
    must_not_exist: list[str] = Field(
        default_factory=list,
        description=(
            "List of uid_refs that MUST NOT appear in the live tenant after apply. "
            "Validated at plan stage."
        ),
    )
    drift_policy: DriftPolicy | None = None

    @model_validator(mode="after")
    def _reject_unsupported_top_level_user_sidecars(self) -> Manifest:
        for user in self.users:
            if not isinstance(user, PamUser):
                continue
            ident = user.uid_ref or user.title
            for field_name in (
                "scripts",
                "rotation_scripts",
                "script_archive_record_uid",
                "attachments",
            ):
                if getattr(user, field_name, None):
                    raise ValueError(
                        f"top-level users[].{field_name} is unsupported for {ident!r}; "
                        "nest pamUser entries under resources[].users[] instead"
                    )
        return self

    # --- accessor helpers -----------------------------------------------

    def iter_all_users(self) -> list[PamUser | LoginRecord]:
        """Yield global users plus nested users under every resource."""
        acc: list[PamUser | LoginRecord] = list(self.users)
        for resource in self.resources:
            acc.extend(getattr(resource, "users", []) or [])
        return acc

    def find_uid_ref(self, uid_ref: str) -> Any:
        for collection in (
            self.projects,
            self.gateways,
            self.pam_configurations,
            self.resources,
            self.users,
        ):
            for item in collection:
                if getattr(item, "uid_ref", None) == uid_ref:
                    return item
        # nested users
        for resource in self.resources:
            for user in getattr(resource, "users", []) or []:
                if getattr(user, "uid_ref", None) == uid_ref:
                    return user
        # shared folder blocks
        if self.shared_folders is not None:
            for block in (self.shared_folders.users, self.shared_folders.resources):
                if block is not None and getattr(block, "uid_ref", None) == uid_ref:
                    return block
        return None

    def iter_uid_refs(self) -> list[tuple[str, str]]:
        """Return list of (uid_ref, kind) for every object that carries one."""
        out: list[tuple[str, str]] = []
        if self.shared_folders is not None:
            for section_name in ("users", "resources"):
                block = getattr(self.shared_folders, section_name)
                if block is not None and block.uid_ref:
                    out.append((block.uid_ref, f"shared_folder_{section_name}"))
        for project in self.projects:
            if project.uid_ref:
                out.append((project.uid_ref, "project"))
        for gateway in self.gateways:
            out.append((gateway.uid_ref, "gateway"))
        for config in self.pam_configurations:
            out.append((config.uid_ref, "pam_configuration"))
        for resource in self.resources:
            out.append((resource.uid_ref, resource.type))
            for user in getattr(resource, "users", []) or []:
                if user.uid_ref:
                    out.append((user.uid_ref, user.type))
        for user in self.users:
            if user.uid_ref:
                out.append((user.uid_ref, user.type))
        return out
