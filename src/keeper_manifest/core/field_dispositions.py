"""Schema-to-plan-to-apply field disposition registry for PAM models.

Every Pydantic model field declared in :mod:`keeper_manifest.core.models` must
have an explicit disposition entry here so no field can silently fall through
diffing, sidecar planning, or apply dispatch.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class FieldDisposition(StrEnum):
    """Canonical lifecycle disposition for a declared manifest model field."""

    DIFFED = "diffed"
    SIDECAR = "sidecar"
    CREATE_OR_APPLY_INTENT = "create_or_apply_intent"
    WRITE_ONLY = "write_only"
    PLACEMENT_OR_METADATA = "placement_or_metadata"
    POLICY_ONLY = "policy_only"
    UNSUPPORTED_REJECT = "unsupported_reject"


@dataclass(frozen=True)
class FieldDispositionEntry:
    """Disposition metadata for one ``(model, field)`` pair."""

    disposition: FieldDisposition
    sidecar_resource_type: str | None = None
    note: str = ""

    def __post_init__(self) -> None:
        if self.disposition is FieldDisposition.SIDECAR:
            if not self.sidecar_resource_type:
                raise ValueError("SIDECAR disposition requires sidecar_resource_type")
        elif self.sidecar_resource_type is not None:
            raise ValueError(
                f"{self.disposition.value} disposition must not set sidecar_resource_type"
            )


def _d(disposition: FieldDisposition, note: str = "") -> FieldDispositionEntry:
    return FieldDispositionEntry(disposition=disposition, note=note)


def _s(sidecar_resource_type: str, note: str = "") -> FieldDispositionEntry:
    return FieldDispositionEntry(
        disposition=FieldDisposition.SIDECAR,
        sidecar_resource_type=sidecar_resource_type,
        note=note,
    )


_DIFFED = _d(FieldDisposition.DIFFED)
_INTENT = _d(FieldDisposition.CREATE_OR_APPLY_INTENT)
_WRITE_ONLY = _d(FieldDisposition.WRITE_ONLY)
_META = _d(FieldDisposition.PLACEMENT_OR_METADATA)
_POLICY = _d(FieldDisposition.POLICY_ONLY)
_REJECT = _d(FieldDisposition.UNSUPPORTED_REJECT)

# Models whose top-level fields flow through core diff functions in ``_diff_fields.py``.
DIFFED_MODEL_NAMES: frozenset[str] = frozenset(
    {
        "_PamConfigBase",
        "PamConfigurationLocal",
        "PamConfigurationAws",
        "PamConfigurationAzure",
        "PamConfigurationDomain",
        "PamConfigurationGcp",
        "PamConfigurationGithub",
        "PamConfigurationHashicorp",
        "PamConfigurationOci",
        "PamUser",
        "LoginRecord",
        "_ResourceBase",
        "PamMachine",
        "PamDatabase",
        "PamDirectory",
        "PamRemoteBrowser",
    }
)

# Keys intentionally listed in ``_DIFF_IGNORED_FIELDS`` that belong to vault/legacy
# payload dicts rather than ``core/models.py`` PAM classes.
DIFF_IGNORED_EXTRA_KEYS: frozenset[str] = frozenset(
    {
        "custom_fields",
        "record_uid",
        "password_ksm_ref",
        "password_env_ref",
        "otp_ksm_ref",
        "otp_env_ref",
        "labels",
        "pam_configuration",
        "gateway",
    }
)

FIELD_DISPOSITIONS: dict[str, dict[str, FieldDispositionEntry]] = {
    "RotationScheduleOnDemand": {
        "type": _DIFFED,
    },
    "RotationScheduleCron": {
        "type": _DIFFED,
        "cron": _DIFFED,
    },
    "RotationSettings": {
        "rotation": _DIFFED,
        "enabled": _DIFFED,
        "schedule": _DIFFED,
        "password_complexity": _DIFFED,
        "pam_profile": _DIFFED,
    },
    "Script": {
        "file": _s("pam_rotation_script"),
        "script_command": _s("pam_rotation_script"),
        "additional_credentials_uid_refs": _s("pam_rotation_script"),
    },
    "RotationScript": {
        "script_uid": _s("pam_rotation_script", "legacy fail-closed conflict"),
        "script_name": _s("pam_rotation_script", "legacy fail-closed conflict"),
    },
    "SftpBlock": {
        "enable_sftp": _DIFFED,
        "sftp_resource_uid_ref": _DIFFED,
        "sftp_user_credentials_uid_ref": _DIFFED,
        "sftp_root_directory": _DIFFED,
        "sftp_upload_directory": _DIFFED,
        "sftp_keepalive_interval": _DIFFED,
    },
    "PortForward": {
        "port": _DIFFED,
        "reuse_port": _DIFFED,
        "use_specified_local_port": _DIFFED,
        "local_port": _DIFFED,
        "allow_keeper_db_proxy": _DIFFED,
        "allow_keeper_rdp_proxy": _DIFFED,
        "allow_keeper_ssh_proxy": _DIFFED,
    },
    "JitSettings": {
        "create_ephemeral": _DIFFED,
        "elevate": _DIFFED,
        "elevation_method": _DIFFED,
        "elevation_string": _DIFFED,
        "base_distinguished_name": _DIFFED,
        "ephemeral_account_type": _DIFFED,
        "pam_directory_uid_ref": _DIFFED,
    },
    "WorkflowSettings": {
        "approvals_needed": _s("pam_workflow_settings"),
        "checkout_needed": _s("pam_workflow_settings"),
        "start_access_on_approval": _s("pam_workflow_settings"),
        "require_reason": _s("pam_workflow_settings"),
        "require_ticket": _s("pam_workflow_settings"),
        "require_mfa": _s("pam_workflow_settings"),
        "access_length": _s("pam_workflow_settings"),
        "allowed_days": _s("pam_workflow_settings"),
        "allowed_from_time": _s("pam_workflow_settings"),
        "allowed_to_time": _s("pam_workflow_settings"),
        "allowed_timezone": _s("pam_workflow_settings", "rejected before apply"),
        "approver_uid_refs": _s("pam_workflow_settings"),
    },
    "SaasPluginConfig": {
        "plugin_name": _DIFFED,
        "config": _DIFFED,
        "config_record_uid": _DIFFED,
    },
    "AiSettings": {
        "risk_levels": _DIFFED,
    },
    "ConnectionAiSettings": {
        "enabled": _WRITE_ONLY,
        "session_terminate": _WRITE_ONLY,
    },
    "AalBinding": {
        "aal_level": _POLICY,
        "phishing_resistant": _POLICY,
        "hardware_bound": _POLICY,
    },
    "MtlsBinding": {
        "cert_san_pattern": _POLICY,
        "cert_validity_hours": _POLICY,
        "require_mtls": _POLICY,
    },
    "DpopBinding": {
        "dpop_required": _POLICY,
        "nonce_lifetime_seconds": _POLICY,
        "bound_alg": _POLICY,
    },
    "NistIdentityBinding": {
        "ial": _POLICY,
        "fal": _POLICY,
        "assurance_profile": _POLICY,
    },
    "RotationWhenPolicy": {
        "on_pr_merge": _POLICY,
        "on_login_failure": _POLICY,
        "on_anomaly_score_exceed": _POLICY,
        "cron_override": _POLICY,
    },
    "DriftPolicy": {
        "mode": _POLICY,
        "max_drift_fields": _POLICY,
        "notify_slack": _POLICY,
        "auto_approve": _POLICY,
    },
    "CommonOptions": {
        "connections": _DIFFED,
        "rotation": _DIFFED,
        "tunneling": _DIFFED,
        "remote_browser_isolation": _DIFFED,
        "graphical_session_recording": _DIFFED,
        "text_session_recording": _DIFFED,
        "ai_threat_detection": _DIFFED,
        "ai_terminate_session_on_detection": _DIFFED,
    },
    "ResourceOptions": {
        "jit_settings": _DIFFED,
        "ai_settings": _DIFFED,
        "workflow": _s("pam_workflow_settings", "alias promoted to workflow_settings"),
    },
    "RbiOptions": {
        "remote_browser_isolation": _DIFFED,
        "graphical_session_recording": _DIFFED,
    },
    "ConnectionBase": {
        "protocol": _DIFFED,
        "port": _DIFFED,
        "allow_supply_user": _DIFFED,
        "administrative_credentials_uid_ref": _DIFFED,
        "launch_credentials_uid_ref": _DIFFED,
        "clear_launch_user": _WRITE_ONLY,
        "autofill_credentials_uid_ref": _DIFFED,
        "scrollback": _WRITE_ONLY,
        "rotate_on_termination": _WRITE_ONLY,
        "ai": _WRITE_ONLY,
        "recording_include_keys": _DIFFED,
        "disable_copy": _DIFFED,
        "disable_paste": _DIFFED,
        "ignore_server_cert": _WRITE_ONLY,
        "security": _DIFFED,
        "drive_redirection_path": _DIFFED,
        "sftp": _DIFFED,
    },
    "RbiConnection": {
        "protocol": _DIFFED,
        "autofill_credentials_uid_ref": _DIFFED,
        "autofill_targets": _DIFFED,
        "allow_url_manipulation": _DIFFED,
        "allowed_url_patterns": _DIFFED,
        "allowed_resource_url_patterns": _DIFFED,
        "allow_file_uploads": _WRITE_ONLY,
        "allow_file_downloads": _WRITE_ONLY,
        "session_persistence": _WRITE_ONLY,
        "allow_supply_user": _DIFFED,
        "clipboard_buffer_size": _DIFFED,
        "recording_include_keys": _DIFFED,
        "disable_copy": _DIFFED,
        "disable_paste": _DIFFED,
        "ignore_server_cert": _DIFFED,
        "disable_audio": _DIFFED,
        "audio_bit_depth": _DIFFED,
        "audio_channels": _DIFFED,
        "audio_sample_rate": _DIFFED,
    },
    "PamSettings": {
        "options": _DIFFED,
        "allow_supply_host": _DIFFED,
        "port_forward": _DIFFED,
        "connection": _DIFFED,
    },
    "RbiPamSettings": {
        "options": _DIFFED,
        "connection": _DIFFED,
    },
    "SharedFolderPermission": {
        "name": _s("pam_folder_permission"),
        "manage_users": _s("pam_folder_permission"),
        "manage_records": _s("pam_folder_permission"),
        "can_edit": _s("pam_folder_permission"),
        "can_share": _s("pam_folder_permission"),
    },
    "SharedFolderBlock": {
        "uid_ref": _META,
        "keeper_uid": _META,
        "subfolder_path": _META,
        "name": _META,
        "manage_users": _META,
        "manage_records": _META,
        "can_edit": _META,
        "can_share": _META,
        "permissions": _s("pam_folder_permission"),
    },
    "SharedFoldersBlock": {
        "users": _META,
        "resources": _META,
    },
    "Gateway": {
        "uid_ref": _META,
        "name": _DIFFED,
        "notes": _DIFFED,
        "mode": _INTENT,
        "keeper_uid": _META,
        "ksm_application_name": _INTENT,
    },
    "Project": {
        "uid_ref": _META,
        "project": _META,
    },
    "_PamConfigBase": {
        "uid_ref": _META,
        "environment": _DIFFED,
        "title": _DIFFED,
        "gateway_uid_ref": _META,
        "options": _DIFFED,
        "port_mapping": _DIFFED,
        "default_rotation_schedule": _DIFFED,
        "scripts": _REJECT,
        "attachments": _REJECT,
    },
    "PamConfigurationLocal": {
        "environment": _DIFFED,
        "network_id": _DIFFED,
        "network_cidr": _DIFFED,
    },
    "PamConfigurationAws": {
        "environment": _DIFFED,
        "aws_id": _DIFFED,
        "aws_access_key_id": _DIFFED,
        "aws_secret_access_key": _DIFFED,
        "aws_region_names": _DIFFED,
    },
    "PamConfigurationAzure": {
        "environment": _DIFFED,
        "az_entra_id": _DIFFED,
        "az_client_id": _DIFFED,
        "az_client_secret": _DIFFED,
        "az_subscription_id": _DIFFED,
        "az_tenant_id": _DIFFED,
        "az_resource_groups": _DIFFED,
    },
    "PamConfigurationDomain": {
        "environment": _DIFFED,
        "dom_domain_id": _DIFFED,
        "dom_hostname": _DIFFED,
        "dom_port": _DIFFED,
        "dom_use_ssl": _DIFFED,
        "dom_scan_dc_cidr": _DIFFED,
        "dom_network_cidr": _DIFFED,
        "dom_administrative_credential_uid_ref": _DIFFED,
        "dom_user_match": _DIFFED,
    },
    "PamConfigurationGcp": {
        "environment": _DIFFED,
        "gcp_id": _DIFFED,
        "gcp_service_account_key": _DIFFED,
        "gcp_google_admin_email": _DIFFED,
        "gcp_region_names": _DIFFED,
    },
    "PamConfigurationGithub": {
        "environment": _DIFFED,
        "github_id": _DIFFED,
        "personal_access_token": _DIFFED,
        "github_base_url": _DIFFED,
    },
    "PamConfigurationHashicorp": {
        "environment": _DIFFED,
        "hashicorp_id": _DIFFED,
        "vault_base_url": _DIFFED,
        "vault_token": _DIFFED,
        "vault_namespace": _DIFFED,
        "vault_mount_path": _DIFFED,
    },
    "PamConfigurationOci": {
        "environment": _DIFFED,
        "oci_id": _DIFFED,
        "oci_admin_id": _DIFFED,
        "oci_admin_public_key": _DIFFED,
        "oci_admin_private_key": _DIFFED,
        "oci_tenancy": _DIFFED,
        "oci_region": _DIFFED,
    },
    "PamConfigurationReference": {
        "uid_ref": _META,
        "mode": _META,
        "keeper_uid": _META,
        "title": _META,
    },
    "PamUser": {
        "uid_ref": _META,
        "type": _DIFFED,
        "title": _DIFFED,
        "notes": _DIFFED,
        "login": _DIFFED,
        "password": _DIFFED,
        "generate": _INTENT,
        "private_pem_key": _DIFFED,
        "private_key_ksm_ref": _INTENT,
        "private_key_env_ref": _INTENT,
        "private_pem_key_ksm_ref": _INTENT,
        "private_pem_key_env_ref": _INTENT,
        "shared_folder": _META,
        "subfolder_path": _META,
        "distinguished_name": _DIFFED,
        "connect_database": _DIFFED,
        "managed": _DIFFED,
        "otp": _DIFFED,
        "attachments": _REJECT,
        "scripts": _s("pam_rotation_script"),
        "rotation_settings": _DIFFED,
        "saas_plugins": _DIFFED,
        "rotation_scripts": _s("pam_rotation_script", "legacy fail-closed conflict"),
        "script_archive_record_uid": _s("pam_rotation_script"),
        "pam_profile_uid_ref": _DIFFED,
        "aal_binding": _POLICY,
    },
    "LoginRecord": {
        "uid_ref": _META,
        "type": _DIFFED,
        "title": _DIFFED,
        "notes": _DIFFED,
        "login": _DIFFED,
        "password": _DIFFED,
        "generate": _INTENT,
        "otp": _DIFFED,
        "shared_folder": _META,
        "subfolder_path": _META,
    },
    "_ResourceBase": {
        "uid_ref": _META,
        "title": _DIFFED,
        "notes": _DIFFED,
        "pam_configuration_uid_ref": _META,
        "pam_profile_uid_ref": _DIFFED,
        "shared_folder": _META,
        "subfolder_path": _META,
        "otp": _DIFFED,
        "attachments": _s("pam_resource_attachment"),
        "aal_binding": _POLICY,
        "mtls_binding": _POLICY,
        "dpop_binding": _POLICY,
        "nist_identity": _POLICY,
        "rotation_when": _POLICY,
        "secret_class": _POLICY,
        "scripts": _REJECT,
        "pam_settings": _DIFFED,
        "workflow_settings": _s("pam_workflow_settings"),
        "users": _META,
    },
    "PamMachine": {
        "type": _DIFFED,
        "host": _DIFFED,
        "port": _DIFFED,
        "ssl_verification": _WRITE_ONLY,
        "operating_system": _DIFFED,
        "instance_name": _DIFFED,
        "instance_id": _DIFFED,
        "provider_group": _DIFFED,
        "provider_region": _DIFFED,
    },
    "DatabaseTunnelSettings": {
        "db_proxy_enabled": _s("pam_tunnel_settings"),
        "db_proxy_uid_ref": _s("pam_tunnel_settings"),
        "db_proxy_local_port": _s("pam_tunnel_settings", "not applied by Commander CLI"),
    },
    "PamDatabase": {
        "type": _DIFFED,
        "database_type": _DIFFED,
        "host": _DIFFED,
        "port": _DIFFED,
        "use_ssl": _DIFFED,
        "database_id": _DIFFED,
        "provider_group": _DIFFED,
        "provider_region": _DIFFED,
        "tunnel_settings": _s("pam_tunnel_settings"),
    },
    "PamDirectory": {
        "type": _DIFFED,
        "directory_type": _DIFFED,
        "host": _DIFFED,
        "port": _DIFFED,
        "use_ssl": _DIFFED,
        "domain_name": _DIFFED,
        "alternative_ips": _DIFFED,
        "directory_id": _DIFFED,
        "user_match": _DIFFED,
        "provider_group": _DIFFED,
        "provider_region": _DIFFED,
    },
    "PamRemoteBrowser": {
        "uid_ref": _META,
        "type": _DIFFED,
        "title": _DIFFED,
        "notes": _DIFFED,
        "url": _DIFFED,
        "otp": _DIFFED,
        "pam_configuration_uid_ref": _META,
        "pam_profile_uid_ref": _DIFFED,
        "shared_folder": _META,
        "subfolder_path": _META,
        "attachments": _s("pam_resource_attachment"),
        "pam_settings": _DIFFED,
    },
    "Manifest": {
        "version": _META,
        "name": _META,
        "projects": _META,
        "shared_folders": _META,
        "gateways": _META,
        "pam_configurations": _META,
        "resources": _META,
        "users": _META,
        "must_not_exist": _POLICY,
        "drift_policy": _POLICY,
    },
}


def sidecar_resource_types() -> frozenset[str]:
    """Return every distinct ``sidecar_resource_type`` registered in ``FIELD_DISPOSITIONS``."""
    return frozenset(
        entry.sidecar_resource_type
        for fields in FIELD_DISPOSITIONS.values()
        for entry in fields.values()
        if entry.disposition is FieldDisposition.SIDECAR and entry.sidecar_resource_type
    )
