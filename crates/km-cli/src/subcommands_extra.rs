//! Extended CLI subcommand surface for `keeper-manifest` (`km-cli`).
//!
//! Defines `clap` subcommands/args and pure-Rust handlers for diagnostics, MCP,
//! governance, snapshots, discovery/import/export, 11+ executive/compliance reports,
//! bundles/verification, CI/pre-commit secret gates, sealing, KSM runtime/refs,
//! 9+ secret/PAM migration sources, deployment/CI generators, and live-smoke proof loops.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use km_core::governance::{
    append_audit_chain_entry, audit_refs_report, build_receipt, canonical_json_string,
    canonical_sha256, is_internal_km_sidecar, nhi_audit, orphan_detect, policy_check,
    propose_revoke, refusal_explain, rotation_coverage_report, scan_for_plaintext_secrets,
    staleness_report, verify_audit_chain, verify_audit_chain_text,
};
use km_core::migrate_and_gen::{
    CYBERARK_DELEGATED_COMMAND, build_cyberark_import_proposal, create_manifest_bundle,
    generate_bundle_signing_keypair, generate_ci_workflow, generate_docker_compose,
    generate_k8s_externalsecret, migrate_from_1password, migrate_from_cloud_secrets,
    migrate_from_cyberark, migrate_from_env, migrate_from_hashicorp_vault,
    migrate_from_k8s_secret, migrate_from_keeper_ss, verify_bundle_directory,
    verify_bundle_directory_files, verify_manifest_bundle,
};
use km_core::{
    ChangeKind, CredentialRef, LiveRecord, MANAGER_NAME, MARKER_FIELD_LABEL, Plan,
    REDACTED_SENTINEL, check_plan_against_locks, compute_any_family_plan, compute_ksm_diff,
    compute_vault_diff, encode_marker, extract_field_label, find_plaintext_credentials,
    has_credential_refs, is_reserved_marker_label, ksm_apply_order, parse_credential_ref,
    redact_str, redact_value, resolve_document_credential_refs, serialize_marker, stable_uid,
    utc_timestamp, vault_record_apply_order,
};
use km_provider::ksm_client::{
    discover_ksm_config_source, extract_ksm_secret_field, fetch_ksm_record_json,
    has_explicit_or_env_ksm_config, list_ksm_accessible_records,
};
use km_provider::{
    KprConnectConfig, KprProvider, MockProvider, NsfTrashEntry, OtsCreatedEntry, OtsShareEntry,
    RecordRevisionEntry, TrashRecordEntry,
};
use km_schema::{
    FAMILY_DESCRIPTORS, KSM_FAMILY, KmError, KsmManifestV1, VAULT_FAMILY, VaultManifestV1,
    canonicalize_document, check_live_family_supported, dict_merge, extract_lock_intents,
    is_sealed_manifest, parse_raw_manifest_text, read_manifest_text_safe,
    validate_manifest_document,
};

const EXIT_OK: u8 = 0;
const EXIT_GENERIC: u8 = 1;
const EXIT_CHANGES_OR_SCHEMA: u8 = 2;
const EXIT_CONFLICT: u8 = 4;
const EXIT_CAPABILITY: u8 = 5;

/// Complete remaining subcommand enum (`#[command(flatten)]`-ready for `Commands`).
#[derive(Debug, Clone, Subcommand)]
pub enum ExtraCommands {
    /// Check Rust engine, schema catalog, and environment readiness (redacted).
    Doctor(DoctorArgs),
    /// Run the Keeper Manifest MCP (Model Context Protocol) server.
    Mcp(McpArgs),
    /// Print a concise orientation for agents and operators.
    Orient(OrientArgs),
    /// Emit the Keeper Manifest shim descriptor as JSON.
    ShimInfo(ShimInfoArgs),
    /// Run refusal policy checks or explain refusal/exit codes.
    Refusal(RefusalArgs),
    /// List unmanaged live resources and emit a starter manifest.
    Discover(DiscoverArgs),
    /// Read managed Keeper vault records back to a manifest on disk.
    Pull(PullArgs),
    /// Adopt legacy migrated records under Keeper Manifest ownership.
    Adopt(AdoptArgs),
    /// Adopt unmanaged live records or import external vault exports.
    Import(ImportArgs),
    /// Lift a Commander-shaped PAM/Vault JSON document into a manifest.
    Export(ExportArgs),
    /// Create, diff, or verify compliance evidence snapshots.
    Snapshot(SnapshotArgs),
    /// Show Keeper Manifest activity from audit logs.
    History(HistoryArgs),
    /// Audit capability gaps, hash-chained audit logs, and NHIs.
    Audit(AuditArgs),
    /// Scan a manifest or directory for KSM/env credential references.
    AuditRefs(AuditRefsArgs),
    /// Find live resources not referenced by local manifests.
    OrphanDetect(OrphanDetectArgs),
    /// Report resources whose latest credential rotation is stale.
    StalenessReport(StalenessReportArgs),
    /// Report resources with and without rotation policies.
    RotationCoverage(RotationCoverageArgs),
    /// Consume a rehearsal run-dir and emit a drift/JUnit report.
    RehearseReport(RehearseReportArgs),
    /// Run read-only compliance, audit, PAM, MSP, and executive reports.
    Report(ReportArgs),
    /// Mark a resource for emergency revocation in a manifest.
    PanicRevoke(PanicRevokeArgs),
    /// Verify a JWT-SVID against `spiffe-binding.v1` manifest rules.
    SpiffeVerify(SpiffeVerifyArgs),
    /// Generate a signed or unsigned `keeper-manifest-bundle.v1` evidence bundle.
    Bundle(BundleArgs),
    /// Verify bundle/run-dir SHA-256 and Ed25519/Minisign integrity.
    Verify(VerifyArgs),
    /// Run a plan and exit 2 on drift or 4 on conflict.
    CiCheck(CiCheckArgs),
    /// Scan files/directories for plaintext secrets or NHI drift.
    Scan(ScanArgs),
    /// Git pre-commit secret intercept and vault replacement helpers.
    #[command(name = "pre-commit", visible_alias = "precommit")]
    Precommit(PrecommitArgs),
    /// Seal a manifest with `sealed: true` and `lock.mode: enforce`.
    Seal(SealArgs),
    /// Print KSM/env-backed environment mappings (redacted unless `--reveal`).
    Env(EnvArgs),
    /// Resolve an `ai-token.v1` identity and execute a child command.
    Run(RunArgs),
    /// Credential reference (`*_ksm_ref`) inspection and injection helpers.
    KsmRef(KsmRefArgs),
    /// Safe targeted KSM application management helpers (`delete-app`).
    Ksm(KsmArgs),
    /// Provision a KSM application, share, client token, and config manifest.
    BootstrapKsm(BootstrapKsmArgs),
    /// Execute or preview a Commander-equivalent query via pure-Rust session.
    #[command(name = "keeper-run", visible_alias = "run-commander")]
    RunCommander(RunCommanderArgs),
    /// Migrate external secret stores or scan findings into Keeper manifests.
    Migrate(MigrateArgs),
    /// Generate `docker-compose.override.yml` from manifest credential refs.
    GenerateCompose(GenerateComposeArgs),
    /// Generate a Kubernetes `ExternalSecret` CRD from manifest records.
    GenerateK8sExternalsecret(GenerateK8sExternalsecretArgs),
    /// Generate a CI drift-check workflow (`github`, `gitlab`, `circleci`).
    GenerateWorkflow(GenerateWorkflowArgs),
    /// Run a live/mock smoke loop and write a redacted proof transcript.
    LiveSmoke(LiveSmokeArgs),
    /// Manage Vault One-Time Share (`ots`) links with Rule-0 `#fragment` masking.
    #[command(name = "one-time-share", visible_alias = "ots")]
    OneTimeShare(OneTimeShareArgs),
    /// Inspect, restore, or purge Vault trash and Keeper Drive (`nsf`) trash.
    #[command(name = "trash")]
    Trash(TrashArgs),
    /// Inspect or revert per-record Vault revision history.
    #[command(name = "record-history", visible_alias = "revisions")]
    RecordHistory(RecordHistoryArgs),
    /// Inspect Keeper Endpoint Privilege Manager (PEDM / EPM) state and act on approvals.
    #[command(name = "epm")]
    Epm(EpmArgs),
}

#[derive(Debug, Clone, Args)]
pub struct DoctorArgs {
    #[arg(long = "json")]
    pub as_json: bool,
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub command: McpSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum McpSubcommand {
    /// Start the Keeper Manifest MCP stdio JSON-RPC server.
    Serve,
}

#[derive(Debug, Clone, Args)]
pub struct OrientArgs {
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ShimInfoArgs {
    #[arg(long)]
    pub output_contract_version: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct RefusalArgs {
    /// Optional manifest path or refusal query token.
    pub path: Option<PathBuf>,
    #[arg(long)]
    pub query: Option<String>,
    #[arg(long, default_value_t = 90)]
    pub max_age_days: u64,
    #[arg(long)]
    pub require_class: bool,
    #[arg(long = "json")]
    pub emit_json: bool,
    #[arg(long)]
    pub exit_zero: bool,
}

#[derive(Debug, Clone, Args)]
pub struct DiscoverArgs {
    #[arg(long = "input")]
    pub input_path: Option<PathBuf>,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct PullArgs {
    pub manifest_path: PathBuf,
    #[arg(long)]
    pub no_write: bool,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AdoptArgs {
    pub run_dir: PathBuf,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub auto_approve: bool,
    #[arg(long)]
    pub skip_audit_verify: bool,
    #[arg(long)]
    pub skip_sha256: bool,
    #[arg(long)]
    pub allow_unsigned_artifacts: bool,
    #[arg(long, default_value_t = 0)]
    pub suspect_threshold: usize,
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long)]
    pub require_output_signature: bool,
    #[arg(long)]
    pub signature_pubkey: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct ImportArgs {
    pub manifest_path: Option<PathBuf>,
    #[arg(long)]
    pub auto_approve: bool,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub from_cyberark: bool,
    #[arg(long)]
    pub cyberark_json: Option<PathBuf>,
    #[arg(long)]
    pub pvwa_host: Option<String>,
    #[arg(long)]
    pub cyberark_username: Option<String>,
    #[arg(long)]
    pub from_aws: bool,
    #[arg(long)]
    pub from_azure: bool,
    #[arg(long)]
    pub from_gcp: bool,
    #[arg(long)]
    pub cloud_region: Option<String>,
    #[arg(long)]
    pub azure_vault: Option<String>,
    #[arg(long)]
    pub gcp_project: Option<String>,
    #[arg(long)]
    pub filter_prefix: Option<String>,
    #[arg(short, long = "output")]
    pub output_path: Option<PathBuf>,
    #[arg(long)]
    pub allow_plaintext_output: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ExportArgs {
    pub commander_json: PathBuf,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub split_sealed: bool,
}

#[derive(Debug, Clone, Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct SnapshotArgs {
    #[command(subcommand)]
    pub action: Option<SnapshotSubcommand>,
    #[arg(long = "format", default_value = "json")]
    pub output_format: String,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub tenant: Option<String>,
    #[arg(long, default_value = "machine,database,directory,remote_browser")]
    pub resource_types: String,
}

#[derive(Debug, Clone, Subcommand)]
pub enum SnapshotSubcommand {
    /// Capture a signed/hashed compliance snapshot.
    Create {
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long = "format", default_value = "json")]
        output_format: String,
        #[arg(long)]
        tenant: Option<String>,
    },
    /// Compare two snapshot JSON/YAML files and exit 2 when differences exist.
    Diff {
        before: PathBuf,
        after: PathBuf,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Verify the `canonical_sha256` and receipt integrity of a snapshot file.
    Verify {
        snapshot_path: PathBuf,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct HistoryArgs {
    #[arg(long)]
    pub manifest: Option<String>,
    #[arg(long)]
    pub record_uid: Option<String>,
    #[arg(long, default_value_t = 30)]
    pub days: u64,
    #[arg(long = "format", default_value = "text")]
    pub output_format: String,
    #[arg(long = "json")]
    pub as_json: bool,
    #[arg(long)]
    pub audit_log: Option<PathBuf>,
    #[arg(long, default_value = "KEEPER_MANIFEST_AUDIT_HMAC_KEY")]
    pub hmac_key_env: String,
    #[arg(long)]
    pub allow_unverified: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AuditArgs {
    #[command(subcommand)]
    pub command: AuditSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AuditSubcommand {
    /// List canonical family live vs upstream-gap capabilities.
    CapabilityGap {
        #[arg(long = "format", default_value = "table")]
        fmt: String,
        #[arg(long)]
        only_gaps: bool,
    },
    /// Verify and explain an HMAC/SHA-256 audit log chain.
    Explain {
        audit_log: PathBuf,
        #[arg(long)]
        summary: bool,
        #[arg(long, default_value = "KEEPER_MANIFEST_AUDIT_HMAC_KEY")]
        hmac_key_env: String,
    },
    /// Audit Non-Human Identities (NHIs) across live records and manifests.
    Nhi {
        #[arg(long = "manifest")]
        manifest_paths: Vec<PathBuf>,
        #[arg(long)]
        tier_limit: Option<u64>,
        #[arg(long, default_value = "year_to_date")]
        created: String,
        #[arg(long = "format", default_value = "table")]
        fmt: String,
        #[arg(long = "json")]
        as_json: bool,
        #[arg(long)]
        quiet: bool,
        #[arg(long)]
        sanitize_uids: bool,
        #[arg(long)]
        keeper_bin: Option<String>,
    },
}

#[derive(Debug, Clone, Args)]
pub struct AuditRefsArgs {
    #[arg(default_value = ".")]
    pub path: PathBuf,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OrphanDetectArgs {
    #[arg(long = "format", default_value = "text")]
    pub output_format: String,
    #[arg(long, default_value = ".")]
    pub manifest_dir: PathBuf,
    #[arg(long, default_value = "all")]
    pub resource_type: String,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StalenessReportArgs {
    #[arg(long = "days", default_value_t = 90)]
    pub overdue_days: u64,
    #[arg(long = "format", default_value = "text")]
    pub output_format: String,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RotationCoverageArgs {
    #[arg(long = "format", default_value = "text")]
    pub output_format: String,
    #[arg(long)]
    pub threshold: Option<u64>,
    #[arg(long, default_value = ".")]
    pub manifest_dir: PathBuf,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RehearseReportArgs {
    pub run_dir: PathBuf,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long = "format", default_value = "text")]
    pub output_format: String,
}

#[derive(Debug, Clone, Args)]
pub struct ReportArgs {
    #[command(subcommand)]
    pub kind: ReportSubcommand,
}

#[derive(Debug, Clone, Default, Args)]
pub struct ReportCommonArgs {
    #[arg(long)]
    pub node: Vec<String>,
    #[arg(long = "format", default_value = "json")]
    pub output_format: String,
    #[arg(long = "json")]
    pub as_json: bool,
    #[arg(long)]
    pub quiet: bool,
    #[arg(long)]
    pub sanitize_uids: bool,
    #[arg(long)]
    pub keeper_bin: Option<String>,
    #[arg(long, default_value_t = 90)]
    pub days: u64,
    #[arg(long = "manifest")]
    pub manifest_paths: Vec<PathBuf>,
    #[arg(long)]
    pub target_mc: Option<String>,
    #[arg(long, default_value = "12,2,2,2,0")]
    pub policy: String,
    #[arg(long)]
    pub folder: Option<String>,
    #[arg(long, default_value = "default")]
    pub score_type: String,
    #[arg(long)]
    pub breachwatch: bool,
    #[arg(long)]
    pub record_details: bool,
    #[arg(short, long)]
    pub force: bool,
    #[arg(long)]
    pub rebuild: bool,
    #[arg(long)]
    pub no_cache: bool,
    #[arg(long)]
    pub no_fail_on_empty: bool,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long = "csv")]
    pub as_csv: bool,
    #[arg(short, long = "output")]
    pub output_path: Option<PathBuf>,
    #[arg(long, default_value_t = 90)]
    pub stale_days: u64,
    #[arg(long, visible_alias = "shared-user-threshold", default_value_t = 10)]
    pub shared_threshold: u64,
    #[arg(long)]
    pub tier_limit: Option<u64>,
    #[arg(long, default_value = "year_to_date")]
    pub created: String,
    #[arg(long = "role")]
    pub role_filter: Option<String>,
    #[arg(long)]
    pub team: Vec<String>,
    #[arg(long)]
    pub username: Vec<String>,
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long)]
    pub description: bool,
    #[arg(long, default_value_t = 2.0)]
    pub min_score: f64,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ReportSubcommand {
    /// Enterprise compliance posture report.
    #[command(name = "compliance", visible_alias = "compliance-report")]
    Compliance(ReportCommonArgs),
    /// Enterprise security audit score and vault hygiene report.
    #[command(name = "security-audit", visible_alias = "security-audit-report")]
    SecurityAudit(ReportCommonArgs),
    /// Dark-web credential exposure / BreachWatch status report.
    Breachwatch(ReportCommonArgs),
    /// Credential aging and overdue rotation report.
    Aging(ReportCommonArgs),
    /// User/activity action audit summary report.
    Action(ReportCommonArgs),
    /// Administrative privilege and configuration audit report.
    AdminAudit(ReportCommonArgs),
    /// Managed Service Provider (MSP) seat and add-on license report.
    MspLicense(ReportCommonArgs),
    /// KeeperPAM resources, gateways, and rotation summary report.
    PamSummary(ReportCommonArgs),
    /// Principal access certification and entitlement review report.
    AccessCert(ReportCommonArgs),
    /// Complete Vault & KSM secrets inventory report.
    SecretsInventory(ReportCommonArgs),
    /// Executive posture dashboard across Vault, PAM, KSM, and NHIs.
    ExecDashboard(ReportCommonArgs),
    /// Managed company external role catalog (`cli_tree` compatibility).
    ExternalRoles(ReportCommonArgs),
    /// KSM application and record-share usage summary.
    KsmUsage(ReportCommonArgs),
    /// Unified Non-Human Identity (NHI) inventory and tier compliance report.
    NhiAudit(ReportCommonArgs),
    /// Password complexity compliance report.
    PasswordReport(ReportCommonArgs),
    /// Personal-vault shared-secret candidate detection report.
    PersonalSharedCandidates(ReportCommonArgs),
    /// Enterprise risk management benchmark report.
    RiskReport(ReportCommonArgs),
    /// Enterprise role summary report.
    RoleReport(ReportCommonArgs),
    /// Enterprise team membership and shared-folder report.
    TeamReport(ReportCommonArgs),
    /// Enterprise team-to-role permission matrix report.
    TeamRoles(ReportCommonArgs),
    /// Vault health summary across records, folders, and staleness.
    VaultHealth(ReportCommonArgs),
}

#[derive(Debug, Clone, Args)]
pub struct PanicRevokeArgs {
    pub uid_ref: String,
    #[arg(long = "manifest")]
    pub manifest_path: PathBuf,
    #[arg(long)]
    pub reason: String,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct SpiffeVerifyArgs {
    pub manifest_path: Option<PathBuf>,
    #[arg(long = "manifest")]
    pub manifest_option: Option<PathBuf>,
    #[arg(long = "jwt", hide_env_values = true)]
    pub jwt_token: Option<String>,
    #[arg(long)]
    pub jwt_file: Option<PathBuf>,
    #[arg(long, default_value = "http://localhost:8081")]
    pub jwks_url: String,
    #[arg(long)]
    pub offline: bool,
    #[arg(long = "json")]
    pub emit_json: bool,
}

#[derive(Debug, Clone, Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct BundleArgs {
    pub manifest_path: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub output_dir: Option<PathBuf>,
    #[arg(long, default_value = "KEEPER_MANIFEST_SIGNING_KEY")]
    pub signing_key_env: String,
    #[arg(long)]
    pub keygen: Option<PathBuf>,
    #[arg(long = "json")]
    pub as_json: bool,
    #[command(subcommand)]
    pub subcommand: Option<BundleSubcommand>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum BundleSubcommand {
    /// Generate a standard PKCS#8 Ed25519 signing keypair and Minisign public key.
    Keygen {
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct VerifyArgs {
    pub run_dir: PathBuf,
    #[arg(long)]
    pub strict: bool,
    #[arg(long)]
    pub require_output_signature: bool,
    #[arg(long)]
    pub signature_pubkey: Option<PathBuf>,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct CiCheckArgs {
    pub manifest_path: Option<PathBuf>,
    #[arg(long = "include")]
    pub include_paths: Vec<PathBuf>,
    #[arg(long)]
    pub allow_delete: bool,
    #[arg(long)]
    pub strict: bool,
    #[arg(long = "json")]
    pub as_json: bool,
    #[arg(long)]
    pub message: bool,
    #[arg(long = "state-from")]
    pub state_from: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
#[command(subcommand_precedence_over_arg = true)]
pub struct ScanArgs {
    /// Optional file or directory path for secret scanning when no subcommand is given.
    pub path: Option<PathBuf>,
    #[arg(long = "json")]
    pub as_json: bool,
    #[command(subcommand)]
    pub subcommand: Option<ScanSubcommand>,
}

#[derive(Debug, Clone, Subcommand)]
pub enum ScanSubcommand {
    /// Detect NHI and AI capability resources declared in manifests vs live vault.
    NhiDrift {
        #[arg(long, default_value = ".")]
        manifests: PathBuf,
        #[arg(long)]
        live: bool,
        #[arg(long = "format", default_value = "text")]
        output_format: String,
    },
}

#[derive(Debug, Clone, Args)]
pub struct PrecommitArgs {
    #[command(subcommand)]
    pub command: PrecommitSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum PrecommitSubcommand {
    /// Install (or remove) the Keeper Manifest pre-commit hook shim.
    Install {
        #[arg(long)]
        hooks_dir: Option<PathBuf>,
        #[arg(long)]
        remove: bool,
    },
    /// Scan working tree / staged path for plaintext secrets.
    Scan {
        #[arg(long = "from")]
        from_ref: Option<String>,
        #[arg(long = "to")]
        to_ref: Option<String>,
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Emit a `keeper-vault.v1` skeleton YAML from comma-separated finding locations.
    EmitManifest {
        locations: String,
        #[arg(long = "out")]
        out_path: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Args)]
pub struct SealArgs {
    pub manifest_path: PathBuf,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long, default_value = "sealed via keeper-manifest seal")]
    pub reason: String,
    #[arg(long, default_value = "gitops")]
    pub unlock: String,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct EnvArgs {
    #[arg(long = "manifest")]
    pub manifest_path: Option<PathBuf>,
    #[arg(long)]
    pub reveal: bool,
    #[arg(long = "export")]
    pub export_shell: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    #[arg(long = "identity")]
    pub identity_id: String,
    #[arg(long = "manifest")]
    pub manifest_path: Option<PathBuf>,
    #[arg(long)]
    pub max_seconds: Option<u64>,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long)]
    pub audit_sink: Option<PathBuf>,
    #[arg(trailing_var_arg = true, required = true)]
    pub child_argv: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct KsmRefArgs {
    #[command(subcommand)]
    pub command: KsmRefSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KsmRefSubcommand {
    /// Inject KSM credential references (`*_ksm_ref`) into a manifest.
    Inject {
        manifest: PathBuf,
        #[arg(long = "uid-ref")]
        uid_refs: Vec<String>,
        #[arg(long = "ksm-uid")]
        ksm_uids: Vec<String>,
        #[arg(long = "ksm-field")]
        ksm_fields: Vec<String>,
        #[arg(short, long)]
        interactive: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "output")]
        output_path: Option<PathBuf>,
        #[arg(long)]
        auto_match: bool,
    },
    /// List KSM records visible to the configured provider.
    List {
        #[arg(long = "json")]
        emit_json: bool,
    },
    /// Scan a manifest and classify credential fields (refs, generated, plaintext).
    Scan {
        manifest: PathBuf,
        #[arg(long = "json")]
        emit_json: bool,
        #[arg(long)]
        show_linked: bool,
    },
    /// Show copy-paste `keeper://` reference notations for a Keeper record UID.
    Show {
        uid: String,
        #[arg(long = "json")]
        emit_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct KsmArgs {
    #[command(subcommand)]
    pub command: KsmSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KsmSubcommand {
    /// Safely delete a single KSM application verified by both UID and exact title.
    DeleteApp {
        #[arg(long)]
        uid: String,
        #[arg(long)]
        expect_title: String,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct BootstrapKsmArgs {
    #[arg(long)]
    pub app_name: String,
    #[arg(long)]
    pub admin_record_uid: Option<String>,
    #[arg(long)]
    pub create_admin_record: bool,
    #[arg(long)]
    pub config_out: Option<PathBuf>,
    #[arg(long, default_value_t = 10)]
    pub first_access_minutes: u64,
    #[arg(long)]
    pub unlock_ip: bool,
    #[arg(long)]
    pub with_bus: bool,
    #[arg(long, default_value = "keeper-manifest-agent-bus-directory")]
    pub bus_title: String,
    #[arg(long)]
    pub overwrite: bool,
    #[arg(long, default_value = "kpr")]
    pub login_helper: String,
    #[arg(long)]
    pub dry_run: bool,
    #[arg(long = "json")]
    pub as_json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct RunCommanderArgs {
    #[arg(long)]
    pub sanitize_uids: bool,
    #[arg(long = "json")]
    pub as_json: bool,
    #[arg(trailing_var_arg = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct MigrateArgs {
    #[command(subcommand)]
    pub command: MigrateSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum MigrateSubcommand {
    /// Import `.env` file into a Tier-2 `keeper-vault.v1` manifest (`value_env_ref`).
    #[command(name = "from-env")]
    FromEnv {
        path: PathBuf,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        folder_ref: Option<String>,
        #[arg(long)]
        allow_plaintext_output: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_partial: bool,
    },
    /// Import 1Password JSON / `.1pux` export into `keeper-vault.v1`.
    #[command(name = "from-1password")]
    From1password {
        #[arg(long = "input")]
        input_path: PathBuf,
        #[arg(long = "vault")]
        vault_name: Option<String>,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        allow_plaintext_output: bool,
        #[arg(long)]
        dry_run: bool,
    },
    /// Import HashiCorp Vault KV JSON export into `keeper-vault.v1`.
    #[command(name = "from-vault")]
    FromVault {
        #[arg(long = "input")]
        input_path: Option<PathBuf>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long, hide_env_values = true)]
        token: Option<String>,
        #[arg(long = "path", default_value = "secret/")]
        vault_path: String,
        #[arg(long, default_value = "2")]
        kv_version: String,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_plaintext_output: bool,
        #[arg(long)]
        mock: bool,
    },
    /// Import Kubernetes `Secret` YAML/JSON into `keeper-vault.v1`.
    #[command(name = "from-k8s", visible_alias = "from-kubernetes")]
    FromK8s {
        path: PathBuf,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_plaintext_output: bool,
        #[arg(long = "namespace")]
        namespace_filter: Option<String>,
    },
    /// Import AWS Secrets Manager / SSM JSON export into `keeper-vault.v1`.
    #[command(name = "from-aws")]
    FromAws {
        #[arg(long = "input")]
        input_path: Option<PathBuf>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long, default_value = "/")]
        path_prefix: String,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_plaintext_output: bool,
        #[arg(long, default_value = "all")]
        source: String,
        #[arg(long)]
        mock: bool,
    },
    /// Import Azure Key Vault JSON export into `keeper-vault.v1`.
    #[command(name = "from-azure")]
    FromAzure {
        #[arg(long = "input")]
        input_path: Option<PathBuf>,
        #[arg(long)]
        vault_url: Option<String>,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_plaintext_output: bool,
    },
    /// Import GCP Secret Manager JSON export into `keeper-vault.v1`.
    #[command(name = "from-gcp")]
    FromGcp {
        #[arg(long = "input")]
        input_path: Option<PathBuf>,
        #[arg(long = "project")]
        project_id: Option<String>,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        allow_plaintext_output: bool,
    },
    /// Build a CyberArk PVWA import proposal or convert CyberArk JSON/CSV export.
    #[command(name = "from-cyberark")]
    FromCyberark {
        #[arg(long)]
        server: Option<String>,
        #[arg(long = "input")]
        input_path: Option<PathBuf>,
        #[arg(short, long)]
        username: Option<String>,
        #[arg(long, default_value = "CYBERARK_PASSWORD")]
        password_env: String,
        #[arg(long, default_value = "CYBERARK_API_KEY")]
        api_key_env: String,
        #[arg(long)]
        auth_method: Option<String>,
        #[arg(long = "pam-config", visible_alias = "config-uid")]
        config_uid: Option<String>,
        #[arg(long = "gateway")]
        gateway_uid: Option<String>,
        #[arg(long, default_value = "safe")]
        folder_mode: String,
        #[arg(long)]
        shared_folder: Option<String>,
        #[arg(long)]
        safe_filter: Option<String>,
        #[arg(long)]
        platform_filter: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(short, long = "output")]
        output_path: Option<PathBuf>,
        #[arg(long = "json")]
        emit_json: bool,
    },
    /// Ingest Keeper Secrets Scanner (`ss`) SARIF/JSON findings into a migration plan.
    #[command(name = "from-keeper-ss")]
    FromKeeperSs {
        findings_file: PathBuf,
        #[arg(long, default_value = ".")]
        source_root: PathBuf,
        #[arg(short, long = "output")]
        output: Option<PathBuf>,
        #[arg(long, default_value = "my-app")]
        app_name: String,
        #[arg(long, default_value = "ksm-migrated")]
        vault_folder: String,
        #[arg(long)]
        require_liveness_verified: bool,
        #[arg(long, default_value_t = 0.0)]
        min_confidence: f64,
        #[arg(long = "json")]
        emit_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct GenerateComposeArgs {
    #[arg(long = "manifest")]
    pub manifest_path: PathBuf,
    #[arg(long, default_value = "app")]
    pub service: String,
    #[arg(long)]
    pub reveal: bool,
    #[arg(long = "output", default_value = "docker-compose.override.yml")]
    pub output_path: PathBuf,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct GenerateK8sExternalsecretArgs {
    #[arg(long = "manifest")]
    pub manifest_path: PathBuf,
    #[arg(long, default_value = "keeper-secret-store")]
    pub store_name: String,
    #[arg(long, default_value = "default")]
    pub namespace: String,
    #[arg(long, default_value = "1h")]
    pub refresh_interval: String,
    #[arg(long = "output", default_value = "externalsecret.yaml")]
    pub output_path: PathBuf,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct GenerateWorkflowArgs {
    #[arg(long)]
    pub platform: String,
    #[arg(long = "manifest", default_value = "")]
    pub manifest_path: String,
    #[arg(long = "output")]
    pub output_path: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct LiveSmokeArgs {
    #[arg(long)]
    pub ksm_record_uid: String,
    #[arg(long)]
    pub ksm_config: Option<PathBuf>,
    #[arg(long = "manifest")]
    pub manifest_path: PathBuf,
    #[arg(long, default_value = ".live-smoke")]
    pub workdir: PathBuf,
    #[arg(long)]
    pub evidence_out: PathBuf,
    #[arg(long)]
    pub schema_family: String,
    #[arg(long, default_value = "v1")]
    pub schema_version: String,
    #[arg(long)]
    pub commander_pin: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Clone, Args)]
pub struct OneTimeShareArgs {
    #[command(subcommand)]
    pub command: OneTimeShareSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum OneTimeShareSubcommand {
    /// List existing One-Time Share links on a Vault record.
    List {
        record: String,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Create a One-Time Share link (Rule-0 masked unless `--reveal` is passed).
    Create {
        record: String,
        #[arg(long, default_value = "1h")]
        expire: String,
        #[arg(long)]
        expire_secs: Option<i64>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        editable: bool,
        #[arg(long)]
        self_destruct: bool,
        #[arg(long)]
        reveal: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Revoke/remove a One-Time Share link from a Vault record.
    Remove {
        record: String,
        share_id: String,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct TrashArgs {
    #[command(subcommand)]
    pub command: TrashSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum TrashSubcommand {
    /// List deleted records in the classic Vault trash.
    List {
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Restore one or more deleted Vault records by UID.
    Restore {
        #[arg(required = true, num_args = 1..)]
        uids: Vec<String>,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Hard-delete a live owned record across all shares (`<UID>`, moving to owner trash) or empty Vault trash (`--all`, requires `--auto-approve`).
    Purge {
        uid: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long, visible_alias = "yes")]
        auto_approve: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// List deleted items in Keeper Drive (`nsf`) trash.
    #[command(name = "nsf-list")]
    NsfList {
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Restore a deleted item from Keeper Drive (`nsf`) trash.
    #[command(name = "nsf-restore")]
    NsfRestore {
        record_uid: String,
        #[arg(long)]
        to_folder: Option<String>,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct RecordHistoryArgs {
    #[command(subcommand)]
    pub command: RecordHistorySubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum RecordHistorySubcommand {
    /// List revision metadata for a Vault record.
    List {
        record_uid: String,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Revert a Vault record to a prior revision (`--version <N>`, requires `--auto-approve`).
    Revert {
        record_uid: String,
        #[arg(long)]
        version: u32,
        #[arg(long, visible_alias = "yes")]
        auto_approve: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
}

#[derive(Debug, Clone, Args)]
pub struct EpmArgs {
    #[command(subcommand)]
    pub command: EpmSubcommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum EpmSubcommand {
    /// Inspect Keeper Endpoint Privilege Manager (PEDM / EPM) policies, deployments, agents, and approvals.
    #[command(visible_alias = "list")]
    Status {
        /// Optional Managed Company enterprise_id, exact MC name, or 'msp'.
        #[arg(long)]
        target_mc: Option<String>,
        #[arg(long = "json")]
        as_json: bool,
    },
    /// Approve, deny, or remove PEDM approval requests (requires `--auto-approve` unless `--dry-run`).
    Approval {
        #[arg(value_parser = ["approve", "deny", "remove"])]
        action: String,
        #[arg(required = true, num_args = 1..)]
        approval_uids: Vec<String>,
        /// Optional Managed Company enterprise_id, exact MC name, or 'msp'.
        #[arg(long)]
        target_mc: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, visible_alias = "yes")]
        auto_approve: bool,
        #[arg(long = "json")]
        as_json: bool,
    },
}

/// Dispatch any [`ExtraCommands`] variant to its handler.
pub async fn dispatch_extra_command(
    cmd: &ExtraCommands,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match cmd {
        ExtraCommands::Doctor(a) => cmd_doctor(a, provider, kpr_cfg),
        ExtraCommands::Mcp(a) => cmd_mcp(a, provider, kpr_cfg).await,
        ExtraCommands::Orient(a) => cmd_orient(a),
        ExtraCommands::ShimInfo(a) => cmd_shim_info(a),
        ExtraCommands::Refusal(a) => cmd_refusal(a),
        ExtraCommands::Discover(a) => cmd_discover(a, provider, kpr_cfg).await,
        ExtraCommands::Pull(a) => cmd_pull(a, provider, kpr_cfg).await,
        ExtraCommands::Adopt(a) => cmd_adopt(a, provider, kpr_cfg).await,
        ExtraCommands::Import(a) => cmd_import(a, provider, kpr_cfg).await,
        ExtraCommands::Export(a) => cmd_export(a),
        ExtraCommands::Snapshot(a) => cmd_snapshot(a, provider, kpr_cfg).await,
        ExtraCommands::History(a) => cmd_history(a, provider, kpr_cfg).await,
        ExtraCommands::Audit(a) => cmd_audit(a, provider, kpr_cfg).await,
        ExtraCommands::AuditRefs(a) => cmd_audit_refs(a, provider, kpr_cfg).await,
        ExtraCommands::OrphanDetect(a) => cmd_orphan_detect(a, provider, kpr_cfg).await,
        ExtraCommands::StalenessReport(a) => cmd_staleness_report(a, provider, kpr_cfg).await,
        ExtraCommands::RotationCoverage(a) => cmd_rotation_coverage(a, provider, kpr_cfg).await,
        ExtraCommands::RehearseReport(a) => cmd_rehearse_report(a),
        ExtraCommands::Report(a) => cmd_report(a, provider, kpr_cfg).await,
        ExtraCommands::PanicRevoke(a) => cmd_panic_revoke(a),
        ExtraCommands::SpiffeVerify(a) => cmd_spiffe_verify(a).await,
        ExtraCommands::Bundle(a) => cmd_bundle(a),
        ExtraCommands::Verify(a) => cmd_verify(a),
        ExtraCommands::CiCheck(a) => cmd_ci_check(a, provider, kpr_cfg).await,
        ExtraCommands::Scan(a) => cmd_scan(a, provider, kpr_cfg).await,
        ExtraCommands::Precommit(a) => cmd_precommit(a),
        ExtraCommands::Seal(a) => cmd_seal(a),
        ExtraCommands::Env(a) => cmd_env(a, provider, kpr_cfg).await,
        ExtraCommands::Run(a) => cmd_run(a, provider, kpr_cfg).await,
        ExtraCommands::KsmRef(a) => cmd_ksm_ref(a, provider, kpr_cfg).await,
        ExtraCommands::Ksm(a) => cmd_ksm(a, provider, kpr_cfg).await,
        ExtraCommands::BootstrapKsm(a) => cmd_bootstrap_ksm(a, provider, kpr_cfg).await,
        ExtraCommands::RunCommander(a) => cmd_run_commander(a, provider),
        ExtraCommands::Migrate(a) => cmd_migrate(a),
        ExtraCommands::GenerateCompose(a) => cmd_generate_compose(a),
        ExtraCommands::GenerateK8sExternalsecret(a) => cmd_generate_k8s_externalsecret(a),
        ExtraCommands::GenerateWorkflow(a) => cmd_generate_workflow(a),
        ExtraCommands::LiveSmoke(a) => cmd_live_smoke(a, provider, kpr_cfg).await,
        ExtraCommands::OneTimeShare(a) => cmd_one_time_share(a, provider, kpr_cfg).await,
        ExtraCommands::Trash(a) => cmd_trash(a, provider, kpr_cfg).await,
        ExtraCommands::RecordHistory(a) => cmd_record_history(a, provider, kpr_cfg).await,
        ExtraCommands::Epm(a) => cmd_epm(a, provider, kpr_cfg).await,
    }
}

// ============================================================================
// Shared Helpers
// ============================================================================

fn emit_err(err: &KmError) -> u8 {
    eprintln!("error: {}", redact_str(&err.format_with_hint()));
    err.exit_code() as u8
}

fn load_raw_value(path: &Path) -> Result<Value, KmError> {
    let text = read_manifest_text_safe(path)?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    parse_raw_manifest_text(&text, is_json)
}

fn load_validated_doc(path: &Path) -> Result<(String, Value, bool), KmError> {
    let raw = load_raw_value(path)?;
    let sealed = is_sealed_manifest(&raw, Some(path));
    let (cleaned, _) = extract_lock_intents(&raw)?;
    let canon = canonicalize_document(&cleaned)?;
    let family = validate_manifest_document(&canon)?;
    Ok((family, canon, sealed))
}

fn trim_trailing_slashes_cli(path: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() > 1 && bytes.ends_with(b"/") {
            let mut end = bytes.len();
            while end > 1 && bytes[end - 1] == b'/' {
                end -= 1;
            }
            return PathBuf::from(OsStr::from_bytes(&bytes[..end]));
        }
    }
    #[cfg(not(unix))]
    {
        let lossy = path.as_os_str().to_string_lossy();
        if lossy.len() > 1 && (lossy.ends_with('/') || lossy.ends_with('\\')) {
            let trimmed = lossy.trim_end_matches(['/', '\\']);
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
    }
    path.to_path_buf()
}

fn read_pubkey_file_safe(pk_path: &Path) -> Result<String, KmError> {
    let clean = trim_trailing_slashes_cli(pk_path);
    let meta = km_core::boundaries::fs::stat_nofollow(&clean).map_err(|e| {
        KmError::manifest(format!(
            "failed reading pubkey '{}': {e}",
            pk_path.display()
        ))
    })?;
    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
        return Err(KmError::manifest(format!(
            "refusing symlinked public key path: {}",
            pk_path.display()
        )));
    }
    if !meta.is_file() {
        return Err(KmError::manifest(format!(
            "public key path is not a regular file: {}",
            pk_path.display()
        )));
    }
    read_manifest_text_safe(&clean)
}

fn reject_symlinks_under_dir(dir: &Path) -> Result<(), KmError> {
    use km_core::boundaries::fs::{DirHandle, EntryFileType};

    fn walk(handle: &DirHandle) -> Result<(), KmError> {
        for (name, _) in handle.read_dir_nofollow("directory")? {
            let st = handle.stat_entry_nofollow(&name, "directory")?;
            if st.is_symlink_or_reparse() {
                return Err(KmError::manifest(format!(
                    "refusing symlink inside directory: {}",
                    handle.display_path().join(&name).display()
                )));
            }
            if st.file_type == EntryFileType::Dir {
                let sub = handle.open_subdir_nofollow(&name, "directory")?;
                walk(&sub)?;
            }
        }
        Ok(())
    }

    let root = DirHandle::open_dir_nofollow(dir, "directory")?;
    walk(&root)
}

fn collect_manifests_from_verified_entries(
    entries: Vec<(String, Vec<u8>)>,
) -> Result<Vec<(String, Value)>, KmError> {
    let mut out = Vec::new();
    for (rel, bytes) in entries {
        let rel_path = Path::new(&rel);
        let Some(name) = rel_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || name.ends_with(".checkpoint.json") || name == "bundle.json" {
            continue;
        }
        let ext = rel_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        if !matches!(ext.as_deref(), Some("yaml" | "yml" | "json")) {
            continue;
        }
        let text = String::from_utf8(bytes).map_err(|_| {
            KmError::manifest(format!("verified bundle file '{rel}' is not valid UTF-8"))
        })?;
        let is_json = matches!(ext.as_deref(), Some("json"));
        if let Ok(v) = parse_raw_manifest_text(&text, is_json) {
            if v.get("schema").and_then(Value::as_str).is_some() {
                out.push((rel, v));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_manifests_in_dir(root: &Path) -> Vec<(String, Value)> {
    use km_core::boundaries::fs::{DirHandle, EntryFileType};

    fn walk_handle(handle: &DirHandle, max_bytes: usize, out: &mut Vec<(String, Value)>) {
        let Ok(mut entries) = handle.read_dir_nofollow("manifest directory") else {
            return;
        };
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, _) in entries {
            if name.starts_with('.') || name.ends_with(".checkpoint.json") || name == "bundle.json"
            {
                continue;
            }
            let Ok(st) = handle.stat_entry_nofollow(&name, "manifest directory") else {
                continue;
            };
            if st.is_symlink_or_reparse() {
                continue;
            }
            match st.file_type {
                EntryFileType::Dir => {
                    if let Ok(sub) = handle.open_subdir_nofollow(&name, "manifest directory") {
                        walk_handle(&sub, max_bytes, out);
                    }
                }
                EntryFileType::File => {
                    let ext = Path::new(&name)
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|s| s.to_ascii_lowercase());
                    if !matches!(ext.as_deref(), Some("yaml" | "yml" | "json")) {
                        continue;
                    }
                    let Ok(bytes) =
                        handle.read_regular_nofollow_bounded(&name, max_bytes, "manifest")
                    else {
                        continue;
                    };
                    let Ok(text) = String::from_utf8(bytes) else {
                        continue;
                    };
                    let is_json = matches!(ext.as_deref(), Some("json"));
                    if let Ok(v) = parse_raw_manifest_text(&text, is_json) {
                        if v.get("schema").and_then(Value::as_str).is_some() {
                            out.push((
                                handle.display_path().join(&name).to_string_lossy().into_owned(),
                                v,
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut out = Vec::new();
    let clean_root = trim_trailing_slashes_cli(root);
    let Ok(max_bytes) = km_schema::max_manifest_bytes() else {
        return out;
    };
    if let Ok(handle) = DirHandle::open_dir_nofollow(&clean_root, "manifest directory") {
        walk_handle(&handle, max_bytes, &mut out);
        return out;
    }
    if let Ok(v) = load_raw_value(&clean_root) {
        if v.get("schema").and_then(Value::as_str).is_some() {
            out.push((clean_root.to_string_lossy().into_owned(), v));
        }
    }
    out
}

async fn fetch_provider_records(
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> Result<Vec<LiveRecord>, KmError> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(MockProvider::new(None).discover()),
        "commander" | "kpr" => {
            let kpr = KprProvider::connect(kpr_cfg).await?;
            kpr.discover_vault_records().await
        }
        "service" => Err(KmError::capability(
            "provider 'service' is not implemented in CLI mode",
            Some("use `--provider mock` or `--provider commander`".to_string()),
        )),
        other => Err(KmError::schema(format!(
            "Invalid value for '--provider': '{other}' is not one of 'mock', 'commander', 'kpr', 'service'."
        ))),
    }
}

fn write_atomic_file_nofollow_0600(target: &Path, content: &str) -> Result<(), KmError> {
    km_core::boundaries::fs::write_atomic_file_0600(
        target,
        content.as_bytes(),
        km_core::boundaries::fs::AtomicWriteOptions::default(),
        "output file",
    )
}

fn write_text_output(path: Option<&Path>, content: &str, dry_run: bool) -> Result<(), KmError> {
    if let Some(target) = path {
        if !dry_run {
            write_atomic_file_nofollow_0600(target, content)?;
        }
    } else {
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

fn write_secret_text_output(
    path: Option<&Path>,
    content: &str,
    dry_run: bool,
) -> Result<(), KmError> {
    if let Some(target) = path {
        if !dry_run {
            if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                km_core::boundaries::fs::create_dir_all_nofollow(parent).map_err(|e| {
                    KmError::manifest(format!("failed creating '{}': {e}", parent.display()))
                })?;
            }
            let mut f = km_schema::open_file_nofollow_write_0600(target, "secret output")?;
            std::io::Write::write_all(&mut f, content.as_bytes()).map_err(|e| {
                KmError::manifest(format!("failed writing '{}': {e}", target.display()))
            })?;
        }
    } else {
        print!("{content}");
        if !content.ends_with('\n') {
            println!();
        }
    }
    Ok(())
}

fn check_os_keychain_stub(path: &Path, label: &str, warnings: &mut Vec<String>) -> bool {
    let Ok(raw) = km_schema::read_file_nofollow_bounded(path, 1024 * 1024, label) else {
        return false;
    };
    if km_schema::check_json_nesting_depth(&raw, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_err() {
        return false;
    }
    let Ok(v) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    if let Some(cs) = v.get("config_storage").and_then(Value::as_str) {
        if cs.starts_with("os-keychain://") {
            warnings.push(format!(
                "{label} ('{}') is an os-keychain:// stub ({cs}) with no inline device keys; point to an inline Commander JSON (e.g. ~/.keeper/<profile>-commander-config.json) or KPR session file.",
                redact_str(&path.to_string_lossy())
            ));
            return true;
        }
    }
    false
}

// ============================================================================
// Diagnostics, MCP, Orient, ShimInfo & Refusal
// ============================================================================

pub fn cmd_doctor(args: &DoctorArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    let env_keys = [
        "KEEPER_MANIFEST_PROVIDER",
        "KEEPER_DECLARATIVE_FOLDER",
        "KEEPER_CONFIG",
        "KEEPER_COMMANDER_CONFIG",
        "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID",
        "KEEPER_MANIFEST_KSM_CONFIG",
        "KSM_CONFIG",
        "KEEPER_DEVICE_SEED_CONFIG",
        "KEEPER_USERNAME",
    ];
    let mut env_status = Map::new();
    for key in env_keys {
        let is_set = std::env::var_os(key).is_some_and(|v| !v.is_empty());
        env_status.insert(
            key.to_string(),
            Value::String(if is_set { "set" } else { "unset" }.to_string()),
        );
    }

    let mut warnings: Vec<String> = Vec::new();
    if let Some(ref cp) = kpr_cfg.commander_config_path {
        let _ = check_os_keychain_stub(cp, "--commander-config", &mut warnings);
    }
    if let Some(seed_env) = std::env::var_os("KEEPER_DEVICE_SEED_CONFIG") {
        let sp = PathBuf::from(seed_env);
        if !sp.as_os_str().is_empty() {
            let _ = check_os_keychain_stub(&sp, "KEEPER_DEVICE_SEED_CONFIG", &mut warnings);
        }
    }

    let ksm_source = discover_ksm_config_source(kpr_cfg.ksm_config_path.as_deref());
    let kpr_file_ready = kpr_cfg
        .kpr_config_path
        .as_ref()
        .is_some_and(|p| p.is_file());
    let cmdr_file_ready = kpr_cfg.commander_config_path.as_ref().is_some_and(|p| {
        let mut dummy = Vec::new();
        p.is_file() && !check_os_keychain_stub(p, "", &mut dummy)
    });
    let ksm_creds_ready = kpr_cfg
        .ksm_creds_record_uid
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        && ksm_source.is_some();
    let env_login_ready = std::env::var_os("KEEPER_USERNAME").is_some_and(|v| !v.is_empty());
    let live_auth_ready = kpr_file_ready || cmdr_file_ready || ksm_creds_ready || env_login_ready;

    let ok = !args.strict || live_auth_ready;
    let live_count = FAMILY_DESCRIPTORS
        .iter()
        .filter(|d| d.live_plan_apply_supported)
        .count();
    let report = json!({
        "ok": ok,
        "engine": "keeper-manifest-rs",
        "version": env!("CARGO_PKG_VERSION"),
        "sdk_backend": "keeper-sdk (kpr)",
        "effective_provider": provider,
        "live_auth_ready": live_auth_ready,
        "ksm_config_source": ksm_source.as_ref().map(|s| json!({
            "source": redact_str(&s.source),
            "hostname": s.hostname,
            "has_app_key": s.has_app_key,
        })),
        "cli_flags": {
            "config_set": kpr_cfg.kpr_config_path.is_some(),
            "commander_config_set": kpr_cfg.commander_config_path.is_some(),
            "folder_uid_set": kpr_cfg.folder_uid.as_deref().is_some_and(|s| !s.trim().is_empty()),
            "ksm_creds_record_uid_set": kpr_cfg.ksm_creds_record_uid.as_deref().is_some_and(|s| !s.trim().is_empty()),
            "ksm_config_set": kpr_cfg.ksm_config_path.is_some(),
        },
        "packaged_families": FAMILY_DESCRIPTORS.len(),
        "live_supported_families": live_count,
        "env_presence": env_status,
        "warnings": warnings,
    });
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "{} keeper-manifest {} (pure Rust + keeper-sdk) — {} families ({} live-wired) [provider={}, live_auth_ready={}]",
            if ok { "✓" } else { "✗" },
            env!("CARGO_PKG_VERSION"),
            FAMILY_DESCRIPTORS.len(),
            live_count,
            provider,
            live_auth_ready
        );
        for (k, v) in report["env_presence"].as_object().into_iter().flatten() {
            println!("  env {k}: {}", v.as_str().unwrap_or("unset"));
        }
        for w in &warnings {
            eprintln!("  warning: {w}");
        }
    }
    if ok {
        EXIT_OK
    } else {
        EXIT_CHANGES_OR_SCHEMA
    }
}

pub async fn cmd_mcp(args: &McpArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    match args.command {
        McpSubcommand::Serve => {
            if !provider.trim().eq_ignore_ascii_case("mock") {
                eprintln!(
                    "mcp error: km-mcp is offline/mock-only; only --provider mock is supported (got '{}')",
                    redact_str(provider.trim())
                );
                return EXIT_CHANGES_OR_SCHEMA;
            }
            let mut mcp_cfg = km_mcp::McpServerConfig::from_env().with_provider("mock");
            if kpr_cfg.kpr_config_path.is_some() {
                mcp_cfg.kpr_config_path = kpr_cfg.kpr_config_path.clone();
            }
            if kpr_cfg.commander_config_path.is_some() {
                mcp_cfg.commander_config_path = kpr_cfg.commander_config_path.clone();
            }
            if kpr_cfg.ksm_creds_record_uid.is_some() {
                mcp_cfg.ksm_creds_record_uid = kpr_cfg.ksm_creds_record_uid.clone();
            }
            if kpr_cfg.ksm_config_path.is_some() {
                mcp_cfg.ksm_config_path = kpr_cfg.ksm_config_path.clone();
            }
            if let Some(ref f) = kpr_cfg.folder_uid {
                mcp_cfg = mcp_cfg.with_folder_uid(f.clone());
            }
            match km_mcp::run_stdio_server(mcp_cfg).await {
                Ok(()) => EXIT_OK,
                Err(err) => {
                    eprintln!("mcp error: {}", redact_str(&err.to_string()));
                    EXIT_GENERIC
                }
            }
        }
    }
}

pub fn cmd_orient(args: &OrientArgs) -> u8 {
    let payload = json!({
        "product": "keeper-manifest",
        "version": env!("CARGO_PKG_VERSION"),
        "families": FAMILY_DESCRIPTORS.len(),
        "core_workflow": ["validate", "plan", "diff", "apply", "drift-watch", "drift-watch --push"],
        "sdk_commands": [
            "one-time-share",
            "trash",
            "record-history",
            "epm",
            "drift-watch --push"
        ],
        "credential_tiers": {
            "tier0": "generate: true (zero secret handling)",
            "tier1": "sealed: true / *-seed.yaml (--ack-sealed)",
            "tier2": "*_ksm_ref / *_env_ref (in-memory resolution)",
        },
        "mcp_command": "keeper-manifest mcp serve",
    });
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
    } else {
        println!(
            "Keeper Manifest {} — Declarative Vault, PAM & KSM Engine ({} schema families)\n\
             Workflow: validate -> plan -> diff -> apply -> drift-watch (--push)\n\
             SDK Commands: one-time-share (ots), trash, record-history (revisions), epm, drift-watch --push\n\
             Safety: Tier 0 (generate: true), Tier 1 (sealed), Tier 2 (*_ksm_ref / *_env_ref)\n\
             MCP Server: keeper-manifest mcp serve (read + propose only)",
            env!("CARGO_PKG_VERSION"),
            FAMILY_DESCRIPTORS.len()
        );
    }
    EXIT_OK
}

pub fn cmd_shim_info(args: &ShimInfoArgs) -> u8 {
    const SUPPORTED: &[&str] = &["1.0", "1.1", "1.2-draft"];
    let negotiated = match args.output_contract_version.as_deref() {
        None => "1.1",
        Some(v) if SUPPORTED.contains(&v) => v,
        Some(other) => {
            eprintln!(
                "error: unsupported output contract version {:?}; supported: {}",
                redact_str(other),
                SUPPORTED.join(", ")
            );
            return EXIT_CHANGES_OR_SCHEMA;
        }
    };
    let verbs = ["adopt", "plan", "apply", "diff", "report", "audit_explain", "verify"];
    let mut verb_map = Map::new();
    for v in verbs {
        verb_map.insert(
            v.to_string(),
            json!({
                "name": v,
                "is_idempotent": v != "apply",
                "requires_keeper_session": !matches!(v, "verify" | "audit_explain"),
            }),
        );
    }
    let desc = json!({
        "keeper_manifest_version": env!("CARGO_PKG_VERSION"),
        "negotiated_output_contract_version": negotiated,
        "output_contract_versions_supported": SUPPORTED,
        "shim_contract_version": "1.0",
        "signature_backends": ["minisign"],
        "supported_verbs": verbs,
        "verbs": verb_map,
    });
    println!("{}", serde_json::to_string_pretty(&desc).unwrap_or_default());
    EXIT_OK
}

pub fn cmd_refusal(args: &RefusalArgs) -> u8 {
    if let Some(ref p) = args.path {
        if p.is_file() {
            let (family, doc, sealed) = match load_validated_doc(p) {
                Ok(t) => t,
                Err(e) => return emit_err(&e),
            };
            let result = policy_check(&doc, &family, sealed);
            if args.emit_json {
                println!("{}", serde_json::to_string_pretty(&result).unwrap_or_default());
            } else {
                let count = result["refusals"].as_array().map_or(0, Vec::len);
                println!("Policy check ({family}): {count} refusal(s)");
                for r in result["refusals"].as_array().into_iter().flatten() {
                    println!(
                        "  [{}] {}: {}",
                        r["severity"].as_str().unwrap_or("error"),
                        r["code"].as_str().unwrap_or(""),
                        r["reason"].as_str().unwrap_or("")
                    );
                }
            }
            if args.exit_zero || result["passed"].as_bool() == Some(true) {
                return EXIT_OK;
            }
            return result["exit_code"].as_u64().unwrap_or(2) as u8;
        }
    }
    let q = args
        .query
        .as_deref()
        .or_else(|| args.path.as_ref().and_then(|p| p.to_str()));
    let explained = refusal_explain(q);
    println!("{}", serde_json::to_string_pretty(&explained).unwrap_or_default());
    EXIT_OK
}

// ============================================================================
// Discover, Pull, Adopt, Import, Export & Snapshot
// ============================================================================

fn is_pam_vault_record_type(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "pamuser"
            | "pammachine"
            | "pamdatabase"
            | "pamdirectory"
            | "pamremotebrowser"
            | "pamnetworkconfiguration"
            | "pamgithubconfiguration"
            | "pamhashicorpconfiguration"
    )
}

pub async fn cmd_discover(
    args: &DiscoverArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let live: Vec<LiveRecord> = if let Some(ref inp) = args.input_path {
        let text = match read_manifest_text_safe(inp) {
            Ok(t) => t,
            Err(e) => return emit_err(&e),
        };
        let parsed: Value = match km_schema::check_json_nesting_depth(
            &text,
            km_schema::DEFAULT_MAX_PARSE_DEPTH,
        )
        .and_then(|()| {
            serde_json::from_str(&text)
                .map_err(|e| KmError::manifest(format!("invalid input JSON: {e}")))
        })
        .or_else(|_| {
            km_schema::check_yaml_alias_budget(&text)?;
            let v: Value = serde_yaml::from_str(&text)
                .map_err(|e| KmError::manifest(format!("invalid input YAML: {e}")))?;
            km_schema::check_value_nesting_depth(&v, km_schema::DEFAULT_MAX_PARSE_DEPTH)?;
            Ok::<Value, KmError>(v)
        }) {
            Ok(v) => v,
            Err(e) => return emit_err(&KmError::manifest(format!("invalid input JSON/YAML: {e}"))),
        };
        let arr_val = parsed
            .get("records")
            .cloned()
            .unwrap_or(parsed);
        serde_json::from_value::<Vec<LiveRecord>>(arr_val).unwrap_or_default()
    } else {
        match fetch_provider_records(provider, kpr_cfg).await {
            Ok(r) => r,
            Err(e) => return emit_err(&e),
        }
    };

    let mut skipped_pam_count = 0usize;
    let mut unmanaged = Vec::new();
    for r in live.iter().filter(|r| !is_internal_km_sidecar(r) && r.marker.is_none()) {
        if is_pam_vault_record_type(&r.resource_type) {
            skipped_pam_count += 1;
            continue;
        }
        let idx = unmanaged.len() + 1;
        let raw_slug: String = r
            .title
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let trimmed_slug: String = raw_slug
            .split('_')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("_")
            .chars()
            .take(64)
            .collect();
        let uid_ref = format!(
            "discovered.{}.{}",
            if trimmed_slug.is_empty() {
                "rec"
            } else {
                &trimmed_slug
            },
            idx
        );
        let mut rec_obj = Map::new();
        rec_obj.insert("uid_ref".to_string(), Value::String(uid_ref));
        if !r.keeper_uid.is_empty() {
            rec_obj.insert("keeper_uid".to_string(), Value::String(r.keeper_uid.clone()));
        }
        rec_obj.insert("title".to_string(), Value::String(r.title.clone()));
        rec_obj.insert(
            "type".to_string(),
            Value::String(if r.resource_type.is_empty() {
                "login".to_string()
            } else {
                r.resource_type.clone()
            }),
        );
        rec_obj.insert(
            "fields".to_string(),
            json!([{ "type": "password", "generate": true }]),
        );
        unmanaged.push(Value::Object(rec_obj));
    }

    let mut starter = Map::new();
    starter.insert("schema".to_string(), Value::String(VAULT_FAMILY.to_string()));
    if let Some(n) = args.name.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        starter.insert("name".to_string(), Value::String(n.to_string()));
    }
    starter.insert("records".to_string(), Value::Array(unmanaged));
    let starter_val = redact_value(&Value::Object(starter));
    let yaml = serde_yaml::to_string(&starter_val).unwrap_or_default();

    if let Some(ref out_path) = args.output {
        if let Err(e) = write_secret_text_output(Some(out_path), &yaml, false) {
            return emit_err(&e);
        }
    }

    let discovered_count = starter_val["records"].as_array().map_or(0, Vec::len);
    if args.as_json {
        let payload = json!({
            "ok": true,
            "schema": VAULT_FAMILY,
            "name": starter_val.get("name").cloned().unwrap_or(Value::Null),
            "discovered_count": discovered_count,
            "skipped_pam_count": skipped_pam_count,
            "output_path": args.output.as_ref().map(|p| redact_str(&p.to_string_lossy())),
            "records": starter_val["records"],
        });
        println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
    } else if let Some(ref out_path) = args.output {
        println!(
            "discovered {discovered_count} unmanaged resource(s) -> {}",
            out_path.display()
        );
    } else {
        print!("{yaml}");
    }
    EXIT_OK
}

pub async fn cmd_pull(args: &PullArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    let stem_name = args
        .manifest_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("manifest")
        .to_string();
    let existing_doc = if args.manifest_path.is_file() {
        load_raw_value(&args.manifest_path).ok()
    } else {
        None
    };
    let explicit_name = existing_doc
        .as_ref()
        .and_then(|d| d.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let manifest_name = explicit_name.clone().unwrap_or_else(|| stem_name.clone());

    let live = match fetch_provider_records(provider, kpr_cfg).await {
        Ok(r) => r,
        Err(e) => return emit_err(&e),
    };
    let managed: Vec<Value> = live
        .iter()
        .filter(|r| !is_internal_km_sidecar(r))
        .filter(|r| {
            r.marker
                .as_ref()
                .and_then(|m| m.get("manifest"))
                .and_then(Value::as_str)
                .map(|m| m == manifest_name)
                .unwrap_or(false)
        })
        .map(|r| {
            let uref = r
                .marker
                .as_ref()
                .and_then(|m| m.get("uid_ref"))
                .and_then(Value::as_str)
                .unwrap_or("pulled.item");
            let mut rec_obj = Map::new();
            rec_obj.insert("uid_ref".to_string(), Value::String(uref.to_string()));
            if !r.keeper_uid.is_empty() {
                rec_obj.insert("keeper_uid".to_string(), Value::String(r.keeper_uid.clone()));
            }
            rec_obj.insert("title".to_string(), Value::String(r.title.clone()));
            rec_obj.insert("type".to_string(), Value::String(r.resource_type.clone()));
            if let Some(notes) = r.payload.get("notes").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                rec_obj.insert("notes".to_string(), Value::String(notes.to_string()));
            }
            rec_obj.insert(
                "fields".to_string(),
                json!([{ "type": "password", "generate": true }]),
            );
            if let Some(custom) = r.payload.get("custom").and_then(Value::as_array).filter(|a| !a.is_empty()) {
                rec_obj.insert("custom".to_string(), redact_value(&Value::Array(custom.clone())));
            }
            Value::Object(rec_obj)
        })
        .collect();

    let mut doc_map = Map::new();
    doc_map.insert("schema".to_string(), Value::String(VAULT_FAMILY.to_string()));
    if let Some(ref n) = explicit_name {
        doc_map.insert("name".to_string(), Value::String(n.clone()));
    }
    doc_map.insert("records".to_string(), Value::Array(managed));
    let doc = redact_value(&Value::Object(doc_map));
    let yaml = serde_yaml::to_string(&doc).unwrap_or_default();
    if !args.no_write {
        if let Err(e) = write_secret_text_output(Some(&args.manifest_path), &yaml, false) {
            return emit_err(&e);
        }
    }
    if args.as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": true,
                "manifest_name": manifest_name,
                "manifest_path": args.manifest_path.to_string_lossy(),
                "pulled_records": doc["records"].as_array().map_or(0, Vec::len),
                "written": !args.no_write,
                "records": doc["records"],
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "pulled {} record(s) for '{}'",
            doc["records"].as_array().map_or(0, Vec::len),
            manifest_name
        );
    }
    EXIT_OK
}

pub async fn cmd_adopt(args: &AdoptArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    let pubkey_str = if let Some(ref pk_path) = args.signature_pubkey {
        match read_pubkey_file_safe(pk_path) {
            Ok(s) => Some(s),
            Err(e) => return emit_err(&e),
        }
    } else {
        None
    };

    let clean_run_dir = trim_trailing_slashes_cli(&args.run_dir);
    let run_meta = match km_core::boundaries::fs::stat_nofollow(&clean_run_dir) {
        Ok(m) => m,
        Err(_) => {
            return emit_err(&KmError::manifest(format!(
                "bundle directory does not exist: {}",
                args.run_dir.display()
            )));
        }
    };
    if km_core::boundaries::fs::is_symlink_or_reparse(&run_meta) {
        return emit_err(&KmError::manifest(format!(
            "refusing symlinked bundle directory: {}",
            args.run_dir.display()
        )));
    }

    let docs = if !args.skip_sha256 {
        let require_sig = !args.allow_unsigned_artifacts || args.require_output_signature;
        let (_, verified_files) = match verify_bundle_directory_files(
            &clean_run_dir,
            pubkey_str.as_deref(),
            require_sig,
            require_sig,
        ) {
            Ok(v) => v,
            Err(e) => return emit_err(&e),
        };
        match verified_files {
            Some(entries) => match collect_manifests_from_verified_entries(entries) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            },
            None => collect_manifests_in_dir(&clean_run_dir),
        }
    } else {
        if run_meta.is_dir() {
            if let Err(e) = reject_symlinks_under_dir(&clean_run_dir) {
                return emit_err(&e);
            }
        }
        collect_manifests_in_dir(&clean_run_dir)
    };
    let adopted_doc = docs
        .into_iter()
        .map(|(_, v)| v)
        .next()
        .unwrap_or_else(|| json!({ "schema": VAULT_FAMILY, "records": [] }));
    let family = adopted_doc
        .get("schema")
        .and_then(Value::as_str)
        .unwrap_or(VAULT_FAMILY);
    let mname = crate::effective_doc_manifest_name(&adopted_doc, family, "adopted-manifest");

    let mut adopted_live_count = 0u64;
    let mut live_adoption: Option<Value> = None;
    if !args.dry_run && matches!(provider.trim().to_ascii_lowercase().as_str(), "kpr" | "commander")
    {
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_err(&e),
        };
        let live_records = match kpr.discover_vault_records().await {
            Ok(r) => r,
            Err(e) => return emit_err(&e),
        };
        let mut targets: Vec<(String, String, String)> = Vec::new();
        if let Some(recs) = adopted_doc.get("records").and_then(Value::as_array) {
            for rec in recs {
                let uid_ref = rec
                    .get("uid_ref")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("adopted.root")
                    .to_string();
                let rtype = rec
                    .get("type")
                    .or_else(|| rec.get("record_type"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("login")
                    .to_string();
                let matched_kuid = if let Some(explicit_uid) = rec
                    .get("keeper_uid")
                    .or_else(|| rec.get("uid"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(explicit_uid.to_string())
                } else if let Some(title) = rec
                    .get("title")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let cands: Vec<&LiveRecord> = live_records
                        .iter()
                        .filter(|lr| {
                            lr.title == title && lr.resource_type.eq_ignore_ascii_case(&rtype)
                        })
                        .collect();
                    if cands.len() == 1 {
                        Some(cands[0].keeper_uid.clone())
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(kuid) = matched_kuid {
                    targets.push((kuid, uid_ref, rtype));
                }
            }
        }
        if !targets.is_empty()
            && !args.auto_approve
            && !crate::confirm_interactive(&format!(
                "Adopt {} live record(s) into manifest '{mname}'?",
                targets.len()
            ))
        {
            eprintln!("aborted: pass --auto-approve to adopt non-interactively");
            return EXIT_GENERIC;
        }
        let res = match kpr.adopt_records_live(&targets, &mname).await {
            Ok(v) => v,
            Err(e) => return emit_err(&e),
        };
        adopted_live_count = res
            .get("adopted_count")
            .or_else(|| res.get("count"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        live_adoption = Some(redact_value(&res));
    }

    let now = utc_timestamp();
    let marker = encode_marker("adopted.root", &mname, "login", Some(&now));
    let mut summary = json!({
        "ok": true,
        "run_dir": redact_str(&args.run_dir.to_string_lossy()),
        "dry_run": args.dry_run,
        "adopted_live_count": adopted_live_count,
        "sample_marker": serialize_marker(&marker),
    });
    if let (Some(la), Some(obj)) = (live_adoption, summary.as_object_mut()) {
        obj.insert("live_adoption".to_string(), la);
    }

    if let Some(ref out) = args.output {
        let yaml = serde_yaml::to_string(&redact_value(&adopted_doc)).unwrap_or_default();
        if let Err(e) = write_text_output(Some(out), &yaml, args.dry_run) {
            return emit_err(&e);
        }
    }
    println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
    EXIT_OK
}

pub async fn cmd_import(args: &ImportArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    if args.from_cyberark {
        let res = if let Some(ref cj) = args.cyberark_json {
            read_manifest_text_safe(cj).and_then(|t| migrate_from_cyberark(&t))
        } else if let Some(ref host) = args.pvwa_host {
            build_cyberark_import_proposal(
                host,
                args.cyberark_username.as_deref(),
                None,
                args.filter_prefix.as_deref(),
                Some("safe"),
                args.dry_run,
                true,
                30,
            )
        } else {
            Err(KmError::manifest(
                "--from-cyberark requires --cyberark-json or --pvwa-host",
            ))
        };
        return match res {
            Ok((yaml, summary)) => {
                let out_txt = if args.allow_plaintext_output {
                    yaml
                } else {
                    redact_yaml_document(&yaml)
                };
                let write_res = if args.allow_plaintext_output && args.output_path.is_some() {
                    write_secret_text_output(args.output_path.as_deref(), &out_txt, args.dry_run)
                } else {
                    write_text_output(args.output_path.as_deref(), &out_txt, args.dry_run)
                };
                if let Err(e) = write_res {
                    return emit_err(&e);
                }
                if args.output_path.is_some() {
                    println!("{}", serde_json::to_string_pretty(&redact_value(&summary)).unwrap_or_default());
                }
                EXIT_OK
            }
            Err(e) => emit_err(&e),
        };
    }

    for (flag, prov_name) in [
        (args.from_aws, "aws"),
        (args.from_azure, "azure"),
        (args.from_gcp, "gcp"),
    ] {
        if flag {
            let Some(ref src_path) = args.manifest_path else {
                eprintln!("error: --from-{prov_name} requires input JSON file path");
                return EXIT_GENERIC;
            };
            let res = read_manifest_text_safe(src_path)
                .and_then(|t| migrate_from_cloud_secrets(prov_name, &t));
            return match res {
                Ok((yaml, _)) => {
                    let out_txt = if args.allow_plaintext_output {
                        yaml
                    } else {
                        redact_yaml_document(&yaml)
                    };
                    let write_res = if args.allow_plaintext_output && args.output_path.is_some() {
                        write_secret_text_output(args.output_path.as_deref(), &out_txt, args.dry_run)
                    } else {
                        write_text_output(args.output_path.as_deref(), &out_txt, args.dry_run)
                    };
                    if let Err(e) = write_res {
                        return emit_err(&e);
                    }
                    EXIT_OK
                }
                Err(e) => emit_err(&e),
            };
        }
    }

    let Some(ref mpath) = args.manifest_path else {
        eprintln!("error: missing MANIFEST_PATH for import");
        return EXIT_CHANGES_OR_SCHEMA;
    };
    let (family, doc, _) = match load_validated_doc(mpath) {
        Ok(t) => t,
        Err(e) => return emit_err(&e),
    };
    let vm = match VaultManifestV1::from_document(&doc) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let is_live_prov = matches!(provider.trim().to_ascii_lowercase().as_str(), "kpr" | "commander");
    let (live_kpr, live) = if is_live_prov {
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_err(&e),
        };
        let r = match kpr.discover_vault_records().await {
            Ok(recs) => recs,
            Err(e) => return emit_err(&e),
        };
        (Some(kpr), r)
    } else {
        let r = match fetch_provider_records(provider, kpr_cfg).await {
            Ok(recs) => recs,
            Err(e) => return emit_err(&e),
        };
        (None, r)
    };
    let stem = mpath.file_stem().and_then(|s| s.to_str()).unwrap_or("manifest");
    let mname = crate::effective_doc_manifest_name(&doc, &family, stem);
    let changes = match compute_vault_diff(&vm, &live, &mname, false, true) {
        Ok(c) => c,
        Err(e) => return emit_err(&e),
    };
    let updates = changes.iter().filter(|c| c.kind == ChangeKind::Update).count();
    let conflicts = changes.iter().filter(|c| c.kind == ChangeKind::Conflict).count();
    if !args.dry_run && conflicts == 0 {
        if let Some(ref kpr) = live_kpr {
            let targets: Vec<(String, String, String)> = changes
                .iter()
                .filter(|c| c.kind == ChangeKind::Update)
                .filter_map(|c| {
                    let kuid = c.keeper_uid.as_deref()?.trim();
                    let uref = c.uid_ref.as_deref()?.trim();
                    if kuid.is_empty() || uref.is_empty() {
                        None
                    } else {
                        Some((
                            kuid.to_string(),
                            uref.to_string(),
                            c.resource_type.clone(),
                        ))
                    }
                })
                .collect();
            if !targets.is_empty() {
                if !args.auto_approve
                    && !crate::confirm_interactive(&format!(
                        "Adopt {} live record(s) into manifest '{mname}'?",
                        targets.len()
                    ))
                {
                    eprintln!("aborted: pass --auto-approve to adopt non-interactively");
                    return EXIT_GENERIC;
                }
                if let Err(e) = kpr.adopt_records_live(&targets, &mname).await {
                    return emit_err(&e);
                }
            }
        }
    }
    println!("import ({mname}): {updates} adoptable record(s), {conflicts} conflict(s)");
    if conflicts > 0 { EXIT_CONFLICT } else { EXIT_OK }
}

pub fn cmd_export(args: &ExportArgs) -> u8 {
    let raw = match load_raw_value(&args.commander_json) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let mut out_doc = if raw.get("schema").is_some() {
        raw
    } else {
        let recs = raw
            .get("records")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        json!({
            "schema": VAULT_FAMILY,
            "records": recs,
        })
    };
    if args.split_sealed {
        if let Some(obj) = out_doc.as_object_mut() {
            obj.insert("sealed".to_string(), Value::Bool(true));
        }
    }
    let rendered = serde_yaml::to_string(&redact_value(&out_doc)).unwrap_or_default();
    match write_text_output(args.output.as_deref(), &rendered, false) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

pub async fn cmd_snapshot(
    args: &SnapshotArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.action {
        Some(SnapshotSubcommand::Diff { before, after, as_json }) => {
            let b_val = match load_raw_value(before) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            };
            let a_val = match load_raw_value(after) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            };
            let b_core = b_val.get("data").unwrap_or(&b_val);
            let a_core = a_val.get("data").unwrap_or(&a_val);
            let b_sha = canonical_sha256(b_core);
            let a_sha = canonical_sha256(a_core);
            let changed = b_sha != a_sha;
            let diff_out = json!({
                "changed": changed,
                "before_sha256": b_sha,
                "after_sha256": a_sha,
            });
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&diff_out).unwrap_or_default());
            } else {
                println!(
                    "snapshot diff: {} ({b_sha} -> {a_sha})",
                    if changed { "DRIFT" } else { "CLEAN" }
                );
            }
            if changed { EXIT_CHANGES_OR_SCHEMA } else { EXIT_OK }
        }
        Some(SnapshotSubcommand::Verify { snapshot_path, as_json }) => {
            let snap = match load_raw_value(snapshot_path) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            };
            let Some(expected_sha) = snap.get("snapshot_sha256").and_then(Value::as_str) else {
                eprintln!("error: snapshot missing snapshot_sha256");
                return EXIT_GENERIC;
            };
            let data = snap.get("data").cloned().unwrap_or(Value::Null);
            let actual_sha = canonical_sha256(&data);
            let ok = expected_sha == actual_sha;
            let res = json!({
                "valid": ok,
                "expected_sha256": expected_sha,
                "computed_sha256": actual_sha,
            });
            if *as_json {
                println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
            } else {
                println!("snapshot verify: {} ({actual_sha})", if ok { "VALID" } else { "TAMPERED" });
            }
            if ok { EXIT_OK } else { EXIT_GENERIC }
        }
        action_create_or_none => {
            let (out_path, fmt, tenant) = match action_create_or_none {
                Some(SnapshotSubcommand::Create { output, output_format, tenant }) => {
                    (output.as_deref(), output_format.as_str(), tenant.as_deref())
                }
                _ => (args.output.as_deref(), args.output_format.as_str(), args.tenant.as_deref()),
            };
            let live = match fetch_provider_records(provider, kpr_cfg).await {
                Ok(r) => r,
                Err(e) => return emit_err(&e),
            };
            let data = redact_value(&json!({
                "tenant": tenant.unwrap_or("default"),
                "resource_types": args.resource_types.split(',').map(str::trim).collect::<Vec<_>>(),
                "record_count": live.len(),
                "records": live,
            }));
            let snap_sha = canonical_sha256(&data);
            let receipt = build_receipt("snapshot.create", &json!({ "format": fmt }), &data);
            let envelope = json!({
                "schema": "compliance-snapshot.v1",
                "generated_at": utc_timestamp(),
                "snapshot_sha256": snap_sha,
                "data": data,
                "receipt": receipt,
            });
            let text = if fmt.eq_ignore_ascii_case("yaml") {
                serde_yaml::to_string(&envelope).unwrap_or_default()
            } else {
                serde_json::to_string_pretty(&envelope).unwrap_or_default()
            };
            match write_text_output(out_path, &text, false) {
                Ok(()) => EXIT_OK,
                Err(e) => emit_err(&e),
            }
        }
    }
}

// ============================================================================
// History, Audit, Hygiene Reports & 11+ Read-Only Sub-Reports
// ============================================================================

pub async fn cmd_history(
    args: &HistoryArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    if let Some(rec_uid) = args
        .record_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let want_json = args.as_json || args.output_format.eq_ignore_ascii_case("json");
        return run_record_history_list(rec_uid, want_json, provider, kpr_cfg).await;
    }

    let mut audit_verified: Option<bool> = None;
    let entries: Vec<Value> = if let Some(ref log_path) = args.audit_log {
        let text = match km_schema::read_file_nofollow_bounded(
            log_path,
            16 * 1024 * 1024,
            "audit log",
        ) {
            Ok(t) => t,
            Err(e) => return emit_err(&e),
        };
        let maybe_key = std::env::var(&args.hmac_key_env)
            .ok()
            .filter(|v| !v.trim().is_empty());
        if let Some(key) = maybe_key {
            for (idx, line) in text.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Err(e) = km_schema::check_json_nesting_depth(
                    trimmed,
                    km_schema::DEFAULT_MAX_PARSE_DEPTH,
                ) {
                    return emit_err(&KmError::manifest(format!(
                        "audit log line {}: {e}",
                        idx + 1
                    )));
                }
            }
            match verify_audit_chain_text(&text, key.as_bytes()) {
                Ok((summary, verified_entries)) => {
                    let ok = summary["verified"]
                        .as_bool()
                        .or_else(|| summary["valid"].as_bool())
                        .unwrap_or(false);
                    if !ok {
                        return emit_err(&KmError::manifest(
                            "audit log HMAC chain verification failed",
                        ));
                    }
                    audit_verified = Some(true);
                    verified_entries.into_iter().map(|v| redact_value(&v)).collect()
                }
                Err(e) => return emit_err(&e),
            }
        } else if args.allow_unverified {
            eprintln!(
                "warning: reading '{}' without HMAC chain verification (--allow-unverified); set {} to verify integrity",
                redact_str(&log_path.display().to_string()),
                args.hmac_key_env
            );
            audit_verified = Some(false);
            text.lines()
                .filter(|l| {
                    km_schema::check_json_nesting_depth(l, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                        .is_ok()
                })
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .map(|v| redact_value(&v))
                .collect()
        } else {
            return emit_err(&KmError::manifest(format!(
                "audit log '{}' cannot be verified because '{}' is not set; set '{}' or pass --allow-unverified to inspect an unverified log",
                redact_str(&log_path.display().to_string()),
                args.hmac_key_env,
                args.hmac_key_env
            )));
        }
    } else if matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    ) {
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_err(&e),
        };
        let days_u32 = args.days.min(u32::MAX as u64) as u32;
        let aram = match kpr.audit_events_recent(None, Some(days_u32), 200).await {
            Ok(v) => v,
            Err(e) => return emit_err(&e),
        };
        aram.get("events")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(redact_value).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let filtered: Vec<Value> = entries
        .into_iter()
        .filter(|e| match args.manifest.as_deref() {
            None => true,
            Some(m) => e.to_string().contains(m),
        })
        .collect();

    let mut report = json!({
        "days": args.days,
        "manifest_filter": args.manifest,
        "event_count": filtered.len(),
        "events": filtered,
    });
    if let Some(verified) = audit_verified {
        report["verified"] = json!(verified);
    }
    if args.as_json || args.output_format.eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "history (last {}d): {} event(s)",
            args.days,
            report["event_count"].as_u64().unwrap_or(0)
        );
    }
    EXIT_OK
}

pub async fn cmd_audit(args: &AuditArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    match &args.command {
        AuditSubcommand::CapabilityGap { fmt, only_gaps } => {
            let rows: Vec<Value> = FAMILY_DESCRIPTORS
                .iter()
                .filter(|d| !*only_gaps || !d.live_plan_apply_supported)
                .map(|d| {
                    json!({
                        "family_id": d.family_id,
                        "lane": d.lane,
                        "schema_status": d.schema_status,
                        "public_tier": d.public_tier,
                        "live_plan_apply_supported": d.live_plan_apply_supported,
                    })
                })
                .collect();
            if fmt.eq_ignore_ascii_case("json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({ "count": rows.len(), "families": rows }))
                        .unwrap_or_default()
                );
            } else {
                for r in &rows {
                    println!(
                        "{:<38} {:<14} live={}",
                        r["family_id"].as_str().unwrap_or(""),
                        r["public_tier"].as_str().unwrap_or(""),
                        r["live_plan_apply_supported"].as_bool().unwrap_or(false)
                    );
                }
            }
            EXIT_OK
        }
        AuditSubcommand::Explain {
            audit_log,
            summary,
            hmac_key_env,
        } => {
            let key = match require_audit_hmac_key(hmac_key_env) {
                Ok(k) => k,
                Err(e) => return emit_err(&e),
            };
            match verify_audit_chain(audit_log, key.as_bytes()) {
                Ok(res) => {
                    let is_valid = res["valid"]
                        .as_bool()
                        .or_else(|| res["verified"].as_bool())
                        .unwrap_or(false);
                    let entry_count = res["entry_count"]
                        .as_u64()
                        .or_else(|| res["entries"].as_u64())
                        .unwrap_or(0);
                    if *summary {
                        println!("audit chain valid={is_valid} entries={entry_count}");
                    } else {
                        println!("{}", serde_json::to_string_pretty(&redact_value(&res)).unwrap_or_default());
                    }
                    if is_valid { EXIT_OK } else { EXIT_GENERIC }
                }
                Err(e) => emit_err(&e),
            }
        }
        AuditSubcommand::Nhi {
            manifest_paths,
            tier_limit,
            fmt,
            as_json,
            ..
        } => {
            let (live, ksm_state, ent_nhi): (Vec<LiveRecord>, Value, Option<Value>) =
                match provider.trim().to_ascii_lowercase().as_str() {
                "commander" | "kpr" => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_err(&e),
                    };
                    let recs = match kpr.discover_vault_records().await {
                        Ok(r) => r.into_iter().filter(|r| !is_internal_km_sidecar(r)).collect(),
                        Err(e) => return emit_err(&e),
                    };
                    let ksm = if let Ok(empty_ksm) =
                        KsmManifestV1::from_document(&json!({ "schema": KSM_FAMILY }))
                    {
                        kpr.discover_ksm_state(&empty_ksm, "audit-nhi")
                            .await
                            .ok()
                            .and_then(|m| serde_json::to_value(m).ok())
                            .unwrap_or_else(|| json!({}))
                    } else {
                        json!({})
                    };
                    let ent = kpr.enterprise_nhi_inventory().await.unwrap_or_default();
                    (recs, ksm, Some(ent))
                }
                _ => {
                    let recs = match fetch_provider_records(provider, kpr_cfg).await {
                        Ok(r) => r.into_iter().filter(|r| !is_internal_km_sidecar(r)).collect(),
                        Err(e) => return emit_err(&e),
                    };
                    (recs, json!({}), None)
                }
            };
            let mut docs = Vec::new();
            for mp in manifest_paths {
                for (_, d) in collect_manifests_in_dir(mp) {
                    docs.push(d);
                }
            }
            let mut rep = nhi_audit(&live, &ksm_state, &docs);
            if let (Some(ent), Some(obj)) = (ent_nhi, rep.as_object_mut()) {
                obj.insert("enterprise_nhi".to_string(), ent);
            }
            if let (Some(limit), Some(obj)) = (*tier_limit, rep.as_object_mut()) {
                let total = obj
                    .get("summary")
                    .and_then(|s| s.get("total_nhis"))
                    .or_else(|| obj.get("total_nhi_count"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                obj.insert("tier_limit".to_string(), json!(limit));
                obj.insert("within_tier_limit".to_string(), Value::Bool(total <= limit));
            }
            if *as_json || fmt.eq_ignore_ascii_case("json") {
                println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
            } else {
                println!(
                    "NHI audit: total={} findings={}",
                    rep["summary"]["total_nhis"].as_u64().unwrap_or(0),
                    rep["findings"].as_array().map_or(0, Vec::len)
                );
            }
            EXIT_OK
        }
    }
}

fn normalize_ksm_lookup_triple(
    uid: &str,
    field_type: &str,
    label: Option<&str>,
) -> (String, String, Option<String>) {
    let u = uid.trim();
    let ft = field_type.trim();
    if u.eq_ignore_ascii_case("keeper") && ft.starts_with("//") {
        let rest = ft.trim_start_matches('/');
        let segs: Vec<&str> = rest.split('/').filter(|s| !s.is_empty()).collect();
        if let Some(&real_uid) = segs.first() {
            return match segs.get(1).copied() {
                Some("custom_field") => (
                    real_uid.to_string(),
                    "custom".to_string(),
                    segs.get(2).map(|s| (*s).to_string()),
                ),
                Some("field") => (
                    real_uid.to_string(),
                    segs.get(2).copied().unwrap_or("password").to_string(),
                    None,
                ),
                Some(other_ft) => (
                    real_uid.to_string(),
                    other_ft.to_string(),
                    segs.get(2).map(|s| (*s).to_string()),
                ),
                None => (real_uid.to_string(), "password".to_string(), None),
            };
        }
    }
    if u.eq_ignore_ascii_case("ksm") && ft.starts_with("//") {
        let real_uid = ft.trim_start_matches('/');
        let real_ft = label.unwrap_or("password");
        return (real_uid.to_string(), real_ft.to_string(), None);
    }
    (
        u.to_string(),
        if ft.is_empty() {
            "password".to_string()
        } else {
            ft.to_string()
        },
        label.map(ToOwned::to_owned),
    )
}

fn parse_keeper_or_ksm_uri(raw: &str) -> Option<(String, String, Option<String>)> {
    let s = raw.trim();
    if let Some(rest) = s.strip_prefix("keeper://") {
        let segs: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
        let real_uid = *segs.first()?;
        if real_uid.is_empty() {
            return None;
        }
        return Some(match segs.get(1).copied() {
            Some("custom_field") => (
                real_uid.to_string(),
                "custom".to_string(),
                segs.get(2).map(|x| (*x).to_string()),
            ),
            Some("field") => (
                real_uid.to_string(),
                segs.get(2).copied().unwrap_or("password").to_string(),
                None,
            ),
            Some(other) => (
                real_uid.to_string(),
                other.to_string(),
                segs.get(2).map(|x| (*x).to_string()),
            ),
            None => (real_uid.to_string(), "password".to_string(), None),
        });
    }
    if let Some(rest) = s.strip_prefix("ksm://") {
        let mut parts = rest.splitn(3, ':');
        let real_uid = parts.next()?.trim();
        if real_uid.is_empty() {
            return None;
        }
        let ft = parts
            .next()
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .unwrap_or("password")
            .to_string();
        let lbl = parts
            .next()
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(ToOwned::to_owned);
        return Some((real_uid.to_string(), ft, lbl));
    }
    None
}

fn collect_referenced_keeper_uids(node: &Value, out: &mut BTreeSet<String>) {
    match node {
        Value::Array(arr) => {
            for item in arr {
                collect_referenced_keeper_uids(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "password_ksm_ref"
                        | "value_ksm_ref"
                        | "otp_ksm_ref"
                        | "private_key_ksm_ref"
                        | "passphrase_ksm_ref"
                ) {
                    if let Some(raw) = v.as_str() {
                        if let Some((uid, _, _)) = parse_keeper_or_ksm_uri(raw) {
                            if uid.len() >= 4 {
                                out.insert(uid);
                            }
                        } else if let Ok(CredentialRef::Ksm {
                            uid,
                            field_type,
                            label,
                        }) = parse_credential_ref(raw)
                        {
                            let (norm_uid, _, _) =
                                normalize_ksm_lookup_triple(&uid, &field_type, label.as_deref());
                            if norm_uid.len() >= 4 {
                                out.insert(norm_uid);
                            }
                        }
                    }
                } else if let Some(s) = v.as_str() {
                    if let Some((uid, _, _)) = parse_keeper_or_ksm_uri(s) {
                        if uid.len() >= 4 {
                            out.insert(uid);
                        }
                    }
                } else {
                    collect_referenced_keeper_uids(v, out);
                }
            }
        }
        _ => {}
    }
}

pub async fn cmd_audit_refs(
    args: &AuditRefsArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let docs = collect_manifests_in_dir(&args.path);
    let mut reports = Vec::with_capacity(docs.len());
    let mut total_refs = 0usize;
    let mut referenced_uids = BTreeSet::new();
    for (p, doc) in docs {
        collect_referenced_keeper_uids(&doc, &mut referenced_uids);
        let rep = audit_refs_report(&doc);
        total_refs += rep["summary"]["total_refs"]
            .as_u64()
            .or_else(|| rep["total_refs"].as_u64())
            .unwrap_or(0) as usize;
        reports.push(json!({ "manifest_path": redact_str(&p), "report": rep }));
    }

    let mut live_missing = false;
    let live_verification = if matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    ) {
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_err(&e),
        };
        let uid_vec: Vec<String> = referenced_uids.into_iter().collect();
        let ver = match kpr.verify_secret_refs_live(&uid_vec).await {
            Ok(v) => v,
            Err(e) => return emit_err(&e),
        };
        live_missing = ver
            .get("missing")
            .and_then(Value::as_array)
            .is_some_and(|m| !m.is_empty());
        Some(redact_value(&ver))
    } else {
        None
    };

    let mut out = json!({
        "scanned_manifests": reports.len(),
        "total_refs": total_refs,
        "manifests": reports,
    });
    if let (Some(ver), Some(obj)) = (live_verification, out.as_object_mut()) {
        obj.insert("live_verification".to_string(), ver);
    }
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "audit-refs: scanned {} manifest(s), found {} credential ref(s)",
            out["scanned_manifests"].as_u64().unwrap_or(0),
            total_refs
        );
    }
    if live_missing {
        EXIT_CHANGES_OR_SCHEMA
    } else {
        EXIT_OK
    }
}

pub async fn cmd_orphan_detect(
    args: &OrphanDetectArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let live = match fetch_provider_records(provider, kpr_cfg).await {
        Ok(r) => r,
        Err(e) => return emit_err(&e),
    };
    let docs = collect_manifests_in_dir(&args.manifest_dir);
    let rep = orphan_detect(&live, &docs);
    if args.as_json || args.output_format.eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
    } else {
        println!(
            "orphan-detect ({}): {} orphan(s) (referenced={}, safe_to_delete={})",
            args.resource_type,
            rep["count"].as_u64().unwrap_or(0),
            rep["referenced_count"].as_u64().unwrap_or(0),
            rep["safe_to_delete_count"].as_u64().unwrap_or(0)
        );
    }
    EXIT_OK
}

pub async fn cmd_staleness_report(
    args: &StalenessReportArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let live = match fetch_provider_records(provider, kpr_cfg).await {
        Ok(r) => r,
        Err(e) => return emit_err(&e),
    };
    let rep = staleness_report(&live, args.overdue_days);
    if args.as_json || args.output_format.eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
    } else {
        println!(
            "staleness-report (>{}d): {} overdue record(s)",
            args.overdue_days,
            rep["summary"]["overdue"].as_u64().unwrap_or(0)
        );
    }
    EXIT_OK
}

pub async fn cmd_rotation_coverage(
    args: &RotationCoverageArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let live = match fetch_provider_records(provider, kpr_cfg).await {
        Ok(r) => r,
        Err(e) => return emit_err(&e),
    };
    let docs: Vec<Value> = collect_manifests_in_dir(&args.manifest_dir)
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    let rep = rotation_coverage_report(&live, &docs);
    let pct = rep["coverage_percent"].as_f64().unwrap_or(100.0);
    if args.as_json || args.output_format.eq_ignore_ascii_case("json") {
        println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
    } else {
        println!("rotation-coverage: {pct:.1}%");
    }
    if let Some(min_pct) = args.threshold {
        if pct < min_pct as f64 {
            return EXIT_CHANGES_OR_SCHEMA;
        }
    }
    EXIT_OK
}

pub fn cmd_rehearse_report(args: &RehearseReportArgs) -> u8 {
    let docs = collect_manifests_in_dir(&args.run_dir);
    let rendered = if args.output_format.eq_ignore_ascii_case("junit") {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"keeper-manifest-rehearse\" tests=\"{}\" failures=\"0\"/>\n",
            docs.len()
        )
    } else {
        format!(
            "Rehearsal report for '{}': {} manifest artifact(s) verified.\n",
            redact_str(&args.run_dir.to_string_lossy()),
            docs.len()
        )
    };
    match write_text_output(args.output.as_deref(), &rendered, args.dry_run) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

#[allow(clippy::too_many_arguments)]
fn enrich_report_domain_section(
    report_name: &str,
    opts: &ReportCommonArgs,
    live: &[LiveRecord],
    stale: &Value,
    rot: &Value,
    nhi: &Value,
    ksm_state: &Value,
    gov: &Value,
    summary_map: &mut Map<String, Value>,
) {
    let empty_arr: Vec<Value> = Vec::new();
    let roles = gov.get("roles").and_then(Value::as_array).unwrap_or(&empty_arr);
    let teams = gov.get("teams").and_then(Value::as_array).unwrap_or(&empty_arr);
    let users = gov.get("users").and_then(Value::as_array).unwrap_or(&empty_arr);
    let nodes = gov.get("nodes").and_then(Value::as_array).unwrap_or(&empty_arr);
    let msp_cos = gov
        .get("msp_companies")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    let pam = gov.get("pam").cloned().unwrap_or_else(|| json!({}));
    let ksm_apps = ksm_state
        .get("apps")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    let ksm_clients = ksm_state
        .get("clients")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);
    let ksm_shares = ksm_state
        .get("record_shares")
        .and_then(Value::as_array)
        .unwrap_or(&empty_arr);

    let admin_roles: Vec<Value> = roles
        .iter()
        .filter(|r| r.get("is_admin").and_then(Value::as_bool) == Some(true))
        .cloned()
        .collect();
    let enforced_roles_count = roles
        .iter()
        .filter(|r| {
            r.get("enforcements")
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
        })
        .count();
    let overdue_items: Vec<Value> = stale
        .get("items")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|i| i.get("status").and_then(Value::as_str) == Some("OVERDUE"))
        .cloned()
        .collect();
    let rot_pct = rot
        .get("coverage_percent")
        .and_then(Value::as_f64)
        .unwrap_or(100.0);

    summary_map.insert(
        "domain_focus".to_string(),
        Value::String(report_name.to_string()),
    );

    match report_name {
        "msp-license" => {
            let total_seats: i64 = msp_cos
                .iter()
                .filter_map(|c| c.get("seats").and_then(Value::as_i64))
                .filter(|&s| s > 0 && s < 1_000_000_000)
                .sum();
            let total_active: i64 = msp_cos
                .iter()
                .filter_map(|c| c.get("active_users").and_then(Value::as_i64))
                .sum();
            summary_map.insert("managed_company_count".to_string(), json!(msp_cos.len()));
            summary_map.insert("total_allocated_seats".to_string(), json!(total_seats));
            summary_map.insert("total_active_users".to_string(), json!(total_active));
            summary_map.insert("managed_companies".to_string(), json!(msp_cos));
        }
        "nhi-audit" => {
            summary_map.insert("ksm_application_count".to_string(), json!(ksm_apps.len()));
            summary_map.insert(
                "nhi_inventory".to_string(),
                nhi.get("items").cloned().unwrap_or_else(|| json!([])),
            );
            summary_map.insert(
                "tier_compliance".to_string(),
                nhi.get("tier_compliance").cloned().unwrap_or_else(|| json!({})),
            );
        }
        "ksm-usage" => {
            summary_map.insert("application_count".to_string(), json!(ksm_apps.len()));
            summary_map.insert("client_device_count".to_string(), json!(ksm_clients.len()));
            summary_map.insert("record_share_count".to_string(), json!(ksm_shares.len()));
            summary_map.insert("applications".to_string(), json!(ksm_apps));
            summary_map.insert("clients".to_string(), json!(ksm_clients));
            summary_map.insert("record_shares".to_string(), json!(ksm_shares));
        }
        "role-report" => {
            let filtered: Vec<Value> = roles
                .iter()
                .filter(|r| match opts.role_filter.as_deref() {
                    None => true,
                    Some(rf) => r
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| n.to_ascii_lowercase().contains(&rf.to_ascii_lowercase())),
                })
                .cloned()
                .collect();
            summary_map.insert("role_count".to_string(), json!(filtered.len()));
            summary_map.insert("admin_role_count".to_string(), json!(admin_roles.len()));
            summary_map.insert("roles".to_string(), json!(filtered));
        }
        "external-roles" => {
            let ext: Vec<Value> = roles
                .iter()
                .map(|r| {
                    json!({
                        "role_id": r.get("role_id"),
                        "name": r.get("name"),
                        "node_id": r.get("node_id"),
                        "user_count": r.get("user_count"),
                        "team_count": r.get("team_count"),
                        "is_admin": r.get("is_admin").and_then(Value::as_bool).unwrap_or(false),
                    })
                })
                .collect();
            summary_map.insert("target_mc".to_string(), json!(opts.target_mc));
            summary_map.insert("role_count".to_string(), json!(ext.len()));
            summary_map.insert("external_roles".to_string(), json!(ext));
        }
        "team-report" => {
            let filtered: Vec<Value> = teams
                .iter()
                .filter(|t| {
                    opts.team.is_empty()
                        || opts.team.iter().any(|tf| {
                            t.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.eq_ignore_ascii_case(tf))
                                || t.get("team_uid")
                                    .and_then(Value::as_str)
                                    .is_some_and(|u| u == tf)
                        })
                })
                .cloned()
                .collect();
            summary_map.insert("team_count".to_string(), json!(filtered.len()));
            summary_map.insert("teams".to_string(), json!(filtered));
        }
        "team-roles" => {
            let mut matrix = Vec::new();
            for r in roles {
                let rname = r.get("name").and_then(Value::as_str).unwrap_or("");
                let rid = r.get("role_id").cloned().unwrap_or(Value::Null);
                for t_uid in r.get("teams").and_then(Value::as_array).into_iter().flatten() {
                    let t_str = t_uid.as_str().unwrap_or("");
                    let t_name = teams
                        .iter()
                        .find(|t| t.get("team_uid").and_then(Value::as_str) == Some(t_str))
                        .and_then(|t| t.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or(t_str);
                    matrix.push(json!({
                        "team_uid": t_str,
                        "team_name": t_name,
                        "role_id": rid,
                        "role_name": rname,
                    }));
                }
            }
            summary_map.insert("matrix_count".to_string(), json!(matrix.len()));
            summary_map.insert("team_role_matrix".to_string(), json!(matrix));
        }
        "access-cert" => {
            summary_map.insert("user_count".to_string(), json!(users.len()));
            summary_map.insert("role_count".to_string(), json!(roles.len()));
            summary_map.insert("team_count".to_string(), json!(teams.len()));
            summary_map.insert("ksm_share_count".to_string(), json!(ksm_shares.len()));
            summary_map.insert(
                "entitlements".to_string(),
                json!({
                    "users": users,
                    "roles": roles,
                    "ksm_record_shares": ksm_shares,
                }),
            );
        }
        "admin-audit" => {
            summary_map.insert("node_count".to_string(), json!(nodes.len()));
            summary_map.insert("user_count".to_string(), json!(users.len()));
            summary_map.insert("admin_role_count".to_string(), json!(admin_roles.len()));
            summary_map.insert("enforced_role_count".to_string(), json!(enforced_roles_count));
            summary_map.insert("admin_roles".to_string(), json!(admin_roles));
        }
        "pam-summary" => {
            let pam_recs: Vec<Value> = live
                .iter()
                .filter(|r| is_pam_vault_record_type(&r.resource_type))
                .map(|r| {
                    json!({
                        "keeper_uid": r.keeper_uid,
                        "title": r.title,
                        "resource_type": r.resource_type,
                    })
                })
                .collect();
            let gw_count = pam
                .get("gateways")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            summary_map.insert("gateway_count".to_string(), json!(gw_count));
            summary_map.insert("pam_vault_record_count".to_string(), json!(pam_recs.len()));
            summary_map.insert("pam_vault_records".to_string(), json!(pam_recs));
            summary_map.insert("pam_environment".to_string(), pam);
        }
        "secrets-inventory" => {
            let mut by_type: BTreeMap<String, usize> = BTreeMap::new();
            for r in live {
                *by_type.entry(r.resource_type.clone()).or_insert(0) += 1;
            }
            summary_map.insert("by_record_type".to_string(), json!(by_type));
            summary_map.insert("ksm_application_count".to_string(), json!(ksm_apps.len()));
            summary_map.insert("ksm_record_share_count".to_string(), json!(ksm_shares.len()));
        }
        "aging" => {
            summary_map.insert("overdue_days_threshold".to_string(), json!(opts.stale_days));
            summary_map.insert("overdue_count".to_string(), json!(overdue_items.len()));
            summary_map.insert("overdue_records".to_string(), json!(overdue_items));
        }
        "password-report" => {
            summary_map.insert("evaluated_record_count".to_string(), json!(live.len()));
            summary_map.insert("enforced_role_count".to_string(), json!(enforced_roles_count));
            summary_map.insert("rotation_coverage_percent".to_string(), json!(rot_pct));
        }
        "breachwatch" => {
            let login_count = live
                .iter()
                .filter(|r| {
                    matches!(
                        r.resource_type.as_str(),
                        "login" | "databaseCredentials" | "serverCredentials"
                    )
                })
                .count();
            summary_map.insert("monitored_credential_records".to_string(), json!(login_count));
            summary_map.insert("overdue_rotation_count".to_string(), json!(overdue_items.len()));
        }
        "personal-shared-candidates" => {
            let cands: Vec<Value> = live
                .iter()
                .filter(|r| r.marker.is_none() && !is_pam_vault_record_type(&r.resource_type))
                .map(|r| {
                    json!({
                        "keeper_uid": r.keeper_uid,
                        "title": r.title,
                        "resource_type": r.resource_type,
                    })
                })
                .collect();
            summary_map.insert("candidate_count".to_string(), json!(cands.len()));
            summary_map.insert("candidates".to_string(), json!(cands));
        }
        "vault-health" => {
            let managed = live.iter().filter(|r| r.marker.is_some()).count();
            let managed_pct = if live.is_empty() {
                100.0
            } else {
                ((managed as f64 / live.len() as f64) * 1000.0).round() / 10.0
            };
            summary_map.insert("managed_ratio_percent".to_string(), json!(managed_pct));
            summary_map.insert("overdue_count".to_string(), json!(overdue_items.len()));
            summary_map.insert("rotation_coverage_percent".to_string(), json!(rot_pct));
        }
        "compliance" => {
            summary_map.insert("enforced_role_count".to_string(), json!(enforced_roles_count));
            summary_map.insert("admin_role_count".to_string(), json!(admin_roles.len()));
            summary_map.insert("rotation_coverage_percent".to_string(), json!(rot_pct));
            summary_map.insert("overdue_rotation_count".to_string(), json!(overdue_items.len()));
        }
        "security-audit" => {
            let unmanaged = live.iter().filter(|r| r.marker.is_none()).count();
            summary_map.insert("unmanaged_record_count".to_string(), json!(unmanaged));
            summary_map.insert("admin_role_count".to_string(), json!(admin_roles.len()));
            summary_map.insert("overdue_rotation_count".to_string(), json!(overdue_items.len()));
        }
        "risk-report" => {
            let nhi_findings = nhi
                .get("findings")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            summary_map.insert("nhi_findings_count".to_string(), json!(nhi_findings));
            summary_map.insert("stale_credentials_count".to_string(), json!(overdue_items.len()));
            summary_map.insert("rotation_coverage_percent".to_string(), json!(rot_pct));
        }
        "action" => {
            let filtered_users: Vec<Value> = users
                .iter()
                .filter(|u| {
                    opts.username.is_empty()
                        || opts.username.iter().any(|uf| {
                            u.get("email")
                                .and_then(Value::as_str)
                                .is_some_and(|e| e.eq_ignore_ascii_case(uf))
                        })
                })
                .cloned()
                .collect();
            summary_map.insert("lookback_days".to_string(), json!(opts.days));
            summary_map.insert("evaluated_user_count".to_string(), json!(filtered_users.len()));
            summary_map.insert("users".to_string(), json!(filtered_users));
        }
        _ => {
            // `exec-dashboard`
            let gw_count = pam
                .get("gateways")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            summary_map.insert(
                "executive_posture".to_string(),
                json!({
                    "enterprise": {
                        "enterprise_available": gov.get("enterprise_available").and_then(Value::as_bool).unwrap_or(false),
                        "node_count": nodes.len(),
                        "user_count": users.len(),
                        "role_count": roles.len(),
                        "admin_role_count": admin_roles.len(),
                        "team_count": teams.len(),
                    },
                    "msp": {
                        "managed_company_count": msp_cos.len(),
                    },
                    "pam": {
                        "gateway_count": gw_count,
                    },
                    "ksm": {
                        "application_count": ksm_apps.len(),
                        "client_device_count": ksm_clients.len(),
                        "record_share_count": ksm_shares.len(),
                    },
                    "nhi": {
                        "total_nhis": nhi["summary"]["total_nhis"].as_u64().unwrap_or(0),
                    },
                }),
            );
        }
    }
}

pub async fn cmd_report(
    args: &ReportArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let (report_name, opts): (&str, &ReportCommonArgs) = match &args.kind {
        ReportSubcommand::Compliance(o) => ("compliance", o),
        ReportSubcommand::SecurityAudit(o) => ("security-audit", o),
        ReportSubcommand::Breachwatch(o) => ("breachwatch", o),
        ReportSubcommand::Aging(o) => ("aging", o),
        ReportSubcommand::Action(o) => ("action", o),
        ReportSubcommand::AdminAudit(o) => ("admin-audit", o),
        ReportSubcommand::MspLicense(o) => ("msp-license", o),
        ReportSubcommand::PamSummary(o) => ("pam-summary", o),
        ReportSubcommand::AccessCert(o) => ("access-cert", o),
        ReportSubcommand::SecretsInventory(o) => ("secrets-inventory", o),
        ReportSubcommand::ExecDashboard(o) => ("exec-dashboard", o),
        ReportSubcommand::ExternalRoles(o) => ("external-roles", o),
        ReportSubcommand::KsmUsage(o) => ("ksm-usage", o),
        ReportSubcommand::NhiAudit(o) => ("nhi-audit", o),
        ReportSubcommand::PasswordReport(o) => ("password-report", o),
        ReportSubcommand::PersonalSharedCandidates(o) => ("personal-shared-candidates", o),
        ReportSubcommand::RiskReport(o) => ("risk-report", o),
        ReportSubcommand::RoleReport(o) => ("role-report", o),
        ReportSubcommand::TeamReport(o) => ("team-report", o),
        ReportSubcommand::TeamRoles(o) => ("team-roles", o),
        ReportSubcommand::VaultHealth(o) => ("vault-health", o),
    };

    let needs_gov = matches!(
        report_name,
        "msp-license"
            | "role-report"
            | "external-roles"
            | "team-report"
            | "team-roles"
            | "access-cert"
            | "admin-audit"
            | "pam-summary"
            | "exec-dashboard"
            | "compliance"
            | "security-audit"
            | "password-report"
            | "action"
    );
    let include_msp = matches!(report_name, "msp-license" | "exec-dashboard");

    let mut live_breachwatch: Option<Value> = None;
    let mut live_sec_audit: Option<Value> = None;
    let mut live_pw_health: Option<Value> = None;
    let mut live_audit_events: Option<Value> = None;
    let mut live_ent_nhi: Option<Value> = None;

    let (live, ksm_state, gov_state) = if opts.dry_run {
        (Vec::new(), json!({}), json!({}))
    } else {
        match provider.trim().to_ascii_lowercase().as_str() {
            "commander" | "kpr" => {
                let base_kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_err(&e),
                };
                let eff_kpr = if let Some(tmc) = opts
                    .target_mc
                    .as_ref()
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    match base_kpr.with_target_mc(&Value::String(tmc.to_string())).await {
                        Ok(p) => p,
                        Err(e) => return emit_err(&e),
                    }
                } else {
                    base_kpr
                };
                let needs_vault = report_name != "msp-license";
                let needs_ksm = !matches!(
                    report_name,
                    "msp-license"
                        | "role-report"
                        | "external-roles"
                        | "team-report"
                        | "team-roles"
                        | "admin-audit"
                        | "action"
                );
                let recs: Vec<LiveRecord> = if needs_vault {
                    match eff_kpr.discover_vault_records().await {
                        Ok(r) => r.into_iter().filter(|r| !is_internal_km_sidecar(r)).collect(),
                        Err(e) => return emit_err(&e),
                    }
                } else {
                    Vec::new()
                };
                let ksm = if needs_ksm {
                    if let Ok(empty_ksm) =
                        KsmManifestV1::from_document(&json!({ "schema": KSM_FAMILY }))
                    {
                        eff_kpr
                            .discover_ksm_state(&empty_ksm, "report")
                            .await
                            .ok()
                            .and_then(|m| serde_json::to_value(m).ok())
                            .unwrap_or_else(|| json!({}))
                    } else {
                        json!({})
                    }
                } else {
                    json!({})
                };
                let gov = if needs_gov {
                    eff_kpr.discover_governance_snapshot(include_msp).await
                } else {
                    json!({})
                };

                if report_name == "breachwatch" {
                    if let Ok(bw) = eff_kpr.breach_watch_summary().await {
                        live_breachwatch = Some(bw);
                    }
                }
                if matches!(report_name, "security-audit" | "exec-dashboard") {
                    if let Ok(sa) = eff_kpr.security_audit_summary().await {
                        live_sec_audit = Some(sa);
                    }
                }
                if matches!(report_name, "password-report" | "vault-health") {
                    if let Ok(ph) = eff_kpr.password_health_summary(None).await {
                        live_pw_health = Some(ph);
                    }
                }
                if report_name == "action" {
                    let days_u32 = opts.days.min(u32::MAX as u64) as u32;
                    if let Ok(ae) = eff_kpr
                        .audit_events_recent(
                            opts.username.first().map(String::as_str),
                            Some(days_u32),
                            200,
                        )
                        .await
                    {
                        live_audit_events = Some(ae);
                    }
                }
                if matches!(report_name, "nhi-audit" | "risk-report" | "exec-dashboard") {
                    if let Ok(en) = eff_kpr.enterprise_nhi_inventory().await {
                        live_ent_nhi = Some(en);
                    }
                }

                (recs, ksm, gov)
            }
            _ => {
                let recs = match fetch_provider_records(provider, kpr_cfg).await {
                    Ok(r) => r.into_iter().filter(|r| !is_internal_km_sidecar(r)).collect(),
                    Err(e) => return emit_err(&e),
                };
                (recs, json!({}), json!({}))
            }
        }
    };

    let mut docs = Vec::new();
    for mp in &opts.manifest_paths {
        for (_, d) in collect_manifests_in_dir(mp) {
            docs.push(d);
        }
    }

    let is_msp_only = report_name == "msp-license";
    let (stale, rot, nhi) = if is_msp_only {
        (json!({}), json!({}), json!({}))
    } else {
        (
            staleness_report(&live, opts.stale_days),
            rotation_coverage_report(&live, &docs),
            nhi_audit(&live, &ksm_state, &docs),
        )
    };
    let managed_count = live.iter().filter(|r| r.marker.is_some()).count();

    let mut base_summary = if is_msp_only {
        json!({
            "report": report_name,
            "provider": provider,
            "generated_at": utc_timestamp(),
            "filters": {
                "nodes": opts.node,
                "target_mc": opts.target_mc,
                "days": opts.days,
                "sanitize_uids": opts.sanitize_uids,
            }
        })
    } else {
        json!({
            "report": report_name,
            "provider": provider,
            "generated_at": utc_timestamp(),
            "total_records": live.len(),
            "managed_records": managed_count,
            "unmanaged_records": live.len().saturating_sub(managed_count),
            "staleness": stale,
            "rotation_coverage": rot,
            "nhi_summary": nhi,
            "filters": {
                "nodes": opts.node,
                "target_mc": opts.target_mc,
                "days": opts.days,
                "sanitize_uids": opts.sanitize_uids,
            }
        })
    };
    if let Some(smap) = base_summary.as_object_mut() {
        enrich_report_domain_section(
            report_name,
            opts,
            &live,
            &stale,
            &rot,
            &nhi,
            &ksm_state,
            &gov_state,
            smap,
        );
        if let Some(bw) = live_breachwatch {
            if let Some(c) = bw.get("at_risk_count").cloned() {
                smap.insert("at_risk_count".to_string(), c);
            }
            if let Some(en) = bw.get("enabled").cloned() {
                smap.insert("breachwatch_enabled".to_string(), en);
            }
            smap.insert("breachwatch_telemetry".to_string(), bw);
        }
        if let Some(sa) = live_sec_audit {
            if let Some(sc) = sa.get("security_score").cloned() {
                smap.insert("security_score".to_string(), sc);
            }
            if let Some(wc) = sa.get("weak_count").cloned() {
                smap.insert("weak_record_count".to_string(), wc);
            }
            if let Some(rc) = sa.get("reused_count").cloned() {
                smap.insert("reused_password_count".to_string(), rc);
            }
            smap.insert("security_audit_telemetry".to_string(), sa);
        }
        if let Some(ae) = live_audit_events {
            smap.insert("audit_events".to_string(), ae);
        }
        if let Some(en) = live_ent_nhi {
            smap.insert("enterprise_nhi".to_string(), en);
        }
    }
    let mut summary = redact_value(&base_summary);
    if let (Some(ph), Some(sum_obj)) = (live_pw_health, summary.as_object_mut()) {
        sum_obj.insert("password_health".to_string(), redact_value(&ph));
    }
    let receipt = build_receipt(
        &format!("report.{report_name}"),
        &json!({ "report": report_name }),
        &summary,
    );
    let envelope = json!({
        "ok": true,
        "report": report_name,
        "data": summary,
        "receipt": receipt,
    });

    let rendered = if opts.as_csv {
        format!(
            "report,total_records,managed_records\n{},{},{}\n",
            report_name,
            live.len(),
            managed_count
        )
    } else if opts.as_json || opts.output_format.eq_ignore_ascii_case("json") {
        serde_json::to_string_pretty(&envelope).unwrap_or_default()
    } else {
        format!(
            "Report [{}]: {} record(s) ({} managed)\n",
            report_name,
            live.len(),
            managed_count
        )
    };

    if !opts.quiet || opts.output_path.is_some() {
        if let Err(e) = write_text_output(opts.output_path.as_deref(), &rendered, false) {
            return emit_err(&e);
        }
    }
    EXIT_OK
}

// ============================================================================
// PanicRevoke, SpiffeVerify, Bundle, Verify & CiCheck
// ============================================================================

fn build_panic_revoke_yaml_text(raw_text: &str, uid_ref: &str, comment_line: &str) -> String {
    let lines: Vec<&str> = raw_text.lines().collect();
    let trimmed_target = uid_ref.trim();
    let match_idx = lines.iter().position(|line| {
        let t = line.trim_start();
        let after_dash = t.strip_prefix('-').map(str::trim_start).unwrap_or(t);
        if let Some(rest) = after_dash.strip_prefix("uid_ref:") {
            let val = rest
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            val == trimmed_target
        } else {
            false
        }
    });

    if let Some(idx) = match_idx {
        let target_line = lines[idx];
        let indent_len = target_line.len() - target_line.trim_start().len();
        let indent = &target_line[..indent_len];
        let mut candidate = Vec::with_capacity(lines.len() + 1);
        candidate.extend_from_slice(&lines[..idx]);
        let indented_comment = format!("{indent}{comment_line}");
        candidate.push(indented_comment.as_str());
        candidate.extend_from_slice(&lines[idx..]);
        let mut out = candidate.join("\n");
        if raw_text.ends_with('\n') {
            out.push('\n');
        }
        if parse_raw_manifest_text(&out, false).is_ok() {
            return out;
        }
    }

    if lines.first().map(|l| l.trim()) == Some("---") {
        let mut out_lines = Vec::with_capacity(lines.len() + 1);
        out_lines.push(lines[0]);
        out_lines.push(comment_line);
        out_lines.extend_from_slice(&lines[1..]);
        let mut out = out_lines.join("\n");
        if raw_text.ends_with('\n') {
            out.push('\n');
        }
        out
    } else if raw_text.is_empty() {
        format!("{comment_line}\n")
    } else {
        format!("{comment_line}\n{raw_text}")
    }
}

pub fn cmd_panic_revoke(args: &PanicRevokeArgs) -> u8 {
    let raw_text = match read_manifest_text_safe(&args.manifest_path) {
        Ok(t) => t,
        Err(e) => return emit_err(&e),
    };
    let doc = match load_raw_value(&args.manifest_path) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let proposal = propose_revoke(&args.uid_ref, Some(&args.uid_ref), Some(&doc));
    if !args.dry_run {
        let clean_uid = redact_str(&args.uid_ref).replace(['\r', '\n'], " ");
        let clean_reason = redact_str(&args.reason).replace(['\r', '\n'], " ");
        let comment_line = format!(
            "# PANIC-REVOKE ({}): uid_ref={} reason={}",
            utc_timestamp(),
            clean_uid.trim(),
            clean_reason.trim()
        );
        let updated_yaml = build_panic_revoke_yaml_text(&raw_text, &args.uid_ref, &comment_line);
        if let Err(e) = write_text_output(Some(&args.manifest_path), &updated_yaml, false) {
            return emit_err(&e);
        }
    }
    let out = json!({
        "ok": true,
        "uid_ref": redact_str(&args.uid_ref),
        "reason": redact_str(&args.reason),
        "dry_run": args.dry_run,
        "proposal": redact_value(&proposal),
    });
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "panic-revoke: marked '{}' ({})",
            redact_str(&args.uid_ref),
            if args.dry_run { "dry-run" } else { "written" }
        );
    }
    EXIT_OK
}

fn decode_b64url_strict(seg: &str) -> Result<Vec<u8>, &'static str> {
    if seg.is_empty() || seg.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("empty or whitespace-containing base64url segment");
    }
    URL_SAFE_NO_PAD
        .decode(seg.trim_end_matches('='))
        .map_err(|_| "invalid base64url encoding")
}

fn extract_inline_jwks_keys(doc: &Value) -> Option<Vec<Value>> {
    if let Some(arr) = doc
        .get("jwks")
        .and_then(|j| j.get("keys"))
        .and_then(Value::as_array)
    {
        if !arr.is_empty() {
            return Some(arr.clone());
        }
    }
    if let Some(arr) = doc.get("jwks").and_then(Value::as_array) {
        if !arr.is_empty() {
            return Some(arr.clone());
        }
    }
    if let Some(arr) = doc.get("public_keys").and_then(Value::as_array) {
        if !arr.is_empty() {
            return Some(arr.clone());
        }
    }
    None
}

fn parse_jwks_value_keys(val: &Value) -> Option<Vec<Value>> {
    if let Some(arr) = val.get("keys").and_then(Value::as_array) {
        return Some(arr.clone());
    }
    if let Some(arr) = val.as_array() {
        return Some(arr.clone());
    }
    None
}

fn validate_spiffe_jwks_http_url(raw: &str) -> Result<reqwest::Url, KmError> {
    let parsed = km_core::governance::validate_webhook_url(raw)?;
    let allow_local = std::env::var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK")
        .ok()
        .as_deref()
        == Some("1");
    let is_loopback = parsed
        .host_str()
        .map(|h| {
            let bare = h.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
            bare == "localhost"
                || bare.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
        })
        .unwrap_or(false);
    if parsed.scheme() != "https" && !(allow_local && is_loopback) {
        return Err(KmError::capability(
            format!(
                "JWKS URL must use https:// (got '{}://'); plaintext HTTP is forbidden",
                parsed.scheme()
            ),
            None,
        ));
    }
    Ok(parsed)
}

async fn fetch_spiffe_jwks_keys(jwks_url: &str) -> Result<Vec<Value>, KmError> {
    let trimmed = jwks_url.trim();
    if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file://"))
    {
        return Err(KmError::capability(
            "JWKS URL scheme 'file://' is forbidden; use https:// or pass --offline with inline jwks in the manifest",
            None,
        ));
    }
    let base_url = validate_spiffe_jwks_http_url(trimmed)?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| KmError::capability(format!("failed building HTTP client: {e}"), None))?;

    let base_no_slash = base_url.as_str().trim_end_matches('/').to_string();
    let mut candidate_urls = vec![base_url.as_str().to_string()];
    let well_known = format!("{base_no_slash}/.well-known/jwks.json");
    if !candidate_urls.contains(&well_known) {
        candidate_urls.push(well_known);
    }
    let keys_ep = format!("{base_no_slash}/keys");
    if !candidate_urls.contains(&keys_ep) {
        candidate_urls.push(keys_ep);
    }

    let mut last_err = String::new();
    for cand in candidate_urls {
        match client.get(&cand).send().await {
            Ok(mut resp) if resp.status().is_success() => {
                const MAX_JWKS_BYTES: usize = 1024 * 1024;
                let mut body = Vec::new();
                let mut too_large = false;
                while let Ok(Some(chunk)) = resp.chunk().await {
                    if body.len().saturating_add(chunk.len()) > MAX_JWKS_BYTES {
                        too_large = true;
                        break;
                    }
                    body.extend_from_slice(&chunk);
                }
                if too_large {
                    last_err = format!("response from '{cand}' exceeded {MAX_JWKS_BYTES} byte limit");
                } else if let Ok(text) = std::str::from_utf8(&body) {
                    if km_schema::check_json_nesting_depth(text, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                        .is_err()
                    {
                        last_err = format!("response from '{cand}' exceeded JSON nesting depth limit");
                    } else if let Ok(val) = serde_json::from_str::<Value>(text) {
                        if let Some(keys) = parse_jwks_value_keys(&val) {
                            return Ok(keys);
                        }
                        last_err = format!("response from '{cand}' lacked a 'keys' array");
                    } else {
                        last_err = format!("response from '{cand}' was not valid JSON");
                    }
                } else {
                    last_err = format!("response from '{cand}' was not valid UTF-8");
                }
            }
            Ok(resp) => {
                last_err = format!("HTTP {} from '{cand}'", resp.status());
            }
            Err(e) => {
                last_err = redact_str(&e.to_string());
            }
        }
    }

    Err(KmError::capability(
        format!("failed fetching JWKS from '{}': {last_err}", redact_str(trimmed)),
        None,
    ))
}

fn verify_jwk_signature(jwk: &Value, alg: &str, signing_input: &[u8], sig_bytes: &[u8]) -> bool {
    if let Some(jwk_use) = jwk.get("use").and_then(Value::as_str) {
        if !jwk_use.eq_ignore_ascii_case("sig") {
            return false;
        }
    }
    if let Some(jwk_alg) = jwk.get("alg").and_then(Value::as_str) {
        if !jwk_alg.eq_ignore_ascii_case(alg) {
            return false;
        }
    }
    let kty = jwk.get("kty").and_then(Value::as_str).unwrap_or("");

    match alg {
        "RS256" => {
            if !kty.is_empty() && !kty.eq_ignore_ascii_case("RSA") {
                return false;
            }
            let (Some(n_str), Some(e_str)) = (
                jwk.get("n").and_then(Value::as_str),
                jwk.get("e").and_then(Value::as_str),
            ) else {
                return false;
            };
            let (Ok(n_raw), Ok(e_raw)) = (decode_b64url_strict(n_str), decode_b64url_strict(e_str))
            else {
                return false;
            };
            let mut n_slice = n_raw.as_slice();
            while n_slice.first() == Some(&0) && n_slice.len() > 1 {
                n_slice = &n_slice[1..];
            }
            let mut e_slice = e_raw.as_slice();
            while e_slice.first() == Some(&0) && e_slice.len() > 1 {
                e_slice = &e_slice[1..];
            }
            let pub_key = ring::signature::RsaPublicKeyComponents {
                n: n_slice,
                e: e_slice,
            };
            pub_key
                .verify(
                    &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                    signing_input,
                    sig_bytes,
                )
                .is_ok()
        }
        "ES256" => {
            if !kty.is_empty() && !kty.eq_ignore_ascii_case("EC") {
                return false;
            }
            if let Some(crv) = jwk.get("crv").and_then(Value::as_str) {
                if !crv.eq_ignore_ascii_case("P-256") {
                    return false;
                }
            }
            let (Some(x_str), Some(y_str)) = (
                jwk.get("x").and_then(Value::as_str),
                jwk.get("y").and_then(Value::as_str),
            ) else {
                return false;
            };
            let (Ok(x_bytes), Ok(y_bytes)) =
                (decode_b64url_strict(x_str), decode_b64url_strict(y_str))
            else {
                return false;
            };
            if x_bytes.len() != 32 || y_bytes.len() != 32 {
                return false;
            }
            let mut uncompressed = [0u8; 65];
            uncompressed[0] = 0x04;
            uncompressed[1..33].copy_from_slice(&x_bytes);
            uncompressed[33..65].copy_from_slice(&y_bytes);
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                &uncompressed,
            )
            .verify(signing_input, sig_bytes)
            .is_ok()
        }
        "EdDSA" => {
            if !kty.is_empty() && !kty.eq_ignore_ascii_case("OKP") {
                return false;
            }
            let crv = jwk.get("crv").and_then(Value::as_str).unwrap_or("");
            if !crv.eq_ignore_ascii_case("Ed25519") {
                return false;
            }
            let Some(x_str) = jwk.get("x").and_then(Value::as_str) else {
                return false;
            };
            let Ok(x_bytes) = decode_b64url_strict(x_str) else {
                return false;
            };
            if x_bytes.len() != 32 {
                return false;
            }
            ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, &x_bytes)
                .verify(signing_input, sig_bytes)
                .is_ok()
        }
        _ => false,
    }
}

pub async fn cmd_spiffe_verify(args: &SpiffeVerifyArgs) -> u8 {
    let Some(mpath) = args.manifest_option.as_ref().or(args.manifest_path.as_ref()) else {
        eprintln!("error: spiffe-verify requires MANIFEST_PATH or --manifest");
        return EXIT_CHANGES_OR_SCHEMA;
    };
    let doc = match load_raw_value(mpath) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let raw_jwt = if let Some(ref tok) = args.jwt_token {
        tok.trim().to_string()
    } else if let Some(ref jf) = args.jwt_file {
        match km_schema::read_file_nofollow_bounded(jf, 64 * 1024, "jwt file") {
            Ok(s) => s.trim().to_string(),
            Err(e) => {
                eprintln!("error: failed reading jwt file: {e}");
                return EXIT_GENERIC;
            }
        }
    } else {
        eprintln!("error: spiffe-verify requires --jwt or --jwt-file");
        return EXIT_CHANGES_OR_SCHEMA;
    };

    let parts: Vec<&str> = raw_jwt.split('.').collect();
    if parts.len() != 3 {
        eprintln!("error: invalid JWT-SVID structure (expected 3 dot-separated segments)");
        return EXIT_GENERIC;
    }
    let header_bytes = match decode_b64url_strict(parts[0]) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("error: invalid base64url encoding in JWT-SVID header");
            return EXIT_GENERIC;
        }
    };
    let payload_bytes = match decode_b64url_strict(parts[1]) {
        Ok(b) => b,
        Err(_) => {
            eprintln!("error: invalid base64url encoding in JWT-SVID claims");
            return EXIT_GENERIC;
        }
    };
    let header: Value = match std::str::from_utf8(&header_bytes)
        .ok()
        .filter(|s| {
            km_schema::check_json_nesting_depth(s, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_ok()
        })
        .and_then(|_| serde_json::from_slice::<Value>(&header_bytes).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            eprintln!("error: JWT-SVID header is not a valid JSON object");
            return EXIT_GENERIC;
        }
    };
    let claims: Value = match std::str::from_utf8(&payload_bytes)
        .ok()
        .filter(|s| {
            km_schema::check_json_nesting_depth(s, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_ok()
        })
        .and_then(|_| serde_json::from_slice::<Value>(&payload_bytes).ok())
    {
        Some(v) if v.is_object() => v,
        _ => {
            eprintln!("error: JWT-SVID payload is not a valid JSON object");
            return EXIT_GENERIC;
        }
    };

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if alg.is_empty() || alg.eq_ignore_ascii_case("none") {
        eprintln!("error: JWT-SVID header 'alg' must not be empty or 'none'");
        return EXIT_CAPABILITY;
    }
    if !matches!(alg, "RS256" | "ES256" | "EdDSA") {
        eprintln!(
            "error: unsupported JWT-SVID signing algorithm '{}' (supported: RS256, ES256, EdDSA)",
            redact_str(alg)
        );
        return EXIT_CAPABILITY;
    }
    let sig_bytes = match decode_b64url_strict(parts[2]) {
        Ok(b) if !b.is_empty() => b,
        _ => {
            eprintln!("error: invalid or empty base64url signature in JWT-SVID");
            return EXIT_GENERIC;
        }
    };

    let jwks_keys = if args.offline {
        match extract_inline_jwks_keys(&doc) {
            Some(keys) => keys,
            None => {
                eprintln!(
                    "error: spiffe-verify --offline requires inline 'jwks' or 'public_keys' in manifest (failing closed)"
                );
                if args.emit_json {
                    let fail_rep = json!({
                        "verified": false,
                        "signature_verified": false,
                        "alg": alg,
                        "offline": true,
                        "error": "offline mode requires inline jwks or public_keys in manifest",
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&fail_rep).unwrap_or_default()
                    );
                }
                return EXIT_CONFLICT;
            }
        }
    } else if let Some(inline_keys) = extract_inline_jwks_keys(&doc) {
        inline_keys
    } else {
        match fetch_spiffe_jwks_keys(&args.jwks_url).await {
            Ok(keys) => keys,
            Err(e) => return emit_err(&e),
        }
    };

    let header_kid = header
        .get("kid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let sig_ok = jwks_keys
        .iter()
        .filter(|jwk| match header_kid {
            Some(kid) => jwk.get("kid").and_then(Value::as_str) == Some(kid),
            None => true,
        })
        .any(|jwk| verify_jwk_signature(jwk, alg, signing_input.as_bytes(), &sig_bytes));

    let sub = claims.get("sub").and_then(Value::as_str).unwrap_or("");
    let trust_domain = doc
        .get("trust_domain")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let td_valid = !trust_domain.is_empty()
        && !trust_domain.contains(['/', '\\', '@', '?', '#', ' '])
        && !trust_domain.contains("..")
        && !trust_domain.chars().any(char::is_control);
    let expected_prefix = if td_valid {
        format!("spiffe://{trust_domain}/")
    } else {
        String::new()
    };

    let mut exact_ids: Vec<&str> = Vec::new();
    let mut prefix_ids: Vec<&str> = Vec::new();
    if let Some(arr) = doc.get("workloads").and_then(Value::as_array) {
        for w in arr {
            if let Some(id) = w.get("spiffe_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                exact_ids.push(id);
            }
        }
    }
    if let Some(arr) = doc.get("rules").and_then(Value::as_array) {
        for r in arr {
            if let Some(id) = r.get("spiffe_id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
                let match_mode = r
                    .get("match")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "exact".to_string());
                if match_mode == "prefix" {
                    prefix_ids.push(id);
                } else {
                    exact_ids.push(id);
                }
            }
        }
    }
    let has_declared_workloads = !exact_ids.is_empty() || !prefix_ids.is_empty();
    let workload_match_ok = has_declared_workloads
        && (exact_ids.contains(&sub)
            || prefix_ids.iter().any(|&pref| sub.starts_with(pref)));
    let sub_ok = td_valid && !sub.is_empty() && sub.starts_with(&expected_prefix) && workload_match_ok;

    let now_ts = chrono::Utc::now().timestamp();
    let exp_ok = claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|exp| exp > now_ts);
    let nbf_ok = match claims.get("nbf") {
        None => true,
        Some(v) => v.as_i64().is_some_and(|nbf| nbf <= now_ts),
    };

    let expected_audiences: Vec<&str> = if let Some(s) = doc
        .get("audience")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        vec![s]
    } else if let Some(arr) = doc
        .get("audience")
        .or_else(|| doc.get("audiences"))
        .and_then(Value::as_array)
    {
        arr.iter()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    } else {
        Vec::new()
    };

    let aud_ok = if expected_audiences.is_empty() {
        false
    } else {
        let token_auds: Vec<&str> = match claims.get("aud") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(arr)) => arr.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        token_auds
            .iter()
            .any(|ta| expected_audiences.iter().any(|ea| ta == ea))
    };

    let verified = sig_ok && sub_ok && exp_ok && nbf_ok && aud_ok;

    let report = json!({
        "verified": verified,
        "signature_verified": sig_ok,
        "alg": alg,
        "subject": redact_str(sub),
        "trust_domain": trust_domain,
        "offline": args.offline,
    });
    if args.emit_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "spiffe-verify: {} (sub={})",
            if verified { "VERIFIED" } else { "REJECTED" },
            redact_str(sub)
        );
    }
    if verified { EXIT_OK } else { EXIT_CAPABILITY }
}

fn run_bundle_keygen(output: Option<&Path>, as_json: bool, dry_run: bool) -> u8 {
    let (sk_b64, pk_b64, minisign_pub) = match generate_bundle_signing_keypair() {
        Ok(k) => k,
        Err(e) => return emit_err(&e),
    };
    let sk_path = output
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("bundle-signing.key"));
    let pk_path = PathBuf::from(format!("{}.pub", sk_path.display()));
    let ms_path = PathBuf::from(format!("{}.minisign.pub", sk_path.display()));

    if !dry_run {
        if let Err(e) = write_secret_text_output(Some(&sk_path), &format!("{sk_b64}\n"), false) {
            return emit_err(&e);
        }
        if let Err(e) = write_text_output(Some(&pk_path), &format!("{pk_b64}\n"), false) {
            return emit_err(&e);
        }
        if let Err(e) = write_text_output(Some(&ms_path), &format!("{minisign_pub}\n"), false) {
            return emit_err(&e);
        }
    }

    let payload = json!({
        "ok": true,
        "dry_run": dry_run,
        "private_key_path": redact_str(&sk_path.to_string_lossy()),
        "public_key_path": redact_str(&pk_path.to_string_lossy()),
        "minisign_public_key_path": redact_str(&ms_path.to_string_lossy()),
        "public_key_b64": pk_b64,
        "minisign_public_key": minisign_pub,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
    } else {
        println!(
            "bundle keygen: wrote 0600 key '{}' and pubkeys ('{}', '{}')",
            sk_path.display(),
            pk_path.display(),
            ms_path.display()
        );
    }
    EXIT_OK
}

pub fn cmd_bundle(args: &BundleArgs) -> u8 {
    if let Some(BundleSubcommand::Keygen { ref output, as_json }) = args.subcommand {
        return run_bundle_keygen(output.as_deref(), as_json || args.as_json, args.dry_run);
    }
    if let Some(ref key_out) = args.keygen {
        return run_bundle_keygen(Some(key_out), args.as_json, args.dry_run);
    }
    let Some(ref manifest_path) = args.manifest_path else {
        eprintln!("error: missing MANIFEST_PATH (or pass `bundle keygen -o <key-path>`)");
        return EXIT_CHANGES_OR_SCHEMA;
    };
    let bytes = match km_schema::read_bytes_nofollow_bounded(
        manifest_path,
        16 * 1024 * 1024,
        "bundle manifest",
    ) {
        Ok(b) => b,
        Err(e) => return emit_err(&e),
    };
    let text = match std::str::from_utf8(&bytes) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: manifest '{}' is not valid UTF-8: {e}", manifest_path.display());
            return EXIT_GENERIC;
        }
    };
    let is_json = manifest_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    let doc = match parse_raw_manifest_text(text, is_json) {
        Ok(d) => d,
        Err(e) => return emit_err(&e),
    };
    let plaintext = find_plaintext_credentials(&doc);
    if !plaintext.is_empty() {
        return emit_err(&KmError::capability(
            format!(
                "refusing to bundle manifest containing {} plaintext credential field(s)",
                plaintext.len()
            ),
            Some(
                "replace inline secrets with `*_ksm_ref` references before creating a bundle"
                    .to_string(),
            ),
        ));
    }
    let rel_name = manifest_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("manifest.yaml")
        .to_string();
    let bundle_name = manifest_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("compliance-bundle");
    let mut sk_opt = std::env::var(&args.signing_key_env)
        .ok()
        .filter(|s| !s.trim().is_empty());

    let bundle_val = match create_manifest_bundle(
        bundle_name,
        &[(rel_name, bytes)],
        sk_opt.as_deref(),
    ) {
        Ok(v) => v,
        Err(e) => {
            if let Some(ref mut sk) = sk_opt {
                let zeros = "\0".repeat(sk.len());
                sk.replace_range(.., &zeros);
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
            return emit_err(&e);
        }
    };
    if let Some(ref mut sk) = sk_opt {
        let zeros = "\0".repeat(sk.len());
        sk.replace_range(.., &zeros);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }

    if let Some(ref out_dir) = args.output_dir {
        if !args.dry_run {
            if let Err(e) = km_core::boundaries::fs::create_dir_all_nofollow(out_dir) {
                eprintln!("error: failed creating '{}': {e}", out_dir.display());
                return EXIT_GENERIC;
            }
            let bpath = out_dir.join("bundle.json");
            let pretty = serde_json::to_string_pretty(&bundle_val).unwrap_or_default();
            let mut bf = match km_schema::open_file_nofollow_write_0600(&bpath, "bundle.json") {
                Ok(f) => f,
                Err(e) => return emit_err(&e),
            };
            if let Err(e) = std::io::Write::write_all(&mut bf, pretty.as_bytes()) {
                eprintln!("error: failed writing '{}': {e}", bpath.display());
                return EXIT_GENERIC;
            }
        }
    }
    if args.as_json || args.output_dir.is_none() {
        println!("{}", serde_json::to_string_pretty(&bundle_val).unwrap_or_default());
    }
    EXIT_OK
}

pub fn cmd_verify(args: &VerifyArgs) -> u8 {
    let pubkey_str = if let Some(ref pk_path) = args.signature_pubkey {
        match read_pubkey_file_safe(pk_path) {
            Ok(s) => Some(s),
            Err(e) => return emit_err(&e),
        }
    } else {
        None
    };

    let clean_run_dir = trim_trailing_slashes_cli(&args.run_dir);
    let res = match km_core::boundaries::fs::stat_nofollow(&clean_run_dir) {
        Ok(meta) if km_core::boundaries::fs::is_symlink_or_reparse(&meta) => Err(KmError::manifest(format!(
            "refusing symlinked manifest path: {}",
            args.run_dir.display()
        ))),
        Ok(meta) if meta.is_file() => load_raw_value(&clean_run_dir).and_then(|v| {
            verify_manifest_bundle(
                &v,
                pubkey_str.as_deref(),
                args.require_output_signature || args.strict,
            )
        }),
        Ok(_) => verify_bundle_directory(
            &clean_run_dir,
            pubkey_str.as_deref(),
            args.strict,
            args.require_output_signature,
        ),
        Err(_) => Err(KmError::manifest(format!(
            "bundle directory does not exist: {}",
            args.run_dir.display()
        ))),
    };

    match res {
        Ok(val) => {
            if args.as_json {
                println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            } else {
                println!(
                    "verify: VALID (verified_files={}, signature_verified={})",
                    val["verified_files"].as_u64().unwrap_or(0),
                    val["signature_verified"].as_bool().unwrap_or(false)
                );
            }
            EXIT_OK
        }
        Err(e) => emit_err(&e),
    }
}


async fn evaluate_manifest_for_ci(
    manifest_path: Option<&Path>,
    include_paths: &[PathBuf],
    allow_delete: bool,
    state_from: Option<&Path>,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> Result<(String, Plan, Vec<String>), KmError> {
    let mut all_paths = Vec::new();
    if let Some(mp) = manifest_path {
        all_paths.push(mp.to_path_buf());
    }
    all_paths.extend_from_slice(include_paths);
    if all_paths.is_empty() {
        return Err(KmError::schema(
            "missing MANIFEST_PATH or at least one --include",
        ));
    }

    let base_path = &all_paths[0];
    let stem_name = base_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("manifest")
        .to_string();

    let mut merged = load_raw_value(base_path)?;
    for extra in &all_paths[1..] {
        let overlay = load_raw_value(extra)?;
        merged = dict_merge(&merged, &overlay);
    }

    let (cleaned, lock_intents) = extract_lock_intents(&merged)?;
    let doc = canonicalize_document(&cleaned)?;
    let family = validate_manifest_document(&doc)?;
    let manifest_name = crate::effective_doc_manifest_name(&doc, &family, &stem_name);

    let prov_norm = provider.trim().to_ascii_lowercase();
    let is_live = matches!(prov_norm.as_str(), "commander" | "kpr");
    if is_live {
        check_live_family_supported(&family)?;
        if state_from.is_some() {
            return Err(KmError::capability(
                "--state-from is only supported with --provider mock",
                None,
            ));
        }
    } else if prov_norm != "mock" {
        return Err(KmError::schema(format!(
            "Invalid value for '--provider': '{provider}' is not supported."
        )));
    }

    let mut plan = match (family.as_str(), is_live) {
        (VAULT_FAMILY, false) => {
            let mut mock = MockProvider::new(Some(&manifest_name));
            if let Some(seed) = state_from {
                let (_, seed_doc, _) = load_validated_doc(seed)?;
                let seed_vm = VaultManifestV1::from_document(&seed_doc)?;
                let seed_order = vault_record_apply_order(&seed_vm)?;
                let seed_name = seed.file_stem().and_then(|s| s.to_str()).unwrap_or("seed");
                let seed_changes =
                    compute_vault_diff(&seed_vm, &mock.discover(), seed_name, true, false)?;
                let mut seed_plan = Plan::new(seed_name, seed_changes, seed_order);
                seed_plan.allow_delete = true;
                let _ = mock.apply_vault_plan(&seed_plan, false, None)?;
                mock.restamp_managed_manifest_name(&manifest_name);
            }
            let vm = VaultManifestV1::from_document(&doc)?;
            let order = vault_record_apply_order(&vm)?;
            let changes = compute_vault_diff(
                &vm,
                &mock.discover(),
                &manifest_name,
                allow_delete,
                false,
            )?;
            Plan::new(manifest_name.clone(), changes, order)
        }
        (KSM_FAMILY, false) => {
            let km = KsmManifestV1::from_document(&doc)?;
            let order = ksm_apply_order(&km)?;
            let changes = compute_ksm_diff(&km, &json!({}), &manifest_name, allow_delete);
            Plan::new(manifest_name.clone(), changes, order)
        }
        (_, false) => {
            let mut mock = MockProvider::new(Some(&manifest_name));
            if let Some(seed) = state_from {
                let (seed_family, seed_doc, _) = load_validated_doc(seed)?;
                let seed_name = seed.file_stem().and_then(|s| s.to_str()).unwrap_or("seed");
                let seed_live = mock.snapshot_for_any_family(&seed_family, &seed_doc, seed_name);
                let mut seed_plan = compute_any_family_plan(
                    &seed_family,
                    &seed_doc,
                    &seed_live,
                    seed_name,
                    true,
                    false,
                )?;
                seed_plan.allow_delete = true;
                let _ = mock.apply_any_family(&seed_family, &seed_doc, &seed_plan, false, None)?;
                if seed_family == VAULT_FAMILY {
                    mock.restamp_managed_manifest_name(&manifest_name);
                }
            }
            let live_state = mock.snapshot_for_any_family(&family, &doc, &manifest_name);
            compute_any_family_plan(&family, &doc, &live_state, &manifest_name, allow_delete, false)?
        }
        (VAULT_FAMILY, true) => {
            let vm = VaultManifestV1::from_document(&doc)?;
            let order = vault_record_apply_order(&vm)?;
            let kpr = KprProvider::connect(kpr_cfg).await?;
            let live = kpr.discover_vault_records().await?;
            let trash_obs = kpr.observe_vault_trash().await;
            if let km_core::TrashObservation::Unavailable(ref reason) = trash_obs {
                eprintln!("warning: could not inspect Keeper Trash for conflicts: {reason}");
            }
            let mut changes = compute_vault_diff(&vm, &live, &manifest_name, allow_delete, false)?;
            km_core::apply_vault_trash_conflicts(&vm, &trash_obs, &mut changes);
            Plan::new(manifest_name.clone(), changes, order)
        }
        (KSM_FAMILY, true) => {
            let km = KsmManifestV1::from_document(&doc)?;
            let order = ksm_apply_order(&km)?;
            let base_kpr = KprProvider::connect(kpr_cfg).await?;
            let eff_kpr = if let Some(ref tmc) = km.target_mc {
                base_kpr.with_target_mc(tmc).await?
            } else {
                base_kpr
            };
            let live_map = eff_kpr.discover_ksm_state(&km, &manifest_name).await?;
            let live_val = serde_json::to_value(live_map).unwrap_or_default();
            let changes = compute_ksm_diff(&km, &live_val, &manifest_name, allow_delete);
            Plan::new(manifest_name.clone(), changes, order)
        }
        (other, true) => {
            let workdir = base_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let live_state = match KprProvider::connect(kpr_cfg).await {
                Ok(kpr) => kpr.discover_any_family(other, &doc, &manifest_name, workdir).await?,
                Err(conn_err)
                    if matches!(
                        other,
                        "keeper-k8s-eso.v1"
                            | "keeper-terraform.v1"
                            | "ai-token.v1"
                            | "keeper-ai-policy.v1"
                    ) =>
                {
                    km_provider::kpr_proto_workflows::discover_slice4_live(
                        None,
                        kpr_cfg.folder_uid.as_deref(),
                        other,
                        &doc,
                        &manifest_name,
                        workdir,
                    )
                    .await?
                    .ok_or(conn_err)?
                }
                Err(conn_err) => return Err(conn_err),
            };
            compute_any_family_plan(other, &doc, &live_state, &manifest_name, allow_delete, true)?
        }
    };
    plan.allow_delete = allow_delete;

    let warnings = if lock_intents.is_empty() {
        Vec::new()
    } else {
        check_plan_against_locks(&plan, &lock_intents, base_path, true)?
    };
    Ok((family, plan, warnings))
}

pub async fn cmd_ci_check(
    args: &CiCheckArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let (family, plan, warnings) = match evaluate_manifest_for_ci(
        args.manifest_path.as_deref(),
        &args.include_paths,
        args.allow_delete,
        args.state_from.as_deref(),
        provider,
        kpr_cfg,
    )
    .await
    {
        Ok(res) => res,
        Err(e) => return emit_err(&e),
    };

    let mut code = plan.exit_code() as u8;
    if args.strict && (!warnings.is_empty() || !plan.skips().is_empty()) && code == EXIT_OK {
        code = EXIT_CHANGES_OR_SCHEMA;
    }

    if args.as_json {
        let mut val = redact_value(&plan.to_json_value(false));
        if let Some(obj) = val.as_object_mut() {
            obj.insert("schema_family".to_string(), json!(family));
            obj.insert("exit_code".to_string(), json!(code));
            obj.insert("lock_warnings".to_string(), json!(warnings));
        }
        println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
    } else if args.message || code != EXIT_OK {
        println!(
            "ci-check ({family}): +{} ~{} -{} !{} (exit {code})",
            plan.creates().len(),
            plan.updates().len(),
            plan.deletes().len(),
            plan.conflicts().len()
        );
    } else {
        println!("✓ ci-check ({family}): clean");
    }
    code
}

// ============================================================================
// Scan, Precommit, Seal, Env & Run
// ============================================================================

pub async fn cmd_scan(args: &ScanArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    if let Some(ScanSubcommand::NhiDrift {
        manifests,
        live,
        output_format,
    }) = &args.subcommand
    {
        let docs: Vec<Value> = collect_manifests_in_dir(manifests)
            .into_iter()
            .map(|(_, v)| v)
            .collect();
        let live_records = if *live {
            match fetch_provider_records(provider, kpr_cfg).await {
                Ok(r) => r,
                Err(e) => return emit_err(&e),
            }
        } else {
            Vec::new()
        };
        let mut declared_ids = BTreeSet::new();
        for d in &docs {
            for key in ["records", "identities", "agents", "apps"] {
                if let Some(arr) = d.get(key).and_then(Value::as_array) {
                    for item in arr {
                        if let Some(id) = item
                            .get("uid_ref")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                        {
                            declared_ids.insert(id.to_string());
                        }
                    }
                }
            }
        }
        let rep = nhi_audit(&live_records, &json!({}), &docs);
        let findings_len = rep["findings"].as_array().map_or(0, Vec::len);
        if args.as_json || output_format.eq_ignore_ascii_case("json") {
            let mut out = redact_value(&rep);
            if let Some(obj) = out.as_object_mut() {
                obj.insert("declared_id_count".to_string(), json!(declared_ids.len()));
            }
            println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
        } else {
            println!(
                "scan nhi-drift: declared={} findings={}",
                declared_ids.len(),
                findings_len
            );
        }
        return if findings_len > 0 { EXIT_CHANGES_OR_SCHEMA } else { EXIT_OK };
    }

    let target = args.path.as_deref().unwrap_or_else(|| Path::new("."));
    match scan_for_plaintext_secrets(target) {
        Ok(rep) => {
            let count = rep["finding_count"].as_u64().unwrap_or(0);
            if args.as_json {
                println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
            } else {
                println!(
                    "scan ({}): {} plaintext secret finding(s)",
                    redact_str(&target.to_string_lossy()),
                    count
                );
            }
            if count > 0 { EXIT_CHANGES_OR_SCHEMA } else { EXIT_OK }
        }
        Err(e) => emit_err(&e),
    }
}

const KEEPER_MANIFEST_HOOK_MARKER: &str = "# keeper-manifest-precommit-hook";
const MAX_HOOK_BYTES: usize = 1024 * 1024;

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp.as_os_str());
                }
            }
            Component::Normal(n) => out.push(n),
        }
    }
    out
}

fn canonicalize_preserving_tail(path: &Path) -> Result<PathBuf, KmError> {
    let norm = lexical_normalize_path(path);
    let mut missing = Vec::new();
    let mut probe = norm.as_path();
    loop {
        match km_core::boundaries::fs::stat_nofollow(probe) {
            Ok(_) => {
                let mut base = km_core::boundaries::fs::canonicalize_path(probe).map_err(|e| {
                    KmError::manifest(format!(
                        "failed resolving path '{}': {e}",
                        probe.display()
                    ))
                })?;
                for seg in missing.into_iter().rev() {
                    base.push(seg);
                }
                return Ok(base);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = probe.file_name() {
                    missing.push(name.to_os_string());
                } else {
                    return Ok(norm);
                }
                match probe.parent() {
                    Some(p) if !p.as_os_str().is_empty() => probe = p,
                    _ => return Ok(norm),
                }
            }
            Err(e) => {
                return Err(KmError::manifest(format!(
                    "failed inspecting path '{}': {e}",
                    probe.display()
                )));
            }
        }
    }
}

fn reject_symlink_ancestors_from(path: &Path, anchor: &Path, label: &str) -> Result<(), KmError> {
    let clean_path = trim_trailing_slashes_cli(path);
    let clean_anchor = trim_trailing_slashes_cli(anchor);
    let norm_path = lexical_normalize_path(&clean_path);
    let norm_anchor = lexical_normalize_path(&clean_anchor);
    let rel = match norm_path.strip_prefix(&norm_anchor) {
        Ok(r) => r,
        Err(_) => {
            return Err(KmError::manifest(format!(
                "{label} '{}' escapes anchor '{}'",
                path.display(),
                anchor.display()
            )));
        }
    };
    let mut cur = norm_anchor.clone();
    if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(&cur) {
        if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
            return Err(KmError::manifest(format!(
                "refusing symlinked {label} anchor: {}",
                cur.display()
            )));
        }
    }
    for comp in rel.components() {
        cur.push(comp);
        match km_core::boundaries::fs::stat_nofollow(&cur) {
            Ok(meta) => {
                if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                    return Err(KmError::manifest(format!(
                        "refusing symlink in {label} path: {}",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            Err(e) => {
                return Err(KmError::manifest(format!(
                    "failed inspecting {label} path '{}': {e}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

fn find_repo_anchor_for_hooks(abs_path: &Path, cwd: &Path) -> Option<PathBuf> {
    let norm_path = lexical_normalize_path(abs_path);
    let norm_cwd = lexical_normalize_path(cwd);
    if norm_path.starts_with(&norm_cwd) {
        return Some(norm_cwd);
    }
    for parent in norm_path.ancestors().skip(1) {
        let dot_git = parent.join(".git");
        if km_core::boundaries::fs::stat_nofollow(&dot_git).is_ok() {
            return Some(parent.to_path_buf());
        }
    }
    None
}

fn find_verified_git_dir_for_hooks(cwd: &Path) -> Result<(PathBuf, PathBuf), KmError> {
    for candidate_root in cwd.ancestors() {
        let dot_git = candidate_root.join(".git");
        let meta = match km_core::boundaries::fs::stat_nofollow(&dot_git) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err(KmError::manifest(format!(
                    "failed inspecting '{}': {e}",
                    dot_git.display()
                )));
            }
        };
        if let Ok(root_meta) = km_core::boundaries::fs::stat_nofollow(candidate_root) {
            if km_core::boundaries::fs::is_symlink_or_reparse(&root_meta) {
                return Err(KmError::manifest(format!(
                    "repository root is a symlink: {}",
                    candidate_root.display()
                )));
            }
        }
        if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
            return Err(KmError::manifest(format!(
                ".git path is a symlink: {}",
                dot_git.display()
            )));
        }
        if !meta.is_dir() {
            return Err(KmError::manifest(format!(
                ".git path is not a directory ({}); pass --hooks-dir explicitly",
                dot_git.display()
            )));
        }
        let canon_git = km_core::boundaries::fs::canonicalize_path(&dot_git).map_err(|e| {
            KmError::manifest(format!("failed resolving '{}': {e}", dot_git.display()))
        })?;
        return Ok((candidate_root.to_path_buf(), canon_git));
    }
    Err(KmError::manifest(
        "not inside a git repository with a local .git directory",
    ))
}

fn resolve_hooks_dir_safe(
    hooks_dir: Option<&Path>,
    cwd: &Path,
) -> Result<(PathBuf, Option<PathBuf>), KmError> {
    if let Some(raw_in) = hooks_dir {
        let raw_abs = if raw_in.is_absolute() {
            raw_in.to_path_buf()
        } else {
            cwd.join(raw_in)
        };
        let clean_raw = trim_trailing_slashes_cli(&raw_abs);
        if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(&clean_raw) {
            if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                return Err(KmError::manifest(format!(
                    "refusing symlinked hooks directory: {}",
                    raw_in.display()
                )));
            }
        }
        if let Some(parent) = clean_raw.parent() {
            if !parent.as_os_str().is_empty() {
                if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(parent) {
                    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                        return Err(KmError::manifest(format!(
                            "refusing hooks directory with symlinked parent: {}",
                            parent.display()
                        )));
                    }
                }
            }
        }
        if let Some(anchor) = find_repo_anchor_for_hooks(&clean_raw, cwd) {
            reject_symlink_ancestors_from(&clean_raw, &anchor, "--hooks-dir")?;
        } else {
            // Outside any git repo: still check nearest existing ancestor for symlinks.
            let mut probe = clean_raw.as_path();
            while let Some(parent) = probe.parent() {
                if parent.as_os_str().is_empty() {
                    break;
                }
                match km_core::boundaries::fs::stat_nofollow(probe) {
                    Ok(meta) => {
                        if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                            return Err(KmError::manifest(format!(
                                "refusing symlinked hooks directory ancestor: {}",
                                probe.display()
                            )));
                        }
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        probe = parent;
                    }
                    Err(e) => {
                        return Err(KmError::manifest(format!(
                            "failed inspecting '{}': {e}",
                            probe.display()
                        )));
                    }
                }
            }
        }
        let resolved = canonicalize_preserving_tail(&clean_raw)?;
        return Ok((resolved, None));
    }

    let (repo_root, canon_git_dir) = find_verified_git_dir_for_hooks(cwd)?;
    let inv = crate::drift_watch::build_safe_git_invocation(
        cwd,
        &["rev-parse", "--git-path", "hooks"],
        false,
    )
    .ok_or_else(|| {
        KmError::manifest("could not invoke git safely to resolve hooks directory")
    })?;
    let output = inv.run().map_err(|e| {
        KmError::manifest(format!("could not resolve .git/hooks dir safely: {e}"))
    })?;
    if output.status != Some(0) {
        return Err(KmError::manifest(
            "could not resolve .git/hooks dir - are you inside a git repository?",
        ));
    }
    let raw_text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw_text.is_empty() || raw_text.contains(['\0', '\n', '\r']) {
        return Err(KmError::manifest("refusing invalid git hooks path"));
    }
    let raw_candidate = Path::new(&raw_text);
    let raw_abs = if raw_candidate.is_absolute() {
        raw_candidate.to_path_buf()
    } else {
        cwd.join(raw_candidate)
    };
    let clean_raw = trim_trailing_slashes_cli(&raw_abs);
    if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(&clean_raw) {
        if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
            return Err(KmError::manifest(format!(
                "refusing symlinked hooks directory: {}",
                clean_raw.display()
            )));
        }
    }
    if let Some(parent) = clean_raw.parent() {
        if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(parent) {
            if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                return Err(KmError::manifest(format!(
                    "refusing hooks directory with symlinked parent: {}",
                    parent.display()
                )));
            }
        }
    }
    let resolved = canonicalize_preserving_tail(&clean_raw)?;
    if !resolved.starts_with(&canon_git_dir) || resolved == canon_git_dir {
        return Err(KmError::manifest(format!(
            "refusing git hooks directory outside {}: {} (pass --hooks-dir explicitly to override)",
            canon_git_dir.display(),
            clean_raw.display()
        )));
    }
    reject_symlink_ancestors_from(&clean_raw, &repo_root, "git hooks dir")?;
    reject_symlink_ancestors_from(&resolved, &canon_git_dir, "git hooks dir")?;
    Ok((resolved, Some(canon_git_dir)))
}

fn is_keeper_manifest_hook(hook_path: &Path) -> bool {
    match km_schema::read_file_nofollow_bounded(hook_path, MAX_HOOK_BYTES, "pre-commit hook") {
        Ok(content) => content.contains(KEEPER_MANIFEST_HOOK_MARKER),
        Err(_) => false,
    }
}

fn cmd_precommit_install_in(hooks_dir: Option<&Path>, remove: bool, cwd: &Path) -> u8 {
    let (dir, required_git_dir) = match resolve_hooks_dir_safe(hooks_dir, cwd) {
        Ok(pair) => pair,
        Err(e) => return emit_err(&e),
    };
    let hook_path = dir.join("pre-commit");

    match km_core::boundaries::fs::stat_nofollow(&hook_path) {
        Ok(meta) => {
            if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                eprintln!(
                    "error: refusing symlinked pre-commit hook path '{}'",
                    hook_path.display()
                );
                return EXIT_GENERIC;
            }
            if !meta.is_file() {
                eprintln!(
                    "error: refusing non-regular pre-commit hook path '{}'",
                    hook_path.display()
                );
                return EXIT_GENERIC;
            }
            if remove {
                if !is_keeper_manifest_hook(&hook_path) {
                    eprintln!(
                        "error: pre-commit hook at '{}' was not installed by Keeper Manifest - refusing to remove",
                        hook_path.display()
                    );
                    return EXIT_GENERIC;
                }
                if let Err(e) = km_core::boundaries::fs::remove_file_nofollow(&hook_path) {
                    eprintln!("error: failed removing '{}': {e}", hook_path.display());
                    return EXIT_GENERIC;
                }
                println!("pre-commit hook removed: {}", hook_path.display());
                return EXIT_OK;
            }
            if is_keeper_manifest_hook(&hook_path) {
                println!(
                    "Keeper Manifest pre-commit hook already installed: {}",
                    hook_path.display()
                );
                return EXIT_OK;
            }
            eprintln!(
                "error: a pre-commit hook already exists at '{}' and was not installed by Keeper Manifest; refusing to overwrite",
                hook_path.display()
            );
            return EXIT_GENERIC;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if remove {
                println!("No pre-commit hook found - nothing to remove.");
                return EXIT_OK;
            }
        }
        Err(e) => {
            eprintln!("error: failed inspecting '{}': {e}", hook_path.display());
            return EXIT_GENERIC;
        }
    }

    if let Err(e) = km_core::boundaries::fs::create_dir_all_nofollow(&dir) {
        eprintln!("error: failed creating '{}': {e}", dir.display());
        return EXIT_GENERIC;
    }
    match km_core::boundaries::fs::stat_nofollow(&dir) {
        Ok(meta) if km_core::boundaries::fs::is_symlink_or_reparse(&meta) || !meta.is_dir() => {
            eprintln!(
                "error: refusing unsafe hooks directory '{}'",
                dir.display()
            );
            return EXIT_GENERIC;
        }
        Err(e) => {
            eprintln!("error: failed inspecting '{}': {e}", dir.display());
            return EXIT_GENERIC;
        }
        Ok(_) => {}
    }
    if let Some(ref canon_git_dir) = required_git_dir {
        let recheck = match km_core::boundaries::fs::canonicalize_path(&dir) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: failed resolving '{}': {e}", dir.display());
                return EXIT_GENERIC;
            }
        };
        if !recheck.starts_with(canon_git_dir) || recheck == *canon_git_dir {
            eprintln!(
                "error: refusing git hooks directory outside '{}': {}",
                canon_git_dir.display(),
                dir.display()
            );
            return EXIT_GENERIC;
        }
    }

    let script = format!(
        "#!/bin/sh\n{KEEPER_MANIFEST_HOOK_MARKER}\n# Auto-generated by `keeper-manifest pre-commit install`. Do not edit this block.\nset -e\nexec keeper-manifest pre-commit scan --path .\n"
    );
    let mut f = match km_schema::open_file_nofollow_create_excl_0700(&hook_path, "pre-commit hook") {
        Ok(f) => f,
        Err(e) => return emit_err(&e),
    };
    if let Err(e) = std::io::Write::write_all(&mut f, script.as_bytes()) {
        eprintln!("error: failed writing '{}': {e}", hook_path.display());
        return EXIT_GENERIC;
    }
    println!("pre-commit hook installed: {}", hook_path.display());
    EXIT_OK
}

pub fn cmd_precommit(args: &PrecommitArgs) -> u8 {
    match &args.command {
        PrecommitSubcommand::Install { hooks_dir, remove } => {
            let cwd = match std::env::current_dir() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("error: failed reading current directory: {e}");
                    return EXIT_GENERIC;
                }
            };
            cmd_precommit_install_in(hooks_dir.as_deref(), *remove, &cwd)
        }
        PrecommitSubcommand::Scan { path, as_json, .. } => match scan_for_plaintext_secrets(path) {
            Ok(rep) => {
                let count = rep["finding_count"].as_u64().unwrap_or(0);
                if *as_json {
                    println!("{}", serde_json::to_string_pretty(&redact_value(&rep)).unwrap_or_default());
                } else if count > 0 {
                    eprintln!("pre-commit scan blocked: {count} plaintext secret finding(s)");
                } else {
                    println!("✓ pre-commit scan clean");
                }
                if count > 0 { EXIT_CHANGES_OR_SCHEMA } else { EXIT_OK }
            }
            Err(e) => emit_err(&e),
        },
        PrecommitSubcommand::EmitManifest {
            locations,
            out_path,
        } => {
            let records: Vec<Value> = locations
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|loc| {
                    let uid_seed = stable_uid(loc);
                    let short: String = uid_seed.chars().take(8).collect();
                    json!({
                        "uid_ref": format!("secret.{short}"),
                        "title": format!("Secret from {loc}"),
                        "type": "login",
                        "fields": [{ "type": "password", "generate": true }]
                    })
                })
                .collect();
            let doc = json!({
                "schema": VAULT_FAMILY,
                "records": records,
            });
            let yaml = serde_yaml::to_string(&doc).unwrap_or_default();
            match write_text_output(out_path.as_deref(), &yaml, false) {
                Ok(()) => EXIT_OK,
                Err(e) => emit_err(&e),
            }
        }
    }
}

/// Quote YAML 1.1 ambiguous scalars (`on`/`off`/`yes`/`no`/`y`/`n`) and unquoted
/// ISO-8601 timestamps (such as `sealed_at: 2026-11-23T01:48:59Z`) emitted by
/// `serde_yaml` so Python's PyYAML `yaml.safe_load` preserves them as strings
/// instead of coercing them to `bool` or `datetime.datetime`.
fn quote_yaml_1_1_ambiguous_scalars(yaml: &str) -> String {
    fn is_yaml_1_1_ambiguous_scalar(val: &str) -> bool {
        let lower = val.to_ascii_lowercase();
        if matches!(lower.as_str(), "on" | "off" | "yes" | "no" | "y" | "n") {
            return true;
        }
        let bytes = val.as_bytes();
        bytes.len() >= 10
            && bytes[0..4].iter().all(u8::is_ascii_digit)
            && bytes[4] == b'-'
            && bytes[5..7].iter().all(u8::is_ascii_digit)
            && bytes[7] == b'-'
            && bytes[8..10].iter().all(u8::is_ascii_digit)
            && (bytes.len() == 10 || matches!(bytes[10], b'T' | b't' | b' '))
    }

    let mut out = String::with_capacity(yaml.len() + 64);
    for line in yaml.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(stripped) => (stripped, "\n"),
            None => (line, ""),
        };
        let trimmed_start = body.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            out.push_str(line);
            continue;
        }
        let rewritten = if let Some(colon_idx) = body.find(": ") {
            let lhs = &body[..colon_idx + 2];
            let rhs = body[colon_idx + 2..].trim();
            if !rhs.is_empty()
                && !rhs.starts_with('"')
                && !rhs.starts_with('\'')
                && is_yaml_1_1_ambiguous_scalar(rhs)
            {
                Some(format!("{lhs}\"{rhs}\""))
            } else {
                None
            }
        } else if let Some(dash_rest) = trimmed_start.strip_prefix("- ") {
            let indent_len = body.len() - trimmed_start.len();
            let rhs = dash_rest.trim();
            if !rhs.is_empty()
                && !rhs.starts_with('"')
                && !rhs.starts_with('\'')
                && is_yaml_1_1_ambiguous_scalar(rhs)
            {
                Some(format!("{}- \"{rhs}\"", &body[..indent_len]))
            } else {
                None
            }
        } else {
            None
        };
        if let Some(new_body) = rewritten {
            out.push_str(&new_body);
            out.push_str(nl);
        } else {
            out.push_str(line);
        }
    }
    out
}

pub fn cmd_seal(args: &SealArgs) -> u8 {
    let mut doc = match load_raw_value(&args.manifest_path) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    if let Some(obj) = doc.as_object_mut() {
        obj.insert("sealed".to_string(), Value::Bool(true));
        obj.insert(
            "lock".to_string(),
            json!({
                "mode": "enforce",
                "unlock": args.unlock,
                "reason": redact_str(&args.reason),
                "sealed_at": utc_timestamp(),
            }),
        );
    }
    let dest = args.output.as_deref().unwrap_or(&args.manifest_path);
    if args.dry_run {
        let redacted_yaml = quote_yaml_1_1_ambiguous_scalars(
            &serde_yaml::to_string(&redact_value(&doc)).unwrap_or_default(),
        );
        print!("{redacted_yaml}");
        return EXIT_OK;
    }
    let raw_yaml = quote_yaml_1_1_ambiguous_scalars(
        &serde_yaml::to_string(&doc).unwrap_or_default(),
    );
    match write_secret_text_output(Some(dest), &raw_yaml, false) {
        Ok(()) => {
            println!("sealed manifest written -> {}", dest.display());
            EXIT_OK
        }
        Err(e) => emit_err(&e),
    }
}

fn collect_secret_lookup_triples(
    node: &Value,
    out: &mut BTreeSet<(String, String, Option<String>)>,
) {
    match node {
        Value::Array(arr) => {
            for item in arr {
                collect_secret_lookup_triples(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if matches!(
                    k.as_str(),
                    "password_ksm_ref"
                        | "value_ksm_ref"
                        | "otp_ksm_ref"
                        | "private_key_ksm_ref"
                        | "passphrase_ksm_ref"
                ) {
                    if let Some(notation) = v.as_str() {
                        if let Some(triple) = parse_keeper_or_ksm_uri(notation) {
                            out.insert(triple);
                        } else if let Ok(CredentialRef::Ksm {
                            uid,
                            field_type,
                            label,
                        }) = parse_credential_ref(notation)
                        {
                            out.insert(normalize_ksm_lookup_triple(
                                &uid,
                                &field_type,
                                label.as_deref(),
                            ));
                        }
                    }
                } else if let Some(s) = v.as_str() {
                    if let Some(triple) = parse_keeper_or_ksm_uri(s) {
                        out.insert(triple);
                    }
                } else {
                    collect_secret_lookup_triples(v, out);
                }
            }
        }
        Value::String(s) => {
            if let Some(triple) = parse_keeper_or_ksm_uri(s) {
                out.insert(triple);
            }
        }
        _ => {}
    }
}

fn extract_field_scalar_str(val: &Value) -> Option<String> {
    match val {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(arr) => arr.iter().find_map(extract_field_scalar_str),
        _ => None,
    }
}

fn has_explicit_empty_str(val: &Value) -> bool {
    match val {
        Value::String(s) => s.is_empty(),
        Value::Array(arr) => arr.iter().any(has_explicit_empty_str),
        _ => false,
    }
}

fn posix_single_quote(val: &str) -> String {
    format!("'{}'", val.replace('\'', "'\\''"))
}

fn require_audit_hmac_key(env_name: &str) -> Result<String, KmError> {
    match std::env::var(env_name) {
        Ok(val) if !val.trim().is_empty() => Ok(val),
        _ => Err(KmError::manifest(format!(
            "audit chain HMAC key environment variable '{env_name}' must be set to a non-empty value"
        ))),
    }
}

fn is_denylisted_run_env_key(key: &str) -> bool {
    km_core::is_blocked_ambient_secret_env_key(key)
}

fn should_scrub_run_child_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "PATH"
            | "HOME"
            | "USER"
            | "LOGNAME"
            | "SHELL"
            | "TMPDIR"
            | "TEMP"
            | "TMP"
            | "HTTP_PROXY"
            | "HTTPS_PROXY"
            | "ALL_PROXY"
            | "NO_PROXY"
    ) {
        return false;
    }
    km_core::is_blocked_ambient_secret_env_key(key)
}

fn denylisted_run_env_error(env_key: &str, record_desc: &str) -> KmError {
    let upper = env_key.to_ascii_uppercase();
    if upper == env_key {
        KmError::manifest(format!(
            "refusing to inject dangerous environment variable '{upper}' derived from record ({record_desc})"
        ))
    } else {
        KmError::manifest(format!(
            "refusing to inject dangerous environment variable '{upper}' ('{env_key}') derived from record ({record_desc})"
        ))
    }
}

fn describe_env_record(rec: &Value) -> String {
    let uid_opt = rec.get("uid_ref").and_then(Value::as_str);
    let title_opt = rec.get("title").and_then(Value::as_str);
    match (uid_opt, title_opt) {
        (Some(u), Some(t)) if !t.is_empty() => format!("uid_ref='{u}', title='{t}'"),
        (Some(u), _) => format!("uid_ref='{u}'"),
        (None, Some(t)) => format!("title='{t}'"),
        (None, None) => "unnamed-record".to_string(),
    }
}

fn normalize_env_identifier(raw: &str) -> String {
    raw.chars()
        .map(|c| match c {
            '.' | '-' | ':' => '_',
            _ if c.is_ascii_alphabetic() => c.to_ascii_uppercase(),
            _ => c,
        })
        .collect()
}

fn derive_record_env_key_with_meta(rec: &Value) -> Result<(String, String), KmError> {
    let record_desc = describe_env_record(rec);
    let key = if let Some(ev) = rec.get("env_var").filter(|v| !v.is_null()) {
        let raw = ev.as_str().ok_or_else(|| {
            KmError::manifest(format!(
                "invalid non-string env_var on record ({record_desc})"
            ))
        })?;
        raw.to_string()
    } else if let Some(u) = rec.get("uid_ref").filter(|v| !v.is_null()) {
        let raw = u.as_str().ok_or_else(|| {
            KmError::manifest(format!(
                "invalid non-string uid_ref on record ({record_desc})"
            ))
        })?;
        normalize_env_identifier(raw)
    } else if let Some(t) = rec.get("title").filter(|v| !v.is_null()) {
        let raw = t.as_str().ok_or_else(|| {
            KmError::manifest(format!(
                "invalid non-string title on record ({record_desc})"
            ))
        })?;
        normalize_env_identifier(raw)
    } else {
        "KEEPER_SECRET".to_string()
    };

    km_core::validate_export_env_name(&key, &format!("record ({record_desc})"))?;
    Ok((key, record_desc))
}

fn env_var_contains_nul(var_name: &str) -> bool {
    if var_name.is_empty() || var_name.contains('\0') || var_name.contains('=') {
        return false;
    }
    let Some(os_val) = std::env::var_os(var_name) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        os_val.as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        os_val.to_string_lossy().contains('\0')
    }
}

fn validate_record_no_embedded_nul(
    node: &Value,
    env_key: &str,
    record_desc: &str,
) -> Result<(), KmError> {
    let nul_err = || {
        KmError::manifest(format!(
            "environment variable '{env_key}' for record ({record_desc}) contains an embedded NUL byte"
        ))
    };
    match node {
        Value::String(s) => {
            if s.contains('\0') {
                return Err(nul_err());
            }
        }
        Value::Array(arr) => {
            for item in arr {
                validate_record_no_embedded_nul(item, env_key, record_desc)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k.contains('\0') {
                    return Err(nul_err());
                }
                validate_record_no_embedded_nul(v, env_key, record_desc)?;
                if matches!(
                    k.as_str(),
                    "password_env_ref" | "otp_env_ref" | "value_env_ref"
                ) {
                    if let Some(notation) = v.as_str() {
                        let trimmed = notation.trim();
                        let var_name = if trimmed
                            .as_bytes()
                            .get(..4)
                            .is_some_and(|b| b.eq_ignore_ascii_case(b"env:"))
                        {
                            trimmed[4..].trim()
                        } else {
                            trimmed
                        };
                        if env_var_contains_nul(var_name) {
                            return Err(nul_err());
                        }
                    }
                } else if matches!(
                    k.as_str(),
                    "password_ksm_ref"
                        | "otp_ksm_ref"
                        | "value_ksm_ref"
                        | "private_key_ksm_ref"
                        | "passphrase_ksm_ref"
                ) {
                    if let Some(notation) = v.as_str() {
                        if let Ok(CredentialRef::Env(var_name)) = parse_credential_ref(notation) {
                            if env_var_contains_nul(&var_name) {
                                return Err(nul_err());
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_revealed_record_secret(
    rec: &Value,
    resolved_cache: &BTreeMap<(String, String, Option<String>), String>,
) -> Option<String> {
    let map_uri = |s: String| -> String {
        if let Some(triple) = parse_keeper_or_ksm_uri(&s) {
            if let Some(val) = resolved_cache.get(&triple) {
                return val.clone();
            }
        }
        s
    };

    if let Some(pw) = rec.get("password").and_then(extract_field_scalar_str) {
        return Some(map_uri(pw));
    }

    if let Some(fields) = rec.get("fields").and_then(Value::as_array) {
        // Prefer secret-bearing typed fields first (e.g. password/secret/apiKey/privateKey)
        for f in fields {
            let ft = f
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                ft.as_str(),
                "password"
                    | "secret"
                    | "apikey"
                    | "api_key"
                    | "privatekey"
                    | "private_key"
                    | "passphrase"
                    | "pin"
                    | "pincode"
                    | "onetimecode"
                    | "otp"
            ) {
                if let Some(v) = f.get("value").and_then(extract_field_scalar_str) {
                    return Some(map_uri(v));
                }
            }
        }
        // Fallback to any resolved field value or direct env/ksm ref
        for f in fields {
            if let Some(v) = f.get("value").and_then(extract_field_scalar_str) {
                return Some(map_uri(v));
            }
            if let Some(ev) = f.get("value_env_ref").and_then(Value::as_str) {
                let var = ev
                    .trim()
                    .strip_prefix("env:")
                    .or_else(|| ev.trim().strip_prefix("ENV:"))
                    .unwrap_or(ev.trim());
                if let Ok(val) = std::env::var(var) {
                    return Some(val);
                }
            }
        }
    }

    if let Some(custom) = rec.get("custom").and_then(Value::as_array) {
        for c in custom {
            if let Some(v) = c.get("value").and_then(extract_field_scalar_str) {
                return Some(map_uri(v));
            }
        }
    }

    // Explicit empty-string secret fallback (e.g. `password: ""` or `fields: [{value: [""]}]`)
    if rec.get("password").is_some_and(has_explicit_empty_str) {
        return Some(String::new());
    }
    if let Some(fields) = rec.get("fields").and_then(Value::as_array) {
        if fields
            .iter()
            .any(|f| f.get("value").is_some_and(has_explicit_empty_str))
        {
            return Some(String::new());
        }
    }
    if let Some(custom) = rec.get("custom").and_then(Value::as_array) {
        if custom
            .iter()
            .any(|c| c.get("value").is_some_and(has_explicit_empty_str))
        {
            return Some(String::new());
        }
    }

    None
}

async fn resolve_manifest_secrets_for_env(
    doc: &Value,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
    existing_kpr: Option<&KprProvider>,
) -> Result<BTreeMap<String, String>, KmError> {
    if let Some(records) = doc.get("records").and_then(Value::as_array) {
        for rec in records {
            let (env_key, record_desc) = derive_record_env_key_with_meta(rec)?;
            validate_record_no_embedded_nul(rec, &env_key, &record_desc)?;
        }
    }

    let mut triples = BTreeSet::new();
    collect_secret_lookup_triples(doc, &mut triples);

    let mut resolved_cache: BTreeMap<(String, String, Option<String>), String> = BTreeMap::new();
    let has_ksm = has_explicit_or_env_ksm_config(kpr_cfg.ksm_config_path.as_deref());
    let is_live_prov = matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    );

    if !triples.is_empty() {
        if has_ksm {
            let mut ksm_records: BTreeMap<String, Value> = BTreeMap::new();
            for (uid, _, _) in &triples {
                if !ksm_records.contains_key(uid) {
                    let rec_val =
                        fetch_ksm_record_json(uid, kpr_cfg.ksm_config_path.as_deref()).await?;
                    ksm_records.insert(uid.clone(), rec_val);
                }
            }
            for triple in &triples {
                let rec_val = ksm_records.get(&triple.0).ok_or_else(|| {
                    KmError::capability(format!("missing cached KSM record '{}'", triple.0), None)
                })?;
                let val = extract_ksm_secret_field(rec_val, &triple.1, triple.2.as_deref())?;
                resolved_cache.insert(triple.clone(), val);
            }
        } else if is_live_prov {
            let owned_kpr = if existing_kpr.is_none() {
                Some(KprProvider::connect(kpr_cfg).await?)
            } else {
                None
            };
            let kpr_ref = existing_kpr
                .or(owned_kpr.as_ref())
                .expect("kpr provider connected");
            for triple in &triples {
                let val = kpr_ref
                    .resolve_vault_secret_ref(&triple.0, &triple.1, triple.2.as_deref())
                    .await?;
                resolved_cache.insert(triple.clone(), val);
            }
        } else {
            // `--provider mock` with no KSM config configured
            for triple in &triples {
                resolved_cache.insert(
                    triple.clone(),
                    format!("mock-ksm-resolved:{}:{}", triple.0, triple.1),
                );
            }
        }
    }

    let resolved_doc = if has_credential_refs(doc) {
        resolve_document_credential_refs(doc, &mut |uid, field, lbl| {
            let norm = normalize_ksm_lookup_triple(uid, field, lbl);
            resolved_cache.get(&norm).cloned().ok_or_else(|| {
                KmError::capability(
                    format!("unresolved credential reference '{}:{}'", norm.0, norm.1),
                    None,
                )
            })
        })?
    } else {
        doc.clone()
    };

    let mut env_pairs: BTreeMap<String, String> = BTreeMap::new();
    if let Some(records) = resolved_doc.get("records").and_then(Value::as_array) {
        for rec in records {
            let (key_base, record_desc) = derive_record_env_key_with_meta(rec)?;
            validate_record_no_embedded_nul(rec, &key_base, &record_desc)?;
            let val_out = extract_revealed_record_secret(rec, &resolved_cache)
                .unwrap_or_else(|| REDACTED_SENTINEL.to_string());
            if val_out.contains('\0') {
                return Err(KmError::manifest(format!(
                    "environment variable '{key_base}' for record ({record_desc}) contains an embedded NUL byte"
                )));
            }
            env_pairs.insert(key_base, val_out);
        }
    }
    collect_pam_env_ref_pairs(doc, Some(&resolved_doc), &mut env_pairs)?;
    Ok(env_pairs)
}

fn sanitize_env_key_fragment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_us = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_us = false;
        } else if !prev_us && !out.is_empty() {
            out.push('_');
            prev_us = true;
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        "SECRET".to_string()
    } else if out.as_bytes()[0].is_ascii_digit() {
        format!("K_{out}")
    } else {
        out
    }
}

/// Collect env var key/value pairs for `pam-environment.v1` `users` / `pam_users`
/// entries declaring `password_ksm_ref`, `private_key_ksm_ref`, `passphrase_ksm_ref`,
/// or `otp_ksm_ref` (and their `*_env_ref` counterparts).
fn collect_pam_env_ref_pairs(
    raw_doc: &Value,
    resolved_doc: Option<&Value>,
    out: &mut BTreeMap<String, String>,
) -> Result<(), KmError> {
    const PAM_REF_FIELDS: &[(&str, &str, &str)] = &[
        ("password_ksm_ref", "password", "PASSWORD"),
        ("password_env_ref", "password", "PASSWORD"),
        ("private_key_ksm_ref", "private_pem_key", "PRIVATE_KEY"),
        ("private_key_env_ref", "private_pem_key", "PRIVATE_KEY"),
        ("passphrase_ksm_ref", "passphrase", "PASSPHRASE"),
        ("passphrase_env_ref", "passphrase", "PASSPHRASE"),
        ("otp_ksm_ref", "otp", "OTP"),
        ("otp_env_ref", "otp", "OTP"),
    ];

    for section in [
        "users",
        "pam_users",
        "resources",
        "machines",
        "databases",
        "directories",
    ] {
        let Some(raw_arr) = raw_doc.get(section).and_then(Value::as_array) else {
            continue;
        };
        let res_arr = resolved_doc
            .and_then(|d| d.get(section))
            .and_then(Value::as_array);
        for (idx, item) in raw_arr.iter().enumerate() {
            let Some(raw_map) = item.as_object() else {
                continue;
            };
            let base = raw_map
                .get("uid_ref")
                .or_else(|| raw_map.get("title"))
                .or_else(|| raw_map.get("login"))
                .and_then(Value::as_str)
                .map(sanitize_env_key_fragment)
                .unwrap_or_else(|| format!("{}_{}", section.to_ascii_uppercase(), idx));
            let res_map = res_arr.and_then(|a| a.get(idx)).and_then(Value::as_object);
            for &(ref_key, resolved_key, suffix) in PAM_REF_FIELDS {
                if raw_map
                    .get(ref_key)
                    .and_then(Value::as_str).is_none_or(|s| s.trim().is_empty())
                {
                    continue;
                }
                let env_key = format!("{base}_{suffix}");
                km_core::validate_export_env_name(&env_key, &format!("{section}[{idx}]"))?;
                let val_out = if let Some(rm) = res_map {
                    let v = rm
                        .get(resolved_key)
                        .and_then(extract_field_scalar_str)
                        .unwrap_or_else(|| REDACTED_SENTINEL.to_string());
                    if v.contains('\0') {
                        return Err(KmError::manifest(format!(
                            "environment variable '{env_key}' contains an embedded NUL byte"
                        )));
                    }
                    v
                } else {
                    REDACTED_SENTINEL.to_string()
                };
                out.insert(env_key, val_out);
            }
        }
    }
    Ok(())
}

pub async fn cmd_env(args: &EnvArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    let mpath = args
        .manifest_path
        .clone()
        .unwrap_or_else(|| PathBuf::from("keeper.yaml"));
    let doc = match load_raw_value(&mpath) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };

    let env_pairs: BTreeMap<String, String> = if args.reveal {
        match resolve_manifest_secrets_for_env(&doc, provider, kpr_cfg, None).await {
            Ok(pairs) => pairs,
            Err(e) => return emit_err(&e),
        }
    } else {
        let mut pairs = BTreeMap::new();
        if let Some(records) = doc.get("records").and_then(Value::as_array) {
            for rec in records {
                let (key_base, record_desc) = match derive_record_env_key_with_meta(rec) {
                    Ok(v) => v,
                    Err(e) => return emit_err(&e),
                };
                if let Err(e) = validate_record_no_embedded_nul(rec, &key_base, &record_desc) {
                    return emit_err(&e);
                }
                pairs.insert(key_base, REDACTED_SENTINEL.to_string());
            }
        }
        if let Err(e) = collect_pam_env_ref_pairs(&doc, None, &mut pairs) {
            return emit_err(&e);
        }
        pairs
    };

    for (k, v) in &env_pairs {
        if k.contains('\0') || v.contains('\0') {
            return emit_err(&KmError::manifest(format!(
                "environment variable '{k}' contains an embedded NUL byte"
            )));
        }
    }

    for (k, v) in env_pairs {
        if args.export_shell {
            println!("export {k}={}", posix_single_quote(&v));
        } else {
            println!("{k}={v}");
        }
    }
    EXIT_OK
}

const RUN_HOMEBREW_ROOTS: [&str; 3] = [
    "/opt/homebrew",
    "/home/linuxbrew/.linuxbrew",
    "/usr/local",
];
const RUN_HOMEBREW_MANAGED_SUBDIRS: [&str; 3] = ["bin", "Cellar", "opt"];

#[cfg(unix)]
fn current_euid() -> u32 {
    // SAFETY: POSIX geteuid() takes no arguments, cannot fail, and returns uid_t (u32 on Unix targets).
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

#[cfg(unix)]
fn check_trusted_exec_file_and_ancestors(executable: &str, cur: &Path) -> Result<(), KmError> {
    use std::os::unix::fs::MetadataExt;
    let euid = current_euid();

    // Check the target entry itself:
    // - For symlinks, check only owner (symlink mode is always 0o777 on Unix).
    // - For non-symlinks, reject group/world-writable (0o022) or foreign owner.
    let sym_meta = km_core::boundaries::fs::stat_nofollow(cur).map_err(|e| {
        KmError::capability(
            format!(
                "keeper-manifest run: cannot stat executable '{}': {e}",
                redact_str(executable)
            ),
            Some("check file permissions and that the binary is executable".to_string()),
        )
    })?;
    let sym_uid = sym_meta.uid();
    if sym_uid != 0 && sym_uid != euid {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: refusing executable owned by untrusted uid {sym_uid}: '{}'",
                redact_str(executable)
            ),
            Some("ensure the executable is owned by root or the current user".to_string()),
        ));
    }
    if !sym_meta.file_type().is_symlink() && sym_meta.mode() & 0o022 != 0 {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: refusing group/world-writable executable: '{}'",
                redact_str(executable)
            ),
            Some("remove group/other write bits from the executable".to_string()),
        ));
    }

    // Walk all ancestor directories up to `/`: reject non-sticky group/world-writable
    // directories or directories owned by anyone other than root (0) or current euid.
    if let Some(parent) = cur.parent() {
        for anc in parent.ancestors() {
            let meta = km_core::boundaries::fs::stat_follow(anc).map_err(|e| {
                KmError::capability(
                    format!(
                        "keeper-manifest run: cannot stat executable ancestor '{}': {e}",
                        redact_str(&anc.to_string_lossy())
                    ),
                    Some("ensure all ancestor directories are accessible and trusted".to_string()),
                )
            })?;
            let uid = meta.uid();
            if uid != 0 && uid != euid {
                return Err(KmError::capability(
                    format!(
                        "keeper-manifest run: refusing executable under untrusted-owner directory '{}' (uid {uid}): '{}'",
                        redact_str(&anc.to_string_lossy()),
                        redact_str(executable)
                    ),
                    Some(
                        "ensure all ancestor directories are owned by root or the current user"
                            .to_string(),
                    ),
                ));
            }
            let mode = meta.mode();
            if mode & 0o022 != 0 && mode & 0o1000 == 0 {
                return Err(KmError::capability(
                    format!(
                        "keeper-manifest run: refusing executable under writable directory '{}': '{}'",
                        redact_str(&anc.to_string_lossy()),
                        redact_str(executable)
                    ),
                    Some(
                        "remove group/other write bits (or restrict to a sticky root) on ancestor directories"
                            .to_string(),
                    ),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_trusted_exec_file_and_ancestors(_executable: &str, _cur: &Path) -> Result<(), KmError> {
    Ok(())
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn sanitize_run_exec_path(raw_path: Option<&std::ffi::OsStr>) -> Vec<PathBuf> {
    let Some(raw) = raw_path else {
        return Vec::new();
    };
    std::env::split_paths(raw)
        .filter(|entry| {
            !entry.as_os_str().is_empty() && entry.as_os_str() != "." && entry.is_absolute()
        })
        .collect()
}

fn collect_run_temp_roots(temp_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push = |p: &Path| {
        if p.as_os_str().is_empty() || !p.is_absolute() {
            return;
        }
        let lex = normalize_lexical_path(p);
        if lex.parent().is_some() && !roots.contains(&lex) {
            roots.push(lex);
        }
        if let Ok(canon) = km_core::boundaries::fs::canonicalize_path(p) {
            if canon.parent().is_some() && !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    };
    push(temp_dir);
    #[cfg(unix)]
    for sys_tmp in ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"] {
        push(Path::new(sys_tmp));
    }
    roots
}

fn collect_run_cwd_roots(cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let Some(cwd) = cwd else {
        return roots;
    };
    let mut push = |p: &Path| {
        let lex = normalize_lexical_path(p);
        if lex.parent().is_some() && !roots.contains(&lex) {
            roots.push(lex);
        }
        if let Ok(canon) = km_core::boundaries::fs::canonicalize_path(p) {
            if canon.parent().is_some() && !roots.contains(&canon) {
                roots.push(canon);
            }
        }
    };
    push(cwd);
    for anc in normalize_lexical_path(cwd).ancestors() {
        if anc.parent().is_none() {
            break;
        }
        if km_core::boundaries::fs::stat_nofollow(&anc.join(".git")).is_ok() {
            push(anc);
            break;
        }
    }
    if let Ok(canon_cwd) = km_core::boundaries::fs::canonicalize_path(cwd) {
        for anc in canon_cwd.ancestors() {
            if anc.parent().is_none() {
                break;
            }
            if km_core::boundaries::fs::stat_nofollow(&anc.join(".git")).is_ok() {
                push(anc);
                break;
            }
        }
    }
    roots
}

fn path_within_any_root(candidate: &Path, roots: &[PathBuf]) -> bool {
    roots
        .iter()
        .any(|root| candidate == root || candidate.starts_with(root))
}

fn is_homebrew_managed_path(candidate: &Path, git_root: &Path) -> bool {
    let lex_root = normalize_lexical_path(git_root);
    let lex_cand = normalize_lexical_path(candidate);
    let matched_root = RUN_HOMEBREW_ROOTS.iter().find_map(|r| {
        let rp = Path::new(r);
        if lex_root == rp {
            Some(rp.to_path_buf())
        } else if let Ok(canon_r) = km_core::boundaries::fs::canonicalize_path(rp) {
            if lex_root == canon_r {
                Some(canon_r)
            } else {
                None
            }
        } else {
            None
        }
    });
    let Some(brew_root) = matched_root else {
        return false;
    };
    let Ok(rel) = lex_cand.strip_prefix(&brew_root) else {
        return false;
    };
    rel.components()
        .next()
        .and_then(|c| c.as_os_str().to_str())
        .is_some_and(|first| RUN_HOMEBREW_MANAGED_SUBDIRS.contains(&first))
}

fn is_homebrew_git_root_exempt(executable: &str, candidate: &Path, git_root: &Path) -> bool {
    is_homebrew_managed_path(candidate, git_root)
        && check_trusted_exec_file_and_ancestors(executable, candidate).is_ok()
}

fn check_single_run_executable_path(
    executable: &str,
    cur: &Path,
    cwd_roots: &[PathBuf],
    temp_roots: &[PathBuf],
) -> Result<(), KmError> {
    if path_within_any_root(cur, temp_roots) {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: refusing executable inside temp directory: '{}'",
                redact_str(executable)
            ),
            Some("install the command outside temporary directories".to_string()),
        ));
    }
    if path_within_any_root(cur, cwd_roots) {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: refusing executable inside working tree or checkout: '{}'",
                redact_str(executable)
            ),
            Some("install the command outside the repository/current working directory".to_string()),
        ));
    }
    for anc in cur.ancestors() {
        if anc.parent().is_none() {
            break;
        }
        if km_core::boundaries::fs::stat_nofollow(&anc.join(".git")).is_ok()
            && !is_homebrew_git_root_exempt(executable, cur, anc)
        {
            return Err(KmError::capability(
                format!(
                    "keeper-manifest run: refusing executable inside a Git checkout: '{}'",
                    redact_str(executable)
                ),
                Some("install the command outside any Git checkout".to_string()),
            ));
        }
    }
    check_trusted_exec_file_and_ancestors(executable, cur)?;
    Ok(())
}

fn is_executable_file(path: &Path) -> bool {
    km_core::boundaries::fs::is_executable_file(path)
}

fn resolve_run_child_executable_with_roots(
    executable: &str,
    raw_path: Option<&std::ffi::OsStr>,
    cwd_roots: &[PathBuf],
    temp_roots: &[PathBuf],
) -> Result<(PathBuf, Vec<PathBuf>), KmError> {
    if executable.is_empty() || executable.contains('\0') {
        return Err(KmError::capability(
            "keeper-manifest run: invalid empty or NUL-containing executable path",
            None,
        ));
    }
    let has_sep = executable.contains('/') || executable.contains('\\');
    let exec_path = Path::new(executable);
    if has_sep && !exec_path.is_absolute() {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: refusing relative executable path: '{}'",
                redact_str(executable)
            ),
            Some(
                "invoke an executable by name on an absolute PATH or by absolute path outside any checkout or temp directory"
                    .to_string(),
            ),
        ));
    }

    let safe_dirs = sanitize_run_exec_path(raw_path);
    let candidate = if exec_path.is_absolute() {
        if !is_executable_file(exec_path) {
            return Err(KmError::capability(
                format!(
                    "keeper-manifest run: executable not found: '{}'",
                    redact_str(executable)
                ),
                Some("ensure the command exists and is executable".to_string()),
            ));
        }
        exec_path.to_path_buf()
    } else {
        let mut found: Option<PathBuf> = None;
        for dir in &safe_dirs {
            let cand = dir.join(executable);
            if is_executable_file(&cand) {
                found = Some(cand);
                break;
            }
            #[cfg(windows)]
            {
                let exe_cand = dir.join(format!("{executable}.exe"));
                if is_executable_file(&exe_cand) {
                    found = Some(exe_cand);
                    break;
                }
            }
        }
        let Some(cand) = found else {
            return Err(KmError::capability(
                format!(
                    "keeper-manifest run: executable not found: '{}'",
                    redact_str(executable)
                ),
                Some("ensure the command is installed and on an absolute PATH".to_string()),
            ));
        };
        cand
    };

    let mut queue = std::collections::VecDeque::new();
    let mut seen = BTreeSet::new();
    queue.push_back(normalize_lexical_path(&candidate));
    let mut hops = 0usize;
    while let Some(cur) = queue.pop_front() {
        if !seen.insert(cur.clone()) {
            continue;
        }
        check_single_run_executable_path(executable, &cur, cwd_roots, temp_roots)?;
        if let Ok(sym_meta) = km_core::boundaries::fs::stat_nofollow(&cur) {
            if km_core::boundaries::fs::is_symlink_or_reparse(&sym_meta) {
                hops += 1;
                if hops > 16 {
                    return Err(KmError::capability(
                        format!(
                            "keeper-manifest run: refusing executable with excessive symlink indirection: '{}'",
                            redact_str(executable)
                        ),
                        Some("invoke a direct executable outside temp/repository paths".to_string()),
                    ));
                }
                if let Ok(target) = km_core::boundaries::fs::read_link_path(&cur) {
                    let next = if target.is_absolute() {
                        normalize_lexical_path(&target)
                    } else if let Some(parent) = cur.parent() {
                        normalize_lexical_path(&parent.join(target))
                    } else {
                        normalize_lexical_path(&target)
                    };
                    queue.push_back(next);
                }
            }
        }
        if let Ok(canon) = km_core::boundaries::fs::canonicalize_path(&cur) {
            if !seen.contains(&canon) {
                queue.push_back(canon);
            }
        }
    }

    let resolved = km_core::boundaries::fs::canonicalize_path(&candidate).map_err(|e| {
        KmError::capability(
            format!(
                "keeper-manifest run: executable not found: '{}' ({e})",
                redact_str(executable)
            ),
            Some("ensure the command is installed and on an absolute PATH".to_string()),
        )
    })?;
    check_single_run_executable_path(executable, &resolved, cwd_roots, temp_roots)?;
    if !is_executable_file(&resolved) {
        return Err(KmError::capability(
            format!(
                "keeper-manifest run: executable is not an executable regular file: '{}'",
                redact_str(executable)
            ),
            Some("check file permissions and that the binary is executable".to_string()),
        ));
    }
    Ok((resolved, safe_dirs))
}

fn resolve_run_child_executable(
    executable: &str,
    raw_path: Option<&std::ffi::OsStr>,
    cwd: Option<&Path>,
    temp_dir: &Path,
) -> Result<(PathBuf, Vec<PathBuf>), KmError> {
    let cwd_roots = collect_run_cwd_roots(cwd);
    let temp_roots = collect_run_temp_roots(temp_dir);
    resolve_run_child_executable_with_roots(executable, raw_path, &cwd_roots, &temp_roots)
}

pub async fn cmd_run(args: &RunArgs, provider: &str, kpr_cfg: &KprConnectConfig) -> u8 {
    if args.child_argv.is_empty() {
        eprintln!("error: missing child command to execute");
        return EXIT_CHANGES_OR_SCHEMA;
    }
    let identity_trimmed = args.identity_id.trim();
    if identity_trimmed.is_empty()
        || identity_trimmed != args.identity_id
        || identity_trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/' || c == '\\')
    {
        return emit_err(&KmError::capability(
            "invalid --identity value (must be non-empty without whitespace, control chars, or slashes)",
            None,
        ));
    }

    let validated_doc = if let Some(ref mpath) = args.manifest_path {
        match load_validated_doc(mpath) {
            Ok((_, doc, _)) => Some(doc),
            Err(e) => return emit_err(&e),
        }
    } else {
        None
    };

    if let Some(ref doc) = validated_doc {
        let mut declared_identities: Vec<String> = Vec::new();
        for key in ["allowed_identities", "identities", "agent_identities", "agents"] {
            if let Some(arr) = doc.get(key).and_then(Value::as_array) {
                for entry in arr {
                    if let Some(s) = entry.as_str() {
                        let t = s.trim();
                        if !t.is_empty() {
                            declared_identities.push(t.to_string());
                        }
                    } else if let Some(obj) = entry.as_object() {
                        for id_key in ["id", "uid_ref", "name", "identity"] {
                            if let Some(s) = obj.get(id_key).and_then(Value::as_str) {
                                let t = s.trim();
                                if !t.is_empty() {
                                    declared_identities.push(t.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        if !declared_identities.is_empty()
            && !declared_identities.iter().any(|id| id == identity_trimmed)
        {
            return emit_err(&KmError::capability(
                format!(
                    "identity '{}' is not permitted by manifest identity policy",
                    redact_str(identity_trimmed)
                ),
                Some("pass an --identity listed in the manifest".to_string()),
            ));
        }
    }

    if let Some(ref doc) = validated_doc {
        if let Some(records) = doc.get("records").and_then(Value::as_array) {
            for rec in records {
                let (env_key, record_desc) = match derive_record_env_key_with_meta(rec) {
                    Ok(v) => v,
                    Err(e) => return emit_err(&e),
                };
                if is_denylisted_run_env_key(&env_key) {
                    return emit_err(&denylisted_run_env_error(&env_key, &record_desc));
                }
                if let Err(e) = validate_record_no_embedded_nul(rec, &env_key, &record_desc) {
                    return emit_err(&e);
                }
            }
        }
    }

    let audit_hmac_key = if args.audit_sink.is_some() {
        match require_audit_hmac_key("KEEPER_MANIFEST_AUDIT_HMAC_KEY") {
            Ok(k) => Some(k),
            Err(e) => return emit_err(&e),
        }
    } else {
        None
    };

    let write_run_audit_entry = |sink: &Path, hmac_key: &str| -> Result<(), KmError> {
        let evt = json!({
            "event": "agent.run",
            "identity": redact_str(&args.identity_id),
            "program": redact_str(&args.child_argv[0]),
            "dry_run": args.dry_run,
            "ts": utc_timestamp(),
        });
        append_audit_chain_entry(sink, &evt, hmac_key.as_bytes()).map(|_| ())
    };

    if args.dry_run {
        if let (Some(ref sink), Some(ref hmac_key)) = (&args.audit_sink, &audit_hmac_key) {
            if let Err(e) = write_run_audit_entry(sink, hmac_key) {
                return emit_err(&e);
            }
        }
        println!(
            "dry-run: identity='{}' argv={:?}",
            redact_str(&args.identity_id),
            args.child_argv
                .iter()
                .map(|a| redact_str(a))
                .collect::<Vec<_>>()
        );
        return EXIT_OK;
    }

    let is_live_prov = matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    );
    let allow_passthrough = std::env::var("KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH")
        .ok()
        .as_deref()
        == Some("1");
    let has_ksm = has_explicit_or_env_ksm_config(kpr_cfg.ksm_config_path.as_deref());

    let mut injected_env: BTreeMap<String, String> = BTreeMap::new();
    if is_live_prov {
        let live_kpr_opt = if has_ksm {
            if discover_ksm_config_source(kpr_cfg.ksm_config_path.as_deref()).is_none()
                && !allow_passthrough
            {
                let err = KmError::capability(
                    "run on live provider failed to acquire bound KSM configuration (failing closed)",
                    Some("pass a valid --ksm-config, configure KPR credentials, or set KEEPER_MANIFEST_RUN_ALLOW_PASSTHROUGH=1".to_string()),
                );
                return emit_err(&err);
            }
            None
        } else {
            match KprProvider::connect(kpr_cfg).await {
                Ok(p) => Some(p),
                Err(e) => {
                    if !allow_passthrough {
                        return emit_err(&e);
                    }
                    None
                }
            }
        };

        if let Some(ref doc) = validated_doc {
            match resolve_manifest_secrets_for_env(doc, provider, kpr_cfg, live_kpr_opt.as_ref())
                .await
            {
                Ok(pairs) => {
                    for (k, v) in pairs {
                        if is_denylisted_run_env_key(&k) {
                            return emit_err(&denylisted_run_env_error(&k, "manifest-record"));
                        }
                        if v != REDACTED_SENTINEL {
                            injected_env.insert(k, v);
                        }
                    }
                }
                Err(e) => {
                    if !allow_passthrough || matches!(e, KmError::Manifest { .. }) {
                        return emit_err(&e);
                    }
                }
            }
        }
    } else if let Some(ref doc) = validated_doc {
        match resolve_manifest_secrets_for_env(doc, provider, kpr_cfg, None).await {
            Ok(pairs) => {
                for (k, v) in pairs {
                    if is_denylisted_run_env_key(&k) {
                        return emit_err(&denylisted_run_env_error(&k, "manifest-record"));
                    }
                    if v != REDACTED_SENTINEL {
                        injected_env.insert(k, v);
                    }
                }
            }
            Err(e) => return emit_err(&e),
        }
    }

    if let (Some(ref sink), Some(ref hmac_key)) = (&args.audit_sink, &audit_hmac_key) {
        if let Err(e) = write_run_audit_entry(sink, hmac_key) {
            return emit_err(&e);
        }
    }

    let cwd_opt = std::env::current_dir().ok();
    let raw_path = std::env::var_os("PATH");
    let temp_dir = std::env::temp_dir();
    let (resolved_exe, safe_path_dirs) = match resolve_run_child_executable(
        &args.child_argv[0],
        raw_path.as_deref(),
        cwd_opt.as_deref(),
        &temp_dir,
    ) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };

    let timeout = args.max_seconds.map(Duration::from_secs);
    let extra_env = [("KEEPER_AGENT_IDENTITY", args.identity_id.as_str())];
    match km_core::boundaries::exec::run_operator_command_blocking(
        &resolved_exe,
        &args.child_argv[0],
        &args.child_argv[1..],
        &safe_path_dirs,
        should_scrub_run_child_env_key,
        &injected_env,
        &extra_env,
        timeout,
    ) {
        Ok((_, true)) => {
            eprintln!(
                "error: child command timed out after {}s",
                args.max_seconds.unwrap_or_default()
            );
            EXIT_GENERIC
        }
        Ok((code, false)) => code.unwrap_or(1).clamp(0, 255) as u8,
        Err(e) => {
            eprintln!("error: {}", redact_str(&e.to_string()));
            EXIT_GENERIC
        }
    }
}

// ============================================================================
// KsmRef, BootstrapKsm, RunCommander, Migrate, Generators & LiveSmoke
// ============================================================================

fn count_generated_fields(val: &Value) -> usize {
    match val {
        Value::Object(map) => {
            let self_gen = usize::from(map.get("generate").and_then(Value::as_bool) == Some(true));
            self_gen + map.values().map(count_generated_fields).sum::<usize>()
        }
        Value::Array(items) => items.iter().map(count_generated_fields).sum(),
        _ => 0,
    }
}

fn extract_live_record_ksm_refs(uid: &str, payload: &Value) -> Vec<String> {
    fn push_unique(out: &mut Vec<String>, cand: String) {
        if parse_credential_ref(&cand).is_ok() && !out.contains(&cand) {
            out.push(cand);
        }
    }

    let mut out = Vec::new();
    if let Some(fields) = payload.get("fields").and_then(Value::as_array) {
        for f in fields {
            let ft = f.get("type").and_then(Value::as_str).unwrap_or("").trim();
            if ft.is_empty() {
                continue;
            }
            if let Some(lbl) = f
                .get("label")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != ft)
            {
                push_unique(&mut out, format!("{uid}:{ft}:{lbl}"));
            }
            push_unique(&mut out, format!("{uid}:{ft}"));
        }
    }
    if let Some(custom) = payload.get("custom").and_then(Value::as_array) {
        for cf in custom {
            let lbl = extract_field_label(cf).map(str::trim).unwrap_or("");
            let ft = cf.get("type").and_then(Value::as_str).unwrap_or("");
            if lbl.is_empty()
                || is_reserved_marker_label(lbl)
                || is_reserved_marker_label(ft)
            {
                continue;
            }
            push_unique(&mut out, format!("{uid}:custom:{lbl}"));
        }
    }
    if out.is_empty() {
        push_unique(&mut out, format!("{uid}:password"));
    }
    out
}

pub async fn cmd_ksm_ref(
    args: &KsmRefArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        KsmRefSubcommand::Scan {
            manifest,
            emit_json,
            show_linked,
        } => {
            let doc = match load_raw_value(manifest) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            };
            let refs_rep = audit_refs_report(&doc);
            let generated_count = count_generated_fields(&doc);
            let plaintext: Vec<Value> = find_plaintext_credentials(&doc)
                .into_iter()
                .map(|f| json!({ "path": f.path, "field_type": f.field_type }))
                .collect();
            let out = json!({
                "manifest": redact_str(&manifest.to_string_lossy()),
                "refs": refs_rep,
                "generated_count": generated_count,
                "plaintext_count": plaintext.len(),
                "plaintext_findings": plaintext,
                "show_linked": show_linked,
            });
            if *emit_json {
                println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
            } else {
                let ref_count = out["refs"]["summary"]["credential_refs"]
                    .as_u64()
                    .or_else(|| out["refs"]["summary"]["total_refs"].as_u64())
                    .or_else(|| out["refs"]["total_refs"].as_u64())
                    .unwrap_or(0);
                println!(
                    "ksm-ref scan: refs={} generated={} plaintext={}",
                    ref_count,
                    generated_count,
                    out["plaintext_count"].as_u64().unwrap_or(0)
                );
            }
            EXIT_OK
        }
        KsmRefSubcommand::List { emit_json } => {
            let eff_ksm_cfg = kpr_cfg.ksm_config_path.as_deref();
            let prov_norm = provider.trim().to_ascii_lowercase();
            if matches!(prov_norm.as_str(), "commander" | "kpr") {
                let kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_err(&e),
                };
                let ksm_state = if let Ok(empty_ksm) =
                    KsmManifestV1::from_document(&json!({ "schema": KSM_FAMILY }))
                {
                    kpr.discover_ksm_state(&empty_ksm, "ksm-ref-list")
                        .await
                        .ok()
                        .and_then(|m| serde_json::to_value(m).ok())
                        .unwrap_or_else(|| json!({}))
                } else {
                    json!({})
                };
                let live_recs = kpr
                    .discover_vault_records()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|r| !is_internal_km_sidecar(r))
                    .map(|r| {
                        json!({
                            "keeper_uid": r.keeper_uid,
                            "title": redact_str(&r.title),
                            "type": r.resource_type,
                        })
                    })
                    .collect::<Vec<_>>();
                let apps = ksm_state
                    .get("apps")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let shares = ksm_state
                    .get("record_shares")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let payload = redact_value(&json!({
                    "application_count": apps.len(),
                    "record_share_count": shares.len(),
                    "applications": apps,
                    "record_shares": shares,
                    "records": live_recs,
                }));
                if *emit_json {
                    println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
                } else {
                    println!(
                        "KSM apps={} record_shares={} vault_records={}",
                        apps.len(),
                        shares.len(),
                        live_recs.len()
                    );
                    for s in &shares {
                        println!(
                            "  share app={} secret={}",
                            s["app_uid_ref"].as_str().unwrap_or(""),
                            s["record_uid_ref"].as_str().unwrap_or("")
                        );
                    }
                }
                return EXIT_OK;
            }

            if eff_ksm_cfg.is_some() {
                match list_ksm_accessible_records(eff_ksm_cfg).await {
                    Ok(pairs) => {
                        let rows: Vec<Value> = pairs
                            .into_iter()
                            .map(|(uid, v)| {
                                json!({
                                    "keeper_uid": uid,
                                    "title": redact_str(
                                        v.get("title").and_then(Value::as_str).unwrap_or(""),
                                    ),
                                    "type": v.get("type").and_then(Value::as_str).unwrap_or("login"),
                                })
                            })
                            .collect();
                        if *emit_json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&redact_value(&json!({ "records": rows })))
                                    .unwrap_or_default()
                            );
                        } else {
                            for r in &rows {
                                println!(
                                    "{:<24} {:<16} {}",
                                    r["keeper_uid"].as_str().unwrap_or(""),
                                    r["type"].as_str().unwrap_or(""),
                                    r["title"].as_str().unwrap_or("")
                                );
                            }
                        }
                        return EXIT_OK;
                    }
                    Err(e) => return emit_err(&e),
                }
            }

            let live = match fetch_provider_records(provider, kpr_cfg).await {
                Ok(r) => r,
                Err(e) => return emit_err(&e),
            };
            let rows: Vec<Value> = live
                .iter()
                .filter(|r| !is_internal_km_sidecar(r))
                .map(|r| {
                    json!({
                        "keeper_uid": r.keeper_uid,
                        "title": redact_str(&r.title),
                        "type": r.resource_type,
                    })
                })
                .collect();
            if *emit_json {
                println!("{}", serde_json::to_string_pretty(&json!({ "records": rows })).unwrap_or_default());
            } else {
                for r in &rows {
                    println!(
                        "{:<24} {:<16} {}",
                        r["keeper_uid"].as_str().unwrap_or(""),
                        r["type"].as_str().unwrap_or(""),
                        r["title"].as_str().unwrap_or("")
                    );
                }
            }
            EXIT_OK
        }
        KsmRefSubcommand::Show { uid, emit_json } => {
            let prov_norm = provider.trim().to_ascii_lowercase();
            let eff_ksm_cfg = kpr_cfg.ksm_config_path.as_deref();

            let mut live_meta: Option<(String, String, Vec<String>)> = None;
            if eff_ksm_cfg.is_some() {
                match fetch_ksm_record_json(uid, eff_ksm_cfg).await {
                    Ok(rec_json) => {
                        let title = rec_json
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let rtype = rec_json
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("login")
                            .to_string();
                        let refs = extract_live_record_ksm_refs(uid, &rec_json);
                        live_meta = Some((title, rtype, refs));
                    }
                    Err(e) => return emit_err(&e),
                }
            } else if matches!(prov_norm.as_str(), "commander" | "kpr") {
                let kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_err(&e),
                };
                if let Ok(live_recs) = kpr.discover_vault_records().await {
                    if let Some(found) = live_recs.into_iter().find(|r| r.keeper_uid == *uid) {
                        let payload_val = Value::Object(found.payload);
                        let refs = extract_live_record_ksm_refs(uid, &payload_val);
                        live_meta = Some((found.title, found.resource_type, refs));
                    }
                }
                if live_meta.is_none() && eff_ksm_cfg.is_some() {
                    if let Ok(rec_json) = fetch_ksm_record_json(uid, eff_ksm_cfg).await {
                        let title = rec_json
                            .get("title")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let rtype = rec_json
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("login")
                            .to_string();
                        let refs = extract_live_record_ksm_refs(uid, &rec_json);
                        live_meta = Some((title, rtype, refs));
                    }
                }
            }

            let (verified_refs, live_verified, title_opt, rtype_opt) =
                if let Some((t, rt, refs)) = live_meta {
                    (refs, true, Some(t), Some(rt))
                } else {
                    let candidates = [
                        format!("{uid}:password"),
                        format!("{uid}:login"),
                        format!("{uid}:custom:api_key"),
                    ];
                    let mut fallback = Vec::new();
                    for c in candidates {
                        if parse_credential_ref(&c).is_ok() {
                            fallback.push(c);
                        }
                    }
                    (fallback, false, None, None)
                };

            let mut payload = json!({
                "uid": redact_str(uid),
                "keeper_uri": format!("keeper://{uid}/field/password"),
                "live_verified": live_verified,
                "manifest_refs": verified_refs,
            });
            if let (Some(t), Some(obj)) = (title_opt, payload.as_object_mut()) {
                obj.insert("title".to_string(), Value::String(redact_str(&t)));
            }
            if let (Some(rt), Some(obj)) = (rtype_opt, payload.as_object_mut()) {
                obj.insert("record_type".to_string(), Value::String(rt));
            }

            if *emit_json {
                println!("{}", serde_json::to_string_pretty(&payload).unwrap_or_default());
            } else {
                println!("KSM reference notations for {uid}:");
                for r in &verified_refs {
                    println!("  value_ksm_ref: \"{r}\"");
                }
            }
            EXIT_OK
        }
        KsmRefSubcommand::Inject {
            manifest,
            uid_refs,
            ksm_uids,
            ksm_fields,
            dry_run,
            output_path,
            auto_match,
            ..
        } => {
            let mut doc = match load_raw_value(manifest) {
                Ok(v) => v,
                Err(e) => return emit_err(&e),
            };
            let mut injected = 0usize;
            if let Some(records) = doc.get_mut("records").and_then(Value::as_array_mut) {
                for (idx, rec) in records.iter_mut().enumerate() {
                    let rec_ref = rec
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let pos = uid_refs
                        .iter()
                        .position(|u| u == &rec_ref)
                        .or(if *auto_match && idx < ksm_uids.len() { Some(idx) } else { None });
                    let Some(i) = pos else { continue };
                    let Some(k_uid) = ksm_uids.get(i).or_else(|| ksm_uids.first()) else {
                        continue;
                    };
                    let k_field = ksm_fields
                        .get(i)
                        .map(String::as_str)
                        .unwrap_or("password");
                    let notation = format!("{k_uid}:{k_field}");
                    if parse_credential_ref(&notation).is_err() {
                        continue;
                    }
                    if let Some(obj) = rec.as_object_mut() {
                        obj.insert(
                            "fields".to_string(),
                            json!([{ "type": k_field, "value_ksm_ref": notation }]),
                        );
                        injected += 1;
                    }
                }
            }
            let yaml = serde_yaml::to_string(&redact_value(&doc)).unwrap_or_default();
            let dest = output_path.as_deref().unwrap_or(manifest.as_path());
            if *dry_run {
                print!("{yaml}");
                return EXIT_OK;
            }
            match write_text_output(Some(dest), &yaml, false) {
                Ok(()) => {
                    println!("ksm-ref inject: updated {injected} record(s) -> {}", dest.display());
                    EXIT_OK
                }
                Err(e) => emit_err(&e),
            }
        }
    }
}

pub async fn cmd_ksm(
    args: &KsmArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        KsmSubcommand::DeleteApp {
            uid,
            expect_title,
            as_json,
        } => {
            if !matches!(provider.trim().to_ascii_lowercase().as_str(), "commander" | "kpr") {
                let err = KmError::capability(
                    "`ksm delete-app` requires `--provider kpr` (or `--provider commander`)",
                    Some("pass `--provider kpr` to delete the target KSM application".to_string()),
                );
                return emit_err(&err);
            }
            let kpr = match KprProvider::connect(kpr_cfg).await {
                Ok(p) => p,
                Err(e) => return emit_err(&e),
            };
            if let Err(e) = kpr.delete_ksm_app_exact(uid, expect_title).await {
                return emit_err(&e);
            }
            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "deleted_app_uid": redact_str(uid),
                        "expected_title": redact_str(expect_title),
                    }))
                    .unwrap_or_default()
                );
            } else {
                println!(
                    "✓ deleted KSM application '{}' ({})",
                    redact_str(expect_title),
                    redact_str(uid)
                );
            }
            EXIT_OK
        }
    }
}

pub async fn cmd_bootstrap_ksm(
    args: &BootstrapKsmArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    if let Some(ref out) = args.config_out {
        if out.exists() && !args.overwrite && !args.dry_run {
            eprintln!(
                "error: '{}' already exists (pass --overwrite to replace)",
                out.display()
            );
            return EXIT_CONFLICT;
        }
    }

    let slug: String = args
        .app_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .collect();
    let app_ref = format!("ksm.app.{}", if slug.is_empty() { "default" } else { &slug });
    let client_ref = format!("{app_ref}.client");

    let mut shares = Vec::new();
    if let Some(ref adm_uid) = args.admin_record_uid {
        shares.push(json!({
            "app_uid_ref": app_ref,
            "record_uid_ref": adm_uid,
            "editable": false,
        }));
    } else if args.create_admin_record {
        shares.push(json!({
            "app_uid_ref": app_ref,
            "record_uid_ref": format!("{app_ref}.admin_creds"),
            "editable": true,
        }));
    }
    if args.with_bus {
        shares.push(json!({
            "app_uid_ref": app_ref,
            "record_uid_ref": format!("bus.{}", args.bus_title),
            "editable": true,
        }));
    }

    let mut cfg_outputs = Vec::new();
    if let Some(ref out_p) = args.config_out {
        cfg_outputs.push(json!({
            "app_uid_ref": app_ref,
            "format": "json",
            "output_path": out_p.to_string_lossy(),
        }));
    }

    let ksm_doc = json!({
        "schema": KSM_FAMILY,
        "metadata": {
            "managed_by": MANAGER_NAME,
            "marker_field": MARKER_FIELD_LABEL,
            "login_helper": args.login_helper,
        },
        "apps": [{
            "uid_ref": app_ref,
            "name": args.app_name,
        }],
        "clients": [{
            "uid_ref": client_ref,
            "app_uid_ref": app_ref,
            "unlock_ip": args.unlock_ip,
            "first_access_expires_in_min": args.first_access_minutes as i64,
        }],
        "record_shares": shares,
        "config_outputs": cfg_outputs,
    });

    if let Err(e) = KsmManifestV1::from_document(&ksm_doc) {
        return emit_err(&e);
    }

    let is_live_prov = matches!(
        provider.trim().to_ascii_lowercase().as_str(),
        "kpr" | "commander"
    );

    let mut redacted_live_boot: Option<Value> = None;
    if !args.dry_run && is_live_prov {
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_err(&e),
        };
        let live_boot = match kpr
            .bootstrap_ksm_live_with_init(
                &args.app_name,
                kpr_cfg.folder_uid.as_deref(),
                &client_ref,
                args.unlock_ip,
                args.config_out.is_some(),
            )
            .await
        {
            Ok(v) => v,
            Err(e) => return emit_err(&e),
        };

        if let Some(ref out_p) = args.config_out {
            // Write standard bound KSM SDK JSON (`hostname`, `clientId`, `privateKey`,
            // `appKey`, `serverPublicKeyId`) when OTAT redemption succeeded so the file
            // is directly consumable by `KEEPER_MANIFEST_KSM_CONFIG` and KSM SDKs.
            let secret_out = if let Some(bound_cfg) = live_boot.get("ksm_config") {
                bound_cfg.clone()
            } else {
                let mut fallback = live_boot.clone();
                if let Some(obj) = fallback.as_object_mut() {
                    obj.insert("app_uid_ref".to_string(), Value::String(app_ref.clone()));
                    obj.insert("manifest".to_string(), ksm_doc.clone());
                }
                fallback
            };
            let secret_json = serde_json::to_string_pretty(&secret_out).unwrap_or_default();
            if let Err(e) = write_secret_text_output(Some(out_p), &format!("{secret_json}\n"), false)
            {
                return emit_err(&e);
            }
        }

        let mut safe_boot = redact_value(&live_boot);
        if let Some(obj) = safe_boot.as_object_mut() {
            if obj.contains_key("one_time_token") {
                obj.insert(
                    "one_time_token".to_string(),
                    Value::String(REDACTED_SENTINEL.to_string()),
                );
            }
            if obj.contains_key("ksm_config") {
                obj.insert(
                    "ksm_config".to_string(),
                    Value::String(REDACTED_SENTINEL.to_string()),
                );
            }
        }
        redacted_live_boot = Some(safe_boot);
    } else if let Some(ref out_p) = args.config_out {
        let yaml = serde_yaml::to_string(&ksm_doc).unwrap_or_default();
        if let Err(e) = write_text_output(Some(out_p), &yaml, args.dry_run) {
            return emit_err(&e);
        }
    }

    let mut summary = json!({
        "ok": true,
        "provider": provider,
        "dry_run": args.dry_run,
        "app_uid_ref": app_ref,
        "manifest": ksm_doc,
    });
    if let (Some(lb), Some(obj)) = (redacted_live_boot, summary.as_object_mut()) {
        obj.insert("bootstrap".to_string(), lb);
    }
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&summary).unwrap_or_default());
    } else {
        println!(
            "bootstrap-ksm: prepared '{}' ({})",
            redact_str(&args.app_name),
            if args.dry_run { "dry-run" } else { "ready" }
        );
    }
    EXIT_OK
}

pub fn cmd_run_commander(args: &RunCommanderArgs, provider: &str) -> u8 {
    let joined = redact_str(&args.command.join(" "));
    if !provider.eq_ignore_ascii_case("mock") {
        let err = KmError::capability(
            "raw Commander shell pass-through is disabled in pure-Rust keeper-sdk mode",
            Some("use first-class `keeper-manifest` subcommands or `--provider mock`".to_string()),
        );
        return emit_err(&err);
    }
    let out = json!({
        "ok": true,
        "provider": "mock",
        "sanitize_uids": args.sanitize_uids,
        "command": joined,
        "engine": "keeper-sdk-rust-mock",
    });
    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!("mock keeper-run: {joined}");
    }
    EXIT_OK
}

pub fn cmd_migrate(args: &MigrateArgs) -> u8 {
    match &args.command {
        MigrateSubcommand::FromEnv {
            path,
            output,
            folder_ref,
            dry_run,
            ..
        } => match read_manifest_text_safe(path)
            .and_then(|t| migrate_from_env(&t, folder_ref.as_deref()))
        {
            Ok((yaml, _)) => match write_text_output(output.as_deref(), &yaml, *dry_run) {
                Ok(()) => EXIT_OK,
                Err(e) => emit_err(&e),
            },
            Err(e) => emit_err(&e),
        },
        MigrateSubcommand::From1password {
            input_path,
            output,
            allow_plaintext_output,
            dry_run,
            ..
        } => finish_migration(
            read_manifest_text_safe(input_path).and_then(|t| migrate_from_1password(&t)),
            output.as_deref(),
            *allow_plaintext_output,
            *dry_run,
        ),
        MigrateSubcommand::FromVault {
            input_path,
            output,
            allow_plaintext_output,
            dry_run,
            mock,
            ..
        } => {
            let res = if let Some(p) = input_path {
                read_manifest_text_safe(p).and_then(|t| migrate_from_hashicorp_vault(&t))
            } else if *mock {
                migrate_from_hashicorp_vault(r#"{"data":{"data":{"username":"admin"}}}"#)
            } else {
                Err(KmError::manifest("migrate from-vault requires --input <JSON> or --mock"))
            };
            finish_migration(res, output.as_deref(), *allow_plaintext_output, *dry_run)
        }
        MigrateSubcommand::FromK8s {
            path,
            output,
            allow_plaintext_output,
            dry_run,
            ..
        } => finish_migration(
            read_manifest_text_safe(path).and_then(|t| migrate_from_k8s_secret(&t)),
            output.as_deref(),
            *allow_plaintext_output,
            *dry_run,
        ),
        MigrateSubcommand::FromAws {
            input_path,
            output,
            allow_plaintext_output,
            dry_run,
            mock,
            ..
        } => {
            let res = if let Some(p) = input_path {
                read_manifest_text_safe(p).and_then(|t| migrate_from_cloud_secrets("aws", &t))
            } else if *mock {
                migrate_from_cloud_secrets("aws", r#"{"SecretList":[{"Name":"prod/db"}]}"#)
            } else {
                Err(KmError::manifest("migrate from-aws requires --input <JSON> or --mock"))
            };
            finish_migration(res, output.as_deref(), *allow_plaintext_output, *dry_run)
        }
        MigrateSubcommand::FromAzure {
            input_path,
            output,
            allow_plaintext_output,
            dry_run,
            ..
        } => {
            let Some(p) = input_path else {
                return emit_err(&KmError::manifest("migrate from-azure requires --input <JSON>"));
            };
            finish_migration(
                read_manifest_text_safe(p).and_then(|t| migrate_from_cloud_secrets("azure", &t)),
                output.as_deref(),
                *allow_plaintext_output,
                *dry_run,
            )
        }
        MigrateSubcommand::FromGcp {
            input_path,
            output,
            allow_plaintext_output,
            dry_run,
            ..
        } => {
            let Some(p) = input_path else {
                return emit_err(&KmError::manifest("migrate from-gcp requires --input <JSON>"));
            };
            finish_migration(
                read_manifest_text_safe(p).and_then(|t| migrate_from_cloud_secrets("gcp", &t)),
                output.as_deref(),
                *allow_plaintext_output,
                *dry_run,
            )
        }
        MigrateSubcommand::FromCyberark {
            server,
            input_path,
            username,
            folder_mode,
            shared_folder,
            safe_filter,
            dry_run,
            output_path,
            emit_json,
            ..
        } => {
            let res = if let Some(p) = input_path {
                read_manifest_text_safe(p).and_then(|t| migrate_from_cyberark(&t))
            } else if let Some(host) = server {
                build_cyberark_import_proposal(
                    host,
                    username.as_deref(),
                    shared_folder.as_deref(),
                    safe_filter.as_deref(),
                    Some(folder_mode.as_str()),
                    *dry_run,
                    true,
                    30,
                )
            } else {
                Err(KmError::manifest(format!(
                    "migrate from-cyberark requires --input or --server (delegated: {CYBERARK_DELEGATED_COMMAND})"
                )))
            };
            match res {
                Ok((yaml, mut summary)) => {
                    if let Some(obj) = summary.as_object_mut() {
                        obj.insert(
                            "delegated_command".to_string(),
                            json!(CYBERARK_DELEGATED_COMMAND),
                        );
                    }
                    if *emit_json {
                        println!("{}", serde_json::to_string_pretty(&redact_value(&summary)).unwrap_or_default());
                        return EXIT_OK;
                    }
                    match write_text_output(output_path.as_deref(), &redact_yaml_document(&yaml), *dry_run) {
                        Ok(()) => EXIT_OK,
                        Err(e) => emit_err(&e),
                    }
                }
                Err(e) => emit_err(&e),
            }
        }
        MigrateSubcommand::FromKeeperSs {
            findings_file,
            output,
            emit_json,
            ..
        } => match read_manifest_text_safe(findings_file).and_then(|t| migrate_from_keeper_ss(&t)) {
            Ok((yaml, summary)) => {
                if *emit_json {
                    println!("{}", serde_json::to_string_pretty(&redact_value(&summary)).unwrap_or_default());
                    return EXIT_OK;
                }
                let safe_yaml = redact_yaml_document(&yaml);
                match write_text_output(output.as_deref(), &safe_yaml, false) {
                    Ok(()) => EXIT_OK,
                    Err(e) => emit_err(&e),
                }
            }
            Err(e) => emit_err(&e),
        },
    }
}

fn redact_yaml_document(yaml: &str) -> String {
    if km_schema::check_yaml_alias_budget(yaml).is_err() {
        return redact_str(yaml);
    }
    match serde_yaml::from_str::<Value>(yaml) {
        Ok(val) if km_schema::check_value_nesting_depth(&val, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_ok() => {
            serde_yaml::to_string(&redact_value(&val)).unwrap_or_else(|_| redact_str(yaml))
        }
        _ => redact_str(yaml),
    }
}

fn finish_migration(
    res: Result<(String, Value), KmError>,
    output: Option<&Path>,
    allow_plaintext_output: bool,
    dry_run: bool,
) -> u8 {
    match res {
        Ok((yaml, _)) => {
            let safe_yaml = if allow_plaintext_output {
                yaml
            } else {
                redact_yaml_document(&yaml)
            };
            let write_res = if allow_plaintext_output && output.is_some() {
                write_secret_text_output(output, &safe_yaml, dry_run)
            } else {
                write_text_output(output, &safe_yaml, dry_run)
            };
            match write_res {
                Ok(()) => EXIT_OK,
                Err(e) => emit_err(&e),
            }
        }
        Err(e) => emit_err(&e),
    }
}

pub fn cmd_generate_compose(args: &GenerateComposeArgs) -> u8 {
    let doc = match load_raw_value(&args.manifest_path) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let mut rendered = match generate_docker_compose(&doc) {
        Ok(s) => s,
        Err(e) => return emit_err(&e),
    };
    if args.service != "app" {
        rendered = rendered.replacen("  app:\n", &format!("  {}:\n", args.service), 1);
    }
    if args.dry_run {
        print!("{rendered}");
        return EXIT_OK;
    }
    match write_text_output(Some(&args.output_path), &rendered, false) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

pub fn cmd_generate_k8s_externalsecret(args: &GenerateK8sExternalsecretArgs) -> u8 {
    let doc = match load_raw_value(&args.manifest_path) {
        Ok(v) => v,
        Err(e) => return emit_err(&e),
    };
    let mut rendered = match generate_k8s_externalsecret(&doc, &args.store_name, &args.namespace) {
        Ok(s) => s,
        Err(e) => return emit_err(&e),
    };
    if args.refresh_interval != "1h" {
        rendered = rendered.replacen(
            "refreshInterval: 1h",
            &format!("refreshInterval: {}", args.refresh_interval),
            1,
        );
    }
    if args.dry_run {
        print!("{rendered}");
        return EXIT_OK;
    }
    match write_text_output(Some(&args.output_path), &rendered, false) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

pub fn cmd_generate_workflow(args: &GenerateWorkflowArgs) -> u8 {
    let rendered = match generate_ci_workflow(&args.platform, &args.manifest_path) {
        Ok(s) => s,
        Err(e) => return emit_err(&e),
    };
    if args.dry_run {
        print!("{rendered}");
        return EXIT_OK;
    }
    match write_text_output(args.output_path.as_deref(), &rendered, false) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

pub async fn cmd_live_smoke(
    args: &LiveSmokeArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let (family, plan, warnings) = match evaluate_manifest_for_ci(
        Some(&args.manifest_path),
        &[],
        false,
        None,
        provider,
        kpr_cfg,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => return emit_err(&e),
    };

    let expected_prefix = args.schema_family.trim_end_matches(".v1");
    if !family.starts_with(expected_prefix) {
        eprintln!(
            "error: manifest schema '{family}' does not match --schema-family '{}'",
            args.schema_family
        );
        return EXIT_CHANGES_OR_SCHEMA;
    }

    let plan_val = redact_value(&plan.to_json_value(false));
    let canonical = canonical_json_string(&plan_val);
    let mut hasher = Sha256::new();
    hasher.update(canonical.as_bytes());
    let plan_sha256 = hex::encode(hasher.finalize());

    let summary = json!({
        "schema_family": family,
        "schema_version": args.schema_version,
        "provider": provider,
        "dry_run": args.dry_run,
        "ksm_record_uid": redact_str(&args.ksm_record_uid),
        "plan_sha256": plan_sha256,
        "lock_warnings": warnings,
        "plan": plan_val,
    });
    let receipt = build_receipt(
        "live_smoke",
        &json!({ "manifest": redact_str(&args.manifest_path.to_string_lossy()) }),
        &summary,
    );
    let evidence = json!({
        "ok": true,
        "generated_at": utc_timestamp(),
        "evidence": summary,
        "receipt": receipt,
    });
    let pretty = serde_json::to_string_pretty(&evidence).unwrap_or_default();

    if args.dry_run {
        println!("{pretty}");
        return EXIT_OK;
    }
    match write_text_output(Some(&args.evidence_out), &pretty, false) {
        Ok(()) => EXIT_OK,
        Err(e) => emit_err(&e),
    }
}

// ============================================================================
// Wave P2 SDK Surface: `one-time-share`, `trash`, `record-history`, `epm`
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SdkSurfaceProvider {
    Mock,
    LiveKpr,
}

fn emit_surface_error(msg: &str, code: u8, as_json: bool) -> u8 {
    let clean = redact_str(msg);
    eprintln!("error: {clean}");
    if as_json {
        let payload = json!({
            "ok": false,
            "error": clean,
            "exit_code": code,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    }
    code
}

fn emit_surface_km_error(err: &KmError, as_json: bool) -> u8 {
    emit_surface_error(&err.format_with_hint(), err.exit_code() as u8, as_json)
}

fn resolve_sdk_surface_provider(provider: &str, as_json: bool) -> Result<SdkSurfaceProvider, u8> {
    match provider.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(SdkSurfaceProvider::Mock),
        "kpr" | "commander" => Ok(SdkSurfaceProvider::LiveKpr),
        "service" => Err(emit_surface_error(
            "provider 'service' is not implemented in CLI mode; use --provider kpr or --provider mock",
            EXIT_CAPABILITY,
            as_json,
        )),
        other => Err(emit_surface_error(
            &format!(
                "Invalid value for '--provider': '{other}' is not one of 'mock', 'commander', 'kpr', 'service'."
            ),
            EXIT_CHANGES_OR_SCHEMA,
            as_json,
        )),
    }
}

/// Parse an OTS expiration string (`"30m"` -> `1800`, `"1h"` -> `3600`, `"24h"` -> `86400`,
/// `"7d"` -> `604800`, or raw integer seconds). `--expire-secs` overrides `--expire`.
pub fn parse_ots_expire_secs(expire: &str, expire_secs: Option<i64>) -> Result<i64, KmError> {
    if let Some(secs) = expire_secs {
        if secs <= 0 {
            return Err(KmError::schema(format!(
                "--expire-secs must be a positive integer (got {secs})"
            )));
        }
        return Ok(secs);
    }

    let raw = expire.trim().to_ascii_lowercase();
    if raw.is_empty() {
        return Err(KmError::schema("--expire must not be empty"));
    }
    if let Ok(secs) = raw.parse::<i64>() {
        if secs <= 0 {
            return Err(KmError::schema(format!(
                "--expire seconds must be positive (got {secs})"
            )));
        }
        return Ok(secs);
    }

    let (num_part, multiplier) = if let Some(n) = raw.strip_suffix("min") {
        (n, 60_i64)
    } else if let Some(n) = raw.strip_suffix("hr") {
        (n, 3600_i64)
    } else if let Some(n) = raw.strip_suffix('s') {
        (n, 1_i64)
    } else if let Some(n) = raw.strip_suffix('m') {
        (n, 60_i64)
    } else if let Some(n) = raw.strip_suffix('h') {
        (n, 3600_i64)
    } else if let Some(n) = raw.strip_suffix('d') {
        (n, 86_400_i64)
    } else if let Some(n) = raw.strip_suffix('w') {
        (n, 604_800_i64)
    } else {
        return Err(KmError::schema(format!(
            "unsupported --expire duration '{expire}'; expected e.g. '30m', '1h', '24h', '7d', or positive seconds"
        )));
    };

    let count: i64 = num_part.trim().parse().map_err(|_| {
        KmError::schema(format!(
            "invalid numeric prefix in --expire duration '{expire}'"
        ))
    })?;
    if count <= 0 {
        return Err(KmError::schema(format!(
            "--expire duration must be positive (got '{expire}')"
        )));
    }
    count
        .checked_mul(multiplier)
        .ok_or_else(|| KmError::schema(format!("--expire duration '{expire}' overflows i64")))
}

pub async fn cmd_one_time_share(
    args: &OneTimeShareArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        OneTimeShareSubcommand::List { record, as_json } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let shares = match mode {
                SdkSurfaceProvider::Mock => vec![OtsShareEntry {
                    record_uid: record.clone(),
                    name: "mock-ots-link".to_string(),
                    share_id: format!("mock_share_{record}"),
                    created_on_ms: 1_760_000_000_000,
                    first_access_ms: 0,
                    last_access_ms: 0,
                    expire_on_ms: 1_760_003_600_000,
                    first_access_expire_on_ms: 0,
                    editable: false,
                    accessed: false,
                    self_destruct: true,
                    status: "active".to_string(),
                }],
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr.ots_list(record).await {
                        Ok(list) => list,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };

            if *as_json {
                let payload = json!({
                    "record_uid": redact_str(record),
                    "count": shares.len(),
                    "shares": shares,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "one-time-share list ({}): {} share(s)",
                    redact_str(record),
                    shares.len()
                );
                for s in &shares {
                    println!(
                        "  {} [{}] name={} editable={} self_destruct={}",
                        redact_str(&s.share_id),
                        redact_str(&s.status),
                        redact_str(&s.name),
                        s.editable,
                        s.self_destruct
                    );
                }
            }
            EXIT_OK
        }
        OneTimeShareSubcommand::Create {
            record,
            expire,
            expire_secs,
            name,
            editable,
            self_destruct,
            reveal,
            as_json,
        } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let resolved_secs = match parse_ots_expire_secs(expire, *expire_secs) {
                Ok(s) => s,
                Err(e) => return emit_surface_km_error(&e, *as_json),
            };
            let entry = match mode {
                SdkSurfaceProvider::Mock => {
                    let now_ms = chrono::Utc::now().timestamp_millis();
                    let exp_ms = now_ms.saturating_add(resolved_secs.saturating_mul(1000));
                    OtsCreatedEntry::new(
                        record.clone(),
                        name.clone(),
                        exp_ms,
                        *editable,
                        *self_destruct,
                        "https://keepersecurity.com/vault/share/#ots_demo_fragment_reveal_only"
                            .to_string(),
                        "https://keepersecurity.com/vault/share/#[REDACTED]".to_string(),
                    )
                }
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr
                        .ots_create(
                            record,
                            resolved_secs,
                            name.as_deref(),
                            *editable,
                            *self_destruct,
                        )
                        .await
                    {
                        Ok(c) => c,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };

            let emitted_url = if *reveal {
                entry.secret_url.as_str()
            } else {
                entry.masked_url.as_str()
            };

            if *as_json {
                let payload = json!({
                    "record_uid": redact_str(&entry.record_uid),
                    "name": entry.name.as_deref().map(redact_str),
                    "expire_secs": resolved_secs,
                    "expire_on_ms": entry.expire_on_ms,
                    "editable": entry.editable,
                    "self_destruct": entry.self_destruct,
                    "masked_url": entry.masked_url,
                    "url": emitted_url,
                    "revealed": *reveal,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "one-time-share created ({}): {} (revealed={})",
                    redact_str(&entry.record_uid),
                    emitted_url,
                    reveal
                );
            }
            EXIT_OK
        }
        OneTimeShareSubcommand::Remove {
            record,
            share_id,
            as_json,
        } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            if mode == SdkSurfaceProvider::LiveKpr {
                let kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_surface_km_error(&e, *as_json),
                };
                if let Err(e) = kpr.ots_remove(record, share_id).await {
                    return emit_surface_km_error(&e, *as_json);
                }
            }
            if *as_json {
                let payload = json!({
                    "ok": true,
                    "record_uid": redact_str(record),
                    "share_id": redact_str(share_id),
                    "removed": true,
                    "status": "ok",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "one-time-share removed: share={} record={}",
                    redact_str(share_id),
                    redact_str(record)
                );
            }
            EXIT_OK
        }
    }
}

pub async fn cmd_trash(
    args: &TrashArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        TrashSubcommand::List { as_json } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let records = match mode {
                SdkSurfaceProvider::Mock => vec![TrashRecordEntry {
                    uid: "mock_trash_rec_01".to_string(),
                    title: "Deleted Demo Login".to_string(),
                    record_type: "login".to_string(),
                    deleted_at: 1_760_000_000_000,
                    revision: 2,
                    restorable: true,
                }],
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr.trash_list().await {
                        Ok(list) => list,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };
            if *as_json {
                let payload = json!({
                    "count": records.len(),
                    "records": records,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!("trash list: {} deleted record(s)", records.len());
                for r in &records {
                    println!(
                        "  {} ({}) {} restorable={}",
                        redact_str(&r.uid),
                        redact_str(&r.record_type),
                        redact_str(&r.title),
                        r.restorable
                    );
                }
            }
            EXIT_OK
        }
        TrashSubcommand::Restore { uids, as_json } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let restored = match mode {
                SdkSurfaceProvider::Mock => uids.clone(),
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr.trash_restore(uids).await {
                        Ok(list) => list,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };
            if *as_json {
                let payload = json!({
                    "ok": true,
                    "restored_count": restored.len(),
                    "restored_uids": restored,
                    "status": "ok",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!("trash restore: restored {} record(s)", restored.len());
            }
            EXIT_OK
        }
        TrashSubcommand::Purge {
            uid,
            all,
            auto_approve,
            dry_run,
            as_json,
        } => {
            let clean_uid = uid.as_deref().map(str::trim).filter(|s| !s.is_empty());
            if clean_uid.is_some() == *all {
                return emit_surface_error(
                    "trash purge requires exactly one of <UID> or --all",
                    EXIT_CHANGES_OR_SCHEMA,
                    *as_json,
                );
            }
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            if !*dry_run && !*auto_approve {
                return emit_surface_error(
                    "trash purge is irreversible; pass --auto-approve (or --yes) to confirm, or --dry-run to preview",
                    EXIT_CONFLICT,
                    *as_json,
                );
            }

            if !*dry_run && mode == SdkSurfaceProvider::LiveKpr {
                let kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_surface_km_error(&e, *as_json),
                };
                let res = if *all {
                    kpr.trash_purge_all().await
                } else if let Some(u) = clean_uid {
                    kpr.trash_purge_record(u).await
                } else {
                    Ok(())
                };
                if let Err(e) = res {
                    return emit_surface_km_error(&e, *as_json);
                }
            }

            let scope = if *all { "all" } else { "single" };
            if *as_json {
                let payload = json!({
                    "ok": true,
                    "scope": scope,
                    "uid": clean_uid.map(redact_str),
                    "all": *all,
                    "dry_run": *dry_run,
                    "purged": !*dry_run,
                    "status": if *dry_run { "dry_run" } else { "ok" },
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else if *dry_run {
                println!(
                    "trash purge (dry-run): scope={} uid={}",
                    scope,
                    clean_uid.map(redact_str).unwrap_or_else(|| "*".to_string())
                );
            } else {
                println!(
                    "trash purge: purged scope={} uid={}",
                    scope,
                    clean_uid.map(redact_str).unwrap_or_else(|| "*".to_string())
                );
            }
            EXIT_OK
        }
        TrashSubcommand::NsfList { as_json } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let entries = match mode {
                SdkSurfaceProvider::Mock => vec![NsfTrashEntry {
                    uid: "mock_nsf_item_01".to_string(),
                    kind: "record".to_string(),
                    title: Some("Deleted Shared File".to_string()),
                    deleted_at: 1_760_000_000_000,
                    source_folder_uid: Some("mock_shared_folder_01".to_string()),
                }],
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr.nsf_trash_list().await {
                        Ok(list) => list,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };
            if *as_json {
                let payload = json!({
                    "count": entries.len(),
                    "entries": entries,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!("trash nsf-list: {} Keeper Drive item(s)", entries.len());
                for e in &entries {
                    println!(
                        "  {} [{}] title={}",
                        redact_str(&e.uid),
                        redact_str(&e.kind),
                        e.title.as_deref().map(redact_str).unwrap_or_default()
                    );
                }
            }
            EXIT_OK
        }
        TrashSubcommand::NsfRestore {
            record_uid,
            to_folder,
            as_json,
        } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            if mode == SdkSurfaceProvider::LiveKpr {
                let kpr = match KprProvider::connect(kpr_cfg).await {
                    Ok(p) => p,
                    Err(e) => return emit_surface_km_error(&e, *as_json),
                };
                if let Err(e) = kpr
                    .nsf_trash_restore(record_uid, to_folder.as_deref())
                    .await
                {
                    return emit_surface_km_error(&e, *as_json);
                }
            }
            if *as_json {
                let payload = json!({
                    "ok": true,
                    "record_uid": redact_str(record_uid),
                    "to_folder": to_folder.as_deref().map(redact_str),
                    "restored": true,
                    "status": "ok",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "trash nsf-restore: restored {} to_folder={}",
                    redact_str(record_uid),
                    to_folder
                        .as_deref()
                        .map(redact_str)
                        .unwrap_or_else(|| "original".to_string())
                );
            }
            EXIT_OK
        }
    }
}

async fn run_record_history_list(
    record_uid: &str,
    as_json: bool,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let mode = match resolve_sdk_surface_provider(provider, as_json) {
        Ok(m) => m,
        Err(code) => return code,
    };
    let revisions = match mode {
        SdkSurfaceProvider::Mock => vec![
            RecordRevisionEntry {
                uid: record_uid.to_string(),
                version: 1,
                revision: 100,
                current: false,
                modified_ms: Some(1_760_000_000_000),
                title: Some("Initial Record Revision".to_string()),
                record_type: Some("login".to_string()),
                decrypted: true,
            },
            RecordRevisionEntry {
                uid: record_uid.to_string(),
                version: 2,
                revision: 105,
                current: true,
                modified_ms: Some(1_760_003_600_000),
                title: Some("Current Record Revision".to_string()),
                record_type: Some("login".to_string()),
                decrypted: true,
            },
        ],
        SdkSurfaceProvider::LiveKpr => {
            let kpr = match KprProvider::connect(kpr_cfg).await {
                Ok(p) => p,
                Err(e) => return emit_surface_km_error(&e, as_json),
            };
            match kpr.record_history_list(record_uid).await {
                Ok(revs) => revs,
                Err(e) => return emit_surface_km_error(&e, as_json),
            }
        }
    };

    if as_json {
        let payload = json!({
            "record_uid": redact_str(record_uid),
            "count": revisions.len(),
            "revisions": revisions,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        println!(
            "record-history ({}): {} revision(s)",
            redact_str(record_uid),
            revisions.len()
        );
        for r in &revisions {
            println!(
                "  v{} (rev={}) current={} title={}",
                r.version,
                r.revision,
                r.current,
                r.title.as_deref().map(redact_str).unwrap_or_default()
            );
        }
    }
    EXIT_OK
}

pub async fn cmd_record_history(
    args: &RecordHistoryArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        RecordHistorySubcommand::List {
            record_uid,
            as_json,
        } => run_record_history_list(record_uid, *as_json, provider, kpr_cfg).await,
        RecordHistorySubcommand::Revert {
            record_uid,
            version,
            auto_approve,
            dry_run,
            as_json,
        } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            if !*dry_run && !*auto_approve {
                return emit_surface_error(
                    "record-history revert mutates Vault state; pass --auto-approve (or --yes) to confirm, or --dry-run to preview",
                    EXIT_CONFLICT,
                    *as_json,
                );
            }
            if *dry_run {
                if *as_json {
                    let payload = json!({
                        "ok": true,
                        "record_uid": redact_str(record_uid),
                        "target_version": *version,
                        "dry_run": true,
                        "reverted": false,
                        "status": "dry_run",
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    println!(
                        "record-history revert (dry-run): {} -> v{}",
                        redact_str(record_uid),
                        version
                    );
                }
                return EXIT_OK;
            }

            let reverted = match mode {
                SdkSurfaceProvider::Mock => RecordRevisionEntry {
                    uid: record_uid.clone(),
                    version: *version,
                    revision: 106,
                    current: true,
                    modified_ms: Some(chrono::Utc::now().timestamp_millis()),
                    title: Some("Reverted Record".to_string()),
                    record_type: Some("login".to_string()),
                    decrypted: true,
                },
                SdkSurfaceProvider::LiveKpr => {
                    let kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    match kpr.record_history_revert(record_uid, *version).await {
                        Ok(entry) => entry,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };

            if *as_json {
                let payload = json!({
                    "ok": true,
                    "record_uid": redact_str(record_uid),
                    "target_version": *version,
                    "dry_run": false,
                    "reverted": true,
                    "revision": reverted,
                    "status": "ok",
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload).unwrap_or_default()
                );
            } else {
                println!(
                    "record-history revert: {} reverted to v{} (rev={})",
                    redact_str(record_uid),
                    reverted.version,
                    reverted.revision
                );
            }
            EXIT_OK
        }
    }
}

pub async fn cmd_epm(
    args: &EpmArgs,
    provider: &str,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    match &args.command {
        EpmSubcommand::Status { target_mc, as_json } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            let status_val = match mode {
                SdkSurfaceProvider::Mock => json!({
                    "watchlists": [],
                    "policies": [],
                    "approvers": [],
                    "audit_config": null,
                    "deployments": [
                        {
                            "deployment_uid": "mock_epm_dep_01",
                            "uid_ref": "corp-macs",
                            "name": "corp-macs",
                            "disabled": false,
                            "enabled": true,
                        }
                    ],
                    "agents": [
                        {
                            "agent_uid": "mock_epm_agent_01",
                            "uid_ref": "macbook-01",
                            "machine_id": "macbook-01",
                            "deployment_uid": "mock_epm_dep_01",
                            "disabled": false,
                            "enabled": true,
                        }
                    ],
                    "approvals": [],
                    "collection_links": [],
                }),
                SdkSurfaceProvider::LiveKpr => {
                    let base_kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    let kpr = if let Some(ref tmc) = target_mc {
                        let tc_val = tmc
                            .trim()
                            .parse::<i64>()
                            .map(Value::from)
                            .unwrap_or_else(|_| Value::String(tmc.trim().to_string()));
                        match base_kpr.with_target_mc(&tc_val).await {
                            Ok(mc) => mc,
                            Err(e) => return emit_surface_km_error(&e, *as_json),
                        }
                    } else {
                        base_kpr
                    };
                    match kpr.epm_inspect().await {
                        Ok(v) => v,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };

            let redacted = redact_value(&status_val);
            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&redacted).unwrap_or_default()
                );
            } else {
                let dep_cnt = redacted
                    .get("deployments")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let ag_cnt = redacted
                    .get("agents")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let pol_cnt = redacted
                    .get("policies")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                let app_cnt = redacted
                    .get("approvals")
                    .and_then(Value::as_array)
                    .map(Vec::len)
                    .unwrap_or(0);
                println!(
                    "epm status: policies={} deployments={} agents={} approvals={}",
                    pol_cnt, dep_cnt, ag_cnt, app_cnt
                );
            }
            EXIT_OK
        }
        EpmSubcommand::Approval {
            action,
            approval_uids,
            target_mc,
            dry_run,
            auto_approve,
            as_json,
        } => {
            let mode = match resolve_sdk_surface_provider(provider, *as_json) {
                Ok(m) => m,
                Err(code) => return code,
            };
            if !*dry_run && !*auto_approve {
                return emit_surface_error(
                    "epm approval mutates PEDM approval state; pass --auto-approve (or --yes) to confirm, or --dry-run to preview",
                    EXIT_CONFLICT,
                    *as_json,
                );
            }
            if *dry_run {
                let payload = json!({
                    "ok": true,
                    "action": action,
                    "count": approval_uids.len(),
                    "approval_uids": approval_uids,
                    "dry_run": true,
                    "status": "dry_run",
                });
                if *as_json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).unwrap_or_default()
                    );
                } else {
                    println!(
                        "epm approval (dry-run): action={} count={}",
                        action,
                        approval_uids.len()
                    );
                }
                return EXIT_OK;
            }

            let out = match mode {
                SdkSurfaceProvider::Mock => json!({
                    "action": action,
                    "count": approval_uids.len(),
                    "approval_uids": approval_uids,
                    "status": "ok",
                }),
                SdkSurfaceProvider::LiveKpr => {
                    let base_kpr = match KprProvider::connect(kpr_cfg).await {
                        Ok(p) => p,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    };
                    let kpr = if let Some(ref tmc) = target_mc {
                        let tc_val = tmc
                            .trim()
                            .parse::<i64>()
                            .map(Value::from)
                            .unwrap_or_else(|_| Value::String(tmc.trim().to_string()));
                        match base_kpr.with_target_mc(&tc_val).await {
                            Ok(mc) => mc,
                            Err(e) => return emit_surface_km_error(&e, *as_json),
                        }
                    } else {
                        base_kpr
                    };
                    match kpr.epm_act_approval(action, approval_uids).await {
                        Ok(v) => v,
                        Err(e) => return emit_surface_km_error(&e, *as_json),
                    }
                }
            };
            let redacted = redact_value(&out);
            if *as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&redacted).unwrap_or_default()
                );
            } else {
                println!(
                    "epm approval: action={} count={} status=ok",
                    action,
                    approval_uids.len()
                );
            }
            EXIT_OK
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;

    #[test]
    fn doctor_orient_shim_info_and_workflow_gen_succeed() {
        assert_eq!(
            cmd_doctor(
                &DoctorArgs {
                    as_json: true,
                    strict: false,
                },
                "mock",
                &KprConnectConfig::default(),
            ),
            EXIT_OK
        );
        assert_eq!(cmd_orient(&OrientArgs { as_json: true }), EXIT_OK);
        assert_eq!(
            cmd_shim_info(&ShimInfoArgs {
                output_contract_version: Some("1.1".to_string()),
            }),
            EXIT_OK
        );
        assert_eq!(
            cmd_shim_info(&ShimInfoArgs {
                output_contract_version: Some("9.9".to_string()),
            }),
            EXIT_CHANGES_OR_SCHEMA
        );
        assert_eq!(
            cmd_generate_workflow(&GenerateWorkflowArgs {
                platform: "github".to_string(),
                manifest_path: "keeper.yaml".to_string(),
                output_path: None,
                dry_run: true,
            }),
            EXIT_OK
        );
    }

    #[tokio::test]
    async fn seal_migrate_snapshot_and_ci_check_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let env_file = dir.path().join(".env");
        std::fs::write(&env_file, "DB_PASS=supersecret\n").expect("write .env");

        let migrated_yaml = dir.path().join("migrated.yaml");
        assert_eq!(
            cmd_migrate(&MigrateArgs {
                command: MigrateSubcommand::FromEnv {
                    path: env_file,
                    output: Some(migrated_yaml.clone()),
                    folder_ref: None,
                    allow_plaintext_output: false,
                    dry_run: false,
                    allow_partial: false,
                },
            }),
            EXIT_OK
        );
        let content = std::fs::read_to_string(&migrated_yaml).expect("read migrated");
        assert!(!content.contains("supersecret"));

        let sealed_out = dir.path().join("sealed-seed.yaml");
        assert_eq!(
            cmd_seal(&SealArgs {
                manifest_path: migrated_yaml.clone(),
                output: Some(sealed_out.clone()),
                reason: "unit test".to_string(),
                unlock: "gitops".to_string(),
                dry_run: false,
            }),
            EXIT_OK
        );
        assert!(std::fs::read_to_string(&sealed_out)
            .expect("read sealed")
            .contains("sealed: true"));

        let cfg = KprConnectConfig::default();
        let snap_path = dir.path().join("snap.json");
        assert_eq!(
            cmd_snapshot(
                &SnapshotArgs {
                    action: Some(SnapshotSubcommand::Create {
                        output: Some(snap_path.clone()),
                        output_format: "json".to_string(),
                        tenant: Some("acme".to_string()),
                    }),
                    output_format: "json".to_string(),
                    output: None,
                    tenant: None,
                    resource_types: "machine".to_string(),
                },
                "mock",
                &cfg,
            )
            .await,
            EXIT_OK
        );
        assert_eq!(
            cmd_snapshot(
                &SnapshotArgs {
                    action: Some(SnapshotSubcommand::Verify {
                        snapshot_path: snap_path,
                        as_json: true,
                    }),
                    output_format: "json".to_string(),
                    output: None,
                    tenant: None,
                    resource_types: "machine".to_string(),
                },
                "mock",
                &cfg,
            )
            .await,
            EXIT_OK
        );

        assert_eq!(
            cmd_ci_check(
                &CiCheckArgs {
                    manifest_path: Some(migrated_yaml.clone()),
                    include_paths: vec![],
                    allow_delete: false,
                    strict: false,
                    as_json: true,
                    message: false,
                    state_from: Some(migrated_yaml),
                },
                "mock",
                &cfg,
            )
            .await,
            EXIT_OK
        );
    }

    #[test]
    fn seal_quotes_yaml_1_1_scalars_and_pam_ksm_refs_are_scanned_for_scan_and_env() {
        // 1. quote_yaml_1_1_ambiguous_scalars quotes ISO timestamps & YAML 1.1 on/off
        let raw_yaml = "sealed: true\nlock:\n  mode: enforce\n  sealed_at: 2026-11-23T01:48:59Z\noptions:\n  connections: on\n  rotation: off\n  tunneling: on\n";
        let quoted = quote_yaml_1_1_ambiguous_scalars(raw_yaml);
        assert!(quoted.contains("sealed_at: \"2026-11-23T01:48:59Z\""));
        assert!(quoted.contains("connections: \"on\""));
        assert!(quoted.contains("rotation: \"off\""));
        assert!(quoted.contains("tunneling: \"on\""));
        assert!(quoted.contains("sealed: true"));

        // 2. audit_refs_report + collect_secret_lookup_triples + collect_pam_env_ref_pairs
        //    recognize pam-environment.v1 password_ksm_ref, private_key_ksm_ref, passphrase_ksm_ref
        let pam_doc = json!({
            "schema": "pam-environment.v1",
            "name": "pam-ksm-test",
            "users": [
                {
                    "uid_ref": "usr.ksm.win",
                    "title": "Win User",
                    "login": "Administrator",
                    "password_ksm_ref": "KjdbwMcv_LYUn3DGii3rYA:password"
                },
                {
                    "uid_ref": "usr.ksm.ubu",
                    "title": "Ubuntu Key",
                    "login": "ubuntu",
                    "private_key_ksm_ref": "rw_90yE-IsPbd9Puy1Gchg:text:privatePEMKey",
                    "passphrase_ksm_ref": "rw_90yE-IsPbd9Puy1Gchg:password"
                }
            ]
        });
        let rep = audit_refs_report(&pam_doc);
        assert_eq!(rep["summary"]["credential_refs"].as_u64(), Some(3));

        let mut triples = BTreeSet::new();
        collect_secret_lookup_triples(&pam_doc, &mut triples);
        assert_eq!(triples.len(), 3);

        let mut env_pairs = BTreeMap::new();
        collect_pam_env_ref_pairs(&pam_doc, None, &mut env_pairs).unwrap();
        assert_eq!(
            env_pairs.get("USR_KSM_WIN_PASSWORD").map(String::as_str),
            Some(REDACTED_SENTINEL)
        );
        assert_eq!(
            env_pairs.get("USR_KSM_UBU_PRIVATE_KEY").map(String::as_str),
            Some(REDACTED_SENTINEL)
        );
        assert_eq!(
            env_pairs.get("USR_KSM_UBU_PASSPHRASE").map(String::as_str),
            Some(REDACTED_SENTINEL)
        );

        // 3. pam-environment.v1 schema accepts port_forward proxy booleans
        let pam_proxy_doc = json!({
            "schema": "pam-environment.v1",
            "version": "1",
            "name": "pam-proxy-test",
            "resources": [
                {
                    "uid_ref": "res.win.rdp",
                    "type": "pamMachine",
                    "title": "Win RDP",
                    "host": "10.0.0.10",
                    "pam_settings": {
                        "port_forward": {
                            "port": 3389,
                            "reuse_port": true,
                            "use_specified_local_port": false,
                            "local_port": 13389,
                            "allow_keeper_db_proxy": false,
                            "allow_keeper_rdp_proxy": true,
                            "allow_keeper_ssh_proxy": false
                        }
                    }
                }
            ]
        });
        km_schema::validate_manifest_document(&pam_proxy_doc)
            .expect("updated pam-environment.v1 schema must accept port_forward proxy flags");
    }

    #[test]
    fn rt13_precommit_install_hardening() {
        let dir = tempfile::tempdir().expect("tempdir");
        let repo = dir.path().join("repo");
        std::fs::create_dir_all(&repo).expect("mkdir repo");
        let init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .expect("git init");
        assert!(init.success());

        // 1. Default install creates hook mode 0o700 with marker; idempotent reinstall succeeds.
        assert_eq!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);
        let hook = repo.join(".git/hooks/pre-commit");
        let body = std::fs::read_to_string(&hook).expect("read hook");
        assert!(body.contains(KEEPER_MANIFEST_HOOK_MARKER));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&hook).expect("stat hook").permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "hook must be created with mode 0o700");
        }
        assert_eq!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);

        // 2. Remove deletes Keeper hook cleanly.
        assert_eq!(cmd_precommit_install_in(None, true, &repo), EXIT_OK);
        assert!(!hook.exists());

        // 3. Refuses overwriting or removing a non-Keeper existing hook.
        std::fs::write(&hook, "#!/bin/sh\necho custom-hook\n").expect("write custom hook");
        assert_ne!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);
        assert_eq!(
            std::fs::read_to_string(&hook).expect("read custom"),
            "#!/bin/sh\necho custom-hook\n"
        );
        assert_ne!(cmd_precommit_install_in(None, true, &repo), EXIT_OK);
        assert!(hook.exists());
        std::fs::remove_file(&hook).expect("clean custom hook");

        // 4. Rejects external core.hooksPath on default install.
        let outside = dir.path().join("outside_hooks");
        std::fs::create_dir_all(&outside).expect("mkdir outside");
        let set_hp = std::process::Command::new("git")
            .args(["config", "core.hooksPath", &outside.to_string_lossy()])
            .current_dir(&repo)
            .status()
            .expect("git config");
        assert!(set_hp.success());
        assert_ne!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);
        assert!(!outside.join("pre-commit").exists());
        let unset_hp = std::process::Command::new("git")
            .args(["config", "--unset", "core.hooksPath"])
            .current_dir(&repo)
            .status()
            .expect("git config unset");
        assert!(unset_hp.success());

        // 5. Rejects symlinked .git/hooks and symlinked ancestor on --hooks-dir.
        #[cfg(unix)]
        {
            let real_hooks = repo.join(".git/hooks");
            let outside_hook = outside.join("pre-commit");
            std::fs::write(&outside_hook, "#!/bin/sh\necho keep\n").expect("write outside hook");
            std::fs::remove_dir_all(&real_hooks).expect("rm hooks dir");
            std::os::unix::fs::symlink(&outside, &real_hooks).expect("symlink hooks");
            assert_ne!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);
            assert_eq!(
                std::fs::read_to_string(&outside_hook).expect("read outside hook"),
                "#!/bin/sh\necho keep\n"
            );

            // Restore real hooks dir
            std::fs::remove_file(&real_hooks).expect("rm symlink");
            std::fs::create_dir_all(&real_hooks).expect("recreate hooks");

            // Symlinked ancestor via --hooks-dir (non-existent child under symlinked dir)
            let sym_parent = repo.join("sym_parent");
            std::os::unix::fs::symlink(&outside, &sym_parent).expect("symlink parent");
            let nested = sym_parent.join("nested").join("hooks");
            assert_ne!(cmd_precommit_install_in(Some(&nested), false, &repo), EXIT_OK);
            assert!(!outside.join("nested").exists());

            // Symlinked pre-commit hook file itself
            let hook_link = real_hooks.join("pre-commit");
            std::os::unix::fs::symlink(&outside_hook, &hook_link).expect("symlink hook file");
            assert_ne!(cmd_precommit_install_in(None, false, &repo), EXIT_OK);
            assert_ne!(cmd_precommit_install_in(None, true, &repo), EXIT_OK);
            assert_eq!(
                std::fs::read_to_string(&outside_hook).expect("read outside hook"),
                "#!/bin/sh\necho keep\n"
            );
        }
    }

    #[test]
    fn rt54_write_text_output_refuses_symlinks_and_enforces_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("report.json");
        write_text_output(Some(&target), "{\"ok\":true}\n", false).expect("write ok");
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "{\"ok\":true}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "output must be owner-only 0o600");

            // Tightens pre-existing loose 0o644 file
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
            write_text_output(Some(&target), "{\"ok\":2}\n", false).expect("overwrite ok");
            let mode2 = std::fs::symlink_metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode2, 0o600, "atomic overwrite must enforce 0o600");

            // Refuses symlinked output target
            let victim = dir.path().join("victim.txt");
            std::fs::write(&victim, "keep").unwrap();
            let link = dir.path().join("link.json");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            assert!(write_text_output(Some(&link), "pwn", false).is_err());
            assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");

            // Refuses symlinked parent dir
            let out_dir = dir.path().join("outside_dir");
            std::fs::create_dir_all(&out_dir).unwrap();
            let sym_parent = dir.path().join("sym_dir");
            std::os::unix::fs::symlink(&out_dir, &sym_parent).unwrap();
            assert!(write_text_output(Some(&sym_parent.join("out.json")), "pwn", false).is_err());
            assert!(!out_dir.join("out.json").exists());
        }
    }

    #[test]
    fn run_env_denylist_and_child_scrub_cover_ambient_secrets() {
        for blocked in [
            "LD_PRELOAD",
            "LD_DEBUG",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONPATH",
            "PYTHONINSPECT",
            "NODE_OPTIONS",
            "BASH_ENV",
            "BASH_FUNC_foo%%",
            "GIT_SSH_COMMAND",
            "AWS_SECRET_ACCESS_KEY",
            "KEEPER_PASSWORD",
            "KSM_CONFIG",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
        ] {
            assert!(
                is_denylisted_run_env_key(blocked),
                "expected '{blocked}' to be denylisted"
            );
            assert!(
                should_scrub_run_child_env_key(blocked),
                "expected '{blocked}' to be scrubbed from child env"
            );
        }
        assert!(is_denylisted_run_env_key("PATH"));
        assert!(!should_scrub_run_child_env_key("PATH"));
        assert!(!should_scrub_run_child_env_key("HOME"));
        assert!(!should_scrub_run_child_env_key("OPS_PASSWORD"));
    }

    #[test]
    fn env_export_derivation_rejects_dangerous_and_non_ascii_names() {
        for bad in [
            "LD_PRELOAD",
            "GIT_CONFIG_GLOBAL",
            "COMPOSE_FILE",
            "PATH",
            "BASH_ENV",
            "NODE_OPTIONS",
            "PIP_INDEX_URL",
            "UV_INDEX_URL",
            "RUSTFLAGS",
            "EDITOR",
            "\u{ff30}\u{ff21}\u{ff34}\u{ff28}",
        ] {
            let rec = serde_json::json!({ "uid_ref": "r.1", "env_var": bad });
            assert!(
                derive_record_env_key_with_meta(&rec).is_err(),
                "derive_record_env_key_with_meta must reject '{bad}'"
            );
        }
        let pam_doc = serde_json::json!({
            "users": [{
                "uid_ref": "GIT_CONFIG",
                "password_env_ref": "env:SAFE_APP_SECRET"
            }]
        });
        let mut out = BTreeMap::new();
        assert!(collect_pam_env_ref_pairs(&pam_doc, None, &mut out).is_err());

        let good_rec = serde_json::json!({ "uid_ref": "r.1", "env_var": "APP_DB_PASSWORD" });
        assert_eq!(
            derive_record_env_key_with_meta(&good_rec).unwrap().0,
            "APP_DB_PASSWORD"
        );
    }

    #[tokio::test]
    async fn spiffe_jwks_rejects_file_scheme_and_local_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let jwks_path = tmp.path().join("jwks.json");
        std::fs::write(&jwks_path, "{\"keys\":[]}").expect("write");
        let file_url = format!("file://{}", jwks_path.display());
        assert!(fetch_spiffe_jwks_keys(&file_url).await.is_err());
        assert!(fetch_spiffe_jwks_keys("FILE:///etc/passwd").await.is_err());
        assert!(fetch_spiffe_jwks_keys(&jwks_path.to_string_lossy()).await.is_err());
        // Multi-byte UTF-8 where byte offset 7 falls mid-codepoint must return Err, never panic.
        assert!(fetch_spiffe_jwks_keys("éééé").await.is_err());
        assert!(fetch_spiffe_jwks_keys("https://éééé.invalid/jwks").await.is_err());
    }

    #[cfg(unix)]
    #[test]
    fn run_exec_resolution_rejects_repo_relative_and_temp_and_allows_system() {
        use std::os::unix::fs::PermissionsExt;

        let make_exec = |path: &Path| {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let work_b = tmp.path().join("work_b");
        std::fs::create_dir_all(&work_b).unwrap();

        // 1. Sibling-repo PATH stub (outside cwd_roots and isolated from temp_roots)
        let sibling_repo = tmp.path().join("sibling_repo");
        std::fs::create_dir_all(sibling_repo.join(".git")).unwrap();
        let repo_bin = sibling_repo.join("bin");
        let stub = repo_bin.join("kmstub");
        make_exec(&stub);

        let path_with_repo = std::env::join_paths([repo_bin.as_path(), Path::new("/bin")]).unwrap();
        let cwd_roots = collect_run_cwd_roots(Some(&work_b));
        let repo_err = resolve_run_child_executable_with_roots(
            "kmstub",
            Some(path_with_repo.as_os_str()),
            &cwd_roots,
            &[],
        )
        .expect_err("sibling-repo PATH stub must be refused")
        .to_string();
        assert!(
            repo_err.contains("Git checkout"),
            "unexpected sibling-repo error: {repo_err}"
        );

        // Symlink outside repo resolving into sibling repo must also be refused
        let external_dir = tmp.path().join("external_bin");
        std::fs::create_dir_all(&external_dir).unwrap();
        let link = external_dir.join("kmsym");
        std::os::unix::fs::symlink(&stub, &link).unwrap();
        let sym_err = resolve_run_child_executable_with_roots(
            link.to_str().unwrap(),
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            &cwd_roots,
            &[],
        )
        .expect_err("symlink into sibling repo must be refused")
        .to_string();
        assert!(
            sym_err.contains("Git checkout"),
            "unexpected symlink-into-repo error: {sym_err}"
        );

        // 2. Relative PATH entries are stripped (cannot resolve stub) and relative argv[0] refused
        let rel_path_err = resolve_run_child_executable(
            "kmstub",
            Some(std::ffi::OsStr::new("relative/bin:./bin:.")),
            Some(&work_b),
            tmp.path(),
        )
        .expect_err("relative PATH must not resolve stub")
        .to_string();
        assert!(
            rel_path_err.contains("not found"),
            "unexpected relative PATH error: {rel_path_err}"
        );

        let rel_argv_err = resolve_run_child_executable(
            "./relative_stub",
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            Some(&work_b),
            tmp.path(),
        )
        .expect_err("relative executable path must be refused")
        .to_string();
        assert!(
            rel_argv_err.contains("relative"),
            "unexpected relative argv error: {rel_argv_err}"
        );

        // Relative PATH entries are omitted from the sanitized child PATH
        let mixed_path = std::ffi::OsStr::new("./rel:rel/bin:/bin:/usr/bin");
        let sanitized = sanitize_run_exec_path(Some(mixed_path));
        assert_eq!(
            sanitized,
            vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")]
        );

        // 3. Temp-root executable refusal (both direct absolute path and via PATH)
        let temp_bin = tmp.path().join("temp_bin");
        let temp_stub = temp_bin.join("tmpstub");
        make_exec(&temp_stub);
        let temp_abs_err = resolve_run_child_executable(
            temp_stub.to_str().unwrap(),
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            Some(&work_b),
            tmp.path(),
        )
        .expect_err("temp-root absolute executable must be refused")
        .to_string();
        assert!(
            temp_abs_err.contains("temp directory"),
            "unexpected temp-root abs error: {temp_abs_err}"
        );

        let temp_path_err = resolve_run_child_executable(
            "tmpstub",
            Some(temp_bin.as_os_str()),
            Some(&work_b),
            tmp.path(),
        )
        .expect_err("temp-root PATH executable must be refused")
        .to_string();
        assert!(
            temp_path_err.contains("temp directory"),
            "unexpected temp-root PATH error: {temp_path_err}"
        );

        // 4. Trusted positive control: /bin/sh and bare sh on absolute system PATH
        let (abs_ok, _) = resolve_run_child_executable(
            "/bin/sh",
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            Some(&work_b),
            tmp.path(),
        )
        .expect("/bin/sh must be allowed");
        assert_eq!(abs_ok, std::fs::canonicalize("/bin/sh").unwrap());

        let (bare_ok, bare_dirs) = resolve_run_child_executable(
            "sh",
            Some(std::ffi::OsStr::new("./evil:/bin:/usr/bin")),
            Some(&work_b),
            tmp.path(),
        )
        .expect("bare sh on /bin:/usr/bin must be allowed");
        assert_eq!(bare_ok, std::fs::canonicalize("/bin/sh").unwrap());
        assert_eq!(
            bare_dirs,
            vec![PathBuf::from("/bin"), PathBuf::from("/usr/bin")]
        );

        // 5. Homebrew root exemption covers only exact roots under {bin,Cellar,opt}
        assert!(is_homebrew_managed_path(
            Path::new("/opt/homebrew/bin/jq"),
            Path::new("/opt/homebrew")
        ));
        assert!(is_homebrew_managed_path(
            Path::new("/home/linuxbrew/.linuxbrew/Cellar/jq/1.7/bin/jq"),
            Path::new("/home/linuxbrew/.linuxbrew")
        ));
        assert!(is_homebrew_managed_path(
            Path::new("/usr/local/opt/jq/bin/jq"),
            Path::new("/usr/local")
        ));
        assert!(!is_homebrew_managed_path(
            Path::new("/usr/local/share/jq"),
            Path::new("/usr/local")
        ));
        assert!(!is_homebrew_managed_path(
            Path::new("/opt/homebrew/tmp/evil"),
            Path::new("/opt/homebrew")
        ));
        assert!(!is_homebrew_managed_path(
            Path::new("/Users/dev/homebrew/bin/jq"),
            Path::new("/Users/dev/homebrew")
        ));

        // 6. All candidates (including non-Homebrew) reject 0o777 target files and
        // non-sticky 0o777 ancestor directories up to `/`.
        let writable_file_dir = tmp.path().join("safe_dir_writable_file");
        let writable_bin = writable_file_dir.join("loose_tool");
        make_exec(&writable_bin);
        std::fs::set_permissions(&writable_bin, std::fs::Permissions::from_mode(0o777)).unwrap();
        let wfile_err = resolve_run_child_executable_with_roots(
            writable_bin.to_str().unwrap(),
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            &cwd_roots,
            &[],
        )
        .expect_err("0o777 executable must be refused")
        .to_string();
        assert!(
            wfile_err.contains("writable executable"),
            "unexpected 0o777 executable error: {wfile_err}"
        );

        let grand = tmp.path().join("grand_writable");
        let nested_bin_dir = grand.join("mid").join("bin");
        let nested_tool = nested_bin_dir.join("nested_tool");
        make_exec(&nested_tool);
        std::fs::set_permissions(&grand, std::fs::Permissions::from_mode(0o777)).unwrap();
        let wanc_err = resolve_run_child_executable_with_roots(
            nested_tool.to_str().unwrap(),
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            &cwd_roots,
            &[],
        )
        .expect_err("executable under 0o777 grandparent directory must be refused")
        .to_string();
        assert!(
            wanc_err.contains("writable directory"),
            "unexpected 0o777 grandparent error: {wanc_err}"
        );

        // Positive control: tightening grandparent back to 0o755 allows the 0o755 binary.
        std::fs::set_permissions(&grand, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (tight_ok, _) = resolve_run_child_executable_with_roots(
            nested_tool.to_str().unwrap(),
            Some(std::ffi::OsStr::new("/bin:/usr/bin")),
            &cwd_roots,
            &[],
        )
        .expect("0o755 executable under 0o755 ancestors must be allowed when outside temp/cwd/.git");
        assert_eq!(tight_ok, std::fs::canonicalize(&nested_tool).unwrap());
    }
}
