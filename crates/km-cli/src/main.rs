//! `keeper-manifest` pure-Rust CLI backed directly by `keeper-sdk` (`kpr`).

pub mod drift_watch;
pub mod subcommands_extra;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde_json::{json, Map, Value};

use km_core::domains_enterprise_msp::{
    APPLY_ENVELOPE_FAMILY, compute_apply_envelope_plans, ordered_envelope_contexts,
    render_apply_envelope_plan_json,
};
use km_core::{
    ApplyCheckpoint, ApplyOutcome, Change, ChangeKind, Plan, REDACTED_SENTINEL,
    check_plan_against_locks, compute_any_family_plan, compute_ksm_diff,
    compute_vault_attachment_changes, compute_vault_diff, enforce_apply_credential_policy,
    find_plaintext_credentials, has_credential_refs, ksm_apply_order, redact_str, redact_value,
    resolve_document_credential_refs, vault_record_apply_order,
};
use km_provider::{KprConnectConfig, KprProvider, MockProvider};
use km_schema::{
    KSM_FAMILY, KmError, KsmManifestV1, LockIntentMap, VAULT_FAMILY, VaultManifestV1,
    canonicalize_document, check_live_family_supported, dict_merge, extract_lock_intents,
    is_sealed_manifest, parse_raw_manifest_text, read_manifest_text_safe,
    validate_manifest_document,
};

const EXIT_OK: u8 = 0;
const EXIT_GENERIC: u8 = 1;
const EXIT_CHANGES_OR_SCHEMA: u8 = 2;
const EXIT_CONFLICT: u8 = 4;
const EXIT_CAPABILITY: u8 = 5;

const SPEC_FAMILY: &str = "keeper-manifest-spec.v1";
const ONLINE_VALIDATE_FAMILIES: &[&str] = &[
    VAULT_FAMILY,
    "keeper-vault-sharing.v1",
    "pam-environment.v1",
    "msp-environment.v1",
    "keeper-enterprise.v1",
    "rotation-policy.v1",
];
const STANDALONE_LOCAL_LIVE_FAMILIES: &[&str] = &[
    "keeper-k8s-eso.v1",
    "keeper-terraform.v1",
    "ai-token.v1",
    "keeper-ai-policy.v1",
];

#[derive(Debug, Parser)]
#[command(
    name = "keeper-manifest",
    version,
    about = "Declarative Keeper Vault, KSM, PAM, Enterprise & MSP state engine (pure Rust + KPR SDK)"
)]
struct Cli {
    /// Execution provider (`mock`, `commander`, `kpr`, `service`).
    #[arg(
        long,
        global = true,
        env = "KEEPER_MANIFEST_PROVIDER",
        default_value = "mock"
    )]
    provider: String,

    /// Scoped Keeper Vault folder UID for live discovery and writes.
    #[arg(long, global = true, env = "KEEPER_DECLARATIVE_FOLDER")]
    folder_uid: Option<String>,

    /// Optional KSM credentials record UID.
    #[arg(long, global = true, env = "KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")]
    ksm_creds_record_uid: Option<String>,

    /// Optional path to Keeper Secrets Manager client configuration file (`ksm-config.json`).
    #[arg(long, global = true, env = "KEEPER_MANIFEST_KSM_CONFIG")]
    ksm_config: Option<PathBuf>,

    /// Path to KPR session config file (`~/.config/keeper/config.json`).
    #[arg(long, global = true, env = "KEEPER_CONFIG")]
    config: Option<PathBuf>,

    /// Path to Keeper Commander `config.json` (uses `config_lock` + atomic `0600` clone-code persistence).
    #[arg(long, global = true, env = "KEEPER_COMMANDER_CONFIG")]
    commander_config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate JSON Schema, semantic rules, typed models, and dependency graphs.
    Validate {
        /// Manifest YAML/JSON path.
        manifest_path: Option<PathBuf>,

        /// Include and deep-merge additional manifest files.
        #[arg(long = "include")]
        include_paths: Vec<PathBuf>,

        /// Print the canonicalised document.
        #[arg(long)]
        emit_canonical: bool,

        /// Emit validation summary as JSON on stdout.
        #[arg(long = "json")]
        as_json: bool,

        /// Perform live tenant capability/diff checks.
        #[arg(long)]
        online: bool,
    },

    /// Compute an execution plan against the configured provider.
    Plan {
        /// Manifest YAML/JSON path.
        manifest_path: Option<PathBuf>,

        /// Include and deep-merge additional manifest files.
        #[arg(long = "include")]
        include_paths: Vec<PathBuf>,

        /// Allow deleting managed resources omitted from the manifest.
        #[arg(long)]
        allow_delete: bool,

        /// Fail closed (exit 4) when planned deletes exceed this count.
        #[arg(long = "max-deletes")]
        max_deletes: Option<usize>,

        /// Confirm deleting 100% of owned resources when the manifest is empty and --allow-delete is set.
        #[arg(long)]
        allow_empty_delete: bool,

        /// Include human-readable explanation on each planned change.
        #[arg(long)]
        explain: bool,

        /// Emit plan as JSON.
        #[arg(long = "json")]
        as_json: bool,

        /// Emit plan as `table`, `json`, `atlantis`, or `github-comment`.
        #[arg(long = "format")]
        output_format: Option<String>,

        /// Seed `MockProvider` in-memory state from a prior manifest first.
        #[arg(long = "state-from")]
        state_from: Option<PathBuf>,

        /// Context overrides (`name=value`).
        #[arg(long = "context")]
        context_overrides: Vec<String>,

        /// Optional drift webhook URL.
        #[arg(long = "notify-webhook")]
        notify_webhook: Option<String>,

        /// Suppress side-effects (exit codes unchanged).
        #[arg(long)]
        dry_run: bool,

        /// Rehearse mock apply + re-plan convergence in memory and fail if non-zero drift remains.
        #[arg(long)]
        rehearse_convergence: bool,

        /// Write a canonical saved-plan JSON artifact (with `plan_sha256`) for `apply --plan --expected-plan-sha256`.
        #[arg(long = "out")]
        plan_out: Option<PathBuf>,
    },

    /// Show a field-level diff (secrets redacted).
    Diff {
        /// Manifest YAML/JSON path.
        manifest_path: PathBuf,

        /// Allow deleting managed resources omitted from the manifest.
        #[arg(long)]
        allow_delete: bool,

        /// Fail closed (exit 4) when planned deletes exceed this count.
        #[arg(long = "max-deletes")]
        max_deletes: Option<usize>,

        /// Confirm deleting 100% of owned resources when the manifest is empty and --allow-delete is set.
        #[arg(long)]
        allow_empty_delete: bool,

        /// Emit diff as JSON.
        #[arg(long = "json")]
        as_json: bool,

        /// Context overrides (`name=value`).
        #[arg(long = "context")]
        context_overrides: Vec<String>,

        /// Seed `MockProvider` in-memory state from a prior manifest first.
        #[arg(long = "state-from")]
        state_from: Option<PathBuf>,
    },

    /// Apply a manifest against the configured provider.
    Apply {
        /// Manifest YAML/JSON path.
        manifest_path: Option<PathBuf>,

        /// Include and deep-merge additional manifest files.
        #[arg(long = "include")]
        include_paths: Vec<PathBuf>,

        /// Allow deleting managed resources omitted from the manifest.
        #[arg(long)]
        allow_delete: bool,

        /// Fail closed (exit 4) when planned deletes exceed this count.
        #[arg(long = "max-deletes")]
        max_deletes: Option<usize>,

        /// Confirm deleting 100% of owned resources when the manifest is empty and --allow-delete is set.
        #[arg(long)]
        allow_empty_delete: bool,

        /// Skip interactive confirmation prompt.
        #[arg(long, visible_alias = "yes")]
        auto_approve: bool,

        /// Render what would run without mutating.
        #[arg(long)]
        dry_run: bool,

        /// Allow unsealed manifests containing raw credential values.
        #[arg(long)]
        allow_plaintext_credentials: bool,

        /// Seed `MockProvider` in-memory state from a prior manifest first.
        #[arg(long = "state-from")]
        state_from: Option<PathBuf>,

        /// Context overrides (`name=value`).
        #[arg(long = "context")]
        context_overrides: Vec<String>,

        /// Acknowledge applying a sealed seed manifest (`sealed: true` or `*-seed.yaml`).
        #[arg(long)]
        ack_sealed: bool,

        /// Verify post-apply re-plan converges to zero drift.
        #[arg(long)]
        rehearse_convergence: bool,

        /// Emit machine-readable JSON output.
        #[arg(long = "json")]
        as_json: bool,

        /// Saved plan JSON artifact produced by `plan --out <path>` (required with `--expected-plan-sha256` for live `--auto-approve`).
        #[arg(long = "plan")]
        plan_file: Option<PathBuf>,

        /// Approved 64-character hex SHA-256 digest of the canonical saved plan payload (required for live `--auto-approve`).
        #[arg(long = "expected-plan-sha256")]
        expected_plan_sha256: Option<String>,
    },

    /// Continuously or once-off detect PAM/Vault drift and emit SSRF-safe alerts.
    DriftWatch(drift_watch::DriftWatchArgs),

    #[command(flatten)]
    Extra(subcommands_extra::ExtraCommands),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProviderMode {
    Mock,
    LiveKpr,
    ServiceUnsupported,
}

fn parse_provider_mode(raw: &str) -> Result<ProviderMode, KmError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(ProviderMode::Mock),
        "commander" | "kpr" => Ok(ProviderMode::LiveKpr),
        "service" => Ok(ProviderMode::ServiceUnsupported),
        other => Err(KmError::Schema {
            reason: format!(
                "Invalid value for '--provider': '{other}' is not one of 'mock', 'commander', 'kpr', 'service'."
            ),
            next_action: None,
        }),
    }
}

fn is_implicit_mock_provider<I, T>(raw_args: I, env_provider: Option<&std::ffi::OsStr>) -> bool
where
    I: IntoIterator<Item = T>,
    T: AsRef<std::ffi::OsStr>,
{
    if env_provider.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    for arg in raw_args {
        let s = arg.as_ref().to_string_lossy();
        if s == "--" {
            break;
        }
        if s == "--provider" || s.starts_with("--provider=") {
            return false;
        }
    }
    true
}

#[tokio::main]
async fn main() -> ExitCode {
    let implicit_mock = is_implicit_mock_provider(
        std::env::args_os().skip(1),
        std::env::var_os("KEEPER_MANIFEST_PROVIDER").as_deref(),
    );
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() {
                let _ = e.print();
                EXIT_CHANGES_OR_SCHEMA
            } else {
                let _ = e.print();
                EXIT_OK
            };
            return ExitCode::from(code);
        }
    };

    let code = run_cli_with_options(cli, implicit_mock).await;
    ExitCode::from(code)
}

#[cfg(test)]
async fn run_cli(cli: Cli) -> u8 {
    run_cli_with_options(cli, false).await
}

async fn run_cli_with_options(cli: Cli, implicit_mock: bool) -> u8 {
    let kpr_cfg = KprConnectConfig {
        kpr_config_path: cli.config.clone(),
        commander_config_path: cli.commander_config.clone(),
        folder_uid: cli.folder_uid.clone(),
        ksm_creds_record_uid: cli.ksm_creds_record_uid.clone(),
        ksm_config_path: cli.ksm_config.clone(),
    };

    match cli.command {
        Commands::DriftWatch(args) => {
            drift_watch::cmd_drift_watch(&args, &cli.provider, &kpr_cfg).await
        }
        Commands::Extra(extra) => {
            subcommands_extra::dispatch_extra_command(&extra, &cli.provider, &kpr_cfg).await
        }
        other => {
            let as_json_flag = match &other {
                Commands::Validate { as_json, .. } => *as_json,
                Commands::Plan {
                    as_json,
                    output_format,
                    ..
                } => *as_json || output_format.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("json")),
                Commands::Diff { as_json, .. } => *as_json,
                Commands::Apply { as_json, .. } => *as_json,
                _ => false,
            };
            let provider_mode = match parse_provider_mode(&cli.provider) {
                Ok(m) => m,
                Err(e) => return emit_km_error_maybe_json(&e, as_json_flag),
            };
            match other {
                Commands::Validate {
                    manifest_path,
                    include_paths,
                    emit_canonical,
                    as_json,
                    online,
                } => {
                    cmd_validate(
                        manifest_path,
                        &include_paths,
                        emit_canonical,
                        as_json,
                        online,
                        provider_mode,
                        &kpr_cfg,
                    )
                    .await
                }
                Commands::Plan {
                    manifest_path,
                    include_paths,
                    allow_delete,
                    max_deletes,
                    allow_empty_delete,
                    explain,
                    as_json,
                    output_format,
                    state_from,
                    context_overrides,
                    notify_webhook,
                    dry_run,
                    rehearse_convergence,
                    plan_out,
                } => {
                    cmd_plan(
                        manifest_path,
                        &include_paths,
                        allow_delete,
                        max_deletes,
                        allow_empty_delete,
                        explain,
                        as_json,
                        output_format.as_deref(),
                        state_from.as_deref(),
                        &context_overrides,
                        notify_webhook.as_deref(),
                        dry_run,
                        rehearse_convergence,
                        plan_out.as_deref(),
                        provider_mode,
                        &kpr_cfg,
                    )
                    .await
                }
                Commands::Diff {
                    manifest_path,
                    allow_delete,
                    max_deletes,
                    allow_empty_delete,
                    as_json,
                    context_overrides,
                    state_from,
                } => {
                    cmd_diff(
                        &manifest_path,
                        allow_delete,
                        max_deletes,
                        allow_empty_delete,
                        as_json,
                        state_from.as_deref(),
                        &context_overrides,
                        provider_mode,
                        &kpr_cfg,
                    )
                    .await
                }
                Commands::Apply {
                    manifest_path,
                    include_paths,
                    allow_delete,
                    max_deletes,
                    allow_empty_delete,
                    auto_approve,
                    dry_run,
                    allow_plaintext_credentials,
                    state_from,
                    context_overrides,
                    ack_sealed,
                    rehearse_convergence,
                    as_json,
                    plan_file,
                    expected_plan_sha256,
                } => {
                    if implicit_mock && provider_mode == ProviderMode::Mock {
                        eprintln!(
                            "note: --provider not specified; running with in-memory mock provider (no live Keeper changes). Pass --provider kpr to target live Keeper."
                        );
                    }
                    cmd_apply(
                        manifest_path,
                        &include_paths,
                        allow_delete,
                        max_deletes,
                        allow_empty_delete,
                        auto_approve,
                        dry_run,
                        allow_plaintext_credentials,
                        ack_sealed,
                        state_from.as_deref(),
                        &context_overrides,
                        rehearse_convergence,
                        as_json,
                        plan_file.as_deref(),
                        expected_plan_sha256.as_deref(),
                        provider_mode,
                        &kpr_cfg,
                    )
                    .await
                }
                Commands::DriftWatch(_) | Commands::Extra(_) => unreachable!(),
            }
        }
    }
}

fn read_raw_file(path: &Path) -> Result<Value, KmError> {
    let text = read_manifest_text_safe(path)?;
    let is_json = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"));
    parse_raw_manifest_text(&text, is_json)
}

pub(crate) fn effective_doc_manifest_name(doc: &Value, family: &str, file_stem: &str) -> String {
    if matches!(
        family,
        VAULT_FAMILY | KSM_FAMILY | "keeper-drive.v1" | "keeper-vault-sharing.v1"
    ) {
        if let Some(name) = doc
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return name.to_string();
        }
    }
    file_stem.to_string()
}

fn validate_and_canonicalize(doc: &mut Value) -> Result<String, KmError> {
    let canon = canonicalize_document(doc)?;
    let family = validate_manifest_document(&canon)?;
    if family == APPLY_ENVELOPE_FAMILY {
        let _ = ordered_envelope_contexts(&canon)?;
    }
    *doc = canon;
    Ok(family)
}

#[derive(Clone)]
struct LoadedSource {
    base_path: PathBuf,
    manifest_name: String,
    raw_doc: Value,
    lock_intents: LockIntentMap,
    is_sealed: bool,
}

fn prepare_loaded_source(
    manifest_path: Option<PathBuf>,
    include_paths: &[PathBuf],
) -> Result<LoadedSource, KmError> {
    let all_paths: Vec<PathBuf> = if !include_paths.is_empty() {
        if manifest_path.is_some() {
            return Err(KmError::Schema {
                reason: "use either MANIFEST_PATH or --include, not both".to_string(),
                next_action: None,
            });
        }
        include_paths.to_vec()
    } else if let Some(base) = manifest_path {
        vec![base]
    } else {
        return Err(KmError::Schema {
            reason: "missing MANIFEST_PATH or at least one --include".to_string(),
            next_action: None,
        });
    };

    let base_path = all_paths[0].clone();
    let manifest_name = base_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("manifest")
        .to_string();

    let mut merged = read_raw_file(&all_paths[0])?;
    let mut is_sealed = is_sealed_manifest(&merged, Some(&base_path));
    for extra in &all_paths[1..] {
        let overlay = read_raw_file(extra)?;
        if is_sealed && !is_sealed_manifest(&overlay, Some(extra)) {
            return Err(KmError::manifest(format!(
                "refusing unsealed --include overlay '{}' on sealed manifest '{}'",
                extra.display(),
                base_path.display()
            )));
        }
        merged = dict_merge(&merged, &overlay);
        is_sealed = is_sealed && is_sealed_manifest(&merged, Some(&base_path));
    }
    let (cleaned_doc, lock_intents) = extract_lock_intents(&merged)?;

    Ok(LoadedSource {
        base_path,
        manifest_name,
        raw_doc: cleaned_doc,
        lock_intents,
        is_sealed,
    })
}

fn warn_plaintext_leakage(doc: &Value, is_sealed: bool, path: &Path, quiet: bool) {
    if quiet || is_sealed {
        return;
    }
    let findings = find_plaintext_credentials(doc);
    if !findings.is_empty() {
        eprintln!(
            "WARNING: {} contains {} plain-text credential value(s); prefer generate: true, *_ksm_ref, *_env_ref, or a sealed manifest.",
            path.display(),
            findings.len()
        );
    }
}

fn parse_context_overrides(raw_overrides: &[String]) -> Result<BTreeMap<String, String>, KmError> {
    let mut map = BTreeMap::new();
    for entry in raw_overrides {
        let Some((k, v)) = entry.split_once('=') else {
            return Err(KmError::Schema {
                reason: format!("invalid --context override '{entry}': expected NAME=VALUE"),
                next_action: Some("pass `--context msp=/path/to/msp.json`".to_string()),
            });
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() || val.is_empty() {
            return Err(KmError::Schema {
                reason: format!("invalid --context override '{entry}': NAME and VALUE must be non-empty"),
                next_action: None,
            });
        }
        map.insert(key.to_string(), val.to_string());
    }
    Ok(map)
}

// ============================================================================
// `validate` Command
// ============================================================================

async fn cmd_validate(
    manifest_path: Option<PathBuf>,
    include_paths: &[PathBuf],
    emit_canonical: bool,
    as_json: bool,
    online: bool,
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let mut src = match prepare_loaded_source(manifest_path, include_paths) {
        Ok(s) => s,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };

    warn_plaintext_leakage(&src.raw_doc, src.is_sealed, &src.base_path, as_json);

    let family = match validate_and_canonicalize(&mut src.raw_doc) {
        Ok(f) => f,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };

    if online && !ONLINE_VALIDATE_FAMILIES.contains(&family.as_str()) {
        let err = KmError::capability(
            "`--online` is supported for pam-environment.v1, keeper-vault.v1, keeper-vault-sharing.v1, msp-environment.v1, keeper-enterprise.v1, and rotation-policy.v1 only.",
            None,
        );
        return emit_km_error_maybe_json(&err, as_json);
    }

    let resolved_path = km_core::boundaries::fs::display_canonical_path(&src.base_path)
        .to_string_lossy()
        .into_owned();

    if family == VAULT_FAMILY {
        let vm = match VaultManifestV1::from_document(&src.raw_doc) {
            Ok(v) => v,
            Err(e) => return emit_km_error_maybe_json(&e, as_json),
        };
        if let Err(e) = vault_record_apply_order(&vm) {
            return emit_km_error_maybe_json(&e, as_json);
        }
        let uid_n = vm.iter_uid_refs().len();
        let eff_name = effective_doc_manifest_name(&src.raw_doc, &family, &src.manifest_name);

        let mut live_count = 0usize;
        let mut stage5_counts = (0usize, 0usize, 0usize, 0usize);

        if online {
            if provider_mode != ProviderMode::LiveKpr {
                let err = KmError::capability(
                    "`keeper-vault.v1` --online requires --provider commander (tenant discover + diff smoke).",
                    None,
                );
                return emit_km_error_maybe_json(&err, as_json);
            }
            let has_folder = kpr_cfg.folder_uid.is_some()
                || std::env::var("KEEPER_DECLARATIVE_FOLDER")
                    .ok()
                    .is_some_and(|s| !s.trim().is_empty());
            if !has_folder {
                let err = KmError::capability(
                    "vault --online requires --folder-uid or KEEPER_DECLARATIVE_FOLDER.",
                    None,
                );
                return emit_km_error_maybe_json(&err, as_json);
            }
            let kpr = match KprProvider::connect(kpr_cfg).await {
                Ok(p) => p,
                Err(e) => return emit_km_error_prefixed_maybe_json("discovery failed", &e, as_json),
            };
            let live = match kpr.discover_vault_records().await {
                Ok(r) => r,
                Err(e) => return emit_km_error_prefixed_maybe_json("discovery failed", &e, as_json),
            };
            let gaps = kpr.unsupported_vault_capabilities(&vm);
            if !gaps.is_empty() {
                if !as_json {
                    eprintln!("capability gaps (will appear as plan conflicts):");
                    for g in &gaps {
                        eprintln!("  - {g}");
                    }
                } else {
                    let err = KmError::capability(gaps.join("; "), None);
                    return emit_km_error_maybe_json(&err, true);
                }
                return EXIT_CAPABILITY;
            }
            let workdir = src
                .base_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let trash_obs = kpr.observe_vault_trash().await;
            if let km_core::TrashObservation::Unavailable(ref reason) = trash_obs {
                eprintln!("warning: could not inspect Keeper Trash for conflicts: {reason}");
            }
            let mut changes = match compute_vault_diff(&vm, &live, &eff_name, false, false) {
                Ok(c) => c,
                Err(e) => return emit_km_error_maybe_json(&e, as_json),
            };
            km_core::apply_vault_trash_conflicts(&vm, &trash_obs, &mut changes);
            changes.extend(compute_vault_attachment_changes(
                &vm,
                &live,
                &eff_name,
                Some(workdir),
                false,
            ));
            live_count = live.len();
            let c_cnt = changes.iter().filter(|c| c.kind == ChangeKind::Create).count();
            let u_cnt = changes.iter().filter(|c| c.kind == ChangeKind::Update).count();
            let d_cnt = changes.iter().filter(|c| c.kind == ChangeKind::Delete).count();
            let x_cnt = changes.iter().filter(|c| c.kind == ChangeKind::Conflict).count();
            stage5_counts = (c_cnt, u_cnt, d_cnt, x_cnt);
            if !as_json {
                eprintln!(
                    "stage 5: {c_cnt} create, {u_cnt} update, {d_cnt} delete-candidates, {x_cnt} conflicts"
                );
            }
        }

        if emit_canonical && !as_json {
            if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
                println!("{yaml_str}");
            }
        }

        if as_json {
            let mut stages = vec![
                json!("json_schema"),
                json!("semantic_rules"),
                json!("typed_model"),
                json!("uid_ref_graph"),
            ];
            let mut payload = Map::new();
            payload.insert("ok".to_string(), Value::Bool(true));
            payload.insert("family".to_string(), Value::String(family));
            payload.insert(
                "mode".to_string(),
                Value::String(if online { "vault_online" } else { "vault_offline" }.to_string()),
            );
            payload.insert("manifest_path".to_string(), Value::String(resolved_path));
            if online {
                stages.extend([
                    json!("tenant_capability"),
                    json!("tenant_bindings"),
                    json!("diff_smoke"),
                ]);
            }
            payload.insert("stages_completed".to_string(), Value::Array(stages));
            payload.insert("uid_ref_count".to_string(), json!(uid_n));
            payload.insert("online".to_string(), Value::Bool(online));
            if online {
                payload.insert("live_record_count".to_string(), json!(live_count));
                payload.insert(
                    "stage5_summary".to_string(),
                    json!({
                        "create": stage5_counts.0,
                        "update": stage5_counts.1,
                        "delete": stage5_counts.2,
                        "conflict": stage5_counts.3,
                    }),
                );
            }
            if emit_canonical {
                if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
                    payload.insert("canonical_yaml".to_string(), Value::String(yaml_str));
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&Value::Object(payload)).unwrap_or_default()
            );
        } else if online {
            println!("ok: vault ({uid_n} uid_refs); online: {live_count} live records");
        } else {
            println!("ok: vault ({uid_n} uid_refs)");
        }
        return EXIT_OK;
    }

    if family == KSM_FAMILY {
        if let Err(e) = KsmManifestV1::from_document(&src.raw_doc) {
            return emit_km_error_maybe_json(&e, as_json);
        }
    }

    if online {
        if provider_mode != ProviderMode::LiveKpr {
            let err = KmError::capability(
                format!("`{family}` --online requires --provider commander."),
                None,
            );
            return emit_km_error_maybe_json(&err, as_json);
        }
        let kpr = match KprProvider::connect(kpr_cfg).await {
            Ok(p) => p,
            Err(e) => return emit_km_error_prefixed_maybe_json("discovery failed", &e, as_json),
        };
        let workdir = src
            .base_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let live_state = match kpr
            .discover_any_family(&family, &src.raw_doc, &src.manifest_name, workdir)
            .await
        {
            Ok(v) => v,
            Err(e) => return emit_km_error_prefixed_maybe_json("discovery failed", &e, as_json),
        };
        let plan = match compute_any_family_plan(
            &family,
            &src.raw_doc,
            &live_state,
            &src.manifest_name,
            false,
            true,
        ) {
            Ok(p) => p,
            Err(e) => return emit_km_error_maybe_json(&e, as_json),
        };
        if emit_canonical && !as_json {
            if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
                println!("{yaml_str}");
            }
        }
        if as_json {
            let mut payload = Map::new();
            payload.insert("ok".to_string(), Value::Bool(true));
            payload.insert("family".to_string(), Value::String(family));
            payload.insert("mode".to_string(), Value::String("family_online".to_string()));
            payload.insert("manifest_path".to_string(), Value::String(resolved_path));
            payload.insert("online".to_string(), Value::Bool(true));
            payload.insert(
                "stages_completed".to_string(),
                json!([
                    "json_schema",
                    "semantic_rules",
                    "typed_model",
                    "tenant_capability",
                    "diff_smoke"
                ]),
            );
            payload.insert(
                "stage5_summary".to_string(),
                json!({
                    "create": plan.creates().len(),
                    "update": plan.updates().len(),
                    "delete": plan.deletes().len(),
                    "conflict": plan.conflicts().len(),
                }),
            );
            if emit_canonical {
                if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
                    payload.insert("canonical_yaml".to_string(), Value::String(yaml_str));
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&Value::Object(payload)).unwrap_or_default()
            );
        } else {
            println!("ok: {family} (online verified)");
        }
        return EXIT_OK;
    }

    if emit_canonical && !as_json {
        if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
            println!("{yaml_str}");
        }
    }

    if as_json {
        let mut payload = Map::new();
        payload.insert("ok".to_string(), Value::Bool(true));
        payload.insert("family".to_string(), Value::String(family));
        payload.insert("mode".to_string(), Value::String("schema_only".to_string()));
        payload.insert("manifest_path".to_string(), Value::String(resolved_path));
        payload.insert(
            "stages_completed".to_string(),
            json!(["json_schema", "semantic_rules", "typed_model"]),
        );
        if emit_canonical {
            if let Ok(yaml_str) = serde_yaml::to_string(&redact_value(&src.raw_doc)) {
                payload.insert("canonical_yaml".to_string(), Value::String(yaml_str));
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(payload)).unwrap_or_default()
        );
    } else {
        println!("ok: schema-valid ({family}); uid_ref graph + online stages skipped.");
    }
    EXIT_OK
}

// ============================================================================
// Shared Plan Builder (`plan`, `diff`, `apply`)
// ============================================================================

enum TypedSubject {
    Vault(VaultManifestV1),
    Ksm,
    Envelope {
        sub_plans: Vec<(String, Plan)>,
        live_state: Value,
        context_kprs: BTreeMap<String, KprProvider>,
        deferred_mc_contexts: BTreeSet<String>,
    },
    AnyFamily {
        family: String,
        standalone_local_live: bool,
    },
}

struct BuiltPlanBundle {
    family: String,
    plan: Plan,
    /// Pre-credential semantic plan computed against the exact same live snapshot
    /// when `cmd_apply` resolves credential references (`*_ksm_ref` / `*_env_ref`).
    approval_plan: Option<Plan>,
    subject: TypedSubject,
    mock_provider: Option<MockProvider>,
    kpr_provider: Option<KprProvider>,
}

async fn seed_mock_from_state_manifest(
    state_from: Option<&Path>,
    provider_mode: ProviderMode,
    target_family: &str,
    target_manifest_name: &str,
) -> Result<MockProvider, KmError> {
    let mut mock = MockProvider::new(Some(target_manifest_name));
    let Some(seed_path) = state_from else {
        return Ok(mock);
    };

    if !seed_path.is_file() {
        return Err(KmError::capability(
            format!("--state-from path does not exist ({})", seed_path.display()),
            None,
        ));
    }
    if provider_mode != ProviderMode::Mock {
        return Err(KmError::capability(
            "state-from is mock-only (--state-from seeds the offline MockProvider)",
            Some("use `--provider mock` or omit --state-from".to_string()),
        ));
    }

    if target_family == SPEC_FAMILY {
        let mut seed_src = prepare_loaded_source(Some(seed_path.to_path_buf()), &[])?;
        let seed_family = validate_and_canonicalize(&mut seed_src.raw_doc).unwrap_or_default();
        if seed_family != SPEC_FAMILY {
            return Err(KmError::capability(
                "--state-from for keeper-manifest-spec.v1 requires another keeper-manifest-spec.v1 manifest",
                Some("use a spec manifest or omit --state-from".to_string()),
            ));
        }
        let mut seed_plan = compute_any_family_plan(
            SPEC_FAMILY,
            &seed_src.raw_doc,
            &json!({}),
            &seed_src.manifest_name,
            true,
            false,
        )?;
        seed_plan.allow_delete = true;
        let _ = mock.apply_any_family(SPEC_FAMILY, &seed_src.raw_doc, &seed_plan, false, None)?;
        return Ok(mock);
    }

    let mut seed_src = prepare_loaded_source(Some(seed_path.to_path_buf()), &[])?;
    let seed_family = validate_and_canonicalize(&mut seed_src.raw_doc)?;
    if seed_family != VAULT_FAMILY {
        return Err(KmError::capability(
            "--state-from seeding supports keeper-vault.v1 manifests only (offline lock/delete demos against MockProvider vault state)",
            Some("use a keeper-vault YAML or omit --state-from".to_string()),
        ));
    }

    let seed_vm = VaultManifestV1::from_document(&seed_src.raw_doc)?;
    let seed_order = vault_record_apply_order(&seed_vm)?;
    let seed_eff_name =
        effective_doc_manifest_name(&seed_src.raw_doc, &seed_family, &seed_src.manifest_name);
    let seed_workdir = seed_src
        .base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seed_live = mock.discover();
    let mut seed_changes = compute_vault_diff(
        &seed_vm,
        &seed_live,
        &seed_eff_name,
        true,
        false,
    )?;
    seed_changes.extend(compute_vault_attachment_changes(
        &seed_vm,
        &seed_live,
        &seed_eff_name,
        Some(seed_workdir),
        true,
    ));
    let mut seed_plan = Plan::new(seed_eff_name, seed_changes, seed_order);
    seed_plan.allow_delete = true;
    let _ = mock.apply_vault_plan(&seed_plan, false, None)?;
    if target_family == APPLY_ENVELOPE_FAMILY {
        let base_stem = if target_manifest_name.trim().is_empty() {
            "apply-envelope"
        } else {
            target_manifest_name.trim()
        };
        mock.restamp_managed_manifest_name(&format!("{base_stem}-vault"));
    } else {
        mock.restamp_managed_manifest_name(target_manifest_name);
    }
    Ok(mock)
}

#[allow(clippy::too_many_arguments)]
async fn build_plan_bundle(
    src: &mut LoadedSource,
    allow_delete: bool,
    state_from: Option<&Path>,
    context_overrides: &[String],
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
    allow_lock_warn_env_override: bool,
    pre_cred_doc: Option<&Value>,
) -> Result<BuiltPlanBundle, KmError> {
    if provider_mode == ProviderMode::ServiceUnsupported {
        return Err(KmError::capability(
            "provider 'service' is not implemented in CLI mode",
            Some("use `--provider mock` or `--provider commander`".to_string()),
        ));
    }

    let ctx_map = parse_context_overrides(context_overrides)?;
    let family = validate_and_canonicalize(&mut src.raw_doc)?;
    let eff_name = effective_doc_manifest_name(&src.raw_doc, &family, &src.manifest_name);
    if let Some(pre_doc) = pre_cred_doc {
        let pre_family = validate_manifest_document(pre_doc)?;
        if pre_family != family {
            return Err(KmError::capability(
                format!(
                    "pre-credential manifest family '{pre_family}' drifted from resolved family '{family}'"
                ),
                None,
            ));
        }
    }
    let pre_eff_name = pre_cred_doc
        .map(|pre_doc| effective_doc_manifest_name(pre_doc, &family, &src.manifest_name));

    if provider_mode == ProviderMode::LiveKpr {
        check_live_family_supported(&family)?;
    }

    let mut mock_opt = if provider_mode == ProviderMode::Mock || state_from.is_some() {
        Some(
            seed_mock_from_state_manifest(
                state_from,
                provider_mode,
                &family,
                &eff_name,
            )
            .await?,
        )
    } else {
        None
    };

    let workdir = src
        .base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let has_vault_sf = src
        .raw_doc
        .get("shared_folders")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty());

    let (plan_manifest_name, mut changes, order, subject, kpr_opt, pre_plan_tuple) = match family.as_str() {
        VAULT_FAMILY if !(provider_mode == ProviderMode::Mock && has_vault_sf) => {
            let vm = VaultManifestV1::from_document(&src.raw_doc)?;
            let order = vault_record_apply_order(&vm)?;
            match provider_mode {
                ProviderMode::Mock => {
                    let mock = mock_opt
                        .get_or_insert_with(|| MockProvider::new(Some(&eff_name)));
                    let live = mock.discover();
                    let mut ch =
                        compute_vault_diff(&vm, &live, &eff_name, allow_delete, false)?;
                    ch.extend(compute_vault_attachment_changes(
                        &vm,
                        &live,
                        &eff_name,
                        Some(workdir),
                        allow_delete,
                    ));
                    let pre_tuple = if let (Some(pre_doc), Some(p_name)) =
                        (pre_cred_doc, pre_eff_name.as_deref())
                    {
                        let pre_vm = VaultManifestV1::from_document(pre_doc)?;
                        let p_order = vault_record_apply_order(&pre_vm)?;
                        let mut p_ch =
                            compute_vault_diff(&pre_vm, &live, p_name, allow_delete, false)?;
                        p_ch.extend(compute_vault_attachment_changes(
                            &pre_vm,
                            &live,
                            p_name,
                            Some(workdir),
                            allow_delete,
                        ));
                        Some((p_name.to_string(), p_ch, p_order))
                    } else {
                        None
                    };
                    (eff_name, ch, order, TypedSubject::Vault(vm), None, pre_tuple)
                }
                ProviderMode::LiveKpr => {
                    let kpr = KprProvider::connect(kpr_cfg).await?;
                    let live = kpr.discover_vault_records().await?;
                    let trash_obs = kpr.observe_vault_trash().await;
                    if let km_core::TrashObservation::Unavailable(ref reason) = trash_obs {
                        eprintln!(
                            "warning: could not inspect Keeper Trash for conflicts: {reason}"
                        );
                    }
                    let mut ch =
                        compute_vault_diff(&vm, &live, &eff_name, allow_delete, false)?;
                    km_core::apply_vault_trash_conflicts(&vm, &trash_obs, &mut ch);
                    ch.extend(compute_vault_attachment_changes(
                        &vm,
                        &live,
                        &eff_name,
                        Some(workdir),
                        allow_delete,
                    ));
                    for gap in kpr.unsupported_vault_capabilities(&vm) {
                        let mut conflict = Change::new(
                            ChangeKind::Conflict,
                            None,
                            "capability",
                            "unsupported-by-provider",
                        );
                        conflict.reason = Some(gap);
                        ch.insert(0, conflict);
                    }
                    let pre_tuple = if let (Some(pre_doc), Some(p_name)) =
                        (pre_cred_doc, pre_eff_name.as_deref())
                    {
                        let pre_vm = VaultManifestV1::from_document(pre_doc)?;
                        let p_order = vault_record_apply_order(&pre_vm)?;
                        let mut p_ch =
                            compute_vault_diff(&pre_vm, &live, p_name, allow_delete, false)?;
                        km_core::apply_vault_trash_conflicts(&pre_vm, &trash_obs, &mut p_ch);
                        p_ch.extend(compute_vault_attachment_changes(
                            &pre_vm,
                            &live,
                            p_name,
                            Some(workdir),
                            allow_delete,
                        ));
                        for gap in kpr.unsupported_vault_capabilities(&pre_vm) {
                            let mut conflict = Change::new(
                                ChangeKind::Conflict,
                                None,
                                "capability",
                                "unsupported-by-provider",
                            );
                            conflict.reason = Some(gap);
                            p_ch.insert(0, conflict);
                        }
                        Some((p_name.to_string(), p_ch, p_order))
                    } else {
                        None
                    };
                    (eff_name, ch, order, TypedSubject::Vault(vm), Some(kpr), pre_tuple)
                }
                ProviderMode::ServiceUnsupported => unreachable!(),
            }
        }
        KSM_FAMILY => {
            let km = KsmManifestV1::from_document(&src.raw_doc)?;
            let order = ksm_apply_order(&km)?;
            match provider_mode {
                ProviderMode::Mock => {
                    let mock = mock_opt
                        .get_or_insert_with(|| MockProvider::new(Some(&eff_name)));
                    let live_state =
                        serde_json::to_value(mock.discover_ksm_state()).unwrap_or_default();
                    let ch = compute_ksm_diff(&km, &live_state, &eff_name, allow_delete);
                    let pre_tuple = if let (Some(pre_doc), Some(p_name)) =
                        (pre_cred_doc, pre_eff_name.as_deref())
                    {
                        let pre_km = KsmManifestV1::from_document(pre_doc)?;
                        let p_order = ksm_apply_order(&pre_km)?;
                        let p_ch = compute_ksm_diff(&pre_km, &live_state, p_name, allow_delete);
                        Some((p_name.to_string(), p_ch, p_order))
                    } else {
                        None
                    };
                    (eff_name, ch, order, TypedSubject::Ksm, None, pre_tuple)
                }
                ProviderMode::LiveKpr => {
                    let base_kpr = KprProvider::connect(kpr_cfg).await?;
                    let effective_kpr = if let Some(ref tmc) = km.target_mc {
                        base_kpr.with_target_mc(tmc).await?
                    } else {
                        base_kpr
                    };
                    let live_map = effective_kpr
                        .discover_ksm_state(&km, &eff_name)
                        .await?;
                    let live_state = serde_json::to_value(live_map).unwrap_or_default();
                    let ch = compute_ksm_diff(&km, &live_state, &eff_name, allow_delete);
                    let pre_tuple = if let (Some(pre_doc), Some(p_name)) =
                        (pre_cred_doc, pre_eff_name.as_deref())
                    {
                        let pre_km = KsmManifestV1::from_document(pre_doc)?;
                        let p_order = ksm_apply_order(&pre_km)?;
                        let p_ch = compute_ksm_diff(&pre_km, &live_state, p_name, allow_delete);
                        Some((p_name.to_string(), p_ch, p_order))
                    } else {
                        None
                    };
                    (eff_name, ch, order, TypedSubject::Ksm, Some(effective_kpr), pre_tuple)
                }
                ProviderMode::ServiceUnsupported => unreachable!(),
            }
        }
        APPLY_ENVELOPE_FAMILY => {
            let ordered_ctxs = ordered_envelope_contexts(&src.raw_doc)?;
            let declared_names: BTreeSet<String> = ordered_ctxs
                .iter()
                .filter_map(|c| c.get("name").and_then(Value::as_str).map(ToOwned::to_owned))
                .collect();
            for k in ctx_map.keys() {
                if !declared_names.contains(k) {
                    return Err(KmError::Schema {
                        reason: format!(
                            "--context '{k}' is not declared in envelope contexts[] ({})",
                            declared_names.into_iter().collect::<Vec<_>>().join(", ")
                        ),
                        next_action: None,
                    });
                }
            }
            match provider_mode {
                ProviderMode::Mock => {
                    let mock = mock_opt
                        .get_or_insert_with(|| MockProvider::new(Some(&src.manifest_name)));
                    let live_state =
                        mock.snapshot_for_any_family(&family, &src.raw_doc, &src.manifest_name);
                    let sub_plans = compute_apply_envelope_plans(
                        &src.raw_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        false,
                    )?;
                    let agg = compute_any_family_plan(
                        &family,
                        &src.raw_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        false,
                    )?;
                    let pre_tuple = if let Some(pre_doc) = pre_cred_doc {
                        let pre_agg = compute_any_family_plan(
                            &family,
                            pre_doc,
                            &live_state,
                            &src.manifest_name,
                            allow_delete,
                            false,
                        )?;
                        Some((pre_agg.manifest_name, pre_agg.changes, pre_agg.order))
                    } else {
                        None
                    };
                    (
                        agg.manifest_name,
                        agg.changes,
                        agg.order,
                        TypedSubject::Envelope {
                            sub_plans,
                            live_state,
                            context_kprs: BTreeMap::new(),
                            deferred_mc_contexts: BTreeSet::new(),
                        },
                        None,
                        pre_tuple,
                    )
                }
                ProviderMode::LiveKpr => {
                    let base_stem = if src.manifest_name.trim().is_empty() {
                        "apply-envelope"
                    } else {
                        src.manifest_name.trim()
                    };
                    let mut shared_base_kpr: Option<KprProvider> = None;
                    let mut live_obj = Map::new();
                    let mut context_kprs = BTreeMap::new();
                    let mut pending_mc_names: BTreeSet<String> = BTreeSet::new();
                    let mut deferred_mc_contexts: BTreeSet<String> = BTreeSet::new();
                    for ctx_val in &ordered_ctxs {
                        let ctx_name = ctx_val
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or("vault");
                        let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                        let sub_family = validate_manifest_document(sub_doc)?;
                        check_live_family_supported(&sub_family)?;
                        km_provider::kpr_proto_workflows::validate_email_doc_providers(sub_doc)?;
                        if sub_family == km_core::domains_enterprise_msp::MSP_ENVIRONMENT_FAMILY {
                            if let Some(mcs) =
                                sub_doc.get("managed_companies").and_then(Value::as_array)
                            {
                                for mc in mcs {
                                    if let Some(n) = mc.get("name").and_then(Value::as_str) {
                                        let trimmed = n.trim();
                                        if !trimmed.is_empty() {
                                            pending_mc_names.insert(trimmed.to_ascii_lowercase());
                                        }
                                    }
                                }
                            }
                        }
                        let mut ctx_kpr = if let Some(override_val) = ctx_map.get(ctx_name) {
                            let p = PathBuf::from(override_val);
                            if !p.exists() {
                                return Err(KmError::Schema {
                                    reason: format!(
                                        "--context '{ctx_name}' config path '{}' does not exist.",
                                        p.display()
                                    ),
                                    next_action: None,
                                });
                            }
                            let mut ctx_cfg = kpr_cfg.clone();
                            ctx_cfg.kpr_config_path = Some(p);
                            ctx_cfg.commander_config_path = None;
                            KprProvider::connect(&ctx_cfg).await?
                        } else {
                            if shared_base_kpr.is_none() {
                                shared_base_kpr = Some(KprProvider::connect(kpr_cfg).await?);
                            }
                            shared_base_kpr.as_ref().expect("shared_base_kpr").clone()
                        };
                        if let Some(fuid) = ctx_val
                            .get("folder_uid")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            ctx_kpr = ctx_kpr.with_folder_uid(Some(fuid.to_string()));
                        }
                        let effective_target_mc = sub_doc
                            .get("target_mc")
                            .filter(|v| !v.is_null())
                            .or_else(|| ctx_val.get("target_mc").filter(|v| !v.is_null()));
                        let is_pending_mc = effective_target_mc
                            .and_then(Value::as_str)
                            .is_some_and(|s| {
                                pending_mc_names.contains(&s.trim().to_ascii_lowercase())
                            });
                        if let Some(outer_mc) = ctx_val.get("target_mc").filter(|v| !v.is_null()) {
                            if sub_doc.get("target_mc").is_none_or(Value::is_null) {
                                match ctx_kpr.with_target_mc(outer_mc).await {
                                    Ok(switched) => ctx_kpr = switched,
                                    Err(e)
                                        if is_pending_mc
                                            && e.to_string().contains("not found in MSP tenant") =>
                                    {
                                        live_obj
                                            .insert(ctx_name.to_string(), Value::Object(Map::new()));
                                        context_kprs.insert(ctx_name.to_string(), ctx_kpr);
                                        deferred_mc_contexts.insert(ctx_name.to_string());
                                        continue;
                                    }
                                    Err(e) => return Err(e),
                                }
                            }
                        }
                        let sub_stem = format!("{base_stem}-{ctx_name}");
                        let sub_live = match ctx_kpr
                            .discover_any_family(&sub_family, sub_doc, &sub_stem, workdir)
                            .await
                        {
                            Ok(v) => v,
                            Err(e)
                                if is_pending_mc
                                    && e.to_string().contains("not found in MSP tenant") =>
                            {
                                deferred_mc_contexts.insert(ctx_name.to_string());
                                Value::Object(Map::new())
                            }
                            Err(e) => return Err(e),
                        };
                        live_obj.insert(ctx_name.to_string(), sub_live);
                        context_kprs.insert(ctx_name.to_string(), ctx_kpr);
                    }
                    let live_state = Value::Object(live_obj);
                    let sub_plans = compute_apply_envelope_plans(
                        &src.raw_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        true,
                    )?;
                    let agg = compute_any_family_plan(
                        &family,
                        &src.raw_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        true,
                    )?;
                    let pre_tuple = if let Some(pre_doc) = pre_cred_doc {
                        let pre_agg = compute_any_family_plan(
                            &family,
                            pre_doc,
                            &live_state,
                            &src.manifest_name,
                            allow_delete,
                            true,
                        )?;
                        Some((pre_agg.manifest_name, pre_agg.changes, pre_agg.order))
                    } else {
                        None
                    };
                    (
                        agg.manifest_name,
                        agg.changes,
                        agg.order,
                        TypedSubject::Envelope {
                            sub_plans,
                            live_state,
                            context_kprs,
                            deferred_mc_contexts,
                        },
                        None,
                        pre_tuple,
                    )
                }
                ProviderMode::ServiceUnsupported => unreachable!(),
            }
        }
        other_family => match provider_mode {
            ProviderMode::Mock => {
                let mock =
                    mock_opt.get_or_insert_with(|| MockProvider::new(Some(&src.manifest_name)));
                let live_state =
                    mock.snapshot_for_any_family(other_family, &src.raw_doc, &src.manifest_name);
                let p = compute_any_family_plan(
                    other_family,
                    &src.raw_doc,
                    &live_state,
                    &src.manifest_name,
                    allow_delete,
                    false,
                )?;
                let pre_tuple = if let Some(pre_doc) = pre_cred_doc {
                    let pre_p = compute_any_family_plan(
                        other_family,
                        pre_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        false,
                    )?;
                    Some((pre_p.manifest_name, pre_p.changes, pre_p.order))
                } else {
                    None
                };
                (
                    p.manifest_name,
                    p.changes,
                    p.order,
                    TypedSubject::AnyFamily {
                        family: other_family.to_string(),
                        standalone_local_live: false,
                    },
                    None,
                    pre_tuple,
                )
            }
            ProviderMode::LiveKpr => {
                km_provider::kpr_proto_workflows::validate_email_doc_providers(&src.raw_doc)?;
                let (live_state, kpr_inst, standalone_local_live) =
                    match KprProvider::connect(kpr_cfg).await {
                        Ok(kpr) => {
                            let ls = kpr
                                .discover_any_family(
                                    other_family,
                                    &src.raw_doc,
                                    &src.manifest_name,
                                    workdir,
                                )
                                .await?;
                            (ls, Some(kpr), false)
                        }
                        Err(conn_err)
                            if STANDALONE_LOCAL_LIVE_FAMILIES.contains(&other_family) =>
                        {
                            let ls = km_provider::kpr_proto_workflows::discover_slice4_live(
                                None,
                                kpr_cfg.folder_uid.as_deref(),
                                other_family,
                                &src.raw_doc,
                                &src.manifest_name,
                                workdir,
                            )
                            .await?
                            .ok_or(conn_err)?;
                            (ls, None, true)
                        }
                        Err(conn_err) => return Err(conn_err),
                    };
                let p = compute_any_family_plan(
                    other_family,
                    &src.raw_doc,
                    &live_state,
                    &src.manifest_name,
                    allow_delete,
                    true,
                )?;
                let pre_tuple = if let Some(pre_doc) = pre_cred_doc {
                    let pre_p = compute_any_family_plan(
                        other_family,
                        pre_doc,
                        &live_state,
                        &src.manifest_name,
                        allow_delete,
                        true,
                    )?;
                    Some((pre_p.manifest_name, pre_p.changes, pre_p.order))
                } else {
                    None
                };
                (
                    p.manifest_name,
                    p.changes,
                    p.order,
                    TypedSubject::AnyFamily {
                        family: other_family.to_string(),
                        standalone_local_live,
                    },
                    kpr_inst,
                    pre_tuple,
                )
            }
            ProviderMode::ServiceUnsupported => unreachable!(),
        },
    };

    for c in &mut changes {
        if c.manifest_name.is_none() {
            c.manifest_name = Some(plan_manifest_name.clone());
        }
    }

    let mut plan = Plan::new(plan_manifest_name, changes, order);
    plan.allow_delete = allow_delete;

    let approval_plan = pre_plan_tuple.map(|(p_name, mut p_changes, p_order)| {
        for c in &mut p_changes {
            if c.manifest_name.is_none() {
                c.manifest_name = Some(p_name.clone());
            }
        }
        let mut pp = Plan::new(p_name, p_changes, p_order);
        pp.allow_delete = allow_delete;
        pp.terraform_workspace_digest = plan.terraform_workspace_digest.clone();
        pp
    });

    if !src.lock_intents.is_empty() {
        let warnings = check_plan_against_locks(
            &plan,
            &src.lock_intents,
            &src.base_path,
            allow_lock_warn_env_override,
        )?;
        for w in warnings {
            eprintln!("lock warning: {}", redact_str(&w));
        }
    }

    Ok(BuiltPlanBundle {
        family,
        plan,
        approval_plan,
        subject,
        mock_provider: mock_opt,
        kpr_provider: kpr_opt,
    })
}

fn verify_mock_convergence(
    mock: &MockProvider,
    family: &str,
    doc: &Value,
    manifest_name: &str,
    allow_delete: bool,
) -> Result<(), String> {
    let live_after = mock.snapshot_for_any_family(family, doc, manifest_name);
    let replan = compute_any_family_plan(family, doc, &live_after, manifest_name, allow_delete, false)
        .map_err(|e| format!("rehearsal re-plan failed: {}", e.format_with_hint()))?;
    if !replan.is_clean() {
        return Err(format!(
            "rehearsal convergence failed for '{manifest_name}' ({family}): post-apply re-plan still has +{} ~{} -{} !{}",
            replan.creates().len(),
            replan.updates().len(),
            replan.deletes().len(),
            replan.conflicts().len()
        ));
    }
    Ok(())
}

fn exit_code_from_plan(plan: &Plan) -> u8 {
    if !plan.conflicts().is_empty() {
        EXIT_CONFLICT
    } else if plan.is_clean() {
        EXIT_OK
    } else {
        EXIT_CHANGES_OR_SCHEMA
    }
}

// ============================================================================
// `plan` & `diff` Commands
// ============================================================================

fn is_empty_resource_manifest(doc: &Value) -> bool {
    const RESOURCE_ARRAY_KEYS: &[&str] = &[
        "records",
        "folders",
        "shared_folders",
        "share_records",
        "share_folders",
        "apps",
        "users",
        "roles",
        "teams",
        "nodes",
        "policies",
        "items",
        "configurations",
        "gateways",
        "rotations",
        "resources",
        "secrets",
        "bindings",
        "rules",
        "entries",
        "targets",
        "members",
        "grants",
        "webhooks",
        "alerts",
        "reports",
        "clients",
        "files",
        "directories",
        "managed_companies",
    ];
    let Some(obj) = doc.as_object() else {
        return false;
    };
    !RESOURCE_ARRAY_KEYS
        .iter()
        .any(|k| obj.get(*k).and_then(Value::as_array).is_some_and(|a| !a.is_empty()))
}

fn apply_delete_safety_guards(
    plan: &mut Plan,
    doc: &Value,
    max_deletes: Option<usize>,
    allow_empty_delete: bool,
) {
    let delete_count = plan.deletes().len();
    if delete_count == 0 {
        return;
    }
    let owned_count = plan
        .changes
        .iter()
        .filter(|c| matches!(c.kind, ChangeKind::Noop | ChangeKind::Update | ChangeKind::Delete))
        .count();
    if is_empty_resource_manifest(doc) && !allow_empty_delete && delete_count == owned_count {
        let mut ch = Change::new(
            ChangeKind::Conflict,
            None,
            "safety_guard",
            "empty-manifest-mass-delete",
        );
        ch.reason = Some(format!(
            "refusing to delete all {delete_count} managed resource(s) on an empty manifest; pass --allow-empty-delete to confirm"
        ));
        plan.changes.insert(0, ch);
    }
    if let Some(limit) = max_deletes {
        if delete_count > limit {
            let mut ch = Change::new(
                ChangeKind::Conflict,
                None,
                "safety_guard",
                "max-deletes-exceeded",
            );
            ch.reason = Some(format!(
                "planned {delete_count} delete(s) exceed --max-deletes={limit}"
            ));
            plan.changes.insert(0, ch);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_plan(
    manifest_path: Option<PathBuf>,
    include_paths: &[PathBuf],
    allow_delete: bool,
    max_deletes: Option<usize>,
    allow_empty_delete: bool,
    explain: bool,
    as_json: bool,
    output_format: Option<&str>,
    state_from: Option<&Path>,
    context_overrides: &[String],
    notify_webhook: Option<&str>,
    dry_run: bool,
    rehearse_convergence: bool,
    plan_out: Option<&Path>,
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let want_json_err =
        as_json || output_format.is_some_and(|f| f.trim().eq_ignore_ascii_case("json"));
    if rehearse_convergence && provider_mode != ProviderMode::Mock {
        let err = KmError::capability(
            "--rehearse-convergence is only supported with --provider mock",
            Some("use `--provider mock` for convergence rehearsal".to_string()),
        );
        return emit_km_error_maybe_json(&err, want_json_err);
    }

    let resolved_fmt = match resolve_plan_format(as_json, output_format) {
        Ok(f) => f,
        Err(e) => return emit_km_error_maybe_json(&e, want_json_err),
    };
    let is_json_fmt = resolved_fmt == "json";

    let validated_webhook = if let Some(raw_url) = notify_webhook {
        match km_core::governance::validate_webhook_url(raw_url) {
            Ok(u) => Some(u),
            Err(e) => return emit_km_error_maybe_json(&e, is_json_fmt),
        }
    } else {
        None
    };

    let mut src = match prepare_loaded_source(manifest_path, include_paths) {
        Ok(s) => s,
        Err(e) => return emit_km_error_maybe_json(&e, is_json_fmt),
    };

    warn_plaintext_leakage(
        &src.raw_doc,
        src.is_sealed,
        &src.base_path,
        as_json || output_format.is_some(),
    );

    let mut bundle = match build_plan_bundle(
        &mut src,
        allow_delete,
        state_from,
        context_overrides,
        provider_mode,
        kpr_cfg,
        true,
        None,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return emit_km_error_maybe_json(&e, is_json_fmt),
    };
    apply_delete_safety_guards(&mut bundle.plan, &src.raw_doc, max_deletes, allow_empty_delete);

    match (&bundle.subject, resolved_fmt.as_str()) {
        (
            TypedSubject::Envelope {
                live_state, ..
            },
            "json",
        ) => {
            match render_apply_envelope_plan_json(
                &src.raw_doc,
                live_state,
                &src.manifest_name,
                allow_delete,
                provider_mode == ProviderMode::LiveKpr,
                explain,
            ) {
                Ok(val) => println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_default()
                ),
                Err(e) => return emit_km_error_maybe_json(&e, true),
            }
        }
        (
            TypedSubject::Envelope {
                sub_plans, ..
            },
            "table",
        ) => {
            for (idx, (ctx_name, sub_plan)) in sub_plans.iter().enumerate() {
                if idx > 0 {
                    println!();
                }
                println!("Context: {}", redact_str(ctx_name));
                print!("{}", render_plan_table(sub_plan));
            }
        }
        (_, "json") => {
            let mut val = bundle.plan.to_json_value(explain);
            if let Some(obj) = val.as_object_mut() {
                obj.entry("schema".to_string())
                    .or_insert_with(|| Value::String(bundle.family.clone()));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&val).unwrap_or_default()
            );
        }
        (_, "atlantis") => {
            println!("{}", render_atlantis_plan(&bundle.plan, &src.base_path));
        }
        (_, "github-comment") => {
            println!(
                "{}",
                render_github_comment_plan(&bundle.plan, &src.base_path)
            );
        }
        _ => {
            print!("{}", render_plan_table(&bundle.plan));
        }
    }

    if let Some(out_path) = plan_out {
        let (_artifact, sha) = build_saved_plan_artifact(&bundle.family, &src.raw_doc, &bundle.plan);
        if let Err(e) = write_saved_plan_artifact(out_path, &bundle.family, &src.raw_doc, &bundle.plan) {
            return emit_km_error_maybe_json(&e, is_json_fmt);
        }
        if !is_json_fmt {
            eprintln!("saved plan to {} (plan_sha256={sha})", out_path.display());
        }
    }

    if rehearse_convergence && bundle.plan.conflicts().is_empty() {
        let mut mock_copy = bundle
            .mock_provider
            .clone()
            .unwrap_or_else(|| MockProvider::new(Some(&src.manifest_name)));
        if let Err(e) = mock_copy.apply_any_family(
            &bundle.family,
            &src.raw_doc,
            &bundle.plan,
            false,
            None,
        ) {
            return emit_km_error_prefixed("rehearsal error", &e);
        }
        if let Err(msg) = verify_mock_convergence(
            &mock_copy,
            &bundle.family,
            &src.raw_doc,
            &src.manifest_name,
            allow_delete,
        ) {
            eprintln!("error: {}", redact_str(&msg));
            return EXIT_GENERIC;
        }
    }

    let exit_code = exit_code_from_plan(&bundle.plan);
    if exit_code != EXIT_OK && !dry_run {
        if let Some(webhook_url) = validated_webhook {
            let summary_val = redact_value(&bundle.plan.to_json_value(false)["summary"]);
            let payload = json!({
                "event": "plan.drift",
                "manifest": redact_str(&bundle.plan.manifest_name),
                "family": &bundle.family,
                "exit_code": exit_code,
                "summary": summary_val,
                "timestamp": km_core::utc_timestamp(),
            });
            if let Ok(client) = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
            {
                let _ = client.post(webhook_url.as_str()).json(&payload).send().await;
            }
        }
    }

    exit_code
}

#[allow(clippy::too_many_arguments)]
async fn cmd_diff(
    manifest_path: &Path,
    allow_delete: bool,
    max_deletes: Option<usize>,
    allow_empty_delete: bool,
    as_json: bool,
    state_from: Option<&Path>,
    context_overrides: &[String],
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    let mut src = match prepare_loaded_source(Some(manifest_path.to_path_buf()), &[]) {
        Ok(s) => s,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };

    let mut bundle = match build_plan_bundle(
        &mut src,
        allow_delete,
        state_from,
        context_overrides,
        provider_mode,
        kpr_cfg,
        true,
        None,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };
    apply_delete_safety_guards(&mut bundle.plan, &src.raw_doc, max_deletes, allow_empty_delete);

    if as_json {
        if let TypedSubject::Envelope { ref live_state, .. } = bundle.subject {
            match render_apply_envelope_plan_json(
                &src.raw_doc,
                live_state,
                &src.manifest_name,
                allow_delete,
                provider_mode == ProviderMode::LiveKpr,
                true,
            ) {
                Ok(val) => println!(
                    "{}",
                    serde_json::to_string_pretty(&val).unwrap_or_default()
                ),
                Err(e) => return emit_km_error_maybe_json(&e, true),
            }
        } else {
            let val = bundle.plan.to_json_value(true);
            println!(
                "{}",
                serde_json::to_string_pretty(&val).unwrap_or_default()
            );
        }
    } else if let TypedSubject::Envelope { ref sub_plans, .. } = bundle.subject {
        for (idx, (ctx_name, sub_plan)) in sub_plans.iter().enumerate() {
            if idx > 0 {
                println!();
            }
            println!("Context: {}", redact_str(ctx_name));
            print!("{}", render_diff_text(sub_plan));
        }
    } else {
        print!("{}", render_diff_text(&bundle.plan));
    }
    exit_code_from_plan(&bundle.plan)
}

// ============================================================================
// `apply` Command
// ============================================================================

async fn check_and_resolve_apply_credentials(
    src: &mut LoadedSource,
    allow_plaintext_credentials: bool,
    ack_sealed: bool,
    dry_run: bool,
    as_json: bool,
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
) -> Result<(), u8> {
    let is_envelope = src
        .raw_doc
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim() == APPLY_ENVELOPE_FAMILY);

    if is_envelope {
        if let Some(ctxs) = src.raw_doc.get("contexts").and_then(Value::as_array) {
            for ctx in ctxs {
                if let Some(sub_doc) = ctx.get("manifest") {
                    let sub_sealed = src.is_sealed || is_sealed_manifest(sub_doc, Some(&src.base_path));
                    if let Err(e) = enforce_apply_credential_policy(
                        sub_doc,
                        sub_sealed,
                        allow_plaintext_credentials,
                        ack_sealed,
                        dry_run,
                    ) {
                        let code = match e {
                            KmError::Capability { .. } => {
                                emit_km_error_prefixed_maybe_json("security error", &e, as_json)
                            }
                            _ => emit_km_error_maybe_json(&e, as_json),
                        };
                        return Err(code);
                    }
                }
            }
        }
    } else if let Err(e) = enforce_apply_credential_policy(
        &src.raw_doc,
        src.is_sealed,
        allow_plaintext_credentials,
        ack_sealed,
        dry_run,
    ) {
        let code = match e {
            KmError::Capability { .. } => {
                emit_km_error_prefixed_maybe_json("security error", &e, as_json)
            }
            _ => emit_km_error_maybe_json(&e, as_json),
        };
        return Err(code);
    }

    let needs_refs = if is_envelope {
        src.raw_doc
            .get("contexts")
            .and_then(Value::as_array)
            .is_some_and(|ctxs| {
                ctxs.iter()
                    .filter_map(|c| c.get("manifest"))
                    .any(has_credential_refs)
            })
    } else {
        has_credential_refs(&src.raw_doc)
    };

    if needs_refs && !dry_run {
        let kpr_for_refs = if provider_mode == ProviderMode::LiveKpr {
            match KprProvider::connect(kpr_cfg).await {
                Ok(p) => Some(p),
                Err(e) => return Err(emit_km_error_maybe_json(&e, as_json)),
            }
        } else {
            None
        };

        if is_envelope {
            if let Some(ctxs) = src.raw_doc.get_mut("contexts").and_then(Value::as_array_mut) {
                for ctx in ctxs {
                    let Some(sub_doc) = ctx.get("manifest").cloned() else {
                        continue;
                    };
                    if !has_credential_refs(&sub_doc) {
                        continue;
                    }
                    let resolved = tokio::task::block_in_place(|| {
                        let handle = tokio::runtime::Handle::current();
                        resolve_document_credential_refs(&sub_doc, &mut |uid, ft, lbl| {
                            if let Some(ref kpr) = kpr_for_refs {
                                handle.block_on(kpr.resolve_vault_secret_ref(uid, ft, lbl))
                            } else {
                                Ok(format!("mock-ksm-resolved:{uid}:{ft}"))
                            }
                        })
                    });
                    match resolved {
                        Ok(doc) => {
                            if let Some(obj) = ctx.as_object_mut() {
                                obj.insert("manifest".to_string(), doc);
                            }
                        }
                        Err(e) => return Err(emit_km_error_maybe_json(&e, as_json)),
                    }
                }
            }
        } else {
            let resolved = tokio::task::block_in_place(|| {
                let handle = tokio::runtime::Handle::current();
                resolve_document_credential_refs(&src.raw_doc, &mut |uid, ft, lbl| {
                    if let Some(ref kpr) = kpr_for_refs {
                        handle.block_on(kpr.resolve_vault_secret_ref(uid, ft, lbl))
                    } else {
                        Ok(format!("mock-ksm-resolved:{uid}:{ft}"))
                    }
                })
            });
            match resolved {
                Ok(doc) => src.raw_doc = doc,
                Err(e) => return Err(emit_km_error_maybe_json(&e, as_json)),
            }
        }
    }

    Ok(())
}

const MAX_SAVED_PLAN_BYTES: u64 = 16 * 1024 * 1024;

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn build_saved_plan_artifact(family: &str, manifest_doc: &Value, plan: &Plan) -> (Value, String) {
    let mut plan_val = plan.to_json_value(false);
    let manifest_sha256 = km_core::governance::canonical_sha256(manifest_doc);
    if let Some(obj) = plan_val.as_object_mut() {
        obj.insert("schema".to_string(), Value::String(family.to_string()));
        obj.insert("allow_delete".to_string(), Value::Bool(plan.allow_delete));
        obj.insert("manifest_sha256".to_string(), Value::String(manifest_sha256));
        obj.insert(
            "terraform_workspace_digest".to_string(),
            plan.terraform_workspace_digest
                .as_deref()
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
    }
    let sha = km_core::governance::canonical_sha256(&plan_val);
    if let Some(obj) = plan_val.as_object_mut() {
        obj.insert("plan_sha256".to_string(), Value::String(sha.clone()));
    }
    (plan_val, sha)
}

fn write_saved_plan_artifact(
    out_path: &Path,
    family: &str,
    manifest_doc: &Value,
    plan: &Plan,
) -> Result<String, KmError> {
    let (artifact, sha) = build_saved_plan_artifact(family, manifest_doc, plan);
    let encoded = serde_json::to_vec_pretty(&artifact)
        .map_err(|e| KmError::capability(format!("failed serializing saved plan: {e}"), None))?;
    km_core::boundaries::fs::write_atomic_file_0600(
        out_path,
        &encoded,
        km_core::boundaries::fs::AtomicWriteOptions::default(),
        "saved plan",
    )?;
    Ok(sha)
}

/// Fast pre-flight validation of `--plan` / `--expected-plan-sha256` / live `--auto-approve`
/// requirements before connecting to a live provider.
fn check_auto_approve_plan_flags(
    plan_file: Option<&Path>,
    expected_plan_sha256: Option<&str>,
    auto_approve: bool,
    dry_run: bool,
    provider_mode: ProviderMode,
) -> Result<(), KmError> {
    let clean_sha = expected_plan_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if plan_file.is_some() && clean_sha.is_none() {
        return Err(KmError::capability(
            "--plan requires external --expected-plan-sha256 <64-hex>",
            Some("pass the approved 64-hex SHA-256 digest via --expected-plan-sha256".to_string()),
        ));
    }
    if plan_file.is_none() && clean_sha.is_some() {
        return Err(KmError::capability(
            "--expected-plan-sha256 requires --plan <path>",
            Some("pass the saved plan file via --plan <path>".to_string()),
        ));
    }
    if let Some(sha) = clean_sha {
        if !is_valid_sha256_hex(sha) {
            return Err(KmError::capability(
                "--expected-plan-sha256 must be a 64-character hexadecimal SHA-256 digest",
                Some("pass the exact 64-hex plan_sha256 emitted by `plan --out <path>`".to_string()),
            ));
        }
    }
    if auto_approve
        && !dry_run
        && provider_mode != ProviderMode::Mock
        && (plan_file.is_none() || clean_sha.is_none())
    {
        return Err(KmError::capability(
            "live --auto-approve requires --plan <path> and --expected-plan-sha256 <64-hex>",
            Some(
                "run `keeper-manifest plan --out plan.json`, review it, then re-run with --plan plan.json --expected-plan-sha256 <64-hex> or use interactive confirmation"
                    .to_string(),
            ),
        ));
    }
    Ok(())
}

fn load_and_verify_saved_plan_file(path: &Path, expected_lower: &str) -> Result<Value, KmError> {
    let meta = km_core::boundaries::fs::stat_nofollow(path).map_err(|e| {
        KmError::capability(
            format!(
                "cannot stat saved plan '{}': {}",
                path.display(),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;
    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(KmError::capability(
            format!(
                "refusing saved plan '{}' because it is a symlink or non-regular file",
                path.display()
            ),
            None,
        ));
    }
    if meta.len() > MAX_SAVED_PLAN_BYTES {
        return Err(KmError::capability(
            format!("refusing oversized saved plan '{}' ({} bytes)", path.display(), meta.len()),
            None,
        ));
    }
    let raw = read_manifest_text_safe(path)?;
    km_schema::check_json_nesting_depth(&raw, km_schema::DEFAULT_MAX_PARSE_DEPTH).map_err(|e| {
        KmError::capability(
            format!("saved plan '{}' rejected: {e}", path.display()),
            None,
        )
    })?;
    let mut saved_val: Value = serde_json::from_str(&raw).map_err(|e| {
        KmError::capability(
            format!(
                "saved plan '{}' is not valid JSON: {}",
                path.display(),
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;
    let saved_obj = saved_val.as_object_mut().ok_or_else(|| {
        KmError::capability("saved plan must be a JSON object", None)
    })?;
    let embedded_sha = saved_obj
        .remove("plan_sha256")
        .and_then(|v| v.as_str().map(|s| s.trim().to_ascii_lowercase()));

    let file_sha = km_core::governance::canonical_sha256(&saved_val);
    if file_sha != expected_lower {
        return Err(KmError::capability(
            format!(
                "saved plan SHA-256 mismatch: expected {expected_lower}, got {file_sha}"
            ),
            Some("regenerate the plan and pass its exact external --expected-plan-sha256".to_string()),
        ));
    }
    if let Some(emb) = embedded_sha.as_deref() {
        if emb != expected_lower {
            return Err(KmError::capability(
                format!(
                    "saved plan embedded plan_sha256 mismatch: expected {expected_lower}, embedded {emb}"
                ),
                Some("regenerate the plan artifact before applying".to_string()),
            ));
        }
    }
    Ok(saved_val)
}

/// Fast local pre-flight check against the saved plan file and pre-credential manifest digest
/// so tampered or mismatched saved plans fail closed before resolving any secrets from KSM.
/// Returns the verified parsed saved plan JSON so callers avoid reading the file twice.
fn preflight_saved_plan_binding(
    plan_file: Option<&Path>,
    expected_plan_sha256: Option<&str>,
    pre_cred_doc: &Value,
) -> Result<Option<Value>, KmError> {
    let Some(path) = plan_file else {
        return Ok(None);
    };
    let expected_lower = expected_plan_sha256
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    let saved_val = load_and_verify_saved_plan_file(path, &expected_lower)?;
    let expected_manifest_sha = km_core::governance::canonical_sha256(pre_cred_doc);
    if saved_val.get("manifest_sha256").and_then(Value::as_str) != Some(expected_manifest_sha.as_str())
    {
        return Err(KmError::capability(
            "saved plan manifest_sha256 drifted from the target manifest",
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    Ok(Some(saved_val))
}

/// Verify saved plan integrity and exact binding against the current manifest, computed plan,
/// and `Plan::terraform_workspace_digest` (C327).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn verify_saved_plan_binding(
    plan_file: Option<&Path>,
    expected_plan_sha256: Option<&str>,
    auto_approve: bool,
    dry_run: bool,
    provider_mode: ProviderMode,
    family: &str,
    manifest_doc: &Value,
    current_plan: &Plan,
) -> Result<(), KmError> {
    verify_saved_plan_binding_with_cached(
        None,
        plan_file,
        expected_plan_sha256,
        auto_approve,
        dry_run,
        provider_mode,
        family,
        manifest_doc,
        current_plan,
    )
}

#[allow(clippy::too_many_arguments)]
fn verify_saved_plan_binding_with_cached(
    cached_saved_val: Option<&Value>,
    plan_file: Option<&Path>,
    expected_plan_sha256: Option<&str>,
    auto_approve: bool,
    dry_run: bool,
    provider_mode: ProviderMode,
    family: &str,
    manifest_doc: &Value,
    current_plan: &Plan,
) -> Result<(), KmError> {
    check_auto_approve_plan_flags(
        plan_file,
        expected_plan_sha256,
        auto_approve,
        dry_run,
        provider_mode,
    )?;
    let Some(path) = plan_file else {
        return Ok(());
    };
    let expected_lower = expected_plan_sha256
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();

    let owned_val;
    let saved_val: &Value = match cached_saved_val {
        Some(v) => v,
        None => {
            owned_val = load_and_verify_saved_plan_file(path, &expected_lower)?;
            &owned_val
        }
    };

    let (current_val, current_sha) = build_saved_plan_artifact(family, manifest_doc, current_plan);
    if saved_val.get("terraform_workspace_digest") != current_val.get("terraform_workspace_digest")
    {
        return Err(KmError::capability(
            "saved plan terraform_workspace_digest drifted from the current Terraform workspace",
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    if saved_val.get("manifest_sha256") != current_val.get("manifest_sha256") {
        return Err(KmError::capability(
            "saved plan manifest_sha256 drifted from the target manifest",
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    if saved_val.get("schema") != current_val.get("schema") {
        return Err(KmError::capability(
            "saved plan schema drifted from the target manifest",
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    if saved_val.get("manifest_name") != current_val.get("manifest_name") {
        return Err(KmError::capability(
            "saved plan manifest_name drifted from the target manifest",
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    if current_sha != expected_lower {
        return Err(KmError::capability(
            format!(
                "computed plan drifted from approved saved plan (expected {expected_lower}, current {current_sha})"
            ),
            Some("re-run `plan --out <path>` and approve the new plan digest before applying".to_string()),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn cmd_apply(
    manifest_path: Option<PathBuf>,
    include_paths: &[PathBuf],
    allow_delete: bool,
    max_deletes: Option<usize>,
    allow_empty_delete: bool,
    auto_approve: bool,
    dry_run: bool,
    allow_plaintext_credentials: bool,
    ack_sealed: bool,
    state_from: Option<&Path>,
    context_overrides: &[String],
    rehearse_convergence: bool,
    as_json: bool,
    plan_file: Option<&Path>,
    expected_plan_sha256: Option<&str>,
    provider_mode: ProviderMode,
    kpr_cfg: &KprConnectConfig,
) -> u8 {
    if rehearse_convergence && provider_mode == ProviderMode::ServiceUnsupported {
        let err = KmError::capability(
            "provider 'service' is not implemented in CLI mode",
            Some("use `--provider mock` or `--provider kpr`".to_string()),
        );
        return emit_km_error_maybe_json(&err, as_json);
    }

    if let Err(e) = check_auto_approve_plan_flags(
        plan_file,
        expected_plan_sha256,
        auto_approve,
        dry_run,
        provider_mode,
    ) {
        return emit_km_error_maybe_json(&e, as_json);
    }

    let mut src = match prepare_loaded_source(manifest_path, include_paths) {
        Ok(s) => s,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };
    let pre_cred_doc = match canonicalize_document(&src.raw_doc) {
        Ok(doc) => doc,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };
    let had_cred_refs = if pre_cred_doc
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim() == APPLY_ENVELOPE_FAMILY)
    {
        pre_cred_doc
            .get("contexts")
            .and_then(Value::as_array)
            .is_some_and(|ctxs| {
                ctxs.iter()
                    .filter_map(|c| c.get("manifest"))
                    .any(has_credential_refs)
            })
    } else {
        has_credential_refs(&pre_cred_doc)
    };

    let cached_saved_plan = match preflight_saved_plan_binding(plan_file, expected_plan_sha256, &pre_cred_doc) {
        Ok(v) => v,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };

    if let Err(code) = check_and_resolve_apply_credentials(
        &mut src,
        allow_plaintext_credentials,
        ack_sealed,
        dry_run,
        as_json,
        provider_mode,
        kpr_cfg,
    )
    .await
    {
        return code;
    }

    // Fast capability refusal on interactive-only OAuth email providers (`gmail-oauth`, `microsoft-oauth`)
    if src
        .raw_doc
        .get("schema")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim() == APPLY_ENVELOPE_FAMILY)
    {
        if let Some(ctxs) = src.raw_doc.get("contexts").and_then(Value::as_array) {
            for ctx in ctxs {
                if let Some(sub_doc) = ctx.get("manifest") {
                    if let Err(e) =
                        km_provider::kpr_proto_workflows::validate_email_doc_providers(sub_doc)
                    {
                        return emit_km_error_maybe_json(&e, as_json);
                    }
                }
            }
        }
    } else if let Err(e) =
        km_provider::kpr_proto_workflows::validate_email_doc_providers(&src.raw_doc)
    {
        return emit_km_error_maybe_json(&e, as_json);
    }

    // Fast capability refusal on live `keeper-vault.v1` before mutations
    if provider_mode == ProviderMode::LiveKpr {
        if let Some(family_str) = src.raw_doc.get("schema").and_then(Value::as_str) {
            if family_str == VAULT_FAMILY {
                if let Ok(vm_preview) = VaultManifestV1::from_document(&src.raw_doc) {
                    if !vm_preview.shared_folders.is_empty() {
                        let err = KmError::capability(
                            "keeper-vault.v1 shared_folders[] live apply is not supported; use keeper-vault-sharing.v1",
                            None,
                        );
                        return emit_km_error_maybe_json(&err, as_json);
                    }
                }
                let has_folder = kpr_cfg.folder_uid.is_some()
                    || std::env::var("KEEPER_DECLARATIVE_FOLDER")
                        .ok()
                        .is_some_and(|s| !s.trim().is_empty());
                if !has_folder {
                    let err = KmError::capability(
                        "live keeper-vault.v1 apply requires --folder-uid or KEEPER_DECLARATIVE_FOLDER",
                        Some("pass --folder-uid <FOLDER_UID>".to_string()),
                    );
                    return emit_km_error_maybe_json(&err, as_json);
                }
            }
        }
    }

    let post_cred_src = src.clone();

    let mut bundle = match build_plan_bundle(
        &mut src,
        allow_delete,
        state_from,
        context_overrides,
        provider_mode,
        kpr_cfg,
        false, // `apply` never downgrades `enforce` locks via KEEPER_MANIFEST_LOCK_PLAN_WARN_ONLY
        had_cred_refs.then_some(&pre_cred_doc),
    )
    .await
    {
        Ok(b) => b,
        Err(e) => return emit_km_error_maybe_json(&e, as_json),
    };
    apply_delete_safety_guards(&mut bundle.plan, &src.raw_doc, max_deletes, allow_empty_delete);

    if !as_json {
        if let TypedSubject::Envelope { ref sub_plans, .. } = bundle.subject {
            for (idx, (ctx_name, sub_plan)) in sub_plans.iter().enumerate() {
                if idx > 0 {
                    println!();
                }
                println!("Context: {}", redact_str(ctx_name));
                print!("{}", render_plan_table(sub_plan));
            }
        } else {
            print!("{}", render_plan_table(&bundle.plan));
        }
    }

    if dry_run {
        if as_json {
            let plan_val = bundle.plan.to_json_value(false);
            let payload = json!({
                "ok": bundle.plan.conflicts().is_empty(),
                "manifest_name": redact_str(&bundle.plan.manifest_name),
                "family": &bundle.family,
                "dry_run": true,
                "clean": bundle.plan.is_clean(),
                "summary": plan_val["summary"],
                "plan": plan_val,
                "outcomes": [],
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        }
        return exit_code_from_plan(&bundle.plan);
    }

    if bundle.plan.is_clean() {
        if as_json {
            let plan_val = bundle.plan.to_json_value(false);
            let payload = json!({
                "ok": true,
                "manifest_name": redact_str(&bundle.plan.manifest_name),
                "family": &bundle.family,
                "dry_run": false,
                "clean": true,
                "convergence_verified": rehearse_convergence,
                "summary": plan_val["summary"],
                "outcomes": [],
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        } else {
            println!("nothing to do.");
        }
        return EXIT_OK;
    }

    let conflicts = bundle.plan.conflicts();
    if !conflicts.is_empty() {
        for c in &conflicts {
            if let Some(ref r) = c.reason {
                eprintln!("conflict: {}", redact_str(r));
            }
        }
        let msg = format!("{} conflict(s) must be resolved first.", conflicts.len());
        eprintln!("{msg}");
        if as_json {
            let payload = json!({
                "ok": false,
                "manifest_name": redact_str(&bundle.plan.manifest_name),
                "family": &bundle.family,
                "error": msg,
                "category": "conflict",
                "exit_code": EXIT_CONFLICT,
                "plan": bundle.plan.to_json_value(false),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        }
        return EXIT_CONFLICT;
    }

    let approval_plan = bundle.approval_plan.as_ref().unwrap_or(&bundle.plan);
    if let Err(e) = verify_saved_plan_binding_with_cached(
        cached_saved_plan.as_ref(),
        plan_file,
        expected_plan_sha256,
        auto_approve,
        dry_run,
        provider_mode,
        &bundle.family,
        &pre_cred_doc,
        approval_plan,
    ) {
        return emit_km_error_maybe_json(&e, as_json);
    }

    if !auto_approve && !confirm_interactive("Proceed?") {
        eprintln!("Aborted!");
        if as_json {
            let payload = json!({
                "ok": false,
                "error": "Aborted!",
                "category": "aborted",
                "exit_code": EXIT_GENERIC,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&payload).unwrap_or_default()
            );
        }
        return EXIT_GENERIC;
    }

    let workdir = src
        .base_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();

    let mut checkpoint = ApplyCheckpoint::load_or_new(&src.base_path, &bundle.plan.manifest_name);

    let outcomes_res: Result<Vec<ApplyOutcome>, KmError> = match (&bundle.subject, provider_mode) {
        (TypedSubject::Vault(_), ProviderMode::Mock) => bundle
            .mock_provider
            .as_mut()
            .expect("mock_provider initialized")
            .apply_vault_plan(&bundle.plan, false, Some(&mut checkpoint)),
        (TypedSubject::Ksm, ProviderMode::Mock) => bundle
            .mock_provider
            .as_mut()
            .expect("mock_provider initialized")
            .apply_ksm_plan(&bundle.plan, false, Some(&mut checkpoint)),
        (TypedSubject::Envelope { .. }, ProviderMode::Mock)
        | (TypedSubject::AnyFamily { .. }, ProviderMode::Mock) => bundle
            .mock_provider
            .as_mut()
            .expect("mock_provider initialized")
            .apply_any_family(
                &bundle.family,
                &src.raw_doc,
                &bundle.plan,
                false,
                Some(&mut checkpoint),
            ),
        (TypedSubject::Vault(vm), ProviderMode::LiveKpr) => {
            bundle
                .kpr_provider
                .as_ref()
                .expect("kpr_provider initialized")
                .apply_vault_plan_with_workdir(
                    vm,
                    &bundle.plan,
                    false,
                    Some(&workdir),
                    Some(&mut checkpoint),
                )
                .await
        }
        (TypedSubject::Ksm, ProviderMode::LiveKpr) => {
            bundle
                .kpr_provider
                .as_ref()
                .expect("kpr_provider initialized")
                .apply_ksm_plan(&bundle.plan, false, Some(&mut checkpoint))
                .await
        }
        (
            TypedSubject::Envelope {
                sub_plans,
                live_state,
                context_kprs,
                deferred_mc_contexts,
            },
            ProviderMode::LiveKpr,
        ) => {
            let ordered_ctxs = match ordered_envelope_contexts(&src.raw_doc) {
                Ok(v) => v,
                Err(e) => return emit_km_error_maybe_json(&e, as_json),
            };
            let base_stem = if src.manifest_name.trim().is_empty() {
                "apply-envelope"
            } else {
                src.manifest_name.trim()
            };
            let mut refreshed_live = live_state.as_object().cloned().unwrap_or_default();
            let mut all_outcomes = Vec::new();
            let mut exec_err: Option<KmError> = None;
            let mut applied_prior_context = false;
            for ctx_val in &ordered_ctxs {
                let ctx_name = ctx_val
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("vault");
                let sub_doc = ctx_val.get("manifest").unwrap_or(&Value::Null);
                let sub_family = match validate_manifest_document(sub_doc) {
                    Ok(f) => f,
                    Err(e) => {
                        exec_err = Some(e);
                        break;
                    }
                };
                let has_depends_on = ctx_val
                    .get("depends_on")
                    .and_then(Value::as_array)
                    .is_some_and(|a| !a.is_empty());
                let Some((_, planned_sub_plan)) = sub_plans.iter().find(|(n, _)| n == ctx_name) else {
                    continue;
                };
                let Some(stored_kpr) = context_kprs.get(ctx_name) else {
                    exec_err = Some(KmError::manifest(format!(
                        "missing live provider session for context '{ctx_name}'"
                    )));
                    break;
                };
                let mut eff_ctx_kpr = stored_kpr.clone();
                let mut eff_sub_plan = planned_sub_plan.clone();
                let is_deferred = deferred_mc_contexts.contains(ctx_name);
                // RS-07: Re-discover and re-plan downstream envelope contexts (not only deferred
                // MCs) right before applying so objects created by `depends_on` predecessors are
                // seen as existing rather than re-created.
                if is_deferred || has_depends_on || applied_prior_context {
                    if is_deferred {
                        let _ = eff_ctx_kpr.keeper().enterprise().sync_data().await;
                        if let Some(outer_mc) = ctx_val.get("target_mc").filter(|v| !v.is_null()) {
                            if sub_doc.get("target_mc").is_none_or(Value::is_null) {
                                match eff_ctx_kpr.with_target_mc(outer_mc).await {
                                    Ok(switched) => eff_ctx_kpr = switched,
                                    Err(e) => {
                                        exec_err = Some(e);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    let sub_stem = format!("{base_stem}-{ctx_name}");
                    match eff_ctx_kpr
                        .discover_any_family(&sub_family, sub_doc, &sub_stem, &workdir)
                        .await
                    {
                        Ok(fresh_sub_live) => {
                            refreshed_live.insert(ctx_name.to_string(), fresh_sub_live);
                            match compute_apply_envelope_plans(
                                &src.raw_doc,
                                &Value::Object(refreshed_live.clone()),
                                &src.manifest_name,
                                allow_delete,
                                true,
                            ) {
                                Ok(fresh_plans) => {
                                    if let Some((_, fp)) =
                                        fresh_plans.into_iter().find(|(n, _)| n == ctx_name)
                                    {
                                        eff_sub_plan = fp;
                                    }
                                }
                                Err(e) => {
                                    exec_err = Some(e);
                                    break;
                                }
                            }
                        }
                        Err(e) => {
                            exec_err = Some(e);
                            break;
                        }
                    }
                }
                match eff_ctx_kpr
                    .apply_any_family(&sub_family, sub_doc, &eff_sub_plan, false, &workdir, None)
                    .await
                {
                    Ok(mut sub_outs) => {
                        if sub_outs
                            .iter()
                            .any(|o| matches!(o.action.as_str(), "create" | "update" | "delete"))
                        {
                            applied_prior_context = true;
                        }
                        for o in &mut sub_outs {
                            o.details
                                .insert("context".to_string(), Value::String(ctx_name.to_string()));
                        }
                        all_outcomes.extend(sub_outs);
                    }
                    Err(e) => {
                        exec_err = Some(e);
                        break;
                    }
                }
            }
            if let Some(e) = exec_err {
                Err(e)
            } else {
                checkpoint.clear();
                Ok(all_outcomes)
            }
        }
        (
            TypedSubject::AnyFamily {
                family,
                standalone_local_live,
            },
            ProviderMode::LiveKpr,
        ) => {
            if *standalone_local_live {
                match km_provider::kpr_proto_workflows::apply_slice4_live(
                    None,
                    kpr_cfg.folder_uid.as_deref(),
                    family,
                    &src.raw_doc,
                    &bundle.plan,
                    false,
                    &workdir,
                )
                .await
                {
                    Ok(Some(outs)) => {
                        checkpoint.clear();
                        Ok(outs)
                    }
                    Ok(None) => Err(KmError::capability(
                        format!("standalone live apply not supported for '{family}'"),
                        None,
                    )),
                    Err(e) => Err(e),
                }
            } else {
                bundle
                    .kpr_provider
                    .as_ref()
                    .expect("kpr_provider initialized")
                    .apply_any_family(
                        family,
                        &src.raw_doc,
                        &bundle.plan,
                        false,
                        &workdir,
                        Some(&mut checkpoint),
                    )
                    .await
            }
        }
        _ => Err(KmError::capability("unsupported apply combination", None)),
    };

    let outcomes = match outcomes_res {
        Ok(o) => o,
        Err(e) => return emit_km_error_prefixed_maybe_json("provider error", &e, as_json),
    };

    if rehearse_convergence {
        match provider_mode {
            ProviderMode::Mock => {
                if let Some(ref mock) = bundle.mock_provider {
                    if let Err(msg) = verify_mock_convergence(
                        mock,
                        &bundle.family,
                        &src.raw_doc,
                        &src.manifest_name,
                        allow_delete,
                    ) {
                        let red = redact_str(&msg);
                        eprintln!("error: {red}");
                        if as_json {
                            let payload = json!({
                                "ok": false,
                                "error": red,
                                "category": "convergence error",
                                "exit_code": EXIT_GENERIC,
                            });
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&payload).unwrap_or_default()
                            );
                        }
                        return EXIT_GENERIC;
                    }
                }
            }
            ProviderMode::LiveKpr => {
                let mut re_src = post_cred_src;
                let rebundle = match build_plan_bundle(
                    &mut re_src,
                    allow_delete,
                    state_from,
                    context_overrides,
                    provider_mode,
                    kpr_cfg,
                    false,
                    None,
                )
                .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        return emit_km_error_prefixed_maybe_json("rehearsal error", &e, as_json);
                    }
                };
                if !rebundle.plan.is_clean() {
                    let msg = format!(
                        "rehearsal convergence failed for '{}' ({}): post-apply live re-plan still has +{} ~{} -{} !{}",
                        rebundle.plan.manifest_name,
                        rebundle.family,
                        rebundle.plan.creates().len(),
                        rebundle.plan.updates().len(),
                        rebundle.plan.deletes().len(),
                        rebundle.plan.conflicts().len()
                    );
                    let red = redact_str(&msg);
                    eprintln!("error: {red}");
                    if as_json {
                        let payload = json!({
                            "ok": false,
                            "error": red,
                            "category": "convergence error",
                            "exit_code": EXIT_GENERIC,
                            "replan": rebundle.plan.to_json_value(false),
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_default()
                        );
                    }
                    return EXIT_GENERIC;
                }
            }
            ProviderMode::ServiceUnsupported => unreachable!(),
        }
    }

    if as_json {
        let mut create_cnt = 0usize;
        let mut update_cnt = 0usize;
        let mut delete_cnt = 0usize;
        let mut noop_cnt = 0usize;
        let mut redacted_outcomes = Vec::with_capacity(outcomes.len());
        for o in &outcomes {
            match o.action.as_str() {
                "create" => create_cnt += 1,
                "update" => update_cnt += 1,
                "delete" => delete_cnt += 1,
                "noop" | "skip" => noop_cnt += 1,
                _ => {}
            }
            redacted_outcomes.push(json!({
                "uid_ref": redact_str(&o.uid_ref),
                "keeper_uid": redact_str(&o.keeper_uid),
                "action": &o.action,
                "details": redact_value(&Value::Object(o.details.clone())),
            }));
        }
        let payload = json!({
            "ok": true,
            "manifest_name": redact_str(&bundle.plan.manifest_name),
            "family": &bundle.family,
            "dry_run": false,
            "clean": false,
            "convergence_verified": rehearse_convergence,
            "summary": {
                "create": create_cnt,
                "update": update_cnt,
                "delete": delete_cnt,
                "noop": noop_cnt,
            },
            "outcomes": redacted_outcomes,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        print!("{}", render_outcomes_table(&outcomes));
    }
    EXIT_OK
}

// ============================================================================
// Formatting & Error Rendering
// ============================================================================

fn resolve_plan_format(as_json: bool, output_format: Option<&str>) -> Result<String, KmError> {
    let Some(raw) = output_format else {
        return Ok(if as_json { "json" } else { "table" }.to_string());
    };
    let norm = raw.trim().to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "json" | "table" | "atlantis" | "github-comment"
    ) {
        Ok(norm)
    } else {
        Err(KmError::capability(
            format!(
                "plan output format `{raw}` is not implemented (supported formats: json, table, atlantis, github-comment)"
            ),
            Some(
                "use `--json`, `--format json`, `--format table`, `--format atlantis`, or `--format github-comment`"
                    .to_string(),
            ),
        ))
    }
}

fn render_plan_table(plan: &Plan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Plan: {}\n",
        km_core::strip_ansi_and_bidi(&redact_str(&plan.manifest_name))
    ));
    out.push_str(&format!(
        "{:<10} {:<20} {:<24} {:<24} {:<24} {}\n",
        "Action", "Type", "uid_ref", "Title", "Keeper UID", "Note"
    ));
    for c in plan.ordered() {
        let uref = c
            .uid_ref
            .as_deref()
            .map(|s| km_core::strip_ansi_and_bidi(&redact_str(s)))
            .unwrap_or_else(|| "-".to_string());
        let kuid = c
            .keeper_uid
            .as_deref()
            .map(|s| km_core::strip_ansi_and_bidi(&redact_str(s)))
            .unwrap_or_else(|| "-".to_string());
        let note = c
            .reason
            .as_deref()
            .map(|s| km_core::strip_ansi_and_bidi(&redact_str(s)))
            .unwrap_or_default();
        out.push_str(&format!(
            "{:<10} {:<20} {:<24} {:<24} {:<24} {}\n",
            c.kind.as_str(),
            km_core::strip_ansi_and_bidi(&redact_str(&c.resource_type)),
            uref,
            km_core::strip_ansi_and_bidi(&redact_str(&c.title)),
            kuid,
            note
        ));
    }
    let skip_cnt = plan.skips().len();
    if skip_cnt > 0 {
        out.push_str(&format!(
            "+{} create, ~{} update, -{} delete, !{} conflict, ·{} noop ({} unmanaged skipped)\n",
            plan.creates().len(),
            plan.updates().len(),
            plan.deletes().len(),
            plan.conflicts().len(),
            plan.noops().len(),
            skip_cnt
        ));
    } else {
        out.push_str(&format!(
            "+{} create, ~{} update, -{} delete, !{} conflict, ·{} noop\n",
            plan.creates().len(),
            plan.updates().len(),
            plan.deletes().len(),
            plan.conflicts().len(),
            plan.noops().len()
        ));
    }
    out
}

fn render_diff_text(plan: &Plan) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Diff for {}\n",
        km_core::strip_ansi_and_bidi(&redact_str(&plan.manifest_name))
    ));
    let mut skipped_unmanaged = 0usize;
    for c in &plan.changes {
        if c.kind == ChangeKind::Noop {
            continue;
        }
        if c.kind == ChangeKind::Skip {
            skipped_unmanaged += 1;
            continue;
        }
        out.push_str(&format!(
            "--- {} · {} · {} ---\n",
            c.kind.as_str(),
            km_core::strip_ansi_and_bidi(&redact_str(&c.resource_type)),
            km_core::strip_ansi_and_bidi(&redact_str(&c.title))
        ));
        if !c.before.is_empty() {
            let red = redact_value(&Value::Object(c.before.clone()));
            out.push_str(&format!(
                "before:\n{}\n",
                km_core::strip_ansi_and_bidi(&serde_json::to_string_pretty(&red).unwrap_or_default())
            ));
        }
        if !c.after.is_empty() {
            let red = redact_value(&Value::Object(c.after.clone()));
            out.push_str(&format!(
                "after:\n{}\n",
                km_core::strip_ansi_and_bidi(&serde_json::to_string_pretty(&red).unwrap_or_default())
            ));
        }
        if let Some(ref r) = c.reason {
            out.push_str(&format!("{}\n", km_core::strip_ansi_and_bidi(&redact_str(r))));
        }
    }
    if skipped_unmanaged > 0 {
        out.push_str(&format!(
            "({skipped_unmanaged} unmanaged live resource(s) skipped)\n"
        ));
    }
    out
}

fn render_outcomes_table(outcomes: &[ApplyOutcome]) -> String {
    let mut out = String::from("Apply results\n");
    out.push_str(&format!(
        "{:<10} {:<26} {:<24} {}\n",
        "Action", "uid_ref", "Keeper UID", "Details"
    ));
    let mut skipped_unmanaged = 0usize;
    for o in outcomes {
        let is_unmanaged_skip = o.action == "skip"
            || (o.action == "noop"
                && o.details
                    .get("reason")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.starts_with("unmanaged ")));
        if is_unmanaged_skip {
            skipped_unmanaged += 1;
            continue;
        }
        let red_details = redact_value(&Value::Object(o.details.clone()));
        let detail_str = red_details
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| match v {
                        Value::String(s) => format!("{k}={s}"),
                        _ => format!("{k}={v}"),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        let kuid = if o.keeper_uid.is_empty() {
            "-".to_string()
        } else {
            redact_str(&o.keeper_uid)
        };
        out.push_str(&format!(
            "{:<10} {:<26} {:<24} {}\n",
            o.action,
            km_core::strip_ansi_and_bidi(&redact_str(&o.uid_ref)),
            km_core::strip_ansi_and_bidi(&kuid),
            km_core::strip_ansi_and_bidi(&detail_str)
        ));
    }
    if skipped_unmanaged > 0 {
        out.push_str(&format!(
            "({skipped_unmanaged} unmanaged live object(s) skipped)\n"
        ));
    }
    out
}

fn render_atlantis_plan(plan: &Plan, manifest_path: &Path) -> String {
    let mut rows = vec![
        format!(
            "**Keeper Manifest Plan** - `{}`",
            md_escape(&redact_str(&manifest_path.to_string_lossy()))
        ),
        String::new(),
        "| Resource | Action | Details |".to_string(),
        "|----------|--------|---------|".to_string(),
    ];
    let mut changes = plan.ordered();
    for c in plan.conflicts() {
        if !changes.iter().any(|x| {
            x.uid_ref == c.uid_ref && x.title == c.title && x.kind == ChangeKind::Conflict
        }) {
            changes.push(c.clone());
        }
    }
    if changes.is_empty() {
        rows.push("| - | NOOP | No changes |".to_string());
    } else {
        for c in &changes {
            let res = format!(
                "{} / {}",
                c.resource_type,
                c.uid_ref.as_deref().unwrap_or(&c.title)
            );
            rows.push(format!(
                "| {} | {} | {} |",
                md_escape(&redact_str(&res)),
                c.kind.as_str().to_ascii_uppercase(),
                md_escape(&markdown_change_details(c))
            ));
        }
    }
    rows.push(String::new());
    rows.push(format!(
        "Summary: {} create, {} update, {} deletes",
        plan.creates().len(),
        plan.updates().len(),
        plan.deletes().len()
    ));
    rows.join("\n")
}

fn render_github_comment_plan(plan: &Plan, manifest_path: &Path) -> String {
    let cnt = plan.creates().len()
        + plan.updates().len()
        + plan.deletes().len()
        + plan.conflicts().len();
    let body = render_atlantis_plan(plan, manifest_path);
    format!("<details><summary>Keeper Manifest Plan: {cnt} changes</summary>\n\n{body}\n\n</details>")
}

fn markdown_change_details(c: &Change) -> String {
    if let Some(ref r) = c.reason {
        return redact_str(r);
    }
    match c.kind {
        ChangeKind::Create => format!("New {}", c.resource_type),
        ChangeKind::Delete => "Removed from manifest".to_string(),
        ChangeKind::Conflict => "Conflict".to_string(),
        ChangeKind::Update => {
            let mut keys: BTreeSet<&String> = c.before.keys().collect();
            keys.extend(c.after.keys());
            for k in keys {
                let b = c.before.get(k);
                let a = c.after.get(k);
                if b != a {
                    let rb = b.map(redact_value).unwrap_or(Value::Null);
                    let ra = a.map(redact_value).unwrap_or(Value::Null);
                    return format!("{k}: {rb} -> {ra}");
                }
            }
            let _ = REDACTED_SENTINEL;
            "Fields changed".to_string()
        }
        _ => "No change".to_string(),
    }
}

fn md_escape(s: &str) -> String {
    let clean = km_core::strip_ansi_and_bidi(s);
    let mut out = String::with_capacity(clean.len());
    for c in clean.chars() {
        match c {
            '\n' | '\r' => out.push(' '),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '|' => out.push_str("\\|"),
            '`' => out.push('\''),
            '[' => out.push_str("\\["),
            ']' => out.push_str("\\]"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn confirm_interactive(prompt: &str) -> bool {
    eprint!("{prompt} [y/N]: ");
    let _ = io::stderr().flush();
    let mut buf = String::new();
    if io::stdin().read_line(&mut buf).is_err() {
        return false;
    }
    matches!(buf.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn error_prefix_for(err: &KmError) -> &'static str {
    match err {
        KmError::Manifest { .. } | KmError::Collision { .. } => "manifest error",
        KmError::Schema { .. } => "validation failed",
        KmError::Ref { .. } => "reference error",
        KmError::Ownership { .. } => "ownership error",
        KmError::Locked { .. } => "lock error",
        KmError::Capability { .. } => "capability error",
    }
}

fn emit_km_error_maybe_json(err: &KmError, as_json: bool) -> u8 {
    emit_km_error_prefixed_maybe_json(error_prefix_for(err), err, as_json)
}

fn emit_km_error_prefixed(prefix: &str, err: &KmError) -> u8 {
    emit_km_error_prefixed_maybe_json(prefix, err, false)
}

fn emit_km_error_prefixed_maybe_json(prefix: &str, err: &KmError, as_json: bool) -> u8 {
    let msg = redact_str(&err.format_with_hint());
    eprintln!("{prefix}: {msg}");
    let code = err.exit_code() as u8;
    if as_json {
        let payload = json!({
            "ok": false,
            "error": msg,
            "category": prefix,
            "exit_code": code,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    }
    code
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_command_tree_is_valid() {
        Cli::command().debug_assert();
    }

    #[tokio::test]
    async fn envelope_and_spec_state_from_and_rehearse_convergence() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. keeper-manifest-spec.v1 --state-from diff & convergence
        let spec_v1 = dir.path().join("spec-v1.yaml");
        let spec_v2 = dir.path().join("spec-v2.yaml");
        std::fs::write(
            &spec_v1,
            "schema: keeper-manifest-spec.v1\nname: auth-spec\nspecs:\n  - uid_ref: spec.one\n    title: Spec One\n    manifest_yaml: \"schema: ai-token.v1\\n\"\n",
        )
        .expect("write spec_v1");
        std::fs::write(
            &spec_v2,
            "schema: keeper-manifest-spec.v1\nname: auth-spec\nspecs:\n  - uid_ref: spec.one\n    title: Spec One\n    manifest_yaml: \"schema: ai-token.v1\\n\"\n  - uid_ref: spec.two\n    title: Spec Two\n    manifest_yaml: \"schema: keeper-ksm.v1\\n\"\n",
        )
        .expect("write spec_v2");

        let cfg = KprConnectConfig::default();

        // Identical spec with --state-from -> clean (0)
        let code_same = cmd_plan(
            Some(spec_v1.clone()),
            &[],
            false,
            None,
            false,
            false,
            true,
            None,
            Some(&spec_v1),
            &[],
            None,
            false,
            true,
            None,
            ProviderMode::Mock,
            &cfg,
        )
        .await;
        assert_eq!(code_same, EXIT_OK);

        // Updated spec with --state-from -> changes (2) + convergence verified!
        let code_diff = cmd_plan(
            Some(spec_v2.clone()),
            &[],
            true,
            None,
            false,
            true,
            true,
            None,
            Some(&spec_v1),
            &[],
            None,
            false,
            true,
            None,
            ProviderMode::Mock,
            &cfg,
        )
        .await;
        assert_eq!(code_diff, EXIT_CHANGES_OR_SCHEMA);

        // 2. keeper-manifest-apply-envelope.v1 plan --json, diff, and apply --rehearse-convergence
        let env_path = dir.path().join("envelope.yaml");
        let env_yaml = r#"schema: keeper-manifest-apply-envelope.v1
name: acme-envelope
contexts:
  - name: msp
    manifest:
      schema: msp-environment.v1
      name: acme-msp
      managed_companies:
        - name: Acme Corp
          plan: Enterprise
          seats: 25
  - name: vault
    manifest:
      schema: keeper-vault.v1
      records:
        - uid_ref: rec.admin
          type: login
          title: Acme Admin
          fields:
            - type: login
              value: [ops@acme.example]
"#;
        std::fs::write(&env_path, env_yaml).expect("write envelope");

        let code_env_plan = cmd_plan(
            Some(env_path.clone()),
            &[],
            false,
            None,
            false,
            true,
            true,
            None,
            None,
            &["msp=/tmp/unused-mock".to_string()],
            None,
            false,
            true,
            None,
            ProviderMode::Mock,
            &cfg,
        )
        .await;
        assert_eq!(code_env_plan, EXIT_CHANGES_OR_SCHEMA);

        // Unknown context name -> exit 2
        let code_bad_ctx = cmd_plan(
            Some(env_path.clone()),
            &[],
            false,
            None,
            false,
            false,
            false,
            None,
            None,
            &["bogus=/tmp/x".to_string()],
            None,
            false,
            false,
            None,
            ProviderMode::Mock,
            &cfg,
        )
        .await;
        assert_eq!(code_bad_ctx, EXIT_CHANGES_OR_SCHEMA);

        // Apply envelope with --rehearse-convergence -> exit 0
        let code_env_apply = cmd_apply(
            Some(env_path.clone()),
            &[],
            false,
            None,
            false,
            true,
            false,
            false,
            false,
            None,
            &[],
            true,
            false,
            None,
            None,
            ProviderMode::Mock,
            &cfg,
        )
        .await;
        assert_eq!(code_env_apply, EXIT_OK);

        // 3. Top-level CLI parse + dispatch across drift-watch, extra subcommands, and diff
        let cli_doc = Cli::try_parse_from(["keeper-manifest", "doctor", "--json"]).expect("parse doctor");
        assert_eq!(run_cli(cli_doc).await, EXIT_OK);

        let cli_shim = Cli::try_parse_from([
            "keeper-manifest",
            "shim-info",
            "--output-contract-version",
            "1.1",
        ])
        .expect("parse shim-info");
        assert_eq!(run_cli(cli_shim).await, EXIT_OK);

        let cli_dw = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "drift-watch",
            env_path.to_str().unwrap(),
            "--once",
            "--dry-run",
            "--json",
        ])
        .expect("parse drift-watch");
        assert_eq!(run_cli(cli_dw).await, EXIT_CHANGES_OR_SCHEMA);
    }

    #[test]
    fn c327_saved_plan_fingerprint_binding_for_live_auto_approve() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plan_path = dir.path().join("plan.json");
        let doc = json!({
            "schema": "keeper-vault.v1",
            "name": "acme-vault",
            "records": [{"uid_ref": "r1", "title": "App"}]
        });
        let drifted_doc = json!({
            "schema": "keeper-vault.v1",
            "name": "acme-vault",
            "records": [{"uid_ref": "r1", "title": "App-CHANGED"}]
        });
        let mut plan = Plan::new("acme-vault", vec![], vec![]);
        plan.terraform_workspace_digest = Some("aaa111".to_string());
        let sha = write_saved_plan_artifact(&plan_path, "keeper-vault.v1", &doc, &plan)
            .expect("write saved plan");
        assert_eq!(sha.len(), 64);

        // 1. Bare live --auto-approve refused.
        assert!(verify_saved_plan_binding(
            None,
            None,
            true,
            false,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &doc,
            &plan,
        )
        .is_err());

        // 2. --plan without --expected-plan-sha256 refused; --expected-plan-sha256 without --plan refused.
        assert!(check_auto_approve_plan_flags(
            Some(&plan_path),
            None,
            true,
            false,
            ProviderMode::LiveKpr
        )
        .is_err());
        assert!(check_auto_approve_plan_flags(
            None,
            Some(&sha),
            true,
            false,
            ProviderMode::LiveKpr
        )
        .is_err());

        // 3. Wrong SHA refused.
        let wrong_sha = "0".repeat(64);
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&wrong_sha),
            true,
            false,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &doc,
            &plan,
        )
        .is_err());

        // 4. Matching SHA + manifest + terraform_workspace_digest accepted.
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&sha),
            true,
            false,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &doc,
            &plan,
        )
        .is_ok());

        // 5. Drifted manifest refused.
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&sha),
            true,
            false,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &drifted_doc,
            &plan,
        )
        .is_err());

        // 6. Drifted Plan::terraform_workspace_digest refused.
        let mut drifted_plan = plan.clone();
        drifted_plan.terraform_workspace_digest = Some("bbb222".to_string());
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&sha),
            true,
            false,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &doc,
            &drifted_plan,
        )
        .is_err());

        // 7. Mock/offline and live --dry-run remain usable without --plan.
        assert!(verify_saved_plan_binding(
            None,
            None,
            true,
            false,
            ProviderMode::Mock,
            "keeper-vault.v1",
            &doc,
            &plan,
        )
        .is_ok());
        assert!(verify_saved_plan_binding(
            None,
            None,
            true,
            true,
            ProviderMode::LiveKpr,
            "keeper-vault.v1",
            &doc,
            &plan,
        )
        .is_ok());

        // 8. Symlinked saved plan refused on Unix.
        #[cfg(unix)]
        {
            let link_path = dir.path().join("plan-link.json");
            std::os::unix::fs::symlink(&plan_path, &link_path).unwrap();
            assert!(verify_saved_plan_binding(
                Some(&link_path),
                Some(&sha),
                true,
                false,
                ProviderMode::LiveKpr,
                "keeper-vault.v1",
                &doc,
                &plan,
            )
            .is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c368_saved_plan_alias_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest_path = dir.path().join("alias_pam.yaml");
        let plan_path = dir.path().join("plan.json");

        // Uses accepted aliases: `hostname` -> `host`, `gateway_uid` -> `gateway_uid_ref`,
        // and `pam_config_uid_ref` -> `pam_configuration_uid_ref`.
        let alias_yaml = "\
version: \"1\"
name: c368-alias-test
shared_folders:
  resources:
    uid_ref: sf-res
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
gateways:
  - uid_ref: gw-1
    name: \"Example Gateway\"
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg-1
    environment: local
    title: \"Local PAM Config\"
    gateway_uid: gw-1
    options:
      connections: \"on\"
      rotation: \"off\"
      tunneling: \"on\"
    network_id: net-1
    network_cidr: 10.16.9.0/28
resources:
  - uid_ref: host-1
    type: pamMachine
    title: \"host-1\"
    pam_config_uid_ref: cfg-1
    shared_folder: resources
    hostname: 10.16.9.10
    port: \"22\"
    ssl_verification: false
    operating_system: Linux
    pam_settings:
      options:
        connections: \"on\"
        tunneling: \"on\"
      allow_supply_host: false
      connection:
        protocol: ssh
        port: \"22\"
        allow_supply_user: true
        scrollback: 5000
        rotate_on_termination: false
        clear_launch_user: true
";
        std::fs::write(&manifest_path, alias_yaml).expect("write manifest");

        // Also confirm canonicalize_document preserves credential refs while mapping aliases.
        let cred_alias_doc = json!({
            "hostname": "10.16.9.10",
            "password_ksm_ref": "KjdbwMcv_LYUn3DGii3rYA:password"
        });
        let canon_cred = canonicalize_document(&cred_alias_doc).expect("canonicalize cred doc");
        assert_eq!(canon_cred["host"], "10.16.9.10");
        assert!(canon_cred.get("hostname").is_none());
        assert_eq!(
            canon_cred["password_ksm_ref"],
            "KjdbwMcv_LYUn3DGii3rYA:password"
        );

        // 1. `plan --out` exits 2 (changes planned) and writes a valid saved plan SHA.
        let cli_plan = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "plan",
            manifest_path.to_str().unwrap(),
            "--out",
            plan_path.to_str().unwrap(),
            "--json",
        ])
        .expect("parse plan");
        assert_eq!(run_cli(cli_plan).await, EXIT_CHANGES_OR_SCHEMA);

        let saved_raw = std::fs::read_to_string(&plan_path).expect("read saved plan");
        let saved_json: Value = serde_json::from_str(&saved_raw).expect("parse saved plan");
        let plan_sha = saved_json["plan_sha256"]
            .as_str()
            .expect("plan_sha256 present")
            .to_string();
        assert_eq!(plan_sha.len(), 64);

        // 2. Approved `apply --plan --expected-plan-sha256 --auto-approve` succeeds (exit 0).
        let cli_apply = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "apply",
            manifest_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--expected-plan-sha256",
            &plan_sha,
            "--auto-approve",
        ])
        .expect("parse apply");
        assert_eq!(run_cli(cli_apply).await, EXIT_OK);

        // 3. Drifted manifest must still be rejected with exit 5.
        let drifted_yaml = alias_yaml.replace("10.16.9.10", "10.16.9.99");
        std::fs::write(&manifest_path, drifted_yaml).expect("write drifted manifest");
        let cli_drifted = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "apply",
            manifest_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--expected-plan-sha256",
            &plan_sha,
            "--auto-approve",
        ])
        .expect("parse drifted apply");
        assert_eq!(run_cli(cli_drifted).await, EXIT_CAPABILITY);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c372_saved_plan_password_ksm_ref_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest_path = dir.path().join("cred_pam.yaml");
        let plan_path = dir.path().join("plan.json");

        let ksm_ref = "KjdbwMcv_LYUn3DGii3rYA:password";
        let manifest_yaml = format!(
            "\
version: \"1\"
name: c372-password-ksm-ref-test
shared_folders:
  resources:
    uid_ref: sf-res
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
gateways:
  - uid_ref: gw-1
    name: \"Example Gateway\"
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg-1
    environment: local
    title: \"Local PAM Config\"
    gateway_uid_ref: gw-1
    options:
      connections: \"on\"
      rotation: \"off\"
      tunneling: \"on\"
    network_id: net-1
    network_cidr: 10.16.9.0/28
resources:
  - uid_ref: host-1
    type: pamMachine
    title: \"host-1\"
    pam_configuration_uid_ref: cfg-1
    shared_folder: resources
    host: 10.16.9.10
    port: \"22\"
    ssl_verification: false
    operating_system: Linux
    pam_settings:
      options:
        connections: \"on\"
        tunneling: \"on\"
      allow_supply_host: false
      connection:
        protocol: ssh
        port: \"22\"
        allow_supply_user: true
        scrollback: 5000
        rotate_on_termination: false
        clear_launch_user: true
    users:
      - uid_ref: user-1
        type: pamUser
        title: \"svc-app\"
        login: \"svc-app\"
        password_ksm_ref: \"{ksm_ref}\"
"
        );
        std::fs::write(&manifest_path, &manifest_yaml).expect("write manifest");

        // 1. `plan --out` exits 2 (changes planned) and writes pre-credential plan without secret bytes.
        let cli_plan = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "plan",
            manifest_path.to_str().unwrap(),
            "--out",
            plan_path.to_str().unwrap(),
            "--json",
        ])
        .expect("parse plan");
        assert_eq!(run_cli(cli_plan).await, EXIT_CHANGES_OR_SCHEMA);

        let saved_raw = std::fs::read_to_string(&plan_path).expect("read saved plan");
        assert!(
            saved_raw.contains(ksm_ref),
            "saved plan must bind credential reference identity"
        );
        assert!(
            !saved_raw.contains("mock-ksm-resolved"),
            "saved plan must never contain resolved secret bytes"
        );
        assert!(
            !saved_raw.contains("\"password\":"),
            "saved plan must keep password_ksm_ref unresolved"
        );

        let saved_json: Value = serde_json::from_str(&saved_raw).expect("parse saved plan");
        let plan_sha = saved_json["plan_sha256"]
            .as_str()
            .expect("plan_sha256 present")
            .to_string();
        assert_eq!(plan_sha.len(), 64);

        // 2. Approved `apply --plan --expected-plan-sha256 --auto-approve` succeeds (exit 0).
        let cli_apply = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "apply",
            manifest_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--expected-plan-sha256",
            &plan_sha,
            "--auto-approve",
        ])
        .expect("parse apply");
        assert_eq!(run_cli(cli_apply).await, EXIT_OK);

        // 3. Changing `password_ksm_ref` must be rejected with exit 5.
        let drifted_ref_yaml =
            manifest_yaml.replace(ksm_ref, "AbCdEfGhIjKlMnOpQrStUv:password");
        std::fs::write(&manifest_path, &drifted_ref_yaml).expect("write drifted ref manifest");
        let cli_drifted_ref = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "apply",
            manifest_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--expected-plan-sha256",
            &plan_sha,
            "--auto-approve",
        ])
        .expect("parse drifted ref apply");
        assert_eq!(run_cli(cli_drifted_ref).await, EXIT_CAPABILITY);

        // 4. Changing another manifest field (`host`) must also be rejected with exit 5.
        let drifted_host_yaml = manifest_yaml.replace("10.16.9.10", "10.16.9.99");
        std::fs::write(&manifest_path, &drifted_host_yaml).expect("write drifted host manifest");
        let cli_drifted_host = Cli::try_parse_from([
            "keeper-manifest",
            "--provider",
            "mock",
            "apply",
            manifest_path.to_str().unwrap(),
            "--plan",
            plan_path.to_str().unwrap(),
            "--expected-plan-sha256",
            &plan_sha,
            "--auto-approve",
        ])
        .expect("parse drifted host apply");
        assert_eq!(run_cli(cli_drifted_host).await, EXIT_CAPABILITY);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn c372_controlled_resolver_keeps_secret_out_of_saved_plan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let manifest_path = dir.path().join("cred_fixture.yaml");
        let plan_path = dir.path().join("plan.json");

        let ksm_ref = "KjdbwMcv_LYUn3DGii3rYA:password";
        let synthetic_secret = "C372_SYNTHETIC_SECRET_DO_NOT_LEAK_9f8e7d6c";
        let manifest_yaml = format!(
            "\
version: \"1\"
name: c372-resolver-fixture
shared_folders:
  resources:
    uid_ref: sf-res
    manage_users: true
    manage_records: true
    can_edit: true
    can_share: true
gateways:
  - uid_ref: gw-1
    name: \"Example Gateway\"
    mode: reference_existing
pam_configurations:
  - uid_ref: cfg-1
    environment: local
    title: \"Local PAM Config\"
    gateway_uid_ref: gw-1
    options:
      connections: \"on\"
      rotation: \"off\"
      tunneling: \"on\"
    network_id: net-1
    network_cidr: 10.16.9.0/28
resources:
  - uid_ref: host-1
    type: pamMachine
    title: \"host-1\"
    pam_configuration_uid_ref: cfg-1
    shared_folder: resources
    host: 10.16.9.10
    port: \"22\"
    ssl_verification: false
    operating_system: Linux
    pam_settings:
      options:
        connections: \"on\"
        tunneling: \"on\"
      allow_supply_host: false
      connection:
        protocol: ssh
        port: \"22\"
        allow_supply_user: true
        scrollback: 5000
        rotate_on_termination: false
        clear_launch_user: true
    users:
      - uid_ref: user-1
        type: pamUser
        title: \"svc-app\"
        login: \"svc-app\"
        password_ksm_ref: \"{ksm_ref}\"
"
        );
        std::fs::write(&manifest_path, &manifest_yaml).expect("write manifest");

        let mut plan_src =
            prepare_loaded_source(Some(manifest_path.clone()), &[]).expect("load manifest");
        let pre_cred_doc = canonicalize_document(&plan_src.raw_doc).expect("canonicalize pre-cred");
        let kpr_cfg = KprConnectConfig::default();

        // 1. Saved plan computed pre-credential contains ref identity and zero secret bytes.
        let plan_bundle = build_plan_bundle(
            &mut plan_src,
            false,
            None,
            &[],
            ProviderMode::Mock,
            &kpr_cfg,
            true,
            None,
        )
        .await
        .expect("build pre-cred plan");
        let plan_sha = write_saved_plan_artifact(
            &plan_path,
            &plan_bundle.family,
            &pre_cred_doc,
            &plan_bundle.plan,
        )
        .expect("write saved plan");
        let saved_raw = std::fs::read_to_string(&plan_path).expect("read saved plan");
        assert!(saved_raw.contains(ksm_ref));
        assert!(!saved_raw.contains(synthetic_secret));

        // 2. Apply resolves credentials via controlled resolver fixture (no live tenant).
        let mut apply_src =
            prepare_loaded_source(Some(manifest_path), &[]).expect("reload manifest");
        apply_src.raw_doc = resolve_document_credential_refs(&apply_src.raw_doc, &mut |uid, ft, _| {
            assert_eq!(uid, "KjdbwMcv_LYUn3DGii3rYA");
            assert_eq!(ft, "password");
            Ok(synthetic_secret.to_string())
        })
        .expect("resolve via controlled fixture");
        let apply_bundle = build_plan_bundle(
            &mut apply_src,
            false,
            None,
            &[],
            ProviderMode::Mock,
            &kpr_cfg,
            false,
            Some(&pre_cred_doc),
        )
        .await
        .expect("build apply bundle");

        // Execution plan carries resolved secret; approval plan stays strictly pre-credential.
        let exec_plan_raw = serde_json::to_string(&apply_bundle.plan.changes).expect("ser exec");
        assert!(exec_plan_raw.contains(synthetic_secret));
        let approval_plan = apply_bundle
            .approval_plan
            .as_ref()
            .expect("approval_plan present");
        let approval_plan_raw = serde_json::to_string(&approval_plan.changes).expect("ser appr");
        assert!(approval_plan_raw.contains(ksm_ref));
        assert!(!approval_plan_raw.contains(synthetic_secret));

        // 3. Binding succeeds against approval_plan and rejects raw resolved plan.
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&plan_sha),
            true,
            false,
            ProviderMode::Mock,
            &apply_bundle.family,
            &pre_cred_doc,
            approval_plan,
        )
        .is_ok());
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&plan_sha),
            true,
            false,
            ProviderMode::Mock,
            &apply_bundle.family,
            &pre_cred_doc,
            &apply_bundle.plan,
        )
        .is_err());

        // 4. Changing password_ksm_ref in pre_cred_doc must fail binding.
        let mut drifted_ref_doc = pre_cred_doc.clone();
        drifted_ref_doc["resources"][0]["users"][0]["password_ksm_ref"] =
            json!("AbCdEfGhIjKlMnOpQrStUv:password");
        assert!(verify_saved_plan_binding(
            Some(&plan_path),
            Some(&plan_sha),
            true,
            false,
            ProviderMode::Mock,
            &apply_bundle.family,
            &drifted_ref_doc,
            approval_plan,
        )
        .is_err());
    }

    #[test]
    fn delete_safety_guards_block_empty_manifest_wipe_and_max_deletes() {
        let empty_doc = json!({ "schema": "keeper-vault.v1", "records": [] });
        let mut del_changes = vec![
            Change::new(ChangeKind::Delete, Some("r1".into()), "login", "a"),
            Change::new(ChangeKind::Delete, Some("r2".into()), "login", "b"),
        ];
        let mut plan = Plan::new("m", del_changes.clone(), vec![]);
        apply_delete_safety_guards(&mut plan, &empty_doc, None, false);
        assert_eq!(plan.exit_code(), 4);
        assert!(plan.conflicts()[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("--allow-empty-delete"));

        // Explicit --allow-empty-delete allows empty manifest wipe when no max_deletes cap hit.
        let mut plan_ok = Plan::new("m", del_changes.clone(), vec![]);
        apply_delete_safety_guards(&mut plan_ok, &empty_doc, None, true);
        assert!(plan_ok.conflicts().is_empty());

        // --max-deletes=1 refuses 2 deletes even on non-empty manifest or with --allow-empty-delete.
        del_changes.push(Change::new(ChangeKind::Noop, Some("r3".into()), "login", "c"));
        let non_empty_doc = json!({ "schema": "keeper-vault.v1", "records": [{ "uid_ref": "r3" }] });
        let mut plan_cap = Plan::new("m", del_changes, vec![]);
        apply_delete_safety_guards(&mut plan_cap, &non_empty_doc, Some(1), false);
        assert_eq!(plan_cap.exit_code(), 4);
        assert!(plan_cap.conflicts()[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("--max-deletes=1"));
    }

    #[test]
    fn trash_unavailable_exits_conflict_and_allows_zero_create_plan() {
        let vm = VaultManifestV1::from_document(&json!({
            "schema": "keeper-vault.v1",
            "name": "cli-trash-failclosed",
            "records": [{ "uid_ref": "r1", "type": "login", "title": "App" }]
        }))
        .expect("valid manifest");
        let obs = km_core::TrashObservation::Unavailable(
            "trash query failed token=SYNTH_CLI_SECRET".to_string(),
        );

        let mut create_changes =
            compute_vault_diff(&vm, &[], "cli-trash-failclosed", false, false).expect("diff");
        km_core::apply_vault_trash_conflicts(&vm, &obs, &mut create_changes);
        let create_plan = Plan::new("cli-trash-failclosed", create_changes, vec![]);
        assert_eq!(create_plan.creates().len(), 0);
        assert_eq!(create_plan.conflicts().len(), 1);
        assert_eq!(exit_code_from_plan(&create_plan), EXIT_CONFLICT);
        let reason = create_plan.conflicts()[0].reason.as_deref().unwrap_or("");
        assert!(!reason.contains("SYNTH_CLI_SECRET"));
        assert!(reason.contains("refusing to CREATE without verified Trash observation"));

        // Zero-CREATE plans remain unblocked.
        let mut update_only = vec![
            Change::new(ChangeKind::Noop, Some("r_noop".into()), "login", "Keep"),
            Change::new(ChangeKind::Update, Some("r_upd".into()), "login", "Upd"),
        ];
        km_core::apply_vault_trash_conflicts(&vm, &obs, &mut update_only);
        let update_plan = Plan::new("cli-trash-failclosed", update_only, vec![]);
        assert_eq!(update_plan.conflicts().len(), 0);
        assert_eq!(exit_code_from_plan(&update_plan), EXIT_CHANGES_OR_SCHEMA);
    }
}
