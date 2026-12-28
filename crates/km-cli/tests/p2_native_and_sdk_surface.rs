//! Wave P2 integration & regression suite:
//! - First-class SDK CLI subcommands (`one-time-share`, `trash`, `record-history`, `epm`)
//! - `history --record-uid` delegation & `orient` capability discovery
//! - `drift-watch --once --push` structured push status block
//! - `keeper-email.v1` OAuth refusal (`gmail-oauth` / `microsoft-oauth`)
//! - Plan + `--rehearse-convergence` across `keeper-email.v1`, `keeper-saas-rotation.v1`,
//!   `keeper-privileged-access.v1`, `nhi-agent.v1`, and extended `keeper-epm.v1`
//!   (`deployments`, `agents`, `approvals`, `collection_links`).
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use std::path::Path;
use std::process::Command;

use km_core::{ChangeKind, compute_any_family_plan};
use serde_json::{Value, json};
use tempfile::TempDir;

const RUST_BIN: &str = env!("CARGO_BIN_EXE_keeper-manifest");

struct CmdOutput {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run_km(cwd: &Path, args: &[&str]) -> CmdOutput {
    let out = Command::new(RUST_BIN)
        .current_dir(cwd)
        .args(args)
        .env_remove("KEEPER_MANIFEST_PROVIDER")
        .env_remove("KEEPER_DECLARATIVE_FOLDER")
        .env_remove("KEEPER_CONFIG")
        .env_remove("KEEPER_COMMANDER_CONFIG")
        .env_remove("KEEPER_MANIFEST_KSM_CREDS_RECORD_UID")
        .env_remove("KEEPER_MANIFEST_SLACK_WEBHOOK")
        .output()
        .expect("spawn keeper-manifest");
    CmdOutput {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn parse_stdout_json(out: &CmdOutput, ctx: &str) -> Value {
    serde_json::from_str(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "{ctx}: invalid JSON stdout ({err})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            out.stdout, out.stderr
        )
    })
}

#[test]
fn one_time_share_masks_fragment_by_default_and_supports_reveal_list_remove() {
    let tmp = TempDir::new().expect("tempdir");

    // Default create: fragment masked in JSON and never leaked on stdout/stderr
    let created_masked = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "one-time-share",
            "create",
            "REC_UID_01",
            "--expire",
            "30m",
            "--name",
            "vendor-link",
            "--self-destruct",
            "--json",
        ],
    );
    assert_eq!(created_masked.code, 0, "stderr: {}", created_masked.stderr);
    assert!(
        !created_masked
            .stdout
            .contains("ots_demo_fragment_reveal_only"),
        "unrevealed OTS output leaked secret fragment: {}",
        created_masked.stdout
    );
    assert!(
        !created_masked
            .stderr
            .contains("ots_demo_fragment_reveal_only")
    );
    let masked_json = parse_stdout_json(&created_masked, "ots create masked");
    assert_eq!(masked_json["record_uid"], "REC_UID_01");
    assert_eq!(masked_json["expire_secs"], 1800);
    assert_eq!(masked_json["self_destruct"], true);
    assert_eq!(masked_json["revealed"], false);
    assert_eq!(
        masked_json["url"],
        "https://keepersecurity.com/vault/share/#[REDACTED]"
    );

    // Default text mode also masks fragment
    let created_text = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "ots",
            "create",
            "REC_UID_01",
            "--expire",
            "24h",
        ],
    );
    assert_eq!(created_text.code, 0);
    assert!(created_text.stdout.contains("#[REDACTED]"));
    assert!(
        !created_text
            .stdout
            .contains("ots_demo_fragment_reveal_only")
    );

    // Explicit --reveal emits the full share URL and --expire-secs overrides --expire
    let created_revealed = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "one-time-share",
            "create",
            "REC_UID_01",
            "--expire",
            "7d",
            "--expire-secs",
            "900",
            "--editable",
            "--reveal",
            "--json",
        ],
    );
    assert_eq!(created_revealed.code, 0);
    let rev_json = parse_stdout_json(&created_revealed, "ots create reveal");
    assert_eq!(rev_json["revealed"], true);
    assert_eq!(rev_json["expire_secs"], 900);
    assert_eq!(rev_json["editable"], true);
    assert!(
        rev_json["url"]
            .as_str()
            .unwrap_or_default()
            .contains("#ots_demo_fragment_reveal_only")
    );

    // Invalid --expire rejected with exit 2
    let bad_exp = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "one-time-share",
            "create",
            "REC_UID_01",
            "--expire",
            "bogus",
        ],
    );
    assert_eq!(bad_exp.code, 2);

    // List and remove return structured JSON
    let listed = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "one-time-share",
            "list",
            "REC_UID_01",
            "--json",
        ],
    );
    assert_eq!(listed.code, 0);
    let list_json = parse_stdout_json(&listed, "ots list");
    assert_eq!(list_json["record_uid"], "REC_UID_01");
    assert_eq!(list_json["count"], 1);
    assert!(list_json["shares"].is_array());

    let removed = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "one-time-share",
            "remove",
            "REC_UID_01",
            "SHARE_ID_01",
            "--json",
        ],
    );
    assert_eq!(removed.code, 0);
    let rem_json = parse_stdout_json(&removed, "ots remove");
    assert_eq!(rem_json["removed"], true);
    assert_eq!(rem_json["share_id"], "SHARE_ID_01");

    // --provider service refused with EXIT_CAPABILITY (5)
    let svc_refused = run_km(
        tmp.path(),
        &["--provider", "service", "one-time-share", "list", "REC_UID_01"],
    );
    assert_eq!(svc_refused.code, 5);
}

#[test]
fn trash_list_restore_purge_safety_gate_and_nsf_operations() {
    let tmp = TempDir::new().expect("tempdir");

    let list_out = run_km(tmp.path(), &["--provider", "mock", "trash", "list", "--json"]);
    assert_eq!(list_out.code, 0);
    let list_json = parse_stdout_json(&list_out, "trash list");
    assert_eq!(list_json["count"], 1);
    assert_eq!(list_json["records"][0]["restorable"], true);

    let restore_out = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "restore",
            "TRASH_UID_1",
            "TRASH_UID_2",
            "--json",
        ],
    );
    assert_eq!(restore_out.code, 0);
    let restore_json = parse_stdout_json(&restore_out, "trash restore");
    assert_eq!(restore_json["restored_count"], 2);

    // Purge XOR validation: neither <UID> nor --all -> exit 2; both -> exit 2
    let purge_neither = run_km(
        tmp.path(),
        &["--provider", "mock", "trash", "purge", "--auto-approve"],
    );
    assert_eq!(purge_neither.code, 2);

    let purge_both = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "purge",
            "TRASH_UID_1",
            "--all",
            "--auto-approve",
        ],
    );
    assert_eq!(purge_both.code, 2);

    // Safety gate: purge without --auto-approve exits 4 for both single UID and --all
    let purge_unapproved = run_km(
        tmp.path(),
        &["--provider", "mock", "trash", "purge", "TRASH_UID_1", "--json"],
    );
    assert_eq!(purge_unapproved.code, 4);
    assert!(purge_unapproved.stderr.contains("--auto-approve"));

    let purge_all_unapproved = run_km(
        tmp.path(),
        &["--provider", "mock", "trash", "purge", "--all"],
    );
    assert_eq!(purge_all_unapproved.code, 4);

    // Purge --dry-run succeeds without --auto-approve
    let purge_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "purge",
            "TRASH_UID_1",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(purge_dry.code, 0);
    let dry_json = parse_stdout_json(&purge_dry, "trash purge dry-run");
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["purged"], false);

    // Purge with --auto-approve and --yes succeeds
    let purge_ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "purge",
            "TRASH_UID_1",
            "--auto-approve",
            "--json",
        ],
    );
    assert_eq!(purge_ok.code, 0);
    let ok_json = parse_stdout_json(&purge_ok, "trash purge approved");
    assert_eq!(ok_json["purged"], true);
    assert_eq!(ok_json["scope"], "single");

    let purge_all_ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "purge",
            "--all",
            "--yes",
            "--json",
        ],
    );
    assert_eq!(purge_all_ok.code, 0);
    let all_json = parse_stdout_json(&purge_all_ok, "trash purge all");
    assert_eq!(all_json["purged"], true);
    assert_eq!(all_json["scope"], "all");

    // Keeper Drive (NSF) trash list & restore
    let nsf_list = run_km(
        tmp.path(),
        &["--provider", "mock", "trash", "nsf-list", "--json"],
    );
    assert_eq!(nsf_list.code, 0);
    let nsf_json = parse_stdout_json(&nsf_list, "trash nsf-list");
    assert_eq!(nsf_json["count"], 1);

    let nsf_restore = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "trash",
            "nsf-restore",
            "NSF_UID_01",
            "--to-folder",
            "FOLDER_UID_01",
            "--json",
        ],
    );
    assert_eq!(nsf_restore.code, 0);
    let nsf_res_json = parse_stdout_json(&nsf_restore, "trash nsf-restore");
    assert_eq!(nsf_res_json["restored"], true);
    assert_eq!(nsf_res_json["to_folder"], "FOLDER_UID_01");
}

#[test]
fn record_history_list_revert_safety_gate_and_history_flag_delegation() {
    let tmp = TempDir::new().expect("tempdir");

    let rh_list = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "record-history",
            "list",
            "REC_HIST_01",
            "--json",
        ],
    );
    assert_eq!(rh_list.code, 0);
    let rh_json = parse_stdout_json(&rh_list, "record-history list");
    assert_eq!(rh_json["record_uid"], "REC_HIST_01");
    assert_eq!(rh_json["count"], 2);

    // `history --record-uid <UID> --json` delegates to the same handler
    let hist_delegated = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "history",
            "--record-uid",
            "REC_HIST_01",
            "--json",
        ],
    );
    assert_eq!(hist_delegated.code, 0);
    let deleg_json = parse_stdout_json(&hist_delegated, "history --record-uid");
    assert_eq!(deleg_json, rh_json);

    // Revert safety gate: exits 4 without --auto-approve
    let rev_blocked = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "record-history",
            "revert",
            "REC_HIST_01",
            "--version",
            "1",
        ],
    );
    assert_eq!(rev_blocked.code, 4);
    assert!(rev_blocked.stderr.contains("--auto-approve"));

    // Revert dry-run & approved execution
    let rev_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "revisions",
            "revert",
            "REC_HIST_01",
            "--version",
            "1",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(rev_dry.code, 0);
    let rev_dry_json = parse_stdout_json(&rev_dry, "revisions revert dry-run");
    assert_eq!(rev_dry_json["dry_run"], true);
    assert_eq!(rev_dry_json["reverted"], false);

    let rev_ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "record-history",
            "revert",
            "REC_HIST_01",
            "--version",
            "1",
            "--auto-approve",
            "--json",
        ],
    );
    assert_eq!(rev_ok.code, 0);
    let rev_ok_json = parse_stdout_json(&rev_ok, "record-history revert");
    assert_eq!(rev_ok_json["reverted"], true);
    assert_eq!(rev_ok_json["revision"]["version"], 1);
}

#[test]
fn epm_status_approval_safety_gate_and_orient_discovery() {
    let tmp = TempDir::new().expect("tempdir");

    let st = run_km(tmp.path(), &["--provider", "mock", "epm", "status", "--json"]);
    assert_eq!(st.code, 0);
    let st_json = parse_stdout_json(&st, "epm status");
    assert!(st_json["deployments"].is_array());
    assert!(st_json["agents"].is_array());
    assert!(st_json["approvals"].is_array());
    assert!(st_json["collection_links"].is_array());

    // Approval safety gate
    let app_blocked = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "epm",
            "approval",
            "approve",
            "APP_UID_01",
        ],
    );
    assert_eq!(app_blocked.code, 4);
    assert!(app_blocked.stderr.contains("--auto-approve"));

    let app_dry = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "epm",
            "approval",
            "deny",
            "APP_UID_01",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(app_dry.code, 0);
    let app_dry_json = parse_stdout_json(&app_dry, "epm approval dry-run");
    assert_eq!(app_dry_json["dry_run"], true);

    let app_ok = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "epm",
            "approval",
            "approve",
            "APP_UID_01",
            "APP_UID_02",
            "--auto-approve",
            "--json",
        ],
    );
    assert_eq!(app_ok.code, 0);
    let app_ok_json = parse_stdout_json(&app_ok, "epm approval approve");
    assert_eq!(app_ok_json["action"], "approve");
    assert_eq!(app_ok_json["count"], 2);
    assert_eq!(app_ok_json["status"], "ok");

    // Orient lists new P2 capabilities
    let orient = run_km(tmp.path(), &["orient", "--json"]);
    assert_eq!(orient.code, 0);
    let orient_json = parse_stdout_json(&orient, "orient --json");
    let sdk_cmds: Vec<&str> = orient_json["sdk_commands"]
        .as_array()
        .expect("sdk_commands array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for expected in [
        "one-time-share",
        "trash",
        "record-history",
        "epm",
        "drift-watch --push",
    ] {
        assert!(
            sdk_cmds.contains(&expected),
            "orient sdk_commands missing {expected}: {sdk_cmds:?}"
        );
    }
}

#[test]
fn drift_watch_once_push_emits_structured_push_block() {
    let tmp = TempDir::new().expect("tempdir");
    let manifest = tmp.path().join("vault.yaml");
    std::fs::write(
        &manifest,
        "schema: keeper-vault.v1\nrecords:\n  - uid_ref: web.app\n    title: Web App\n    type: login\n    fields:\n      - type: login\n        value: [ops]\n",
    )
    .expect("write manifest");

    let m_str = manifest.to_str().unwrap();
    let out_json = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            m_str,
            "--state-from",
            m_str,
            "--once",
            "--push",
            "--json",
        ],
    );
    assert_eq!(out_json.code, 0, "stderr: {}", out_json.stderr);
    let parsed = parse_stdout_json(&out_json, "drift-watch --once --push --json");
    assert_eq!(parsed["status"], "clean");
    assert_eq!(parsed["push"]["enabled"], true);
    assert_eq!(parsed["push"]["connected"], false);
    assert_eq!(parsed["push"]["mode"], "mock_timer_fallback");

    let out_text = run_km(
        tmp.path(),
        &[
            "--provider",
            "mock",
            "drift-watch",
            m_str,
            "--state-from",
            m_str,
            "--once",
            "--push",
        ],
    );
    assert_eq!(out_text.code, 0);
    assert!(
        out_text
            .stdout
            .contains("[PUSH] state=mock_timer_fallback connected=false"),
        "unexpected text output: {}",
        out_text.stdout
    );
}

#[test]
fn keeper_email_oauth_refusal_and_p2_families_plan_and_convergence() {
    let tmp = TempDir::new().expect("tempdir");

    // 1. OAuth email providers (`gmail-oauth` & `microsoft-oauth`) refused with EXIT_CAPABILITY (5)
    for oauth_provider in ["gmail-oauth", "microsoft-oauth"] {
        let oauth_path = tmp.path().join(format!("email-{oauth_provider}.yaml"));
        std::fs::write(
            &oauth_path,
            format!(
                "schema: keeper-email.v1\nname: bad-{oauth_provider}\nconfigs:\n  - uid_ref: mail.oauth\n    name: OAuth Mailer\n    provider: {oauth_provider}\n    from_address: alerts@example.com\n"
            ),
        )
        .expect("write oauth email manifest");
        let p_str = oauth_path.to_str().unwrap();

        let apply_mock = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "apply",
                p_str,
                "--dry-run",
                "--json",
            ],
        );
        assert_eq!(
            apply_mock.code, 5,
            "expected exit 5 for {oauth_provider}, got {}: {}",
            apply_mock.code, apply_mock.stderr
        );
        assert!(apply_mock.stderr.contains(oauth_provider));

        let plan_live = run_km(tmp.path(), &["--provider", "kpr", "plan", p_str, "--json"]);
        assert_eq!(
            plan_live.code, 5,
            "live plan must refuse {oauth_provider} pre-connect with exit 5: {}",
            plan_live.stderr
        );
    }

    // 2. Clean plan + `--rehearse-convergence` across all 5 Wave P2 native families
    let email_path = tmp.path().join("email-smtp.yaml");
    std::fs::write(
        &email_path,
        "schema: keeper-email.v1\nname: ops-email\nconfigs:\n  - uid_ref: mail.smtp\n    name: Ops SMTP\n    provider: smtp\n    from_address: noreply@example.com\n    smtp_host: smtp.example.com\n    smtp_port: 587\n",
    )
    .unwrap();

    let saas_path = tmp.path().join("saas-rotation.yaml");
    std::fs::write(
        &saas_path,
        "schema: keeper-saas-rotation.v1\nrotations:\n  - uid_ref: rot.okta\n    name: Okta Tenant Rotation\n    provider: okta\n    gateway_uid: GW_UID_01\n    enabled: true\nbindings:\n  - uid_ref: bind.okta.admin\n    rotation_uid_ref: keeper-saas-rotation:rotations:rot.okta\n    record_uid_ref: keeper-vault:records:rec.okta.admin\n    account: svc-okta@example.com\n",
    )
    .unwrap();

    let priv_path = tmp.path().join("privileged-access.yaml");
    std::fs::write(
        &priv_path,
        "schema: keeper-privileged-access.v1\nname: cloud-pam\npam_configuration_uid_ref: PAM_CFG_01\nusers:\n  - uid_ref: user.alice\n    principal: alice@example.com\n    provider: aws\ngroups:\n  - uid_ref: grp.admins\n    name: CloudAdmins\n    provider: aws\ngroup_memberships:\n  - uid_ref: mem.alice.admins\n    user_uid_ref: keeper-privileged-access:users:user.alice\n    group_uid_ref: keeper-privileged-access:groups:grp.admins\n",
    )
    .unwrap();

    let nhi_path = tmp.path().join("nhi-agent.yaml");
    std::fs::write(
        &nhi_path,
        "schema: nhi-agent.v1\nresources:\n  - uid_ref: agent.ci\n    name: CI Deploy Agent\n    type: ci_cd_workload\n    purpose: Automated release pipeline\n    scope:\n      - shared-folder-prod\n",
    )
    .unwrap();

    let epm_path = tmp.path().join("keeper-epm-extended.yaml");
    std::fs::write(
        &epm_path,
        "schema: keeper-epm.v1\nwatchlists:\n  - uid_ref: wl.sudo\n    name: Sudo Binaries\n    policy_type: allowlist\n    entries:\n      - /usr/bin/sudo\npolicies:\n  - uid_ref: pol.elevate\n    name: Dev Elevation\n    elevation_type: approval\n    enabled: true\ndeployments:\n  - uid_ref: dep.macos\n    name: dep.macos\n    disabled: false\nagents:\n  - uid_ref: host-mac-01\n    machine_id: host-mac-01\n    deployment_uid: DEP_UID_01\n    disabled: false\napprovals:\n  - uid_ref: APPR_UID_01\n    status: Approved\ncollection_links:\n  - uid_ref: COL_UID_01:policy:POL_UID_01\n    collection_uid: COL_UID_01\n    link_type: policy\n    link_uid: POL_UID_01\n",
    )
    .unwrap();

    for path in [&email_path, &saas_path, &priv_path, &nhi_path, &epm_path] {
        let p_str = path.to_str().unwrap();
        let val_out = run_km(tmp.path(), &["validate", p_str]);
        assert_eq!(
            val_out.code, 0,
            "validate failed for {p_str}: {}",
            val_out.stderr
        );

        let plan_out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "plan",
                p_str,
                "--rehearse-convergence",
                "--json",
            ],
        );
        assert_eq!(
            plan_out.code, 2,
            "plan --rehearse-convergence failed for {p_str}: stdout={} stderr={}",
            plan_out.stdout, plan_out.stderr
        );

        let apply_out = run_km(
            tmp.path(),
            &[
                "--provider",
                "mock",
                "apply",
                p_str,
                "--auto-approve",
                "--rehearse-convergence",
                "--json",
            ],
        );
        assert_eq!(
            apply_out.code, 0,
            "apply --rehearse-convergence failed for {p_str}: stdout={} stderr={}",
            apply_out.stdout, apply_out.stderr
        );
    }
}

#[test]
fn keeper_epm_extended_blocks_diff_cleanly_and_ignore_unmanaged_when_omitted() {
    let desired = json!({
        "schema": "keeper-epm.v1",
        "deployments": [
            { "uid_ref": "dep-hq", "name": "dep-hq", "disabled": false }
        ],
        "agents": [
            { "uid_ref": "mac-01", "machine_id": "mac-01", "deployment_uid": "DEP_UID_HQ", "disabled": false }
        ],
        "approvals": [
            { "uid_ref": "APPR_UID_01", "status": "Approved" }
        ],
        "collection_links": [
            {
                "collection_uid": "COL_UID_01",
                "link_type": "deployment",
                "link_uid": "DEP_UID_HQ"
            }
        ]
    });

    // Empty live state -> 4 Creates with exact resource types
    let create_plan = compute_any_family_plan(
        "keeper-epm.v1",
        &desired,
        &json!({}),
        "epm-ext",
        true,
        true,
    )
    .expect("create plan");
    let rtypes: Vec<(&str, ChangeKind)> = create_plan
        .changes
        .iter()
        .map(|c| (c.resource_type.as_str(), c.kind))
        .collect();
    assert_eq!(
        rtypes,
        vec![
            ("epm_deployment", ChangeKind::Create),
            ("epm_agent", ChangeKind::Create),
            ("epm_approval", ChangeKind::Create),
            ("epm_collection_link", ChangeKind::Create),
        ]
    );

    // Live state with server-populated readonly fields converges to 4 Noops
    let live_converged = json!({
        "watchlists": [],
        "policies": [],
        "approvers": [],
        "audit_config": null,
        "deployments": [{
            "deployment_uid": "DEP_UID_HQ",
            "uid_ref": "dep-hq",
            "name": "dep-hq",
            "disabled": false,
            "enabled": true,
            "created": 1760000000000_i64,
            "modified": 1760000001000_i64
        }],
        "agents": [{
            "agent_uid": "AGENT_UID_01",
            "uid_ref": "mac-01",
            "machine_id": "mac-01",
            "deployment_uid": "DEP_UID_HQ",
            "disabled": false,
            "enabled": true,
            "created": 1760000000000_i64,
            "modified": 1760000001000_i64,
            "properties": { "hostname": "mac-01.local" }
        }],
        "approvals": [{
            "approval_uid": "APPR_UID_01",
            "uid_ref": "APPR_UID_01",
            "approval_type": 1,
            "approval_type_name": "Elevation",
            "agent_uid": "AGENT_UID_01",
            "status": "Approved",
            "enterprise_user_id": 1001,
            "account_info": { "username": "alice" },
            "application_info": null,
            "justification": "maintenance",
            "expire_in": 3600,
            "created": 1760000000000_i64,
            "modified": 1760000001000_i64
        }],
        "collection_links": [{
            "collection_uid": "COL_UID_01",
            "link_uid": "DEP_UID_HQ",
            "link_type": "deployment",
            "link_type_id": 3,
            "uid_ref": "COL_UID_01:deployment:DEP_UID_HQ"
        }]
    });

    let noop_plan = compute_any_family_plan(
        "keeper-epm.v1",
        &desired,
        &live_converged,
        "epm-ext",
        true,
        true,
    )
    .expect("noop plan");
    assert!(
        noop_plan.is_clean(),
        "expected converged Noop plan, got: {:?}",
        noop_plan.changes
    );

    // Policy-only manifest (omitting deployments/agents/approvals/collection_links) does NOT
    // delete unmanaged live endpoint agents/deployments even when allow_delete=true.
    let policy_only = json!({
        "schema": "keeper-epm.v1",
        "policies": [
            { "uid_ref": "pol-1", "name": "Base Policy", "elevation_type": "approval", "enabled": true }
        ]
    });
    let scoped_plan = compute_any_family_plan(
        "keeper-epm.v1",
        &policy_only,
        &live_converged,
        "epm-pol-only",
        true,
        true,
    )
    .expect("scoped plan");
    assert_eq!(scoped_plan.changes.len(), 1);
    assert_eq!(scoped_plan.changes[0].resource_type, "epm_policy");
    assert_eq!(scoped_plan.changes[0].kind, ChangeKind::Create);
}
