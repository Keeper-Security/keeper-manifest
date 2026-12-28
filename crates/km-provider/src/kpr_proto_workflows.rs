//! Live Slice 4 provider workflows: Keeper Protobuf REST/KRouter (`automator`, `pedm`, `ssocloud`),
//! PAM/Vault policy artifacts (`cloud-jit`, `keeper-privileged-access`, `keeper-saas-rotation`,
//! `keeper-email`), compliance evidence bundles, REST-Env AI endpoints, and `kubectl`/`terraform` shims.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use base64::{
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
    Engine as _,
};
use keeper_api::endpoints::enterprise::EnterpriseClient;
use keeper_api::endpoints::graph_sync::{build_deletion_edge, GraphSyncClient};
use keeper_api::endpoints::pam::{GatewayClient, RouterClient};
use keeper_api::endpoints::vault::VaultClient;
use keeper_api::proto::graph_sync::{GraphSyncData, GraphSyncRef, RefType};
use keeper_api::router_transport::RouterTransport;
use keeper_api::tls::TlsConfig;
use keeper_api::transport::{Transport, TransportConfig};
use keeper_core::entities::{
    KeeperAiRiskLevels, KeeperAiSettings, PamAllowedSettings, RiskTaggedConfig, RiskTags,
};
use keeper_sdk::enterprise::{
    AccessLevel, AlertFrequency, ApiKeyExpiration, AuditAlertInput, AuditAlertRecipientInput,
    IntegrationType,
};
use keeper_sdk::{AddClientParams, ErrorKind, Keeper, Record};
use km_core::domains_remaining::{
    is_canonical_keeper_uid, verify_k8s_eso_retarget_allowed, verify_k8s_eso_target_secret_safe,
    K8S_ESO_MANAGED_BY_ANNOTATION, K8S_ESO_MANAGED_BY_VALUE, K8S_ESO_MANIFEST_IDENTITY_ANNOTATION,
    K8S_ESO_OWNERSHIP_LABEL_KEY, K8S_ESO_TARGET_SECRET_ANNOTATION, K8S_ESO_UID_REF_ANNOTATION,
};
use km_core::governance::validate_webhook_url;
use km_core::{
    decode_marker, encode_marker, field_label_eq, is_reserved_marker_label, redact_str,
    redact_value, serialize_marker, stable_uid, utc_timestamp, ApplyOutcome, Change, ChangeKind,
    Plan, MARKER_FIELD_LABEL, MARKER_VERSION,
};
use km_proto_ext::automator::{
    self, AdminGetAutomatorsForEnterpriseRequest, AdminGetAutomatorsOnNodeRequest, AdminResponse,
    AdminSetupAutomatorResponse, AutomatorInfo, SkillType,
};
use km_proto_ext::pedm::{
    self, CollectionRequest, CollectionValue, DecodedAgentNode, DecodedApprovalNode,
    DecodedCollectionLink, DecodedDeploymentNode, DecodedPolicyNode, GetPedmDataResponse,
    PedmStatusResponse, PolicyData,
};
use km_proto_ext::ssocloud::{
    self, AuthProtocolType, SsoCloudConfigurationRequest, SsoCloudConfigurationResponse,
    SsoCloudConfigurationValidationResponse, SsoCloudServiceProviderConfigurationListRequest,
    SsoCloudServiceProviderConfigurationListResponse, SsoIdpType,
};
use km_proto_ext::{
    decode_base64url, encode_base64url, generate_keeper_aes_key, generate_keeper_uid_bytes,
    ProtoExtError,
};
use km_schema::{check_live_family_supported, KmError};
use prost::Message;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

const SLICE4_REFUSAL_FAMILIES: &[&str] = &[
    "jit-access.v1",
    "pipeline-ephemeral-environment.v1",
    "spiffe-binding.v1",
    "ai-agent.v1",
    "agent-memory-policy.v1",
    "ai-act-profile.v1",
    "ai-agent-trust-chain.v1",
    "keeper-agent-kit.v1",
    "pqc-policy.v1",
];

/// Discover live state for any of the 16 live-capable Slice 4 families.
///
/// Returns `Ok(None)` when `family` does not belong to Slice 4 so callers can
/// chain Slice 1–3 dispatchers cleanly. Static-refusal Slice 4 families fail
/// closed via [`check_live_family_supported`].
pub async fn discover_slice4_live(
    keeper: Option<&Keeper>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
    workdir: &Path,
) -> Result<Option<Value>, KmError> {
    discover_slice4_live_with_tree_key(keeper, None, folder_uid, family, doc, manifest_name, workdir)
        .await
}

/// Discover live state for Slice 4 families with an optional externally-resolved
/// Managed Company `tree_key` (used in MSP act-as-MC / `target_mc` mode).
pub async fn discover_slice4_live_with_tree_key(
    keeper: Option<&Keeper>,
    external_tree_key: Option<&[u8; 32]>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
    workdir: &Path,
) -> Result<Option<Value>, KmError> {
    if SLICE4_REFUSAL_FAMILIES.contains(&family) {
        check_live_family_supported(family)?;
    }

    let state = match family {
        "keeper-k8s-eso.v1" => discover_k8s_eso(doc).await?,
        "keeper-terraform.v1" => discover_terraform(doc, workdir).await?,
        "ai-token.v1" | "keeper-ai-policy.v1" => {
            discover_ai_family_inner(keeper, folder_uid, family, doc, manifest_name).await?
        }
        "keeper-automator.v1" => {
            discover_automators(require_keeper(keeper, family)?, external_tree_key).await?
        }
        "epm-policy.v1" => {
            discover_epm_policy(require_keeper(keeper, family)?, external_tree_key).await?
        }
        "keeper-epm.v1" => {
            discover_keeper_epm(require_keeper(keeper, family)?, external_tree_key).await?
        }
        "keeper-integrations-identity.v1" => {
            discover_integrations_identity(require_keeper(keeper, family)?, folder_uid).await?
        }
        "cloud-jit.v1" => {
            discover_cloud_jit(require_keeper(keeper, family)?, folder_uid, manifest_name).await?
        }
        "keeper-privileged-access.v1" => {
            discover_privileged_access(
                require_keeper(keeper, family)?,
                folder_uid,
                doc,
                manifest_name,
            )
            .await?
        }
        "keeper-saas-rotation.v1" => {
            discover_saas_rotation(
                require_keeper(keeper, family)?,
                folder_uid,
                doc,
                manifest_name,
            )
            .await?
        }
        "keeper-email.v1" => {
            discover_keeper_email(
                require_keeper(keeper, family)?,
                folder_uid,
                doc,
                manifest_name,
            )
            .await?
        }
        "compliance-bundle.v1"
        | "cmmc-profile.v1"
        | "dora-profile.v1"
        | "continuous-evidence-stream.v1" => {
            discover_compliance_family(
                require_keeper(keeper, family)?,
                folder_uid,
                family,
                doc,
                manifest_name,
                workdir,
            )
            .await?
        }
        _ => return Ok(None),
    };

    Ok(Some(state))
}

/// Apply a computed [`Plan`] for any of the 16 live-capable Slice 4 families.
///
/// Returns `Ok(None)` when `family` does not belong to Slice 4.
pub async fn apply_slice4_live(
    keeper: Option<&Keeper>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: &Path,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    apply_slice4_live_with_tree_key(
        keeper,
        None,
        folder_uid,
        family,
        doc,
        plan,
        dry_run,
        workdir,
    )
    .await
}

/// Apply a computed [`Plan`] for Slice 4 families with an optional externally-resolved
/// Managed Company `tree_key` (used in MSP act-as-MC / `target_mc` mode).
#[allow(clippy::too_many_arguments)]
pub async fn apply_slice4_live_with_tree_key(
    keeper: Option<&Keeper>,
    external_tree_key: Option<&[u8; 32]>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: &Path,
) -> Result<Option<Vec<ApplyOutcome>>, KmError> {
    if SLICE4_REFUSAL_FAMILIES.contains(&family) {
        check_live_family_supported(family)?;
    }
    if let Some(k) = keeper {
        let write_scope =
            crate::write_gate::derive_provider_scope(k, folder_uid, external_tree_key, false);
        crate::write_gate::validate_apply_scope_before_mutation(
            &write_scope,
            folder_uid,
            doc.get("target_mc"),
            &write_scope.tenant_id,
            &write_scope.mc_context_id,
        )?;
    }

    let outcomes = match family {
        "keeper-k8s-eso.v1" => apply_k8s_eso(doc, plan, dry_run).await?,
        "keeper-terraform.v1" => apply_terraform(doc, plan, dry_run, workdir).await?,
        "ai-token.v1" | "keeper-ai-policy.v1" => {
            apply_ai_family(keeper, folder_uid, family, doc, plan, dry_run).await?
        }
        "keeper-automator.v1" => {
            apply_automators(require_keeper(keeper, family)?, external_tree_key, plan, dry_run)
                .await?
        }
        "epm-policy.v1" | "keeper-epm.v1" => {
            apply_epm_family(
                require_keeper(keeper, family)?,
                external_tree_key,
                family,
                doc,
                plan,
                dry_run,
            )
            .await?
        }
        "keeper-integrations-identity.v1" => {
            validate_email_plan_providers(doc, plan)?;
            apply_integrations_identity(
                require_keeper(keeper, family)?,
                folder_uid,
                plan,
                dry_run,
            )
            .await?
        }
        "cloud-jit.v1"
        | "keeper-privileged-access.v1"
        | "keeper-saas-rotation.v1"
        | "keeper-email.v1" => {
            if family == "keeper-email.v1" {
                validate_email_plan_providers(doc, plan)?;
            }
            apply_vault_backed_slice4(
                require_keeper(keeper, family)?,
                folder_uid,
                family,
                doc,
                plan,
                dry_run,
            )
            .await?
        }
        "compliance-bundle.v1"
        | "cmmc-profile.v1"
        | "dora-profile.v1"
        | "continuous-evidence-stream.v1" => {
            if family == "continuous-evidence-stream.v1" {
                if let Some((raw_url, _)) = extract_ces_webhook_config(doc) {
                    let _ = validate_ces_https_webhook_url(&raw_url)?;
                }
            }
            apply_compliance_family(
                require_keeper(keeper, family)?,
                folder_uid,
                family,
                doc,
                plan,
                dry_run,
                workdir,
            )
            .await?
        }
        _ => return Ok(None),
    };

    Ok(Some(outcomes))
}

// ============================================================================
// Authenticated Protobuf Session & Enterprise Crypto Helpers
// ============================================================================

fn require_keeper<'a>(keeper: Option<&'a Keeper>, family: &str) -> Result<&'a Keeper, KmError> {
    keeper.ok_or_else(|| {
        KmError::capability(
            format!("live '{family}' requires an authenticated Keeper session"),
            Some("configure KEEPER_CONFIG or KprProvider credentials".to_string()),
        )
    })
}

fn sdk_err(err: keeper_sdk::Error) -> KmError {
    let next_action = match err.kind() {
        ErrorKind::Config
        | ErrorKind::ConfigNotFound
        | ErrorKind::InvalidCredentials
        | ErrorKind::SessionExpired => {
            Some("verify Keeper credentials / session configuration".to_string())
        }
        _ => None,
    };
    KmError::capability(redact_str(&err.to_string()), next_action)
}

fn api_err(ctx: &str, err: keeper_api::ApiError) -> KmError {
    KmError::capability(format!("{ctx}: {}", redact_str(&err.to_string())), None)
}

fn proto_err(ctx: &str, err: ProtoExtError) -> KmError {
    KmError::capability(format!("{ctx}: {}", redact_str(&err.to_string())), None)
}

fn all_plan_changes(plan: &Plan) -> Vec<Change> {
    let mut out = plan.ordered();
    for c in &plan.changes {
        if matches!(c.kind, ChangeKind::Conflict | ChangeKind::Noop | ChangeKind::Skip) {
            out.push(c.clone());
        }
    }
    out
}

fn make_outcome(
    change: &Change,
    keeper_uid: impl Into<String>,
    action: &str,
    dry_run: bool,
    extra: Option<Map<String, Value>>,
) -> ApplyOutcome {
    let mut details = extra.unwrap_or_default();
    details.insert("dry_run".to_string(), Value::Bool(dry_run));
    if let Some(reason) = &change.reason {
        details
            .entry("reason".to_string())
            .or_insert_with(|| Value::String(reason.clone()));
    }
    ApplyOutcome {
        uid_ref: change.uid_ref.clone().unwrap_or_default(),
        keeper_uid: keeper_uid.into(),
        action: action.to_string(),
        details,
    }
}

struct EnterpriseCrypto {
    tree_key: Zeroizing<[u8; 32]>,
    encrypted_ec_priv: Option<Vec<u8>>,
    encrypted_rsa_priv: Option<Vec<u8>>,
    decrypted_ec_priv: Option<Zeroizing<Vec<u8>>>,
}

struct ProtoSession {
    server: String,
    server_key_id: i32,
    server_public_key: Option<Vec<u8>>,
    router_url: Option<String>,
    http_client: reqwest::Client,
    session_token: Zeroizing<Vec<u8>>,
    data_key: Zeroizing<[u8; 32]>,
    user_rsa_priv: Option<Zeroizing<Vec<u8>>>,
    user_ec_priv: Option<Zeroizing<Vec<u8>>>,
    external_tree_key: Option<Zeroizing<[u8; 32]>>,
    transport: Transport,
    router: RouterTransport,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct WireRouterResponse {
    #[prost(int32, tag = "1")]
    pub response_code: i32,
    #[prost(string, tag = "2")]
    pub error_message: String,
    #[prost(bytes = "vec", tag = "3")]
    pub encrypted_payload: Vec<u8>,
}

/// Resolve the 32-byte Managed Company `tree_key` from an MSP `Keeper` session before
/// switching into `mc_enterprise_id` (`act-as-MC` / `target_mc` mode).
///
/// The MC tree key is returned by `authentication/login_to_mc` encrypted under the MSP
/// enterprise tree key and decrypted via `msp_keeper.enterprise().unwrap_bytes(...)`,
/// so MC-scoped `ProtoSession` calls never attempt to RSA-decrypt an MSP-wrapped key.
pub(crate) async fn resolve_mc_tree_key_from_msp(
    msp_keeper: &Keeper,
    mc_enterprise_id: i32,
) -> Result<Zeroizing<[u8; 32]>, KmError> {
    let ps = ProtoSession::from_keeper(msp_keeper)?;
    let req = keeper_api::proto::enterprise::LoginToMcRequest {
        mc_enterprise_id,
        message_session_uid: Vec::new(),
    };
    let resp: keeper_api::proto::enterprise::LoginToMcResponse =
        ps.rest_proto("authentication/login_to_mc", &req).await?;
    let enc_tk = URL_SAFE_NO_PAD
        .decode(resp.encrypted_tree_key.trim().trim_end_matches('='))
        .or_else(|_| BASE64.decode(resp.encrypted_tree_key.trim()))
        .map_err(|e| {
            KmError::capability(format!("invalid MC encrypted_tree_key base64: {e}"), None)
        })?;
    let dec = msp_keeper
        .enterprise()
        .unwrap_bytes(&enc_tk)
        .await
        .map_err(sdk_err)?;
    let raw = dec.expose_secret();
    if raw.len() != 32 {
        return Err(KmError::capability(
            format!("decrypted MC tree_key must be 32 bytes, got {}", raw.len()),
            None,
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(raw);
    Ok(out)
}

impl ProtoSession {
    fn from_keeper(keeper: &Keeper) -> Result<Self, KmError> {
        Self::from_keeper_with_tree_key(keeper, None)
    }

    fn from_keeper_with_tree_key(
        keeper: &Keeper,
        external_tree_key: Option<&[u8; 32]>,
    ) -> Result<Self, KmError> {
        let sd = keeper.session_data().map_err(sdk_err)?;
        let session_token = Zeroizing::new(sd.session_token_bytes().map_err(sdk_err)?);
        let data_key = Zeroizing::new(sd.data_key_bytes().map_err(sdk_err)?);
        let decode_opt_key = |opt: &Option<String>| -> Option<Zeroizing<Vec<u8>>> {
            let raw = opt.as_deref()?.trim();
            if raw.is_empty() {
                return None;
            }
            BASE64
                .decode(raw)
                .or_else(|_| URL_SAFE_NO_PAD.decode(raw.trim_end_matches('=')))
                .ok()
                .map(Zeroizing::new)
        };

        let tls = if sd.tls.insecure_skip_tls_verify {
            TlsConfig::insecure_skip_verify()
        } else if let Some(pem) = sd.tls.ca_cert.as_deref() {
            TlsConfig::with_ca_pem(pem)
                .map_err(|e| KmError::capability(format!("invalid TLS CA PEM: {e}"), None))?
        } else {
            TlsConfig::default()
        };

        let server_public_key = sd
            .server_public_key
            .as_deref()
            .map(keeper_api::server_keys::parse_ec_public_key)
            .transpose()
            .map_err(|e| KmError::capability(format!("invalid server_public_key: {e}"), None))?;

        let http_client = tls
            .http_client_builder()
            .timeout(Duration::from_secs(30))
            .read_timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| KmError::capability(format!("router HTTP client build failed: {e}"), None))?;

        let mut tc = TransportConfig::default();
        tc.server = sd.server.clone();
        tc.server_key_id = sd.server_key_id;
        tc.server_public_key = server_public_key.clone();
        tc.router_url = sd.router_url.clone();
        tc.tls = tls;
        let transport = Transport::with_config(tc);
        let router = RouterTransport::with_timeout(Duration::from_secs(30))
            .with_deployment(transport.router_deployment());

        Ok(Self {
            server: sd.server,
            server_key_id: sd.server_key_id,
            server_public_key,
            router_url: sd.router_url,
            http_client,
            session_token,
            data_key,
            user_rsa_priv: decode_opt_key(&sd.rsa_private_key),
            user_ec_priv: decode_opt_key(&sd.ec_private_key),
            external_tree_key: external_tree_key.map(|k| Zeroizing::new(*k)),
            transport,
            router,
        })
    }

    async fn rest_proto<Req: Message, Resp: Message + Default>(
        &self,
        endpoint: &str,
        req: &Req,
    ) -> Result<Resp, KmError> {
        let bytes = self.rest_proto_raw(endpoint, req).await?;
        Resp::decode(bytes.as_slice()).map_err(|e| {
            KmError::capability(format!("protobuf decode failed on '{endpoint}': {e}"), None)
        })
    }

    async fn rest_proto_raw<Req: Message>(
        &self,
        endpoint: &str,
        req: &Req,
    ) -> Result<Vec<u8>, KmError> {
        let bytes = self
            .transport
            .execute_rest(endpoint, &req.encode_to_vec(), Some(self.session_token.as_slice()))
            .await
            .map_err(|e| api_err(endpoint, e))?;
        Ok(bytes.to_vec())
    }

    async fn router_proto<Req: Message, Resp: Message + Default>(
        &self,
        path: &str,
        req: &Req,
    ) -> Result<Resp, KmError> {
        let _ = &self.router;
        let raw_payload = req.encode_to_vec();

        // Generate 32-byte transmission key and ALWAYS AES-256-GCM encrypt protobuf payloads
        // (even 0-byte messages like page-1 `GetPedmDataRequest` -> 28-byte AES-GCM envelope,
        // matching Python Commander `router_helper.router_send_action_to_gateway` / `pedm_admin`).
        let key_vec = keeper_crypto::random_bytes(32);
        let mut transmission_key = Zeroizing::new([0u8; 32]);
        transmission_key.copy_from_slice(&key_vec[..32]);

        let server_ec_pk = match &self.server_public_key {
            Some(pk) => pk.clone(),
            None => keeper_api::server_keys::get_ec_public_key(self.server_key_id).ok_or_else(
                || {
                    KmError::capability(
                        format!("{path}: invalid router server_key_id {}", self.server_key_id),
                        None,
                    )
                },
            )?,
        };
        let encrypted_key = keeper_crypto::encrypt_ec(&*transmission_key, &server_ec_pk)
            .map_err(|e| KmError::capability(format!("{path}: router key encryption failed: {e}"), None))?;
        let encrypted_session_token =
            keeper_crypto::encrypt_aes_v2(self.session_token.as_slice(), &transmission_key)
                .map_err(|e| {
                    KmError::capability(format!("{path}: session token encryption failed: {e}"), None)
                })?;
        let encrypted_payload = keeper_crypto::encrypt_aes_v2(&raw_payload, &transmission_key)
            .map_err(|e| KmError::capability(format!("{path}: payload encryption failed: {e}"), None))?;

        let base_origin = match self.router_url.as_deref().map(str::trim).filter(|s| !s.is_empty())
        {
            Some(origin) if origin.contains("://") => origin.trim_end_matches('/').to_string(),
            Some(host) => format!("https://{}", host.trim_end_matches('/')),
            None => format!(
                "https://{}",
                keeper_api::router_transport::router_host(&self.server)
            ),
        };
        let url = format!("{base_origin}/api/user/{}", path.trim_start_matches('/'));

        let response = self
            .http_client
            .post(&url)
            .header("TransmissionKey", BASE64.encode(&encrypted_key))
            .header(
                "Authorization",
                format!("KeeperUser {}", BASE64.encode(&encrypted_session_token)),
            )
            .header("Content-Type", "application/octet-stream")
            .body(encrypted_payload)
            .send()
            .await
            .map_err(|e| {
                KmError::capability(
                    format!("{path}: router HTTP request failed: {}", redact_str(&e.to_string())),
                    None,
                )
            })?;

        let status = response.status();
        let resp_bytes = response.bytes().await.map_err(|e| {
            KmError::capability(
                format!("{path}: router response read failed: {}", redact_str(&e.to_string())),
                None,
            )
        })?;

        if !status.is_success() {
            let body_preview = redact_str(&String::from_utf8_lossy(&resp_bytes));
            return Err(KmError::capability(
                format!("{path}: Router HTTP {status}: {body_preview}"),
                None,
            ));
        }

        let router_resp = WireRouterResponse::decode(resp_bytes.as_ref()).map_err(|e| {
            KmError::capability(format!("router envelope decode failed on '{path}': {e}"), None)
        })?;
        if router_resp.response_code != 0 {
            return Err(KmError::capability(
                format!(
                    "{path}: Router response code {}: {}",
                    router_resp.response_code,
                    redact_str(&router_resp.error_message)
                ),
                None,
            ));
        }

        let plain_bytes = if router_resp.encrypted_payload.is_empty() {
            Vec::new()
        } else {
            keeper_crypto::decrypt_aes_v2(&router_resp.encrypted_payload, &transmission_key)
                .map_err(|e| {
                    KmError::capability(format!("{path}: router payload decryption failed: {e}"), None)
                })?
        };

        Resp::decode(plain_bytes.as_slice()).map_err(|e| {
            KmError::capability(format!("router protobuf decode failed on '{path}': {e}"), None)
        })
    }

    async fn fetch_enterprise_crypto(&self) -> Result<EnterpriseCrypto, KmError> {
        let ent_client = EnterpriseClient::new(&self.transport);
        let keys_resp = ent_client
            .get_enterprise_data_keys(self.session_token.as_slice(), &[])
            .await
            .map_err(|e| api_err("enterprise/get_enterprise_data_keys", e))?;

        // In MSP act-as-MC (`target_mc`) mode, the MC `tree_key` was already decrypted
        // by the MSP session from `authentication/login_to_mc` and is NOT derivable from
        // the MC-scoped session's `keys_resp.tree_key` (attempting RSA decrypt with the
        // MSP admin key unconditionally fails). Reuse the externally-resolved tree key.
        let tree_key = if let Some(ext_tk) = self.external_tree_key.as_ref() {
            Zeroizing::new(**ext_tk)
        } else {
            let tk_msg = keys_resp.tree_key.as_ref().ok_or_else(|| {
                KmError::capability(
                    "enterprise tree_key unavailable; enterprise admin privileges required",
                    Some("authenticate with an enterprise admin account".to_string()),
                )
            })?;
            let enc_tk = BASE64
                .decode(&tk_msg.tree_key)
                .or_else(|_| URL_SAFE_NO_PAD.decode(tk_msg.tree_key.trim_end_matches('=')))
                .map_err(|e| KmError::capability(format!("invalid tree_key base64: {e}"), None))?;

            let raw_tk = Zeroizing::new(match tk_msg.key_type_id {
                1 => keeper_crypto::decrypt_aes_v1(&enc_tk, &self.data_key).map_err(|e| {
                    KmError::capability(format!("tree_key AES-V1 decrypt: {e}"), None)
                })?,
                2 => {
                    let rsa = self.user_rsa_priv.as_ref().ok_or_else(|| {
                        KmError::capability("missing user RSA private key for tree_key", None)
                    })?;
                    keeper_crypto::decrypt_rsa(&enc_tk, rsa.as_slice()).map_err(|e| {
                        KmError::capability(format!("tree_key RSA decrypt: {e}"), None)
                    })?
                }
                3 => keeper_crypto::decrypt_aes_v2(&enc_tk, &self.data_key).map_err(|e| {
                    KmError::capability(format!("tree_key AES-V2 decrypt: {e}"), None)
                })?,
                4 => {
                    let ec = self.user_ec_priv.as_ref().ok_or_else(|| {
                        KmError::capability("missing user EC private key for tree_key", None)
                    })?;
                    keeper_crypto::decrypt_ec(&enc_tk, ec.as_slice()).map_err(|e| {
                        KmError::capability(format!("tree_key EC decrypt: {e}"), None)
                    })?
                }
                other => {
                    return Err(KmError::capability(
                        format!("unsupported enterprise tree_key key_type_id={other}"),
                        None,
                    ))
                }
            });
            if raw_tk.len() != 32 {
                return Err(KmError::capability(
                    format!("enterprise tree_key must be 32 bytes, got {}", raw_tk.len()),
                    None,
                ));
            }
            let mut tk = Zeroizing::new([0u8; 32]);
            tk.copy_from_slice(&raw_tk);
            tk
        };

        let mut encrypted_ec_priv = None;
        let mut encrypted_rsa_priv = None;
        let mut decrypted_ec_priv = None;
        if let Some(ek) = keys_resp.enterprise_keys {
            if !ek.rsa_encrypted_private_key.is_empty() {
                encrypted_rsa_priv = Some(ek.rsa_encrypted_private_key);
            }
            if !ek.ecc_encrypted_private_key.is_empty() {
                let dec = keeper_crypto::decrypt_aes_v2(&ek.ecc_encrypted_private_key, &tree_key)
                    .map_err(|e| {
                        KmError::capability(format!("enterprise EC key decrypt: {e}"), None)
                    })?;
                decrypted_ec_priv = Some(Zeroizing::new(dec));
                encrypted_ec_priv = Some(ek.ecc_encrypted_private_key);
            }
        }

        Ok(EnterpriseCrypto {
            tree_key,
            encrypted_ec_priv,
            encrypted_rsa_priv,
            decrypted_ec_priv,
        })
    }
}

// ============================================================================
// 1. `keeper-automator.v1` Live Protobuf Workflow
// ============================================================================

fn skill_enum_to_manifest_name(skill_type: i32) -> Option<&'static str> {
    match SkillType::try_from(skill_type).ok()? {
        SkillType::DeviceApproval => Some("device"),
        SkillType::TeamApproval => Some("team"),
        SkillType::TeamForUserApproval => Some("team_for_user"),
        SkillType::Reporting => Some("reporting"),
        SkillType::UnknownSkillType => None,
    }
}

fn parse_desired_skills(after: &Map<String, Value>) -> Result<Vec<SkillType>, KmError> {
    let mut out = Vec::new();
    if let Some(arr) = after.get("skills").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                let parsed =
                    automator::parse_skill_type(s).map_err(|e| proto_err("parse_skill_type", e))?;
                if !out.contains(&parsed) {
                    out.push(parsed);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(SkillType::DeviceApproval);
    }
    Ok(out)
}

fn automator_info_to_json(info: &AutomatorInfo) -> Value {
    let mut skills: Vec<String> = info
        .automator_skills
        .iter()
        .filter_map(|sk| skill_enum_to_manifest_name(sk.skill_type).map(ToOwned::to_owned))
        .collect();
    skills.sort();
    skills.dedup();
    json!({
        "automator_id": info.automator_id.to_string(),
        "name": info.name,
        "node_id": info.node_id,
        "url": automator::normalize_automator_url(&info.url),
        "enabled": info.enabled,
        "skills": skills,
    })
}

async fn list_live_automators(
    keeper: &Keeper,
    ps: &ProtoSession,
) -> Result<(i64, Vec<AutomatorInfo>), KmError> {
    let nodes = keeper.enterprise().nodes().list().await.map_err(sdk_err)?;
    let root_node_id = nodes
        .iter()
        .find(|n| n.is_root)
        .or_else(|| nodes.first())
        .map(|n| n.node_id)
        .unwrap_or(0);

    let enterprise_id = (root_node_id >> 32) as i32;
    if enterprise_id > 0 {
        let req = AdminGetAutomatorsForEnterpriseRequest { enterprise_id };
        if let Ok(resp) = ps
            .rest_proto::<_, AdminResponse>(automator::ENDPOINT_AUTOMATOR_GET_FOR_ENTERPRISE, &req)
            .await
        {
            if resp.success {
                return Ok((root_node_id, resp.automator_info));
            }
        }
    }

    let mut seen = HashSet::new();
    let mut all = Vec::new();
    for node in &nodes {
        let req = AdminGetAutomatorsOnNodeRequest {
            node_id: node.node_id,
        };
        let resp: AdminResponse = ps
            .rest_proto(automator::ENDPOINT_AUTOMATOR_GET_FOR_NODE, &req)
            .await?;
        if !resp.success {
            return Err(KmError::capability(
                format!(
                    "automator_get_for_node({}) refused: {}",
                    node.node_id,
                    redact_str(&resp.message)
                ),
                None,
            ));
        }
        for info in resp.automator_info {
            if seen.insert(info.automator_id) {
                all.push(info);
            }
        }
    }
    Ok((root_node_id, all))
}

async fn discover_automators(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
) -> Result<Value, KmError> {
    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let (_, infos) = list_live_automators(keeper, &ps).await?;
    let rows: Vec<Value> = infos.iter().map(automator_info_to_json).collect();
    Ok(json!({ "automators": rows }))
}

async fn setup_and_init_automator(
    ps: &ProtoSession,
    crypto: &EnterpriseCrypto,
    automator_id: i64,
    skills: &[SkillType],
    enabled: bool,
) -> Result<(), KmError> {
    let step1_req = automator::build_automator_step1_setup_request(automator_id);
    let step1_resp: AdminSetupAutomatorResponse = ps
        .rest_proto(automator::ENDPOINT_AUTOMATOR_SETUP, &step1_req)
        .await?;
    if !step1_resp.success {
        return Err(KmError::capability(
            format!(
                "automator_setup step1 failed for {automator_id}: {}",
                redact_str(&step1_resp.message)
            ),
            None,
        ));
    }

    if !step1_resp.automator_ecc_public_key.is_empty() {
        let step2_req = automator::build_automator_step2_setup_request(
            automator_id,
            &step1_resp.automator_ecc_public_key,
            &crypto.tree_key,
            crypto.encrypted_ec_priv.as_deref(),
            crypto.encrypted_rsa_priv.as_deref(),
            skills,
        )
        .map_err(|e| proto_err("build_automator_step2_setup_request", e))?;
        let step2_resp: AdminSetupAutomatorResponse = ps
            .rest_proto(automator::ENDPOINT_AUTOMATOR_SETUP, &step2_req)
            .await?;
        if !step2_resp.success {
            return Err(KmError::capability(
                format!(
                    "automator_setup step2 failed for {automator_id}: {}",
                    redact_str(&step2_resp.message)
                ),
                None,
            ));
        }
        let init_req = automator::build_automator_initialize_request(automator_id);
        let init_resp: AdminResponse = ps
            .rest_proto(automator::ENDPOINT_AUTOMATOR_INITIALIZE, &init_req)
            .await?;
        if !init_resp.success {
            return Err(KmError::capability(
                format!(
                    "automator_initialize failed for {automator_id}: {}",
                    redact_str(&init_resp.message)
                ),
                None,
            ));
        }
    }

    let enable_req = automator::build_automator_enable_request(automator_id, enabled);
    let enable_resp: AdminResponse = ps
        .rest_proto(automator::ENDPOINT_AUTOMATOR_ENABLE, &enable_req)
        .await?;
    if !enable_resp.success {
        return Err(KmError::capability(
            format!(
                "automator_enable({enabled}) failed for {automator_id}: {}",
                redact_str(&enable_resp.message)
            ),
            None,
        ));
    }
    Ok(())
}

async fn apply_automators(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let (root_node_id, _) = list_live_automators(keeper, &ps).await?;
    let crypto = ps.fetch_enterprise_crypto().await?;
    let mut outcomes = Vec::new();

    for change in &changes {
        match change.kind {
            ChangeKind::Create => {
                let skills = parse_desired_skills(&change.after)?;
                let node_id = change
                    .after
                    .get("node_id")
                    .and_then(Value::as_i64)
                    .filter(|&n| n > 0)
                    .unwrap_or(root_node_id);
                if node_id <= 0 {
                    return Err(KmError::capability(
                        "cannot create Automator without a valid enterprise node_id",
                        None,
                    ));
                }
                let name = change
                    .after
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);
                let url = change.after.get("url").and_then(Value::as_str);
                let enabled = change
                    .after
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);

                let create_req =
                    automator::build_automator_create_request(node_id, name, skills.first().copied());
                let create_resp: AdminResponse = ps
                    .rest_proto(automator::ENDPOINT_AUTOMATOR_CREATE, &create_req)
                    .await?;
                if !create_resp.success {
                    return Err(KmError::capability(
                        format!("automator_create failed: {}", redact_str(&create_resp.message)),
                        None,
                    ));
                }
                let automator_id = create_resp
                    .automator_info
                    .first()
                    .map(|i| i.automator_id)
                    .ok_or_else(|| {
                        KmError::capability("automator_create returned no automator_info", None)
                    })?;

                let edit_req = automator::build_automator_edit_request(
                    automator_id,
                    enabled,
                    Some(name),
                    url,
                    &skills,
                    Vec::new(),
                );
                let edit_resp: AdminResponse = ps
                    .rest_proto(automator::ENDPOINT_AUTOMATOR_EDIT, &edit_req)
                    .await?;
                if !edit_resp.success {
                    return Err(KmError::capability(
                        format!("automator_edit failed: {}", redact_str(&edit_resp.message)),
                        None,
                    ));
                }

                if url.is_some_and(|u| !u.trim().is_empty()) {
                    setup_and_init_automator(&ps, &crypto, automator_id, &skills, enabled).await?;
                }
                outcomes.push(make_outcome(
                    change,
                    automator_id.to_string(),
                    "create",
                    false,
                    None,
                ));
            }
            ChangeKind::Update => {
                let id_str = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("automator update missing keeper_uid", None)
                })?;
                let automator_id = id_str.parse::<i64>().map_err(|_| {
                    KmError::capability(format!("invalid automator_id '{id_str}'"), None)
                })?;
                let skills = parse_desired_skills(&change.after)?;
                let name = change.after.get("name").and_then(Value::as_str);
                let url = change.after.get("url").and_then(Value::as_str);
                let enabled = change
                    .after
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);

                let edit_req = automator::build_automator_edit_request(
                    automator_id,
                    enabled,
                    name,
                    url,
                    &skills,
                    Vec::new(),
                );
                let edit_resp: AdminResponse = ps
                    .rest_proto(automator::ENDPOINT_AUTOMATOR_EDIT, &edit_req)
                    .await?;
                if !edit_resp.success {
                    return Err(KmError::capability(
                        format!("automator_edit failed: {}", redact_str(&edit_resp.message)),
                        None,
                    ));
                }
                if url.is_some_and(|u| !u.trim().is_empty()) {
                    setup_and_init_automator(&ps, &crypto, automator_id, &skills, enabled).await?;
                }
                outcomes.push(make_outcome(change, id_str, "update", false, None));
            }
            ChangeKind::Delete => {
                let id_str = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("automator delete missing keeper_uid", None)
                })?;
                let automator_id = id_str.parse::<i64>().map_err(|_| {
                    KmError::capability(format!("invalid automator_id '{id_str}'"), None)
                })?;
                let del_req = automator::build_automator_delete_request(automator_id);
                let del_resp: AdminResponse = ps
                    .rest_proto(automator::ENDPOINT_AUTOMATOR_DELETE, &del_req)
                    .await?;
                if !del_resp.success {
                    return Err(KmError::capability(
                        format!("automator_delete failed: {}", redact_str(&del_resp.message)),
                        None,
                    ));
                }
                outcomes.push(make_outcome(change, id_str, "delete", false, None));
            }
            ChangeKind::Conflict => {
                outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    false,
                    None,
                ));
            }
            ChangeKind::Noop | ChangeKind::Skip => {
                outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    false,
                    None,
                ));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 2. `epm-policy.v1` & `keeper-epm.v1` Live PEDM KRouter Workflows
// ============================================================================

struct PedmSnapshot {
    tree_key: Zeroizing<[u8; 32]>,
    agent_key: Zeroizing<[u8; 32]>,
    enterprise_ec_pub: Vec<u8>,
    policies: Vec<DecodedPolicyNode>,
    collections: Vec<(String, i32, Value)>,
    deployments: Vec<DecodedDeploymentNode>,
    agents: Vec<DecodedAgentNode>,
    approvals: Vec<DecodedApprovalNode>,
    collection_links: Vec<DecodedCollectionLink>,
}

async fn sync_pedm_snapshot(ps: &ProtoSession) -> Result<PedmSnapshot, KmError> {
    let crypto = ps.fetch_enterprise_crypto().await?;
    let ec_priv = crypto.decrypted_ec_priv.as_ref().ok_or_else(|| {
        KmError::capability(
            "enterprise EC private key unavailable; required for PEDM agent_key derivation",
            None,
        )
    })?;
    let enterprise_ec_pub = keeper_crypto::derive_ec_public_key(ec_priv.as_slice())
        .map_err(|e| KmError::capability(format!("derive enterprise EC public key: {e}"), None))?;
    let agent_key = Zeroizing::new(
        pedm::derive_pedm_agent_key(&crypto.tree_key, ec_priv.as_slice())
            .map_err(|e| proto_err("derive_pedm_agent_key", e))?,
    );

    let mut raw_policies: BTreeMap<Vec<u8>, pedm::PolicyNode> = BTreeMap::new();
    let mut raw_collections: BTreeMap<Vec<u8>, pedm::CollectionNode> = BTreeMap::new();
    let mut raw_deployments: BTreeMap<Vec<u8>, pedm::DeploymentNode> = BTreeMap::new();
    let mut raw_agents: BTreeMap<Vec<u8>, pedm::AgentNode> = BTreeMap::new();
    let mut raw_approvals: BTreeMap<Vec<u8>, pedm::ApprovalNode> = BTreeMap::new();
    let mut raw_approval_status: BTreeMap<Vec<u8>, pedm::ApprovalStatusNode> = BTreeMap::new();
    let mut raw_links: BTreeMap<(Vec<u8>, Vec<u8>, i32), pedm::CollectionLink> = BTreeMap::new();
    let mut token: Option<Vec<u8>> = None;

    for _ in 0..64 {
        let req = pedm::build_get_pedm_data_request(token.take());
        let page: GetPedmDataResponse = ps
            .router_proto(pedm::ENDPOINT_PEDM_SYNC_DATA, &req)
            .await?;
        if page.reset_cache {
            raw_policies.clear();
            raw_collections.clear();
            raw_deployments.clear();
            raw_agents.clear();
            raw_approvals.clear();
            raw_approval_status.clear();
            raw_links.clear();
        }
        for rem in &page.removed_policies {
            raw_policies.remove(rem);
        }
        for rem in &page.removed_collection {
            raw_collections.remove(rem);
        }
        for rem in &page.removed_deployments {
            raw_deployments.remove(rem);
        }
        for rem in &page.removed_agents {
            raw_agents.remove(rem);
        }
        for rem in &page.removed_approvals {
            raw_approvals.remove(rem);
            raw_approval_status.remove(rem);
        }
        for rem in &page.removed_collection_link {
            raw_links.remove(&(
                rem.collection_uid.clone(),
                rem.link_uid.clone(),
                rem.link_type,
            ));
        }
        for p in page.policies {
            raw_policies.insert(p.policy_uid.clone(), p);
        }
        for c in page.collections {
            raw_collections.insert(c.collection_uid.clone(), c);
        }
        for d in page.deployments {
            raw_deployments.insert(d.deployment_uid.clone(), d);
        }
        for a in page.agents {
            raw_agents.insert(a.agent_uid.clone(), a);
        }
        for ap in page.approvals {
            raw_approvals.insert(ap.approval_uid.clone(), ap);
        }
        for st in page.approval_status {
            let replace = raw_approval_status
                .get(&st.approval_uid)
                .is_none_or(|prev| st.modified >= prev.modified);
            if replace {
                raw_approval_status.insert(st.approval_uid.clone(), st);
            }
        }
        for cl in page.collection_link {
            raw_links.insert(
                (cl.collection_uid.clone(), cl.link_uid.clone(), cl.link_type),
                cl,
            );
        }
        if !page.has_more || page.continuation_token.is_empty() {
            break;
        }
        token = Some(page.continuation_token);
    }

    let mut policies = Vec::new();
    for node in raw_policies.values() {
        let decoded = pedm::decode_policy_node(node, &agent_key)
            .map_err(|e| proto_err("decode_policy_node", e))?;
        policies.push(decoded);
    }

    let mut collections = Vec::new();
    for col in raw_collections.values() {
        let uid_str = encode_base64url(&col.collection_uid);
        let payload = decode_pedm_collection_payload(col.collection_type, &col.encrypted_data, &agent_key);
        collections.push((uid_str, col.collection_type, payload));
    }

    let mut deployments = Vec::new();
    for dep in raw_deployments.values() {
        let decoded = match pedm::decode_deployment_node(dep, &crypto.tree_key, Some(&agent_key)) {
            Ok(d) => d,
            Err(_) => DecodedDeploymentNode {
                deployment_uid: encode_base64url(&dep.deployment_uid),
                name: encode_base64url(&dep.deployment_uid),
                disabled: dep.disabled,
                deployment_key: [0u8; 32],
                ec_private_key: Vec::new(),
                ec_public_key: dep.ec_public_key.clone(),
                created: dep.created,
                modified: dep.modified,
            },
        };
        deployments.push(decoded);
    }

    let agents: Vec<DecodedAgentNode> = raw_agents
        .values()
        .map(|a| pedm::decode_agent_node(a, Some(&agent_key)))
        .collect();

    let approvals: Vec<DecodedApprovalNode> = raw_approvals
        .values()
        .map(|ap| {
            pedm::decode_approval_node(
                ap,
                raw_approval_status.get(&ap.approval_uid),
                Some(&agent_key),
            )
        })
        .collect();

    let collection_links: Vec<DecodedCollectionLink> =
        raw_links.values().map(pedm::decode_collection_link).collect();

    Ok(PedmSnapshot {
        tree_key: crypto.tree_key,
        agent_key,
        enterprise_ec_pub,
        policies,
        collections,
        deployments,
        agents,
        approvals,
        collection_links,
    })
}

fn pedm_deployment_to_json(
    d: &DecodedDeploymentNode,
    marker_info: Option<(&Value, Option<&str>)>,
) -> Value {
    let uid_ref = marker_info
        .and_then(|(_, u)| u)
        .filter(|s| !s.is_empty())
        .unwrap_or(if d.name.is_empty() {
            &d.deployment_uid
        } else {
            &d.name
        });
    let mut obj = json!({
        "deployment_uid": d.deployment_uid,
        "uid_ref": uid_ref,
        "name": d.name,
        "disabled": d.disabled,
        "enabled": !d.disabled,
        "created": d.created,
        "modified": d.modified,
    });
    if let (Some((marker, _)), Some(map)) = (marker_info, obj.as_object_mut()) {
        map.insert("marker".to_string(), marker.clone());
    }
    obj
}

fn pedm_agent_to_json(a: &DecodedAgentNode) -> Value {
    let uid_ref = if a.machine_id.is_empty() {
        &a.agent_uid
    } else {
        &a.machine_id
    };
    let mut obj = json!({
        "agent_uid": a.agent_uid,
        "uid_ref": uid_ref,
        "machine_id": a.machine_id,
        "deployment_uid": a.deployment_uid,
        "disabled": a.disabled,
        "enabled": !a.disabled,
        "created": a.created,
        "modified": a.modified,
    });
    if let (Some(props), Some(map)) = (&a.properties, obj.as_object_mut()) {
        map.insert("properties".to_string(), redact_value(props));
    }
    obj
}

fn pedm_approval_to_json(ap: &DecodedApprovalNode) -> Value {
    json!({
        "approval_uid": ap.approval_uid,
        "uid_ref": ap.approval_uid,
        "approval_type": ap.approval_type,
        "approval_type_name": ap.approval_type_name,
        "agent_uid": ap.agent_uid,
        "status": ap.status,
        "enterprise_user_id": ap.enterprise_user_id,
        "account_info": ap.account_info.as_ref().map(redact_value).unwrap_or(Value::Null),
        "application_info": ap.application_info.as_ref().map(redact_value).unwrap_or(Value::Null),
        "justification": ap.justification.as_deref().map(redact_str),
        "expire_in": ap.expire_in,
        "created": ap.created,
        "modified": ap.modified,
    })
}

fn pedm_collection_link_to_json(cl: &DecodedCollectionLink) -> Value {
    json!({
        "collection_uid": cl.collection_uid,
        "link_uid": cl.link_uid,
        "link_type": cl.link_type_name,
        "link_type_id": cl.link_type,
        "uid_ref": format!("{}:{}:{}", cl.collection_uid, cl.link_type_name, cl.link_uid),
    })
}

/// Inspect the full live Keeper Endpoint Privilege Manager (PEDM / EPM) surface
/// (deployments, agents, approvals, policies, collections, and collection links).
pub async fn epm_inspect_live(keeper: &Keeper) -> Result<Value, KmError> {
    epm_inspect_live_with_tree_key(keeper, None).await
}

/// Inspect the live PEDM / EPM surface with an optional Managed Company `tree_key`
/// (used in MSP act-as-MC / `--target-mc` mode).
pub async fn epm_inspect_live_with_tree_key(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
) -> Result<Value, KmError> {
    discover_keeper_epm(keeper, external_tree_key).await
}

/// Approve, deny, or remove one or more PEDM elevation/file/command approval requests
/// directly via `pedm/approval_action`.
pub async fn epm_act_approval_live(
    keeper: &Keeper,
    action: &str,
    approval_uids: &[String],
) -> Result<Value, KmError> {
    epm_act_approval_live_with_tree_key(keeper, None, action, approval_uids).await
}

/// Approve, deny, or remove PEDM approval requests with an optional Managed Company `tree_key`.
pub async fn epm_act_approval_live_with_tree_key(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
    action: &str,
    approval_uids: &[String],
) -> Result<Value, KmError> {
    let norm = normalize_pedm_approval_action(action)?;
    if approval_uids.is_empty() {
        return Err(KmError::manifest(
            "epm_act_approval_live requires at least one approval UID",
        ));
    }
    let mut raw_uids = Vec::with_capacity(approval_uids.len());
    for uid in approval_uids {
        let bytes = decode_base64url(uid).map_err(|e| proto_err("decode approval_uid", e))?;
        if bytes.is_empty() {
            return Err(KmError::manifest(format!(
                "invalid empty PEDM approval UID '{uid}'"
            )));
        }
        raw_uids.push(bytes);
    }

    let req = match norm {
        "approve" => pedm::build_approval_action_request(raw_uids, Vec::new(), Vec::new()),
        "deny" => pedm::build_approval_action_request(Vec::new(), raw_uids, Vec::new()),
        _ => pedm::build_approval_action_request(Vec::new(), Vec::new(), raw_uids),
    };

    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let resp: PedmStatusResponse = ps
        .router_proto(pedm::ENDPOINT_PEDM_APPROVAL_ACTION, &req)
        .await?;
    check_pedm_status("pedm/approval_action", &resp)?;

    Ok(json!({
        "action": norm,
        "count": approval_uids.len(),
        "approval_uids": approval_uids,
        "status": "ok",
    }))
}

fn normalize_pedm_approval_action(action: &str) -> Result<&'static str, KmError> {
    match action.trim().to_ascii_lowercase().as_str() {
        "approve" | "approved" => Ok("approve"),
        "deny" | "denied" => Ok("deny"),
        "remove" | "removed" | "delete" => Ok("remove"),
        other => Err(KmError::manifest(format!(
            "unsupported PEDM approval action '{other}'; expected 'approve', 'deny', or 'remove'"
        ))),
    }
}

fn check_pedm_status(ctx: &str, resp: &PedmStatusResponse) -> Result<(), KmError> {
    for st in resp
        .add_status
        .iter()
        .chain(&resp.update_status)
        .chain(&resp.remove_status)
    {
        if !st.success {
            return Err(KmError::capability(
                format!("{ctx} failed: {}", redact_str(&st.message)),
                None,
            ));
        }
    }
    Ok(())
}

const KM_EPM_WATCHLIST_COLLECTION_TYPE: i32 = 102;
const KM_EPM_APPROVER_COLLECTION_TYPE: i32 = 200;
/// Non-colliding custom CollectionType for `epm_audit_config` (>=2000 so Commander
/// `PedmPlugin.sync_down()` decrypts with AES-v2 instead of assuming 1000..1999 plaintext UTF-8,
/// and != 201 = `CustomMachineCollection`).
const KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE: i32 = 2101;
const KM_EPM_LEGACY_AUDIT_CONFIG_COLLECTION_TYPE: i32 = 1001;
/// Non-colliding custom CollectionType for server-persisted `epm_deployment`
/// ownership markers (`PEDM.DeploymentData` protobuf carries only `name` and
/// `ec_private_key`, so manifest ownership is stored in an encrypted collection >=2000).
const KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE: i32 = 2102;
const KM_EPM_LEGACY_DEPLOYMENT_MARKER_COLLECTION_TYPE: i32 = 1002;
const KM_EPM_DEPLOYMENT_MARKER_KIND: &str = "epm_deployment_marker";

fn decode_pedm_collection_payload(ctype: i32, raw_bytes: &[u8], agent_key: &[u8; 32]) -> Value {
    if (1000..2000).contains(&ctype) {
        if let Ok(v) = serde_json::from_slice::<Value>(raw_bytes) {
            return v;
        }
    }
    automator::keeper_aes256_gcm_decrypt(raw_bytes, agent_key)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .unwrap_or_else(|| json!({}))
}

fn encode_pedm_collection_payload(
    ctype: i32,
    plain: &[u8],
    agent_key: &[u8; 32],
    ctx: &str,
) -> Result<Vec<u8>, KmError> {
    if (1000..2000).contains(&ctype) {
        return Ok(plain.to_vec());
    }
    automator::keeper_aes256_gcm_encrypt(plain, agent_key).map_err(|e| proto_err(ctx, e))
}

fn is_epm_deployment_marker_type(ctype: i32) -> bool {
    ctype == KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE
        || ctype == KM_EPM_LEGACY_DEPLOYMENT_MARKER_COLLECTION_TYPE
}

fn resolve_epm_collection_type(
    rtype: &str,
    change_kind: ChangeKind,
    existing_ctype: Option<i32>,
) -> i32 {
    let default_ctype = match rtype {
        "epm_approver" => KM_EPM_APPROVER_COLLECTION_TYPE,
        "epm_audit_config" => KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE,
        _ => KM_EPM_WATCHLIST_COLLECTION_TYPE,
    };
    if change_kind == ChangeKind::Update {
        match existing_ctype {
            // Migrate legacy plaintext 1001 audit_config collections to AES-GCM >=2000 (2101).
            Some(KM_EPM_LEGACY_AUDIT_CONFIG_COLLECTION_TYPE) if rtype == "epm_audit_config" => {
                KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
            }
            Some(other) => other,
            None => default_ctype,
        }
    } else {
        default_ctype
    }
}

fn canonical_epm_ownership_marker(manifest_name: &str, uid_ref: &str) -> Value {
    json!({
        "manager": "keeper-manifest",
        "manifest": manifest_name,
        "uid_ref": uid_ref,
    })
}

fn build_epm_deployment_marker_payload(
    manifest_name: &str,
    deployment_uid: &str,
    uid_ref: &str,
    name: &str,
) -> Value {
    json!({
        "km_kind": KM_EPM_DEPLOYMENT_MARKER_KIND,
        "deployment_uid": deployment_uid,
        "uid_ref": uid_ref,
        "name": name,
        "marker": canonical_epm_ownership_marker(manifest_name, uid_ref),
    })
}

/// Extract server-persisted `epm_deployment` ownership markers keyed by `deployment_uid`.
/// Returns `deployment_uid -> (collection_uid, collection_type, marker_value, optional_uid_ref)`.
fn extract_epm_deployment_markers(
    collections: &[(String, i32, Value)],
) -> HashMap<String, (String, i32, Value, Option<String>)> {
    let mut out = HashMap::new();
    for (col_uid, ctype, payload) in collections {
        let Some(obj) = payload.as_object() else {
            continue;
        };
        let is_dep_marker = obj.get("km_kind").and_then(Value::as_str)
            == Some(KM_EPM_DEPLOYMENT_MARKER_KIND)
            || is_epm_deployment_marker_type(*ctype);
        if !is_dep_marker {
            continue;
        }
        let Some(dep_uid) = obj
            .get("deployment_uid")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            continue;
        };
        let Some(marker) = obj.get("marker").or_else(|| obj.get("manifest")).cloned() else {
            continue;
        };
        let uid_ref = obj
            .get("uid_ref")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned);
        out.insert(
            dep_uid.to_string(),
            (col_uid.clone(), *ctype, marker, uid_ref),
        );
    }
    out
}

fn normalize_epm_control_wire(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "allow" | "elevate" => "ALLOW".to_string(),
        "deny" | "denied" => "DENY".to_string(),
        "audit" => "AUDIT".to_string(),
        "notify" => "NOTIFY".to_string(),
        "mfa" | "require_mfa" => "MFA".to_string(),
        "justify" | "justification" | "require_justification" => "JUSTIFY".to_string(),
        "approval" | "require_approval" => "APPROVAL".to_string(),
        "operator_approval" | "operatorapproval" => "OPERATORAPPROVAL".to_string(),
        "record" => "RECORD".to_string(),
        other => other.to_ascii_uppercase(),
    }
}

fn parse_epm_disabled(after: &Map<String, Value>) -> bool {
    if let Some(en) = after.get("enable") {
        match en {
            Value::Bool(b) => return !*b,
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "off" | "false" | "0" => return true,
                "on" | "true" | "1" => return false,
                _ => {}
            },
            _ => {}
        }
    }
    if let Some(en) = after.get("enabled") {
        match en {
            Value::Bool(b) => return !*b,
            Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
                "off" | "false" | "0" => return true,
                "on" | "true" | "1" => return false,
                _ => {}
            },
            _ => {}
        }
    }
    if let Some(dis) = after.get("disabled").and_then(Value::as_bool) {
        return dis;
    }
    false
}

fn extract_string_list(after: &Map<String, Value>, keys: &[&str]) -> Vec<String> {
    for &key in keys {
        if let Some(arr) = after.get(key).and_then(Value::as_array) {
            let items: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(ToOwned::to_owned)
                .collect();
            if !items.is_empty() {
                return items;
            }
        }
    }
    Vec::new()
}

fn extract_pedm_policy_marker(p: &DecodedPolicyNode) -> Option<Value> {
    extract_pedm_admin_marker(&p.admin_data).or_else(|| {
        p.data
            .extra
            .get("keeper_manifest_marker")
            .and_then(extract_pedm_admin_marker)
    })
}

fn extract_pedm_admin_marker(admin_data: &Value) -> Option<Value> {
    if let Some(m) = admin_data.get("marker").filter(|v| v.is_object()) {
        return Some(m.clone());
    }
    if let Some(adm_obj) = admin_data.as_object() {
        let has_manifest = adm_obj
            .get("manifest")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_manager = adm_obj
            .get("manager")
            .and_then(Value::as_str)
            .is_some_and(km_core::is_supported_marker_manager_name);
        if has_manifest && has_manager {
            return Some(Value::Object(adm_obj.clone()));
        }
    }
    None
}

fn normalize_watchlist_collection_fields(obj: &mut Map<String, Value>) {
    if let Some(v) = obj.remove("Name") {
        obj.insert("name".to_string(), v);
    }
    if let Some(v) = obj.remove("Description") {
        obj.insert("description".to_string(), v);
    }
    obj.entry("description".to_string())
        .or_insert_with(|| Value::String(String::new()));
    if let Some(v) = obj.remove("PolicyType") {
        obj.insert("policy_type".to_string(), v);
    }
    obj.entry("policy_type".to_string())
        .or_insert_with(|| Value::String("allowlist".to_string()));
    if let Some(raw_entries) = obj.remove("Entries") {
        let parsed = match raw_entries {
            Value::String(s) => {
                let t = s.trim();
                if t.is_empty() {
                    Value::Array(Vec::new())
                } else if let Ok(Value::Array(arr)) = serde_json::from_str::<Value>(t) {
                    Value::Array(arr)
                } else {
                    Value::Array(
                        t.split(',')
                            .map(|item| item.trim())
                            .filter(|item| !item.is_empty())
                            .map(|item| Value::String(item.to_string()))
                            .collect(),
                    )
                }
            }
            other => other,
        };
        obj.insert("entries".to_string(), parsed);
    }
    obj.entry("entries".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !obj.contains_key("uid_ref") {
        if let Some(id_val) = obj.get("id").cloned() {
            obj.insert("uid_ref".to_string(), id_val);
        }
    }
}

async fn discover_epm_policy(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
) -> Result<Value, KmError> {
    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let snap = sync_pedm_snapshot(&ps).await?;
    let rows: Vec<Value> = snap
        .policies
        .iter()
        .map(|p| {
            let uid_ref = p
                .admin_data
                .get("uid_ref")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&p.data.policy_name);
            let mut row = json!({
                "policy_id": p.policy_uid,
                "uid_ref": uid_ref,
                "name": p.data.policy_name,
                "policy_name": p.data.policy_name,
                "policy_type": pedm::normalize_policy_type(&p.data.policy_type),
                "status": p.data.status,
                "enable": if !p.disabled { "on" } else { "off" },
                "enabled": !p.disabled,
                "controls": p.data.actions.on_success.controls,
            });
            let map = row.as_object_mut().unwrap();
            if !p.data.application_check.is_empty() {
                map.insert(
                    "application_patterns".to_string(),
                    json!(p.data.application_check),
                );
            }
            if !p.data.user_check.is_empty() {
                map.insert("target_users".to_string(), json!(p.data.user_check));
            }
            if let Some(mp) = p
                .admin_data
                .get("manifest_policy")
                .and_then(Value::as_object)
            {
                for opt_k in ["target_groups", "collections"] {
                    if let Some(val) = mp.get(opt_k) {
                        map.entry(opt_k.to_string()).or_insert_with(|| val.clone());
                    }
                }
            }
            // Expose server-persisted ownership marker on live policy rows so `km-core`
            // `row_owned_by_manifest` recognizes ownership for `--allow-delete`.
            if let Some(m) = extract_pedm_policy_marker(p) {
                map.insert("marker".to_string(), m);
            }
            row
        })
        .collect();
    Ok(json!({ "policies": rows }))
}

async fn discover_keeper_epm(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
) -> Result<Value, KmError> {
    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let snap = sync_pedm_snapshot(&ps).await?;

    let deployment_markers = extract_epm_deployment_markers(&snap.collections);

    let mut watchlists = Vec::new();
    let mut approvers = Vec::new();
    let mut audit_config = Value::Null;
    for (uid, ctype, payload) in &snap.collections {
        let Some(src_obj) = payload.as_object() else {
            continue;
        };
        let has_km_kind = src_obj
            .get("km_kind")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        let has_marker = src_obj.contains_key("marker")
            || src_obj.contains_key("keeper_manifest_marker")
            || extract_pedm_admin_marker(payload).is_some();
        // Ignore agent-discovered OS/App/User/Group/Machine collections that carry
        // neither `km_kind` nor a manifest ownership marker.
        if !has_km_kind && !has_marker {
            continue;
        }

        let kind = src_obj
            .get("km_kind")
            .and_then(Value::as_str)
            .unwrap_or(match *ctype {
                KM_EPM_APPROVER_COLLECTION_TYPE => "epm_approver",
                KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
                | KM_EPM_LEGACY_AUDIT_CONFIG_COLLECTION_TYPE => "epm_audit_config",
                KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE
                | KM_EPM_LEGACY_DEPLOYMENT_MARKER_COLLECTION_TYPE => KM_EPM_DEPLOYMENT_MARKER_KIND,
                _ => "epm_watchlist",
            });
        if is_epm_deployment_marker_type(*ctype) || kind == KM_EPM_DEPLOYMENT_MARKER_KIND {
            continue;
        }
        let mut obj = src_obj.clone();
        obj.insert("id".to_string(), Value::String(uid.clone()));
        if !obj.contains_key("marker") {
            if let Some(m) = obj
                .remove("keeper_manifest_marker")
                .or_else(|| obj.remove("manifest"))
            {
                obj.insert("marker".to_string(), m);
            }
        } else {
            obj.remove("keeper_manifest_marker");
            obj.remove("manifest");
        }
        if kind == "epm_watchlist" {
            normalize_watchlist_collection_fields(&mut obj);
        }
        match kind {
            "epm_approver" => approvers.push(Value::Object(obj)),
            "epm_audit_config" => audit_config = Value::Object(obj),
            _ => watchlists.push(Value::Object(obj)),
        }
    }

    let policies: Vec<Value> = snap
        .policies
        .iter()
        .map(|p| {
            let mut obj = p
                .admin_data
                .get("manifest_policy")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            obj.insert("policy_id".to_string(), Value::String(p.policy_uid.clone()));
            obj.entry("uid_ref".to_string()).or_insert_with(|| {
                Value::String(
                    p.admin_data
                        .get("uid_ref")
                        .and_then(Value::as_str)
                        .unwrap_or(&p.data.policy_name)
                        .to_string(),
                )
            });
            obj.insert("name".to_string(), Value::String(p.data.policy_name.clone()));
            let has_rule_keys = ["policy_type", "status", "control", "controls", "enable", "enabled"]
                .iter()
                .any(|k| obj.contains_key(*k));
            if has_rule_keys {
                obj.insert(
                    "policy_type".to_string(),
                    Value::String(pedm::normalize_policy_type(&p.data.policy_type)),
                );
                if !p.data.status.trim().is_empty() {
                    obj.insert("status".to_string(), Value::String(p.data.status.clone()));
                }
                if !p.data.actions.on_success.controls.is_empty() {
                    obj.insert(
                        "controls".to_string(),
                        json!(p.data.actions.on_success.controls),
                    );
                }
                if !p.data.application_check.is_empty() {
                    obj.insert(
                        "application_patterns".to_string(),
                        json!(p.data.application_check),
                    );
                }
                if !p.data.user_check.is_empty() {
                    obj.insert("target_users".to_string(), json!(p.data.user_check));
                }
                obj.insert("enabled".to_string(), Value::Bool(!p.disabled));
            } else {
                let elev_type = if p
                    .data
                    .actions
                    .on_success
                    .controls
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("APPROVAL"))
                {
                    "approval"
                } else if p
                    .data
                    .actions
                    .on_success
                    .controls
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case("DENY"))
                {
                    "denied"
                } else {
                    "auto"
                };
                obj.insert(
                    "elevation_type".to_string(),
                    Value::String(elev_type.to_string()),
                );
                let apps: Vec<String> = if p.data.application_check == ["*"] {
                    Vec::new()
                } else {
                    p.data.application_check.clone()
                };
                let users: Vec<String> = if p.data.user_check == ["*"] {
                    Vec::new()
                } else {
                    p.data.user_check.clone()
                };
                obj.insert("application_patterns".to_string(), json!(apps));
                obj.insert("target_users".to_string(), json!(users));
                obj.entry("target_groups".to_string())
                    .or_insert_with(|| json!([]));
            }
            if let Some(m) = extract_pedm_policy_marker(p) {
                obj.insert("marker".to_string(), m);
            }
            Value::Object(obj)
        })
        .collect();

    let deployments: Vec<Value> = snap
        .deployments
        .iter()
        .map(|d| {
            let marker_info = deployment_markers
                .get(&d.deployment_uid)
                .map(|(_, _, marker, uref)| (marker, uref.as_deref()));
            pedm_deployment_to_json(d, marker_info)
        })
        .collect();
    let agents: Vec<Value> = snap.agents.iter().map(pedm_agent_to_json).collect();
    let approvals: Vec<Value> = snap.approvals.iter().map(pedm_approval_to_json).collect();
    let collection_links: Vec<Value> = snap
        .collection_links
        .iter()
        .map(pedm_collection_link_to_json)
        .collect();

    Ok(json!({
        "watchlists": watchlists,
        "policies": policies,
        "approvers": approvers,
        "audit_config": audit_config,
        "deployments": deployments,
        "agents": agents,
        "approvals": approvals,
        "collection_links": collection_links,
    }))
}

fn build_pedm_policy_data(policy_id: &str, after: &Map<String, Value>) -> PolicyData {
    let name = after
        .get("name")
        .or_else(|| after.get("policy_name"))
        .and_then(Value::as_str)
        .unwrap_or(policy_id);
    let raw_ptype = after
        .get("policy_type")
        .and_then(Value::as_str)
        .unwrap_or("PrivilegeElevation");
    let ptype = pedm::normalize_policy_type(raw_ptype);
    let status = after
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("enforce");

    // Read both schema-canonical singular `control` and plural `controls`, normalizing
    // to uppercase PEDM tokens (`justify` -> `JUSTIFY`, etc.) so `control: [justify]`
    // never silently downgrades to `["ALLOW"]`.
    let mut controls: Vec<String> = after
        .get("control")
        .or_else(|| after.get("controls"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(normalize_epm_control_wire)
                .collect()
        })
        .unwrap_or_default();
    if controls.is_empty() {
        if let Some(action) = after.get("action").and_then(Value::as_str) {
            controls.push(normalize_epm_control_wire(action));
        } else if let Some(effect) = after.get("default_effect").and_then(Value::as_str) {
            controls.push(normalize_epm_control_wire(effect));
        } else if let Some(elev) = after.get("elevation_type").and_then(Value::as_str) {
            let mapped = match elev.trim().to_ascii_lowercase().as_str() {
                "approval" => "APPROVAL",
                "denied" | "deny" => "DENY",
                _ => "ALLOW",
            };
            controls.push(mapped.to_string());
        } else {
            controls.push("AUDIT".to_string());
        }
    }

    let mut pdata = PolicyData::new_default(policy_id, name, ptype, status, controls);

    let app_patterns = extract_string_list(after, &["application_patterns", "applications"]);
    if !app_patterns.is_empty() {
        pdata.application_check = app_patterns;
    }
    let target_users = extract_string_list(after, &["target_users", "users"]);
    if !target_users.is_empty() {
        pdata.user_check = target_users;
    } else {
        let target_groups = extract_string_list(after, &["target_groups"]);
        if !target_groups.is_empty() {
            pdata.user_check = target_groups;
        }
    }
    pdata
}

async fn upsert_epm_deployment_marker(
    ps: &ProtoSession,
    agent_key: &[u8; 32],
    manifest_name: &str,
    deployment_uid: &str,
    uid_ref: &str,
    dep_name: &str,
    existing_marker: Option<&(String, i32)>,
) -> Result<(String, i32), KmError> {
    let mut remove_collection = Vec::new();
    let (col_uid, ctype, is_create) = match existing_marker {
        Some((existing_uid, existing_ctype))
            if *existing_ctype == KM_EPM_LEGACY_DEPLOYMENT_MARKER_COLLECTION_TYPE =>
        {
            let old_uid = decode_base64url(existing_uid)
                .map_err(|e| proto_err("decode deployment marker collection_uid", e))?;
            let new_uid = pedm::compute_collection_uid_bytes(
                &agent_key[..],
                KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE,
                deployment_uid,
            )
            .map_err(|e| proto_err("compute deployment marker collection_uid", e))?
            .to_vec();
            if new_uid != old_uid {
                remove_collection.push(old_uid);
            }
            (new_uid, KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE, true)
        }
        Some((existing_uid, existing_ctype)) => (
            decode_base64url(existing_uid)
                .map_err(|e| proto_err("decode deployment marker collection_uid", e))?,
            *existing_ctype,
            false,
        ),
        None => (
            pedm::compute_collection_uid_bytes(
                &agent_key[..],
                KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE,
                deployment_uid,
            )
            .map_err(|e| proto_err("compute deployment marker collection_uid", e))?
            .to_vec(),
            KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE,
            true,
        ),
    };
    let payload =
        build_epm_deployment_marker_payload(manifest_name, deployment_uid, uid_ref, dep_name);
    let plain = serde_json::to_vec(&payload)
        .map_err(|e| KmError::capability(format!("encode EPM deployment marker: {e}"), None))?;
    let encrypted_data =
        encode_pedm_collection_payload(ctype, &plain, agent_key, "encrypt EPM deployment marker")?;
    let col_val = CollectionValue {
        collection_uid: col_uid.clone(),
        collection_type: ctype,
        encrypted_data,
    };
    let req = if is_create {
        CollectionRequest {
            add_collection: vec![col_val],
            update_collection: Vec::new(),
            remove_collection,
        }
    } else {
        CollectionRequest {
            add_collection: Vec::new(),
            update_collection: vec![col_val],
            remove_collection: Vec::new(),
        }
    };
    let resp: PedmStatusResponse = ps
        .router_proto(pedm::ENDPOINT_PEDM_MODIFY_COLLECTION, &req)
        .await?;
    check_pedm_status("pedm/modify_collection(deployment_marker)", &resp)?;
    Ok((encode_base64url(&col_uid), ctype))
}

fn resolve_epm_owner_manifest<'a>(doc: &'a Value, fallback: &'a str) -> &'a str {
    doc.get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

async fn apply_epm_family(
    keeper: &Keeper,
    external_tree_key: Option<&[u8; 32]>,
    _family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let owner_manifest = resolve_epm_owner_manifest(doc, &plan.manifest_name);
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let ps = ProtoSession::from_keeper_with_tree_key(keeper, external_tree_key)?;
    let snap = sync_pedm_snapshot(&ps).await?;
    let policy_by_uid: HashMap<String, &DecodedPolicyNode> = snap
        .policies
        .iter()
        .map(|p| (p.policy_uid.clone(), p))
        .collect();
    let collection_by_uid: HashMap<String, (i32, &Value)> = snap
        .collections
        .iter()
        .map(|(uid, ctype, payload)| (uid.clone(), (*ctype, payload)))
        .collect();
    let mut deployment_marker_by_dep_uid: HashMap<String, (String, i32)> =
        extract_epm_deployment_markers(&snap.collections)
            .into_iter()
            .map(|(dep_uid, (col_uid, ctype, _, _))| (dep_uid, (col_uid, ctype)))
            .collect();
    let mut deployment_by_uid: HashMap<String, DecodedDeploymentNode> = snap
        .deployments
        .iter()
        .map(|d| (d.deployment_uid.clone(), d.clone()))
        .collect();
    let mut deployment_uid_by_name: HashMap<String, String> = snap
        .deployments
        .iter()
        .filter(|d| !d.name.is_empty())
        .map(|d| (d.name.clone(), d.deployment_uid.clone()))
        .collect();
    let mut watchlist_uid_by_ref: HashMap<String, Vec<u8>> = HashMap::new();
    for (uid_str, ctype, payload) in &snap.collections {
        if is_epm_deployment_marker_type(*ctype)
            || payload.get("km_kind").and_then(Value::as_str)
                == Some(KM_EPM_DEPLOYMENT_MARKER_KIND)
        {
            continue;
        }
        if let (Some(uref), Ok(raw)) = (
            payload.get("uid_ref").and_then(Value::as_str),
            decode_base64url(uid_str),
        ) {
            watchlist_uid_by_ref.insert(uref.to_string(), raw);
        }
    }

    let mut outcomes = Vec::new();
    for change in &changes {
        let rtype = change.resource_type.as_str();
        match change.kind {
            ChangeKind::Create | ChangeKind::Update
                if matches!(rtype, "epm_watchlist" | "epm_approver" | "epm_audit_config") =>
            {
                let default_ctype = resolve_epm_collection_type(rtype, ChangeKind::Create, None);
                let seed = change.uid_ref.as_deref().unwrap_or(&change.title);
                let col_uid = match change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|s| decode_base64url(s).ok())
                {
                    Some(b) => b,
                    None => {
                        let matched_existing = if change.kind == ChangeKind::Update {
                            snap.collections.iter().find_map(|(uid_str, _, payload)| {
                                let obj = payload.as_object()?;
                                if obj.get("km_kind").and_then(Value::as_str) == Some(rtype)
                                    && obj.get("uid_ref").and_then(Value::as_str) == Some(seed)
                                {
                                    decode_base64url(uid_str).ok()
                                } else {
                                    None
                                }
                            })
                        } else {
                            None
                        };
                        match matched_existing {
                            Some(b) => b,
                            None => pedm::compute_collection_uid_bytes(
                                &snap.agent_key[..],
                                default_ctype,
                                seed,
                            )
                            .map_err(|e| proto_err("compute_collection_uid_bytes", e))?
                            .to_vec(),
                        }
                    }
                };
                let kuid_preview = encode_base64url(&col_uid);
                let existing_col = collection_by_uid.get(&kuid_preview).copied();
                let existing_ctype = existing_col.map(|(ct, _)| ct);
                let migrating_legacy_audit = change.kind == ChangeKind::Update
                    && rtype == "epm_audit_config"
                    && existing_ctype == Some(KM_EPM_LEGACY_AUDIT_CONFIG_COLLECTION_TYPE);
                let ctype = resolve_epm_collection_type(rtype, change.kind, existing_ctype);
                let (target_col_uid, remove_collection) = if migrating_legacy_audit {
                    let new_uid = pedm::compute_collection_uid_bytes(
                        &snap.agent_key[..],
                        KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE,
                        seed,
                    )
                    .map_err(|e| proto_err("compute_collection_uid_bytes", e))?
                    .to_vec();
                    let removed = if new_uid != col_uid {
                        vec![col_uid.clone()]
                    } else {
                        Vec::new()
                    };
                    (new_uid, removed)
                } else {
                    (col_uid.clone(), Vec::new())
                };
                let mut body = if change.kind == ChangeKind::Update {
                    // Defensive merge: preserve existing fields if a caller passed a partial delta,
                    // then overlay full desired `change.after` (omitting null removals).
                    let mut merged = existing_col
                        .and_then(|(_, v)| v.as_object())
                        .cloned()
                        .unwrap_or_default();
                    for (k, v) in &change.after {
                        if v.is_null() {
                            merged.remove(k);
                        } else {
                            merged.insert(k.clone(), v.clone());
                        }
                    }
                    merged
                } else {
                    change.after.clone()
                };
                body.remove("id");
                body.remove("manifest");
                body.insert("km_kind".to_string(), Value::String(rtype.to_string()));
                body.insert("uid_ref".to_string(), Value::String(seed.to_string()));
                body.insert(
                    "marker".to_string(),
                    canonical_epm_ownership_marker(owner_manifest, seed),
                );
                if rtype == "epm_watchlist" {
                    let wl_name = body
                        .remove("name")
                        .or_else(|| body.get("Name").cloned())
                        .unwrap_or_else(|| Value::String(seed.to_string()));
                    let wl_desc = body
                        .remove("description")
                        .or_else(|| body.get("Description").cloned())
                        .unwrap_or_else(|| Value::String(String::new()));
                    let wl_pt = body
                        .remove("policy_type")
                        .or_else(|| body.get("PolicyType").cloned())
                        .unwrap_or_else(|| Value::String("allowlist".to_string()));
                    let wl_entries = body
                        .remove("entries")
                        .or_else(|| body.get("Entries").cloned())
                        .unwrap_or_else(|| Value::Array(Vec::new()));
                    body.insert("Name".to_string(), wl_name);
                    if wl_desc.as_str().is_some_and(|s| !s.is_empty()) {
                        body.insert("Description".to_string(), wl_desc);
                    } else {
                        body.remove("Description");
                    }
                    body.insert("PolicyType".to_string(), wl_pt);
                    body.insert("Entries".to_string(), wl_entries);
                }
                let plain = serde_json::to_vec(&Value::Object(body))
                    .map_err(|e| KmError::capability(format!("encode EPM collection: {e}"), None))?;
                let encrypted_data = encode_pedm_collection_payload(
                    ctype,
                    &plain,
                    &snap.agent_key,
                    "encrypt EPM collection",
                )?;
                let col_val = CollectionValue {
                    collection_uid: target_col_uid.clone(),
                    collection_type: ctype,
                    encrypted_data,
                };
                let req = if change.kind == ChangeKind::Create || migrating_legacy_audit {
                    CollectionRequest {
                        add_collection: vec![col_val],
                        update_collection: Vec::new(),
                        remove_collection,
                    }
                } else {
                    CollectionRequest {
                        add_collection: Vec::new(),
                        update_collection: vec![col_val],
                        remove_collection: Vec::new(),
                    }
                };
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_COLLECTION, &req)
                    .await?;
                check_pedm_status("pedm/modify_collection", &resp)?;
                let kuid = encode_base64url(&target_col_uid);
                watchlist_uid_by_ref.insert(seed.to_string(), target_col_uid);
                outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
            }
            ChangeKind::Delete
                if matches!(rtype, "epm_watchlist" | "epm_approver" | "epm_audit_config") =>
            {
                let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("EPM collection delete missing keeper_uid", None)
                })?;
                let col_uid = decode_base64url(kuid)
                    .map_err(|e| proto_err("decode EPM collection_uid", e))?;
                let req = CollectionRequest {
                    add_collection: Vec::new(),
                    update_collection: Vec::new(),
                    remove_collection: vec![col_uid],
                };
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_COLLECTION, &req)
                    .await?;
                check_pedm_status("pedm/modify_collection(remove)", &resp)?;
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
            ChangeKind::Create if matches!(rtype, "epm_deployment" | "deployment") => {
                let uid_bytes = generate_keeper_uid_bytes().to_vec();
                let kuid = encode_base64url(&uid_bytes);
                let dep_key = Zeroizing::new(generate_keeper_aes_key());
                let dep_name = change
                    .after
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&change.title);
                let spiffe_bytes = change
                    .after
                    .get("spiffe_certificate")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(decode_base64url)
                    .transpose()
                    .map_err(|e| proto_err("decode spiffe_certificate", e))?;
                let add_req = pedm::build_deployment_create_request(
                    &uid_bytes,
                    dep_name,
                    &dep_key,
                    &snap.tree_key,
                    &snap.agent_key,
                    &snap.enterprise_ec_pub,
                    spiffe_bytes.as_deref(),
                )
                .map_err(|e| proto_err("build_deployment_create_request", e))?;
                let req =
                    pedm::build_modify_deployment_request(vec![add_req], Vec::new(), Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_DEPLOYMENT, &req)
                    .await?;
                check_pedm_status("pedm/modify_deployment(add)", &resp)?;

                let want_disabled = change
                    .after
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .or_else(|| change.after.get("enabled").and_then(Value::as_bool).map(|b| !b))
                    .unwrap_or(false);
                if want_disabled {
                    let upd = pedm::build_deployment_update_request(
                        &uid_bytes,
                        None,
                        &[],
                        &dep_key,
                        Some(true),
                        None,
                    )
                    .map_err(|e| proto_err("build_deployment_update_request", e))?;
                    let upd_req =
                        pedm::build_modify_deployment_request(Vec::new(), vec![upd], Vec::new());
                    let upd_resp: PedmStatusResponse = ps
                        .router_proto(pedm::ENDPOINT_PEDM_MODIFY_DEPLOYMENT, &upd_req)
                        .await?;
                    check_pedm_status("pedm/modify_deployment(disable)", &upd_resp)?;
                }

                let uid_ref_val = change.uid_ref.as_deref().unwrap_or(dep_name);
                let marker_ref = upsert_epm_deployment_marker(
                    &ps,
                    &snap.agent_key,
                    owner_manifest,
                    &kuid,
                    uid_ref_val,
                    dep_name,
                    deployment_marker_by_dep_uid.get(&kuid),
                )
                .await?;
                deployment_marker_by_dep_uid.insert(kuid.clone(), marker_ref);

                deployment_uid_by_name.insert(dep_name.to_string(), kuid.clone());
                if let Some(uref) = change.uid_ref.as_deref() {
                    deployment_uid_by_name.insert(uref.to_string(), kuid.clone());
                }
                deployment_by_uid.insert(
                    kuid.clone(),
                    DecodedDeploymentNode {
                        deployment_uid: kuid.clone(),
                        name: dep_name.to_string(),
                        disabled: want_disabled,
                        deployment_key: *dep_key,
                        ec_private_key: Vec::new(),
                        ec_public_key: Vec::new(),
                        created: 0,
                        modified: 0,
                    },
                );
                outcomes.push(make_outcome(change, kuid, "create", false, None));
            }
            ChangeKind::Update if matches!(rtype, "epm_deployment" | "deployment") => {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        change
                            .after
                            .get("deployment_uid")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        change
                            .uid_ref
                            .as_deref()
                            .and_then(|r| deployment_uid_by_name.get(r).map(String::as_str))
                    })
                    .ok_or_else(|| {
                        KmError::capability("EPM deployment update missing deployment_uid", None)
                    })?
                    .to_string();
                let uid_bytes =
                    decode_base64url(&kuid).map_err(|e| proto_err("decode deployment_uid", e))?;
                let existing = deployment_by_uid.get(&kuid).ok_or_else(|| {
                    KmError::capability(
                        format!("live PEDM deployment '{kuid}' not found for key re-use"),
                        None,
                    )
                })?;
                let new_name = change
                    .after
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && *s != existing.name);
                let disabled = change
                    .after
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .or_else(|| change.after.get("enabled").and_then(Value::as_bool).map(|b| !b));
                let spiffe_bytes = change
                    .after
                    .get("spiffe_certificate")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(decode_base64url)
                    .transpose()
                    .map_err(|e| proto_err("decode spiffe_certificate", e))?;
                let upd = pedm::build_deployment_update_request(
                    &uid_bytes,
                    new_name,
                    &existing.ec_private_key,
                    &existing.deployment_key,
                    disabled,
                    spiffe_bytes.as_deref(),
                )
                .map_err(|e| proto_err("build_deployment_update_request", e))?;
                let req = pedm::build_modify_deployment_request(Vec::new(), vec![upd], Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_DEPLOYMENT, &req)
                    .await?;
                check_pedm_status("pedm/modify_deployment(update)", &resp)?;
                let effective_name = new_name.unwrap_or(&existing.name);
                let uid_ref_val = change.uid_ref.as_deref().unwrap_or(effective_name);
                let marker_ref = upsert_epm_deployment_marker(
                    &ps,
                    &snap.agent_key,
                    owner_manifest,
                    &kuid,
                    uid_ref_val,
                    effective_name,
                    deployment_marker_by_dep_uid.get(&kuid),
                )
                .await?;
                deployment_marker_by_dep_uid.insert(kuid.clone(), marker_ref);
                outcomes.push(make_outcome(change, kuid, "update", false, None));
            }
            ChangeKind::Delete if matches!(rtype, "epm_deployment" | "deployment") => {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| change.before.get("deployment_uid").and_then(Value::as_str))
                    .ok_or_else(|| {
                        KmError::capability("EPM deployment delete missing keeper_uid", None)
                    })?;
                let uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode deployment_uid", e))?;
                let req =
                    pedm::build_modify_deployment_request(Vec::new(), Vec::new(), vec![uid_bytes]);
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_DEPLOYMENT, &req)
                    .await?;
                check_pedm_status("pedm/modify_deployment(remove)", &resp)?;
                if let Some((marker_col_uid, _)) = deployment_marker_by_dep_uid.remove(kuid) {
                    let marker_col_bytes = decode_base64url(&marker_col_uid)
                        .map_err(|e| proto_err("decode deployment marker collection_uid", e))?;
                    let rem_req = CollectionRequest {
                        add_collection: Vec::new(),
                        update_collection: Vec::new(),
                        remove_collection: vec![marker_col_bytes],
                    };
                    let rem_resp: PedmStatusResponse = ps
                        .router_proto(pedm::ENDPOINT_PEDM_MODIFY_COLLECTION, &rem_req)
                        .await?;
                    check_pedm_status("pedm/modify_collection(remove_deployment_marker)", &rem_resp)?;
                }
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
            ChangeKind::Create | ChangeKind::Update
                if matches!(rtype, "epm_agent" | "agent") =>
            {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        change
                            .after
                            .get("agent_uid")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        let m_id = change
                            .after
                            .get("machine_id")
                            .and_then(Value::as_str)
                            .or(change.uid_ref.as_deref())?;
                        snap.agents
                            .iter()
                            .find(|a| a.machine_id == m_id || a.agent_uid == m_id)
                            .map(|a| a.agent_uid.as_str())
                    })
                    .ok_or_else(|| KmError::capability("EPM agent update missing agent_uid", None))?;
                let agent_uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode agent_uid", e))?;
                let dep_uid_bytes = match change
                    .after
                    .get("deployment_uid")
                    .or_else(|| change.after.get("deployment_uid_ref"))
                    .and_then(Value::as_str)
                    .map(strip_cross_manifest_ref)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw_dep) => {
                        let resolved = deployment_uid_by_name
                            .get(raw_dep)
                            .map(String::as_str)
                            .unwrap_or(raw_dep);
                        Some(
                            decode_base64url(resolved)
                                .map_err(|e| proto_err("decode agent deployment_uid", e))?,
                        )
                    }
                    None => None,
                };
                let disabled = change
                    .after
                    .get("disabled")
                    .and_then(Value::as_bool)
                    .or_else(|| change.after.get("enabled").and_then(Value::as_bool).map(|b| !b));
                let upd = pedm::build_agent_update(
                    &agent_uid_bytes,
                    dep_uid_bytes.as_deref(),
                    disabled,
                );
                let req = pedm::build_modify_agent_request(vec![upd], Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_AGENT, &req)
                    .await?;
                check_pedm_status("pedm/modify_agent(update)", &resp)?;
                outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
            }
            ChangeKind::Delete if matches!(rtype, "epm_agent" | "agent") => {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| change.before.get("agent_uid").and_then(Value::as_str))
                    .ok_or_else(|| KmError::capability("EPM agent delete missing keeper_uid", None))?;
                let agent_uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode agent_uid", e))?;
                let req = pedm::build_modify_agent_request(Vec::new(), vec![agent_uid_bytes]);
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_AGENT, &req)
                    .await?;
                check_pedm_status("pedm/modify_agent(remove)", &resp)?;
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
            ChangeKind::Create | ChangeKind::Update
                if matches!(rtype, "epm_approval" | "approval") =>
            {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        change
                            .after
                            .get("approval_uid")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                    })
                    .or(change.uid_ref.as_deref())
                    .ok_or_else(|| {
                        KmError::capability("EPM approval action missing approval_uid", None)
                    })?;
                let uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode approval_uid", e))?;
                let raw_action = change
                    .after
                    .get("action")
                    .or_else(|| change.after.get("status"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        KmError::capability(
                            "EPM approval action requires explicit 'action' or 'status' (refusing default approve)",
                            None,
                        )
                    })?;
                let norm = normalize_pedm_approval_action(raw_action)?;
                let req = match norm {
                    "approve" => {
                        pedm::build_approval_action_request(vec![uid_bytes], Vec::new(), Vec::new())
                    }
                    "deny" => {
                        pedm::build_approval_action_request(Vec::new(), vec![uid_bytes], Vec::new())
                    }
                    _ => {
                        pedm::build_approval_action_request(Vec::new(), Vec::new(), vec![uid_bytes])
                    }
                };
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_APPROVAL_ACTION, &req)
                    .await?;
                check_pedm_status("pedm/approval_action", &resp)?;
                outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
            }
            ChangeKind::Delete if matches!(rtype, "epm_approval" | "approval") => {
                let kuid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| change.before.get("approval_uid").and_then(Value::as_str))
                    .or(change.uid_ref.as_deref())
                    .ok_or_else(|| {
                        KmError::capability("EPM approval delete missing approval_uid", None)
                    })?;
                let uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode approval_uid", e))?;
                let req =
                    pedm::build_approval_action_request(Vec::new(), Vec::new(), vec![uid_bytes]);
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_APPROVAL_ACTION, &req)
                    .await?;
                check_pedm_status("pedm/approval_action(remove)", &resp)?;
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
            ChangeKind::Create | ChangeKind::Update
                if matches!(rtype, "epm_collection_link" | "collection_link") =>
            {
                let (col_bytes, link_bytes, ltype, coord_id) = resolve_pedm_collection_link_coords(
                    &change.after,
                    change.keeper_uid.as_deref(),
                    &watchlist_uid_by_ref,
                    &deployment_uid_by_name,
                )?;
                let link_data_bytes = change
                    .after
                    .get("link_data")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(decode_base64url)
                    .transpose()
                    .map_err(|e| proto_err("decode collection link_data", e))?
                    .unwrap_or_default();
                let item =
                    pedm::build_collection_link_data(&col_bytes, &link_bytes, ltype, link_data_bytes);
                let req = pedm::build_set_collection_link_request(vec![item], Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_SET_COLLECTION_LINKS, &req)
                    .await?;
                check_pedm_status("pedm/set_collection_links(add)", &resp)?;
                outcomes.push(make_outcome(change, coord_id, change.kind.as_str(), false, None));
            }
            ChangeKind::Delete
                if matches!(rtype, "epm_collection_link" | "collection_link") =>
            {
                let src = if change.before.is_empty() {
                    &change.after
                } else {
                    &change.before
                };
                let (col_bytes, link_bytes, ltype, coord_id) = resolve_pedm_collection_link_coords(
                    src,
                    change.keeper_uid.as_deref(),
                    &watchlist_uid_by_ref,
                    &deployment_uid_by_name,
                )?;
                let item = pedm::build_collection_link(&col_bytes, &link_bytes, ltype);
                let req = pedm::build_set_collection_link_request(Vec::new(), vec![item]);
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_SET_COLLECTION_LINKS, &req)
                    .await?;
                check_pedm_status("pedm/set_collection_links(remove)", &resp)?;
                outcomes.push(make_outcome(change, coord_id, "delete", false, None));
            }
            ChangeKind::Create => {
                let uid_bytes = generate_keeper_uid_bytes().to_vec();
                let kuid = encode_base64url(&uid_bytes);
                let policy_key = Zeroizing::new(generate_keeper_aes_key());
                let disabled = parse_epm_disabled(&change.after);
                let pdata = build_pedm_policy_data(&kuid, &change.after);
                let uid_ref_val = change.uid_ref.as_deref().unwrap_or(&change.title);
                let admin_data = json!({
                    "uid_ref": uid_ref_val,
                    "marker": canonical_epm_ownership_marker(owner_manifest, uid_ref_val),
                    "manifest": owner_manifest,
                    "manifest_policy": change.after,
                });
                let add = pedm::build_policy_add(
                    &uid_bytes,
                    &pdata,
                    Some(&admin_data),
                    &policy_key,
                    &snap.agent_key,
                    disabled,
                )
                .map_err(|e| proto_err("build_policy_add", e))?;
                let req = pedm::build_modify_policies_request(vec![add], Vec::new(), Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_POLICY, &req)
                    .await?;
                check_pedm_status("pedm/modify_policy(add)", &resp)?;

                let linked_cols =
                    build_epm_policy_linked_collections(&change.after, &watchlist_uid_by_ref);
                let link_req = pedm::build_set_policy_collections_request(
                    std::slice::from_ref(&uid_bytes),
                    &linked_cols,
                );
                let link_resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_SET_POLICY_COLLECTIONS, &link_req)
                    .await?;
                check_pedm_status("pedm/set_policy_collections", &link_resp)?;
                outcomes.push(make_outcome(change, kuid, "create", false, None));
            }
            ChangeKind::Update => {
                let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("EPM policy update missing keeper_uid", None)
                })?;
                let uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode policy_uid", e))?;
                let existing = policy_by_uid.get(kuid).ok_or_else(|| {
                    KmError::capability(
                        format!("live PEDM policy '{kuid}' not found for key re-use"),
                        None,
                    )
                })?;
                let disabled = parse_epm_disabled(&change.after);
                let pdata = build_pedm_policy_data(kuid, &change.after);
                let uid_ref_val = change.uid_ref.as_deref().unwrap_or(&change.title);
                let admin_data = json!({
                    "uid_ref": uid_ref_val,
                    "marker": canonical_epm_ownership_marker(owner_manifest, uid_ref_val),
                    "manifest": owner_manifest,
                    "manifest_policy": change.after,
                });
                let upd = pedm::build_policy_update(
                    &uid_bytes,
                    Some(&pdata),
                    Some(&admin_data),
                    &existing.policy_key,
                    Some(disabled),
                )
                .map_err(|e| proto_err("build_policy_update", e))?;
                let req = pedm::build_modify_policies_request(Vec::new(), vec![upd], Vec::new());
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_POLICY, &req)
                    .await?;
                check_pedm_status("pedm/modify_policy(update)", &resp)?;

                let linked_cols =
                    build_epm_policy_linked_collections(&change.after, &watchlist_uid_by_ref);
                let link_req = pedm::build_set_policy_collections_request(
                    std::slice::from_ref(&uid_bytes),
                    &linked_cols,
                );
                let link_resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_SET_POLICY_COLLECTIONS, &link_req)
                    .await?;
                check_pedm_status("pedm/set_policy_collections", &link_resp)?;
                outcomes.push(make_outcome(change, kuid, "update", false, None));
            }
            ChangeKind::Delete => {
                let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("EPM policy delete missing keeper_uid", None)
                })?;
                let uid_bytes =
                    decode_base64url(kuid).map_err(|e| proto_err("decode policy_uid", e))?;
                let req =
                    pedm::build_modify_policies_request(Vec::new(), Vec::new(), vec![uid_bytes]);
                let resp: PedmStatusResponse = ps
                    .router_proto(pedm::ENDPOINT_PEDM_MODIFY_POLICY, &req)
                    .await?;
                check_pedm_status("pedm/modify_policy(remove)", &resp)?;
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                None,
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                None,
            )),
        }
    }
    Ok(outcomes)
}

fn resolve_pedm_collection_link_coords(
    src: &Map<String, Value>,
    keeper_uid: Option<&str>,
    watchlist_uid_by_ref: &HashMap<String, Vec<u8>>,
    deployment_uid_by_name: &HashMap<String, String>,
) -> Result<(Vec<u8>, Vec<u8>, i32, String), KmError> {
    let mut col_raw = src
        .get("collection_uid")
        .or_else(|| src.get("collection_uid_ref"))
        .and_then(Value::as_str)
        .map(strip_cross_manifest_ref)
        .unwrap_or("")
        .to_string();
    let mut link_raw = src
        .get("link_uid")
        .or_else(|| src.get("link_uid_ref"))
        .or_else(|| src.get("target_uid"))
        .and_then(Value::as_str)
        .map(strip_cross_manifest_ref)
        .unwrap_or("")
        .to_string();
    let mut type_raw = src
        .get("link_type")
        .and_then(|v| {
            v.as_str()
                .map(ToOwned::to_owned)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
        })
        .unwrap_or_default();

    if col_raw.is_empty() || link_raw.is_empty() {
        if let Some(kuid) = keeper_uid {
            let parts: Vec<&str> = kuid.splitn(3, ':').collect();
            if parts.len() == 3 {
                if col_raw.is_empty() {
                    col_raw = parts[0].to_string();
                }
                if type_raw.is_empty() {
                    type_raw = parts[1].to_string();
                }
                if link_raw.is_empty() {
                    link_raw = parts[2].to_string();
                }
            }
        }
    }

    if col_raw.is_empty() || link_raw.is_empty() {
        return Err(KmError::capability(
            "EPM collection_link requires collection_uid and link_uid",
            None,
        ));
    }

    let col_bytes = match watchlist_uid_by_ref.get(&col_raw) {
        Some(b) => b.clone(),
        None => decode_base64url(&col_raw).map_err(|e| proto_err("decode collection_uid", e))?,
    };
    let link_bytes = if let Some(b) = watchlist_uid_by_ref.get(&link_raw) {
        b.clone()
    } else if let Some(dep_b64) = deployment_uid_by_name.get(&link_raw) {
        decode_base64url(dep_b64).map_err(|e| proto_err("decode link deployment_uid", e))?
    } else {
        decode_base64url(&link_raw).map_err(|e| proto_err("decode link_uid", e))?
    };
    let ltype = if type_raw.is_empty() {
        pedm::CollectionLinkType::CltAgent as i32
    } else {
        pedm::parse_collection_link_type(&type_raw)
    };
    let coord_id = format!(
        "{}:{}:{}",
        encode_base64url(&col_bytes),
        pedm::collection_link_type_name(ltype),
        encode_base64url(&link_bytes)
    );
    Ok((col_bytes, link_bytes, ltype, coord_id))
}

fn build_epm_policy_linked_collections(
    after: &Map<String, Value>,
    watchlist_uid_by_ref: &HashMap<String, Vec<u8>>,
) -> Vec<Vec<u8>> {
    let push_unique = |target: &mut Vec<Vec<u8>>, uid_bytes: Vec<u8>| {
        if !uid_bytes.is_empty() && !target.iter().any(|existing| existing == &uid_bytes) {
            target.push(uid_bytes);
        }
    };

    // When `collections` (epm-policy.v1 explicit collection scope) is provided and non-empty,
    // honor those explicit collections without silently forcing `*` unless `*` is listed.
    let mut explicit_scope: Vec<Vec<u8>> = Vec::new();
    for item in after
        .get("collections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if raw == "*" || raw == "AAAAAAAAAAAAAAAAAAAAAA" {
            push_unique(&mut explicit_scope, pedm::PEDM_ALL_AGENTS_UID.to_vec());
        } else if let Some(mapped) = watchlist_uid_by_ref.get(raw) {
            push_unique(&mut explicit_scope, mapped.clone());
        } else if let Ok(decoded) = decode_base64url(raw) {
            push_unique(&mut explicit_scope, decoded);
        }
    }

    let mut linked_cols = if explicit_scope.is_empty() {
        vec![pedm::PEDM_ALL_AGENTS_UID.to_vec()]
    } else {
        explicit_scope
    };

    if let Some(wref) = after
        .get("watchlist_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(w_uid) = watchlist_uid_by_ref.get(wref) {
            push_unique(&mut linked_cols, w_uid.clone());
        } else if let Ok(decoded) = decode_base64url(wref) {
            push_unique(&mut linked_cols, decoded);
        }
    }

    for item in after
        .get("collection_uids")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if raw == "*" || raw == "AAAAAAAAAAAAAAAAAAAAAA" {
            push_unique(&mut linked_cols, pedm::PEDM_ALL_AGENTS_UID.to_vec());
        } else if let Some(mapped) = watchlist_uid_by_ref.get(raw) {
            push_unique(&mut linked_cols, mapped.clone());
        } else if let Ok(decoded) = decode_base64url(raw) {
            push_unique(&mut linked_cols, decoded);
        }
    }

    linked_cols
}

// ============================================================================
// 3. `keeper-integrations-identity.v1` Live SSO Cloud + Enterprise Workflow
// ============================================================================

async fn list_sso_providers(
    keeper: &Keeper,
    ps: &ProtoSession,
) -> Result<(u64, Vec<Value>), KmError> {
    let nodes = keeper.enterprise().nodes().list().await.map_err(sdk_err)?;
    let mut sp_nodes: Vec<(u64, i64)> = Vec::new();
    let mut seen_sp = HashSet::new();
    for n in &nodes {
        if let Ok(detail) = keeper
            .enterprise()
            .nodes()
            .get(&n.node_id.to_string())
            .await
        {
            for sp_id in detail.sso_service_provider_ids {
                if sp_id > 0 && seen_sp.insert(sp_id as u64) {
                    sp_nodes.push((sp_id as u64, n.node_id));
                }
            }
        }
    }

    let default_sp = sp_nodes.first().map(|(id, _)| *id).unwrap_or(0);
    let mut sso_rows = Vec::new();
    for (sp_id, node_id) in sp_nodes {
        let list_req = SsoCloudServiceProviderConfigurationListRequest {
            sso_service_provider_id: sp_id,
        };
        let list_resp: SsoCloudServiceProviderConfigurationListResponse = ps
            .rest_proto(ssocloud::ENDPOINT_SSO_SP_CONFIGURATION_LIST, &list_req)
            .await?;
        for item in list_resp.configuration_item {
            let get_req = SsoCloudConfigurationRequest {
                sso_service_provider_id: sp_id,
                sso_sp_configuration_id: item.sso_sp_configuration_id,
                ..Default::default()
            };
            let cfg: SsoCloudConfigurationResponse = ps
                .rest_proto(ssocloud::ENDPOINT_SSO_CONFIGURATION_GET, &get_req)
                .await?;
            let mut settings = Map::new();
            for sv in &cfg.sso_cloud_setting_value {
                settings.insert(sv.setting_name.clone(), Value::String(sv.value.clone()));
            }
            sso_rows.push(json!({
                "id": cfg.sso_sp_configuration_id.to_string(),
                "sp_id": sp_id,
                "name": cfg.name,
                "protocol": cfg.protocol.to_ascii_lowercase(),
                "node_id": node_id,
                "is_selected": item.is_selected,
                "settings": settings,
            }));
        }
    }
    Ok((default_sp, sso_rows))
}

async fn discover_integrations_identity(
    keeper: &Keeper,
    folder_uid: Option<&str>,
) -> Result<Value, KmError> {
    let ps = ProtoSession::from_keeper(keeper)?;
    let reserved_domains = keeper
        .enterprise()
        .domains()
        .list()
        .await
        .map_err(sdk_err)?;
    let reserved_lower: HashSet<String> = reserved_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .collect();

    let scoped_artifacts = if folder_uid.is_some() {
        discover_scoped_artifact_records(keeper, folder_uid, None)
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut domains: Vec<Value> = reserved_domains
        .into_iter()
        .map(|d| {
            let is_verified = reserved_lower.contains(&d.trim().to_ascii_lowercase());
            json!({
                "name": d,
                "domain": d,
                "verified": is_verified,
                "status": if is_verified { "reserved" } else { "pending_verification" },
            })
        })
        .collect();
    for rec in &scoped_artifacts {
        if rec.resource_type == "identity_domain_pending" {
            if let Some(dname) = rec
                .payload
                .get("name")
                .or_else(|| rec.payload.get("domain"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if !reserved_lower.contains(&dname.to_ascii_lowercase()) {
                    domains.push(json!({
                        "name": dname,
                        "domain": dname,
                        "verified": false,
                        "status": "pending_verification",
                    }));
                }
            }
        }
    }
    let scim: Vec<Value> = keeper
        .enterprise()
        .scim()
        .list()
        .await
        .map_err(sdk_err)?
        .into_iter()
        .map(|s| {
            json!({
                "scim_id": s.scim_id.to_string(),
                "node_id": s.node_id,
                "prefix": s.role_prefix,
                "unique_groups": s.unique_groups,
                "status": s.status,
            })
        })
        .collect();
    let api_keys: Vec<Value> = keeper
        .enterprise()
        .api_keys()
        .list()
        .await
        .map_err(sdk_err)?
        .into_iter()
        .map(|k| {
            json!({
                "id": k.name,
                "name": k.name,
                "status": k.status,
            })
        })
        .collect();
    let (_, auto_infos) = list_live_automators(keeper, &ps).await?;
    let automators: Vec<Value> = auto_infos
        .iter()
        .map(|i| {
            let mut v = automator_info_to_json(i);
            if let Some(m) = v.as_object_mut() {
                m.entry("uid_ref".to_string())
                    .or_insert_with(|| Value::String(i.name.clone()));
            }
            v
        })
        .collect();
    let (_, mut sso_providers) = list_sso_providers(keeper, &ps).await?;
    for sp in &mut sso_providers {
        if let Some(m) = sp.as_object_mut() {
            let fallback = m
                .get("name")
                .or_else(|| m.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("sso")
                .to_string();
            m.entry("uid_ref".to_string())
                .or_insert(Value::String(fallback));
        }
    }

    let outbound_email =
        discover_identity_outbound_email(keeper, folder_uid, scoped_artifacts).await?;

    Ok(json!({
        "domains": domains,
        "scim": scim,
        "api_keys": api_keys,
        "automators": automators,
        "sso_providers": sso_providers,
        "outbound_email": outbound_email,
    }))
}

async fn apply_sso_provider_change(
    ps: &ProtoSession,
    default_sp_id: u64,
    change: &Change,
) -> Result<String, KmError> {
    let sp_id = change
        .after
        .get("sso_service_provider_id")
        .or_else(|| change.after.get("sp_id"))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .unwrap_or(default_sp_id);
    if sp_id == 0 {
        return Err(KmError::capability(
            "no SSO Cloud service provider found on enterprise nodes",
            Some("provision an SSO Connect Cloud node first or set sso_service_provider_id".to_string()),
        ));
    }

    let proto_enum = match change
        .after
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("saml2")
        .to_ascii_lowercase()
        .as_str()
    {
        "oidc" | "jwt" => AuthProtocolType::Jwt,
        _ => AuthProtocolType::Saml2,
    };
    let name = change
        .after
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(&change.title);

    let cfg_id = if change.kind == ChangeKind::Create {
        let add_req = ssocloud::build_sso_configuration_add_request(sp_id, name, proto_enum);
        let add_resp: SsoCloudConfigurationResponse = ps
            .rest_proto(ssocloud::ENDPOINT_SSO_CONFIGURATION_ADD, &add_req)
            .await?;
        add_resp.sso_sp_configuration_id
    } else {
        change
            .keeper_uid
            .as_deref()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| KmError::capability("SSO update missing valid configuration ID", None))?
    };

    let mut actions = Vec::new();
    if let Some(idp_label) = change
        .after
        .get("idp_type")
        .or_else(|| change.after.get("provider"))
        .and_then(Value::as_str)
    {
        if let Some(idp) = SsoIdpType::from_idp_label(idp_label) {
            actions.push(ssocloud::build_sso_setting_set_action(
                "sso_idp_type_id",
                (idp as i32).to_string(),
            ));
        }
    }
    if let Some(settings) = change.after.get("settings").and_then(Value::as_object) {
        for (k, v) in settings {
            let val_s = v
                .as_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| v.to_string());
            actions.push(ssocloud::build_sso_setting_set_action(k, val_s));
        }
    }
    if !actions.is_empty() {
        let set_req = ssocloud::build_sso_configuration_setting_request(sp_id, cfg_id, actions);
        let _: SsoCloudConfigurationResponse = ps
            .rest_proto(ssocloud::ENDPOINT_SSO_CONFIGURATION_SETTING_SET, &set_req)
            .await?;
    }

    if let Some(xml) = change.after.get("idp_metadata_xml").and_then(Value::as_str) {
        if !xml.trim().is_empty() {
            let meta_req = ssocloud::build_sso_idp_metadata_request(
                cfg_id,
                "idp-metadata.xml",
                xml.as_bytes().to_vec(),
            );
            let _ = ps
                .rest_proto_raw(ssocloud::ENDPOINT_SSO_UPLOAD_IDP_METADATA, &meta_req)
                .await?;
        }
    }

    let val_req = ssocloud::build_sso_validation_request([cfg_id]);
    let val_resp: SsoCloudConfigurationValidationResponse = ps
        .rest_proto(ssocloud::ENDPOINT_SSO_CONFIGURATION_VALIDATE, &val_req)
        .await?;
    for v in &val_resp.validation_content {
        if !v.is_successful && !v.error_message.is_empty() {
            return Err(KmError::capability(
                format!(
                    "SSO Cloud configuration {cfg_id} validation failed: {}",
                    redact_str(&v.error_message.join("; "))
                ),
                None,
            ));
        }
    }
    Ok(cfg_id.to_string())
}

async fn apply_integrations_identity(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let ps = ProtoSession::from_keeper(keeper)?;
    let (root_node_id, _) = list_live_automators(keeper, &ps).await?;
    let (default_sp_id, _) = list_sso_providers(keeper, &ps).await?;
    let mut outcomes = Vec::new();

    for change in &changes {
        match (change.kind, change.resource_type.as_str()) {
            (ChangeKind::Conflict, _) => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                None,
            )),
            (ChangeKind::Noop | ChangeKind::Skip, _) => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                None,
            )),
            (ChangeKind::Create | ChangeKind::Update, "identity_domain") => {
                let dom = change
                    .after
                    .get("name")
                    .or_else(|| change.after.get("domain"))
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);
                let dns_token = keeper
                    .enterprise()
                    .domains()
                    .get_token(dom)
                    .await
                    .ok()
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty());
                keeper
                    .enterprise()
                    .domains()
                    .reserve(dom)
                    .await
                    .map_err(sdk_err)?;
                let mut extra = Map::new();
                extra.insert(
                    "domain_status".to_string(),
                    Value::String("reserved".to_string()),
                );
                extra.insert("verified".to_string(), Value::Bool(true));
                if let Some(tok) = dns_token {
                    extra.insert(
                        "dns_txt_record".to_string(),
                        Value::String(format!("TXT {dom}")),
                    );
                    extra.insert("verification_token".to_string(), Value::String(tok));
                }
                outcomes.push(make_outcome(
                    change,
                    dom,
                    change.kind.as_str(),
                    false,
                    Some(extra),
                ));
            }
            (ChangeKind::Delete, "identity_domain") => {
                let dom = change
                    .keeper_uid
                    .as_deref()
                    .or_else(|| change.before.get("name").and_then(Value::as_str))
                    .or_else(|| change.before.get("domain").and_then(Value::as_str))
                    .unwrap_or(&change.title);
                keeper
                    .enterprise()
                    .domains()
                    .delete(dom)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(change, dom, "delete", false, None));
            }
            (ChangeKind::Create, "identity_scim") => {
                let node_id = change
                    .after
                    .get("node_id")
                    .and_then(Value::as_i64)
                    .filter(|&n| n > 0)
                    .unwrap_or(root_node_id);
                let prefix = change
                    .after
                    .get("prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let unique_groups = change
                    .after
                    .get("unique_groups")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let (scim_id, _tok) = keeper
                    .enterprise()
                    .scim()
                    .create(node_id, prefix, unique_groups)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(
                    change,
                    scim_id.to_string(),
                    "create",
                    false,
                    None,
                ));
            }
            (ChangeKind::Update, "identity_scim") => {
                let scim_id = change
                    .keeper_uid
                    .as_deref()
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| KmError::capability("SCIM update missing scim_id", None))?;
                let prefix = change.after.get("prefix").and_then(Value::as_str);
                let ug = change.after.get("unique_groups").and_then(Value::as_bool);
                keeper
                    .enterprise()
                    .scim()
                    .edit(scim_id, prefix, ug)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(
                    change,
                    scim_id.to_string(),
                    "update",
                    false,
                    None,
                ));
            }
            (ChangeKind::Delete, "identity_scim") => {
                let scim_id = change
                    .keeper_uid
                    .as_deref()
                    .and_then(|s| s.parse::<i64>().ok())
                    .ok_or_else(|| KmError::capability("SCIM delete missing scim_id", None))?;
                keeper
                    .enterprise()
                    .scim()
                    .delete(scim_id)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(
                    change,
                    scim_id.to_string(),
                    "delete",
                    false,
                    None,
                ));
            }
            (ChangeKind::Create | ChangeKind::Update, "identity_api_key") => {
                let name = change
                    .after
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);
                if change.kind == ChangeKind::Update {
                    let key_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                    let key_ev = crate::write_gate::ProviderWriteEvidence::mint(
                        key_scope.tenant_id.clone(),
                        key_scope.mc_context_id.clone(),
                        "identity_api_key",
                        name,
                        0,
                        true,
                        crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                    );
                    let key_intent = serde_json::json!({ "name": name, "rotate": true });
                    crate::write_gate::execute_record_delete(
                        &key_scope,
                        &key_ev,
                        name,
                        Some(0),
                        &key_intent,
                        || async { keeper.enterprise().api_keys().revoke(name).await.map_err(sdk_err) },
                    )
                    .await?;
                }
                let generated_token = keeper
                    .enterprise()
                    .api_keys()
                    .generate(
                        name,
                        IntegrationType::Siem,
                        AccessLevel::ReadWrite,
                        ApiKeyExpiration::Year1,
                    )
                    .await
                    .map_err(sdk_err)?;
                let _redacted_token = Zeroizing::new(generated_token);
                outcomes.push(make_outcome(change, name, change.kind.as_str(), false, None));
            }
            (ChangeKind::Delete, "identity_api_key") => {
                let name = change.keeper_uid.as_deref().unwrap_or(&change.title);
                let key_scope = crate::write_gate::derive_provider_scope(keeper, None, None, false);
                let key_ev = crate::write_gate::ProviderWriteEvidence::mint(
                    key_scope.tenant_id.clone(),
                    key_scope.mc_context_id.clone(),
                    "identity_api_key",
                    name,
                    0,
                    true,
                    crate::write_gate::DEFAULT_WRITE_LEASE_TTL,
                );
                let key_intent = serde_json::json!({ "name": name });
                crate::write_gate::execute_record_delete(
                    &key_scope,
                    &key_ev,
                    name,
                    Some(0),
                    &key_intent,
                    || async {
                        keeper
                            .enterprise()
                            .api_keys()
                            .revoke(name)
                            .await
                            .map_err(sdk_err)
                    },
                )
                .await?;
                outcomes.push(make_outcome(change, name, "delete", false, None));
            }
            (_, "identity_automator") => {
                let sub_plan = Plan::new(&plan.manifest_name, vec![change.clone()], Vec::new());
                let mut sub = apply_automators(keeper, None, &sub_plan, false).await?;
                outcomes.append(&mut sub);
            }
            (ChangeKind::Create | ChangeKind::Update, "identity_sso_provider") => {
                let cfg_id = apply_sso_provider_change(&ps, default_sp_id, change).await?;
                outcomes.push(make_outcome(
                    change,
                    cfg_id,
                    change.kind.as_str(),
                    false,
                    None,
                ));
            }
            (ChangeKind::Delete, "identity_sso_provider") => {
                return Err(KmError::capability(
                    "SSO Cloud configuration deletion is refused via live API to prevent tenant lockout",
                    Some("detach SSO provider in Keeper Admin Console or omit --allow-delete".to_string()),
                ));
            }
            (_, "identity_outbound_email") => {
                let uid = apply_native_email_change(
                    keeper,
                    folder_uid,
                    &plan.manifest_name,
                    change,
                )
                .await?;
                outcomes.push(make_outcome(change, uid, change.kind.as_str(), false, None));
            }
            (kind, rtype) => {
                return Err(KmError::capability(
                    format!("unsupported identity integration action {} on {rtype}", kind.as_str()),
                    None,
                ));
            }
        }
    }
    Ok(outcomes)
}


// ============================================================================
// 4. Native Vault, PAM DAG & Gateway Workflows (`cloud-jit`,
//    `keeper-privileged-access`, `keeper-saas-rotation`, `keeper-email`)
// ============================================================================

const NATIVE_MANIFEST_MARKER_LABEL: &str = "__keeper_manifest";
const EMAIL_CONFIG_FLAG_LABEL: &str = "__email_config__";

struct ScopedArtifactRecord {
    keeper_uid: String,
    resource_type: String,
    uid_ref: String,
    manifest: String,
    marker: Map<String, Value>,
    payload: Map<String, Value>,
}

fn require_folder_uid<'a>(folder_uid: Option<&'a str>, family: &str) -> Result<&'a str, KmError> {
    folder_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::capability(
                format!("live '{family}' requires --folder-uid or KEEPER_DECLARATIVE_FOLDER"),
                Some("pass --folder-uid <FOLDER_UID> to scope vault-backed artifacts".to_string()),
            )
        })
}

fn is_secret_field_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "password"
            | "smtp_password"
            | "aws_secret_key"
            | "sendgrid_api_key"
            | "api_key"
            | "api_secret"
            | "client_secret"
            | "secret"
            | "private_key"
            | "token"
            | "access_token"
            | "auth_token"
            | "webhook_token"
            | "oauth_access_token"
            | "oauth_refresh_token"
            | "oauth_client_secret"
    )
}

fn strip_secret_fields_for_notes(raw: &Map<String, Value>) -> (Map<String, Value>, Option<String>) {
    let mut clean = Map::new();
    let mut extracted_secret = None;
    for (k, v) in raw {
        if is_secret_field_key(k) {
            if let Some(s) = v
                .as_str()
                .filter(|s| !s.is_empty() && *s != km_core::REDACTED_SENTINEL)
            {
                if extracted_secret.is_none() {
                    extracted_secret = Some(s.to_string());
                }
            }
            continue;
        }
        if let Some(sub_obj) = v.as_object() {
            let (sub_clean, sub_secret) = strip_secret_fields_for_notes(sub_obj);
            if extracted_secret.is_none() {
                extracted_secret = sub_secret;
            }
            clean.insert(k.clone(), Value::Object(sub_clean));
            continue;
        }
        clean.insert(k.clone(), v.clone());
    }
    (clean, extracted_secret)
}

fn extract_record_manifest_marker(rec: &Record) -> Option<Map<String, Value>> {
    rec.custom_fields.iter().find_map(|cf| {
        if is_reserved_marker_label(&cf.label) || is_reserved_marker_label(&cf.field_type) {
            cf.first_value_str().and_then(decode_marker)
        } else {
            None
        }
    })
}

fn record_custom_field_str<'a>(rec: &'a Record, label: &str) -> Option<&'a str> {
    rec.custom_fields
        .iter()
        .find(|cf| field_label_eq(&cf.label, label))
        .and_then(|cf| cf.first_value_str())
        .or_else(|| {
            rec.fields
                .iter()
                .find(|f| field_label_eq(&f.label, label) || field_label_eq(&f.field_type, label))
                .and_then(|f| f.first_value_str())
        })
}

fn record_in_folder(rec: &Record, target_folder: &str) -> bool {
    rec.folder_uids.iter().any(|u| u == target_folder)
        || rec.folder_uid.as_deref() == Some(target_folder)
}

async fn sync_vault_records_scoped(
    keeper: &Keeper,
    folder_uid: Option<&str>,
) -> Result<(Vec<Record>, Option<String>), KmError> {
    let clean_folder = folder_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let (records, folders, shared_folders) = keeper.vault().sync().await.map_err(sdk_err)?;
    if let Some(ref target_folder) = clean_folder {
        let folder_exists = folders.iter().any(|f| &f.uid == target_folder)
            || shared_folders.iter().any(|sf| &sf.uid == target_folder);
        if !folder_exists {
            return Err(KmError::capability(
                format!("target folder '{target_folder}' was not found in Keeper vault"),
                Some("verify --folder-uid / KEEPER_DECLARATIVE_FOLDER and permissions".to_string()),
            ));
        }
    }
    let filtered = match clean_folder {
        Some(ref tf) => records
            .into_iter()
            .filter(|r| record_in_folder(r, tf))
            .collect(),
        None => records,
    };
    Ok((filtered, clean_folder))
}

async fn discover_scoped_artifact_records(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_filter: Option<&str>,
) -> Result<Vec<ScopedArtifactRecord>, KmError> {
    let target_folder = require_folder_uid(folder_uid, "vault-scoped-artifact")?;
    let (records, _) = sync_vault_records_scoped(keeper, Some(target_folder)).await?;

    let mut out = Vec::new();
    for rec in records {
        if !rec.owner {
            continue;
        }
        let Some(marker) = extract_record_manifest_marker(&rec) else {
            continue;
        };
        if marker.get("version").and_then(Value::as_str) != Some(MARKER_VERSION) {
            continue;
        }
        if let Some(mf) = manifest_filter.filter(|s| !s.is_empty()) {
            if !km_core::marker_owned_by_manifest(&marker, mf) {
                continue;
            }
        } else if !km_core::is_supported_marker_manager_name(marker.get("manager").and_then(Value::as_str).unwrap_or("")) {
            continue;
        }
        let m_manifest = marker
            .get("manifest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let resource_type = marker
            .get("resource_type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let uid_ref = marker
            .get("uid_ref")
            .and_then(Value::as_str)
            .unwrap_or(&rec.title)
            .to_string();
        let raw_notes_map = rec
            .notes
            .as_deref()
            .and_then(|n| serde_json::from_str::<Value>(n).ok())
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default();
        let (mut payload, _) = strip_secret_fields_for_notes(&raw_notes_map);
        payload
            .entry("uid_ref".to_string())
            .or_insert_with(|| Value::String(uid_ref.clone()));
        payload.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
        payload.insert("record_uid".to_string(), Value::String(rec.uid.clone()));
        payload.insert("marker".to_string(), Value::Object(marker.clone()));

        out.push(ScopedArtifactRecord {
            keeper_uid: rec.uid,
            resource_type,
            uid_ref,
            manifest: m_manifest,
            marker,
            payload,
        });
    }
    Ok(out)
}

async fn apply_single_artifact_change(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_name: &str,
    change: &Change,
) -> Result<String, KmError> {
    let target_folder = require_folder_uid(folder_uid, manifest_name)?;
    let effective_manifest = change.manifest_name.as_deref().unwrap_or(manifest_name);
    let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);

    match change.kind {
        ChangeKind::Create => {
            let (clean_after, secret_opt) = strip_secret_fields_for_notes(&change.after);
            let notes_json = serde_json::to_string(&Value::Object(clean_after))
                .map_err(|e| KmError::capability(format!("serialize artifact notes: {e}"), None))?;
            let now = utc_timestamp();
            let marker = encode_marker(
                uid_ref_str,
                effective_manifest,
                &change.resource_type,
                Some(&now),
            );
            let mut builder = keeper
                .vault()
                .records()
                .create()
                .title(&change.title)
                .record_type("generalNote")
                .folder(target_folder)
                .notes(&notes_json)
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                );
            if let Some(secret) = secret_opt {
                builder = builder.password(secret);
            }
            let created = builder.save().await.map_err(sdk_err)?;
            Ok(created.uid)
        }
        ChangeKind::Update => {
            let keeper_uid = change.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(
                    format!("artifact update '{}' missing keeper_uid", uid_ref_str),
                    None,
                )
            })?;
            let existing = keeper
                .vault()
                .records()
                .get(keeper_uid)
                .await
                .map_err(sdk_err)?;
            if !existing.owner {
                return Err(KmError::Ownership {
                    reason: format!(
                        "refusing artifact update on '{keeper_uid}': current session is not the native record owner"
                    ),
                    uid_ref: change.uid_ref.clone(),
                    next_action: None,
                });
            }
            let (clean_after, secret_opt) = strip_secret_fields_for_notes(&change.after);
            let notes_json = serde_json::to_string(&Value::Object(clean_after))
                .map_err(|e| KmError::capability(format!("serialize artifact notes: {e}"), None))?;
            let now = utc_timestamp();
            let marker = encode_marker(
                uid_ref_str,
                effective_manifest,
                &change.resource_type,
                Some(&now),
            );
            let mut builder = keeper
                .vault()
                .records()
                .update(keeper_uid)
                .title(&change.title)
                .notes(&notes_json)
                .set_custom_field_value(
                    "text",
                    MARKER_FIELD_LABEL,
                    Value::String(serialize_marker(&marker)),
                );
            if let Some(secret) = secret_opt {
                builder = builder.set_field("password", Value::String(secret));
            }
            builder.save().await.map_err(sdk_err)?;
            Ok(keeper_uid.to_string())
        }
        ChangeKind::Delete => {
            let keeper_uid = change.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(
                    format!("artifact delete '{}' missing keeper_uid", uid_ref_str),
                    None,
                )
            })?;
            let existing = keeper
                .vault()
                .records()
                .get(keeper_uid)
                .await
                .map_err(sdk_err)?;
            if !existing.owner {
                return Err(KmError::Ownership {
                    reason: format!(
                        "refusing artifact delete on '{keeper_uid}': current session is not the native record owner"
                    ),
                    uid_ref: change.uid_ref.clone(),
                    next_action: None,
                });
            }
            keeper
                .vault()
                .records()
                .delete(keeper_uid)
                .await
                .map_err(sdk_err)?;
            Ok(keeper_uid.to_string())
        }
        ChangeKind::Conflict | ChangeKind::Noop | ChangeKind::Skip => {
            Ok(change.keeper_uid.clone().unwrap_or_default())
        }
    }
}

async fn discover_cloud_jit(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let fuid = require_folder_uid(folder_uid, "cloud-jit.v1")?;
    let recs = discover_scoped_artifact_records(keeper, Some(fuid), Some(manifest_name)).await?;
    let policies: Vec<Value> = recs
        .into_iter()
        .filter(|r| r.resource_type == "cloud_jit_policy")
        .map(|r| Value::Object(r.payload))
        .collect();
    Ok(json!({ "policies": policies }))
}

// ----------------------------------------------------------------------------
// 4A. `keeper-email.v1` (+ `identity_outbound_email`) Native v3 `login` Records
// ----------------------------------------------------------------------------

pub(crate) fn validate_email_provider_supported(provider: &str) -> Result<String, KmError> {
    let norm = provider.trim().to_ascii_lowercase();
    if matches!(norm.as_str(), "gmail-oauth" | "microsoft-oauth") {
        return Err(KmError::capability(
            "OAuth email providers ('gmail-oauth', 'microsoft-oauth') require interactive browser authorization and cannot be applied declaratively",
            Some("use 'smtp', 'ses', or 'sendgrid'".to_string()),
        ));
    }
    if matches!(norm.as_str(), "smtp" | "ses" | "sendgrid") {
        Ok(norm)
    } else if norm.is_empty() {
        Ok("smtp".to_string())
    } else {
        Err(KmError::capability(
            format!("unsupported email provider '{provider}'"),
            Some("use 'smtp', 'ses', or 'sendgrid'".to_string()),
        ))
    }
}

/// Validate that an email or identity-integration manifest document does not declare
/// interactive-only OAuth email providers (`gmail-oauth`, `microsoft-oauth`).
pub fn validate_email_doc_providers(doc: &Value) -> Result<(), KmError> {
    let schema = doc
        .get("schema")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if schema.is_empty() || schema == "keeper-email.v1" {
        for key in ["configs", "email_configs"] {
            if let Some(configs) = doc.get(key).and_then(Value::as_array) {
                for item in configs {
                    if let Some(p) = item.get("provider").and_then(Value::as_str) {
                        validate_email_provider_supported(p)?;
                    }
                }
            }
        }
    }
    if schema.is_empty() || schema == "keeper-integrations-identity.v1" {
        if let Some(oe) = doc.get("outbound_email").and_then(Value::as_object) {
            if let Some(p) = oe.get("provider").and_then(Value::as_str) {
                validate_email_provider_supported(p)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_email_plan_providers(doc: &Value, plan: &Plan) -> Result<(), KmError> {
    validate_email_doc_providers(doc)?;
    for ch in &plan.changes {
        if matches!(ch.kind, ChangeKind::Create | ChangeKind::Update)
            && matches!(
                ch.resource_type.as_str(),
                "email_config" | "identity_outbound_email"
            )
        {
            if let Some(p) = ch.after.get("provider").and_then(Value::as_str) {
                validate_email_provider_supported(p)?;
            }
        }
    }
    Ok(())
}

fn parse_bool_loose(val: &Value, default: bool) -> bool {
    match val {
        Value::Bool(b) => *b,
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            _ => default,
        },
        Value::Number(n) => n.as_i64().is_some_and(|i| i != 0),
        _ => default,
    }
}

pub(crate) fn build_native_email_custom_fields(
    after: &Map<String, Value>,
    provider: &str,
) -> Vec<(String, String)> {
    let from_address = after
        .get("from_address")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let from_name = after
        .get("from_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Keeper Commander")
        .to_string();

    let mut fields = vec![
        (EMAIL_CONFIG_FLAG_LABEL.to_string(), "true".to_string()),
        ("provider".to_string(), provider.to_string()),
        ("from_address".to_string(), from_address),
        ("from_name".to_string(), from_name),
    ];

    match provider {
        "smtp" => {
            if let Some(host) = after
                .get("smtp_host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                fields.push(("smtp_host".to_string(), host.to_string()));
            }
            let port = after
                .get("smtp_port")
                .and_then(|v| {
                    v.as_i64()
                        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                })
                .unwrap_or(587);
            fields.push(("smtp_port".to_string(), port.to_string()));
            let use_tls = after
                .get("smtp_use_tls")
                .map(|v| parse_bool_loose(v, true))
                .unwrap_or(true);
            let use_ssl = after
                .get("smtp_use_ssl")
                .map(|v| parse_bool_loose(v, false))
                .unwrap_or(false);
            fields.push((
                "smtp_use_tls".to_string(),
                if use_tls { "true" } else { "false" }.to_string(),
            ));
            fields.push((
                "smtp_use_ssl".to_string(),
                if use_ssl { "true" } else { "false" }.to_string(),
            ));
        }
        "ses" => {
            if let Some(region) = after
                .get("aws_region")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                fields.push(("aws_region".to_string(), region.to_string()));
            }
        }
        _ => {}
    }

    fields
}

async fn resolve_secret_from_after(
    keeper: &Keeper,
    after: &Map<String, Value>,
    direct_keys: &[&str],
) -> Result<Option<String>, KmError> {
    for &k in direct_keys {
        if let Some(s) = after
            .get(k)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && *s != km_core::REDACTED_SENTINEL)
        {
            return Ok(Some(s.to_string()));
        }
    }
    if let Some(secret_ref) = after
        .get("secret_ref")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let rec_uid = if let Some(rest) = secret_ref.strip_prefix("keeper://") {
            rest.split('/').next().unwrap_or(rest).trim()
        } else {
            strip_cross_manifest_ref(secret_ref)
        };
        if !rec_uid.is_empty() {
            let src_rec = keeper.vault().records().get(rec_uid).await.map_err(sdk_err)?;
            if let Some(pw) = src_rec.password.filter(|s| !s.is_empty()) {
                return Ok(Some(pw));
            }
            if let Some(sec_cf) = src_rec
                .custom_fields
                .iter()
                .find(|cf| cf.field_type.eq_ignore_ascii_case("secret") || is_secret_field_key(&cf.label))
                .and_then(|cf| cf.first_value_str())
                .filter(|s| !s.is_empty())
            {
                return Ok(Some(sec_cf.to_string()));
            }
        }
    }
    Ok(None)
}

async fn apply_native_email_change(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    manifest_name: &str,
    change: &Change,
) -> Result<String, KmError> {
    let clean_folder = if let Some(f) = folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = sync_vault_records_scoped(keeper, Some(f)).await?;
        Some(f.to_string())
    } else {
        None
    };

    let effective_manifest = change.manifest_name.as_deref().unwrap_or(manifest_name);
    let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);

    match change.kind {
        ChangeKind::Create | ChangeKind::Update => {
            let raw_provider = change
                .after
                .get("provider")
                .or_else(|| change.before.get("provider"))
                .and_then(Value::as_str)
                .unwrap_or("smtp");
            let provider = validate_email_provider_supported(raw_provider)?;

            let title = change
                .after
                .get("name")
                .or_else(|| change.after.get("title"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&change.title);

            let login_opt = match provider.as_str() {
                "smtp" => change
                    .after
                    .get("smtp_username")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                "ses" => change
                    .after
                    .get("aws_access_key")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                _ => None,
            };
            let secret_keys: &[&str] = match provider.as_str() {
                "smtp" => &["smtp_password", "password"],
                "ses" => &["aws_secret_key", "password"],
                "sendgrid" => &["sendgrid_api_key", "api_key", "password"],
                _ => &["password"],
            };
            let password_opt =
                resolve_secret_from_after(keeper, &change.after, secret_keys).await?;

            let custom_fields = build_native_email_custom_fields(&change.after, &provider);
            let (clean_after, _) = strip_secret_fields_for_notes(&change.after);
            let notes_json = serde_json::to_string(&Value::Object(clean_after))
                .map_err(|e| KmError::capability(format!("serialize email notes: {e}"), None))?;

            let now = utc_timestamp();
            let mut marker = encode_marker(
                uid_ref_str,
                effective_manifest,
                &change.resource_type,
                Some(&now),
            );
            if let Some(sr) = change
                .after
                .get("secret_ref")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                marker.insert("secret_ref".to_string(), Value::String(sr.to_string()));
            }
            let marker_json = serialize_marker(&marker);

            if change.kind == ChangeKind::Create {
                let mut builder = keeper
                    .vault()
                    .records()
                    .create()
                    .title(title)
                    .record_type("login")
                    .notes(&notes_json);
                if let Some(ref tf) = clean_folder {
                    builder = builder.folder(tf);
                }
                if let Some(u) = login_opt {
                    builder = builder.username(u);
                }
                if let Some(pw) = password_opt {
                    builder = builder.password(pw);
                }
                for (label, val) in custom_fields {
                    builder = builder.set_custom_field_value("text", label, Value::String(val));
                }
                builder = builder.set_custom_field_value(
                    "text",
                    NATIVE_MANIFEST_MARKER_LABEL,
                    Value::String(marker_json),
                );
                let created = builder.save().await.map_err(sdk_err)?;
                Ok(created.uid)
            } else {
                let keeper_uid = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability(
                        format!("email config update '{}' missing keeper_uid", uid_ref_str),
                        None,
                    )
                })?;
                let existing = keeper
                    .vault()
                    .records()
                    .get(keeper_uid)
                    .await
                    .map_err(sdk_err)?;
                if !existing.owner {
                    return Err(KmError::capability(
                        format!("email config record '{keeper_uid}' is not owned by current user"),
                        None,
                    ));
                }
                let mut builder = keeper
                    .vault()
                    .records()
                    .update(keeper_uid)
                    .title(title)
                    .notes(&notes_json);
                if let Some(u) = login_opt {
                    builder = builder.username(u);
                }
                if let Some(pw) = password_opt {
                    builder = builder.password(pw);
                }
                for (label, val) in custom_fields {
                    builder = builder.set_custom_field_value("text", label, Value::String(val));
                }
                builder = builder.set_custom_field_value(
                    "text",
                    NATIVE_MANIFEST_MARKER_LABEL,
                    Value::String(marker_json),
                );
                builder.save().await.map_err(sdk_err)?;
                Ok(keeper_uid.to_string())
            }
        }
        ChangeKind::Delete => {
            let keeper_uid = change.keeper_uid.as_deref().ok_or_else(|| {
                KmError::capability(
                    format!("email config delete '{}' missing keeper_uid", uid_ref_str),
                    None,
                )
            })?;
            let existing = keeper
                .vault()
                .records()
                .get(keeper_uid)
                .await
                .map_err(sdk_err)?;
            if !existing.owner {
                return Err(KmError::capability(
                    format!("email config record '{keeper_uid}' is not owned by current user"),
                    None,
                ));
            }
            keeper
                .vault()
                .records()
                .delete(keeper_uid)
                .await
                .map_err(sdk_err)?;
            Ok(keeper_uid.to_string())
        }
        ChangeKind::Conflict | ChangeKind::Noop | ChangeKind::Skip => {
            Ok(change.keeper_uid.clone().unwrap_or_default())
        }
    }
}

pub(crate) fn parse_native_email_record(
    rec: &Record,
    expected_manifest: Option<&str>,
) -> Option<Map<String, Value>> {
    if !rec.owner || !rec.record_type.eq_ignore_ascii_case("login") {
        return None;
    }
    let is_email_cfg = record_custom_field_str(rec, EMAIL_CONFIG_FLAG_LABEL)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
    if !is_email_cfg {
        return None;
    }

    let raw_notes = rec
        .notes
        .as_deref()
        .and_then(|n| serde_json::from_str::<Value>(n).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let (mut payload, _) = strip_secret_fields_for_notes(&raw_notes);

    let provider = record_custom_field_str(rec, "provider")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            payload
                .get("provider")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "smtp".to_string());

    let from_address = record_custom_field_str(rec, "from_address")
        .map(str::trim)
        .or_else(|| payload.get("from_address").and_then(Value::as_str))
        .unwrap_or("")
        .to_string();
    let from_name = record_custom_field_str(rec, "from_name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            payload
                .get("from_name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("Keeper Commander")
        .to_string();
    let smtp_port = record_custom_field_str(rec, "smtp_port")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .or_else(|| payload.get("smtp_port").and_then(Value::as_i64))
        .unwrap_or(587);

    payload.insert("record_uid".to_string(), Value::String(rec.uid.clone()));
    payload.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
    payload.insert("name".to_string(), Value::String(rec.title.clone()));
    payload.insert("provider".to_string(), Value::String(provider.clone()));
    payload.insert("from_address".to_string(), Value::String(from_address));
    payload.insert("from_name".to_string(), Value::String(from_name));
    payload.insert("smtp_port".to_string(), json!(smtp_port));

    if let Some(host) = record_custom_field_str(rec, "smtp_host")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload.insert("smtp_host".to_string(), Value::String(host.to_string()));
    }
    if let Some(tls_raw) = record_custom_field_str(rec, "smtp_use_tls") {
        payload.insert(
            "smtp_use_tls".to_string(),
            Value::Bool(parse_bool_loose(&Value::String(tls_raw.to_string()), true)),
        );
    }
    if let Some(ssl_raw) = record_custom_field_str(rec, "smtp_use_ssl") {
        payload.insert(
            "smtp_use_ssl".to_string(),
            Value::Bool(parse_bool_loose(&Value::String(ssl_raw.to_string()), false)),
        );
    }
    if let Some(region) = record_custom_field_str(rec, "aws_region")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        payload.insert("aws_region".to_string(), Value::String(region.to_string()));
    }

    if let Some(login_val) = rec.login.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        match provider.as_str() {
            "smtp" => {
                payload.insert(
                    "smtp_username".to_string(),
                    Value::String(login_val.to_string()),
                );
            }
            "ses" => {
                payload.insert(
                    "aws_access_key".to_string(),
                    Value::String(login_val.to_string()),
                );
            }
            _ => {}
        }
    }

    if let Some(mut marker) = extract_record_manifest_marker(rec) {
        let uid_ref = marker
            .get("uid_ref")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&rec.title)
            .to_string();
        payload.insert("uid_ref".to_string(), Value::String(uid_ref));

        let m_manifest = marker
            .get("manifest")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let owner_matches = match expected_manifest {
            Some(exp) => km_core::marker_owned_by_manifest(&marker, exp) || {
                let exp_base = exp.trim_end_matches(".v1");
                let m_base = m_manifest.trim_end_matches(".v1");
                !m_manifest.is_empty() && m_base == exp_base && km_core::is_supported_marker_manager_name(marker.get("manager").and_then(Value::as_str).unwrap_or(""))
            },
            None => !m_manifest.is_empty() && km_core::is_supported_marker_manager_name(marker.get("manager").and_then(Value::as_str).unwrap_or("")),
        };
        if owner_matches {
            if let Some(exp) = expected_manifest {
                marker.insert("manifest".to_string(), Value::String(exp.to_string()));
            }
            if let Some(sr) = marker
                .get("secret_ref")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                payload.insert("secret_ref".to_string(), Value::String(sr.to_string()));
            }
        }
        payload.insert("marker".to_string(), Value::Object(marker));
        payload.insert("_current_owner".to_string(), Value::Bool(owner_matches));
    } else {
        payload
            .entry("uid_ref".to_string())
            .or_insert_with(|| Value::String(rec.title.clone()));
        payload.insert("_current_owner".to_string(), Value::Bool(false));
    }

    Some(payload)
}

async fn discover_keeper_email(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let expected_manifest = doc
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| manifest_name.trim_end_matches(".v1"));

    let (records, clean_folder) = sync_vault_records_scoped(keeper, folder_uid).await?;
    let mut configs = Vec::new();
    let mut seen_uids = HashSet::new();

    for rec in &records {
        let marker_rt = extract_record_manifest_marker(rec)
            .and_then(|m| m.get("resource_type").and_then(Value::as_str).map(str::to_string));
        if marker_rt.as_deref() == Some("identity_outbound_email") {
            continue;
        }
        if let Some(parsed) = parse_native_email_record(rec, Some(expected_manifest)) {
            seen_uids.insert(rec.uid.clone());
            configs.push(Value::Object(parsed));
        }
    }

    // Backward-compatible fallback readback of legacy `generalNote` ScopedArtifactRecord
    if let Some(ref fuid) = clean_folder {
        let legacy_recs = discover_scoped_artifact_records(keeper, Some(fuid), None).await?;
        let target_base = expected_manifest.trim_end_matches(".v1");
        for mut r in legacy_recs {
            if r.resource_type != "email_config" || seen_uids.contains(&r.keeper_uid) {
                continue;
            }
            let rec_base = r.manifest.trim_end_matches(".v1");
            let is_owner = !r.manifest.is_empty()
                && (r.manifest == expected_manifest || rec_base == target_base);
            if is_owner {
                r.marker.insert(
                    "manifest".to_string(),
                    Value::String(expected_manifest.to_string()),
                );
            }
            r.payload
                .insert("record_uid".to_string(), Value::String(r.keeper_uid));
            r.payload
                .insert("uid_ref".to_string(), Value::String(r.uid_ref));
            r.payload
                .insert("_ownership".to_string(), Value::Object(r.marker));
            r.payload
                .insert("_current_owner".to_string(), Value::Bool(is_owner));
            configs.push(Value::Object(r.payload));
        }
    }

    Ok(json!({ "configs": configs }))
}

async fn discover_identity_outbound_email(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    scoped_artifacts: Vec<ScopedArtifactRecord>,
) -> Result<Value, KmError> {
    let (records, _) = sync_vault_records_scoped(keeper, folder_uid).await?;
    for rec in &records {
        let Some(marker) = extract_record_manifest_marker(rec) else {
            continue;
        };
        let rt = marker
            .get("resource_type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let man = marker
            .get("manifest")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rt == "identity_outbound_email"
            || man.trim_end_matches(".v1") == "keeper-integrations-identity"
        {
            if let Some(mut parsed) =
                parse_native_email_record(rec, Some("keeper-integrations-identity"))
            {
                parsed.insert(
                    "uid_ref".to_string(),
                    Value::String("outbound_email".to_string()),
                );
                return Ok(Value::Object(parsed));
            }
        }
    }

    Ok(scoped_artifacts
        .into_iter()
        .find(|r| r.resource_type == "identity_outbound_email")
        .map(|r| Value::Object(r.payload))
        .unwrap_or(Value::Null))
}

// ----------------------------------------------------------------------------
// 4B. `keeper-saas-rotation.v1` Native `saasConfiguration` + PAM GraphSync ACL
// ----------------------------------------------------------------------------

pub(crate) fn extract_saas_config_fields(
    after: &Map<String, Value>,
) -> (String, String, Vec<(String, String)>, Option<String>) {
    let saas_type = ["saas_type", "plugin", "plugin_name", "provider"]
        .into_iter()
        .find_map(|k| {
            after
                .get(k)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "custom".to_string());

    let enabled = after
        .get("enabled")
        .map(|v| parse_bool_loose(v, true))
        .unwrap_or(true);
    let active_str = if enabled { "TRUE" } else { "FALSE" }.to_string();

    let mut custom_params: Vec<(String, String)> = Vec::new();
    let mut secret_val: Option<String> = None;

    for (k, v) in after {
        if is_secret_field_key(k) {
            if let Some(s) = v
                .as_str()
                .filter(|s| !s.is_empty() && *s != km_core::REDACTED_SENTINEL)
            {
                if secret_val.is_none() {
                    secret_val = Some(s.to_string());
                }
            }
            continue;
        }
        if matches!(
            k.as_str(),
            "uid_ref"
                | "name"
                | "title"
                | "enabled"
                | "saas_type"
                | "plugin"
                | "plugin_name"
                | "config"
                | "parameters"
                | "params"
                | "keeper_uid"
                | "record_uid"
                | "secret_ref"
        ) {
            continue;
        }
        match v {
            Value::String(s) if !s.is_empty() => custom_params.push((k.clone(), s.clone())),
            Value::Number(n) => custom_params.push((k.clone(), n.to_string())),
            Value::Bool(b) => custom_params.push((k.clone(), b.to_string())),
            _ => {}
        }
    }

    for nested_key in ["config", "parameters", "params"] {
        if let Some(cfg_obj) = after.get(nested_key).and_then(Value::as_object) {
            for (ck, cv) in cfg_obj {
                if is_secret_field_key(ck) {
                    if let Some(s) = cv
                        .as_str()
                        .filter(|s| !s.is_empty() && *s != km_core::REDACTED_SENTINEL)
                    {
                        if secret_val.is_none() {
                            secret_val = Some(s.to_string());
                        }
                    }
                    continue;
                }
                let val_str = match cv {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Null => continue,
                    other => other.to_string(),
                };
                if !custom_params.iter().any(|(ek, _)| ek == ck) {
                    custom_params.push((ck.clone(), val_str));
                }
            }
        }
    }

    (saas_type, active_str, custom_params, secret_val)
}

pub(crate) fn build_pam_saas_acl_edge(
    user_uid_bytes: &[u8],
    config_uid_bytes: &[u8],
    saas_record_uids: &[String],
) -> Result<GraphSyncData, KmError> {
    let content = serde_json::to_vec(&json!({
        "belongs_to": false,
        "is_admin": false,
        "is_iam_user": false,
        "rotation_settings": {
            "noop": true,
            "saas_record_uid_list": saas_record_uids,
        }
    }))
    .map_err(|e| KmError::capability(format!("encode PAM SaaS ACL edge JSON: {e}"), None))?;

    Ok(GraphSyncData {
        r#type: 3, // GSE_ACL
        r#ref: Some(GraphSyncRef {
            r#type: RefType::RftPamUser as i32,
            value: user_uid_bytes.to_vec(),
            name: String::new(),
        }),
        parent_ref: Some(GraphSyncRef {
            r#type: RefType::RftPamNetwork as i32,
            value: config_uid_bytes.to_vec(),
            name: String::new(),
        }),
        content,
        path: String::new(),
    })
}

fn extract_saas_pam_config_uid(item: &Map<String, Value>, doc: &Value) -> Option<String> {
    for k in [
        "pam_config_uid",
        "configuration_uid",
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
    ] {
        if let Some(s) = item
            .get(k)
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    for k in [
        "pam_config_uid",
        "configuration_uid",
        "pam_configuration_uid_ref",
        "pam_config_uid_ref",
    ] {
        if let Some(s) = doc
            .get(k)
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn extract_saas_pam_user_uid(item: &Map<String, Value>) -> Option<String> {
    for k in [
        "user_uid",
        "pam_user_uid",
        "user_uid_ref",
        "record_uid_ref",
    ] {
        if let Some(s) = item
            .get(k)
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

async fn write_pam_saas_dag_binding(
    keeper: &Keeper,
    user_uid: &str,
    pam_config_uid: &str,
    saas_record_uids: &[String],
    delete_edge: bool,
) -> Result<(), KmError> {
    let user_bytes = decode_base64url(user_uid)
        .map_err(|e| proto_err("decode SaaS PAM user_uid", e))?;
    let cfg_bytes = decode_base64url(pam_config_uid)
        .map_err(|e| proto_err("decode SaaS pam_config_uid", e))?;

    if !delete_edge {
        keeper
            .pam()
            .graph()
            .link_user_to_config(user_uid, pam_config_uid)
            .await
            .map_err(sdk_err)?;
    }

    let ps = ProtoSession::from_keeper(keeper)?;
    let gs = GraphSyncClient::with_deployment(ps.transport.router_deployment());
    let mut edges = vec![build_pam_saas_acl_edge(
        &user_bytes,
        &cfg_bytes,
        saas_record_uids,
    )?];
    if delete_edge {
        edges.push(build_deletion_edge(
            &user_bytes,
            RefType::RftPamUser as i32,
            &cfg_bytes,
            RefType::RftPamNetwork as i32,
            "",
        ));
    }
    gs.write_edges(
        &ps.server,
        ps.session_token.as_slice(),
        ps.server_key_id,
        edges,
    )
    .await
    .map_err(|e| KmError::capability(format!("GraphSync SaaS ACL write failed: {e}"), None))?;
    Ok(())
}

fn is_record_type_fallback_error(err: &keeper_sdk::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("record type")
        || msg.contains("record_type")
        || msg.contains("saasconfiguration")
        || msg.contains("template")
        || msg.contains("unknown type")
        || msg.contains("invalid")
        || msg.contains("not found")
        || msg.contains("bad_inputs")
}

fn parse_native_saas_record(rec: &Record, manifest_filter: Option<&str>) -> Option<Map<String, Value>> {
    let saas_type_opt = record_custom_field_str(rec, "SaaS Type")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let is_saas_rec = rec.record_type.eq_ignore_ascii_case("saasConfiguration")
        || (rec.record_type.eq_ignore_ascii_case("login") && saas_type_opt.is_some());
    if !is_saas_rec {
        return None;
    }

    let marker_opt = extract_record_manifest_marker(rec);
    if let (Some(mf), Some(marker)) = (manifest_filter.filter(|s| !s.is_empty()), marker_opt.as_ref()) {
        let m_man = marker
            .get("manifest")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !m_man.is_empty()
            && m_man.trim_end_matches(".v1") != mf.trim_end_matches(".v1")
        {
            return None;
        }
    }

    let raw_notes = rec
        .notes
        .as_deref()
        .and_then(|n| serde_json::from_str::<Value>(n).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    let (mut payload, _) = strip_secret_fields_for_notes(&raw_notes);

    let uid_ref = marker_opt
        .as_ref()
        .and_then(|m| m.get("uid_ref").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .or_else(|| payload.get("uid_ref").and_then(Value::as_str))
        .unwrap_or(&rec.title)
        .to_string();

    let enabled = record_custom_field_str(rec, "Active")
        .map(|s| !s.trim().eq_ignore_ascii_case("false"))
        .or_else(|| payload.get("enabled").and_then(Value::as_bool))
        .unwrap_or(true);

    payload.insert("uid_ref".to_string(), Value::String(uid_ref));
    payload.insert("name".to_string(), Value::String(rec.title.clone()));
    payload.insert("keeper_uid".to_string(), Value::String(rec.uid.clone()));
    payload.insert("record_uid".to_string(), Value::String(rec.uid.clone()));
    payload.insert("enabled".to_string(), Value::Bool(enabled));

    if let Some(st) = saas_type_opt {
        payload
            .entry("provider".to_string())
            .or_insert_with(|| Value::String(st.to_string()));
        payload
            .entry("saas_type".to_string())
            .or_insert_with(|| Value::String(st.to_string()));
    }
    for cf in &rec.custom_fields {
        if matches!(cf.label.as_str(), "SaaS Type" | "Active")
            || is_reserved_marker_label(&cf.label)
            || is_reserved_marker_label(&cf.field_type)
            || is_secret_field_key(&cf.label)
        {
            continue;
        }
        if let Some(val_s) = cf.first_value_str().filter(|s| !s.is_empty()) {
            payload
                .entry(cf.label.clone())
                .or_insert_with(|| Value::String(val_s.to_string()));
        }
    }

    Some(payload)
}

async fn discover_saas_rotation(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let (records, clean_folder) = sync_vault_records_scoped(keeper, folder_uid).await?;
    let mut rotations_by_uid: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    let mut seen_uids = HashSet::new();

    for rec in &records {
        if let Some(parsed) = parse_native_saas_record(rec, Some(manifest_name)) {
            seen_uids.insert(rec.uid.clone());
            rotations_by_uid.insert(rec.uid.clone(), parsed);
        }
    }

    let mut bindings: Vec<Value> = Vec::new();
    let mut seen_binding_refs: HashSet<String> = HashSet::new();

    // Inspect PAM DAG ACL edges when `pam_config_uid` is declared on doc/rotations/bindings
    let mut pam_cfg_uids: Vec<String> = Vec::new();
    let empty_map = Map::new();
    if let Some(top_cfg) = extract_saas_pam_config_uid(&empty_map, doc) {
        pam_cfg_uids.push(top_cfg);
    }
    for block in ["rotations", "bindings"] {
        for item in doc
            .get(block)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(m) = item.as_object() {
                if let Some(cfg) = extract_saas_pam_config_uid(m, doc) {
                    if !pam_cfg_uids.iter().any(|c| c == &cfg) {
                        pam_cfg_uids.push(cfg);
                    }
                }
            }
        }
    }

    if !pam_cfg_uids.is_empty() {
        let ps = ProtoSession::from_keeper(keeper)?;
        let gs = GraphSyncClient::with_deployment(ps.transport.router_deployment());
        for cfg_uid in &pam_cfg_uids {
            let Ok(cfg_bytes) = decode_base64url(cfg_uid) else {
                continue;
            };
            let Ok(edges) = gs
                .fetch_pam_graph(
                    &ps.server,
                    ps.session_token.as_slice(),
                    ps.server_key_id,
                    &cfg_bytes,
                )
                .await
            else {
                continue;
            };
            let mut active_saas_by_user: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for plus in edges {
                let Some(edge) = plus.data else {
                    continue;
                };
                if !edge.path.is_empty() {
                    continue;
                }
                let Some(ref r) = edge.r#ref else {
                    continue;
                };
                let Some(ref pr) = edge.parent_ref else {
                    continue;
                };
                if pr.value != cfg_bytes || r.value.len() != 16 {
                    continue;
                }
                let user_uid = encode_base64url(&r.value);
                if edge.r#type == 4 {
                    active_saas_by_user.remove(&user_uid);
                } else if edge.r#type == 3 {
                    if let Ok(val) = serde_json::from_slice::<Value>(&edge.content) {
                        let list: Vec<String> = val
                            .pointer("/rotation_settings/saas_record_uid_list")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect();
                        if list.is_empty() {
                            active_saas_by_user.remove(&user_uid);
                        } else {
                            active_saas_by_user.insert(user_uid, list);
                        }
                    }
                }
            }

            for (user_uid, saas_uids) in active_saas_by_user {
                for saas_uid in saas_uids {
                    if let Some(rot_map) = rotations_by_uid.get_mut(&saas_uid) {
                        let arr = rot_map
                            .entry("user_uids".to_string())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Some(vec_u) = arr.as_array_mut() {
                            if !vec_u.iter().any(|v| v.as_str() == Some(user_uid.as_str())) {
                                vec_u.push(Value::String(user_uid.clone()));
                            }
                        }
                    }
                }
            }
        }
    }

    // Legacy ScopedArtifactRecord fallback
    if let Some(ref fuid) = clean_folder {
        let legacy =
            discover_scoped_artifact_records(keeper, Some(fuid), Some(manifest_name)).await?;
        for r in legacy {
            match r.resource_type.as_str() {
                "saas_rotation_config" if !seen_uids.contains(&r.keeper_uid) => {
                    rotations_by_uid.insert(r.keeper_uid.clone(), r.payload);
                }
                "saas_rotation_binding" => {
                    seen_binding_refs.insert(r.uid_ref.clone());
                    bindings.push(Value::Object(r.payload));
                }
                _ => {}
            }
        }
    }

    let rotations: Vec<Value> = rotations_by_uid.into_values().map(Value::Object).collect();
    let _ = seen_binding_refs;
    Ok(json!({ "rotations": rotations, "bindings": bindings }))
}

async fn apply_saas_rotation(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let clean_folder = if let Some(f) = folder_uid.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = sync_vault_records_scoped(keeper, Some(f)).await?;
        Some(f.to_string())
    } else {
        None
    };

    let changes = all_plan_changes(plan);
    let mut outcomes = Vec::new();
    let mut resolved_saas_uids: HashMap<String, String> = HashMap::new();

    if !dry_run {
        let (existing_recs, _) = sync_vault_records_scoped(keeper, clean_folder.as_deref()).await?;
        for rec in &existing_recs {
            if let Some(parsed) = parse_native_saas_record(rec, Some(&plan.manifest_name)) {
                if let Some(uref) = parsed.get("uid_ref").and_then(Value::as_str) {
                    resolved_saas_uids.insert(uref.to_string(), rec.uid.clone());
                }
                resolved_saas_uids.insert(rec.title.clone(), rec.uid.clone());
            }
        }
    }

    for change in &changes {
        let mut extra = Map::new();
        if let Some(ref tf) = clean_folder {
            extra.insert("folder_uid".to_string(), Value::String(tf.clone()));
        }
        if dry_run {
            let action = match change.kind {
                ChangeKind::Noop | ChangeKind::Skip => "noop",
                other => other.as_str(),
            };
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                action,
                true,
                Some(extra),
            ));
            continue;
        }

        match (change.kind, change.resource_type.as_str()) {
            (ChangeKind::Conflict, _) => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                Some(extra),
            )),
            (ChangeKind::Noop | ChangeKind::Skip, _) => {
                if let (Some(uref), Some(kuid)) =
                    (change.uid_ref.as_deref(), change.keeper_uid.as_deref())
                {
                    if !kuid.is_empty() {
                        resolved_saas_uids.insert(uref.to_string(), kuid.to_string());
                    }
                }
                outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    false,
                    Some(extra),
                ));
            }
            (ChangeKind::Create | ChangeKind::Update, "saas_rotation_config") => {
                let effective_manifest = change
                    .manifest_name
                    .as_deref()
                    .unwrap_or(&plan.manifest_name);
                let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);
                let title = change
                    .after
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&change.title);

                let (saas_type, active_str, custom_params, inline_secret) =
                    extract_saas_config_fields(&change.after);
                let resolved_secret = match inline_secret {
                    Some(s) => Some(s),
                    None => {
                        resolve_secret_from_after(
                            keeper,
                            &change.after,
                            &["password", "api_key", "api_secret", "client_secret", "secret", "token"],
                        )
                        .await?
                    }
                };

                let (clean_after, _) = strip_secret_fields_for_notes(&change.after);
                let notes_json = serde_json::to_string(&Value::Object(clean_after))
                    .map_err(|e| KmError::capability(format!("serialize SaaS notes: {e}"), None))?;
                let now = utc_timestamp();
                let marker = encode_marker(
                    uid_ref_str,
                    effective_manifest,
                    "saas_rotation_config",
                    Some(&now),
                );
                let marker_json = serialize_marker(&marker);

                let record_uid = if change.kind == ChangeKind::Create {
                    let build_create = |rt: &str| {
                        let mut b = keeper
                            .vault()
                            .records()
                            .create()
                            .title(title)
                            .record_type(rt)
                            .notes(&notes_json)
                            .set_custom_field_value(
                                "text",
                                "SaaS Type",
                                Value::String(saas_type.clone()),
                            )
                            .set_custom_field_value(
                                "text",
                                "Active",
                                Value::String(active_str.clone()),
                            )
                            .set_custom_field_value(
                                "text",
                                NATIVE_MANIFEST_MARKER_LABEL,
                                Value::String(marker_json.clone()),
                            );
                        if let Some(ref tf) = clean_folder {
                            b = b.folder(tf);
                        }
                        if let Some(ref sec) = resolved_secret {
                            b = b.password(sec.clone());
                        }
                        for (k, v) in &custom_params {
                            b = b.set_custom_field_value("text", k.clone(), Value::String(v.clone()));
                        }
                        b
                    };

                    match build_create("saasConfiguration").save().await {
                        Ok(created) => {
                            extra.insert(
                                "record_type".to_string(),
                                Value::String("saasConfiguration".to_string()),
                            );
                            created.uid
                        }
                        Err(err) if is_record_type_fallback_error(&err) => {
                            let created = build_create("login").save().await.map_err(sdk_err)?;
                            extra.insert(
                                "record_type".to_string(),
                                Value::String("login".to_string()),
                            );
                            created.uid
                        }
                        Err(err) => return Err(sdk_err(err)),
                    }
                } else {
                    let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                        KmError::capability(
                            format!("SaaS rotation update '{}' missing keeper_uid", uid_ref_str),
                            None,
                        )
                    })?;
                    let mut b = keeper
                        .vault()
                        .records()
                        .update(kuid)
                        .title(title)
                        .notes(&notes_json)
                        .set_custom_field_value("text", "SaaS Type", Value::String(saas_type))
                        .set_custom_field_value("text", "Active", Value::String(active_str))
                        .set_custom_field_value(
                            "text",
                            NATIVE_MANIFEST_MARKER_LABEL,
                            Value::String(marker_json),
                        );
                    if let Some(sec) = resolved_secret {
                        b = b.password(sec);
                    }
                    for (k, v) in custom_params {
                        b = b.set_custom_field_value("text", k, Value::String(v));
                    }
                    b.save().await.map_err(sdk_err)?;
                    kuid.to_string()
                };

                resolved_saas_uids.insert(uid_ref_str.to_string(), record_uid.clone());
                resolved_saas_uids.insert(title.to_string(), record_uid.clone());

                if let (Some(u_uid), Some(cfg_uid)) = (
                    extract_saas_pam_user_uid(&change.after),
                    extract_saas_pam_config_uid(&change.after, doc),
                ) {
                    write_pam_saas_dag_binding(
                        keeper,
                        &u_uid,
                        &cfg_uid,
                        std::slice::from_ref(&record_uid),
                        false,
                    )
                    .await?;
                    extra.insert("pam_dag_linked".to_string(), Value::Bool(true));
                }

                outcomes.push(make_outcome(
                    change,
                    record_uid,
                    change.kind.as_str(),
                    false,
                    Some(extra),
                ));
            }
            (ChangeKind::Delete, "saas_rotation_config") => {
                let kuid = change.keeper_uid.as_deref().ok_or_else(|| {
                    KmError::capability("SaaS rotation delete missing keeper_uid", None)
                })?;
                if let (Some(u_uid), Some(cfg_uid)) = (
                    extract_saas_pam_user_uid(&change.before),
                    extract_saas_pam_config_uid(&change.before, doc),
                ) {
                    write_pam_saas_dag_binding(keeper, &u_uid, &cfg_uid, &[], true).await?;
                }
                keeper
                    .vault()
                    .records()
                    .delete(kuid)
                    .await
                    .map_err(sdk_err)?;
                outcomes.push(make_outcome(change, kuid, "delete", false, Some(extra)));
            }
            (ChangeKind::Create | ChangeKind::Update, "saas_rotation_binding") => {
                let user_opt = extract_saas_pam_user_uid(&change.after);
                let cfg_opt = extract_saas_pam_config_uid(&change.after, doc);
                let rot_leaf = change
                    .after
                    .get("rotation_uid_ref")
                    .or_else(|| change.after.get("saas_config_uid"))
                    .and_then(Value::as_str)
                    .map(strip_cross_manifest_ref)
                    .unwrap_or("");
                let saas_rec_uid = resolved_saas_uids
                    .get(rot_leaf)
                    .cloned()
                    .unwrap_or_else(|| rot_leaf.to_string());

                if let (Some(u_uid), Some(cfg_uid)) = (user_opt, cfg_opt) {
                    if !saas_rec_uid.is_empty() {
                        write_pam_saas_dag_binding(
                            keeper,
                            &u_uid,
                            &cfg_uid,
                            std::slice::from_ref(&saas_rec_uid),
                            false,
                        )
                        .await?;
                        extra.insert("pam_dag_linked".to_string(), Value::Bool(true));
                        if clean_folder.is_some() {
                            let art_uid = apply_single_artifact_change(
                                keeper,
                                clean_folder.as_deref(),
                                &plan.manifest_name,
                                change,
                            )
                            .await?;
                            outcomes.push(make_outcome(
                                change,
                                art_uid,
                                change.kind.as_str(),
                                false,
                                Some(extra),
                            ));
                        } else {
                            outcomes.push(make_outcome(
                                change,
                                format!("{u_uid}:{saas_rec_uid}"),
                                change.kind.as_str(),
                                false,
                                Some(extra),
                            ));
                        }
                        continue;
                    }
                }

                let art_uid = apply_single_artifact_change(
                    keeper,
                    clean_folder.as_deref(),
                    &plan.manifest_name,
                    change,
                )
                .await?;
                outcomes.push(make_outcome(
                    change,
                    art_uid,
                    change.kind.as_str(),
                    false,
                    Some(extra),
                ));
            }
            (ChangeKind::Delete, "saas_rotation_binding") => {
                if let (Some(u_uid), Some(cfg_uid)) = (
                    extract_saas_pam_user_uid(&change.before),
                    extract_saas_pam_config_uid(&change.before, doc),
                ) {
                    write_pam_saas_dag_binding(keeper, &u_uid, &cfg_uid, &[], true).await?;
                }
                if let Some(kuid) = change
                    .keeper_uid
                    .as_deref()
                    .filter(|s| !s.is_empty() && !s.contains(':'))
                {
                    if clean_folder.is_some() {
                        let rec_scope = crate::write_gate::derive_provider_scope(
                            keeper,
                            clean_folder.as_deref(),
                            None,
                            false,
                        );
                        let rec = keeper
                            .vault()
                            .records()
                            .get(kuid)
                            .await
                            .map_err(sdk_err)?;
                        let rec_ev = crate::write_gate::ProviderWriteEvidence::from_sdk_record(
                            &rec_scope,
                            &rec,
                            "saas_rotation_binding",
                        );
                        let rec_intent = serde_json::json!({ "title": change.title });
                        crate::write_gate::execute_record_delete(
                            &rec_scope,
                            &rec_ev,
                            kuid,
                            Some(crate::write_gate::sdk_rev_to_i64(rec.revision)),
                            &rec_intent,
                            || async { keeper.vault().records().delete(kuid).await.map_err(sdk_err) },
                        )
                        .await?;
                    }
                    outcomes.push(make_outcome(change, kuid, "delete", false, Some(extra)));
                } else {
                    outcomes.push(make_outcome(
                        change,
                        change.keeper_uid.clone().unwrap_or_default(),
                        "delete",
                        false,
                        Some(extra),
                    ));
                }
            }
            (kind, rtype) => {
                return Err(KmError::capability(
                    format!("unsupported SaaS rotation action {} on {rtype}", kind.as_str()),
                    None,
                ));
            }
        }
    }

    Ok(outcomes)
}

// ----------------------------------------------------------------------------
// 4C. `keeper-privileged-access.v1` Native Gateway IdP (`rm-*`) + Fallback
// ----------------------------------------------------------------------------

const IDP_DIRECT_CONFIG_TYPES: &[&str] = &[
    "pamazureconfiguration",
    "pamoktaconfiguration",
    "pamdomainconfiguration",
    "pamawsconfiguration",
    "pamgcpconfiguration",
];

fn idp_user_id_field_label(record_type: &str) -> &'static str {
    match record_type.trim().to_ascii_lowercase().as_str() {
        "pamazureconfiguration" => "Azure User ID",
        "pamoktaconfiguration" => "Okta User ID",
        "pamdomainconfiguration" => "AD User ID",
        "pamawsconfiguration" => "AWS User ID",
        "pamgcpconfiguration" => "GCP User ID",
        _ => "IdP User ID",
    }
}

pub(crate) fn extract_privileged_access_config_uids(doc: &Value, plan: Option<&Plan>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut push_raw = |raw: &str| {
        let cleaned = raw
            .trim()
            .strip_prefix("keeper-vault:records:")
            .map(str::trim)
            .unwrap_or_else(|| strip_cross_manifest_ref(raw));
        if !cleaned.is_empty() && !out.iter().any(|c| c == cleaned) {
            out.push(cleaned.to_string());
        }
    };

    for k in ["pam_configuration_uid_ref", "pam_config_uid", "_pam_config_uid"] {
        if let Some(s) = doc.get(k).and_then(Value::as_str) {
            push_raw(s);
        }
    }
    for block in ["users", "groups", "group_memberships"] {
        for item in doc
            .get(block)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(m) = item.as_object() {
                for k in ["pam_configuration_uid_ref", "pam_config_uid", "_pam_config_uid"] {
                    if let Some(s) = m.get(k).and_then(Value::as_str) {
                        push_raw(s);
                    }
                }
            }
        }
    }
    if let Some(p) = plan {
        for ch in &p.changes {
            for map in [&ch.after, &ch.before] {
                for k in ["_pam_config_uid", "pam_config_uid", "pam_configuration_uid_ref"] {
                    if let Some(s) = map.get(k).and_then(Value::as_str) {
                        push_raw(s);
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn encrypt_idp_field(val: &str, record_key: &[u8; 32]) -> Result<String, KmError> {
    let cipher = keeper_crypto::encrypt_aes_v2(val.as_bytes(), record_key)
        .map_err(|e| KmError::capability(format!("IdP AES-256-GCM field encrypt failed: {e}"), None))?;
    Ok(BASE64.encode(cipher))
}

pub(crate) fn build_idp_gateway_action_bytes(action: &str, inputs: Value) -> Result<Vec<u8>, KmError> {
    let inputs_obj = match inputs {
        Value::Object(m) => Value::Object(m),
        _ => json!({}),
    };
    let conv_id = encode_base64url(&generate_keeper_uid_bytes());
    serde_json::to_vec(&json!({
        "action": action,
        "is_scheduled": false,
        "inputs": inputs_obj,
        "conversationId": conv_id,
    }))
    .map_err(|e| KmError::capability(format!("encode Gateway IdP action '{action}': {e}"), None))
}

pub(crate) fn parse_idp_gateway_response(
    raw_json: &str,
    record_key: &[u8; 32],
    fallback_key: Option<&[u8; 32]>,
) -> Result<Value, KmError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Ok(json!({}));
    }
    if trimmed.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
        return Err(KmError::capability(
            format!(
                "Gateway IdP response exceeded {} byte limit",
                km_schema::DEFAULT_MAX_MANIFEST_BYTES
            ),
            None,
        ));
    }
    km_schema::check_json_nesting_depth(trimmed, km_schema::DEFAULT_MAX_PARSE_DEPTH).map_err(
        |e| KmError::capability(format!("Gateway IdP response outer nesting rejected: {e}"), None),
    )?;
    let outer: Value = serde_json::from_str(trimmed).map_err(|e| {
        KmError::capability(
            format!("Gateway IdP response invalid outer JSON: {}", redact_str(&e.to_string())),
            None,
        )
    })?;
    let envelope: Value = match outer.get("payload") {
        Some(Value::String(s)) => {
            let s_trim = s.trim();
            if s_trim.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
                return Err(KmError::capability(
                    format!(
                        "Gateway IdP payload exceeded {} byte limit",
                        km_schema::DEFAULT_MAX_MANIFEST_BYTES
                    ),
                    None,
                ));
            }
            km_schema::check_json_nesting_depth(s_trim, km_schema::DEFAULT_MAX_PARSE_DEPTH)
                .map_err(|e| {
                    KmError::capability(
                        format!("Gateway IdP payload nesting rejected: {e}"),
                        None,
                    )
                })?;
            serde_json::from_str(s_trim).map_err(|e| {
                KmError::capability(
                    format!("Gateway IdP response invalid payload JSON: {}", redact_str(&e.to_string())),
                    None,
                )
            })?
        }
        Some(v @ Value::Object(_)) => v.clone(),
        _ => outer,
    };

    let is_ok = envelope
        .get("is_ok")
        .or_else(|| envelope.get("isOk"))
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !is_ok {
        let msg = envelope
            .get("message")
            .or_else(|| envelope.get("error"))
            .or_else(|| envelope.pointer("/data/error"))
            .or_else(|| envelope.pointer("/data/message"))
            .and_then(Value::as_str)
            .unwrap_or("Gateway IdP action failed");
        return Err(KmError::capability(
            format!("Gateway IdP error: {}", redact_str(msg)),
            Some("verify PAM configuration, gateway permissions, and IdP credentials".to_string()),
        ));
    }

    let data_node = envelope.get("data").cloned().unwrap_or(Value::Null);
    let inner_b64_opt = data_node
        .get("data")
        .and_then(Value::as_str)
        .or_else(|| data_node.as_str());

    if let Some(b64_str) = inner_b64_opt {
        let b64_trimmed = b64_str.trim();
        if b64_trimmed.is_empty() || b64_trimmed.eq_ignore_ascii_case("no groups found.") {
            return Ok(json!([]));
        }
        if km_schema::check_json_nesting_depth(b64_trimmed, km_schema::DEFAULT_MAX_PARSE_DEPTH)
            .is_ok()
        {
            if let Ok(direct_json) = serde_json::from_str::<Value>(b64_trimmed) {
                return Ok(direct_json);
            }
        }
        let cipher = BASE64
            .decode(b64_trimmed)
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64_trimmed.trim_end_matches('=')))
            .map_err(|e| {
                KmError::capability(format!("Gateway IdP ciphertext base64 decode failed: {e}"), None)
            })?;
        let plain = Zeroizing::new(
            keeper_crypto::decrypt_aes_v2(&cipher, record_key)
                .or_else(|e1| match fallback_key {
                    Some(fk) => keeper_crypto::decrypt_aes_v2(&cipher, fk),
                    None => Err(e1),
                })
                .map_err(|e| {
                    KmError::capability(format!("Gateway IdP AES-256-GCM decrypt failed: {e}"), None)
                })?,
        );
        if plain.is_empty() {
            return Ok(json!({}));
        }
        if plain.len() > km_schema::DEFAULT_MAX_MANIFEST_BYTES {
            return Err(KmError::capability(
                format!(
                    "Gateway IdP decrypted JSON exceeded {} byte limit",
                    km_schema::DEFAULT_MAX_MANIFEST_BYTES
                ),
                None,
            ));
        }
        let plain_str = std::str::from_utf8(&plain).map_err(|e| {
            KmError::capability(format!("Gateway IdP decrypted payload not UTF-8: {e}"), None)
        })?;
        km_schema::check_json_nesting_depth(plain_str, km_schema::DEFAULT_MAX_PARSE_DEPTH)
            .map_err(|e| {
                KmError::capability(
                    format!("Gateway IdP decrypted JSON nesting rejected: {e}"),
                    None,
                )
            })?;
        return serde_json::from_slice::<Value>(&plain).map_err(|e| {
            KmError::capability(
                format!("Gateway IdP decrypted JSON parse failed: {}", redact_str(&e.to_string())),
                None,
            )
        });
    }

    if let Some(inner_val) = data_node.get("data") {
        return Ok(inner_val.clone());
    }
    Ok(data_node)
}

fn unwrap_session_wrapped_key_32(
    ps: &ProtoSession,
    encrypted_key: &[u8],
    key_type: i32,
) -> Option<Zeroizing<[u8; 32]>> {
    let raw = Zeroizing::new(match key_type {
        1 => keeper_crypto::decrypt_aes_v1(encrypted_key, &ps.data_key).ok()?,
        2 => {
            let rsa = ps.user_rsa_priv.as_ref()?;
            keeper_crypto::decrypt_rsa(encrypted_key, rsa.as_slice()).ok()?
        }
        3 => keeper_crypto::decrypt_aes_v2(encrypted_key, &ps.data_key).ok()?,
        4 => {
            let ec = ps.user_ec_priv.as_ref()?;
            keeper_crypto::decrypt_ec(encrypted_key, ec.as_slice()).ok()?
        }
        _ => keeper_crypto::decrypt_aes_v2(encrypted_key, &ps.data_key)
            .or_else(|_| keeper_crypto::decrypt_aes_v1(encrypted_key, &ps.data_key))
            .ok()?,
    });
    if raw.len() != 32 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&raw[..32]);
    Some(out)
}

fn extract_record_key_from_sync(
    ps: &ProtoSession,
    resp: &keeper_api::proto::vault::SyncDownResponse,
    target_uid_bytes: &[u8],
) -> Option<Zeroizing<[u8; 32]>> {
    if let Some(meta) = resp
        .record_meta_data
        .iter()
        .find(|m| m.record_uid == target_uid_bytes)
    {
        if let Some(k) = unwrap_session_wrapped_key_32(ps, &meta.record_key, meta.record_key_type) {
            return Some(k);
        }
    }
    for sfr in resp
        .shared_folder_records
        .iter()
        .filter(|r| r.record_uid == target_uid_bytes)
    {
        let Some(sf) = resp
            .shared_folders
            .iter()
            .find(|s| s.shared_folder_uid == sfr.shared_folder_uid)
        else {
            continue;
        };
        let Some(sf_key) = unwrap_session_wrapped_key_32(ps, &sf.shared_folder_key, sf.key_type) else {
            continue;
        };
        let dec = Zeroizing::new(
            match keeper_crypto::decrypt_aes_v2(&sfr.record_key, &sf_key)
                .or_else(|_| keeper_crypto::decrypt_aes_v1(&sfr.record_key, &sf_key))
            {
                Ok(b) => b,
                Err(_) => continue,
            },
        );
        if dec.len() == 32 {
            let mut out = Zeroizing::new([0u8; 32]);
            out.copy_from_slice(&dec[..32]);
            return Some(out);
        }
    }
    None
}

struct IdpGatewayContext {
    config_uid: String,
    idp_config_uid: Option<String>,
    idp_user_id_label: &'static str,
    record_key: Zeroizing<[u8; 32]>,
    idp_record_key: Option<Zeroizing<[u8; 32]>>,
    gateway_uid_bytes: Vec<u8>,
}

async fn resolve_idp_gateway_context(
    keeper: &Keeper,
    ps: &ProtoSession,
    config_uid: &str,
) -> Result<IdpGatewayContext, KmError> {
    let config_uid_bytes = decode_base64url(config_uid).map_err(|e| {
        KmError::capability(
            format!("invalid PAM configuration UID '{config_uid}': {e}"),
            Some("verify pam_configuration_uid_ref / pam_config_uid".to_string()),
        )
    })?;

    let cfg_rec = keeper.vault().records().get(config_uid).await.map_err(|e| {
        KmError::capability(
            format!(
                "PAM configuration record '{config_uid}' not found or inaccessible: {}",
                redact_str(&e.to_string())
            ),
            Some("verify PAM configuration UID and shared-folder permissions".to_string()),
        )
    })?;

    let explicit_idp_uid = record_custom_field_str(&cfg_rec, "identityProviderUid")
        .map(strip_cross_manifest_ref)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let cfg_rtype_lc = cfg_rec.record_type.trim().to_ascii_lowercase();
    let idp_config_uid = explicit_idp_uid.or_else(|| {
        IDP_DIRECT_CONFIG_TYPES
            .contains(&cfg_rtype_lc.as_str())
            .then(|| config_uid.to_string())
    });

    let mut label_rtype = cfg_rec.record_type.clone();
    if let Some(ref idp_uid) = idp_config_uid {
        if idp_uid != config_uid {
            if let Ok(idp_rec) = keeper.vault().records().get(idp_uid).await {
                label_rtype = idp_rec.record_type;
            }
        }
    }
    let idp_user_id_label = idp_user_id_field_label(&label_rtype);

    let sync_resp = VaultClient::new(&ps.transport)
        .sync_down_all_pages(ps.session_token.as_slice(), None)
        .await
        .map_err(|e| api_err("vault/sync_down", e))?;

    let record_key = extract_record_key_from_sync(ps, &sync_resp, &config_uid_bytes).ok_or_else(
        || {
            KmError::capability(
                format!("could not unwrap 32-byte record_key for PAM configuration '{config_uid}'"),
                Some("verify caller has record/shared-folder key access to the PAM configuration".to_string()),
            )
        },
    )?;

    let idp_record_key = idp_config_uid
        .as_deref()
        .filter(|u| *u != config_uid)
        .and_then(|u| decode_base64url(u).ok())
        .and_then(|b| extract_record_key_from_sync(ps, &sync_resp, &b));

    let gw_client = GatewayClient::new(&ps.transport);
    let bound_ctrl = gw_client
        .get_configuration_controller(ps.session_token.as_slice(), &config_uid_bytes)
        .await
        .ok()
        .map(|r| r.controller_uid)
        .filter(|b| !b.is_empty());

    let router_client = RouterClient::with_deployment(ps.transport.router_deployment());
    let online = router_client
        .get_online_controllers(&ps.server, ps.session_token.as_slice(), ps.server_key_id)
        .await
        .map_err(|e| {
            KmError::capability(
                format!(
                    "failed to query online PAM Gateways for '{config_uid}': {}",
                    redact_str(&e.to_string())
                ),
                Some("verify Keeper Router connectivity and PAM Gateway status".to_string()),
            )
        })?;

    let gateway_uid_bytes = if let Some(ctrl_bytes) = bound_ctrl {
        let is_online = online.iter().any(|c| c.controller_uid == ctrl_bytes);
        if !is_online {
            let gw_str = encode_base64url(&ctrl_bytes);
            return Err(KmError::capability(
                format!(
                    "PAM Gateway '{gw_str}' bound to configuration '{config_uid}' is offline"
                ),
                Some("start the Keeper PAM Gateway service and retry".to_string()),
            ));
        }
        ctrl_bytes
    } else {
        return Err(KmError::capability(
            format!(
                "configuration '{config_uid}' has no bound PAM Gateway controller; refusing arbitrary online gateway fallback"
            ),
            Some("bind an explicit Keeper PAM Gateway to the PAM configuration".to_string()),
        ));
    };

    Ok(IdpGatewayContext {
        config_uid: config_uid.to_string(),
        idp_config_uid,
        idp_user_id_label,
        record_key,
        idp_record_key,
        gateway_uid_bytes,
    })
}

async fn dispatch_idp_gateway_action(
    ps: &ProtoSession,
    ctx: &IdpGatewayContext,
    action: &str,
    mut inputs: Map<String, Value>,
) -> Result<Value, KmError> {
    inputs.insert(
        "configurationUid".to_string(),
        Value::String(ctx.config_uid.clone()),
    );
    if let Some(ref idp_uid) = ctx.idp_config_uid {
        inputs
            .entry("idpConfigUid".to_string())
            .or_insert_with(|| Value::String(idp_uid.clone()));
    }
    let payload_bytes = build_idp_gateway_action_bytes(action, Value::Object(inputs))?;
    let router_client = RouterClient::with_deployment(ps.transport.router_deployment());
    let raw_resp = router_client
        .send_controller_message(
            &ps.server,
            ps.session_token.as_slice(),
            ps.server_key_id,
            &ctx.gateway_uid_bytes,
            0, // CMT_GENERAL
            &payload_bytes,
            30_000,
        )
        .await
        .map_err(|e| {
            KmError::capability(
                format!(
                    "Gateway IdP action '{action}' transport failed: {}",
                    redact_str(&e.to_string())
                ),
                Some("verify Keeper PAM Gateway connectivity and IdP plugin support".to_string()),
            )
        })?;
    parse_idp_gateway_response(
        &raw_resp,
        &ctx.record_key,
        ctx.idp_record_key.as_deref(),
    )
}

fn collect_idp_group_rows(val: &Value) -> Vec<Map<String, Value>> {
    if let Some(arr) = val.as_array() {
        return arr.iter().filter_map(Value::as_object).cloned().collect();
    }
    if let Some(obj) = val.as_object() {
        for key in ["groups", "rows", "result", "data", "items"] {
            if let Some(sub) = obj.get(key) {
                if let Some(arr) = sub.as_array() {
                    return arr.iter().filter_map(Value::as_object).cloned().collect();
                }
                if let Some(sub_obj) = sub.as_object() {
                    return sub_obj.values().filter_map(Value::as_object).cloned().collect();
                }
            }
        }
        if obj.values().all(Value::is_object) {
            return obj.values().filter_map(Value::as_object).cloned().collect();
        }
    }
    Vec::new()
}

fn idp_extract_user_name(v: &Value) -> Option<String> {
    if let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty()) {
        return Some(s.to_string());
    }
    let m = v.as_object()?;
    for k in [
        "principal",
        "username",
        "userPrincipalName",
        "user",
        "login",
        "email",
        "name",
        "idp_user_id",
        "id",
    ] {
        if let Some(s) = m.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()) {
            return Some(s.to_string());
        }
    }
    None
}

async fn discover_privileged_access(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let config_uids = extract_privileged_access_config_uids(doc, None);
    if config_uids.is_empty() {
        let fuid = require_folder_uid(folder_uid, "keeper-privileged-access.v1")?;
        let recs = discover_scoped_artifact_records(keeper, Some(fuid), Some(manifest_name)).await?;
        let mut users = Vec::new();
        let mut groups = Vec::new();
        let mut memberships = Vec::new();
        for r in recs {
            match r.resource_type.as_str() {
                "privileged_user" => users.push(Value::Object(r.payload)),
                "privileged_group" => groups.push(Value::Object(r.payload)),
                "privileged_group_membership" => memberships.push(Value::Object(r.payload)),
                _ => {}
            }
        }
        return Ok(json!({
            "users": users,
            "groups": groups,
            "group_memberships": memberships,
        }));
    }

    let default_cfg = config_uids.first().cloned().unwrap_or_default();
    let mut desired_user_refs: HashMap<(String, String), (String, Map<String, Value>)> = HashMap::new();
    let mut user_principal_by_leaf: HashMap<String, (String, String)> = HashMap::new();
    for item in doc.get("users").and_then(Value::as_array).into_iter().flatten() {
        let Some(m) = item.as_object() else { continue };
        let uref = m.get("uid_ref").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let princ = m
            .get("principal")
            .and_then(Value::as_str)
            .unwrap_or(&uref)
            .trim()
            .to_string();
        let u_cfg = m
            .get("pam_configuration_uid_ref")
            .or_else(|| m.get("pam_config_uid"))
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_cfg)
            .to_string();
        if !uref.is_empty() {
            user_principal_by_leaf.insert(
                strip_cross_manifest_ref(&uref).to_string(),
                (princ.clone(), u_cfg.clone()),
            );
        }
        if !princ.is_empty() && !u_cfg.is_empty() {
            desired_user_refs.insert(
                (u_cfg, princ.to_ascii_lowercase()),
                (if uref.is_empty() { princ } else { uref }, m.clone()),
            );
        }
    }

    let mut desired_group_refs: HashMap<String, (String, Map<String, Value>)> = HashMap::new();
    let mut group_name_by_leaf: HashMap<String, String> = HashMap::new();
    for item in doc.get("groups").and_then(Value::as_array).into_iter().flatten() {
        let Some(m) = item.as_object() else { continue };
        let gref = m.get("uid_ref").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let gname = m
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(&gref)
            .trim()
            .to_string();
        if !gref.is_empty() {
            group_name_by_leaf.insert(strip_cross_manifest_ref(&gref).to_string(), gname.clone());
        }
        if !gname.is_empty() {
            desired_group_refs.insert(
                gname.to_ascii_lowercase(),
                (if gref.is_empty() { gname } else { gref }, m.clone()),
            );
        }
    }

    #[allow(clippy::type_complexity)]
    let mut desired_membership_refs: HashMap<(String, String, String), (String, Map<String, Value>)> =
        HashMap::new();
    for item in doc
        .get("group_memberships")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(m) = item.as_object() else { continue };
        let mref = m.get("uid_ref").and_then(Value::as_str).unwrap_or("").trim().to_string();
        let u_leaf = m
            .get("user_uid_ref")
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .unwrap_or("");
        let g_leaf = m
            .get("group_uid_ref")
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .unwrap_or("");
        let (princ, u_cfg) = user_principal_by_leaf
            .get(u_leaf)
            .cloned()
            .unwrap_or_else(|| (u_leaf.to_string(), default_cfg.clone()));
        let gname = group_name_by_leaf
            .get(g_leaf)
            .cloned()
            .unwrap_or_else(|| g_leaf.to_string());
        if !u_cfg.is_empty() && !princ.is_empty() && !gname.is_empty() {
            desired_membership_refs.insert(
                (
                    u_cfg,
                    princ.to_ascii_lowercase(),
                    gname.to_ascii_lowercase(),
                ),
                (mref, m.clone()),
            );
        }
    }

    // Index managed `pamUser` records in vault so `keeper_uid` + `idp_user_id` merge cleanly
    let (vault_recs, _) = sync_vault_records_scoped(keeper, folder_uid).await?;
    let mut managed_pam_users_by_princ: HashMap<String, (String, Option<String>)> = HashMap::new();
    for rec in &vault_recs {
        let Some(marker) = extract_record_manifest_marker(rec) else {
            continue;
        };
        if marker.get("resource_type").and_then(Value::as_str) != Some("privileged_user") {
            continue;
        }
        let m_man = marker.get("manifest").and_then(Value::as_str).unwrap_or("");
        if !m_man.is_empty() && m_man.trim_end_matches(".v1") != manifest_name.trim_end_matches(".v1")
        {
            continue;
        }
        let idp_id = rec
            .custom_fields
            .iter()
            .find(|cf| cf.label.to_ascii_lowercase().ends_with("user id"))
            .and_then(|cf| cf.first_value_str())
            .map(str::to_string);
        let princ_key = rec
            .login
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&rec.title)
            .trim()
            .to_ascii_lowercase();
        managed_pam_users_by_princ.insert(princ_key, (rec.uid.clone(), idp_id.clone()));
        if let Some(uref) = marker.get("uid_ref").and_then(Value::as_str) {
            managed_pam_users_by_princ
                .insert(uref.trim().to_ascii_lowercase(), (rec.uid.clone(), idp_id));
        }
    }

    let ps = ProtoSession::from_keeper(keeper)?;
    let mut users_by_key: BTreeMap<(String, String), Map<String, Value>> = BTreeMap::new();
    let mut groups_by_key: BTreeMap<(String, String), Map<String, Value>> = BTreeMap::new();
    let mut memberships_by_key: BTreeMap<(String, String, String), Map<String, Value>> =
        BTreeMap::new();

    let upsert_idp_user = |users_map: &mut BTreeMap<(String, String), Map<String, Value>>,
                           cfg: &str,
                           username: &str,
                           src_obj: Option<&Map<String, Value>>| {
        let key = (cfg.to_string(), username.to_ascii_lowercase());
        if users_map.contains_key(&key) {
            return;
        }
        let desired_hit = desired_user_refs.get(&key);
        let uref = desired_hit
            .map(|(r, _)| r.clone())
            .unwrap_or_else(|| username.to_string());
        let mut row = Map::new();
        if let Some((_, dm)) = desired_hit {
            if let Some(p) = dm.get("provider").and_then(Value::as_str) {
                row.insert("provider".to_string(), Value::String(p.to_string()));
            }
            if let Some(en) = dm.get("enabled").and_then(Value::as_bool) {
                row.insert("enabled".to_string(), Value::Bool(en));
            }
        }
        row.insert("uid_ref".to_string(), Value::String(uref.clone()));
        row.insert("principal".to_string(), Value::String(username.to_string()));
        row.insert(
            "pam_configuration_uid_ref".to_string(),
            Value::String(cfg.to_string()),
        );
        row.insert(
            "_artifact_resource_type".to_string(),
            Value::String("privileged_user".to_string()),
        );
        let vault_hit = managed_pam_users_by_princ
            .get(&username.to_ascii_lowercase())
            .or_else(|| managed_pam_users_by_princ.get(&uref.to_ascii_lowercase()));
        if let Some((rec_uid, v_idp)) = vault_hit {
            row.insert("keeper_uid".to_string(), Value::String(rec_uid.clone()));
            row.insert("record_uid".to_string(), Value::String(rec_uid.clone()));
            if let Some(id_s) = v_idp {
                row.insert("idp_user_id".to_string(), Value::String(id_s.clone()));
            }
        } else if let Some(so) = src_obj {
            for k in ["keeper_uid", "record_uid", "user_record_uid", "id", "userId", "idp_user_id"] {
                if let Some(s) = so.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()) {
                    row.entry("keeper_uid".to_string())
                        .or_insert_with(|| Value::String(s.to_string()));
                    if matches!(k, "id" | "userId" | "idp_user_id") {
                        row.entry("idp_user_id".to_string())
                            .or_insert_with(|| Value::String(s.to_string()));
                    }
                }
            }
        }
        users_map.insert(key, row);
    };

    for cfg_uid in &config_uids {
        let ctx = resolve_idp_gateway_context(keeper, &ps, cfg_uid).await?;
        let mut inputs = Map::new();
        inputs.insert("includeUsers".to_string(), Value::Bool(true));
        let decoded = dispatch_idp_gateway_action(&ps, &ctx, "rm-group-list", inputs).await?;

        if let Some(top_users) = decoded.get("users").and_then(Value::as_array) {
            for u_val in top_users {
                if let Some(uname) = idp_extract_user_name(u_val) {
                    upsert_idp_user(&mut users_by_key, cfg_uid, &uname, u_val.as_object());
                }
            }
        }

        for grow in collect_idp_group_rows(&decoded) {
            let group_name = ["name", "group", "group_name", "displayName", "group_id", "id"]
                .into_iter()
                .find_map(|k| grow.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("")
                .to_string();
            let group_id = ["group_id", "groupId", "id", "keeper_uid"]
                .into_iter()
                .find_map(|k| grow.get(k).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("")
                .to_string();
            if group_name.is_empty() && group_id.is_empty() {
                continue;
            }
            let effective_gname = if group_name.is_empty() {
                group_id.clone()
            } else {
                group_name.clone()
            };
            let g_desired = desired_group_refs.get(&effective_gname.to_ascii_lowercase());
            let group_ref = g_desired
                .map(|(r, _)| r.clone())
                .unwrap_or_else(|| effective_gname.clone());
            let gkey = (cfg_uid.clone(), effective_gname.to_ascii_lowercase());
            groups_by_key.entry(gkey).or_insert_with(|| {
                let mut gout = Map::new();
                if let Some((_, dm)) = g_desired {
                    if let Some(p) = dm.get("provider").and_then(Value::as_str) {
                        gout.insert("provider".to_string(), Value::String(p.to_string()));
                    }
                    if let Some(en) = dm.get("enabled").and_then(Value::as_bool) {
                        gout.insert("enabled".to_string(), Value::Bool(en));
                    }
                }
                gout.insert("uid_ref".to_string(), Value::String(group_ref.clone()));
                gout.insert("name".to_string(), Value::String(effective_gname.clone()));
                gout.insert(
                    "pam_configuration_uid_ref".to_string(),
                    Value::String(cfg_uid.clone()),
                );
                gout.insert(
                    "_artifact_resource_type".to_string(),
                    Value::String("privileged_group".to_string()),
                );
                if !group_id.is_empty() {
                    gout.insert("group_id".to_string(), Value::String(group_id.clone()));
                    gout.insert("keeper_uid".to_string(), Value::String(group_id.clone()));
                }
                gout
            });

            let members_opt = grow
                .get("users")
                .or_else(|| grow.get("members"))
                .or_else(|| grow.get("usernames"))
                .and_then(Value::as_array);
            let Some(members) = members_opt else {
                continue;
            };
            for member in members {
                let Some(username) = idp_extract_user_name(member) else {
                    continue;
                };
                upsert_idp_user(&mut users_by_key, cfg_uid, &username, member.as_object());

                let mkey = (
                    cfg_uid.clone(),
                    username.to_ascii_lowercase(),
                    effective_gname.to_ascii_lowercase(),
                );
                if memberships_by_key.contains_key(&mkey) {
                    continue;
                }
                let user_ref = desired_user_refs
                    .get(&(cfg_uid.clone(), username.to_ascii_lowercase()))
                    .map(|(r, _)| r.clone())
                    .unwrap_or_else(|| username.clone());
                let m_desired = desired_membership_refs.get(&mkey);
                let m_uid_ref = m_desired
                    .map(|(r, _)| r.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("{user_ref}:{group_ref}"));
                let full_u_ref = m_desired
                    .and_then(|(_, dm)| dm.get("user_uid_ref").and_then(Value::as_str))
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if user_ref.starts_with("keeper-privileged-access:users:") {
                            user_ref.clone()
                        } else {
                            format!("keeper-privileged-access:users:{user_ref}")
                        }
                    });
                let full_g_ref = m_desired
                    .and_then(|(_, dm)| dm.get("group_uid_ref").and_then(Value::as_str))
                    .map(str::to_string)
                    .unwrap_or_else(|| {
                        if group_ref.starts_with("keeper-privileged-access:groups:") {
                            group_ref.clone()
                        } else {
                            format!("keeper-privileged-access:groups:{group_ref}")
                        }
                    });

                let gid_or_name = if group_id.is_empty() {
                    effective_gname.as_str()
                } else {
                    group_id.as_str()
                };
                let mut mout = Map::new();
                mout.insert("uid_ref".to_string(), Value::String(m_uid_ref));
                mout.insert("user_uid_ref".to_string(), Value::String(full_u_ref));
                mout.insert("group_uid_ref".to_string(), Value::String(full_g_ref));
                mout.insert(
                    "pam_configuration_uid_ref".to_string(),
                    Value::String(cfg_uid.clone()),
                );
                mout.insert("username".to_string(), Value::String(username.clone()));
                mout.insert("_resolved_principal".to_string(), Value::String(username.clone()));
                mout.insert("principal".to_string(), Value::String(username.clone()));
                mout.insert("group".to_string(), Value::String(effective_gname.clone()));
                mout.insert(
                    "_resolved_group_name".to_string(),
                    Value::String(effective_gname.clone()),
                );
                mout.insert("group_name".to_string(), Value::String(effective_gname.clone()));
                if !group_id.is_empty() {
                    mout.insert("group_id".to_string(), Value::String(group_id.clone()));
                }
                mout.insert(
                    "keeper_uid".to_string(),
                    Value::String(format!("{gid_or_name}:{username}")),
                );
                mout.insert(
                    "_artifact_resource_type".to_string(),
                    Value::String("privileged_group_membership".to_string()),
                );
                memberships_by_key.insert(mkey, mout);
            }
        }
    }

    Ok(json!({
        "users": users_by_key.into_values().map(Value::Object).collect::<Vec<_>>(),
        "groups": groups_by_key.into_values().map(Value::Object).collect::<Vec<_>>(),
        "group_memberships": memberships_by_key.into_values().map(Value::Object).collect::<Vec<_>>(),
    }))
}

async fn apply_privileged_access_native(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let clean_folder = folder_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let default_cfg = extract_privileged_access_config_uids(doc, Some(plan))
        .into_iter()
        .next();

    let changes = all_plan_changes(plan);
    let mut outcomes = Vec::new();

    if dry_run {
        for change in &changes {
            if change.kind == ChangeKind::Conflict {
                outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    true,
                    None,
                ));
                continue;
            }
            if change.resource_type == "privileged_group" {
                let mut extra = Map::new();
                extra.insert(
                    "reason".to_string(),
                    Value::String(
                        "no gateway verb for standalone group creation; manage memberships"
                            .to_string(),
                    ),
                );
                outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    true,
                    Some(extra),
                ));
                continue;
            }
            let action = match change.kind {
                ChangeKind::Noop | ChangeKind::Skip => "noop",
                other => other.as_str(),
            };
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                action,
                true,
                None,
            ));
        }
        return Ok(outcomes);
    }

    let ps = ProtoSession::from_keeper(keeper)?;
    let (vault_recs, _) = sync_vault_records_scoped(keeper, clean_folder.as_deref()).await?;
    let mut ctx_cache: HashMap<String, IdpGatewayContext> = HashMap::new();
    let mut group_id_cache: HashMap<(String, String), String> = HashMap::new();

    for change in &changes {
        if change.kind == ChangeKind::Conflict {
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                None,
            ));
            continue;
        }
        if matches!(change.kind, ChangeKind::Noop | ChangeKind::Skip) {
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                None,
            ));
            continue;
        }
        if change.resource_type == "privileged_group" {
            let mut extra = Map::new();
            extra.insert(
                "reason".to_string(),
                Value::String(
                    "no gateway verb for standalone group creation; manage memberships".to_string(),
                ),
            );
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                Some(extra),
            ));
            continue;
        }

        let cfg_uid = ["_pam_config_uid", "pam_config_uid", "pam_configuration_uid_ref"]
            .into_iter()
            .find_map(|k| {
                change
                    .after
                    .get(k)
                    .or_else(|| change.before.get(k))
                    .and_then(Value::as_str)
                    .map(strip_cross_manifest_ref)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
            .or_else(|| default_cfg.clone())
            .ok_or_else(|| {
                KmError::capability(
                    format!(
                        "missing pam_config_uid for privileged-access change '{}'",
                        change.uid_ref.as_deref().unwrap_or(&change.title)
                    ),
                    Some("set pam_configuration_uid_ref on the manifest or user".to_string()),
                )
            })?;

        if !ctx_cache.contains_key(&cfg_uid) {
            let resolved_ctx = resolve_idp_gateway_context(keeper, &ps, &cfg_uid).await?;
            ctx_cache.insert(cfg_uid.clone(), resolved_ctx);
        }
        let ctx = ctx_cache.get(&cfg_uid).expect("cached IdpGatewayContext");

        match (change.kind, change.resource_type.as_str()) {
            (ChangeKind::Create, "privileged_user") => {
                let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);
                let principal = change
                    .after
                    .get("principal")
                    .or_else(|| change.after.get("username"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&change.title)
                    .trim()
                    .to_string();

                let mut inputs = Map::new();
                inputs.insert(
                    "user".to_string(),
                    Value::String(encrypt_idp_field(&principal, &ctx.record_key)?),
                );
                if let Some(em) = change
                    .after
                    .get("email")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    inputs.insert(
                        "email".to_string(),
                        Value::String(encrypt_idp_field(em.trim(), &ctx.record_key)?),
                    );
                }
                if let Some(dn) = change
                    .after
                    .get("display_name")
                    .or_else(|| change.after.get("name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                {
                    inputs.insert("displayName".to_string(), Value::String(dn.trim().to_string()));
                }

                let resp = dispatch_idp_gateway_action(&ps, ctx, "rm-create-user", inputs).await?;
                let idp_user_id = ["userId", "idp_user_id", "id", "objectId"]
                    .into_iter()
                    .find_map(|k| {
                        resp.get(k)
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                    });
                let returned_pw: Option<Zeroizing<String>> = ["password", "tempPassword", "temporaryPassword"]
                    .into_iter()
                    .find_map(|k| {
                        resp.get(k)
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(|s| Zeroizing::new(s.to_string()))
                    });

                let effective_manifest = change
                    .manifest_name
                    .as_deref()
                    .unwrap_or(&plan.manifest_name);
                let now = utc_timestamp();
                let marker = encode_marker(
                    uid_ref_str,
                    effective_manifest,
                    "privileged_user",
                    Some(&now),
                );
                let marker_str = serialize_marker(&marker);
                let (mut clean_after, _) = strip_secret_fields_for_notes(&change.after);
                if let Some(ref id_val) = idp_user_id {
                    clean_after.insert("idp_user_id".to_string(), Value::String(id_val.clone()));
                }
                let notes_json = serde_json::to_string(&Value::Object(clean_after))
                    .unwrap_or_else(|_| "{}".to_string());

                let build_user_rec = |rtype: &str| {
                    let mut b = keeper
                        .vault()
                        .records()
                        .create()
                        .title(&principal)
                        .record_type(rtype)
                        .username(&principal)
                        .notes(&notes_json)
                        .set_custom_field_value(
                            "text",
                            NATIVE_MANIFEST_MARKER_LABEL,
                            Value::String(marker_str.clone()),
                        );
                    if let Some(ref tf) = clean_folder {
                        b = b.folder(tf);
                    }
                    if let Some(ref pw) = returned_pw {
                        b = b.password(pw.as_str());
                    }
                    if let Some(ref id_val) = idp_user_id {
                        b = b.set_custom_field_value(
                            "text",
                            ctx.idp_user_id_label,
                            Value::String(id_val.clone()),
                        );
                    }
                    b
                };

                let created_rec = match build_user_rec("pamUser").save().await {
                    Ok(r) => r,
                    Err(err) if is_record_type_fallback_error(&err) => {
                        build_user_rec("login").save().await.map_err(sdk_err)?
                    }
                    Err(err) => return Err(sdk_err(err)),
                };
                drop(returned_pw);

                let mut extra = Map::new();
                extra.insert(
                    "pam_config_uid".to_string(),
                    Value::String(ctx.config_uid.clone()),
                );
                if let Some(id_val) = idp_user_id {
                    extra.insert("idp_user_id".to_string(), Value::String(id_val));
                }
                outcomes.push(make_outcome(
                    change,
                    created_rec.uid,
                    "create",
                    false,
                    Some(extra),
                ));
            }
            (ChangeKind::Update, "privileged_user") => {
                let uid_ref_str = change.uid_ref.as_deref().unwrap_or(&change.title);
                let kuid = change.keeper_uid.clone().unwrap_or_default();
                if decode_base64url(&kuid).is_ok_and(|b| b.len() == 16) {
                    let (clean_after, _) = strip_secret_fields_for_notes(&change.after);
                    let notes_json = serde_json::to_string(&Value::Object(clean_after))
                        .unwrap_or_else(|_| "{}".to_string());
                    let now = utc_timestamp();
                    let marker = encode_marker(
                        uid_ref_str,
                        change
                            .manifest_name
                            .as_deref()
                            .unwrap_or(&plan.manifest_name),
                        "privileged_user",
                        Some(&now),
                    );
                    keeper
                        .vault()
                        .records()
                        .update(&kuid)
                        .notes(&notes_json)
                        .set_custom_field_value(
                            "text",
                            NATIVE_MANIFEST_MARKER_LABEL,
                            Value::String(serialize_marker(&marker)),
                        )
                        .save()
                        .await
                        .map_err(sdk_err)?;
                }
                outcomes.push(make_outcome(change, kuid, "update", false, None));
            }
            (ChangeKind::Delete, "privileged_user") => {
                let principal = change
                    .before
                    .get("principal")
                    .or_else(|| change.after.get("principal"))
                    .or_else(|| change.before.get("username"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&change.title)
                    .trim()
                    .to_string();

                let mut inputs = Map::new();
                inputs.insert(
                    "user".to_string(),
                    Value::String(encrypt_idp_field(&principal, &ctx.record_key)?),
                );
                inputs.insert("force".to_string(), Value::Bool(true));
                let _ = dispatch_idp_gateway_action(&ps, ctx, "rm-delete-user", inputs).await?;

                let mut managed_rec_uid = change
                    .keeper_uid
                    .as_deref()
                    .filter(|u| decode_base64url(u).is_ok_and(|b| b.len() == 16))
                    .map(str::to_string);
                if managed_rec_uid.is_none() {
                    managed_rec_uid = vault_recs.iter().find_map(|r| {
                        let m = extract_record_manifest_marker(r)?;
                        if m.get("resource_type").and_then(Value::as_str) != Some("privileged_user")
                        {
                            return None;
                        }
                        let matches_princ = r
                            .login
                            .as_deref()
                            .is_some_and(|l| l.eq_ignore_ascii_case(&principal))
                            || r.title.eq_ignore_ascii_case(&principal);
                        matches_princ.then(|| r.uid.clone())
                    });
                }
                if let Some(ref ruid) = managed_rec_uid {
                    let existing = keeper
                        .vault()
                        .records()
                        .get(ruid)
                        .await
                        .map_err(sdk_err)?;
                    if !existing.owner {
                        return Err(KmError::Ownership {
                            reason: format!(
                                "refusing privileged_user sidecar delete on '{ruid}': current session is not the native record owner"
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: None,
                        });
                    }
                    keeper
                        .vault()
                        .records()
                        .delete(ruid)
                        .await
                        .map_err(sdk_err)?;
                }
                outcomes.push(make_outcome(
                    change,
                    managed_rec_uid.unwrap_or(principal),
                    "delete",
                    false,
                    None,
                ));
            }
            (ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete, "privileged_group_membership") => {
                let src = if change.kind == ChangeKind::Delete && !change.before.is_empty() {
                    &change.before
                } else {
                    &change.after
                };
                let username = ["_resolved_principal", "principal", "username"]
                    .into_iter()
                    .find_map(|k| {
                        src.get(k)
                            .or_else(|| change.after.get(k))
                            .or_else(|| change.before.get(k))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| {
                        KmError::capability(
                            format!(
                                "privileged_group_membership '{}' missing resolved user principal",
                                change.uid_ref.as_deref().unwrap_or(&change.title)
                            ),
                            None,
                        )
                    })?
                    .to_string();

                let raw_group = ["group_id", "_resolved_group_name", "group", "group_name"]
                    .into_iter()
                    .find_map(|k| {
                        src.get(k)
                            .or_else(|| change.after.get(k))
                            .or_else(|| change.before.get(k))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .ok_or_else(|| {
                        KmError::capability(
                            format!(
                                "privileged_group_membership '{}' missing resolved groupId/name",
                                change.uid_ref.as_deref().unwrap_or(&change.title)
                            ),
                            None,
                        )
                    })?
                    .to_string();

                // Resolve human group name to IdP `groupId` if not yet cached
                let gcache_key = (cfg_uid.clone(), raw_group.to_ascii_lowercase());
                if !group_id_cache.contains_key(&gcache_key) {
                    let mut list_in = Map::new();
                    list_in.insert("includeUsers".to_string(), Value::Bool(false));
                    if let Ok(glist) =
                        dispatch_idp_gateway_action(&ps, ctx, "rm-group-list", list_in).await
                    {
                        for gr in collect_idp_group_rows(&glist) {
                            let gn = ["name", "group", "group_name", "displayName"]
                                .into_iter()
                                .find_map(|k| gr.get(k).and_then(Value::as_str).map(str::trim))
                                .unwrap_or("");
                            let gid = ["group_id", "groupId", "id"]
                                .into_iter()
                                .find_map(|k| gr.get(k).and_then(Value::as_str).map(str::trim))
                                .unwrap_or("");
                            if !gn.is_empty() && !gid.is_empty() {
                                group_id_cache.insert(
                                    (cfg_uid.clone(), gn.to_ascii_lowercase()),
                                    gid.to_string(),
                                );
                            }
                        }
                    }
                }
                let group_id = group_id_cache
                    .get(&gcache_key)
                    .cloned()
                    .unwrap_or_else(|| raw_group.clone());

                let gw_action = if change.kind == ChangeKind::Delete {
                    "rm-remove-user-from-group"
                } else {
                    "rm-add-user-to-group"
                };
                let mut inputs = Map::new();
                inputs.insert(
                    "user".to_string(),
                    Value::String(encrypt_idp_field(&username, &ctx.record_key)?),
                );
                inputs.insert("groupId".to_string(), Value::String(group_id.clone()));
                let _ = dispatch_idp_gateway_action(&ps, ctx, gw_action, inputs).await?;

                outcomes.push(make_outcome(
                    change,
                    format!("{group_id}:{username}"),
                    change.kind.as_str(),
                    false,
                    None,
                ));
            }
            (kind, rtype) => {
                return Err(KmError::capability(
                    format!("unsupported privileged-access action {} on {rtype}", kind.as_str()),
                    None,
                ));
            }
        }
    }

    Ok(outcomes)
}

async fn apply_vault_backed_slice4(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    if family == "keeper-email.v1" {
        let clean_folder = folder_uid
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let changes = all_plan_changes(plan);
        if dry_run {
            return Ok(changes
                .iter()
                .map(|change| {
                    let mut extra = Map::new();
                    if let Some(ref tf) = clean_folder {
                        extra.insert("folder_uid".to_string(), Value::String(tf.clone()));
                    }
                    let action = match change.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    };
                    make_outcome(
                        change,
                        change.keeper_uid.clone().unwrap_or_default(),
                        action,
                        true,
                        Some(extra),
                    )
                })
                .collect());
        }
        if clean_folder.is_some() {
            let _ = sync_vault_records_scoped(keeper, clean_folder.as_deref()).await?;
        }
        let mut outcomes = Vec::new();
        for change in &changes {
            let mut extra = Map::new();
            if let Some(ref tf) = clean_folder {
                extra.insert("folder_uid".to_string(), Value::String(tf.clone()));
            }
            match change.kind {
                ChangeKind::Conflict => outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "conflict",
                    false,
                    Some(extra),
                )),
                ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                    change,
                    change.keeper_uid.clone().unwrap_or_default(),
                    "noop",
                    false,
                    Some(extra),
                )),
                ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete => {
                    let uid = apply_native_email_change(
                        keeper,
                        clean_folder.as_deref(),
                        &plan.manifest_name,
                        change,
                    )
                    .await?;
                    outcomes.push(make_outcome(
                        change,
                        uid,
                        change.kind.as_str(),
                        false,
                        Some(extra),
                    ));
                }
            }
        }
        return Ok(outcomes);
    }

    if family == "keeper-saas-rotation.v1" {
        return apply_saas_rotation(keeper, folder_uid, doc, plan, dry_run).await;
    }

    if family == "keeper-privileged-access.v1"
        && !extract_privileged_access_config_uids(doc, Some(plan)).is_empty()
    {
        return apply_privileged_access_native(keeper, folder_uid, doc, plan, dry_run).await;
    }

    let target_folder = require_folder_uid(folder_uid, family)?;
    let changes = all_plan_changes(plan);
    let mut outcomes = Vec::new();
    for change in &changes {
        let mut extra = Map::new();
        extra.insert(
            "folder_uid".to_string(),
            Value::String(target_folder.to_string()),
        );
        if dry_run {
            let action = match change.kind {
                ChangeKind::Noop | ChangeKind::Skip => "noop",
                other => other.as_str(),
            };
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                action,
                true,
                Some(extra),
            ));
            continue;
        }
        match change.kind {
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                Some(extra),
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                Some(extra),
            )),
            ChangeKind::Create | ChangeKind::Update | ChangeKind::Delete => {
                let uid = apply_single_artifact_change(
                    keeper,
                    Some(target_folder),
                    &plan.manifest_name,
                    change,
                )
                .await?;
                outcomes.push(make_outcome(
                    change,
                    uid,
                    change.kind.as_str(),
                    false,
                    Some(extra),
                ));
            }
        }
    }
    Ok(outcomes)
}

// ============================================================================
// 5. Compliance Evidence Families (`compliance-bundle.v1`, `cmmc-profile.v1`,
//    `dora-profile.v1`, `continuous-evidence-stream.v1`)
// ============================================================================

const EVIDENCE_INDEX_FILE: &str = ".km-evidence-index.json";

const FORBIDDEN_REPO_WRITE_SEGMENTS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".bzr",
    "node_modules",
    "bower_components",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    ".tox",
    ".nox",
    ".npm",
    ".yarn",
    ".pnpm-store",
    ".husky",
    ".githooks",
    ".vscode",
    ".idea",
    ".devcontainer",
    ".cargo",
    ".gradle",
    ".m2",
    ".terraform",
    ".terragrunt-cache",
];

const FORBIDDEN_REPO_WRITE_FILENAMES: &[&str] = &[
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".envrc",
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pypirc",
    ".netrc",
    ".gitmodules",
    ".gitattributes",
    ".pre-commit-config.yaml",
    "sitecustomize.py",
    "usercustomize.py",
    "conftest.py",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "makefile",
    "gnumakefile",
    "rakefile",
    "justfile",
    "taskfile.yml",
    "taskfile.yaml",
    "cargo.toml",
    "cargo.lock",
    "build.rs",
    "pytest.ini",
    "app.py",
];

fn is_invisible_or_format_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00A0}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{1680}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{2000}'..='\u{200F}'
                | '\u{2028}'..='\u{202F}'
                | '\u{205F}'..='\u{206F}'
                | '\u{3000}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
        )
}

fn normalize_guard_segment(raw: &str) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&c| !is_invisible_or_format_char(c))
        .collect();
    km_core::migrate_and_gen::unicode_casefold_nfkc(&filtered)
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_string()
}

fn find_samefile_protected<'a>(path: &Path, protected_names: &[&'a str]) -> Option<&'a str> {
    let parent = path.parent()?;
    for &name in protected_names {
        let candidate = parent.join(name);
        if km_core::boundaries::fs::same_file_identity_nofollow(path, &candidate) {
            return Some(name);
        }
    }
    None
}

fn is_windows_reserved_device_name(norm: &str) -> bool {
    km_schema::is_windows_reserved_device_name(norm)
}

fn resolve_safe_workdir_subpath(workdir: &Path, raw_rel: &str) -> Result<PathBuf, KmError> {
    if let Some(bad) = raw_rel.chars().find(|&c| is_invisible_or_format_char(c)) {
        return Err(KmError::manifest(format!(
            "compliance output path must not contain control or invisible character U+{:04X}",
            bad as u32
        )));
    }
    if raw_rel.contains(':') {
        return Err(KmError::manifest(format!(
            "compliance output path '{raw_rel}' must not contain ':' (Windows ADS / drive syntax forbidden)"
        )));
    }
    let trimmed = raw_rel.trim().trim_end_matches('/');
    let rel = Path::new(if trimmed.is_empty() { "." } else { trimmed });
    if rel.is_absolute() {
        return Err(KmError::manifest(format!(
            "compliance output path '{raw_rel}' must be relative to workdir"
        )));
    }
    let mut cur = workdir.to_path_buf();
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                let norm = normalize_guard_segment(&seg_str);
                if is_windows_reserved_device_name(&norm) {
                    return Err(KmError::manifest(format!(
                        "compliance output path '{raw_rel}' uses reserved Windows device name '{seg_str}'"
                    )));
                }
                if FORBIDDEN_REPO_WRITE_SEGMENTS.contains(&norm.as_str()) {
                    return Err(KmError::manifest(format!(
                        "compliance output path '{raw_rel}' targets forbidden segment '{seg_str}'"
                    )));
                }
                segments.push(norm);
                cur.push(seg);
                if let Ok(meta) = km_core::boundaries::fs::stat_nofollow(&cur) {
                    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                        return Err(KmError::manifest(format!(
                            "compliance output path '{}' traverses a symlink",
                            cur.display()
                        )));
                    }
                    if let Some(alias) =
                        find_samefile_protected(&cur, FORBIDDEN_REPO_WRITE_SEGMENTS)
                    {
                        return Err(KmError::manifest(format!(
                            "compliance output path '{raw_rel}' aliases forbidden segment '{alias}'"
                        )));
                    }
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(KmError::manifest(format!(
                    "compliance output path '{raw_rel}' must not escape workdir"
                )));
            }
        }
    }
    if let Some(leaf_norm) = segments.last() {
        if FORBIDDEN_REPO_WRITE_FILENAMES.contains(&leaf_norm.as_str()) {
            return Err(KmError::manifest(format!(
                "compliance output path '{raw_rel}' targets forbidden filename '{leaf_norm}'"
            )));
        }
        if let Some(alias) = find_samefile_protected(&cur, FORBIDDEN_REPO_WRITE_FILENAMES) {
            return Err(KmError::manifest(format!(
                "compliance output path '{raw_rel}' aliases forbidden filename '{alias}'"
            )));
        }
    }
    Ok(cur)
}

fn resolve_safe_compliance_output_dir(workdir: &Path, raw_rel: &str) -> Result<PathBuf, KmError> {
    let resolved = resolve_safe_workdir_subpath(workdir, raw_rel)?;
    if resolved == workdir {
        return Err(KmError::manifest(format!(
            "compliance output_dir '{raw_rel}' must be a subdirectory, not workdir root"
        )));
    }
    Ok(resolved)
}

fn resolve_safe_evidence_file(out_dir: &Path, raw_rel: &str) -> Result<PathBuf, KmError> {
    let resolved = resolve_safe_workdir_subpath(out_dir, raw_rel)?;
    if resolved == out_dir {
        return Err(KmError::manifest(format!(
            "compliance evidence_file '{raw_rel}' must name a .json file, not output_dir root"
        )));
    }
    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            KmError::manifest(format!(
                "compliance evidence_file '{raw_rel}' must be a valid UTF-8 filename"
            ))
        })?;
    let lower = normalize_guard_segment(file_name);
    if !lower.ends_with(".json") {
        return Err(KmError::manifest(format!(
            "compliance evidence_file '{raw_rel}' must end with '.json'"
        )));
    }
    if lower == EVIDENCE_INDEX_FILE
        || find_samefile_protected(&resolved, &[EVIDENCE_INDEX_FILE]).is_some()
    {
        return Err(KmError::manifest(format!(
            "compliance evidence_file '{raw_rel}' must not overwrite '{EVIDENCE_INDEX_FILE}'"
        )));
    }
    Ok(resolved)
}

fn compliance_output_dir_raw<'a>(family: &str, doc: &'a Value) -> &'a str {
    match family {
        "compliance-bundle.v1" => doc
            .get("output_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("compliance-evidence/"),
        "cmmc-profile.v1" => doc
            .get("evidence_output_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("cmmc-evidence/"),
        "dora-profile.v1" => doc
            .pointer("/reporting/output_dir")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("dora-evidence/"),
        "continuous-evidence-stream.v1" => doc
            .pointer("/storage/prefix")
            .or_else(|| doc.get("output_dir"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("keeper-manifest-evidence/"),
        _ => "compliance-evidence/",
    }
}

fn sanitize_evidence_filename(raw: &str) -> String {
    let base: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = base.trim_matches('.');
    let stem = if trimmed.is_empty() {
        "evidence"
    } else {
        trimmed
    };
    if stem.ends_with(".json") {
        stem.to_string()
    } else {
        format!("{stem}.json")
    }
}

async fn load_evidence_index(out_dir: &Path) -> Map<String, Value> {
    let Ok(idx_path) = resolve_safe_workdir_subpath(out_dir, EVIDENCE_INDEX_FILE) else {
        return Map::new();
    };
    km_schema::read_file_nofollow_bounded(&idx_path, 4 * 1024 * 1024, "evidence index")
        .ok()
        .filter(|s| {
            km_schema::check_json_nesting_depth(s, km_schema::DEFAULT_MAX_PARSE_DEPTH).is_ok()
        })
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn upsert_index_row(arr: &mut Vec<Value>, uid_ref: &str, row: Map<String, Value>) {
    arr.retain(|v| {
        v.as_object()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            != Some(uid_ref)
    });
    arr.push(Value::Object(row));
}

fn remove_index_row(arr: &mut Vec<Value>, uid_ref: &str) {
    arr.retain(|v| {
        v.as_object()
            .and_then(|m| m.get("uid_ref"))
            .and_then(Value::as_str)
            != Some(uid_ref)
    });
}

async fn discover_compliance_family(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
    workdir: &Path,
) -> Result<Value, KmError> {
    let raw_dir = compliance_output_dir_raw(family, doc);
    let out_dir = resolve_safe_compliance_output_dir(workdir, raw_dir)?;
    let idx = load_evidence_index(&out_dir).await;
    let vec_at = |key: &str| -> Vec<Value> {
        idx.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };

    match family {
        "compliance-bundle.v1" => {
            let mut attestations = vec_at("attestation_records");
            if folder_uid.is_some() {
                let vault_recs =
                    discover_scoped_artifact_records(keeper, folder_uid, Some(manifest_name))
                        .await?;
                for r in vault_recs {
                    if r.resource_type == "compliance_attestation_record" {
                        upsert_index_row(&mut attestations, &r.uid_ref, r.payload);
                    }
                }
            }
            Ok(json!({
                "controls": vec_at("controls"),
                "attestation_records": attestations,
                "frameworks": vec_at("frameworks"),
            }))
        }
        "cmmc-profile.v1" | "dora-profile.v1" => Ok(json!({
            "controls": vec_at("controls"),
        })),
        "continuous-evidence-stream.v1" => Ok(json!({
            "entries": vec_at("entries"),
            "frameworks": vec_at("frameworks"),
        })),
        _ => Ok(json!({})),
    }
}

pub(crate) use km_core::domains_remaining::extract_ces_webhook_config;

fn is_loopback_url_host(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(d)) => {
            d.trim_end_matches('.').eq_ignore_ascii_case("localhost")
        }
        None => false,
    }
}

pub(crate) fn validate_ces_https_webhook_url(raw: &str) -> Result<String, KmError> {
    let parsed = validate_webhook_url(raw)?;
    let allow_local = std::env::var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK")
        .ok()
        .as_deref()
        == Some("1");
    if parsed.scheme() != "https" && !(allow_local && is_loopback_url_host(&parsed)) {
        return Err(KmError::manifest(format!(
            "continuous-evidence-stream.v1 webhook URL must use https:// (got '{}://')",
            parsed.scheme()
        )));
    }
    Ok(parsed.to_string())
}

fn is_non_admin_audit_alert_error(err: &keeper_sdk::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::InvalidCredentials | ErrorKind::SessionExpired
    ) {
        return false;
    }
    if matches!(
        err.kind(),
        ErrorKind::NotEnterprise
            | ErrorKind::PermissionDenied
            | ErrorKind::AccessDenied
            | ErrorKind::FeatureNotAvailable
    ) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("not_an_enterprise")
        || msg.contains("access_denied")
        || msg.contains("permission")
        || msg.contains("privilege")
        || msg.contains("restricted")
        || msg.contains("forbidden")
        || msg.contains("run_reports")
}

fn should_delete_ces_audit_alert(
    plan: &Plan,
    ces_webhook: Option<&(String, Option<String>)>,
    changes: &[Change],
    entries: &[Value],
) -> (bool, bool) {
    let any_upsert = changes.iter().any(|c| {
        c.resource_type != "audit_alert"
            && matches!(c.kind, ChangeKind::Create | ChangeKind::Update)
    });
    let any_schedule_delete = changes.iter().any(|c| {
        c.kind == ChangeKind::Delete
            && matches!(
                c.resource_type.as_str(),
                "evidence_export_schedule" | "audit_alert"
            )
    });
    let should_delete_all = plan.allow_delete
        && ces_webhook.is_none()
        && any_schedule_delete
        && entries.is_empty()
        && !any_upsert;
    (should_delete_all, any_upsert)
}

async fn sync_ces_audit_alert_webhook(
    keeper: &Keeper,
    manifest_name: &str,
    doc: &Value,
    validated_webhook: Option<&(String, Option<String>)>,
    should_delete_all: bool,
    has_mutations: bool,
) -> Result<bool, KmError> {
    let alert_name = format!("km-ces:{manifest_name}");
    let alerts_api = keeper.enterprise().audit_alerts();

    if should_delete_all && validated_webhook.is_none() {
        let existing_list = match alerts_api.list().await {
            Ok(list) => list,
            Err(e) if is_non_admin_audit_alert_error(&e) => return Ok(false),
            Err(e) => return Err(sdk_err(e)),
        };
        let matching_alerts: Vec<_> = existing_list
            .into_iter()
            .filter(|a| a.name.eq_ignore_ascii_case(&alert_name))
            .collect();
        if matching_alerts.len() > 1 {
            let ids: Vec<String> = matching_alerts.iter().map(|a| a.id.to_string()).collect();
            return Err(KmError::Collision {
                reason: format!(
                    "ambiguous audit alert name '{alert_name}' matches {} alerts ({})",
                    ids.len(),
                    ids.join(", ")
                ),
                uid_ref: Some(format!("{manifest_name}.audit_alert")),
                next_action: Some("remove duplicate audit alerts before deleting".to_string()),
            });
        }
        let mut deleted_any = false;
        if let Some(alert) = matching_alerts.into_iter().next() {
            match alerts_api.delete(alert.id).await {
                Ok(()) => deleted_any = true,
                Err(e) if is_non_admin_audit_alert_error(&e) => return Ok(false),
                Err(e) => return Err(sdk_err(e)),
            }
        }
        return Ok(deleted_any);
    }

    let Some((webhook_url, webhook_token)) = validated_webhook else {
        return Ok(false);
    };

    let catalog = match alerts_api.list_event_types().await {
        Ok(c) => c,
        Err(e) if is_non_admin_audit_alert_error(&e) => return Ok(false),
        Err(e) => return Err(sdk_err(e)),
    };

    let catalog_names: HashSet<String> = catalog.iter().map(|t| t.name.clone()).collect();
    let explicit_raw_events: Vec<String> = ["event_types", "audit_events", "alert_events"]
        .into_iter()
        .find_map(|k| doc.get(k).and_then(Value::as_array))
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let explicit_events: Vec<String> = explicit_raw_events
        .iter()
        .filter(|s| catalog_names.is_empty() || catalog_names.contains(s.as_str()))
        .cloned()
        .collect();
    if !explicit_raw_events.is_empty() && explicit_events.is_empty() {
        return Err(KmError::manifest(
            "continuous-evidence-stream.v1 declared event_types/audit_events contain no recognized Keeper audit event types; refusing silent fallback",
        ));
    }

    let event_names = if !explicit_events.is_empty() {
        explicit_events
    } else {
        let critical: Vec<String> = catalog
            .iter()
            .filter(|t| t.critical)
            .take(25)
            .map(|t| t.name.clone())
            .collect();
        if !critical.is_empty() {
            critical
        } else {
            let fallback: Vec<String> = catalog.iter().take(10).map(|t| t.name.clone()).collect();
            if fallback.is_empty() {
                vec!["security_audit_alert".to_string()]
            } else {
                fallback
            }
        }
    };

    let recipient: AuditAlertRecipientInput = serde_json::from_value(json!({
        "name": alert_name,
        "email": Value::Null,
        "webhook_url": webhook_url,
        "webhook_token": webhook_token,
        "disabled": false,
    }))
    .map_err(|e| {
        KmError::capability(
            format!(
                "invalid continuous-evidence-stream audit alert recipient: {}",
                redact_str(&e.to_string())
            ),
            None,
        )
    })?;

    let input = AuditAlertInput {
        name: alert_name.clone(),
        event_names,
        recipients: vec![recipient],
        send_to_originator: false,
        frequency: AlertFrequency::EveryOccurrence,
    };

    let existing_list = match alerts_api.list().await {
        Ok(list) => list,
        Err(e) if is_non_admin_audit_alert_error(&e) => return Ok(false),
        Err(e) => return Err(sdk_err(e)),
    };

    let matching_alerts: Vec<_> = existing_list
        .into_iter()
        .filter(|a| a.name.eq_ignore_ascii_case(&alert_name))
        .collect();
    if matching_alerts.len() > 1 {
        let ids: Vec<String> = matching_alerts.iter().map(|a| a.id.to_string()).collect();
        return Err(KmError::capability(
            format!(
                "ambiguous audit alert name '{alert_name}' matches {} alerts ({})",
                ids.len(),
                ids.join(", ")
            ),
            Some("remove duplicate audit alerts before applying".to_string()),
        ));
    }
    if let Some(existing) = matching_alerts.into_iter().next() {
        let url_matches = existing
            .recipients
            .iter()
            .any(|r| r.webhook_url.as_deref() == Some(webhook_url.as_str()) && !r.disabled);
        if has_mutations || !existing.enabled || !url_matches || webhook_token.is_some() {
            match alerts_api.update(existing.id, input).await {
                Ok(()) => {}
                Err(e) if is_non_admin_audit_alert_error(&e) => return Ok(false),
                Err(e) => return Err(sdk_err(e)),
            }
            if !existing.enabled {
                if let Err(e) = alerts_api.set_enabled(existing.id, true).await {
                    if is_non_admin_audit_alert_error(&e) {
                        return Ok(false);
                    }
                    return Err(sdk_err(e));
                }
            }
        }
        Ok(true)
    } else {
        match alerts_api.create(input).await {
            Ok(_) => Ok(true),
            Err(e) if is_non_admin_audit_alert_error(&e) => Ok(false),
            Err(e) => Err(sdk_err(e)),
        }
    }
}

async fn apply_compliance_family(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: &Path,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let raw_dir = compliance_output_dir_raw(family, doc);
    let out_dir = resolve_safe_compliance_output_dir(workdir, raw_dir)?;
    let ces_webhook = if family == "continuous-evidence-stream.v1" {
        match extract_ces_webhook_config(doc) {
            Some((raw_url, tok)) => Some((validate_ces_https_webhook_url(&raw_url)?, tok)),
            None => None,
        }
    } else {
        None
    };
    let changes = all_plan_changes(plan);

    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                let mut extra = Map::new();
                extra.insert(
                    "output_dir".to_string(),
                    Value::String(out_dir.display().to_string()),
                );
                if family == "continuous-evidence-stream.v1" {
                    extra.insert("audit_alert_synced".to_string(), Value::Bool(false));
                }
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    Some(extra),
                )
            })
            .collect());
    }

    let audit = keeper.security_audit().report().await.map_err(sdk_err)?;
    let weak_summary: Vec<Value> = audit
        .weak_records
        .iter()
        .take(50)
        .map(|r| {
            json!({
                "uid": r.uid,
                "title": redact_str(&r.title),
                "rating": r.rating,
                "reuse_count": r.reuse_count,
            })
        })
        .collect();
    let audit_summary = redact_value(&json!({
        "score": audit.score,
        "label": audit.label,
        "total_records": audit.total_records,
        "strong": audit.strong,
        "weak": audit.weak,
        "reused": audit.reused,
        "two_factor": audit.two_factor,
        "weak_records": weak_summary,
    }));

    let enterprise_summary = match keeper.enterprise().info().await {
        Ok(info) => redact_value(&json!({
            "enterprise_name": redact_str(&info.enterprise_name),
            "is_distributor": info.is_distributor,
            "is_msp": info.is_msp,
            "node_count": info.node_count,
            "user_count": info.user_count,
            "team_count": info.team_count,
            "role_count": info.role_count,
        })),
        Err(_) => Value::Null,
    };

    km_core::boundaries::fs::create_dir_all_nofollow(&out_dir)
        .map_err(|e| KmError::capability(format!("create evidence dir failed: {e}"), None))?;

    let mut idx = load_evidence_index(&out_dir).await;
    let mut controls = idx
        .remove("controls")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut entries = idx
        .remove("entries")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut frameworks = idx
        .remove("frameworks")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();
    let mut attestations = idx
        .remove("attestation_records")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default();

    let mut outcomes = Vec::new();
    let mut deferred_audit_alert_changes: Vec<&Change> = Vec::new();
    for change in &changes {
        let uid_ref = change.uid_ref.as_deref().unwrap_or(&change.title);
        if change.kind == ChangeKind::Conflict {
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                None,
            ));
            continue;
        }
        if matches!(change.kind, ChangeKind::Noop | ChangeKind::Skip) {
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                None,
            ));
            continue;
        }
        if family == "continuous-evidence-stream.v1" && change.resource_type == "audit_alert" {
            deferred_audit_alert_changes.push(change);
            continue;
        }

        if change.resource_type == "compliance_attestation_record" {
            let kuid = apply_single_artifact_change(
                keeper,
                folder_uid,
                &plan.manifest_name,
                change,
            )
            .await?;
            if change.kind == ChangeKind::Delete {
                remove_index_row(&mut attestations, uid_ref);
            } else {
                let mut row = change.after.clone();
                row.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
                row.insert("keeper_uid".to_string(), Value::String(kuid.clone()));
                upsert_index_row(&mut attestations, uid_ref, row);
            }
            outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
            continue;
        }

        let rel_file = change
            .after
            .get("evidence_file")
            .or_else(|| change.before.get("evidence_file"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| sanitize_evidence_filename(uid_ref));
        let file_path = resolve_safe_evidence_file(&out_dir, &rel_file)?;
        if let Some(parent) = file_path.parent() {
            km_core::boundaries::fs::create_dir_all_nofollow(parent).map_err(|e| {
                KmError::capability(format!("create evidence subdir failed: {e}"), None)
            })?;
        }
        let artifact_uid = stable_uid(&format!("{family}:{}:{uid_ref}", plan.manifest_name));

        if change.kind == ChangeKind::Delete {
            match km_core::boundaries::fs::stat_nofollow(&file_path) {
                Ok(meta) if km_core::boundaries::fs::is_symlink_or_reparse(&meta) || !meta.is_file() => {
                    return Err(KmError::manifest(format!(
                        "refusing to delete symlink or non-regular compliance artifact '{}'",
                        file_path.display()
                    )));
                }
                Ok(_) => {
                    if let Err(err) = km_core::boundaries::fs::remove_file_nofollow(&file_path) {
                        // Tolerate missing file when cleaning up policy artifacts.
                        eprintln!(
                            "warning: artifact file cleanup failed: {}",
                            km_core::redact_str(&err.to_string())
                        );
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    eprintln!(
                        "warning: artifact file cleanup failed: {}",
                        km_core::redact_str(&err.to_string())
                    );
                }
            }
            remove_index_row(&mut controls, uid_ref);
            remove_index_row(&mut entries, uid_ref);
            remove_index_row(&mut frameworks, uid_ref);
            outcomes.push(make_outcome(change, artifact_uid, "delete", false, None));
        } else {
            let bundle = redact_value(&json!({
                "schema": family,
                "manifest": plan.manifest_name,
                "uid_ref": uid_ref,
                "resource_type": change.resource_type,
                "generated_at": utc_timestamp(),
                "item": change.after,
                "security_audit": audit_summary,
                "enterprise": enterprise_summary,
            }));
            let serialized = serde_json::to_vec_pretty(&bundle)
                .map_err(|e| KmError::capability(format!("encode evidence JSON: {e}"), None))?;
            {
                use std::io::Write;
                let mut f = km_schema::open_file_nofollow_write_0600(&file_path, "evidence JSON")?;
                f.write_all(&serialized)
                    .map_err(|e| KmError::capability(format!("write evidence JSON: {e}"), None))?;
            }

            let mut row = change.after.clone();
            row.insert("uid_ref".to_string(), Value::String(uid_ref.to_string()));
            row.insert("keeper_uid".to_string(), Value::String(artifact_uid.clone()));
            row.insert(
                "_artifact_resource_type".to_string(),
                Value::String(change.resource_type.clone()),
            );
            match change.resource_type.as_str() {
                "compliance_framework" | "evidence_framework" => {
                    upsert_index_row(&mut frameworks, uid_ref, row);
                }
                "evidence_export_schedule" => {
                    upsert_index_row(&mut entries, uid_ref, row);
                }
                _ => {
                    upsert_index_row(&mut controls, uid_ref, row);
                }
            }
            let mut extra = Map::new();
            extra.insert(
                "evidence_path".to_string(),
                Value::String(file_path.display().to_string()),
            );
            outcomes.push(make_outcome(
                change,
                artifact_uid,
                change.kind.as_str(),
                false,
                Some(extra),
            ));
        }
    }

    let updated_idx = json!({
        "controls": controls,
        "entries": entries,
        "frameworks": frameworks,
        "attestation_records": attestations,
    });
    let idx_path = resolve_safe_workdir_subpath(&out_dir, EVIDENCE_INDEX_FILE)?;
    let idx_bytes = serde_json::to_vec_pretty(&updated_idx)
        .map_err(|e| KmError::capability(format!("encode evidence index: {e}"), None))?;
    {
        use std::io::Write;
        let mut f = km_schema::open_file_nofollow_write_0600(&idx_path, "evidence index")?;
        f.write_all(&idx_bytes)
            .map_err(|e| KmError::capability(format!("write evidence index: {e}"), None))?;
    }

    if family == "continuous-evidence-stream.v1" {
        let (should_delete_all, any_upsert) =
            should_delete_ces_audit_alert(plan, ces_webhook.as_ref(), &changes, &entries);
        let audit_alert_synced = if ces_webhook.is_some() || should_delete_all {
            sync_ces_audit_alert_webhook(
                keeper,
                &plan.manifest_name,
                doc,
                ces_webhook.as_ref(),
                should_delete_all,
                any_upsert,
            )
            .await?
        } else {
            false
        };
        for change in deferred_audit_alert_changes {
            let action = if audit_alert_synced {
                change.kind.as_str()
            } else {
                "noop"
            };
            outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                action,
                false,
                None,
            ));
        }
        for outcome in &mut outcomes {
            outcome.details.insert(
                "audit_alert_synced".to_string(),
                Value::Bool(audit_alert_synced),
            );
        }
    }

    Ok(outcomes)
}

// ============================================================================
// 6. REST-Env AI Endpoints (`ai-token.v1` & `keeper-ai-policy.v1`)
// ============================================================================

fn has_ai_service_url_env() -> bool {
    std::env::var("KEEPER_AI_SERVICE_URL")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
}

fn strip_cross_manifest_ref(raw: &str) -> &str {
    let trimmed = raw.trim();
    km_core::canonical_ref::canonical_ref_key_if_known(trimmed).unwrap_or(trimmed)
}

fn extract_ai_policy_targets(m: &Map<String, Value>) -> (Option<String>, Vec<String>) {
    let res_uid = ["resource_uid", "resource_uid_ref", "record_uid", "record_uid_ref"]
        .into_iter()
        .find_map(|k| {
            m.get(k)
                .and_then(Value::as_str)
                .map(strip_cross_manifest_ref)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    let mut cfg_uids = Vec::new();
    let mut push_cfg = |s: &str| {
        let leaf = strip_cross_manifest_ref(s);
        if !leaf.is_empty() && !cfg_uids.iter().any(|c| c == leaf) {
            cfg_uids.push(leaf.to_string());
        }
    };
    for k in ["config_uid", "pam_configuration_uid_ref", "pam_config_uid_ref"] {
        if let Some(s) = m.get(k).and_then(Value::as_str) {
            push_cfg(s);
        }
    }
    if let Some(arr) = m
        .get("applies_to_pam_config_uid_refs")
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_cfg(s);
            }
        }
    }
    (res_uid, cfg_uids)
}

pub(crate) fn build_ai_policy_keeper_settings(m: &Map<String, Value>) -> (KeeperAiSettings, bool) {
    let mut risk_levels = KeeperAiRiskLevels {
        critical: Some(RiskTaggedConfig::default()),
        high: Some(RiskTaggedConfig::default()),
        medium: Some(RiskTaggedConfig::default()),
        low: Some(RiskTaggedConfig::default()),
    };
    let mut any_terminate = false;

    if let Some(rl) = m
        .get("risk_levels")
        .or_else(|| m.get("riskLevels"))
        .and_then(Value::as_object)
    {
        for (tier_key, slot) in [
            ("critical", &mut risk_levels.critical),
            ("high", &mut risk_levels.high),
            ("medium", &mut risk_levels.medium),
            ("low", &mut risk_levels.low),
        ] {
            if let Some(tm) = rl.get(tier_key).and_then(Value::as_object) {
                let term = tm
                    .get("ai_session_terminate")
                    .or_else(|| tm.get("aiSessionTerminate"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if term {
                    any_terminate = true;
                }
                let tags_obj = tm.get("tags").and_then(Value::as_object);
                let allow = tags_obj
                    .and_then(|t| t.get("allow"))
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                let deny = tags_obj
                    .and_then(|t| t.get("deny"))
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                *slot = Some(RiskTaggedConfig {
                    ai_session_terminate: term,
                    tags: RiskTags { allow, deny },
                });
            }
        }
    }

    if let Some(rules) = m.get("anomaly_rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(rm) = rule.as_object() else {
                continue;
            };
            let sens = rm
                .get("sensitivity")
                .and_then(Value::as_str)
                .unwrap_or("medium")
                .trim()
                .to_ascii_lowercase();
            let terminate = rm
                .get("actions")
                .and_then(Value::as_array)
                .is_some_and(|acts| {
                    acts.iter().filter_map(Value::as_str).any(|a| {
                        matches!(
                            a.trim().to_ascii_lowercase().as_str(),
                            "terminate" | "terminate_session" | "kill" | "disconnect"
                        )
                    })
                });
            if terminate {
                any_terminate = true;
            }
            let slot = match sens.as_str() {
                "critical" => &mut risk_levels.critical,
                "high" => &mut risk_levels.high,
                "low" => &mut risk_levels.low,
                _ => &mut risk_levels.medium,
            };
            let cfg = slot.get_or_insert_with(RiskTaggedConfig::default);
            if terminate {
                cfg.ai_session_terminate = true;
            }
        }
    }

    (
        KeeperAiSettings {
            version: "v1.0.0".to_string(),
            risk_levels,
            extra: Map::new(),
        },
        any_terminate,
    )
}

fn extract_ai_token_app_ref(m: &Map<String, Value>) -> Option<String> {
    [
        "ksm_app_uid",
        "application_uid",
        "app_uid",
        "ksm_app_uid_ref",
        "application_uid_ref",
        "app",
    ]
    .into_iter()
    .find_map(|k| {
        m.get(k)
            .and_then(Value::as_str)
            .map(strip_cross_manifest_ref)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    })
}

pub(crate) fn build_ksm_add_client_params(
    app: &str,
    client_name: &str,
    after: &Map<String, Value>,
) -> AddClientParams {
    let ttl_secs = after
        .get("ttl_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(900);
    let first_access_expires_in_min = ttl_secs.div_ceil(60).clamp(1, 1440) as u32;
    let access_expires_in_min = after
        .get("workload_identity")
        .and_then(Value::as_object)
        .and_then(|wi| wi.get("max_token_lifetime_seconds"))
        .and_then(Value::as_u64)
        .filter(|&s| s > 0)
        .map(|s| s.div_ceil(60).max(1) as u32);
    let lock_ip = after
        .get("lock_ip")
        .and_then(Value::as_bool)
        .unwrap_or(true);

    AddClientParams {
        app: app.to_string(),
        name: Some(client_name.to_string()),
        lock_ip,
        first_access_expires_in_min,
        access_expires_in_min,
        client_type: None,
    }
}

async fn discover_ai_family_inner(
    keeper: Option<&Keeper>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    if has_ai_service_url_env() {
        return discover_ai_rest(family).await;
    }
    let Some(keeper) = keeper else {
        return discover_ai_rest(family).await;
    };
    match family {
        "keeper-ai-policy.v1" => {
            discover_ai_policy_native(keeper, folder_uid, doc, manifest_name).await
        }
        "ai-token.v1" => discover_ai_token_native(keeper, folder_uid, doc, manifest_name).await,
        _ => discover_ai_rest(family).await,
    }
}

async fn apply_ai_family(
    keeper: Option<&Keeper>,
    folder_uid: Option<&str>,
    family: &str,
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    if has_ai_service_url_env() {
        return apply_ai_rest(family, plan, dry_run).await;
    }
    let Some(keeper) = keeper else {
        return apply_ai_rest(family, plan, dry_run).await;
    };
    match family {
        "keeper-ai-policy.v1" => {
            apply_ai_policy_native(keeper, folder_uid, doc, plan, dry_run).await
        }
        "ai-token.v1" => apply_ai_token_native(keeper, folder_uid, doc, plan, dry_run).await,
        _ => apply_ai_rest(family, plan, dry_run).await,
    }
}

async fn discover_ai_policy_native(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let sidecars = if folder_uid.is_some() {
        discover_scoped_artifact_records(keeper, folder_uid, Some(manifest_name))
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut sidecar_by_key: HashMap<String, Map<String, Value>> = HashMap::new();
    for sc in sidecars {
        if sc.resource_type == "ai_session_policy" {
            sidecar_by_key.insert(sc.uid_ref.clone(), sc.payload.clone());
            if let Some(name) = sc.payload.get("name").and_then(Value::as_str) {
                sidecar_by_key.insert(name.to_string(), sc.payload);
            }
        }
    }

    let live_configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .unwrap_or_default();
    let resolve_cfg = |raw: &str| -> Result<String, KmError> {
        crate::kpr_pam_workflow::resolve_unique_uid_or_name(
            live_configs
                .iter()
                .map(|c| (c.uid.as_str(), c.title.as_str())),
            raw,
            "PAM configuration",
            "specify an explicit PAM configuration UID",
        )
        .map(|opt| opt.unwrap_or_else(|| raw.to_string()))
    };

    let mut policies = Vec::new();
    let mut seen_refs = HashSet::new();
    for item in doc
        .get("policies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(pm) = item.as_object() else {
            continue;
        };
        let uref = pm
            .get("uid_ref")
            .or_else(|| pm.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let name = pm
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(uref)
            .to_string();
        let (res_uid_opt, raw_cfgs) = extract_ai_policy_targets(pm);
        let mut cfg_uids: Vec<String> = Vec::with_capacity(raw_cfgs.len());
        for c in &raw_cfgs {
            cfg_uids.push(resolve_cfg(c)?);
        }

        let mut dag_ai: Option<KeeperAiSettings> = None;
        let mut raw_ai_present = false;
        let mut live_uid: Option<String> = None;

        if let Some(ref r_uid) = res_uid_opt {
            if let Some(first_cfg) = cfg_uids.first() {
                if let Ok(dag) = keeper
                    .pam()
                    .settings(r_uid)
                    .read_resource_dag(first_cfg)
                    .await
                {
                    if dag.keeper_ai.is_some() {
                        dag_ai = dag.keeper_ai;
                        live_uid = Some(r_uid.clone());
                    }
                }
            }
            if dag_ai.is_none() {
                if let Ok(Some(raw_val)) = keeper.pam().settings(r_uid).read_ai_settings_raw().await
                {
                    dag_ai = serde_json::from_value::<KeeperAiSettings>(raw_val).ok();
                    raw_ai_present = true;
                    live_uid = Some(r_uid.clone());
                }
            }
        } else if let Some(first_cfg) = cfg_uids.first() {
            if let Ok(Some(allowed)) = keeper
                .pam()
                .graph()
                .read_config_allowed_settings(first_cfg)
                .await
            {
                if allowed.ai_enabled == Some(true) {
                    raw_ai_present = true;
                    live_uid = Some(first_cfg.clone());
                }
            }
        }

        let sc_opt = sidecar_by_key
            .get(uref)
            .or_else(|| sidecar_by_key.get(&name));
        if dag_ai.is_none() && !raw_ai_present && sc_opt.is_none() {
            continue;
        }

        let mut row = sc_opt.cloned().unwrap_or_default();
        if !uref.is_empty() {
            row.insert("uid_ref".to_string(), Value::String(uref.to_string()));
            seen_refs.insert(uref.to_string());
        }
        if !name.is_empty() {
            row.insert("name".to_string(), Value::String(name.clone()));
            seen_refs.insert(name);
        }
        if let Some(kuid) = live_uid {
            row.insert("keeper_uid".to_string(), Value::String(kuid));
        }
        if !row.contains_key("applies_to_pam_config_uid_refs") {
            if let Some(v) = pm.get("applies_to_pam_config_uid_refs") {
                row.insert("applies_to_pam_config_uid_refs".to_string(), v.clone());
            }
        }
        if let Some(ai) = dag_ai {
            if !row.contains_key("anomaly_rules") {
                let mut rules = Vec::new();
                for (sens, cfg_opt) in [
                    ("critical", ai.risk_levels.critical),
                    ("high", ai.risk_levels.high),
                    ("medium", ai.risk_levels.medium),
                    ("low", ai.risk_levels.low),
                ] {
                    if let Some(cfg) = cfg_opt {
                        if cfg.ai_session_terminate {
                            rules.push(json!({
                                "sensitivity": sens,
                                "actions": ["alert", "terminate_session"],
                                "cooldown_minutes": 15,
                            }));
                        }
                    }
                }
                row.insert("anomaly_rules".to_string(), Value::Array(rules));
            }
        }
        policies.push(Value::Object(row));
    }

    for (k, sc_row) in sidecar_by_key {
        if !seen_refs.contains(&k) {
            seen_refs.insert(k);
            if let Some(n) = sc_row.get("name").and_then(Value::as_str) {
                if seen_refs.contains(n) {
                    continue;
                }
                seen_refs.insert(n.to_string());
            }
            policies.push(Value::Object(sc_row));
        }
    }

    Ok(json!({ "policies": policies }))
}

async fn apply_ai_policy_native(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let live_configs = keeper
        .pam()
        .resources()
        .configs()
        .list()
        .await
        .unwrap_or_default();
    let resolve_cfg = |raw: &str| -> Result<String, KmError> {
        crate::kpr_pam_workflow::resolve_unique_uid_or_name(
            live_configs
                .iter()
                .map(|c| (c.uid.as_str(), c.title.as_str())),
            raw,
            "PAM configuration",
            "specify an explicit PAM configuration UID",
        )
        .map(|opt| opt.unwrap_or_else(|| raw.to_string()))
    };

    let mut outcomes = Vec::new();
    for change in &changes {
        let fallback_id = change
            .keeper_uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(change.uid_ref.as_deref())
            .unwrap_or(&change.title);

        match change.kind {
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                fallback_id,
                "conflict",
                false,
                None,
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                fallback_id,
                "noop",
                false,
                None,
            )),
            ChangeKind::Create | ChangeKind::Update => {
                let (res_uid_opt, raw_cfgs) = extract_ai_policy_targets(&change.after);
                let mut cfg_uids: Vec<String> = Vec::with_capacity(raw_cfgs.len());
                for c in &raw_cfgs {
                    cfg_uids.push(resolve_cfg(c)?);
                }
                if res_uid_opt.is_none() && cfg_uids.is_empty() && folder_uid.is_none() {
                    return Err(KmError::capability(
                        "live 'keeper-ai-policy.v1' without KEEPER_AI_SERVICE_URL requires resource_uid, applies_to_pam_config_uid_refs, or --folder-uid",
                        Some("set KEEPER_AI_SERVICE_URL or bind the AI policy to a PAM configuration/resource".to_string()),
                    ));
                }

                let (ai_settings, any_terminate) = build_ai_policy_keeper_settings(&change.after);
                let rec_req = change
                    .after
                    .get("recording_required")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                for c_uid in &cfg_uids {
                    keeper
                        .pam()
                        .graph()
                        .set_config_allowed_settings_value(
                            c_uid,
                            &PamAllowedSettings {
                                ai_enabled: Some(true),
                                ai_session_terminate: Some(any_terminate),
                                session_recording: Some(rec_req),
                                ..Default::default()
                            },
                        )
                        .await
                        .map_err(sdk_err)?;
                }
                if let Some(ref r_uid) = res_uid_opt {
                    keeper
                        .pam()
                        .settings(r_uid)
                        .keeper_ai(ai_settings)
                        .apply()
                        .await
                        .map_err(sdk_err)?;
                }

                let mut resolved_uid = res_uid_opt
                    .or_else(|| cfg_uids.first().cloned())
                    .unwrap_or_else(|| fallback_id.to_string());
                if let Some(fuid) = folder_uid {
                    let mut art_ch = change.clone();
                    if art_ch.kind == ChangeKind::Update {
                        let records = discover_scoped_artifact_records(keeper, Some(fuid), Some(&plan.manifest_name)).await?;
                        let uref = art_ch.uid_ref.as_deref().unwrap_or(&art_ch.title);
                        if let Some(rec) = km_core::identity::select_unique_matching(
                            &records,
                            |r| r.resource_type == art_ch.resource_type && r.uid_ref == uref,
                            "artifact sidecar record",
                            uref,
                            "remove duplicate sidecar records sharing the same resource_type and uid_ref",
                        )? {
                            art_ch.keeper_uid = Some(rec.keeper_uid.clone());
                        } else {
                            art_ch.kind = ChangeKind::Create;
                        }
                    }
                    let art_uid = apply_single_artifact_change(
                        keeper,
                        Some(fuid),
                        &plan.manifest_name,
                        &art_ch,
                    )
                    .await?;
                    if resolved_uid == fallback_id {
                        resolved_uid = art_uid;
                    }
                }
                outcomes.push(make_outcome(
                    change,
                    resolved_uid,
                    change.kind.as_str(),
                    false,
                    None,
                ));
            }
            ChangeKind::Delete => {
                let (res_uid_opt, raw_cfgs) = extract_ai_policy_targets(&change.before);
                let mut cfg_uids: Vec<String> = Vec::with_capacity(raw_cfgs.len());
                for c in &raw_cfgs {
                    cfg_uids.push(resolve_cfg(c)?);
                }
                if let Some(ref r_uid) = res_uid_opt {
                    keeper
                        .pam()
                        .settings(r_uid)
                        .disable_keeper_ai()
                        .apply()
                        .await
                        .map_err(sdk_err)?;
                }
                for c_uid in &cfg_uids {
                    keeper
                        .pam()
                        .graph()
                        .set_config_allowed_settings_value(
                            c_uid,
                            &PamAllowedSettings {
                                ai_enabled: Some(false),
                                ai_session_terminate: Some(false),
                                ..Default::default()
                            },
                        )
                        .await
                        .map_err(sdk_err)?;
                }
                if let Some(fuid) = folder_uid {
                    let mut art_ch = change.clone();
                    let records = discover_scoped_artifact_records(keeper, Some(fuid), Some(&plan.manifest_name)).await?;
                    let uref = art_ch.uid_ref.as_deref().unwrap_or(&art_ch.title);
                    if let Some(rec) = km_core::identity::select_unique_matching(
                            &records,
                            |r| r.resource_type == art_ch.resource_type && r.uid_ref == uref,
                            "artifact sidecar record",
                            uref,
                            "remove duplicate sidecar records sharing the same resource_type and uid_ref",
                        )? {
                        art_ch.keeper_uid = Some(rec.keeper_uid.clone());
                        if let Err(err) = apply_single_artifact_change(keeper, Some(fuid), &plan.manifest_name, &art_ch).await {
                            // Tolerate sidecar cleanup failure since actual target was disabled.
                            eprintln!("warning: artifact delete failed: {}", km_core::redact_str(&err.to_string()));
                        }
                    }
                }
                outcomes.push(make_outcome(change, fallback_id, "delete", false, None));
            }
        }
    }
    Ok(outcomes)
}

async fn discover_ai_token_native(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    doc: &Value,
    manifest_name: &str,
) -> Result<Value, KmError> {
    let sidecars = if folder_uid.is_some() {
        discover_scoped_artifact_records(keeper, folder_uid, Some(manifest_name))
            .await
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut sidecar_by_name: HashMap<String, Map<String, Value>> = HashMap::new();
    for sc in sidecars {
        if sc.resource_type == "ai_capability_token" {
            sidecar_by_name.insert(sc.uid_ref.clone(), sc.payload.clone());
            if let Some(name) = sc.payload.get("name").and_then(Value::as_str) {
                sidecar_by_name.insert(name.to_string(), sc.payload);
            }
        }
    }

    let declared_tokens: Vec<&Map<String, Value>> = doc
        .get("tokens")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
        .collect();
    let app_summaries = keeper
        .vault()
        .applications()
        .list()
        .await
        .map_err(sdk_err)?;
    let wanted_app_uids: Vec<String> = app_summaries
        .iter()
        .filter(|app| {
            declared_tokens.is_empty()
                || declared_tokens.iter().any(|tm| {
                    extract_ai_token_app_ref(tm).is_none_or(|r| {
                        app.uid == r || app.title.eq_ignore_ascii_case(&r)
                    })
                })
        })
        .map(|app| app.uid.clone())
        .collect();
    let app_details = keeper
        .vault()
        .applications()
        .get_all(&wanted_app_uids)
        .await
        .map_err(sdk_err)?;

    let mut tokens = Vec::new();
    let mut matched_names = HashSet::new();
    for detail in &app_details {
        for client in &detail.clients {
            if client.id.is_empty() {
                continue;
            }
            let declared_match = declared_tokens.iter().copied().find(|tm| {
                tm.get("name")
                    .or_else(|| tm.get("uid_ref"))
                    .and_then(Value::as_str)
                    .is_some_and(|n| n == client.id)
            });
            let sc_opt = sidecar_by_name.get(&client.id);
            if declared_match.is_none() && sc_opt.is_none() {
                continue;
            }
            let mut row = sc_opt
                .cloned()
                .or_else(|| declared_match.cloned())
                .unwrap_or_default();
            row.insert("name".to_string(), Value::String(client.id.clone()));
            row.insert(
                "keeper_uid".to_string(),
                Value::String(format!("{}:{}", detail.uid, client.client_id_short)),
            );
            row.entry("ksm_app_uid".to_string())
                .or_insert_with(|| Value::String(detail.uid.clone()));
            matched_names.insert(client.id.clone());
            tokens.push(Value::Object(row));
        }
    }

    for (k, sc_row) in sidecar_by_name {
        if !matched_names.contains(&k) {
            matched_names.insert(k);
            if let Some(n) = sc_row.get("name").and_then(Value::as_str) {
                if matched_names.contains(n) {
                    continue;
                }
                matched_names.insert(n.to_string());
            }
            tokens.push(Value::Object(sc_row));
        }
    }

    Ok(json!({ "tokens": tokens }))
}

async fn apply_ai_token_native(
    keeper: &Keeper,
    folder_uid: Option<&str>,
    _doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let mut outcomes = Vec::new();
    for change in &changes {
        let fallback_id = change
            .keeper_uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(change.uid_ref.as_deref())
            .unwrap_or(&change.title);

        match change.kind {
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                fallback_id,
                "conflict",
                false,
                None,
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                fallback_id,
                "noop",
                false,
                None,
            )),
            ChangeKind::Create | ChangeKind::Update => {
                let app_ref = extract_ai_token_app_ref(&change.after)
                    .or_else(|| {
                        change
                            .keeper_uid
                            .as_deref()
                            .and_then(|s| s.split_once(':'))
                            .map(|(a, _)| a.to_string())
                    })
                    .ok_or_else(|| {
                        KmError::capability(
                            "live 'ai-token.v1' without KEEPER_AI_SERVICE_URL requires ksm_app_uid or application_uid on token definitions",
                            Some("set KEEPER_AI_SERVICE_URL or specify ksm_app_uid on each token".to_string()),
                        )
                    })?;

                let client_name = change
                    .after
                    .get("name")
                    .or_else(|| change.after.get("uid_ref"))
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);

                if change.kind == ChangeKind::Update {
                    let (old_app, old_cid) = change
                        .keeper_uid
                        .as_deref()
                        .and_then(|s| s.split_once(':'))
                        .filter(|(a, c)| !a.trim().is_empty() && !c.trim().is_empty())
                        .ok_or_else(|| {
                            KmError::capability(
                                "live 'ai-token.v1' update requires exact 'app_uid:client_id' keeper_uid; refusing name-based client removal",
                                None,
                            )
                        })?;
                    let old_cid_trimmed = old_cid.trim();
                    if old_cid_trimmed.eq_ignore_ascii_case("all") || old_cid_trimmed == "*" {
                        return Err(KmError::capability(
                            format!(
                                "refusing ai-token client removal with wildcard/reserved selector '{old_cid_trimmed}'"
                            ),
                            None,
                        ));
                    }
                    keeper
                        .vault()
                        .applications()
                        .clients()
                        .remove(old_app.trim(), old_cid_trimmed)
                        .await
                        .map_err(sdk_err)?;
                }

                let add_params = build_ksm_add_client_params(&app_ref, client_name, &change.after);
                let added = keeper
                    .vault()
                    .applications()
                    .clients()
                    .add(add_params)
                    .await
                    .map_err(sdk_err)?;
                drop(added.token);

                let app_detail = keeper
                    .vault()
                    .applications()
                    .get(&app_ref)
                    .await
                    .map_err(sdk_err)?;
                let resolved_app_uid = app_detail.uid.clone();
                let short_id = app_detail
                    .clients
                    .iter()
                    .rfind(|c| c.id == added.name)
                    .map(|c| c.client_id_short.clone())
                    .ok_or_else(|| {
                        KmError::capability(
                            "ai-token.v1 created client missing from application readback",
                            None,
                        )
                    })?;
                let handle_uid = format!("{resolved_app_uid}:{short_id}");

                if let Some(fuid) = folder_uid {
                    let mut art_ch = change.clone();
                    if art_ch.kind == ChangeKind::Update {
                        let records = discover_scoped_artifact_records(keeper, Some(fuid), Some(&plan.manifest_name)).await?;
                        let uref = art_ch.uid_ref.as_deref().unwrap_or(&art_ch.title);
                        if let Some(rec) = km_core::identity::select_unique_matching(
                            &records,
                            |r| r.resource_type == art_ch.resource_type && r.uid_ref == uref,
                            "artifact sidecar record",
                            uref,
                            "remove duplicate sidecar records sharing the same resource_type and uid_ref",
                        )? {
                            art_ch.keeper_uid = Some(rec.keeper_uid.clone());
                        } else {
                            art_ch.kind = ChangeKind::Create;
                        }
                    }
                    apply_single_artifact_change(keeper, Some(fuid), &plan.manifest_name, &art_ch).await?;
                }

                // Never emit the plaintext one-time KSM token in ApplyOutcome details (Rule 0).
                let mut extra = Map::new();
                extra.insert(
                    "application_uid".to_string(),
                    Value::String(resolved_app_uid),
                );
                extra.insert("client_name".to_string(), Value::String(added.name));
                extra.insert(
                    "first_access_expires_on".to_string(),
                    json!(added.first_access_expires_on),
                );
                extra.insert(
                    "access_expires_on".to_string(),
                    json!(added.access_expires_on),
                );
                extra.insert("lock_ip".to_string(), Value::Bool(added.lock_ip));
                extra.insert("token_generated".to_string(), Value::Bool(true));

                outcomes.push(make_outcome(
                    change,
                    handle_uid,
                    change.kind.as_str(),
                    false,
                    Some(extra),
                ));
            }
            ChangeKind::Delete => {
                let (app_ref, client_target) = change
                    .keeper_uid
                    .as_deref()
                    .and_then(|s| s.split_once(':'))
                    .filter(|(a, c)| !a.trim().is_empty() && !c.trim().is_empty())
                    .map(|(a, c)| (a.trim().to_string(), c.trim().to_string()))
                    .ok_or_else(|| {
                        KmError::capability(
                            "live 'ai-token.v1' delete requires exact 'app_uid:client_id' keeper_uid; refusing name-based client removal",
                            None,
                        )
                    })?;
                if client_target.eq_ignore_ascii_case("all") || client_target == "*" {
                    return Err(KmError::capability(
                        format!(
                            "refusing ai-token client delete with wildcard/reserved selector '{client_target}'"
                        ),
                        None,
                    ));
                }
                keeper
                    .vault()
                    .applications()
                    .clients()
                    .remove(&app_ref, &client_target)
                    .await
                    .map_err(sdk_err)?;
                if let Some(fuid) = folder_uid {
                    let mut art_ch = change.clone();
                    let records = discover_scoped_artifact_records(keeper, Some(fuid), Some(&plan.manifest_name)).await?;
                    let uref = art_ch.uid_ref.as_deref().unwrap_or(&art_ch.title);
                    if let Some(rec) = km_core::identity::select_unique_matching(
                            &records,
                            |r| r.resource_type == art_ch.resource_type && r.uid_ref == uref,
                            "artifact sidecar record",
                            uref,
                            "remove duplicate sidecar records sharing the same resource_type and uid_ref",
                        )? {
                        art_ch.keeper_uid = Some(rec.keeper_uid.clone());
                        if let Err(err) = apply_single_artifact_change(keeper, Some(fuid), &plan.manifest_name, &art_ch).await {
                            // Tolerate sidecar cleanup failure since actual AI token was deleted.
                            eprintln!("warning: artifact delete failed: {}", km_core::redact_str(&err.to_string()));
                        }
                    }
                }
                outcomes.push(make_outcome(change, fallback_id, "delete", false, None));
            }
        }
    }
    Ok(outcomes)
}

fn resolve_ai_service_env(family: &str) -> Result<(url::Url, Zeroizing<String>), KmError> {
    let raw_url = std::env::var("KEEPER_AI_SERVICE_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            KmError::capability(
                format!("live '{family}' requires KEEPER_AI_SERVICE_URL and KEEPER_AI_SERVICE_TOKEN"),
                Some("export KEEPER_AI_SERVICE_URL and KEEPER_AI_SERVICE_TOKEN".to_string()),
            )
        })?;
    let token = Zeroizing::new(
        std::env::var("KEEPER_AI_SERVICE_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                KmError::capability(
                    format!(
                        "live '{family}' requires KEEPER_AI_SERVICE_URL and KEEPER_AI_SERVICE_TOKEN"
                    ),
                    Some("export KEEPER_AI_SERVICE_URL and KEEPER_AI_SERVICE_TOKEN".to_string()),
                )
            })?,
    );
    let validated = validate_webhook_url(&raw_url)?;
    let allow_local = std::env::var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK")
        .ok()
        .as_deref()
        == Some("1");
    if validated.scheme() != "https" && !(allow_local && is_loopback_url_host(&validated)) {
        return Err(KmError::manifest(format!(
            "KEEPER_AI_SERVICE_URL must use https:// to protect bearer token (got '{}://')",
            validated.scheme()
        )));
    }
    Ok((validated, token))
}

fn build_safe_ai_item_url(base_url: &url::Url, subpath: &str, item_id: &str) -> Result<url::Url, KmError> {
    let trimmed = item_id.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\', '?', '#', '\0'])
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(KmError::manifest(format!(
            "invalid AI resource item_id '{}' for URL path segment",
            redact_str(item_id)
        )));
    }
    let mut url = base_url
        .join(subpath.trim_start_matches('/'))
        .map_err(|e| KmError::capability(format!("invalid AI endpoint URL: {e}"), None))?;
    url.path_segments_mut()
        .map_err(|_| KmError::capability("AI service base URL cannot be a base", None))?
        .push(trimmed);
    Ok(url)
}

fn ai_collection_spec(family: &str) -> (&'static str, &'static str) {
    match family {
        "ai-token.v1" => ("/v1/tokens", "tokens"),
        _ => ("/v1/policies", "policies"),
    }
}

fn build_ai_http_client() -> Result<reqwest::Client, KmError> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| KmError::capability(format!("build AI HTTP client failed: {e}"), None))
}

const MAX_AI_JSON_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

async fn read_bounded_json_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Value, KmError> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        KmError::capability(
            format!("{label} response read failed: {}", redact_str(&e.to_string())),
            None,
        )
    })? {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(KmError::capability(
                format!("{label} response exceeded {max_bytes} byte limit"),
                None,
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let text = std::str::from_utf8(&body)
        .map_err(|e| KmError::capability(format!("{label} response is not valid UTF-8: {e}"), None))?;
    km_schema::check_json_nesting_depth(text, km_schema::DEFAULT_MAX_PARSE_DEPTH)
        .map_err(|e| KmError::capability(format!("{label} response nesting depth rejected: {e}"), None))?;
    serde_json::from_str::<Value>(text)
        .map_err(|e| KmError::capability(format!("{label} JSON decode failed: {e}"), None))
}

async fn discover_ai_rest(family: &str) -> Result<Value, KmError> {
    let (base_url, token) = resolve_ai_service_env(family)?;
    let (subpath, block_key) = ai_collection_spec(family);
    let endpoint = base_url
        .join(subpath.trim_start_matches('/'))
        .map_err(|e| KmError::capability(format!("invalid AI endpoint URL: {e}"), None))?;
    let client = build_ai_http_client()?;
    let resp = client
        .get(endpoint)
        .bearer_auth(token.as_str())
        .send()
        .await
        .map_err(|e| KmError::capability(format!("AI service GET failed: {}", redact_str(&e.to_string())), None))?;
    if !resp.status().is_success() {
        return Err(KmError::capability(
            format!("AI service GET returned HTTP {}", resp.status()),
            None,
        ));
    }
    let body = read_bounded_json_response(resp, MAX_AI_JSON_RESPONSE_BYTES, "AI service GET").await?;
    if body.is_array() {
        let mut m = Map::new();
        m.insert(block_key.to_string(), redact_value(&body));
        Ok(Value::Object(m))
    } else {
        Ok(redact_value(&body))
    }
}

async fn apply_ai_rest(
    family: &str,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let (base_url, token) = resolve_ai_service_env(family)?;
    let (subpath, _) = ai_collection_spec(family);
    let changes = all_plan_changes(plan);

    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                make_outcome(
                    c,
                    c.keeper_uid.clone().unwrap_or_default(),
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let client = build_ai_http_client()?;
    let collection_url = base_url
        .join(subpath.trim_start_matches('/'))
        .map_err(|e| KmError::capability(format!("invalid AI endpoint URL: {e}"), None))?;

    let mut outcomes = Vec::new();
    for change in &changes {
        let item_id = change
            .keeper_uid
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(change.uid_ref.as_deref())
            .unwrap_or(&change.title);

        match change.kind {
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                item_id,
                "conflict",
                false,
                None,
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                item_id,
                "noop",
                false,
                None,
            )),
            ChangeKind::Create => {
                let resp = client
                    .post(collection_url.clone())
                    .bearer_auth(token.as_str())
                    .json(&Value::Object(change.after.clone()))
                    .send()
                    .await
                    .map_err(|e| {
                        KmError::capability(
                            format!("AI service POST failed: {}", redact_str(&e.to_string())),
                            None,
                        )
                    })?;
                if !resp.status().is_success() {
                    return Err(KmError::capability(
                        format!("AI service POST returned HTTP {}", resp.status()),
                        None,
                    ));
                }
                let resp_json =
                    read_bounded_json_response(resp, MAX_AI_JSON_RESPONSE_BYTES, "AI service POST")
                        .await?;
                let created_id = resp_json
                    .get("id")
                    .or_else(|| resp_json.get("uid"))
                    .or_else(|| resp_json.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(item_id)
                    .to_string();
                outcomes.push(make_outcome(change, created_id, "create", false, None));
            }
            ChangeKind::Update => {
                let target_id = change
                    .keeper_uid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        KmError::capability(
                            format!("AI service update '{}' missing keeper_uid", change.title),
                            None,
                        )
                    })?;
                let item_url = build_safe_ai_item_url(&base_url, subpath, target_id)?;
                let resp = client
                    .put(item_url)
                    .bearer_auth(token.as_str())
                    .json(&Value::Object(change.after.clone()))
                    .send()
                    .await
                    .map_err(|e| {
                        KmError::capability(
                            format!("AI service PUT failed: {}", redact_str(&e.to_string())),
                            None,
                        )
                    })?;
                if !resp.status().is_success() {
                    return Err(KmError::capability(
                        format!("AI service PUT returned HTTP {}", resp.status()),
                        None,
                    ));
                }
                outcomes.push(make_outcome(change, target_id, "update", false, None));
            }
            ChangeKind::Delete => {
                let target_id = change
                    .keeper_uid
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        KmError::capability(
                            format!("AI service delete '{}' missing keeper_uid", change.title),
                            None,
                        )
                    })?;
                let item_url = build_safe_ai_item_url(&base_url, subpath, target_id)?;
                let resp = client
                    .delete(item_url)
                    .bearer_auth(token.as_str())
                    .send()
                    .await
                    .map_err(|e| {
                        KmError::capability(
                            format!("AI service DELETE failed: {}", redact_str(&e.to_string())),
                            None,
                        )
                    })?;
                if !resp.status().is_success() {
                    return Err(KmError::capability(
                        format!("AI service DELETE returned HTTP {}", resp.status()),
                        None,
                    ));
                }
                outcomes.push(make_outcome(change, target_id, "delete", false, None));
            }
        }
    }
    Ok(outcomes)
}


// ============================================================================
// 7. CLI Shims (`keeper-k8s-eso.v1` via `kubectl`, `keeper-terraform.v1`)
// ============================================================================

fn validate_cli_identifier<'a>(raw: &'a str, label: &str) -> Result<&'a str, KmError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(KmError::manifest(format!(
            "invalid {label} identifier '{raw}'"
        )));
    }
    Ok(trimmed)
}

const SAFE_CLI_ENV_KEYS: &[&str] = &[
    "APPDATA",
    "COMSPEC",
    "HOME",
    "HOMEDRIVE",
    "HOMEPATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "LOCALAPPDATA",
    "LOGNAME",
    "PATHEXT",
    "SYSTEMROOT",
    "TEMP",
    "TERM",
    "TMP",
    "TMPDIR",
    "TZ",
    "USER",
    "USERPROFILE",
    "WINDIR",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
];

fn is_blocked_cli_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("GIT_")
        || upper.starts_with("KEEPER_")
        || upper.starts_with("KSM_")
        || upper.starts_with("LD_")
        || upper.starts_with("PYTHON")
        || upper.starts_with("TF_")
        || matches!(
            upper.as_str(),
            "AWS_SECRET_ACCESS_KEY"
                | "AWS_SESSION_TOKEN"
                | "BASH_ENV"
                | "ENV"
                | "GH_TOKEN"
                | "GITHUB_TOKEN"
                | "IFS"
                | "NODE_OPTIONS"
                | "OPENSSL_CONF"
                | "PERL5OPT"
                | "RUBYOPT"
                | "SSH_ASKPASS"
                | "SSH_AUTH_SOCK"
        )
}

fn resolve_safe_cli_executable_inner(
    bin: &str,
    path_var: Option<&std::ffi::OsStr>,
    untrusted_roots: &[PathBuf],
) -> Result<PathBuf, KmError> {
    if bin.is_empty()
        || bin.starts_with('-')
        || bin.contains(['/', '\\', '\0'])
        || bin.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(KmError::capability(
            format!("refusing invalid CLI binary name '{bin}'"),
            None,
        ));
    }
    let Some(path_os) = path_var else {
        return Err(KmError::capability(
            format!("{bin} binary not found on safe PATH (PATH unset)"),
            Some(format!("install {bin} in a trusted system directory or use --provider mock")),
        ));
    };

    for dir in std::env::split_paths(path_os) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let Ok(canon_dir) = km_core::boundaries::fs::canonicalize_path(&dir) else {
            continue;
        };
        if km_core::boundaries::exec::path_within_any_root(&canon_dir, untrusted_roots) {
            continue;
        }
        let mut candidate = canon_dir.join(bin);
        #[cfg(windows)]
        if !candidate.is_file() {
            candidate = canon_dir.join(format!("{bin}.exe"));
        }
        let Ok(sym_meta) = km_core::boundaries::fs::stat_nofollow(&candidate) else {
            continue;
        };
        if km_core::boundaries::fs::is_symlink_or_reparse(&sym_meta) {
            let Ok(target) = km_core::boundaries::fs::canonicalize_path(&candidate) else {
                continue;
            };
            if km_core::boundaries::exec::path_within_any_root(&target, untrusted_roots) {
                continue;
            }
            candidate = target;
        }
        let Ok(meta) = km_core::boundaries::fs::stat_follow(&candidate) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o111 == 0 {
                continue;
            }
        }
        let Ok(canon_bin) = km_core::boundaries::fs::canonicalize_path(&candidate) else {
            continue;
        };
        if km_core::boundaries::exec::path_within_any_root(&canon_bin, untrusted_roots) {
            continue;
        }
        return Ok(canon_bin);
    }

    Err(KmError::capability(
        format!("{bin} binary not found in any trusted absolute PATH directory"),
        Some(format!(
            "install {bin} outside cwd/git-repo/tempdir or use --provider mock"
        )),
    ))
}

fn resolve_safe_cli_executable(bin: &str, extra_untrusted: &[&Path]) -> Result<PathBuf, KmError> {
    let untrusted = km_core::boundaries::exec::collect_untrusted_roots(extra_untrusted);
    let path_os = std::env::var_os("PATH");
    let resolved = resolve_safe_cli_executable_inner(bin, path_os.as_deref(), &untrusted)?;
    km_core::boundaries::exec::check_trusted_exec_file_and_ancestors(bin, &resolved)?;
    Ok(resolved)
}

fn collect_scrubbed_cli_env(
    bin_path: &Path,
    bin_kind: &str,
    source_env: &[(String, String)],
    untrusted_roots: &[PathBuf],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in source_env {
        if is_blocked_cli_env_key(k) {
            continue;
        }
        let is_allowlisted = SAFE_CLI_ENV_KEYS
            .iter()
            .any(|allowed| k.eq_ignore_ascii_case(allowed));
        let is_kubeconfig =
            bin_kind == "kubectl" && k.eq_ignore_ascii_case("KUBECONFIG") && !v.is_empty() && !v.contains('\0');
        if is_allowlisted || is_kubeconfig {
            env.insert(k.clone(), v.clone());
        }
    }
    let mut safe_path_dirs: Vec<PathBuf> = Vec::new();
    if let Some(parent) = bin_path.parent() {
        safe_path_dirs.push(parent.to_path_buf());
    }
    if let Some((_, raw_path)) = source_env
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
    {
        for dir in std::env::split_paths(raw_path) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            if let Ok(canon) = km_core::boundaries::fs::canonicalize_path(&dir) {
                if !km_core::boundaries::exec::path_within_any_root(&canon, untrusted_roots)
                    && !safe_path_dirs.contains(&canon)
                {
                    safe_path_dirs.push(canon);
                }
            }
        }
    }
    if let Ok(joined) = std::env::join_paths(&safe_path_dirs) {
        env.insert("PATH".to_string(), joined.to_string_lossy().into_owned());
    }
    env
}

fn run_safe_cli(
    bin_path: &Path,
    bin_kind: &str,
    extra_untrusted: &[&Path],
    args: &[String],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
) -> Result<km_core::boundaries::exec::ExecOutput, KmError> {
    let untrusted = km_core::boundaries::exec::collect_untrusted_roots(extra_untrusted);
    let source_env: Vec<(String, String)> = std::env::vars().collect();
    let scrubbed = collect_scrubbed_cli_env(bin_path, bin_kind, &source_env, &untrusted);
    km_core::boundaries::exec::run_verified_exe_with_env(
        bin_path,
        args,
        cwd,
        &scrubbed,
        stdin_bytes,
        km_core::boundaries::exec::ExecLimits {
            timeout: Duration::from_secs(120),
            max_stdout_bytes: 16 * 1024 * 1024,
            max_stderr_bytes: 256 * 1024,
        },
    )
}

async fn ensure_cli_binary(
    bin: &str,
    probe_args: &[&str],
    extra_untrusted: &[&Path],
) -> Result<PathBuf, KmError> {
    let bin_path = resolve_safe_cli_executable(bin, extra_untrusted)?;
    let args: Vec<String> = probe_args.iter().map(|s| (*s).to_string()).collect();
    match run_safe_cli(&bin_path, bin, extra_untrusted, &args, None, None) {
        Ok(_) => Ok(bin_path),
        Err(e) => Err(KmError::capability(
            format!("failed to invoke {bin}: {e}"),
            None,
        )),
    }
}

async fn kubectl_get_optional(
    kubectl_bin: &Path,
    kind: &str,
    name: &str,
    namespace: Option<&str>,
) -> Result<Option<Value>, KmError> {
    let safe_kind = validate_cli_identifier(kind, "Kubernetes kind")?;
    let safe_name = validate_cli_identifier(name, "Kubernetes resource name")?;
    let mut args = vec!["get".to_string(), safe_kind.to_string(), safe_name.to_string()];
    if let Some(ns) = namespace.filter(|s| !s.trim().is_empty()) {
        let safe_ns = validate_cli_identifier(ns, "Kubernetes namespace")?;
        args.push("-n".to_string());
        args.push(safe_ns.to_string());
    }
    args.push("-o".to_string());
    args.push("json".to_string());
    let out = run_safe_cli(kubectl_bin, "kubectl", &[], &args, None, None)
        .map_err(|e| KmError::capability(format!("kubectl get failed: {e}"), None))?;
    if out.status == Some(0) {
        let parsed: Value = serde_json::from_slice(&out.stdout)
            .map_err(|e| KmError::capability(format!("kubectl JSON parse failed: {e}"), None))?;
        return Ok(Some(redact_value(&parsed)));
    }
    let stderr = &out.stderr_redacted;
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("notfound") || lower.contains("not found") {
        return Ok(None);
    }
    Err(KmError::capability(
        format!(
            "kubectl get {safe_kind}/{safe_name} failed: {}",
            redact_str(stderr.trim())
        ),
        None,
    ))
}

async fn discover_k8s_eso(doc: &Value) -> Result<Value, KmError> {
    let kubectl_bin = ensure_cli_binary("kubectl", &["version", "--client"], &[]).await?;
    let mut stores_by_name: HashMap<String, String> = HashMap::new();
    let mut items = Vec::new();

    for store_val in doc
        .get("eso_stores")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(sm) = store_val.as_object() {
            if let Some(name) = sm.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let ns = sm
                    .get("namespace")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("external-secrets");
                stores_by_name.insert(name.to_string(), ns.to_string());
                if let Some(live) =
                    kubectl_get_optional(&kubectl_bin, "ClusterSecretStore", name, None).await?
                {
                    items.push(live);
                }
            }
        }
    }

    if let Some(single_store) = doc
        .pointer("/secret_store/name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !stores_by_name.contains_key(*s))
    {
        if let Some(live) =
            kubectl_get_optional(&kubectl_bin, "ClusterSecretStore", single_store, None).await?
        {
            items.push(live);
        }
    }

    for es_val in doc
        .get("external_secrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(em) = es_val.as_object() {
            if let Some(name) = em.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                let store_ref = em.get("store_ref").and_then(Value::as_str).unwrap_or("");
                let default_ns = stores_by_name
                    .get(store_ref)
                    .map(String::as_str)
                    .unwrap_or("external-secrets");
                let ns = em
                    .get("namespace")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(default_ns);
                if let Some(live) =
                    kubectl_get_optional(&kubectl_bin, "ExternalSecret", name, Some(ns)).await?
                {
                    items.push(live);
                }
            }
        }
    }

    Ok(json!({ "items": items }))
}

fn k8s_keeper_uid_from_map(res: &Map<String, Value>, fallback: &str) -> String {
    let Some(meta) = res.get("metadata").and_then(Value::as_object) else {
        return fallback.to_string();
    };
    let name = meta.get("name").and_then(Value::as_str).unwrap_or(fallback);
    if let Some(ns) = meta
        .get("namespace")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        format!("{ns}/{name}")
    } else {
        name.to_string()
    }
}

trait K8sEsoRunner {
    fn apply_single(&mut self, manifest: &Value) -> Result<(), KmError>;
    fn get_optional(
        &mut self,
        kind: &str,
        name: &str,
        namespace: Option<&str>,
    ) -> Result<Option<Value>, KmError>;
    fn delete_single(
        &mut self,
        kind: &str,
        name: &str,
        namespace: Option<&str>,
    ) -> Result<(), KmError>;
}

struct KubectlEsoRunner<'a> {
    kubectl_bin: &'a Path,
}

impl<'a> K8sEsoRunner for KubectlEsoRunner<'a> {
    fn apply_single(&mut self, manifest: &Value) -> Result<(), KmError> {
        let manifest_bytes = serde_json::to_vec(manifest)
            .map_err(|e| KmError::capability(format!("encode K8s CRD JSON: {e}"), None))?;
        let args = vec!["apply".to_string(), "-f".to_string(), "-".to_string()];
        let out = run_safe_cli(self.kubectl_bin, "kubectl", &[], &args, None, Some(&manifest_bytes))
            .map_err(|e| KmError::capability(format!("kubectl apply failed: {e}"), None))?;
        if out.status != Some(0) {
            return Err(KmError::capability(
                format!("kubectl apply failed: {}", redact_str(out.stderr_redacted.trim())),
                None,
            ));
        }
        Ok(())
    }

    fn get_optional(
        &mut self,
        kind: &str,
        name: &str,
        namespace: Option<&str>,
    ) -> Result<Option<Value>, KmError> {
        let safe_kind = validate_cli_identifier(kind, "Kubernetes kind")?;
        let safe_name = validate_cli_identifier(name, "Kubernetes resource name")?;
        let mut args = vec!["get".to_string(), safe_kind.to_string(), safe_name.to_string()];
        if let Some(ns) = namespace.filter(|s| !s.trim().is_empty()) {
            let safe_ns = validate_cli_identifier(ns, "Kubernetes namespace")?;
            args.push("-n".to_string());
            args.push(safe_ns.to_string());
        }
        args.push("-o".to_string());
        args.push("json".to_string());
        let out = run_safe_cli(self.kubectl_bin, "kubectl", &[], &args, None, None)
            .map_err(|e| KmError::capability(format!("kubectl get failed: {e}"), None))?;
        if out.status == Some(0) {
            let parsed: Value = serde_json::from_slice(&out.stdout)
                .map_err(|e| KmError::capability(format!("kubectl JSON parse failed: {e}"), None))?;
            return Ok(Some(redact_value(&parsed)));
        }
        let stderr = &out.stderr_redacted;
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("notfound") || lower.contains("not found") {
            return Ok(None);
        }
        Err(KmError::capability(
            format!(
                "kubectl get {safe_kind}/{safe_name} failed: {}",
                redact_str(stderr.trim())
            ),
            None,
        ))
    }

    fn delete_single(
        &mut self,
        kind: &str,
        name: &str,
        namespace: Option<&str>,
    ) -> Result<(), KmError> {
        let safe_kind = validate_cli_identifier(kind, "Kubernetes kind")?;
        let safe_name = validate_cli_identifier(name, "Kubernetes resource name")?;
        let mut args = vec![
            "delete".to_string(),
            safe_kind.to_string(),
            safe_name.to_string(),
            "--ignore-not-found=true".to_string(),
        ];
        if let Some(ns_val) = namespace.filter(|s| !s.trim().is_empty()) {
            let safe_ns = validate_cli_identifier(ns_val, "Kubernetes namespace")?;
            args.push("-n".to_string());
            args.push(safe_ns.to_string());
        }
        let out = run_safe_cli(self.kubectl_bin, "kubectl", &[], &args, None, None)
            .map_err(|e| KmError::capability(format!("kubectl delete failed: {e}"), None))?;
        if out.status != Some(0) {
            return Err(KmError::capability(
                format!("kubectl delete failed: {}", redact_str(out.stderr_redacted.trim())),
                None,
            ));
        }
        Ok(())
    }
}

fn k8s_eso_attach_ownership(
    mut obj: Map<String, Value>,
    manifest_identity: &str,
    uid_ref: &str,
    target_secret: Option<&str>,
) -> Value {
    let meta = obj
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(meta_map) = meta.as_object_mut() {
        let labels = meta_map
            .entry("labels".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(lm) = labels.as_object_mut() {
            lm.insert(
                K8S_ESO_OWNERSHIP_LABEL_KEY.to_string(),
                Value::String(K8S_ESO_MANAGED_BY_VALUE.to_string()),
            );
        }
        let anns = meta_map
            .entry("annotations".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(am) = anns.as_object_mut() {
            am.insert(
                K8S_ESO_MANAGED_BY_ANNOTATION.to_string(),
                Value::String(K8S_ESO_MANAGED_BY_VALUE.to_string()),
            );
            am.insert(
                K8S_ESO_MANIFEST_IDENTITY_ANNOTATION.to_string(),
                Value::String(manifest_identity.to_string()),
            );
            am.insert(
                K8S_ESO_UID_REF_ANNOTATION.to_string(),
                Value::String(uid_ref.to_string()),
            );
            if let Some(ts) = target_secret.filter(|s| !s.is_empty()) {
                am.insert(
                    K8S_ESO_TARGET_SECRET_ANNOTATION.to_string(),
                    Value::String(ts.to_string()),
                );
            }
        }
    }
    Value::Object(obj)
}

fn k8s_eso_verify_live_ownership(
    live: &Value,
    kind: &str,
    name: &str,
    manifest_identity: &str,
    uid_ref: &str,
) -> Result<String, KmError> {
    let Some(meta) = live.get("metadata").and_then(Value::as_object) else {
        return Err(KmError::capability(
            format!("refusing {kind}/{name}: live resource missing metadata (C329)"),
            None,
        ));
    };
    let live_uid = meta
        .get("uid")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    if live_uid.is_empty() {
        return Err(KmError::capability(
            format!("refusing {kind}/{name}: live resource missing metadata.uid (C329)"),
            None,
        ));
    }
    let managed_label = meta
        .get("labels")
        .and_then(Value::as_object)
        .and_then(|l| l.get(K8S_ESO_OWNERSHIP_LABEL_KEY))
        .and_then(Value::as_str);
    if managed_label != Some(K8S_ESO_MANAGED_BY_VALUE) {
        return Err(KmError::capability(
            format!(
                "refusing {kind}/{name}: missing or mismatched ownership label {K8S_ESO_OWNERSHIP_LABEL_KEY} (C329)"
            ),
            None,
        ));
    }
    let anns = meta.get("annotations").and_then(Value::as_object);
    let check_ann = |k: &str, expected: &str| -> Result<(), KmError> {
        let actual = anns.and_then(|a| a.get(k)).and_then(Value::as_str);
        if actual != Some(expected) {
            return Err(KmError::capability(
                format!(
                    "refusing {kind}/{name}: missing or mismatched ownership annotation {k} (C329)"
                ),
                None,
            ));
        }
        Ok(())
    };
    check_ann(K8S_ESO_MANAGED_BY_ANNOTATION, K8S_ESO_MANAGED_BY_VALUE)?;
    check_ann(K8S_ESO_MANIFEST_IDENTITY_ANNOTATION, manifest_identity)?;
    check_ann(K8S_ESO_UID_REF_ANNOTATION, uid_ref)?;
    Ok(live_uid.to_string())
}

fn k8s_eso_partial_err(err: KmError, applied: &[String]) -> KmError {
    if applied.is_empty() {
        return err;
    }
    KmError::capability(
        format!("{err}; partial_success=[{}]", applied.join(", ")),
        Some("inspect already-applied Kubernetes resources before retrying".to_string()),
    )
}

fn apply_k8s_eso_with_runner(
    doc: &Value,
    plan: &Plan,
    runner: &mut dyn K8sEsoRunner,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let manifest_identity = doc
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(&plan.manifest_name);

    let mut store_ns_by_name: HashMap<String, String> = HashMap::new();
    for sm in doc
        .get("eso_stores")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        if let Some(name) = sm.get("name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
            let ns = sm
                .get("namespace")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("external-secrets");
            store_ns_by_name.insert(name.to_string(), ns.to_string());
        }
    }

    let mut adopt_by_es: HashMap<(String, String), bool> = HashMap::new();
    for em in doc
        .get("external_secrets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_object)
    {
        let name = em.get("name").and_then(Value::as_str).unwrap_or("");
        let store_ref = em.get("store_ref").and_then(Value::as_str).unwrap_or("");
        let default_ns = store_ns_by_name
            .get(store_ref)
            .map(String::as_str)
            .unwrap_or("external-secrets");
        let ns = em
            .get("namespace")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_ns);
        let adopt = em
            .get("adopt_existing_secret")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !name.is_empty() {
            adopt_by_es.insert((ns.to_string(), name.to_string()), adopt);
        }
    }

    // C329: Execute one resource per kubectl invocation strictly in dependency order:
    // SecretStore/ClusterSecretStore writes ALWAYS precede ExternalSecret writes.
    let raw_changes = all_plan_changes(plan);
    let mut ordered_changes: Vec<&Change> = Vec::with_capacity(raw_changes.len());
    for c in &raw_changes {
        let kind = c
            .after
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or(&c.resource_type);
        if matches!(c.kind, ChangeKind::Create | ChangeKind::Update)
            && matches!(kind, "ClusterSecretStore" | "SecretStore")
        {
            ordered_changes.push(c);
        }
    }
    for c in &raw_changes {
        let kind = c
            .after
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or(&c.resource_type);
        if matches!(c.kind, ChangeKind::Create | ChangeKind::Update)
            && !matches!(kind, "ClusterSecretStore" | "SecretStore")
        {
            ordered_changes.push(c);
        }
    }
    for c in &raw_changes {
        if !matches!(c.kind, ChangeKind::Create | ChangeKind::Update) {
            ordered_changes.push(c);
        }
    }

    let mut outcomes = Vec::new();
    let mut applied_labels: Vec<String> = Vec::new();
    let mut verified_stores: HashMap<(String, String), String> = HashMap::new();

    for change in ordered_changes {
        match change.kind {
            ChangeKind::Conflict => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "conflict",
                false,
                None,
            )),
            ChangeKind::Noop | ChangeKind::Skip => outcomes.push(make_outcome(
                change,
                change.keeper_uid.clone().unwrap_or_default(),
                "noop",
                false,
                None,
            )),
            ChangeKind::Create | ChangeKind::Update => {
                let target_kind = change
                    .after
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or(&change.resource_type);
                if !matches!(target_kind, "ClusterSecretStore" | "SecretStore" | "ExternalSecret") {
                    return Err(k8s_eso_partial_err(
                        KmError::capability(
                            format!(
                                "refusing kubectl apply for unsupported Kubernetes kind '{target_kind}'"
                            ),
                            None,
                        ),
                        &applied_labels,
                    ));
                }
                let meta = change.after.get("metadata").and_then(Value::as_object);
                let name = meta
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);
                let ns = meta
                    .and_then(|m| m.get("namespace"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                let uid_ref = change.uid_ref.clone().unwrap_or_else(|| {
                    if let Some(n) = ns {
                        format!("{target_kind}:{n}/{name}")
                    } else {
                        format!("{target_kind}:{name}")
                    }
                });

                if matches!(target_kind, "ClusterSecretStore" | "SecretStore") {
                    let manifest_val =
                        k8s_eso_attach_ownership(change.after.clone(), manifest_identity, &uid_ref, None);
                    runner
                        .apply_single(&manifest_val)
                        .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                    let live_opt = runner
                        .get_optional(target_kind, name, ns)
                        .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                    let Some(live_store) = live_opt else {
                        return Err(k8s_eso_partial_err(
                            KmError::capability(
                                format!(
                                    "post-apply readback missing for {target_kind}/{name} (C329)"
                                ),
                                None,
                            ),
                            &applied_labels,
                        ));
                    };
                    let live_uid = k8s_eso_verify_live_ownership(
                        &live_store,
                        target_kind,
                        name,
                        manifest_identity,
                        &uid_ref,
                    )
                    .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                    verified_stores.insert((target_kind.to_string(), name.to_string()), live_uid);
                    applied_labels.push(format!("{target_kind}:{name}"));
                    let kuid = k8s_keeper_uid_from_map(&change.after, &change.title);
                    outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
                } else {
                    // ExternalSecret: C321 canonical UID defense-in-depth
                    for d in change
                        .after
                        .get("spec")
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("data"))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                    {
                        let key = d
                            .get("remoteRef")
                            .and_then(Value::as_object)
                            .and_then(|r| r.get("key"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if !is_canonical_keeper_uid(key) {
                            return Err(k8s_eso_partial_err(
                                KmError::schema(format!(
                                    "keeper_uid_ref '{key}' must be a canonical 22-char base64url UID (C321)"
                                )),
                                &applied_labels,
                            ));
                        }
                    }

                    // C329: verify store live UID and ownership before applying dependent ExternalSecret
                    let store_ref = change
                        .after
                        .get("spec")
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("secretStoreRef"))
                        .and_then(Value::as_object);
                    let store_name = store_ref
                        .and_then(|r| r.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let store_kind = store_ref
                        .and_then(|r| r.get("kind"))
                        .and_then(Value::as_str)
                        .unwrap_or("ClusterSecretStore");
                    if let std::collections::hash_map::Entry::Vacant(e) =
                        verified_stores.entry((store_kind.to_string(), store_name.to_string()))
                    {
                        let store_uid_ref = format!("{store_kind}:{store_name}");
                        let store_ns = if store_kind == "SecretStore" { ns } else { None };
                        let live_store_opt = runner
                            .get_optional(store_kind, store_name, store_ns)
                            .map_err(|err| k8s_eso_partial_err(err, &applied_labels))?;
                        let Some(live_store) = live_store_opt else {
                            return Err(k8s_eso_partial_err(
                                KmError::capability(
                                    format!(
                                        "refusing ExternalSecret '{name}': referenced {store_kind}/{store_name} does not exist live (C329)"
                                    ),
                                    None,
                                ),
                                &applied_labels,
                            ));
                        };
                        let live_uid = k8s_eso_verify_live_ownership(
                            &live_store,
                            store_kind,
                            store_name,
                            manifest_identity,
                            &store_uid_ref,
                        )
                        .map_err(|err| k8s_eso_partial_err(err, &applied_labels))?;
                        e.insert(live_uid);
                    }

                    let es_ns = ns.unwrap_or("external-secrets");
                    let target_secret = change
                        .after
                        .get("spec")
                        .and_then(Value::as_object)
                        .and_then(|s| s.get("target"))
                        .and_then(Value::as_object)
                        .and_then(|t| t.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or(name);
                    let adopt_existing = adopt_by_es
                        .get(&(es_ns.to_string(), name.to_string()))
                        .copied()
                        .unwrap_or(false);

                    // C331 & C315 prechecks
                    let is_create = change.kind == ChangeKind::Create;
                    let live_es_uid = if !is_create {
                        let live_es_opt = runner
                            .get_optional("ExternalSecret", name, Some(es_ns))
                            .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                        let Some(live_es) = live_es_opt else {
                            return Err(k8s_eso_partial_err(
                                KmError::capability(
                                    format!(
                                        "refusing UPDATE ExternalSecret {es_ns}/{name}: live resource missing (C315)"
                                    ),
                                    None,
                                ),
                                &applied_labels,
                            ));
                        };
                        if let Some(live_map) = live_es.as_object() {
                            verify_k8s_eso_retarget_allowed(live_map, target_secret)
                                .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                        }
                        let uid = k8s_eso_verify_live_ownership(
                            &live_es,
                            "ExternalSecret",
                            name,
                            manifest_identity,
                            &uid_ref,
                        )
                        .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                        Some(uid)
                    } else {
                        None
                    };

                    // C315 mitigation (provider precheck level; cluster RBAC/admission policy
                    // is still required for full multi-writer race closure).
                    let existing_secret = runner
                        .get_optional("Secret", target_secret, Some(es_ns))
                        .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                    verify_k8s_eso_target_secret_safe(
                        is_create,
                        name,
                        es_ns,
                        target_secret,
                        adopt_existing,
                        live_es_uid.as_deref(),
                        existing_secret.as_ref(),
                    )
                    .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;

                    let manifest_val = k8s_eso_attach_ownership(
                        change.after.clone(),
                        manifest_identity,
                        &uid_ref,
                        Some(target_secret),
                    );
                    runner
                        .apply_single(&manifest_val)
                        .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                    applied_labels.push(format!("ExternalSecret:{es_ns}/{name}"));
                    let kuid = k8s_keeper_uid_from_map(&change.after, &change.title);
                    outcomes.push(make_outcome(change, kuid, change.kind.as_str(), false, None));
                }
            }
            ChangeKind::Delete => {
                if !plan.allow_delete {
                    return Err(k8s_eso_partial_err(
                        KmError::Ownership {
                            reason: format!(
                                "refusing k8s ESO delete on '{}' because plan.allow_delete is false",
                                change.title
                            ),
                            uid_ref: change.uid_ref.clone(),
                            next_action: Some(
                                "re-run with --allow-delete to authorize deletions".to_string(),
                            ),
                        },
                        &applied_labels,
                    ));
                }
                let kind = change
                    .before
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or(&change.resource_type);
                if !matches!(kind, "ClusterSecretStore" | "SecretStore" | "ExternalSecret") {
                    return Err(k8s_eso_partial_err(
                        KmError::capability(
                            format!("refusing kubectl delete for unsupported Kubernetes kind '{kind}'"),
                            None,
                        ),
                        &applied_labels,
                    ));
                }
                let meta = change.before.get("metadata").and_then(Value::as_object);
                let name = meta
                    .and_then(|m| m.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(&change.title);
                let ns = meta.and_then(|m| m.get("namespace")).and_then(Value::as_str);
                runner
                    .delete_single(kind, name, ns)
                    .map_err(|e| k8s_eso_partial_err(e, &applied_labels))?;
                applied_labels.push(format!("delete:{kind}:{name}"));
                let kuid = k8s_keeper_uid_from_map(&change.before, name);
                outcomes.push(make_outcome(change, kuid, "delete", false, None));
            }
        }
    }
    Ok(outcomes)
}

async fn apply_k8s_eso(
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let changes = all_plan_changes(plan);
    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                let kuid = c
                    .keeper_uid
                    .clone()
                    .unwrap_or_else(|| k8s_keeper_uid_from_map(&c.after, &c.title));
                make_outcome(
                    c,
                    kuid,
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    None,
                )
            })
            .collect());
    }

    let kubectl_bin = ensure_cli_binary("kubectl", &["version", "--client"], &[]).await?;
    let mut runner = KubectlEsoRunner {
        kubectl_bin: &kubectl_bin,
    };
    apply_k8s_eso_with_runner(doc, plan, &mut runner)
}

const GENERATED_TERRAFORM_TF: &str = "keeper_pam_generated.tf";

fn escape_hcl_string(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace("${", "$${")
        .replace("%{", "%%{")
}

/// Render deterministic HCL matching Python `TerraformProvider.render_terraform_hcl`
/// (`keeper_pam_generated.tf` with `locals.keeper_manifest_resource_mappings`).
pub(crate) fn render_terraform_hcl(doc: &Value) -> String {
    let mut rows = Vec::new();
    for item in doc
        .get("resource_mappings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(rm) = item.as_object() {
            let fam = rm
                .get("keeper_manifest_family")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let tf_type = rm
                .get("tf_resource_type")
                .and_then(Value::as_str)
                .unwrap_or("null_resource");
            let direction = rm
                .get("direction")
                .and_then(Value::as_str)
                .unwrap_or("keeper_manifest_source");
            rows.push(format!(
                "    {{\n      keeper_manifest_family       = \"{}\"\n      tf_resource_type = \"{}\"\n      direction = \"{}\"\n    }}",
                escape_hcl_string(fam),
                escape_hcl_string(tf_type),
                escape_hcl_string(direction),
            ));
        }
    }
    let joined = rows.join(",\n");
    format!(
        "# Generated by Keeper Manifest. Do not edit by hand.\nlocals {{\n  keeper_manifest_resource_mappings = [\n{joined}\n  ]\n}}\n"
    )
}

fn terraform_exec_opted_in() -> bool {
    std::env::var("KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
}

fn check_terraform_workdir_safe_for_exec(workdir: &Path) -> Result<(), KmError> {
    let meta = km_core::boundaries::fs::stat_nofollow(workdir).map_err(|e| {
        KmError::capability(
            format!("cannot inspect terraform workdir '{}': {e}", workdir.display()),
            None,
        )
    })?;
    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(KmError::manifest(format!(
            "refusing terraform execution in symlink or non-directory workdir '{}'",
            workdir.display()
        )));
    }
    let dot_tf = workdir.join(".terraform");
    if let Ok(dt_meta) = km_core::boundaries::fs::stat_nofollow(&dot_tf) {
        if km_core::boundaries::fs::is_symlink_or_reparse(&dt_meta) {
            return Err(KmError::manifest(format!(
                "refusing terraform execution with symlinked '.terraform' in '{}'",
                workdir.display()
            )));
        }
        if dt_meta.is_dir() {
            let mut stack = vec![dot_tf];
            while let Some(dir) = stack.pop() {
                let rd_tf = km_core::boundaries::fs::read_dir_entries(&dir).map_err(|e| {
                    KmError::capability(format!("cannot inspect '.terraform' dir: {e}"), None)
                })?;
                for ent_res in rd_tf {
                    let ent = ent_res.map_err(|e| {
                        KmError::capability(format!("failed reading '.terraform' entry: {e}"), None)
                    })?;
                    let ep = ent.path();
                    let emeta = km_core::boundaries::fs::stat_nofollow(&ep).map_err(|e| {
                        KmError::manifest(format!("cannot inspect '{}': {e}", ep.display()))
                    })?;
                    if km_core::boundaries::fs::is_symlink_or_reparse(&emeta) {
                        return Err(KmError::manifest(format!(
                            "refusing terraform execution with symlink inside '.terraform': '{}'",
                            ep.display()
                        )));
                    }
                    if emeta.is_dir() {
                        stack.push(ep);
                    } else if emeta.is_file() {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            if emeta.permissions().mode() & 0o111 != 0 {
                                return Err(KmError::manifest(format!(
                                    "refusing terraform execution with pre-planted executable inside '.terraform': '{}'",
                                    ep.display()
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
    let rd = km_core::boundaries::fs::read_dir_entries(workdir).map_err(|e| {
        KmError::capability(
            format!("cannot list terraform workdir '{}': {e}", workdir.display()),
            None,
        )
    })?;
    for entry_res in rd {
        let entry = entry_res.map_err(|e| {
            KmError::capability(format!("failed reading terraform workdir entry: {e}"), None)
        })?;
        let fname = entry.file_name();
        let name = fname.to_string_lossy();
        let lower = name.to_ascii_lowercase();
        if lower == GENERATED_TERRAFORM_TF {
            let fmeta = km_core::boundaries::fs::stat_nofollow(&entry.path()).map_err(|e| {
                KmError::manifest(format!(
                    "cannot inspect '{GENERATED_TERRAFORM_TF}': {e}"
                ))
            })?;
            if km_core::boundaries::fs::is_symlink_or_reparse(&fmeta) || !fmeta.is_file() {
                return Err(KmError::manifest(format!(
                    "refusing symlink or non-regular '{GENERATED_TERRAFORM_TF}'"
                )));
            }
            continue;
        }
        let is_exec_cfg = lower.ends_with(".tf")
            || lower.ends_with(".tf.json")
            || lower.ends_with(".tofu")
            || lower.ends_with(".tofu.json")
            || lower.ends_with(".auto.tfvars")
            || lower.ends_with(".auto.tfvars.json")
            || matches!(
                lower.as_str(),
                ".terraformrc"
                    | "terraform.rc"
                    | ".tfrc"
                    | ".tofurc"
                    | "tofu.rc"
                    | "terraform.tfvars"
                    | "terraform.tfvars.json"
                    | ".terraform.lock.hcl"
            );
        if is_exec_cfg {
            return Err(KmError::manifest(format!(
                "refusing terraform execution in workdir containing unreviewed file '{name}'"
            )));
        }
    }
    Ok(())
}

fn is_terraform_input_filename(lower_name: &str) -> bool {
    lower_name == ".terraform.lock.hcl"
        || lower_name.ends_with(".tf")
        || lower_name.ends_with(".tf.json")
        || lower_name.ends_with(".tofu")
        || lower_name.ends_with(".tofu.json")
        || lower_name.ends_with(".tfvars")
        || lower_name.ends_with(".tfvars.json")
}

fn is_terraform_bound_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("TF_")
        || upper.starts_with("AWS_")
        || upper.starts_with("AZURE_")
        || upper.starts_with("ARM_")
        || upper.starts_with("GOOGLE_")
        || upper.starts_with("GCLOUD_")
        || upper.starts_with("CLOUDSDK_")
}

/// Compute a deterministic SHA-256 digest over Terraform workspace HCL/inputs
/// (including nested local modules), `.terraform/environment`, and effective
/// Terraform/cloud provider env vars without logging any values (C317).
///
/// Fails closed on symlinked workspace roots, subdirectories, input files, or
/// `.terraform/environment`. Excludes top-level `keeper_pam_generated.tf`.
pub(crate) fn compute_terraform_workspace_digest(
    workdir: &Path,
    env_vars: &[(String, String)],
) -> Result<String, KmError> {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    match km_core::boundaries::fs::stat_nofollow(workdir) {
        Err(_) => {
            hasher.update(b"<missing-workdir>");
        }
        Ok(root_meta) => {
            if km_core::boundaries::fs::is_symlink_or_reparse(&root_meta) || !root_meta.is_dir() {
                return Err(KmError::manifest(format!(
                    "refusing symlinked or non-directory Terraform workspace '{}' (C317)",
                    workdir.display()
                )));
            }
            let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
            let mut stack: Vec<PathBuf> = vec![workdir.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let rd = km_core::boundaries::fs::read_dir_entries(&dir).map_err(|e| {
                    KmError::capability(
                        format!("cannot list Terraform workspace '{}': {e}", dir.display()),
                        None,
                    )
                })?;
                let mut child_paths: Vec<PathBuf> = Vec::new();
                for ent_res in rd {
                    let ent = ent_res.map_err(|e| {
                        KmError::capability(
                            format!("failed reading Terraform workspace entry: {e}"),
                            None,
                        )
                    })?;
                    child_paths.push(ent.path());
                }
                child_paths.sort();
                for path in child_paths {
                    let fname = path
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let rel = path
                        .strip_prefix(workdir)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if dir == workdir && (fname == ".terraform" || fname == ".git") {
                        let dmeta = km_core::boundaries::fs::stat_nofollow(&path).map_err(|e| {
                            KmError::manifest(format!("cannot inspect '{rel}': {e}"))
                        })?;
                        if km_core::boundaries::fs::is_symlink_or_reparse(&dmeta) {
                            return Err(KmError::manifest(format!(
                                "refusing symlinked directory '{rel}' inside Terraform workspace (C317)"
                            )));
                        }
                        continue;
                    }
                    let meta = km_core::boundaries::fs::stat_nofollow(&path).map_err(|e| {
                        KmError::manifest(format!("cannot inspect '{rel}': {e}"))
                    })?;
                    if km_core::boundaries::fs::is_symlink_or_reparse(&meta) {
                        return Err(KmError::manifest(format!(
                            "refusing symlinked Terraform workspace entry '{rel}' (C317)"
                        )));
                    }
                    if meta.is_dir() {
                        if fname == ".git" || fname == ".terraform" {
                            continue;
                        }
                        stack.push(path);
                        continue;
                    }
                    if rel == GENERATED_TERRAFORM_TF {
                        continue;
                    }
                    if is_terraform_input_filename(&fname.to_ascii_lowercase()) && meta.is_file() {
                        let data = km_schema::read_file_nofollow_bounded(
                            &path,
                            5 * 1024 * 1024,
                            "Terraform workspace input",
                        )
                        .map_err(|e| {
                            KmError::capability(
                                format!("failed reading Terraform workspace input '{rel}': {e}"),
                                None,
                            )
                        })?;
                        entries.push((rel, data.into_bytes()));
                    }
                }
            }

            let dot_tf_env = workdir.join(".terraform").join("environment");
            if let Ok(env_meta) = km_core::boundaries::fs::stat_nofollow(&dot_tf_env) {
                if km_core::boundaries::fs::is_symlink_or_reparse(&env_meta) {
                    return Err(KmError::manifest(
                        "refusing symlinked .terraform/environment file (C317)".to_string(),
                    ));
                }
                if env_meta.is_file() {
                    let env_data = km_schema::read_file_nofollow_bounded(
                        &dot_tf_env,
                        64 * 1024,
                        "Terraform active workspace file",
                    )
                    .map_err(|e| {
                        KmError::capability(
                            format!("failed reading .terraform/environment: {e}"),
                            None,
                        )
                    })?;
                    entries.push((".terraform/environment".to_string(), env_data.into_bytes()));
                }
            }

            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (rel, data) in entries {
                hasher.update(rel.as_bytes());
                hasher.update(b"\x00");
                hasher.update(data.len().to_string().as_bytes());
                hasher.update(b":");
                hasher.update(&data);
                hasher.update(b"\n");
            }
        }
    }

    let mut env_hasher = Sha256::new();
    let mut bound_env: Vec<(&str, &str)> = env_vars
        .iter()
        .filter(|(k, _)| is_terraform_bound_env_key(k))
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    bound_env.sort_by(|a, b| a.0.cmp(b.0).then_with(|| a.1.cmp(b.1)));
    for (k, v) in bound_env {
        env_hasher.update(k.as_bytes());
        env_hasher.update(b"=");
        env_hasher.update(v.len().to_string().as_bytes());
        env_hasher.update(b":");
        env_hasher.update(v.as_bytes());
        env_hasher.update(b"\n");
    }
    hasher.update(b"<env>");
    hasher.update(hex::encode(env_hasher.finalize()).as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

fn verify_terraform_workspace_digest(
    workdir: &Path,
    expected_digest: &str,
    env_vars: &[(String, String)],
) -> Result<String, KmError> {
    let current = compute_terraform_workspace_digest(workdir, env_vars)?;
    let expected_norm = expected_digest.trim().to_ascii_lowercase();
    if current != expected_norm {
        return Err(KmError::manifest(format!(
            "Terraform workspace digest drifted between plan and apply (expected {expected_norm}, current {current}); re-run plan before applying (C317)"
        )));
    }
    Ok(current)
}

fn write_generated_tf_atomic_0600(workdir: &Path, tf_hcl: &str) -> Result<PathBuf, KmError> {
    let tf_path = resolve_safe_workdir_subpath(workdir, GENERATED_TERRAFORM_TF)?;
    let dir = km_core::boundaries::fs::ensure_dir_nofollow(workdir, "terraform workdir")?;
    dir.write_atomic_0600(
        GENERATED_TERRAFORM_TF,
        tf_hcl.as_bytes(),
        km_core::boundaries::fs::AtomicWriteOptions::default(),
        "terraform config",
    )?;
    Ok(tf_path)
}

async fn discover_terraform(doc: &Value, workdir: &Path) -> Result<Value, KmError> {
    let tf_bin = ensure_cli_binary("terraform", &["version"], &[workdir]).await?;
    let tf_path = resolve_safe_workdir_subpath(workdir, GENERATED_TERRAFORM_TF)?;
    let desired_hcl = render_terraform_hcl(doc);

    if !tf_path.exists() {
        return Ok(json!({
            "initialized": false,
            "has_changes": true,
            "file_in_sync": false,
        }));
    }

    let existing_hcl = km_schema::read_file_nofollow_bounded(
        &tf_path,
        4 * 1024 * 1024,
        GENERATED_TERRAFORM_TF,
    )
    .map_err(|e| {
        KmError::capability(format!("read {GENERATED_TERRAFORM_TF} failed: {e}"), None)
    })?;
    if existing_hcl != desired_hcl {
        // TF-09: Generated HCL on disk is stale compared to desired manifest mappings.
        return Ok(json!({
            "initialized": true,
            "has_changes": true,
            "file_in_sync": false,
        }));
    }

    // TF-11: In provider-less workspaces (pure `locals {}`), `terraform init` does not create
    // `.terraform/`. If the generated file already matches desired HCL byte-for-byte, report
    // converged NOOP instead of looping forever with `create=1`.
    if !workdir.join(".terraform").exists() {
        return Ok(json!({
            "initialized": true,
            "has_changes": false,
            "file_in_sync": true,
        }));
    }

    check_terraform_workdir_safe_for_exec(workdir)?;
    if !terraform_exec_opted_in() {
        return Err(KmError::capability(
            "terraform plan execution requires KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC=1",
            Some("set KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC=1 only after reviewing workdir files".to_string()),
        ));
    }

    let tf_plan_args = vec![
        "plan".to_string(),
        "-detailed-exitcode".to_string(),
        "-input=false".to_string(),
        "-no-color".to_string(),
    ];
    let out = run_safe_cli(&tf_bin, "terraform", &[workdir], &tf_plan_args, Some(workdir), None)
        .map_err(|e| KmError::capability(format!("terraform plan failed: {e}"), None))?;

    match out.status {
        Some(0) => Ok(json!({ "initialized": true, "has_changes": false, "file_in_sync": true })),
        Some(2) => Ok(json!({ "initialized": true, "has_changes": true, "file_in_sync": true })),
        _ => Err(KmError::capability(
            format!("terraform plan failed: {}", redact_str(out.stderr_redacted.trim())),
            None,
        )),
    }
}

fn apply_terraform_with_runner<F>(
    doc: &Value,
    plan: &Plan,
    workdir: &Path,
    env_vars: &[(String, String)],
    mut run_tf: F,
) -> Result<Vec<ApplyOutcome>, KmError>
where
    F: FnMut(&[String]) -> Result<i32, KmError>,
{
    let tf_hcl = render_terraform_hcl(doc);
    let changes = all_plan_changes(plan);

    if km_core::boundaries::fs::stat_nofollow(workdir).is_ok() {
        check_terraform_workdir_safe_for_exec(workdir)?;
    }
    // C317: Bind planned workspace HCL/module/env digest before writing or applying.
    if let Some(expected_digest) = plan
        .terraform_workspace_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        verify_terraform_workspace_digest(workdir, expected_digest, env_vars)?;
    }

    let tf_path = write_generated_tf_atomic_0600(workdir, &tf_hcl)?;
    check_terraform_workdir_safe_for_exec(workdir)?;

    if !workdir.join(".terraform").exists() {
        let init_args = vec![
            "init".to_string(),
            "-input=false".to_string(),
            "-no-color".to_string(),
        ];
        let status = run_tf(&init_args)?;
        if status != 0 {
            return Err(KmError::capability(
                format!("terraform init failed with status {status}"),
                None,
            ));
        }
    }

    // Re-verify digest immediately prior to `terraform apply -auto-approve`.
    if let Some(expected_digest) = plan
        .terraform_workspace_digest
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        verify_terraform_workspace_digest(workdir, expected_digest, env_vars)?;
    }

    let apply_args = vec![
        "apply".to_string(),
        "-auto-approve".to_string(),
        "-input=false".to_string(),
        "-no-color".to_string(),
    ];
    let status = run_tf(&apply_args)?;
    if status != 0 {
        return Err(KmError::capability(
            format!("terraform apply failed with status {status}"),
            None,
        ));
    }

    Ok(changes
        .iter()
        .map(|c| {
            let mut extra = Map::new();
            extra.insert(
                "generated_file".to_string(),
                Value::String(tf_path.display().to_string()),
            );
            let kuid = c.keeper_uid.clone().unwrap_or_else(|| {
                stable_uid(&format!(
                    "tf:{}",
                    c.uid_ref.as_deref().unwrap_or(&c.title)
                ))
            });
            make_outcome(
                c,
                kuid,
                match c.kind {
                    ChangeKind::Conflict => "conflict",
                    ChangeKind::Noop | ChangeKind::Skip => "noop",
                    other => other.as_str(),
                },
                false,
                Some(extra),
            )
        })
        .collect())
}

async fn apply_terraform(
    doc: &Value,
    plan: &Plan,
    dry_run: bool,
    workdir: &Path,
) -> Result<Vec<ApplyOutcome>, KmError> {
    let tf_path = resolve_safe_workdir_subpath(workdir, GENERATED_TERRAFORM_TF)?;
    let changes = all_plan_changes(plan);

    if dry_run {
        return Ok(changes
            .iter()
            .map(|c| {
                let mut extra = Map::new();
                extra.insert(
                    "generated_file".to_string(),
                    Value::String(tf_path.display().to_string()),
                );
                let kuid = c.keeper_uid.clone().unwrap_or_else(|| {
                    stable_uid(&format!(
                        "tf:{}",
                        c.uid_ref.as_deref().unwrap_or(&c.title)
                    ))
                });
                make_outcome(
                    c,
                    kuid,
                    match c.kind {
                        ChangeKind::Noop | ChangeKind::Skip => "noop",
                        other => other.as_str(),
                    },
                    true,
                    Some(extra),
                )
            })
            .collect());
    }

    if !terraform_exec_opted_in() {
        return Err(KmError::capability(
            "terraform apply -auto-approve requires KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC=1",
            Some("set KEEPER_MANIFEST_ALLOW_TERRAFORM_EXEC=1 only after reviewing workdir files".to_string()),
        ));
    }
    let tf_bin = ensure_cli_binary("terraform", &["version"], &[workdir]).await?;
    let env_vars: Vec<(String, String)> = std::env::vars().collect();
    apply_terraform_with_runner(doc, plan, workdir, &env_vars, |args| {
        let out = run_safe_cli(&tf_bin, "terraform", &[workdir], args, Some(workdir), None)
            .map_err(|e| KmError::capability(format!("terraform {} failed: {e}", args[0]), None))?;
        if out.status != Some(0) {
            return Err(KmError::capability(
                format!(
                    "terraform {} failed: {}",
                    args[0],
                    redact_str(out.stderr_redacted.trim())
                ),
                None,
            ));
        }
        Ok(0)
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use km_core::compute_any_family_plan;

    #[tokio::test]
    async fn non_slice4_family_returns_none() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let doc = json!({ "schema": "keeper-vault.v1", "records": [] });
        let disc = discover_slice4_live(None, None, "keeper-vault.v1", &doc, "vault", tmp.path())
            .await
            .expect("non-slice4 discover");
        assert!(disc.is_none());

        let plan = Plan::new("vault", Vec::new(), Vec::new());
        let app = apply_slice4_live(
            None,
            None,
            "keeper-vault.v1",
            &doc,
            &plan,
            true,
            tmp.path(),
        )
        .await
        .expect("non-slice4 apply");
        assert!(app.is_none());
    }

    #[tokio::test]
    async fn static_refusal_families_fail_closed() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let doc = json!({});
        let plan = Plan::new("refused", Vec::new(), Vec::new());
        for &fam in SLICE4_REFUSAL_FAMILIES {
            let err = discover_slice4_live(None, None, fam, &doc, "refused", tmp.path())
                .await
                .expect_err("static refusal discover must fail");
            assert!(matches!(err, KmError::Capability { .. }), "family={fam}");

            let app_err = apply_slice4_live(None, None, fam, &doc, &plan, true, tmp.path())
                .await
                .expect_err("static refusal apply must fail");
            assert!(matches!(app_err, KmError::Capability { .. }), "family={fam}");
        }
    }

    #[test]
    fn safe_workdir_subpath_blocks_traversal_and_absolute_paths() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let ok = resolve_safe_workdir_subpath(tmp.path(), "compliance-evidence/soc2.json")
            .expect("relative subpath allowed");
        assert!(ok.starts_with(tmp.path()));

        assert!(resolve_safe_workdir_subpath(tmp.path(), "../escape.json").is_err());
        assert!(resolve_safe_workdir_subpath(tmp.path(), "sub/../../escape.json").is_err());
        assert!(resolve_safe_workdir_subpath(tmp.path(), "/etc/passwd").is_err());
    }

    #[test]
    fn rt24_compliance_paths_block_forbidden_and_allow_dot_compliance() {
        let tmp = tempfile::tempdir().expect("tempdir");

        // Normal use: dot-dir `.compliance` and nested `.json` evidence file allowed
        let out_dir = resolve_safe_compliance_output_dir(tmp.path(), ".compliance")
            .expect(".compliance output_dir allowed");
        assert_eq!(out_dir, tmp.path().join(".compliance"));
        let ev = resolve_safe_evidence_file(&out_dir, "soc2/evidence.json")
            .expect(".compliance/soc2/evidence.json allowed");
        assert_eq!(ev, out_dir.join("soc2/evidence.json"));

        // output_dir refuses workdir root and forbidden segments
        for bad_dir in ["", ".", "./", ".git", ".git/hooks", "node_modules", ".venv", ".cargo"] {
            assert!(
                resolve_safe_compliance_output_dir(tmp.path(), bad_dir).is_err(),
                "expected refusal for output_dir={bad_dir:?}"
            );
        }

        // evidence_file refuses forbidden segments, forbidden filenames, non-.json, index, and "."
        for bad_file in [
            ".",
            ".git/hooks/pre-commit",
            ".git/config.json",
            "node_modules/x/index.js",
            "Cargo.toml",
            "package.json",
            "notes.txt",
            "script.sh",
            ".km-evidence-index.json",
        ] {
            assert!(
                resolve_safe_evidence_file(&out_dir, bad_file).is_err(),
                "expected refusal for evidence_file={bad_file:?}"
            );
        }
    }

    #[test]
    fn rt24_unicode_casefold_invisible_and_samefile_aliases_rejected() {
        // Explicit case-folding & invisible-char normalization parity
        assert_eq!(normalize_guard_segment("node_module\u{017f}"), "node_modules");
        assert_eq!(normalize_guard_segment(".hu\u{017f}ky"), ".husky");
        assert_eq!(normalize_guard_segment("\u{017f}ite-packages"), "site-packages");
        assert_eq!(normalize_guard_segment("tas\u{212a}file.yml"), "taskfile.yml");
        assert_eq!(normalize_guard_segment("ma\u{212a}efile"), "makefile");
        assert_eq!(normalize_guard_segment("node_modules\u{00A0}"), "node_modules");
        assert_eq!(normalize_guard_segment("node\u{200B}_modules"), "node_modules");
        assert_eq!(normalize_guard_segment("node_modules.. "), "node_modules");
        assert_eq!(
            normalize_guard_segment("\u{FF4E}\u{FF4F}\u{FF44}\u{FF45}_modules"),
            "node_modules"
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let out_dir = resolve_safe_compliance_output_dir(tmp.path(), ".compliance")
            .expect(".compliance output_dir allowed");
        std::fs::create_dir_all(&out_dir).expect("mkdir .compliance");

        // All Unicode lookalikes, Kelvin sign, full-width, NBSP, ZWSP, and trailing dots/spaces refused
        for bad_dir in [
            "node_module\u{017f}",
            ".hu\u{017f}ky",
            "lib/\u{017f}ite-packages",
            ".\u{200B}git",
            "node_modules\u{00A0}",
            "node_modules.. ",
            "\u{FF4E}\u{FF4F}\u{FF44}\u{FF45}_modules",
        ] {
            assert!(
                resolve_safe_compliance_output_dir(tmp.path(), bad_dir).is_err(),
                "expected refusal for output_dir={bad_dir:?}"
            );
        }

        for bad_file in [
            "node_module\u{017f}/a.json",
            ".hu\u{017f}ky/a.json",
            "lib/\u{017f}ite-packages/a.json",
            "tas\u{212a}file.yml",
            "ma\u{212a}efile",
            "pac\u{212a}age.json",
            "ok\u{00A0}.json",
            "ok\u{200B}.json",
            ".km-evidence-index.j\u{017f}on",
            ".km-evidence-index.json.",
        ] {
            assert!(
                resolve_safe_evidence_file(&out_dir, bad_file).is_err(),
                "expected refusal for evidence_file={bad_file:?}"
            );
        }

        // Unix samefile (dev, ino) alias check: hardlink to package.json & index file refused
        #[cfg(unix)]
        {
            let pkg = out_dir.join("package.json");
            let pkg_alias = out_dir.join("benign_alias.json");
            std::fs::write(&pkg, "{}").expect("write package.json");
            std::fs::hard_link(&pkg, &pkg_alias).expect("hardlink package.json");
            assert!(
                resolve_safe_evidence_file(&out_dir, "benign_alias.json").is_err(),
                "hardlink alias to package.json must be refused via (dev, ino)"
            );

            let idx = out_dir.join(EVIDENCE_INDEX_FILE);
            let idx_alias = out_dir.join("other_alias.json");
            std::fs::write(&idx, "{}").expect("write index");
            std::fs::hard_link(&idx, &idx_alias).expect("hardlink index");
            assert!(
                resolve_safe_evidence_file(&out_dir, "other_alias.json").is_err(),
                "hardlink alias to evidence index must be refused via (dev, ino)"
            );

            // Real case-folded directory check (e.g. APFS node_modules vs NODE_MODULES)
            let real_nm = tmp.path().join("node_modules");
            std::fs::create_dir_all(&real_nm).expect("mkdir node_modules");
            assert!(resolve_safe_compliance_output_dir(tmp.path(), "NODE_MODULES").is_err());
        }

        // Normal .compliance/evidence.json still passes
        assert!(resolve_safe_evidence_file(&out_dir, "evidence.json").is_ok());
    }

    #[tokio::test]
    async fn ai_rest_missing_env_returns_capability_error() {
        if std::env::var_os("KEEPER_AI_SERVICE_URL").is_none()
            || std::env::var_os("KEEPER_AI_SERVICE_TOKEN").is_none()
        {
            let tmp = tempfile::tempdir().expect("tempdir");
            let doc = json!({ "schema": "ai-token.v1", "tokens": [] });
            let err = discover_slice4_live(None, None, "ai-token.v1", &doc, "ai", tmp.path())
                .await
                .expect_err("missing AI env must fail");
            assert!(matches!(err, KmError::Capability { .. }));
        }
    }

    #[tokio::test]
    async fn shims_dry_run_work_without_keeper_session() {
        let tmp = tempfile::tempdir().expect("tempdir");

        let eso_doc = json!({
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [{ "name": "ksm-store", "ks_uid": "ksm-secret", "namespace": "external-secrets", "allowed_namespaces": ["prod"] }],
            "external_secrets": [{
                "name": "app-db",
                "store_ref": "ksm-store",
                "namespace": "prod",
                "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ", "property": "password" }]
            }]
        });
        let eso_plan = compute_any_family_plan(
            "keeper-k8s-eso.v1",
            &eso_doc,
            &json!({}),
            "eso",
            false,
            true,
        )
        .expect("plan eso");
        let eso_outcomes = apply_slice4_live(
            None,
            None,
            "keeper-k8s-eso.v1",
            &eso_doc,
            &eso_plan,
            true,
            tmp.path(),
        )
        .await
        .expect("dry-run eso without keeper")
        .expect("slice4 handled");
        assert_eq!(eso_outcomes.len(), 2);
        assert!(eso_outcomes.iter().all(|o| o.details.get("dry_run") == Some(&Value::Bool(true))));

        let tf_doc = json!({
            "schema": "keeper-terraform.v1",
            "resource_mappings": [{
                "keeper_manifest_family": "keeper-vault.v1",
                "tf_resource_type": "keeper_record",
                "direction": "keeper_manifest_source"
            }]
        });
        let tf_plan = compute_any_family_plan(
            "keeper-terraform.v1",
            &tf_doc,
            &json!({}),
            "tf",
            false,
            true,
        )
        .expect("plan tf");
        let tf_outcomes = apply_slice4_live(
            None,
            None,
            "keeper-terraform.v1",
            &tf_doc,
            &tf_plan,
            true,
            tmp.path(),
        )
        .await
        .expect("dry-run tf without keeper")
        .expect("slice4 handled");
        assert_eq!(tf_outcomes.len(), 1);
        assert!(!tmp.path().join("keeper_manifest.tf.json").exists());
    }

    #[test]
    fn epm_collections_and_native_ai_helpers_map_cleanly() {
        let mut wl_map = HashMap::new();
        wl_map.insert("wl.admins".to_string(), vec![7u8; 16]);
        let pol_after = json!({
            "watchlist_ref": "wl.admins",
            "collection_uids": ["wl.admins"]
        });
        let cols = build_epm_policy_linked_collections(pol_after.as_object().unwrap(), &wl_map);
        assert_eq!(cols.len(), 2);
        assert_eq!(cols[0], pedm::PEDM_ALL_AGENTS_UID.to_vec());
        assert_eq!(cols[1], vec![7u8; 16]);

        let ai_pol = json!({
            "name": "high-risk-kill",
            "resource_uid_ref": "pam-environment:resources:PAM_RES_1",
            "applies_to_pam_config_uid_refs": ["pam-environment:pam_configurations:CFG_1"],
            "anomaly_rules": [
                { "sensitivity": "critical", "actions": ["alert", "terminate"] }
            ]
        });
        let (res_uid, cfgs) = extract_ai_policy_targets(ai_pol.as_object().unwrap());
        assert_eq!(res_uid.as_deref(), Some("PAM_RES_1"));
        assert_eq!(cfgs, vec!["CFG_1".to_string()]);
        let (ai_settings, any_term) = build_ai_policy_keeper_settings(ai_pol.as_object().unwrap());
        assert!(any_term);
        assert!(ai_settings.risk_levels.critical.unwrap().ai_session_terminate);

        let tok_after = json!({
            "name": "agent-tok",
            "ttl_seconds": 1800,
            "lock_ip": false,
            "workload_identity": { "max_token_lifetime_seconds": 7200 }
        });
        let add_p = build_ksm_add_client_params("APP_UID", "agent-tok", tok_after.as_object().unwrap());
        assert_eq!(add_p.app, "APP_UID");
        assert_eq!(add_p.name.as_deref(), Some("agent-tok"));
        assert!(!add_p.lock_ip);
        assert_eq!(add_p.first_access_expires_in_min, 30);
        assert_eq!(add_p.access_expires_in_min, Some(120));
    }

    #[tokio::test]
    async fn email_oauth_refused_and_native_fields_mapped() {
        for oauth in ["gmail-oauth", "microsoft-oauth"] {
            let err = validate_email_provider_supported(oauth)
                .expect_err("OAuth email provider must be refused");
            assert!(
                err.to_string().contains(
                    "OAuth email providers ('gmail-oauth', 'microsoft-oauth') require interactive browser authorization and cannot be applied declaratively"
                ),
                "unexpected error: {err}"
            );
        }
        assert_eq!(validate_email_provider_supported("smtp").unwrap(), "smtp");
        assert_eq!(validate_email_provider_supported("ses").unwrap(), "ses");
        assert_eq!(
            validate_email_provider_supported("sendgrid").unwrap(),
            "sendgrid"
        );

        let smtp_after = json!({
            "name": "ops-mailer",
            "provider": "smtp",
            "from_address": "alerts@example.com",
            "smtp_host": "smtp.example.com",
            "smtp_port": 587,
            "smtp_use_tls": true,
            "smtp_use_ssl": false
        });
        let fields = build_native_email_custom_fields(smtp_after.as_object().unwrap(), "smtp");
        let fmap: HashMap<String, String> = fields.into_iter().collect();
        assert_eq!(fmap.get("__email_config__").map(String::as_str), Some("true"));
        assert_eq!(fmap.get("provider").map(String::as_str), Some("smtp"));
        assert_eq!(
            fmap.get("from_address").map(String::as_str),
            Some("alerts@example.com")
        );
        assert_eq!(
            fmap.get("from_name").map(String::as_str),
            Some("Keeper Commander")
        );
        assert_eq!(
            fmap.get("smtp_host").map(String::as_str),
            Some("smtp.example.com")
        );
        assert_eq!(fmap.get("smtp_port").map(String::as_str), Some("587"));
        assert_eq!(fmap.get("smtp_use_tls").map(String::as_str), Some("true"));
        assert_eq!(fmap.get("smtp_use_ssl").map(String::as_str), Some("false"));

        // apply_slice4_live refuses OAuth before even touching Keeper
        let oauth_doc = json!({
            "schema": "keeper-email.v1",
            "name": "bad-email",
            "configs": [{
                "name": "gmail",
                "provider": "gmail-oauth",
                "from_address": "sec@example.com"
            }]
        });
        let oauth_plan = compute_any_family_plan(
            "keeper-email.v1",
            &oauth_doc,
            &json!({}),
            "bad-email",
            false,
            true,
        )
        .expect("plan email");
        let tmp = tempfile::tempdir().expect("tempdir");
        let err = apply_slice4_live(
            None,
            None,
            "keeper-email.v1",
            &oauth_doc,
            &oauth_plan,
            true,
            tmp.path(),
        )
        .await
        .expect_err("apply_slice4_live must refuse OAuth provider");
        assert!(err.to_string().contains("gmail-oauth"));
    }

    #[test]
    fn saas_rotation_fields_and_pam_acl_edge_encode_cleanly() {
        let after = json!({
            "name": "okta-rotator",
            "plugin_name": "okta",
            "enabled": false,
            "config": {
                "okta_org_url": "https://acme.okta.com",
                "api_key": "synthetic-nonsecret-fixture"
            }
        });
        let (saas_type, active, params, extracted_secret) =
            extract_saas_config_fields(after.as_object().unwrap());
        assert_eq!(saas_type, "okta");
        assert_eq!(active, "FALSE");
        assert!(params
            .iter()
            .any(|(k, v)| k == "okta_org_url" && v == "https://acme.okta.com"));
        assert!(!params.iter().any(|(k, _)| k == "api_key"));
        assert!(extracted_secret.is_some());

        let edge = build_pam_saas_acl_edge(
            &[0x11u8; 16],
            &[0x22u8; 16],
            &["SAAS_REC_UID_1".to_string()],
        )
        .expect("build PAM SaaS ACL edge");
        assert_eq!(edge.r#type, 3);
        assert_eq!(edge.r#ref.as_ref().unwrap().r#type, RefType::RftPamUser as i32);
        assert_eq!(
            edge.parent_ref.as_ref().unwrap().r#type,
            RefType::RftPamNetwork as i32
        );
        let parsed: Value = serde_json::from_slice(&edge.content).expect("edge content JSON");
        assert_eq!(parsed.get("belongs_to"), Some(&Value::Bool(false)));
        assert_eq!(
            parsed.pointer("/rotation_settings/noop"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            parsed.pointer("/rotation_settings/saas_record_uid_list"),
            Some(&json!(["SAAS_REC_UID_1"]))
        );
    }

    #[test]
    fn privileged_access_gateway_crypto_and_envelope_roundtrip() {
        let doc = json!({
            "schema": "keeper-privileged-access.v1",
            "pam_config_uid": "pam-environment:pam_configurations:CFG_OKTA_1",
            "users": [{ "username": "alice@example.com" }]
        });
        let cfgs = extract_privileged_access_config_uids(&doc, None);
        assert_eq!(cfgs, vec!["CFG_OKTA_1".to_string()]);

        let key = [0x5Au8; 32];
        let enc_user = encrypt_idp_field("alice@example.com", &key).expect("encrypt user");
        let raw_dec = keeper_crypto::decrypt_aes_v2(&BASE64.decode(&enc_user).unwrap(), &key)
            .expect("decrypt user");
        assert_eq!(raw_dec, b"alice@example.com");

        let action_bytes = build_idp_gateway_action_bytes(
            "rm-add-user-to-group",
            json!({ "configurationUid": "CFG_OKTA_1", "user": enc_user, "groupId": "grp-1" }),
        )
        .expect("action bytes");
        let action_json: Value = serde_json::from_slice(&action_bytes).unwrap();
        assert_eq!(
            action_json.get("action").and_then(Value::as_str),
            Some("rm-add-user-to-group")
        );
        assert_eq!(action_json.get("is_scheduled"), Some(&Value::Bool(false)));

        // Encrypted inner `payload.data.data` round-trips via parse_idp_gateway_response
        let inner_groups = serde_json::to_vec(&json!([
            { "groupId": "grp-1", "name": "Admins", "users": ["alice@example.com"] }
        ]))
        .unwrap();
        let inner_b64 = BASE64.encode(keeper_crypto::encrypt_aes_v2(&inner_groups, &key).unwrap());
        let resp_raw = serde_json::to_string(&json!({
            "payload": {
                "is_ok": true,
                "data": { "data": inner_b64 }
            }
        }))
        .unwrap();
        let parsed = parse_idp_gateway_response(&resp_raw, &key, None).expect("parse gateway resp");
        assert_eq!(
            parsed.pointer("/0/groupId").and_then(Value::as_str),
            Some("grp-1")
        );

        let fail_raw = serde_json::to_string(&json!({
            "payload": { "is_ok": false, "message": "IdP permission denied" }
        }))
        .unwrap();
        let err = parse_idp_gateway_response(&fail_raw, &key, None).expect_err("must fail");
        assert!(err.to_string().contains("IdP permission denied"));
    }

    #[test]
    fn ces_webhook_and_epm_surface_helpers_validate_cleanly() {
        let ces_doc = json!({
            "schema": "continuous-evidence-stream.v1",
            "name": "soc2-stream",
            "destination": {
                "webhook_url": "https://hooks.slack.com/hooks/keeper"
            }
        });
        let (url, tok) = extract_ces_webhook_config(&ces_doc).expect("extract webhook");
        assert_eq!(url, "https://hooks.slack.com/hooks/keeper");
        assert!(tok.is_none());
        let validated = validate_ces_https_webhook_url(&url).expect("valid https webhook");
        assert!(validated.starts_with("https://hooks.slack.com/hooks/keeper"));

        assert!(validate_ces_https_webhook_url("http://hooks.slack.com/hooks/keeper").is_err());
        assert!(validate_ces_https_webhook_url("https://169.254.169.254/latest/meta-data").is_err());

        assert_eq!(normalize_pedm_approval_action("approve").unwrap(), "approve");
        assert_eq!(normalize_pedm_approval_action("denied").unwrap(), "deny");
        assert!(normalize_pedm_approval_action("escalate").is_err());

        let mut wl_map = HashMap::new();
        wl_map.insert("wl.devs".to_string(), vec![0xAAu8; 16]);
        let mut dep_map = HashMap::new();
        let dep_uid = encode_base64url(&[0xBBu8; 16]);
        dep_map.insert("macos-fleet".to_string(), dep_uid.clone());

        let link_item = json!({
            "collection_uid": "wl.devs",
            "link_uid": "macos-fleet",
            "link_type": "deployment"
        });
        let (c_bytes, l_bytes, l_type, composite) = resolve_pedm_collection_link_coords(
            link_item.as_object().unwrap(),
            None,
            &wl_map,
            &dep_map,
        )
        .expect("resolve collection link");
        assert_eq!(c_bytes, vec![0xAAu8; 16]);
        assert_eq!(l_bytes, vec![0xBBu8; 16]);
        assert_eq!(l_type, pedm::CollectionLinkType::CltDeployment as i32);
        assert!(composite.ends_with(&format!(":{dep_uid}")));
    }

    #[test]
    fn tf09_and_tf11_terraform_hcl_format_matches_python_and_detects_edits() {
        let doc_v1 = json!({
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "secretsmanager_login",
                    "direction": "keeper_manifest_source"
                }
            ]
        });
        let hcl_v1 = render_terraform_hcl(&doc_v1);
        assert!(hcl_v1.contains("# Generated by Keeper Manifest. Do not edit by hand."));
        assert!(hcl_v1.contains("keeper_manifest_resource_mappings = ["));
        assert!(hcl_v1.contains("tf_resource_type = \"secretsmanager_login\""));
        assert!(!hcl_v1.contains("keeper-pam-declarative"));

        let doc_v2 = json!({
            "schema": "keeper-terraform.v1",
            "resource_mappings": [
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "secretsmanager_login",
                    "direction": "keeper_manifest_source"
                },
                {
                    "keeper_manifest_family": "keeper-vault.v1",
                    "tf_resource_type": "secretsmanager_folder",
                    "direction": "terraform_source"
                }
            ]
        });
        let hcl_v2 = render_terraform_hcl(&doc_v2);
        assert_ne!(hcl_v1, hcl_v2);
    }

    #[test]
    fn epm_policy_data_normalizes_slug_controls_patterns_users_disabled_and_marker() {
        let after = json!({
            "uid_ref": "fix23-cmd-justify",
            "name": "fix23-cmd-justify",
            "policy_type": "command",
            "status": "enforce",
            "control": ["justify"],
            "enable": "off",
            "application_patterns": ["/usr/bin/id"],
            "target_users": ["alice@example.com"],
        });
        let pdata = build_pedm_policy_data("POL_UID_1", after.as_object().unwrap());
        assert_eq!(pdata.policy_type, "CommandLine");
        assert_eq!(pdata.status, "enforce");
        assert_eq!(pdata.actions.on_success.controls, vec!["JUSTIFY".to_string()]);
        assert_eq!(pdata.application_check, vec!["/usr/bin/id".to_string()]);
        assert_eq!(pdata.user_check, vec!["alice@example.com".to_string()]);
        assert!(parse_epm_disabled(after.as_object().unwrap()));

        let on_after = json!({ "enable": "on" });
        assert!(!parse_epm_disabled(on_after.as_object().unwrap()));

        // Canonical ownership marker object must satisfy `row_owned_by_manifest`
        let marker = canonical_epm_ownership_marker("epm-policy.v1", "fix23-cmd-justify");
        let mut live_row = Map::new();
        live_row.insert("marker".to_string(), marker);
        assert!(km_core::row_owned_by_manifest(&live_row, "epm-policy.v1"));

        // Non-colliding CollectionType for epm_audit_config (must NOT be 201 = CustomMachineCollection)
        assert_ne!(KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE, 201);

        // Explicit `collections` vs default `*` wildcard link
        let mut wl_map = HashMap::new();
        wl_map.insert("col.scoped".to_string(), vec![9u8; 16]);
        let default_cols = build_epm_policy_linked_collections(&Map::new(), &wl_map);
        assert_eq!(default_cols, vec![pedm::PEDM_ALL_AGENTS_UID.to_vec()]);
        let scoped_after = json!({ "collections": ["col.scoped"] });
        let scoped_cols =
            build_epm_policy_linked_collections(scoped_after.as_object().unwrap(), &wl_map);
        assert_eq!(scoped_cols, vec![vec![9u8; 16]]);
    }

    #[test]
    fn epm_collection_type_avoids_plaintext_1000_to_1999_and_preserves_legacy() {
        assert_eq!(KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE, 2101);
        assert_eq!(KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE, 2102);
        assert!(!(1000..2000).contains(&KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE));
        assert!(!(1000..2000).contains(&KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE));

        // Creating a new epm_audit_config uses non-colliding >=2000 type 2101.
        assert_eq!(
            resolve_epm_collection_type("epm_audit_config", ChangeKind::Create, None),
            KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
        );
        assert_eq!(
            resolve_epm_collection_type("epm_audit_config", ChangeKind::Create, Some(201)),
            KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
        );
        // Updating a 201 collection preserves its existing AES-GCM type; legacy 1001 migrates to 2101.
        assert_eq!(
            resolve_epm_collection_type("epm_audit_config", ChangeKind::Update, Some(201)),
            201
        );
        assert_eq!(
            resolve_epm_collection_type("epm_audit_config", ChangeKind::Update, Some(1001)),
            KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
        );
        assert_eq!(
            resolve_epm_collection_type("epm_audit_config", ChangeKind::Update, None),
            KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
        );
        // Sibling collection types also preserve live collection_type on update.
        assert_eq!(
            resolve_epm_collection_type("epm_watchlist", ChangeKind::Update, Some(102)),
            102
        );
        assert_eq!(
            resolve_epm_collection_type("epm_approver", ChangeKind::Update, None),
            KM_EPM_APPROVER_COLLECTION_TYPE
        );

        // `extract_pedm_policy_marker` falls back to `data.extra.keeper_manifest_marker`
        // when `admin_data` is empty and rejects markers without a valid manager.
        let mut policy_with_extra = DecodedPolicyNode {
            policy_uid: "POL_EXTRA".to_string(),
            policy_key: [0u8; 32],
            admin_data: json!({}),
            data: pedm::PolicyData::default(),
            disabled: false,
            created: 0,
            modified: 0,
        };
        policy_with_extra.data.extra.insert(
            "keeper_manifest_marker".to_string(),
            canonical_epm_ownership_marker("my-epm", "pol.1"),
        );
        let fallback_marker =
            extract_pedm_policy_marker(&policy_with_extra).expect("fallback marker extracted");
        assert_eq!(fallback_marker["manifest"], json!("my-epm"));
        assert_eq!(fallback_marker["manager"], json!("keeper-manifest"));
        assert!(extract_pedm_admin_marker(&json!({"manifest": "coincidental"})).is_none());

        // Plaintext UTF-8 encoding/decoding in 1000..1999 vs AES-256-GCM in >=2000.
        let key = [7u8; 32];
        let raw_plain = br#"{"km_kind":"epm_audit_config","enabled":true}"#;
        let encoded_1001 = encode_pedm_collection_payload(1001, raw_plain, &key, "test")
            .expect("encode 1001 plaintext");
        assert_eq!(encoded_1001, raw_plain);
        let decoded_1001 = decode_pedm_collection_payload(1001, &encoded_1001, &key);
        assert_eq!(decoded_1001["enabled"], json!(true));

        let encoded_2101 = encode_pedm_collection_payload(2101, raw_plain, &key, "test")
            .expect("encode 2101 encrypted");
        assert_ne!(encoded_2101, raw_plain);
        let decoded_2101 = decode_pedm_collection_payload(2101, &encoded_2101, &key);
        assert_eq!(decoded_2101["enabled"], json!(true));
    }

    #[test]
    fn kepm_2_5_1_policy_types_and_operator_approval_roundtrip() {
        for (slug, wire, ctrl, want_ctrl) in [
            ("agentic_privilege_elevation", "AgenticPrivilegeElevation", "deny", "DENY"),
            ("agentic_ai", "AgenticAi", "approval", "APPROVAL"),
            ("agentic_access", "AgenticAccess", "operator_approval", "OPERATORAPPROVAL"),
            ("keeper_update", "KeeperUpdate", "allow", "ALLOW"),
        ] {
            let after_val = json!({
                "name": format!("p-{slug}"),
                "policy_type": slug,
                "control": [ctrl],
                "status": "monitor",
            });
            let pdata = build_pedm_policy_data("POL_251", after_val.as_object().unwrap());
            assert_eq!(pdata.policy_type, wire);
            assert_eq!(pdata.actions.on_success.controls, vec![want_ctrl.to_string()]);
        }
        assert_eq!(normalize_epm_control_wire("record"), "RECORD");
    }

    #[test]
    fn epm_deployment_marker_roundtrip_and_unmanaged_isolation() {
        assert_ne!(KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE, 201);
        assert_ne!(
            KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE,
            KM_EPM_AUDIT_CONFIG_COLLECTION_TYPE
        );

        let dep_owned = DecodedDeploymentNode {
            deployment_uid: "DEP_OWNED_1".to_string(),
            name: "qa23-fix-rs-dep".to_string(),
            disabled: true,
            deployment_key: [1u8; 32],
            ec_private_key: Vec::new(),
            ec_public_key: Vec::new(),
            created: 100,
            modified: 200,
        };
        let dep_unmanaged = DecodedDeploymentNode {
            deployment_uid: "Eb7z-VaMAb6oWPz6-EUuVA".to_string(),
            name: "kcm-windows-2022".to_string(),
            disabled: false,
            deployment_key: [2u8; 32],
            ec_private_key: Vec::new(),
            ec_public_key: Vec::new(),
            created: 100,
            modified: 200,
        };

        let marker_payload = build_epm_deployment_marker_payload(
            "keeper-epm.v1",
            &dep_owned.deployment_uid,
            "qa23-fix-rs-dep",
            &dep_owned.name,
        );
        let collections = vec![
            (
                "COL_DEP_MARKER_1".to_string(),
                KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE,
                marker_payload,
            ),
            (
                "COL_WL_1".to_string(),
                KM_EPM_WATCHLIST_COLLECTION_TYPE,
                json!({ "km_kind": "epm_watchlist", "uid_ref": "wl-1", "name": "WL" }),
            ),
        ];

        let markers = extract_epm_deployment_markers(&collections);
        assert_eq!(markers.len(), 1);
        let (col_uid, ctype, marker_val, uref) =
            markers.get("DEP_OWNED_1").expect("owned deployment marker");
        assert_eq!(col_uid, "COL_DEP_MARKER_1");
        assert_eq!(*ctype, KM_EPM_DEPLOYMENT_MARKER_COLLECTION_TYPE);
        assert_eq!(uref.as_deref(), Some("qa23-fix-rs-dep"));

        let owned_json =
            pedm_deployment_to_json(&dep_owned, Some((marker_val, uref.as_deref())));
        assert!(km_core::row_owned_by_manifest(
            owned_json.as_object().unwrap(),
            "keeper-epm.v1"
        ));
        assert_eq!(owned_json["uid_ref"], json!("qa23-fix-rs-dep"));

        let unmanaged_json = pedm_deployment_to_json(&dep_unmanaged, None);
        assert!(!km_core::row_owned_by_manifest(
            unmanaged_json.as_object().unwrap(),
            "keeper-epm.v1"
        ));
        assert!(unmanaged_json.get("marker").is_none());
    }

    #[test]
    fn epm_owner_manifest_prefers_doc_name_and_matches_python_marker() {
        let named = json!({ "schema": "epm-policy.v1", "name": "epm-dogfood-matrix-pol" });
        assert_eq!(resolve_epm_owner_manifest(&named, "epm-policy.v1"), "epm-dogfood-matrix-pol");

        let blank = json!({ "schema": "epm-policy.v1", "name": "   " });
        assert_eq!(resolve_epm_owner_manifest(&blank, "epm-policy.v1"), "epm-policy.v1");

        let unnamed = json!({ "schema": "keeper-epm.v1" });
        assert_eq!(resolve_epm_owner_manifest(&unnamed, "keeper-epm.v1"), "keeper-epm.v1");

        let marker = canonical_epm_ownership_marker(
            resolve_epm_owner_manifest(&named, "epm-policy.v1"),
            "pol.elev.notify",
        );
        let mut live_row = Map::new();
        live_row.insert("marker".to_string(), marker);
        assert!(km_core::row_owned_by_manifest(&live_row, "epm-dogfood-matrix-pol"));
        assert!(!km_core::row_owned_by_manifest(&live_row, "other-manifest"));

        // Flat admin_data written by Python (`{"manager": ..., "manifest": ..., "uid_ref": ...}`)
        // must be exposed as a JSON object `"marker"` so `row_owned_by_manifest` accepts it.
        let py_flat_adm = json!({
            "manager": "keeper-manifest",
            "manifest": "epm-dogfood-matrix-pol",
            "uid_ref": "pol.lp.audit",
        });
        let extracted = extract_pedm_admin_marker(&py_flat_adm).expect("flat python marker");
        let mut py_row = Map::new();
        py_row.insert("marker".to_string(), extracted);
        assert!(km_core::row_owned_by_manifest(&py_row, "epm-dogfood-matrix-pol"));

        // PascalCase + `keeper_manifest_marker` watchlist written by Python must normalize cleanly.
        let mut wl = serde_json::from_value::<Map<String, Value>>(json!({
            "id": "WL_UID_1",
            "Name": "Trusted CLI",
            "Description": "desc",
            "PolicyType": "allowlist",
            "Entries": "[\"/usr/bin/id\"]",
            "keeper_manifest_marker": {
                "manager": "keeper-manifest",
                "manifest": "epm-dogfood-matrix-kepm",
                "uid_ref": "wl.dogfood.allow"
            }
        }))
        .unwrap();
        let m = wl.remove("keeper_manifest_marker").unwrap();
        wl.insert("marker".to_string(), m);
        normalize_watchlist_collection_fields(&mut wl);
        assert_eq!(wl["name"], json!("Trusted CLI"));
        assert_eq!(wl["description"], json!("desc"));
        assert_eq!(wl["policy_type"], json!("allowlist"));
        assert_eq!(wl["entries"], json!(["/usr/bin/id"]));
        assert!(km_core::row_owned_by_manifest(&wl, "epm-dogfood-matrix-kepm"));

        // Canonical PEDM CustomAppCollection type = 102 (matches Commander PedmCollectionAddCommand)
        assert_eq!(KM_EPM_WATCHLIST_COLLECTION_TYPE, 102);
        // `keeper-epm.v1` `elevation_type` maps to expected wire controls in `build_pedm_policy_data`
        for (elev, want) in [("approval", "APPROVAL"), ("denied", "DENY"), ("auto", "ALLOW")] {
            let p_val = json!({
                "name": "elev-pol",
                "elevation_type": elev,
            });
            let pdata = build_pedm_policy_data("POL_ELEV", p_val.as_object().unwrap());
            assert_eq!(pdata.actions.on_success.controls, vec![want.to_string()]);
        }
    }

    #[test]
    fn security_sweep_hcl_ai_url_ces_loopback_and_cli_identifiers() {
        // HCL template injection escaping
        let escaped = escape_hcl_string("ok_${file(\"/etc/passwd\")}_%{if true}x%{endif}\n\"\\");
        assert!(escaped.contains("$${file("), "got: {escaped}");
        assert!(escaped.contains("%%{if true}"), "got: {escaped}");
        assert!(!escaped.contains('\n'), "control char must be stripped: {escaped}");
        assert!(escaped.contains("\\\"\\\\"), "got: {escaped}");

        // AI REST item_id URL path segment safety
        let base = url::Url::parse("https://ai.example.com").unwrap();
        assert!(build_safe_ai_item_url(&base, "/v1/policies", "../admin").is_err());
        assert!(build_safe_ai_item_url(&base, "/v1/policies", "a/b").is_err());
        assert!(build_safe_ai_item_url(&base, "/v1/policies", "a?x=1").is_err());
        assert!(build_safe_ai_item_url(&base, "/v1/policies", "a#frag").is_err());
        assert!(build_safe_ai_item_url(&base, "/v1/policies", "..").is_err());
        assert!(build_safe_ai_item_url(&base, "/v1/policies", " ").is_err());
        let ok_url = build_safe_ai_item_url(&base, "/v1/policies", "pol_123").unwrap();
        assert_eq!(ok_url.as_str(), "https://ai.example.com/v1/policies/pol_123");

        // CES webhook: even with KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK=1, remote http:// is blocked.
        std::env::set_var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK", "1");
        assert!(validate_ces_https_webhook_url("http://siem.example.com/hook").is_err());
        assert!(validate_ces_https_webhook_url("http://127.0.0.1:9999/hook").is_ok());
        std::env::remove_var("KEEPER_MANIFEST_ALLOW_LOCAL_WEBHOOK");
        assert!(validate_ces_https_webhook_url("http://127.0.0.1:9999/hook").is_err());

        // CLI identifier hardening
        assert!(validate_cli_identifier("-n", "ns").is_err());
        assert!(validate_cli_identifier("a/b", "ns").is_err());
        assert!(validate_cli_identifier("a\\b", "ns").is_err());
        assert!(validate_cli_identifier("a b", "ns").is_err());
        assert!(validate_cli_identifier("a\nb", "ns").is_err());
        assert_eq!(validate_cli_identifier("prod-ns-1", "ns").unwrap(), "prod-ns-1");
    }

    #[test]
    fn rt38_cli_executable_env_tf_write_and_exec_gate() {
        // 1. Executable resolution refuses untrusted dirs, relative dirs, and symlinks into untrusted dirs.
        let root = tempfile::tempdir().expect("tempdir");
        let untrusted = root.path().join("untrusted");
        let safe_dir = root.path().join("safe_bin");
        std::fs::create_dir_all(&untrusted).unwrap();
        std::fs::create_dir_all(&safe_dir).unwrap();

        let make_exec = |p: &Path| {
            std::fs::write(p, b"#!/bin/sh\nexit 0\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };

        let evil_bin = untrusted.join("terraform");
        make_exec(&evil_bin);
        let untrusted_canon = std::fs::canonicalize(&untrusted).unwrap();
        let path_only_untrusted = std::env::join_paths([untrusted.as_path()]).unwrap();
        assert!(
            resolve_safe_cli_executable_inner(
                "terraform",
                Some(path_only_untrusted.as_os_str()),
                std::slice::from_ref(&untrusted_canon),
            )
            .is_err(),
            "must refuse executable inside untrusted PATH dir"
        );
        assert!(
            resolve_safe_cli_executable_inner("terraform", Some(std::ffi::OsStr::new(".")), &[])
                .is_err(),
            "must refuse relative PATH entry"
        );
        #[cfg(unix)]
        {
            let link_bin = safe_dir.join("terraform");
            std::os::unix::fs::symlink(&evil_bin, &link_bin).unwrap();
            let path_with_link = std::env::join_paths([safe_dir.as_path()]).unwrap();
            assert!(
                resolve_safe_cli_executable_inner(
                    "terraform",
                    Some(path_with_link.as_os_str()),
                    std::slice::from_ref(&untrusted_canon),
                )
                .is_err(),
                "must refuse symlink resolving into untrusted root"
            );
            std::fs::remove_file(&link_bin).unwrap();
        }
        let good_bin = safe_dir.join("terraform");
        make_exec(&good_bin);
        let path_with_good = std::env::join_paths([untrusted.as_path(), safe_dir.as_path()]).unwrap();
        let resolved = resolve_safe_cli_executable_inner(
            "terraform",
            Some(path_with_good.as_os_str()),
            std::slice::from_ref(&untrusted_canon),
        )
        .expect("must accept safe executable");
        assert_eq!(resolved, std::fs::canonicalize(&good_bin).unwrap());
        assert!(resolve_safe_cli_executable_inner("../terraform", Some(path_with_good.as_os_str()), &[]).is_err());

        // 2. Scrubbed env removes dangerous vars and scopes KUBECONFIG strictly to kubectl.
        let src_env = vec![
            ("HOME".to_string(), "/home/u".to_string()),
            ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
            ("DYLD_INSERT_LIBRARIES".to_string(), "/tmp/evil.dylib".to_string()),
            ("PYTHONPATH".to_string(), "/tmp/py".to_string()),
            ("TF_CLI_ARGS".to_string(), "-var=x=1".to_string()),
            ("TF_CLI_CONFIG_FILE".to_string(), "/tmp/bad.tfrc".to_string()),
            ("GIT_SSH_COMMAND".to_string(), "sh -c id".to_string()),
            ("SSH_ASKPASS".to_string(), "/tmp/ask".to_string()),
            ("KEEPER_PASSWORD".to_string(), "secret".to_string()),
            ("KSM_CONFIG".to_string(), "abc".to_string()),
            ("KUBECONFIG".to_string(), "/home/u/.kube/config".to_string()),
            (
                "PATH".to_string(),
                path_with_good.to_string_lossy().into_owned(),
            ),
        ];
        let tf_env = collect_scrubbed_cli_env(&resolved, "terraform", &src_env, std::slice::from_ref(&untrusted_canon));
        assert_eq!(tf_env.get("HOME").map(String::as_str), Some("/home/u"));
        for bad in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "PYTHONPATH",
            "TF_CLI_ARGS",
            "TF_CLI_CONFIG_FILE",
            "GIT_SSH_COMMAND",
            "SSH_ASKPASS",
            "KEEPER_PASSWORD",
            "KSM_CONFIG",
            "KUBECONFIG",
        ] {
            assert!(!tf_env.contains_key(bad), "terraform env leaked {bad}");
        }
        let tf_path_env = tf_env.get("PATH").expect("PATH present");
        assert!(!tf_path_env.contains("untrusted"), "PATH kept untrusted dir: {tf_path_env}");
        let k8s_env = collect_scrubbed_cli_env(&resolved, "kubectl", &src_env, &[untrusted_canon]);
        assert_eq!(
            k8s_env.get("KUBECONFIG").map(String::as_str),
            Some("/home/u/.kube/config")
        );
        assert!(!k8s_env.contains_key("LD_PRELOAD"));

        // 3. Atomic 0600 write tightens pre-existing loose mode and refuses symlink target.
        let wd = root.path().join("tf_wd");
        std::fs::create_dir_all(&wd).unwrap();
        let tf_file = wd.join(GENERATED_TERRAFORM_TF);
        std::fs::write(&tf_file, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tf_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let written = write_generated_tf_atomic_0600(&wd, "locals {}\n").expect("atomic write");
        assert_eq!(std::fs::read_to_string(&written).unwrap(), "locals {}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&written).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "generated tf must be 0o600");
        }
        assert!(check_terraform_workdir_safe_for_exec(&wd).is_ok());
        std::fs::write(wd.join("evil.tf"), "resource \"null_resource\" \"x\" {}").unwrap();
        assert!(check_terraform_workdir_safe_for_exec(&wd).is_err());
        std::fs::remove_file(wd.join("evil.tf")).unwrap();
        std::fs::write(wd.join(".terraformrc"), "disable_checkpoint = true").unwrap();
        assert!(check_terraform_workdir_safe_for_exec(&wd).is_err());
        std::fs::remove_file(wd.join(".terraformrc")).unwrap();
        #[cfg(unix)]
        {
            let target = root.path().join("outside.tf");
            std::fs::write(&target, "keep").unwrap();
            std::fs::remove_file(&written).unwrap();
            std::os::unix::fs::symlink(&target, &written).unwrap();
            assert!(write_generated_tf_atomic_0600(&wd, "overwrite").is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep");
            std::fs::remove_file(&written).unwrap();
            let real_dot_tf = root.path().join("real_dot_tf");
            std::fs::create_dir_all(&real_dot_tf).unwrap();
            std::os::unix::fs::symlink(&real_dot_tf, wd.join(".terraform")).unwrap();
            assert!(check_terraform_workdir_safe_for_exec(&wd).is_err());
        }
    }

    #[tokio::test]
    async fn rt55_rt56_windows_ads_reserved_names_and_evidence_index_bounds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let wd = tmp.path();
        for bad in [
            "a.json:stream",
            "evidence.json:$DATA",
            "C:foo.json",
            "CON",
            "con.json",
            "NUL.json",
            "prn.txt",
            "AUX/sub.json",
            "COM1.json",
            "LPT9.json",
            "ｃｏｎ.json",
        ] {
            assert!(
                resolve_safe_workdir_subpath(wd, bad).is_err(),
                "must reject Windows ADS / reserved name '{bad}'"
            );
        }
        assert!(resolve_safe_evidence_file(wd, "console.json").is_ok());

        // RT-56: load_evidence_index rejects symlinked and deeply nested JSON.
        let deep = format!(
            "{{\"k\":{}1{}}}",
            "[".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 5),
            "]".repeat(km_schema::DEFAULT_MAX_PARSE_DEPTH + 5)
        );
        let idx = wd.join(EVIDENCE_INDEX_FILE);
        std::fs::write(&idx, deep).unwrap();
        assert!(load_evidence_index(wd).await.is_empty());
        std::fs::remove_file(&idx).unwrap();
        #[cfg(unix)]
        {
            let outside = wd.join("outside.json");
            std::fs::write(&outside, "{\"controls\":[{\"uid_ref\":\"x\"}]}").unwrap();
            std::os::unix::fs::symlink(&outside, &idx).unwrap();
            assert!(load_evidence_index(wd).await.is_empty());
        }
    }

    struct FakeK8sEsoRunner {
        fail_apply_kind: Option<String>,
        live: HashMap<(String, String, String), Value>,
        applied_order: Vec<String>,
        deleted_order: Vec<String>,
    }

    impl FakeK8sEsoRunner {
        fn new() -> Self {
            Self {
                fail_apply_kind: None,
                live: HashMap::new(),
                applied_order: Vec::new(),
                deleted_order: Vec::new(),
            }
        }
    }

    impl K8sEsoRunner for FakeK8sEsoRunner {
        fn apply_single(&mut self, manifest: &Value) -> Result<(), KmError> {
            let kind = manifest["kind"].as_str().unwrap_or("").to_string();
            let name = manifest["metadata"]["name"].as_str().unwrap_or("").to_string();
            let ns = manifest["metadata"]["namespace"]
                .as_str()
                .unwrap_or("")
                .to_string();
            self.applied_order.push(format!("{kind}:{name}"));
            if self.fail_apply_kind.as_deref() == Some(kind.as_str()) {
                return Err(KmError::capability(format!("simulated apply failure on {kind}"), None));
            }
            let mut stored = manifest.clone();
            if let Some(meta) = stored.get_mut("metadata").and_then(Value::as_object_mut) {
                meta.entry("uid".to_string())
                    .or_insert_with(|| Value::String(format!("uid-{kind}-{name}")));
            }
            self.live.insert((kind, ns, name), stored);
            Ok(())
        }

        fn get_optional(
            &mut self,
            kind: &str,
            name: &str,
            namespace: Option<&str>,
        ) -> Result<Option<Value>, KmError> {
            let ns = namespace.unwrap_or("");
            Ok(self
                .live
                .get(&(kind.to_string(), ns.to_string(), name.to_string()))
                .cloned())
        }

        fn delete_single(
            &mut self,
            kind: &str,
            name: &str,
            namespace: Option<&str>,
        ) -> Result<(), KmError> {
            let ns = namespace.unwrap_or("");
            self.deleted_order.push(format!("{kind}:{name}"));
            self.live
                .remove(&(kind.to_string(), ns.to_string(), name.to_string()));
            Ok(())
        }
    }

    #[test]
    fn k8s_eso_c329_store_failure_stops_before_es_and_enforces_single_apply() {
        let doc = json!({
            "schema": "keeper-k8s-eso.v1",
            "eso_stores": [{
                "name": "ksm-store",
                "ks_uid": "ksm-sec",
                "namespace": "external-secrets",
                "allowed_namespaces": ["prod"]
            }],
            "external_secrets": [{
                "name": "app-db",
                "store_ref": "ksm-store",
                "namespace": "prod",
                "target_k8s_secret": "app-db",
                "data": [{ "remote_key": "DB_PASS", "keeper_uid_ref": "AAAAAAAAAAAAAAAAAAAAAQ" }]
            }]
        });
        let plan =
            compute_any_family_plan("keeper-k8s-eso.v1", &doc, &json!({}), "acme-eso", false, false)
                .unwrap();

        // Store failure must abort before ExternalSecret apply is attempted.
        let mut failing = FakeK8sEsoRunner::new();
        failing.fail_apply_kind = Some("ClusterSecretStore".to_string());
        assert!(apply_k8s_eso_with_runner(&doc, &plan, &mut failing).is_err());
        assert_eq!(failing.applied_order, vec!["ClusterSecretStore:ksm-store"]);

        // Happy path applies store strictly before ExternalSecret, one resource per call.
        let mut ok_runner = FakeK8sEsoRunner::new();
        let outcomes = apply_k8s_eso_with_runner(&doc, &plan, &mut ok_runner).unwrap();
        assert_eq!(outcomes.len(), 2);
        assert_eq!(
            ok_runner.applied_order,
            vec!["ClusterSecretStore:ksm-store", "ExternalSecret:app-db"]
        );

        // C315: UPDATE rejects Secret with forged label or wrong ownerReferences UID.
        let live_update = json!({
            "items": [
                {
                    "apiVersion": "external-secrets.io/v1",
                    "kind": "ClusterSecretStore",
                    "metadata": {
                        "name": "ksm-store",
                        "uid": "uid-store-1",
                        "labels": { K8S_ESO_OWNERSHIP_LABEL_KEY: K8S_ESO_MANAGED_BY_VALUE },
                        "annotations": {
                            K8S_ESO_MANAGED_BY_ANNOTATION: K8S_ESO_MANAGED_BY_VALUE,
                            K8S_ESO_MANIFEST_IDENTITY_ANNOTATION: "keeper-k8s-eso.v1",
                            K8S_ESO_UID_REF_ANNOTATION: "ClusterSecretStore:ksm-store"
                        }
                    },
                    "spec": {
                        "conditions": [{ "namespaces": ["prod"] }],
                        "provider": { "keepersecurity": { "authRef": { "name": "ksm-sec", "key": "ksm_config", "namespace": "external-secrets" } } }
                    }
                },
                {
                    "apiVersion": "external-secrets.io/v1",
                    "kind": "ExternalSecret",
                    "metadata": {
                        "name": "app-db",
                        "namespace": "prod",
                        "uid": "uid-es-1",
                        "labels": { K8S_ESO_OWNERSHIP_LABEL_KEY: K8S_ESO_MANAGED_BY_VALUE },
                        "annotations": {
                            K8S_ESO_MANAGED_BY_ANNOTATION: K8S_ESO_MANAGED_BY_VALUE,
                            K8S_ESO_MANIFEST_IDENTITY_ANNOTATION: "keeper-k8s-eso.v1",
                            K8S_ESO_UID_REF_ANNOTATION: "ExternalSecret:prod/app-db",
                            K8S_ESO_TARGET_SECRET_ANNOTATION: "app-db"
                        }
                    },
                    "spec": {
                        "secretStoreRef": { "name": "ksm-store", "kind": "ClusterSecretStore" },
                        "target": { "name": "app-db", "creationPolicy": "Owner" },
                        "data": [{ "secretKey": "OLD", "remoteRef": { "key": "AAAAAAAAAAAAAAAAAAAAAQ" } }]
                    }
                }
            ]
        });
        let upd_plan = compute_any_family_plan(
            "keeper-k8s-eso.v1",
            &doc,
            &live_update,
            "acme-eso",
            false,
            false,
        )
        .unwrap();
        let mut r_forged = FakeK8sEsoRunner::new();
        r_forged.live.insert(
            ("ClusterSecretStore".to_string(), "".to_string(), "ksm-store".to_string()),
            live_update["items"][0].clone(),
        );
        r_forged.live.insert(
            ("ExternalSecret".to_string(), "prod".to_string(), "app-db".to_string()),
            live_update["items"][1].clone(),
        );
        r_forged.live.insert(
            ("Secret".to_string(), "prod".to_string(), "app-db".to_string()),
            json!({
                "kind": "Secret",
                "metadata": {
                    "name": "app-db",
                    "namespace": "prod",
                    "labels": { K8S_ESO_OWNERSHIP_LABEL_KEY: K8S_ESO_MANAGED_BY_VALUE }
                }
            }),
        );
        let err = apply_k8s_eso_with_runner(&doc, &upd_plan, &mut r_forged).unwrap_err();
        assert!(err.to_string().contains("C315"), "expected C315 error, got: {err}");
        assert!(r_forged.applied_order.is_empty());
    }

    #[test]
    fn terraform_c317_workspace_digest_catches_hcl_module_env_workspace_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let wd = tmp.path();
        std::fs::write(wd.join("main.tf"), "resource \"null_resource\" \"a\" {}\n").unwrap();
        std::fs::create_dir_all(wd.join("modules/sub")).unwrap();
        std::fs::write(wd.join("modules/sub/mod.tf"), "output \"x\" { value = 1 }\n").unwrap();
        std::fs::create_dir_all(wd.join(".terraform")).unwrap();
        std::fs::write(wd.join(".terraform/environment"), "default").unwrap();

        let base_env = vec![("TF_VAR_env".to_string(), "staging".to_string())];
        let d0 = compute_terraform_workspace_digest(wd, &base_env).unwrap();

        // Top-level generated file does NOT change workspace digest.
        std::fs::write(wd.join(GENERATED_TERRAFORM_TF), "locals {}\n").unwrap();
        let d_gen = compute_terraform_workspace_digest(wd, &base_env).unwrap();
        assert_eq!(d0, d_gen);

        // HCL edit drift
        std::fs::write(wd.join("main.tf"), "resource \"null_resource\" \"b\" {}\n").unwrap();
        let d_hcl = compute_terraform_workspace_digest(wd, &base_env).unwrap();
        assert_ne!(d0, d_hcl);
        std::fs::write(wd.join("main.tf"), "resource \"null_resource\" \"a\" {}\n").unwrap();

        // Nested module drift
        std::fs::write(wd.join("modules/sub/mod.tf"), "output \"x\" { value = 2 }\n").unwrap();
        let d_mod = compute_terraform_workspace_digest(wd, &base_env).unwrap();
        assert_ne!(d0, d_mod);
        std::fs::write(wd.join("modules/sub/mod.tf"), "output \"x\" { value = 1 }\n").unwrap();

        // .terraform/environment change
        std::fs::write(wd.join(".terraform/environment"), "prod").unwrap();
        let d_ws = compute_terraform_workspace_digest(wd, &base_env).unwrap();
        assert_ne!(d0, d_ws);
        std::fs::write(wd.join(".terraform/environment"), "default").unwrap();

        // TF_VAR_* change
        let prod_env = vec![("TF_VAR_env".to_string(), "prod".to_string())];
        let d_env = compute_terraform_workspace_digest(wd, &prod_env).unwrap();
        assert_ne!(d0, d_env);

        // apply_terraform_with_runner fails closed on stale planned digest BEFORE running apply
        let tf_doc = json!({
            "schema": "keeper-terraform.v1",
            "resource_mappings": []
        });
        let mut stale_plan = Plan::new("keeper-terraform.v1", vec![], vec![]);
        stale_plan.terraform_workspace_digest = Some(d0.clone());
        let mut invoked = false;
        let err = apply_terraform_with_runner(&tf_doc, &stale_plan, wd, &prod_env, |_args| {
            invoked = true;
            Ok(0)
        });
        assert!(err.is_err() && !invoked, "stale digest must block terraform apply");

        // Symlink refusal
        #[cfg(unix)]
        {
            let outside = tmp.path().join("outside.tf");
            std::fs::write(&outside, "variable \"x\" {}\n").unwrap();
            let link_wd = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&outside, link_wd.path().join("evil.tf")).unwrap();
            assert!(compute_terraform_workspace_digest(link_wd.path(), &base_env).is_err());

            let env_link_wd = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(env_link_wd.path().join(".terraform")).unwrap();
            std::os::unix::fs::symlink(
                &outside,
                env_link_wd.path().join(".terraform/environment"),
            )
            .unwrap();
            assert!(compute_terraform_workspace_digest(env_link_wd.path(), &base_env).is_err());
        }
    }

    #[test]
    fn ces_should_delete_audit_alert_gates_on_all_preconditions() {
        let sched_del = Change::new(
            ChangeKind::Delete,
            Some("ces.entries.0".to_string()),
            "evidence_export_schedule",
            "ces.entries.0",
        );
        let fw_del = Change::new(
            ChangeKind::Delete,
            Some("ces.frameworks.0".to_string()),
            "evidence_framework",
            "soc2",
        );
        let alert_create = Change::new(
            ChangeKind::Create,
            Some("ces.audit_alert".to_string()),
            "audit_alert",
            "km-ces:ces",
        );
        let sched_create = Change::new(
            ChangeKind::Create,
            Some("ces.entries.1".to_string()),
            "evidence_export_schedule",
            "ces.entries.1",
        );
        let hook = ("https://hooks.example.com/ces".to_string(), None);

        // (a) allow_delete == false -> never delete alert
        let mut plan_no_del = Plan::new("ces", vec![sched_del.clone()], vec![]);
        plan_no_del.allow_delete = false;
        assert_eq!(
            should_delete_ces_audit_alert(&plan_no_del, None, &plan_no_del.changes, &[]),
            (false, false)
        );

        // (b) framework-only delete when entries empty -> zero audit_alert delete
        let mut plan_fw = Plan::new("ces", vec![fw_del], vec![]);
        plan_fw.allow_delete = true;
        assert_eq!(
            should_delete_ces_audit_alert(&plan_fw, None, &plan_fw.changes, &[]),
            (false, false)
        );

        // (c) webhook configured -> never delete alert
        let mut plan_hook = Plan::new("ces", vec![sched_del.clone(), alert_create.clone()], vec![]);
        plan_hook.allow_delete = true;
        assert_eq!(
            should_delete_ces_audit_alert(&plan_hook, Some(&hook), &plan_hook.changes, &[]),
            (false, false),
            "audit_alert Create alone must not mark has_mutations=true and webhook must block delete"
        );

        // Non-empty entries index -> never delete alert
        let mut plan_del = Plan::new("ces", vec![sched_del.clone()], vec![]);
        plan_del.allow_delete = true;
        assert_eq!(
            should_delete_ces_audit_alert(&plan_del, None, &plan_del.changes, &[json!({"uid_ref": "ces.entries.1"})]),
            (false, false)
        );

        // Upsert present -> never delete alert
        let mut plan_upsert = Plan::new("ces", vec![sched_del, sched_create], vec![]);
        plan_upsert.allow_delete = true;
        assert_eq!(
            should_delete_ces_audit_alert(&plan_upsert, None, &plan_upsert.changes, &[]),
            (false, true)
        );

        // Positive case: all 5 preconditions hold
        assert_eq!(
            should_delete_ces_audit_alert(&plan_del, None, &plan_del.changes, &[]),
            (true, false)
        );
    }

    async fn read_mock_http_request<S: tokio::io::AsyncReadExt + Unpin>(
        stream: &mut S,
    ) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let hdr_end = pos + 4;
                let hdr = std::str::from_utf8(&buf[..pos]).ok()?;
                let content_len = hdr
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < hdr_end + content_len {
                    let n = stream.read(&mut chunk).await.ok()?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                return Some(buf[hdr_end..hdr_end + content_len].to_vec());
            }
        }
    }

    async fn start_ces_audit_alert_mock_server() -> (Keeper, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use base64::engine::general_purpose::STANDARD as BASE64;
        use base64::Engine;
        use keeper_api::proto::authentication::{ApiRequest, ApiRequestPayload};
        use keeper_sdk::{CacheMode, KeeperOptions, SessionData, TlsSettings};
        use prost::Message;
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
        use std::sync::{Arc, Mutex};
        use tokio::io::AsyncWriteExt;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();
        let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (private_key, public_key) = keeper_crypto::generate_ec_keypair().unwrap();
        let private_key = Arc::new(private_key);
        let commands = Arc::new(Mutex::new(Vec::new()));
        let recorded = commands.clone();

        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let private_key = private_key.clone();
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    if let Some(body) = read_mock_http_request(&mut tls).await {
                        let api_req = ApiRequest::decode(body.as_slice()).unwrap();
                        let tk: [u8; 32] = keeper_crypto::decrypt_ec(
                            &api_req.encrypted_transmission_key,
                            &private_key,
                        )
                        .unwrap()
                        .try_into()
                        .unwrap();
                        let req_payload = ApiRequestPayload::decode(
                            keeper_crypto::decrypt_aes_v2(&api_req.encrypted_payload, &tk)
                                .unwrap()
                                .as_slice(),
                        )
                        .unwrap();
                        let cmd_json: Value = serde_json::from_slice(&req_payload.payload).unwrap();
                        let cmd = cmd_json
                            .get("command")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        recorded.lock().unwrap().push(cmd.clone());
                        let reply = match cmd.as_str() {
                            "get_audit_event_dimensions" => json!({
                                "result": "success",
                                "dimensions": {
                                    "audit_event_type": [{
                                        "id": 1,
                                        "name": "security_audit_alert",
                                        "category": "security",
                                        "critical": true
                                    }]
                                }
                            }),
                            "get_enterprise_setting" => json!({
                                "result": "success",
                                "AuditAlertFilter": [
                                    {
                                        "id": 101,
                                        "name": "km-ces:dup-ces",
                                        "filter": { "events": [1] },
                                        "recipients": []
                                    },
                                    {
                                        "id": 102,
                                        "name": "KM-CES:dup-ces",
                                        "filter": { "events": [1] },
                                        "recipients": []
                                    }
                                ],
                                "AuditAlertContext": [
                                    { "id": 101, "disabled": false },
                                    { "id": 102, "disabled": false }
                                ]
                            }),
                            _ => json!({ "result": "success" }),
                        };
                        let resp_bytes = keeper_crypto::encrypt_aes_v2(
                            &serde_json::to_vec(&reply).unwrap(),
                            &tk,
                        )
                        .unwrap();
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            resp_bytes.len()
                        );
                        let _ = tls.write_all(hdr.as_bytes()).await;
                        let _ = tls.write_all(&resp_bytes).await;
                        let _ = tls.flush().await;
                    }
                });
            }
        });

        let (dev_priv, _) = keeper_crypto::generate_ec_keypair().unwrap();
        let ca_pem = ca.pem();
        let opts = KeeperOptions::new()
            .with_cache_mode(CacheMode::Off)
            .with_tls(TlsSettings::new().with_ca_cert(ca_pem.clone()));
        let session = SessionData {
            username: "ces-test@example.com".to_string(),
            server: format!("localhost:{port}"),
            session_token: BASE64.encode([0xAAu8; 32]),
            data_key: BASE64.encode([0x42u8; 32]),
            device_token: BASE64.encode([0x11u8; 32]),
            private_key: BASE64.encode(dev_priv),
            clone_code: None,
            rsa_private_key: None,
            ec_private_key: None,
            account_uid: None,
            server_key_id: 7,
            server_public_key: Some(BASE64.encode(&public_key)),
            router_url: None,
            tls: TlsSettings::new().with_ca_cert(ca_pem),
            session_expires: Some(chrono::Utc::now() + chrono::Duration::hours(2)),
            message_session_uid: None,
        };
        let keeper = Keeper::from_session_with_options(session, &opts)
            .await
            .expect("in-memory Keeper session");
        (keeper, commands)
    }

    #[tokio::test]
    async fn ces_sync_audit_alert_delete_refuses_duplicates_and_webhook_never_deletes() {
        let (keeper, commands) = start_ces_audit_alert_mock_server().await;
        let doc = json!({ "schema": "continuous-evidence-stream.v1", "name": "dup-ces" });

        // (d) 2 duplicate case-insensitive km-ces:{manifest_name} alerts -> KmError::Collision, zero delete calls
        let err = sync_ces_audit_alert_webhook(&keeper, "dup-ces", &doc, None, true, false)
            .await
            .expect_err("duplicate audit alerts must fail closed with Collision");
        assert!(
            matches!(err, KmError::Collision { .. }),
            "expected KmError::Collision, got {err:?}"
        );
        let cmds_after_del = commands.lock().unwrap().clone();
        assert!(
            !cmds_after_del.iter().any(|c| c.contains("put_enterprise_setting") || c.contains("delete")),
            "must not mutate alerts on collision: {cmds_after_del:?}"
        );

        // (c) validated_webhook.is_some() even with should_delete_all=true -> never enters delete branch
        commands.lock().unwrap().clear();
        let hook = ("https://hooks.example.com/ces".to_string(), None);
        let res = sync_ces_audit_alert_webhook(&keeper, "dup-ces", &doc, Some(&hook), true, false)
            .await
            .expect_err("upsert path rejects duplicate alerts with Capability instead of deleting");
        assert!(
            matches!(res, KmError::Capability { .. }),
            "expected upsert ambiguity error (not delete), got {res:?}"
        );
        let cmds_after_hook = commands.lock().unwrap().clone();
        assert!(
            !cmds_after_hook.iter().any(|c| c.contains("delete")),
            "webhook path must never delete alerts: {cmds_after_hook:?}"
        );
    }
}
