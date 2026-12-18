use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_policy::{
    evaluate_access, generate_session_token, hash_session_token, AuditLog, AuditRecord,
    ClientSession, Grant, Operation, PolicyLayer, PrincipalKind, RequestMask, RevisionScope,
};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Edge, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::{CommitOperation, HandshakeRequest, HandshakeResponse};
use ctx_protocol::PROTOCOL_VERSION;
use ctx_store::vault::{
    OutboxEvent, ReadActivity, RetentionClass, StoredClient, StoredGrantRow, VaultStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::framing::{RpcRequest, RpcResponse};

/// Internal live broadcast signal for subscribed connections and instant revocation.
#[derive(Debug, Clone)]
pub enum ServiceSignal {
    Outbox(OutboxEvent),
    GrantRevoked { grant_id: String },
    ClientRevoked { client_id: String },
}

/// Transient in-memory presence record (never persisted to disk).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PresenceRecord {
    pub client_id: String,
    pub capsule_id: String,
    pub updated_at: String,
}

/// Core local authority service coordinating the encrypted `VaultStore`,
/// `ctx-policy` authorization/audit, transient presence, and live event broadcasts.
#[derive(Debug)]
pub struct LocalAuthorityService {
    store: Arc<VaultStore>,
    managed_policy: RwLock<PolicyLayer>,
    owner_policy: RwLock<PolicyLayer>,
    audit: AuditLog,
    presence: RwLock<HashMap<String, Vec<PresenceRecord>>>,
    signals: broadcast::Sender<ServiceSignal>,
}

impl LocalAuthorityService {
    pub fn new(store: Arc<VaultStore>) -> Self {
        let (signals, _) = broadcast::channel(512);
        Self {
            store,
            managed_policy: RwLock::new(PolicyLayer::default()),
            owner_policy: RwLock::new(PolicyLayer::default()),
            audit: AuditLog::new(2048),
            presence: RwLock::new(HashMap::new()),
            signals,
        }
    }

    pub fn store(&self) -> &Arc<VaultStore> {
        &self.store
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit
    }

    pub fn subscribe_signals(&self) -> broadcast::Receiver<ServiceSignal> {
        self.signals.subscribe()
    }

    pub fn set_managed_policy(&self, policy: PolicyLayer) {
        if let Ok(mut g) = self.managed_policy.write() {
            *g = policy;
        }
    }

    pub fn set_owner_policy(&self, policy: PolicyLayer) {
        if let Ok(mut g) = self.owner_policy.write() {
            *g = policy;
        }
    }

    /// Bootstraps a trusted Owner UI session token stored hashed in the vault.
    pub fn bootstrap_owner_session(
        &self,
        display_name: &str,
    ) -> Result<(String, String), ProtocolError> {
        let client_id = format!("owner-{}", Uuid::now_v7().simple());
        let raw_token = generate_session_token();
        let record = StoredClient {
            client_id: client_id.clone(),
            principal_kind: PrincipalKind::OwnerUi.as_str().to_string(),
            display_name: display_name.to_string(),
            token_hash: hash_session_token(&raw_token),
            origin_binding: None,
            revoked: false,
            created_at: Utc::now().to_rfc3339(),
        };
        self.store.save_client(&record)?;
        Ok((client_id, raw_token))
    }

    /// Authenticates a raw bearer token and binds peer OS identity + server-enrolled origin.
    /// Never trusts client-supplied `origin` overrides during authentication!
    pub fn authenticate_token(
        &self,
        raw_token: &str,
        _untrusted_origin: Option<String>,
        peer_pid: Option<u32>,
    ) -> Result<ClientSession, ProtocolError> {
        let hashed = hash_session_token(raw_token);
        let Some(stored) = self.store.find_client_by_token_hash(&hashed)? else {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "invalid session token",
            ));
        };
        if stored.revoked {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "session token has been revoked",
            ));
        }
        let principal = PrincipalKind::parse(&stored.principal_kind)?;
        Ok(ClientSession {
            client_id: stored.client_id,
            principal,
            display_name: stored.display_name,
            origin: stored.origin_binding,
            peer_pid,
            peer_image: None,
        })
    }

    /// Re-verifies a session is still non-revoked in the vault (prevents stale cached sessions).
    pub fn ensure_session_active(
        &self,
        session: &ClientSession,
        raw_token: &str,
    ) -> Result<(), ProtocolError> {
        let hashed = hash_session_token(raw_token);
        let Some(stored) = self.store.find_client_by_token_hash(&hashed)? else {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "session invalid",
            ));
        };
        if stored.revoked || stored.client_id != session.client_id {
            return Err(ProtocolError::new(
                ErrorCode::Unauthorized,
                "session has been revoked",
            ));
        }
        Ok(())
    }

    /// Loads all active, non-expired grants for a client from the encrypted vault,
    /// validating decrypted grant identity against SQL row columns.
    pub fn load_client_grants(&self, client_id: &str) -> Result<Vec<Grant>, ProtocolError> {
        let rows = self.store.list_active_grants_for_client(client_id)?;
        let now = Utc::now();
        let mut grants = Vec::with_capacity(rows.len());
        for row in rows {
            if let Ok(g) = serde_json::from_str::<Grant>(&row.grant_json) {
                if g.client_id == row.client_id
                    && g.grant_id == row.grant_id
                    && g.capsule_id == row.capsule_id
                    && !g.is_expired(now)
                {
                    grants.push(g);
                }
            }
        }
        Ok(grants)
    }

    /// Checks whether a client currently holds an active `Subscribe` grant for `capsule_id`.
    pub fn can_observe_event(&self, session: &ClientSession, capsule_id: &str) -> bool {
        let managed = self
            .managed_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let owner = self
            .owner_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let grants = self
            .load_client_grants(&session.client_id)
            .unwrap_or_default();

        evaluate_access(
            session,
            capsule_id,
            Operation::Subscribe,
            &grants,
            &managed,
            &owner,
            &RequestMask::default(),
            Utc::now(),
        )
        .is_ok()
    }

    /// Dispatches a single RPC request and records a minimal content-free audit event.
    pub fn handle_rpc(
        &self,
        req: &RpcRequest,
        session_opt: &mut Option<(ClientSession, String)>,
        peer_pid: Option<u32>,
    ) -> RpcResponse {
        let started = Instant::now();
        let mut audit_capsule_id: Option<String> = None;

        let dispatch_outcome =
            self.dispatch_inner(req, session_opt, peer_pid, &mut audit_capsule_id);

        let duration_ms = started.elapsed().as_millis() as u64;
        let (client_id, principal) = match session_opt.as_ref() {
            Some((s, _)) => (s.client_id.clone(), s.principal.as_str().to_string()),
            None => ("unauthenticated".to_string(), "anonymous".to_string()),
        };

        let outcome = match &dispatch_outcome {
            Ok(_) => "ok".to_string(),
            Err(e) => e.code.as_str().to_string(),
        };

        self.audit.record(AuditRecord {
            timestamp: Utc::now().to_rfc3339(),
            request_id: req.request_id.clone(),
            client_id,
            principal,
            operation: req.method.clone(),
            capsule_id: audit_capsule_id,
            duration_ms,
            outcome,
        });

        match dispatch_outcome {
            Ok(val) => RpcResponse::ok(req.request_id.clone(), val),
            Err(err) => RpcResponse::err(req.request_id.clone(), err),
        }
    }

    fn dispatch_inner(
        &self,
        req: &RpcRequest,
        session_opt: &mut Option<(ClientSession, String)>,
        peer_pid: Option<u32>,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        match req.method.as_str() {
            "handshake" => {
                let hs: HandshakeRequest =
                    serde_json::from_value(req.params.clone()).map_err(|e| {
                        ProtocolError::new(ErrorCode::InvalidRequest, format!("bad handshake: {e}"))
                    })?;
                if hs.protocol_version != PROTOCOL_VERSION {
                    return Err(ProtocolError::new(
                        ErrorCode::UnsupportedVersion,
                        format!("unsupported protocol version '{}'", hs.protocol_version),
                    ));
                }
                let resp = HandshakeResponse {
                    negotiated_version: PROTOCOL_VERSION.to_string(),
                    enabled_features: Vec::new(),
                };
                return serde_json::to_value(resp).map_err(|e| {
                    ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}"))
                });
            }
            "health.ping" => {
                return Ok(json!({
                    "status": "ok",
                    "protocolVersion": PROTOCOL_VERSION,
                    "vaultLocked": self.store.is_locked(),
                }));
            }
            "auth.authenticate" => {
                let token = req.params["token"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing token")
                })?;
                let origin = req.params["origin"].as_str().map(ToString::to_string);
                let session = self.authenticate_token(token, origin, peer_pid)?;
                let resp = json!({
                    "clientId": session.client_id,
                    "principal": session.principal,
                    "displayName": session.display_name,
                });
                *session_opt = Some((session, token.to_string()));
                return Ok(resp);
            }
            _ => {}
        }

        let (session, raw_token) = session_opt.as_ref().ok_or_else(|| {
            ProtocolError::new(ErrorCode::Unauthorized, "authentication required")
        })?;
        self.ensure_session_active(session, raw_token)?;

        let managed = self
            .managed_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let owner = self
            .owner_policy
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();

        match req.method.as_str() {
            "admin.enroll_client" => self.handle_enroll_client(session, &req.params),
            "admin.revoke_client" => self.handle_revoke_client(session, &req.params),
            "grant.issue" => self.handle_grant_issue(session, &req.params, audit_capsule_id),
            "grant.revoke" => self.handle_grant_revoke(session, &req.params),
            "capsule.create" => self.handle_capsule_create(session, &req.params, audit_capsule_id),
            "capsule.list" => self.handle_capsule_list(session, &req.params, &managed, &owner),
            "capsule.resolve" => self.handle_capsule_resolve(
                session,
                &req.params,
                &managed,
                &owner,
                audit_capsule_id,
            ),
            "capsule.inspect" => self.handle_capsule_inspect(
                session,
                &req.params,
                &managed,
                &owner,
                audit_capsule_id,
            ),
            "capsule.history" => self.handle_capsule_history(
                session,
                &req.params,
                &managed,
                &owner,
                audit_capsule_id,
            ),
            "capsule.commit" => {
                self.handle_capsule_commit(session, &req.params, &managed, &owner, audit_capsule_id)
            }
            "payload.read" => {
                self.handle_payload_read(session, &req.params, &managed, &owner, audit_capsule_id)
            }
            "payload.attach" => {
                self.handle_payload_attach(session, &req.params, &managed, &owner, audit_capsule_id)
            }
            "events.resume" => self.handle_events_resume(session, &req.params, &managed, &owner),
            "presence.heartbeat" => {
                self.handle_presence(session, &req.params, &managed, &owner, audit_capsule_id)
            }
            other => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown RPC method '{other}'"),
            )),
        }
    }

    fn require_owner(session: &ClientSession) -> Result<(), ProtocolError> {
        if session.principal != PrincipalKind::OwnerUi {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "administrative operation requires trusted owner UI session",
            ));
        }
        Ok(())
    }

    fn handle_enroll_client(
        &self,
        session: &ClientSession,
        params: &Value,
    ) -> Result<Value, ProtocolError> {
        Self::require_owner(session)?;
        let principal_str = params["principal"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing principal"))?;
        let principal = PrincipalKind::parse(principal_str)?;
        let display_name = params["displayName"]
            .as_str()
            .unwrap_or("unnamed-client")
            .to_string();
        let origin_binding = params["originBinding"].as_str().map(ToString::to_string);
        if principal == PrincipalKind::BrowserPage && origin_binding.is_none() {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "browser_page enrollment requires server-bound originBinding",
            ));
        }

        let client_id = format!("cli-{}", Uuid::now_v7().simple());
        let raw_token = generate_session_token();
        let stored = StoredClient {
            client_id: client_id.clone(),
            principal_kind: principal.as_str().to_string(),
            display_name,
            token_hash: hash_session_token(&raw_token),
            origin_binding,
            revoked: false,
            created_at: Utc::now().to_rfc3339(),
        };
        self.store.save_client(&stored)?;
        Ok(json!({
            "clientId": client_id,
            "principal": principal,
            "token": raw_token,
        }))
    }

    fn handle_revoke_client(
        &self,
        session: &ClientSession,
        params: &Value,
    ) -> Result<Value, ProtocolError> {
        Self::require_owner(session)?;
        let client_id = params["clientId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing clientId"))?;
        self.store.revoke_client(client_id)?;
        let _ = self.signals.send(ServiceSignal::ClientRevoked {
            client_id: client_id.to_string(),
        });
        Ok(json!({ "revoked": true, "clientId": client_id }))
    }

    fn handle_grant_issue(
        &self,
        session: &ClientSession,
        params: &Value,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        Self::require_owner(session)?;
        let grant: Grant = serde_json::from_value(params.clone()).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("invalid grant payload: {e}"),
            )
        })?;
        *audit_capsule_id = Some(grant.capsule_id.clone());

        let row = StoredGrantRow {
            grant_id: grant.grant_id.clone(),
            client_id: grant.client_id.clone(),
            capsule_id: grant.capsule_id.clone(),
            grant_json: serde_json::to_string(&grant).map_err(|e| {
                ProtocolError::new(ErrorCode::InternalError, format!("grant encode: {e}"))
            })?,
            revoked: false,
            expires_at: grant.expires_at.map(|t| t.to_rfc3339()),
            created_at: Utc::now().to_rfc3339(),
        };
        self.store.save_grant(&row)?;
        Ok(json!({ "grantId": grant.grant_id, "issued": true }))
    }

    fn handle_grant_revoke(
        &self,
        session: &ClientSession,
        params: &Value,
    ) -> Result<Value, ProtocolError> {
        Self::require_owner(session)?;
        let grant_id = params["grantId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing grantId"))?;
        let revoked = self.store.revoke_grant(grant_id)?;
        let _ = self.signals.send(ServiceSignal::GrantRevoked {
            grant_id: grant_id.to_string(),
        });
        Ok(json!({ "revoked": revoked, "grantId": grant_id }))
    }

    fn handle_capsule_create(
        &self,
        session: &ClientSession,
        params: &Value,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        // Creating new top-level capsules requires trusted Owner UI by default.
        Self::require_owner(session)?;
        let namespace = params["namespace"].as_str().unwrap_or("local");
        let alias = params["alias"].as_str();
        let idempotency_key = params["idempotencyKey"].as_str();
        let nodes: Vec<Node> = if params["nodes"].is_null() {
            Vec::new()
        } else {
            serde_json::from_value(params["nodes"].clone()).map_err(|e| {
                ProtocolError::new(ErrorCode::InvalidRequest, format!("invalid nodes: {e}"))
            })?
        };
        let edges: Vec<Edge> = if params["edges"].is_null() {
            Vec::new()
        } else {
            serde_json::from_value(params["edges"].clone()).map_err(|e| {
                ProtocolError::new(ErrorCode::InvalidRequest, format!("invalid edges: {e}"))
            })?
        };
        let retention = match params["retentionClass"].as_str() {
            Some("ephemeral") => RetentionClass::Ephemeral,
            _ => RetentionClass::Active,
        };

        let summary = self.store.create_capsule(
            &session.client_id,
            idempotency_key,
            namespace,
            alias,
            nodes,
            edges,
            retention,
        )?;
        *audit_capsule_id = Some(summary.id.clone());
        self.broadcast_latest_outbox(&summary.id, &summary.head_revision);
        serde_json::to_value(summary)
            .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}")))
    }

    fn handle_capsule_list(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
    ) -> Result<Value, ProtocolError> {
        let include_archived = params["includeArchived"].as_bool().unwrap_or(false);
        let all = self.store.list_capsules(include_archived)?;
        let grants = self.load_client_grants(&session.client_id)?;
        let now = Utc::now();

        let visible: Vec<_> = all
            .into_iter()
            .filter_map(|mut c| {
                let eff = evaluate_access(
                    session,
                    &c.id,
                    Operation::List,
                    &grants,
                    managed,
                    owner,
                    &RequestMask::default(),
                    now,
                )
                .ok()?;
                // Do not leak live head_revision or local_seq to PinnedRevision grants!
                if let RevisionScope::PinnedRevision { revision_id } = eff.revision_scope {
                    c.head_revision = revision_id;
                    c.local_seq = 0;
                }
                Some(c)
            })
            .collect();
        Ok(json!({ "capsules": visible }))
    }

    fn handle_capsule_resolve(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let raw_uri = params["uri"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing uri"))?;
        // Resolve capsule ID ONLY first and authorize BEFORE checking `?rev=` (no existence oracle!).
        let (capsule_id, uri) = self.store.resolve_capsule_id_only(raw_uri)?;
        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            &capsule_id,
            Operation::Inspect,
            &grants,
            managed,
            owner,
            &RequestMask::default(),
            Utc::now(),
        )?;
        let head = self
            .store
            .inspect_capsule(&capsule_id, None, ReadActivity::Background)?
            .revision;
        let authorized_rev = eff.authorize_revision(uri.rev.as_deref(), &head)?;
        // Verify authorized revision actually exists.
        let _ = self.store.inspect_capsule(
            &capsule_id,
            Some(&authorized_rev),
            ReadActivity::Background,
        )?;
        *audit_capsule_id = Some(capsule_id.clone());

        Ok(json!({
            "capsuleId": capsule_id,
            "revisionId": authorized_rev,
            "nodeId": uri.node_id,
            "canonicalUri": uri.to_canonical_string(),
        }))
    }

    fn handle_capsule_inspect(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let requested_rev = params["revision"].as_str();
        let mask: RequestMask = if params["mask"].is_null() {
            RequestMask::default()
        } else {
            serde_json::from_value(params["mask"].clone()).map_err(|e| {
                ProtocolError::new(ErrorCode::InvalidRequest, format!("invalid mask: {e}"))
            })?
        };

        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            capsule_id,
            Operation::Inspect,
            &grants,
            managed,
            owner,
            &mask,
            Utc::now(),
        )?;

        let head_manifest =
            self.store
                .inspect_capsule(capsule_id, None, ReadActivity::Background)?;
        let target_rev = eff.authorize_revision(requested_rev, &head_manifest.revision)?;

        let activity = if session.principal == PrincipalKind::OwnerUi {
            ReadActivity::User
        } else {
            ReadActivity::Background
        };
        let manifest = self
            .store
            .inspect_capsule(capsule_id, Some(&target_rev), activity)?;
        let filtered = eff.filter_manifest(&manifest);
        *audit_capsule_id = Some(capsule_id.to_string());

        serde_json::to_value(filtered)
            .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}")))
    }

    fn handle_capsule_history(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            capsule_id,
            Operation::InspectHistory,
            &grants,
            managed,
            owner,
            &RequestMask::default(),
            Utc::now(),
        )?;
        if !matches!(eff.revision_scope, RevisionScope::FullHistory) {
            return Err(ProtocolError::new(ErrorCode::NotFound, "history not found"));
        }
        *audit_capsule_id = Some(capsule_id.to_string());
        let revs = self.store.list_revisions(capsule_id)?;
        Ok(json!({ "revisions": revs }))
    }

    fn handle_capsule_commit(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let base_revision = params["baseRevision"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing baseRevision"))?;
        let idempotency_key = params["idempotencyKey"].as_str().ok_or_else(|| {
            ProtocolError::new(ErrorCode::InvalidRequest, "missing idempotencyKey")
        })?;
        let operations: Vec<CommitOperation> = serde_json::from_value(params["operations"].clone())
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    format!("invalid operations: {e}"),
                )
            })?;

        // Check authorization BEFORE replaying prior idempotent results or validating ops!
        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            capsule_id,
            Operation::Commit,
            &grants,
            managed,
            owner,
            &RequestMask::default(),
            Utc::now(),
        )?;

        // Inspect the base revision to verify existing node/edge media types and scopes.
        let base_manifest = self.store.inspect_capsule(
            capsule_id,
            Some(base_revision),
            ReadActivity::Background,
        )?;
        let mut pending_nodes: BTreeMap<String, String> = base_manifest
            .nodes
            .iter()
            .map(|n| (n.id.clone(), n.media_type.clone()))
            .collect();
        let existing_edges: BTreeMap<String, (String, String)> = base_manifest
            .edges
            .iter()
            .map(|e| (e.id.clone(), (e.source.clone(), e.target.clone())))
            .collect();

        // Enforce scope, media-type denials, and server-authenticated origin on every operation.
        let mut sanitized_ops = Vec::with_capacity(operations.len());
        let is_owner = session.principal == PrincipalKind::OwnerUi;
        let is_node_scoped = eff.visible_nodes.is_some() || !eff.hidden_nodes.is_empty();
        for op in operations {
            match op {
                CommitOperation::UpsertNode { mut node } => {
                    if !eff.is_node_visible(&node.id, &node.media_type) {
                        return Err(ProtocolError::new(
                            ErrorCode::Forbidden,
                            "cannot write to out-of-scope node or denied media type",
                        ));
                    }
                    if let Some(existing_mt) = pending_nodes.get(&node.id) {
                        if !eff.is_node_visible(&node.id, existing_mt) {
                            return Err(ProtocolError::new(
                                ErrorCode::Forbidden,
                                "cannot overwrite hidden node or denied media type",
                            ));
                        }
                    }
                    if !is_owner {
                        node.origin.actor = format!("client:{}", session.client_id);
                        node.origin.authenticated = Some(false);
                    }
                    pending_nodes.insert(node.id.clone(), node.media_type.clone());
                    sanitized_ops.push(CommitOperation::UpsertNode { node });
                }
                CommitOperation::RemoveNode { node_id } => {
                    let existing_mt = pending_nodes
                        .get(&node_id)
                        .map_or("application/octet-stream", String::as_str);
                    if !eff.is_node_visible(&node_id, existing_mt) {
                        return Err(ProtocolError::new(
                            ErrorCode::Forbidden,
                            "cannot delete hidden or out-of-scope node",
                        ));
                    }
                    pending_nodes.remove(&node_id);
                    sanitized_ops.push(CommitOperation::RemoveNode { node_id });
                }
                CommitOperation::UpsertEdge { mut edge } => {
                    let src_mt = pending_nodes
                        .get(&edge.source)
                        .map_or("application/octet-stream", String::as_str);
                    let dst_mt = pending_nodes
                        .get(&edge.target)
                        .map_or("application/octet-stream", String::as_str);
                    if !eff.is_node_visible(&edge.source, src_mt)
                        || !eff.is_node_visible(&edge.target, dst_mt)
                    {
                        return Err(ProtocolError::new(
                            ErrorCode::Forbidden,
                            "cannot link hidden or out-of-scope nodes",
                        ));
                    }
                    if !is_owner {
                        edge.origin = Some(OriginRecord {
                            actor: format!("client:{}", session.client_id),
                            observed_at: Utc::now().to_rfc3339(),
                            authenticated: Some(false),
                            capture_kind: None,
                            imported_from: None,
                            extra: BTreeMap::new(),
                        });
                    }
                    sanitized_ops.push(CommitOperation::UpsertEdge { edge });
                }
                CommitOperation::RemoveEdge { edge_id } => {
                    if let Some((src, dst)) = existing_edges.get(&edge_id) {
                        let src_mt = pending_nodes
                            .get(src)
                            .map_or("application/octet-stream", String::as_str);
                        let dst_mt = pending_nodes
                            .get(dst)
                            .map_or("application/octet-stream", String::as_str);
                        if !eff.is_node_visible(src, src_mt) || !eff.is_node_visible(dst, dst_mt) {
                            return Err(ProtocolError::new(
                                ErrorCode::Forbidden,
                                "cannot remove edge touching hidden or out-of-scope nodes",
                            ));
                        }
                    }
                    sanitized_ops.push(CommitOperation::RemoveEdge { edge_id });
                }
                CommitOperation::SetExtension { namespace, value } => {
                    if is_node_scoped {
                        return Err(ProtocolError::new(
                            ErrorCode::Forbidden,
                            "node-scoped grant cannot modify capsule-level extensions",
                        ));
                    }
                    sanitized_ops.push(CommitOperation::SetExtension { namespace, value });
                }
            }
        }

        let committed = self.store.commit_revision(
            &session.client_id,
            capsule_id,
            base_revision,
            idempotency_key,
            &sanitized_ops,
        )?;
        *audit_capsule_id = Some(capsule_id.to_string());
        self.broadcast_latest_outbox(capsule_id, &committed.revision);
        // Filter response through EffectiveAccess so commit never leaks hidden nodes!
        let filtered = eff.filter_manifest(&committed);
        serde_json::to_value(filtered)
            .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}")))
    }

    fn handle_payload_read(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let node_id = params["nodeId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing nodeId"))?;
        let requested_rev = params["revision"].as_str();
        let mask: RequestMask = if params["mask"].is_null() {
            RequestMask::default()
        } else {
            serde_json::from_value(params["mask"].clone()).map_err(|e| {
                ProtocolError::new(ErrorCode::InvalidRequest, format!("invalid mask: {e}"))
            })?
        };

        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            capsule_id,
            Operation::ReadPayload,
            &grants,
            managed,
            owner,
            &mask,
            Utc::now(),
        )?;

        let head = self
            .store
            .inspect_capsule(capsule_id, None, ReadActivity::Background)?;
        let rev_id = eff.authorize_revision(requested_rev, &head.revision)?;
        let manifest =
            self.store
                .inspect_capsule(capsule_id, Some(&rev_id), ReadActivity::Background)?;

        let node = manifest
            .nodes
            .iter()
            .find(|n| n.id == node_id)
            .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "node not found"))?;

        if !eff.is_node_visible(&node.id, &node.media_type) {
            // Indistinguishable NOT_FOUND for withheld nodes.
            return Err(ProtocolError::new(ErrorCode::NotFound, "node not found"));
        }
        if eff.disclosure.require_masking {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "raw payload.read is blocked under mandatory masking policy; use redacted projection",
            ));
        }

        let bytes = self.store.read_payload(capsule_id, &rev_id, node_id)?;
        if let Some(max_b) = eff.disclosure.max_payload_bytes {
            if bytes.len() as u64 > max_b {
                return Err(ProtocolError::new(
                    ErrorCode::PolicyBlocked,
                    "payload exceeds policy byte limit",
                ));
            }
        }

        let offset = params["offset"].as_u64().unwrap_or(0) as usize;
        let slice = if let Some(len) = params["length"].as_u64() {
            let start = offset.min(bytes.len());
            let end = start.saturating_add(len as usize).min(bytes.len());
            &bytes[start..end]
        } else {
            let start = offset.min(bytes.len());
            &bytes[start..]
        };

        *audit_capsule_id = Some(capsule_id.to_string());
        Ok(json!({
            "capsuleId": capsule_id,
            "revisionId": rev_id,
            "nodeId": node_id,
            "mediaType": node.media_type,
            "totalSize": bytes.len(),
            "base64": STANDARD.encode(slice),
        }))
    }

    fn handle_payload_attach(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        // Reject arbitrary filesystem path requests (RFC-CTX-001 Section 3.2)!
        if params.get("path").is_some()
            || params.get("filePath").is_some()
            || params.get("localPath").is_some()
        {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "arbitrary filesystem path attachment is forbidden; supply explicit payload bytes or approved handle",
            ));
        }

        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let base_revision = params["baseRevision"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing baseRevision"))?;
        let idempotency_key = params["idempotencyKey"].as_str().ok_or_else(|| {
            ProtocolError::new(ErrorCode::InvalidRequest, "missing idempotencyKey")
        })?;
        let node_id = params["nodeId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing nodeId"))?;
        let media_type = params["mediaType"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing mediaType"))?;
        let b64 = params["base64"].as_str().ok_or_else(|| {
            ProtocolError::new(ErrorCode::InvalidRequest, "missing base64 payload")
        })?;

        let grants = self.load_client_grants(&session.client_id)?;
        let eff = evaluate_access(
            session,
            capsule_id,
            Operation::AttachPayload,
            &grants,
            managed,
            owner,
            &RequestMask::default(),
            Utc::now(),
        )?;
        if !eff.is_node_visible(node_id, media_type) {
            return Err(ProtocolError::new(
                ErrorCode::Forbidden,
                "cannot attach payload to hidden node or denied media type",
            ));
        }
        let base_manifest = self.store.inspect_capsule(
            capsule_id,
            Some(base_revision),
            ReadActivity::Background,
        )?;
        if let Some(existing) = base_manifest.nodes.iter().find(|n| n.id == node_id) {
            if !eff.is_node_visible(&existing.id, &existing.media_type) {
                return Err(ProtocolError::new(
                    ErrorCode::Forbidden,
                    "cannot overwrite hidden node or denied media type",
                ));
            }
        }

        let node = Node {
            id: node_id.to_string(),
            media_type: media_type.to_string(),
            payload: PayloadDescriptor::Inline {
                base64: b64.to_string(),
            },
            origin: OriginRecord {
                actor: format!("client:{}", session.client_id),
                observed_at: Utc::now().to_rfc3339(),
                authenticated: Some(session.principal == PrincipalKind::OwnerUi),
                capture_kind: None,
                imported_from: None,
                extra: BTreeMap::new(),
            },
            schema_uri: None,
            extensions: None,
            extra: BTreeMap::new(),
        };

        let committed = self.store.commit_revision(
            &session.client_id,
            capsule_id,
            base_revision,
            idempotency_key,
            &[CommitOperation::UpsertNode { node }],
        )?;
        *audit_capsule_id = Some(capsule_id.to_string());
        self.broadcast_latest_outbox(capsule_id, &committed.revision);
        let filtered = eff.filter_manifest(&committed);
        serde_json::to_value(filtered)
            .map_err(|e| ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}")))
    }

    fn handle_events_resume(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
    ) -> Result<Value, ProtocolError> {
        let mut cursor = params["cursor"].as_i64().unwrap_or(0);
        let limit = params["limit"].as_u64().unwrap_or(100).min(500) as usize;
        let grants = self.load_client_grants(&session.client_id)?;
        let now = Utc::now();

        let mut visible_events = Vec::new();
        let mut latest_cursor;

        loop {
            let poll = self.store.poll_outbox_since(cursor, 250)?;
            latest_cursor = poll.latest_cursor;
            if poll.resync_required {
                return Ok(json!({
                    "events": [],
                    "nextCursor": cursor,
                    "latestCursor": poll.latest_cursor,
                    "resyncRequired": true,
                }));
            }
            if poll.events.is_empty() {
                break;
            }
            for ev in poll.events {
                cursor = ev.cursor_seq;
                if evaluate_access(
                    session,
                    &ev.capsule_id,
                    Operation::Subscribe,
                    &grants,
                    managed,
                    owner,
                    &RequestMask::default(),
                    now,
                )
                .is_ok()
                {
                    visible_events.push(ev);
                    if visible_events.len() >= limit {
                        break;
                    }
                }
            }
            if visible_events.len() >= limit || cursor >= latest_cursor {
                break;
            }
        }

        Ok(json!({
            "events": visible_events,
            "nextCursor": cursor,
            "latestCursor": latest_cursor,
            "resyncRequired": false,
        }))
    }

    fn handle_presence(
        &self,
        session: &ClientSession,
        params: &Value,
        managed: &PolicyLayer,
        owner: &PolicyLayer,
        audit_capsule_id: &mut Option<String>,
    ) -> Result<Value, ProtocolError> {
        let capsule_id = params["capsuleId"]
            .as_str()
            .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId"))?;
        let grants = self.load_client_grants(&session.client_id)?;
        let _eff = evaluate_access(
            session,
            capsule_id,
            Operation::Inspect,
            &grants,
            managed,
            owner,
            &RequestMask::default(),
            Utc::now(),
        )?;
        *audit_capsule_id = Some(capsule_id.to_string());

        let now = Utc::now().to_rfc3339();
        if let Ok(mut map) = self.presence.write() {
            let list = map.entry(capsule_id.to_string()).or_default();
            list.retain(|p| p.client_id != session.client_id);
            list.push(PresenceRecord {
                client_id: session.client_id.clone(),
                capsule_id: capsule_id.to_string(),
                updated_at: now,
            });
            return Ok(json!({ "presentCount": list.len() }));
        }
        Ok(json!({ "presentCount": 0 }))
    }

    fn broadcast_latest_outbox(&self, capsule_id: &str, revision_id: &str) {
        if let Ok(Some(ev)) = self
            .store
            .latest_outbox_for_revision(capsule_id, revision_id)
        {
            let _ = self.signals.send(ServiceSignal::Outbox(ev));
        }
    }
}
