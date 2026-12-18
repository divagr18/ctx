#![forbid(unsafe_code)]

//! Model Context Protocol (MCP) stdio adapter for Universal Context Bus (RFC-CTX-001 Phase 7.1).
//!
//! Maps authorized vault operations to MCP tools and resources (`ctx://...` URIs),
//! emits `notifications/resources/updated` for subscribed capsules, supports cursor polling
//! via `ctx_changes`, and enforces `ctx-policy` default-deny grants (a read-only agent cannot mutate).

use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::Utc;
use ctx_policy::{
    evaluate_access, ClientSession, Grant, Operation, PolicyLayer, RequestMask, RevisionScope,
};
use ctx_projection::redaction::RedactionConfig;
use ctx_projection::renderer::{project_capsule, ProjectionRequest, RenderFormat};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Edge, Node, OriginRecord, PayloadDescriptor};
use ctx_protocol::operations::CommitOperation;
use ctx_store::vault::{ReadActivity, VaultStore};
use serde_json::{json, Value};
use uuid::Uuid;

/// Supported MCP specification revision.
pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";

fn is_valid_loopback_host(host: &str) -> bool {
    if host.contains('@') || host.contains('/') || host.contains('\\') || host.contains('?') {
        return false;
    }
    if host == "localhost" || host == "127.0.0.1" || host == "[::1]" {
        return true;
    }
    let port_str = host
        .strip_prefix("localhost:")
        .or_else(|| host.strip_prefix("127.0.0.1:"))
        .or_else(|| host.strip_prefix("[::1]:"));
    port_str.is_some_and(|p| !p.is_empty() && p.parse::<u16>().is_ok())
}

fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

/// Validates optional loopback HTTP transport headers against DNS rebinding and CSRF.
pub fn validate_loopback_http_request(
    host_header: &str,
    origin_header: Option<&str>,
    auth_token: Option<&str>,
    expected_token: &str,
) -> Result<(), ProtocolError> {
    if expected_token.is_empty() {
        return Err(ProtocolError::new(
            ErrorCode::Unauthorized,
            "loopback session token must be non-empty",
        ));
    }
    if !is_valid_loopback_host(host_header) {
        return Err(ProtocolError::new(
            ErrorCode::PolicyBlocked,
            "loopback HTTP rejected non-loopback Host header",
        ));
    }
    if let Some(orig) = origin_header {
        let Some(after_scheme) = orig.strip_prefix("http://") else {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "loopback HTTP rejected non-http or cross-origin Origin header",
            ));
        };
        if !is_valid_loopback_host(after_scheme) {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "loopback HTTP rejected cross-origin Origin header",
            ));
        }
    }
    let Some(tok) = auth_token else {
        return Err(ProtocolError::new(
            ErrorCode::Unauthorized,
            "missing loopback session token",
        ));
    };
    if !constant_time_str_eq(tok, expected_token) {
        return Err(ProtocolError::new(
            ErrorCode::Unauthorized,
            "invalid loopback session token",
        ));
    }
    Ok(())
}

/// Stateful stdio MCP server bound to one authenticated `ClientSession`.
#[derive(Debug)]
pub struct McpServer<'a> {
    store: &'a VaultStore,
    session: ClientSession,
    grants: Vec<Grant>,
    managed_policy: PolicyLayer,
    owner_policy: PolicyLayer,
    subscribed_capsules: BTreeSet<String>,
    last_notified_cursor: i64,
}

impl<'a> McpServer<'a> {
    pub fn new(
        store: &'a VaultStore,
        session: ClientSession,
        grants: Vec<Grant>,
        managed_policy: PolicyLayer,
        owner_policy: PolicyLayer,
    ) -> Self {
        let latest = store
            .poll_outbox_since(0, 1)
            .map(|p| p.latest_cursor)
            .unwrap_or(0);
        Self {
            store,
            session,
            grants,
            managed_policy,
            owner_policy,
            subscribed_capsules: BTreeSet::new(),
            last_notified_cursor: latest,
        }
    }

    pub fn update_grants(&mut self, grants: Vec<Grant>) {
        self.grants = grants;
    }

    /// Handles a single JSON-RPC 2.0 MCP message, returning `None` for notifications
    /// (messages without an `"id"` field per JSON-RPC 2.0 §4.1).
    pub fn handle_jsonrpc_message(&mut self, req: &Value) -> Option<Value> {
        let has_id = req.get("id").is_some();
        let resp = self.handle_jsonrpc(req);
        if has_id {
            Some(resp)
        } else {
            None
        }
    }

    /// Handles a single JSON-RPC 2.0 MCP request and returns the JSON-RPC response.
    pub fn handle_jsonrpc(&mut self, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let Some(method) = req.get("method").and_then(Value::as_str) else {
            return jsonrpc_error(&id, -32600, "INVALID_REQUEST", "missing method");
        };
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        match self.dispatch(method, &params) {
            Ok(result) => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": result,
            }),
            Err(err) => {
                let code = match err.code {
                    ErrorCode::NotFound => -32004,
                    ErrorCode::Forbidden | ErrorCode::PolicyBlocked => -32003,
                    ErrorCode::Unauthorized => -32001,
                    ErrorCode::InvalidRequest => -32602,
                    _ => -32000,
                };
                jsonrpc_error(&id, code, err.code.as_str(), &err.message)
            }
        }
    }

    /// Emits `notifications/resources/updated` JSON-RPC notifications for any subscribed
    /// capsules that committed new revisions since the last check.
    pub fn drain_resource_notifications(&mut self) -> Vec<Value> {
        if self.subscribed_capsules.is_empty() {
            return Vec::new();
        }
        let Ok(poll) = self.store.poll_outbox_since(self.last_notified_cursor, 200) else {
            return Vec::new();
        };
        let now = Utc::now();

        let mut notifs = Vec::new();
        for ev in poll.events {
            // Advance cursor only to actually inspected events (never jumping past unread pages!).
            self.last_notified_cursor = self.last_notified_cursor.max(ev.cursor_seq);
            if !self.subscribed_capsules.contains(&ev.capsule_id) {
                continue;
            }
            if evaluate_access(
                &self.session,
                &ev.capsule_id,
                Operation::Subscribe,
                &self.grants,
                &self.managed_policy,
                &self.owner_policy,
                &RequestMask::default(),
                now,
            )
            .is_ok()
            {
                let uri = format!("ctx://local/id/{}", ev.capsule_id);
                notifs.push(json!({
                    "jsonrpc": "2.0",
                    "method": "notifications/resources/updated",
                    "params": {
                        "uri": uri,
                        "revision": ev.revision_id,
                        "cursor": ev.cursor_seq
                    }
                }));
            }
        }
        notifs
    }

    fn dispatch(&mut self, method: &str, params: &Value) -> Result<Value, ProtocolError> {
        match method {
            "initialize" => Ok(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": { "listChanged": false },
                    "resources": { "subscribe": true, "listChanged": false }
                },
                "serverInfo": {
                    "name": "ctx-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            "notifications/initialized" | "notifications/cancelled" => Ok(json!({})),
            "tools/list" => Ok(json!({
                "tools": [
                    { "name": "ctx_resolve", "description": "Resolve a ctx:// URI within authorized scope" },
                    { "name": "ctx_inspect", "description": "Inspect authorized nodes and edges of a capsule" },
                    { "name": "ctx_append", "description": "Append a node to a capsule (requires write grant)" },
                    { "name": "ctx_link", "description": "Add a directed edge between nodes (requires write grant)" },
                    { "name": "ctx_history", "description": "List immutable revisions (requires history grant)" },
                    { "name": "ctx_read_payload", "description": "Read an authorized node payload" },
                    { "name": "ctx_project", "description": "Render a budgeted, redacted projection of a capsule" },
                    { "name": "ctx_changes", "description": "Poll incremental revision events by cursor" }
                ]
            })),
            "tools/call" => {
                let name = params["name"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing tool name")
                })?;
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                self.call_tool(name, &args)
            }
            "resources/list" => {
                let now = Utc::now();
                let all = self.store.list_capsules(false)?;
                let resources: Vec<Value> = all
                    .into_iter()
                    .filter(|c| {
                        evaluate_access(
                            &self.session,
                            &c.id,
                            Operation::List,
                            &self.grants,
                            &self.managed_policy,
                            &self.owner_policy,
                            &RequestMask::default(),
                            now,
                        )
                        .is_ok()
                    })
                    .map(|c| {
                        json!({
                            "uri": format!("ctx://local/id/{}", c.id),
                            "name": c.alias.unwrap_or_else(|| c.id.clone()),
                            "mimeType": "text/markdown"
                        })
                    })
                    .collect();
                Ok(json!({ "resources": resources }))
            }
            "resources/read" => {
                let uri = params["uri"]
                    .as_str()
                    .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing uri"))?;
                let (capsule_id, parsed_uri) = self.store.resolve_capsule_id_only(uri)?;
                // Require Operation::ReadPayload before disclosing node content!
                let eff = evaluate_access(
                    &self.session,
                    &capsule_id,
                    Operation::ReadPayload,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    Utc::now(),
                )?;
                let head = self
                    .store
                    .inspect_capsule(&capsule_id, None, ReadActivity::Background)?
                    .revision;
                let rev = eff.authorize_revision(parsed_uri.rev.as_deref(), &head)?;
                let proj = project_capsule(
                    self.store,
                    &ProjectionRequest {
                        capsule_id,
                        revision_id: rev,
                        format: RenderFormat::Markdown,
                        lens: parsed_uri.lens,
                        token_budget: parsed_uri.budget.map(|b| b as usize),
                        byte_budget: parsed_uri.byte_budget.map(|b| b as usize),
                        mandatory_node_ids: BTreeSet::new(),
                        range: None,
                        redaction: RedactionConfig::default(),
                        isolate_external_data: true,
                        destination: Some(format!("mcp:{}", self.session.client_id)),
                        create_reversible_map: false,
                        policy_version: "mcp-v1".to_string(),
                    },
                    &eff,
                    None,
                )?;
                Ok(json!({
                    "contents": [{
                        "uri": uri,
                        "mimeType": "text/markdown",
                        "text": proj.output.output_text.unwrap_or_default()
                    }]
                }))
            }
            "resources/subscribe" => {
                let uri = params["uri"]
                    .as_str()
                    .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing uri"))?;
                let (capsule_id, _parsed_uri) = self.store.resolve_capsule_id_only(uri)?;
                let _eff = evaluate_access(
                    &self.session,
                    &capsule_id,
                    Operation::Subscribe,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    Utc::now(),
                )?;
                self.subscribed_capsules.insert(capsule_id);
                Ok(json!({ "subscribed": true }))
            }
            other => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown MCP method '{other}'"),
            )),
        }
    }

    fn call_tool(&self, name: &str, args: &Value) -> Result<Value, ProtocolError> {
        let now = Utc::now();
        match name {
            "ctx_resolve" => {
                let uri = args["uri"]
                    .as_str()
                    .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing uri"))?;
                let (capsule_id, parsed_uri) = self.store.resolve_capsule_id_only(uri)?;
                let eff = evaluate_access(
                    &self.session,
                    &capsule_id,
                    Operation::Inspect,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let head = self
                    .store
                    .inspect_capsule(&capsule_id, None, ReadActivity::Background)?
                    .revision;
                let rev = eff.authorize_revision(parsed_uri.rev.as_deref(), &head)?;
                let _ = self.store.inspect_capsule(
                    &capsule_id,
                    Some(&rev),
                    ReadActivity::Background,
                )?;
                Ok(json!({
                    "capsuleId": capsule_id,
                    "revisionId": rev,
                    "nodeId": parsed_uri.node_id,
                }))
            }
            "ctx_inspect" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::Inspect,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let head = self
                    .store
                    .inspect_capsule(cap_id, None, ReadActivity::Background)?
                    .revision;
                let rev = eff.authorize_revision(args["revision"].as_str(), &head)?;
                let manifest =
                    self.store
                        .inspect_capsule(cap_id, Some(&rev), ReadActivity::Background)?;
                let filtered = eff.filter_manifest(&manifest);
                serde_json::to_value(filtered).map_err(|e| {
                    ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}"))
                })
            }
            "ctx_append" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::Commit,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let summary = self.store.get_capsule_summary(cap_id)?;
                let node_id = args["nodeId"].as_str().map_or_else(
                    || format!("mcp-{}", Uuid::now_v7().simple()),
                    ToString::to_string,
                );
                let media_type = args["mediaType"]
                    .as_str()
                    .unwrap_or("text/plain")
                    .to_string();
                if !eff.is_node_visible(&node_id, &media_type) {
                    return Err(ProtocolError::new(
                        ErrorCode::Forbidden,
                        "cannot append to hidden node or denied media type",
                    ));
                }
                let head_manifest = self.store.inspect_capsule(
                    cap_id,
                    Some(&summary.head_revision),
                    ReadActivity::Background,
                )?;
                if let Some(existing) = head_manifest.nodes.iter().find(|n| n.id == node_id) {
                    if !eff.is_node_visible(&existing.id, &existing.media_type) {
                        return Err(ProtocolError::new(
                            ErrorCode::Forbidden,
                            "cannot overwrite hidden node or denied media type",
                        ));
                    }
                }
                let text = args["text"]
                    .as_str()
                    .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidRequest, "missing text"))?;
                let idem = args["idempotencyKey"].as_str().map_or_else(
                    || format!("mcp-add-{}", Uuid::now_v7().simple()),
                    ToString::to_string,
                );

                let node = Node {
                    id: node_id.clone(),
                    media_type,
                    payload: PayloadDescriptor::Inline {
                        base64: STANDARD.encode(text.as_bytes()),
                    },
                    origin: OriginRecord {
                        actor: format!("mcp:{}", self.session.client_id),
                        observed_at: Utc::now().to_rfc3339(),
                        authenticated: Some(false), // MCP agent outputs remain isolated external data!
                        capture_kind: None,
                        imported_from: None,
                        extra: BTreeMap::new(),
                    },
                    schema_uri: None,
                    extensions: None,
                    extra: BTreeMap::new(),
                };
                let committed = self.store.commit_revision(
                    &self.session.client_id,
                    cap_id,
                    &summary.head_revision,
                    &idem,
                    &[CommitOperation::UpsertNode { node }],
                )?;
                Ok(json!({ "revision": committed.revision, "nodeId": node_id }))
            }
            "ctx_link" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::Commit,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let summary = self.store.get_capsule_summary(cap_id)?;
                let source = args["source"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing source")
                })?;
                let relation = args["relation"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing relation")
                })?;
                let target = args["target"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing target")
                })?;
                let head_manifest = self.store.inspect_capsule(
                    cap_id,
                    Some(&summary.head_revision),
                    ReadActivity::Background,
                )?;
                let src_mt = head_manifest
                    .nodes
                    .iter()
                    .find(|n| n.id == source)
                    .map_or("application/octet-stream", |n| n.media_type.as_str());
                let dst_mt = head_manifest
                    .nodes
                    .iter()
                    .find(|n| n.id == target)
                    .map_or("application/octet-stream", |n| n.media_type.as_str());
                if !eff.is_node_visible(source, src_mt) || !eff.is_node_visible(target, dst_mt) {
                    return Err(ProtocolError::new(ErrorCode::NotFound, "node not found"));
                }
                let edge_id = format!("e-{}", Uuid::now_v7().simple());
                let committed = self.store.commit_revision(
                    &self.session.client_id,
                    cap_id,
                    &summary.head_revision,
                    &format!("mcp-link-{}", Uuid::now_v7().simple()),
                    &[CommitOperation::UpsertEdge {
                        edge: Edge {
                            id: edge_id.clone(),
                            source: source.to_string(),
                            relation: relation.to_string(),
                            target: target.to_string(),
                            origin: None,
                            extensions: None,
                            extra: BTreeMap::new(),
                        },
                    }],
                )?;
                Ok(json!({ "revision": committed.revision, "edgeId": edge_id }))
            }
            "ctx_history" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::InspectHistory,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                if !matches!(eff.revision_scope, RevisionScope::FullHistory) {
                    return Err(ProtocolError::new(ErrorCode::NotFound, "history not found"));
                }
                let revs = self.store.list_revisions(cap_id)?;
                Ok(json!({ "revisions": revs }))
            }
            "ctx_read_payload" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                let node_id = args["nodeId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing nodeId")
                })?;
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::ReadPayload,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let head = self
                    .store
                    .inspect_capsule(cap_id, None, ReadActivity::Background)?
                    .revision;
                let rev = eff.authorize_revision(args["revision"].as_str(), &head)?;
                let manifest =
                    self.store
                        .inspect_capsule(cap_id, Some(&rev), ReadActivity::Background)?;
                let node = manifest
                    .nodes
                    .iter()
                    .find(|n| n.id == node_id)
                    .ok_or_else(|| ProtocolError::new(ErrorCode::NotFound, "node not found"))?;
                if !eff.is_node_visible(&node.id, &node.media_type) {
                    return Err(ProtocolError::new(ErrorCode::NotFound, "node not found"));
                }
                if eff.disclosure.require_masking {
                    return Err(ProtocolError::new(
                        ErrorCode::PolicyBlocked,
                        "raw ctx_read_payload is blocked under mandatory masking policy; use ctx_project",
                    ));
                }
                let bytes = self.store.read_payload(cap_id, &rev, node_id)?;
                if let Some(max_b) = eff.disclosure.max_payload_bytes {
                    if bytes.len() as u64 > max_b {
                        return Err(ProtocolError::new(
                            ErrorCode::PolicyBlocked,
                            "payload exceeds disclosure max_payload_bytes policy",
                        ));
                    }
                }
                Ok(json!({
                    "nodeId": node_id,
                    "mediaType": node.media_type,
                    "size": bytes.len(),
                    "base64": STANDARD.encode(&bytes)
                }))
            }
            "ctx_project" => {
                let cap_id = args["capsuleId"].as_str().ok_or_else(|| {
                    ProtocolError::new(ErrorCode::InvalidRequest, "missing capsuleId")
                })?;
                // Require Operation::ReadPayload before disclosing projected content!
                let eff = evaluate_access(
                    &self.session,
                    cap_id,
                    Operation::ReadPayload,
                    &self.grants,
                    &self.managed_policy,
                    &self.owner_policy,
                    &RequestMask::default(),
                    now,
                )?;
                let head = self
                    .store
                    .inspect_capsule(cap_id, None, ReadActivity::Background)?
                    .revision;
                let rev = eff.authorize_revision(args["revision"].as_str(), &head)?;
                let proj = project_capsule(
                    self.store,
                    &ProjectionRequest {
                        capsule_id: cap_id.to_string(),
                        revision_id: rev,
                        format: RenderFormat::Markdown,
                        lens: args["lens"].as_str().map(ToString::to_string),
                        token_budget: args["tokenBudget"].as_u64().map(|n| n as usize),
                        byte_budget: args["byteBudget"].as_u64().map(|n| n as usize),
                        mandatory_node_ids: BTreeSet::new(),
                        range: None,
                        redaction: RedactionConfig::default(),
                        isolate_external_data: true,
                        destination: Some(format!("mcp:{}", self.session.client_id)),
                        create_reversible_map: false,
                        policy_version: "mcp-v1".to_string(),
                    },
                    &eff,
                    None,
                )?;
                serde_json::to_value(proj.output).map_err(|e| {
                    ProtocolError::new(ErrorCode::InternalError, format!("encode: {e}"))
                })
            }
            "ctx_changes" => {
                let mut cursor = args["cursor"].as_i64().unwrap_or(0);
                let limit = args["limit"].as_u64().unwrap_or(100).min(500) as usize;
                let mut visible = Vec::new();
                let mut latest_cursor;
                loop {
                    let poll = self.store.poll_outbox_since(cursor, 250)?;
                    latest_cursor = poll.latest_cursor;
                    if poll.resync_required {
                        return Ok(json!({
                            "events": [],
                            "nextCursor": cursor,
                            "latestCursor": poll.latest_cursor,
                            "resyncRequired": true
                        }));
                    }
                    if poll.events.is_empty() {
                        break;
                    }
                    for ev in poll.events {
                        cursor = ev.cursor_seq;
                        if evaluate_access(
                            &self.session,
                            &ev.capsule_id,
                            Operation::Subscribe,
                            &self.grants,
                            &self.managed_policy,
                            &self.owner_policy,
                            &RequestMask::default(),
                            now,
                        )
                        .is_ok()
                        {
                            visible.push(ev);
                            if visible.len() >= limit {
                                break;
                            }
                        }
                    }
                    if visible.len() >= limit || cursor >= latest_cursor {
                        break;
                    }
                }
                Ok(json!({
                    "events": visible,
                    "nextCursor": cursor,
                    "latestCursor": latest_cursor,
                    "resyncRequired": false
                }))
            }
            other => Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("unknown MCP tool '{other}'"),
            )),
        }
    }
}

fn jsonrpc_error(id: &Value, code: i64, ctx_code: &str, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
            "data": { "ctxCode": ctx_code }
        }
    })
}
