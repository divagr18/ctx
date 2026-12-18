//! Enterprise managed configuration loader, fail-closed policy retention,
//! and destination/relay enforcement (RFC-CTX-001 Phase 15).

use std::collections::BTreeSet;

use ctx_protocol::error::{ErrorCode, ProtocolError};
use serde::{Deserialize, Serialize};

use crate::{DisclosurePolicy, Operation, PolicyLayer};

/// Supported managed policy schema version.
pub const MANAGED_POLICY_SCHEMA_VERSION: &str = "1.0";

/// Enterprise relay policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayMode {
    Disabled,
    SelfHostedOnly,
    PublicAllowed,
}

/// Versioned enterprise managed configuration document (Windows GPO / macOS MDM).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicyDocument {
    pub schema_version: String,
    pub policy_id: String,
    pub relay_mode: RelayMode,
    #[serde(default)]
    pub approved_destinations: BTreeSet<String>,
    #[serde(default)]
    pub require_mandatory_masks: bool,
    #[serde(default)]
    pub denied_media_types: BTreeSet<String>,
    #[serde(default)]
    pub capture_exclusions: BTreeSet<String>,
    #[serde(default)]
    pub permitted_extensions: BTreeSet<String>,
    #[serde(default)]
    pub allow_device_enrollment: bool,
    #[serde(default = "default_audit_retention_days")]
    pub audit_retention_days: u32,
}

fn default_audit_retention_days() -> u32 {
    90
}

impl ManagedPolicyDocument {
    /// Strict fail-closed policy used when required managed configuration cannot be established.
    pub fn fail_closed_default() -> Self {
        Self {
            schema_version: MANAGED_POLICY_SCHEMA_VERSION.to_string(),
            policy_id: "fail-closed-default".to_string(),
            relay_mode: RelayMode::Disabled,
            approved_destinations: BTreeSet::new(),
            require_mandatory_masks: true,
            denied_media_types: BTreeSet::new(),
            capture_exclusions: BTreeSet::new(),
            permitted_extensions: BTreeSet::new(),
            allow_device_enrollment: false,
            audit_retention_days: 90,
        }
    }

    pub fn from_json_str(raw: &str) -> Result<Self, ProtocolError> {
        let doc: Self = serde_json::from_str(raw).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("invalid managed policy JSON: {e}"),
            )
        })?;
        if doc.schema_version != MANAGED_POLICY_SCHEMA_VERSION {
            return Err(ProtocolError::new(
                ErrorCode::UnsupportedVersion,
                format!("unsupported managed policy schema '{}'", doc.schema_version),
            ));
        }
        if doc.policy_id.trim().is_empty() || doc.audit_retention_days == 0 {
            return Err(ProtocolError::new(
                ErrorCode::InvalidRequest,
                "managed policy requires non-empty policyId and auditRetentionDays >= 1",
            ));
        }
        Ok(doc)
    }

    /// Converts this managed policy document into a core `PolicyLayer` for runtime intersection.
    pub fn to_policy_layer(&self) -> PolicyLayer {
        let mut blocked_operations = BTreeSet::new();
        if self.approved_destinations.is_empty() && self.relay_mode == RelayMode::Disabled {
            blocked_operations.insert(Operation::Export);
        }
        PolicyLayer {
            blocked_operations,
            blocked_capsule_ids: BTreeSet::new(),
            disclosure: DisclosurePolicy {
                allow_external_export: !self.approved_destinations.is_empty(),
                require_masking: self.require_mandatory_masks,
                denied_media_types: self.denied_media_types.clone(),
                max_payload_bytes: None,
            },
            allow_public_relay: self.relay_mode == RelayMode::PublicAllowed,
        }
    }
}

/// Manages enterprise policy lifecycle: validates updates, retains last valid policy on error,
/// and fails closed if initial required policy cannot be established.
#[derive(Debug, Clone)]
pub struct ManagedPolicyManager {
    effective: ManagedPolicyDocument,
    established: bool,
}

impl ManagedPolicyManager {
    pub fn new_unestablished() -> Self {
        Self {
            effective: ManagedPolicyDocument::fail_closed_default(),
            established: false,
        }
    }

    /// Attempts to apply a JSON policy update. On invalid update, retains the last valid policy!
    pub fn apply_update_json(&mut self, raw: &str) -> Result<(), ProtocolError> {
        let parsed = ManagedPolicyDocument::from_json_str(raw)?;
        self.effective = parsed;
        self.established = true;
        Ok(())
    }

    pub fn effective(&self) -> &ManagedPolicyDocument {
        &self.effective
    }

    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Enforces relay mode across sync/sharing interfaces.
    pub fn authorize_relay(&self, is_public_relay: bool) -> Result<(), ProtocolError> {
        match self.effective.relay_mode {
            RelayMode::Disabled => Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "relay access is disabled by managed policy",
            )),
            RelayMode::SelfHostedOnly if is_public_relay => Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "public relay access is blocked; only self-hosted relays are permitted",
            )),
            RelayMode::SelfHostedOnly | RelayMode::PublicAllowed => Ok(()),
        }
    }

    /// Enforces approved destinations across CLI, MCP, web, clipboard, files, and mobile.
    pub fn authorize_destination(&self, destination: &str) -> Result<(), ProtocolError> {
        if self.effective.approved_destinations.contains(destination) {
            Ok(())
        } else {
            Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                format!("destination '{destination}' is not in managed approvedDestinations"),
            ))
        }
    }
}
