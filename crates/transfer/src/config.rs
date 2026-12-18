//! Local sharing configuration, self-hosted service profiles, and managed policy guards
//! (Phase 5.2 & 6.5).

use std::fs;
use std::path::{Path, PathBuf};

use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_store::bundle::DEFAULT_SHARE_MAX_PACKED_BYTES;
use serde::{Deserialize, Serialize};

/// Verified public hosted relay endpoint (strictly opt-in; never enabled silently).
pub const PUBLIC_DEFAULT_RELAY_URL: &str = "wss://share.divagr.com";

/// Default transport mode for plain `ctx share`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultShareMode {
    /// Legacy trusted-folder sharing (default for upgraded offline installs until opted in).
    #[default]
    Folder,
    /// Live internet sharing over a configured rendezvous/transit endpoint.
    Internet,
}

/// Persistent local sharing configuration stored at `<vault_dir>/share-config.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareConfig {
    /// Default mode when neither `--internet` nor `--folder` is passed.
    #[serde(default)]
    pub default_mode: DefaultShareMode,
    /// Operator-managed or preview WebSocket rendezvous endpoint (`wss://...` or `ws://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rendezvous_url: Option<String>,
    /// If true, suppress all direct peer address hints and route all transit through the relay.
    #[serde(default)]
    pub relay_only: bool,
    /// Maximum allowed packed bundle bytes for internet transfers (default: 16 MiB).
    #[serde(default = "default_max_bundle_bytes")]
    pub max_bundle_bytes: u64,
    /// Managed fail-closed kill switch: when true, internet sharing is blocked locally.
    #[serde(default)]
    pub internet_disabled_by_policy: bool,
}

const fn default_max_bundle_bytes() -> u64 {
    DEFAULT_SHARE_MAX_PACKED_BYTES
}

impl Default for ShareConfig {
    fn default() -> Self {
        Self {
            default_mode: DefaultShareMode::Folder,
            rendezvous_url: None,
            relay_only: false,
            max_bundle_bytes: DEFAULT_SHARE_MAX_PACKED_BYTES,
            internet_disabled_by_policy: false,
        }
    }
}

impl ShareConfig {
    /// Returns the path of the share configuration file inside `vault_dir`.
    pub fn config_path(vault_dir: &Path) -> PathBuf {
        vault_dir.join("share-config.json")
    }

    /// Loads `share-config.json` from `vault_dir`, falling back to safe offline defaults if absent.
    /// Fails closed if the file exists but is malformed JSON.
    pub fn load(vault_dir: &Path) -> Result<Self, ProtocolError> {
        let path = Self::config_path(vault_dir);
        let raw = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("read share config: {e}"),
                ));
            }
        };
        serde_json::from_str(&raw).map_err(|e| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("corrupt share-config.json (fail-closed): {e}"),
            )
        })
    }

    /// Saves `share-config.json` atomically to `vault_dir`.
    pub fn save(&self, vault_dir: &Path) -> Result<(), ProtocolError> {
        fs::create_dir_all(vault_dir).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("config dir: {e}"))
        })?;
        let body = serde_json::to_string_pretty(self).map_err(|e| {
            ProtocolError::new(ErrorCode::InternalError, format!("encode config: {e}"))
        })?;
        let path = Self::config_path(vault_dir);
        fs::write(&path, body).map_err(|e| {
            ProtocolError::new(ErrorCode::StorageUnavailable, format!("write config: {e}"))
        })
    }

    /// Resolves the effective rendezvous URL from CLI override > `CTX_SHARE_RELAY` > config.
    /// Never silently falls over from a configured private endpoint to a different service!
    pub fn resolve_rendezvous_url(
        &self,
        cli_override: Option<&str>,
    ) -> Result<String, ProtocolError> {
        if self.internet_disabled_by_policy
            || std::env::var("CTX_DISABLE_INTERNET_SHARE").as_deref() == Ok("1")
        {
            return Err(ProtocolError::new(
                ErrorCode::PolicyBlocked,
                "internet sharing is disabled by local or managed policy; use --folder or ctx export",
            ));
        }

        let chosen = cli_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| {
                std::env::var("CTX_SHARE_RELAY")
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| self.rendezvous_url.clone())
            .ok_or_else(|| {
                ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "no internet share relay configured. Set one with `ctx config set rendezvous-url wss://<host>` or pass `--relay ws://<host>:<port>`",
                )
            })?;

        validate_relay_url(&chosen)?;
        Ok(chosen)
    }

    /// Reject the hosted endpoint before exporting snapshots or sending pickup credentials.
    pub fn resolve_self_hosted_url(
        &self,
        cli_override: Option<&str>,
    ) -> Result<String, ProtocolError> {
        let url = self.resolve_rendezvous_url(cli_override)?;
        let endpoint = url
            .parse::<tokio_tungstenite::tungstenite::http::Uri>()
            .map_err(|_| ProtocolError::new(ErrorCode::InvalidRequest, "Invalid relay URL"))?;
        if endpoint.host().is_some_and(|host| {
            host.trim_end_matches('.')
                .eq_ignore_ascii_case(PUBLIC_DEFAULT_RELAY_URL.trim_start_matches("wss://"))
        }) {
            return Err(ProtocolError::new(ErrorCode::PolicyBlocked,
                "Pickup links and live rooms require a self-hosted relay. Set one with `ctx config set rendezvous-url wss://your-host` or use `ctx share --internet` for a four-word transfer."));
        }
        Ok(url)
    }

    /// Returns whether `relay_only` is enforced by config, env (`CTX_SHARE_RELAY_ONLY=1`), or flag.
    pub fn effective_relay_only(&self, cli_flag: bool) -> bool {
        cli_flag || self.relay_only || std::env::var("CTX_SHARE_RELAY_ONLY").as_deref() == Ok("1")
    }
}

/// Validates that a rendezvous endpoint uses `ws://` or `wss://` with a non-empty host.
pub fn validate_relay_url(url: &str) -> Result<(), ProtocolError> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("wss://")
        .or_else(|| trimmed.strip_prefix("ws://"))
        .ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::InvalidRequest,
                format!("invalid relay URL '{trimmed}'; expected ws:// or wss://"),
            )
        })?;
    if rest.is_empty() || rest.starts_with('/') || rest.contains(char::is_whitespace) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            format!("invalid relay URL '{trimmed}'; missing host"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_relay_only_supports_transfers() {
        let config = ShareConfig::default();
        for url in [
            PUBLIC_DEFAULT_RELAY_URL,
            "wss://SHARE.DIVAGR.com.:443/path",
            "ws://share.divagr.com/",
        ] {
            assert!(config.resolve_rendezvous_url(Some(url)).is_ok());
            assert_eq!(
                config.resolve_self_hosted_url(Some(url)).unwrap_err().code,
                ErrorCode::PolicyBlocked
            );
        }
        assert!(config
            .resolve_self_hosted_url(Some("wss://share.divagr.com.example"))
            .is_ok());
    }
}
