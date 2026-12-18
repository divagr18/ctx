#![forbid(unsafe_code)]

//! Reusable input providers, clipboard inspection, and safe preview providers (Phase 10).
//!
//! Guarantees:
//! - Terminal control sequences (ANSI CSI/OSC) are stripped before displaying untrusted text.
//! - Original payload bytes are never altered by preview formatting.
//! - Clipboard reads occur ONLY on deliberate user invocation (`ctx paste`).
//! - Clipboard unavailability never dumps secrets to stdout without explicit consent.

use std::fmt::Write as _;
use std::fs;
use std::process::{Command, Stdio};

use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::manifest::{Manifest, PayloadDescriptor};
use ctx_store::vault::VaultStore;
use serde::{Deserialize, Serialize};

/// Detected platform clipboard capability (used by `ctx doctor`, `ctx copy`, and `ctx paste`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClipboardProviderInfo {
    pub available: bool,
    pub provider: String,
    pub supports_images: bool,
    pub environment: String,
    pub remediation: Option<String>,
}

/// Content read from the system clipboard on explicit `ctx paste`.
#[derive(Debug, Clone)]
pub enum ClipboardCapture {
    Text(String),
    ImagePng(Vec<u8>),
}

/// Parsed safe image header metadata (no image decoding/execution).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageMeta {
    pub format: &'static str,
    pub width: u32,
    pub height: u32,
}

/// Detects the active platform clipboard provider without reading clipboard contents.
pub fn detect_clipboard_provider() -> ClipboardProviderInfo {
    if std::env::var("CTX_CLIPBOARD_FILE").is_ok_and(|v| !v.is_empty()) {
        return ClipboardProviderInfo {
            available: true,
            provider: "CTX_CLIPBOARD_FILE".to_string(),
            supports_images: false,
            environment: "test-override".to_string(),
            remediation: None,
        };
    }

    #[cfg(windows)]
    {
        ClipboardProviderInfo {
            available: true,
            provider: "Windows PowerShell Clipboard".to_string(),
            supports_images: true,
            environment: "windows".to_string(),
            remediation: None,
        }
    }

    #[cfg(target_os = "macos")]
    {
        let has_pbcopy = command_exists("pbcopy");
        ClipboardProviderInfo {
            available: has_pbcopy,
            provider: "pbcopy/pbpaste".to_string(),
            supports_images: command_exists("pngpaste") || command_exists("osascript"),
            environment: "macos".to_string(),
            remediation: if has_pbcopy {
                None
            } else {
                Some("macOS pbcopy was not found on PATH".to_string())
            },
        }
    }

    #[cfg(all(not(windows), not(target_os = "macos")))]
    {
        let is_ssh = std::env::var("SSH_CONNECTION").is_ok() || std::env::var("SSH_TTY").is_ok();
        let is_wayland = std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty());
        let is_x11 = std::env::var("DISPLAY").is_ok_and(|v| !v.is_empty());
        let env_label = if is_ssh && !is_wayland && !is_x11 {
            "ssh-headless"
        } else if is_wayland {
            "wayland"
        } else if is_x11 {
            "x11"
        } else {
            "headless"
        };

        if is_wayland && command_exists("wl-copy") {
            return ClipboardProviderInfo {
                available: true,
                provider: "wl-copy/wl-paste".to_string(),
                supports_images: command_exists("wl-paste"),
                environment: env_label.to_string(),
                remediation: None,
            };
        }
        if is_x11 && command_exists("xclip") {
            return ClipboardProviderInfo {
                available: true,
                provider: "xclip".to_string(),
                supports_images: true,
                environment: env_label.to_string(),
                remediation: None,
            };
        }
        if is_x11 && command_exists("xsel") {
            return ClipboardProviderInfo {
                available: true,
                provider: "xsel".to_string(),
                supports_images: false,
                environment: env_label.to_string(),
                remediation: None,
            };
        }
        let hint = if is_wayland {
            "Install wl-clipboard (e.g. `sudo apt install wl-clipboard`) for Wayland clipboard access."
        } else if is_x11 {
            "Install xclip or xsel (e.g. `sudo apt install xclip`) for X11 clipboard access."
        } else {
            "Headless/SSH session has no desktop clipboard; use `ctx inspect <alias>` or `ctx export` instead."
        };
        ClipboardProviderInfo {
            available: false,
            provider: "none".to_string(),
            supports_images: false,
            environment: env_label.to_string(),
            remediation: Some(hint.to_string()),
        }
    }
}

#[cfg(not(windows))]
fn command_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Opt-in clipboard reader (`ctx paste`) supporting images (PNG) and plain text without
/// ever executing pasted shell syntax.
pub fn read_clipboard_capture() -> Result<ClipboardCapture, ProtocolError> {
    if let Ok(path) = std::env::var("CTX_CLIPBOARD_FILE") {
        if !path.is_empty() {
            let bytes = fs::read(&path).map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("read CTX_CLIPBOARD_FILE: {e}"),
                )
            })?;
            if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Ok(ClipboardCapture::ImagePng(bytes));
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if text.trim().is_empty() {
                return Err(ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "clipboard is empty",
                ));
            }
            return Ok(ClipboardCapture::Text(text));
        }
    }

    #[cfg(windows)]
    {
        // Try image first (returns base64 PNG if clipboard holds a bitmap/screenshot), else UTF-8 text.
        let script = r#"
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
if ([System.Windows.Forms.Clipboard]::ContainsImage()) {
    $img = [System.Windows.Forms.Clipboard]::GetImage()
    $ms = New-Object System.IO.MemoryStream
    $img.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    [Console]::Out.Write("PNG:" + [Convert]::ToBase64String($ms.ToArray()))
} elseif ([System.Windows.Forms.Clipboard]::ContainsText()) {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
    [Console]::Out.Write("TXT:" + [System.Windows.Forms.Clipboard]::GetText())
}
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| {
                ProtocolError::new(
                    ErrorCode::StorageUnavailable,
                    format!("Windows clipboard read failed: {e}"),
                )
            })?;
        if !out.status.success() {
            return Err(ProtocolError::new(
                ErrorCode::StorageUnavailable,
                "failed reading Windows clipboard",
            ));
        }
        let body = String::from_utf8_lossy(&out.stdout);
        if let Some(b64) = body.strip_prefix("PNG:") {
            use base64::engine::general_purpose::STANDARD;
            use base64::Engine;
            let bytes = STANDARD.decode(b64.trim()).map_err(|_| {
                ProtocolError::new(
                    ErrorCode::InvalidRequest,
                    "malformed image data from clipboard",
                )
            })?;
            return Ok(ClipboardCapture::ImagePng(bytes));
        }
        if let Some(txt) = body.strip_prefix("TXT:") {
            if !txt.trim().is_empty() {
                return Ok(ClipboardCapture::Text(txt.to_string()));
            }
        }
        Err(ProtocolError::new(
            ErrorCode::InvalidRequest,
            "clipboard has no text or image content to capture",
        ))
    }

    #[cfg(not(windows))]
    {
        // Check Wayland/X11 image paste first, then text paste.
        if std::env::var("WAYLAND_DISPLAY").is_ok_and(|v| !v.is_empty())
            && command_exists("wl-paste")
        {
            if let Ok(out) = Command::new("wl-paste")
                .args(["--type", "image/png"])
                .output()
            {
                if out.status.success() && out.stdout.starts_with(b"\x89PNG\r\n\x1a\n") {
                    return Ok(ClipboardCapture::ImagePng(out.stdout));
                }
            }
            if let Ok(out) = Command::new("wl-paste").arg("--no-newline").output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).into_owned();
                    if !s.trim().is_empty() {
                        return Ok(ClipboardCapture::Text(s));
                    }
                }
            }
        }
        if command_exists("pbpaste") {
            if let Ok(out) = Command::new("pbpaste").output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).into_owned();
                    if !s.trim().is_empty() {
                        return Ok(ClipboardCapture::Text(s));
                    }
                }
            }
        }
        if command_exists("xclip") {
            if let Ok(out) = Command::new("xclip")
                .args(["-selection", "clipboard", "-t", "image/png", "-o"])
                .output()
            {
                if out.status.success() && out.stdout.starts_with(b"\x89PNG\r\n\x1a\n") {
                    return Ok(ClipboardCapture::ImagePng(out.stdout));
                }
            }
            if let Ok(out) = Command::new("xclip")
                .args(["-selection", "clipboard", "-o"])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).into_owned();
                    if !s.trim().is_empty() {
                        return Ok(ClipboardCapture::Text(s));
                    }
                }
            }
        }
        if command_exists("xsel") {
            if let Ok(out) = Command::new("xsel")
                .args(["--clipboard", "--output"])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).into_owned();
                    if !s.trim().is_empty() {
                        return Ok(ClipboardCapture::Text(s));
                    }
                }
            }
        }
        Err(ProtocolError::new(
            ErrorCode::StorageUnavailable,
            "no clipboard reader available or clipboard is empty (install wl-clipboard, xclip, or xsel)",
        ))
    }
}

/// Strips untrusted ANSI CSI/OSC escape sequences and C0/C1 control characters (keeping `\n` and `\t`)
/// so untrusted payload bytes can never inject terminal escape sequences.
pub fn sanitize_terminal_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    // CSI sequence: ESC [ ... final byte 0x40..=0x7E
                    let _ = chars.next();
                    for ch in chars.by_ref() {
                        if ('@'..='~').contains(&ch) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    // OSC sequence: ESC ] ... BEL or ST (ESC \)
                    let _ = chars.next();
                    while let Some(ch) = chars.next() {
                        if ch == '\x07' {
                            break;
                        }
                        if ch == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        if c == '\n' || c == '\t' || (!c.is_control() && c != '\u{007f}') {
            out.push(c);
        }
    }
    out
}

/// Safely parses image dimensions from PNG, GIF, or JPEG headers without executing code.
pub fn inspect_image_header(bytes: &[u8]) -> Option<ImageMeta> {
    // PNG: 8-byte signature + IHDR chunk (width at 16..20, height at 20..24 BE).
    if bytes.len() >= 24 && bytes.starts_with(b"\x89PNG\r\n\x1a\n") && &bytes[12..16] == b"IHDR" {
        let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        return Some(ImageMeta {
            format: "PNG",
            width,
            height,
        });
    }
    // GIF87a / GIF89a: width LE at 6..8, height LE at 8..10.
    if bytes.len() >= 10 && (bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a")) {
        let width = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
        let height = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
        return Some(ImageMeta {
            format: "GIF",
            width,
            height,
        });
    }
    // JPEG: scan SOF0/SOF2 markers.
    if bytes.len() >= 4 && bytes[0] == 0xFF && bytes[1] == 0xD8 {
        let mut i = 2usize;
        while i + 9 < bytes.len() {
            if bytes[i] != 0xFF {
                break;
            }
            let marker = bytes[i + 1];
            i += 2;
            if marker == 0xD9 || marker == 0xDA {
                break;
            }
            if i + 2 > bytes.len() {
                break;
            }
            let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
            if seg_len < 2 || i + seg_len > bytes.len() {
                break;
            }
            if matches!(marker, 0xC0..=0xC2) && seg_len >= 7 {
                let height = u32::from(u16::from_be_bytes([bytes[i + 3], bytes[i + 4]]));
                let width = u32::from(u16::from_be_bytes([bytes[i + 5], bytes[i + 6]]));
                return Some(ImageMeta {
                    format: "JPEG",
                    width,
                    height,
                });
            }
            i += seg_len;
        }
    }
    None
}

/// Safe bounded preview string for any node (text, code, diff, image metadata, or binary hex).
pub fn render_node_preview(bytes: &[u8], media_type: &str, max_lines: usize) -> String {
    if media_type.starts_with("image/") {
        if let Some(meta) = inspect_image_header(bytes) {
            return format!(
                "{} image ({}x{}, {} bytes)",
                meta.format,
                meta.width,
                meta.height,
                bytes.len()
            );
        }
        return format!("image ({media_type}, {} bytes)", bytes.len());
    }
    if media_type.starts_with("text/")
        || media_type == "application/json"
        || media_type == "application/xml"
        || media_type.ends_with("+json")
    {
        if let Ok(text) = std::str::from_utf8(bytes) {
            let safe = sanitize_terminal_text(text);
            let lines: Vec<&str> = safe.lines().collect();
            let shown = lines.len().min(max_lines);
            let mut out = lines[..shown].join("\n");
            if lines.len() > shown {
                let _ = write!(out, "\n... ({} more lines)", lines.len() - shown);
            }
            return out;
        }
    }
    // Safe binary fallback: first 16 bytes hex preview.
    let sample_len = bytes.len().min(16);
    let hex_preview: Vec<String> = bytes[..sample_len]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!(
        "binary ({media_type}, {} bytes, head: {}{})",
        bytes.len(),
        hex_preview.join(" "),
        if bytes.len() > sample_len { " ..." } else { "" }
    )
}

/// Compares two revisions of a capsule without mutating the head revision (Phase 10.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RevisionDiffReport {
    pub capsule_id: String,
    pub from_revision: String,
    pub to_revision: String,
    pub added_nodes: Vec<String>,
    pub removed_nodes: Vec<String>,
    pub modified_nodes: Vec<String>,
    pub unchanged_nodes: usize,
}

pub fn diff_revisions(
    store: &VaultStore,
    capsule_id: &str,
    from_manifest: &Manifest,
    to_manifest: &Manifest,
) -> RevisionDiffReport {
    use std::collections::BTreeMap;

    let from_map: BTreeMap<&str, String> = from_manifest
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), node_fingerprint(store, from_manifest, n)))
        .collect();
    let to_map: BTreeMap<&str, String> = to_manifest
        .nodes
        .iter()
        .map(|n| (n.id.as_str(), node_fingerprint(store, to_manifest, n)))
        .collect();

    let mut added_nodes = Vec::new();
    let mut removed_nodes = Vec::new();
    let mut modified_nodes = Vec::new();
    let mut unchanged_nodes = 0usize;

    for (id, fp) in &to_map {
        match from_map.get(id) {
            None => added_nodes.push((*id).to_string()),
            Some(old_fp) if old_fp != fp => modified_nodes.push((*id).to_string()),
            Some(_) => unchanged_nodes += 1,
        }
    }
    for id in from_map.keys() {
        if !to_map.contains_key(id) {
            removed_nodes.push((*id).to_string());
        }
    }

    RevisionDiffReport {
        capsule_id: capsule_id.to_string(),
        from_revision: from_manifest.revision.clone(),
        to_revision: to_manifest.revision.clone(),
        added_nodes,
        removed_nodes,
        modified_nodes,
        unchanged_nodes,
    }
}

fn node_fingerprint(
    store: &VaultStore,
    manifest: &Manifest,
    node: &ctx_protocol::manifest::Node,
) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(node.media_type.as_bytes());
    match &node.payload {
        PayloadDescriptor::External { external_ref } => {
            h.update(b"ext:");
            h.update(external_ref.uri.as_bytes());
        }
        PayloadDescriptor::Inline { .. } | PayloadDescriptor::ObjectRef { .. } => {
            if let Ok(bytes) = store.read_payload(&manifest.id, &manifest.revision, &node.id) {
                h.update(&bytes);
            }
        }
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_csi_and_osc_injections() {
        let malicious = "safe \x1b[31mred\x1b[0m \x1b]52;c;ZGF0YQ==\x07line2\n\tok";
        let clean = sanitize_terminal_text(malicious);
        assert!(!clean.contains('\x1b'));
        assert_eq!(clean, "safe red line2\n\tok");
    }

    #[test]
    fn inspect_image_header_reads_png_dimensions() {
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&640u32.to_be_bytes());
        png.extend_from_slice(&480u32.to_be_bytes());
        let meta = inspect_image_header(&png).expect("parse png");
        assert_eq!(meta.format, "PNG");
        assert_eq!(meta.width, 640);
        assert_eq!(meta.height, 480);
    }

    #[test]
    fn render_node_preview_handles_binary_safely() {
        let raw = [0x00u8, 0x1b, 0xde, 0xad, 0xbe, 0xef];
        let p = render_node_preview(&raw, "application/octet-stream", 5);
        assert!(p.contains("00 1b de ad be ef"));
        assert!(!p.contains('\x1b'));
    }
}
