use std::fmt::Write;

use ctx_protocol::manifest::{Manifest, Node, PayloadDescriptor};
use ctx_store::vault::{CapsuleSummary, RevisionSummary, VaultStore};

/// Formats a safe, human-readable inspection report for a capsule revision (Phase 4.3).
///
/// Never executes embedded code, never renders active HTML, and never resolves external references.
/// Binary and unknown media types are shown as bounded hex dumps.
pub fn render_inspector(
    store: &VaultStore,
    summary: &CapsuleSummary,
    manifest: &Manifest,
    history: Option<&[RevisionSummary]>,
) -> String {
    let mut out = String::new();
    let canonical_uri = match &summary.alias {
        Some(a) => format!("ctx://{a}"),
        None => format!("ctx://local/id/{}", summary.id),
    };

    let _ = writeln!(out, "Capsule:    {}", summary.id);
    if let Some(alias) = &summary.alias {
        let _ = writeln!(out, "Alias:      {alias}");
    }
    let _ = writeln!(out, "URI:        {canonical_uri}");
    let _ = writeln!(out, "Fallback:   CTX[{canonical_uri}]");
    let rev_seq = store
        .revision_local_seq(&summary.id, &manifest.revision)
        .ok()
        .flatten()
        .unwrap_or(summary.local_seq);
    let _ = writeln!(out, "Revision:   {} (local #{rev_seq})", manifest.revision);
    let _ = writeln!(
        out,
        "Parents:    {}",
        if manifest.parents.is_empty() {
            "(root)".to_string()
        } else {
            manifest.parents.join(", ")
        }
    );
    let _ = writeln!(
        out,
        "Flags:      retention={}, pinned={}, archived={}",
        summary.retention_class.as_str(),
        summary.pinned,
        summary.archived
    );
    if let Ok(gid) = manifest.graph_identity() {
        let _ = writeln!(out, "Graph ID:   sha256:{gid}");
    }

    let _ = writeln!(out, "\nNodes ({}):", manifest.nodes.len());
    for node in &manifest.nodes {
        render_node(&mut out, store, manifest, node);
    }

    let _ = writeln!(out, "\nEdges ({}):", manifest.edges.len());
    if manifest.edges.is_empty() {
        let _ = writeln!(out, "  (none)");
    } else {
        for edge in &manifest.edges {
            let _ = writeln!(
                out,
                "  - [{}] {} --[{}]--> {}",
                edge.id, edge.source, edge.relation, edge.target
            );
            if let Some(exts) = &edge.extensions {
                if !exts.is_empty() {
                    let keys: Vec<&str> = exts.keys().map(String::as_str).collect();
                    let _ = writeln!(out, "      extensions: {}", keys.join(", "));
                }
            }
        }
    }

    if let Some(revs) = history {
        let _ = writeln!(out, "\nRevision History ({}):", revs.len());
        for rev in revs {
            let parents = if rev.parents.is_empty() {
                "root".to_string()
            } else {
                rev.parents.join(", ")
            };
            let marker = if rev.revision_id == manifest.revision {
                "*"
            } else {
                " "
            };
            let _ = writeln!(
                out,
                "  {marker} #{:<3} {}  parents=[{}]  at={}",
                rev.local_seq, rev.revision_id, parents, rev.created_at
            );
        }
    }

    out
}

fn render_node(out: &mut String, store: &VaultStore, manifest: &Manifest, node: &Node) {
    let _ = writeln!(out, "  - [{}] ({})", node.id, node.media_type);
    let _ = writeln!(
        out,
        "      origin: actor={}, observedAt={}, authenticated={:?}{}",
        node.origin.actor,
        node.origin.observed_at,
        node.origin.authenticated,
        node.origin
            .imported_from
            .as_deref()
            .map_or_else(String::new, |s| format!(", importedFrom={s}"))
    );
    if let Some(schema) = &node.schema_uri {
        let _ = writeln!(out, "      schemaUri: {schema} (inert; never fetched)");
    }
    if let Some(exts) = &node.extensions {
        if !exts.is_empty() {
            let keys: Vec<&str> = exts.keys().map(String::as_str).collect();
            let _ = writeln!(out, "      extensions: {}", keys.join(", "));
        }
    }

    match &node.payload {
        PayloadDescriptor::External { external_ref } => {
            let _ = writeln!(
                out,
                "      payload: externalRef uri={} (inert, resolved=false)",
                external_ref.uri
            );
        }
        PayloadDescriptor::Inline { .. } | PayloadDescriptor::ObjectRef { .. } => {
            match store.read_payload(&manifest.id, &manifest.revision, &node.id) {
                Ok(bytes) => {
                    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes));
                    let storage_kind = match &node.payload {
                        PayloadDescriptor::Inline { .. } => "inline",
                        PayloadDescriptor::ObjectRef { object_id, .. } => object_id.as_str(),
                        PayloadDescriptor::External { .. } => "external",
                    };
                    let _ = writeln!(
                        out,
                        "      payload: {} bytes ({storage_kind}), sha256:{digest}",
                        bytes.len()
                    );
                    if is_text_media_type(&node.media_type) {
                        let _ = writeln!(out, "      preview: {}", safe_text_preview(&bytes, 200));
                    } else {
                        let _ = writeln!(out, "      preview (hex, up to 64 bytes):");
                        for line in hex_dump_lines(&bytes, 64) {
                            let _ = writeln!(out, "        {line}");
                        }
                    }
                }
                Err(e) => {
                    let _ = writeln!(out, "      payload: [UNREADABLE: {}]", e.code.as_str());
                }
            }
        }
    }
}

fn is_text_media_type(media_type: &str) -> bool {
    let base = media_type
        .split(';')
        .next()
        .unwrap_or(media_type)
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base == "application/json"
        || base == "application/xml"
        || base.ends_with("+json")
        || base.ends_with("+xml")
}

fn safe_text_preview(bytes: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    for (count, ch) in text.chars().enumerate() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    format!("\"{out}\"")
}

fn hex_dump_lines(bytes: &[u8], max_bytes: usize) -> Vec<String> {
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let mut lines = Vec::new();
    for (row_idx, chunk) in slice.chunks(16).enumerate() {
        let mut line = format!("{:04x}: ", row_idx * 16);
        for i in 0..16 {
            if let Some(b) = chunk.get(i) {
                let _ = write!(line, "{b:02x} ");
            } else {
                line.push_str("   ");
            }
        }
        line.push('|');
        for &b in chunk {
            if (0x20..=0x7e).contains(&b) {
                line.push(b as char);
            } else {
                line.push('.');
            }
        }
        line.push('|');
        lines.push(line);
    }
    if bytes.len() > max_bytes {
        lines.push(format!(
            "... ({} more bytes omitted)",
            bytes.len() - max_bytes
        ));
    }
    lines
}
