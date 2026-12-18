use std::io::{self, Write};
use std::path::Path;

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::style::{Color, ResetColor, SetForegroundColor};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen,
};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::operations::CommitOperation;
use ctx_store::vault::{CapsuleSummary, ReadActivity, VaultStore};
use uuid::Uuid;

use crate::ux::{
    capsule_title_snippet, format_relative_time, get_active_context, make_text_node,
    render_copy_content, render_quick_view, safe_node_id_from_label, set_active_context,
    write_to_clipboard,
};

struct PickerRow {
    summary: CapsuleSummary,
    alias: String,
    title: String,
    age: String,
    is_active: bool,
}

#[derive(Default)]
enum Mode {
    #[default]
    Browse,
    Search,
    AddNote {
        capsule_id: String,
        alias: String,
        input: String,
    },
    Help,
}

/// Launches the interactive terminal picker (`ctx` with no arguments).
pub fn run_interactive_picker(vault_dir: &Path, store: &VaultStore) -> Result<(), ProtocolError> {
    let mut stdout = io::stdout();
    enable_raw_mode().map_err(|e| {
        ProtocolError::new(ErrorCode::InternalError, format!("enable raw mode: {e}"))
    })?;
    let _ = execute!(stdout, EnterAlternateScreen, Hide);

    let outcome = picker_loop(&mut stdout, vault_dir, store);

    let _ = execute!(stdout, Show, LeaveAlternateScreen);
    let _ = disable_raw_mode();

    if let Ok(Some(opened_text)) = outcome {
        print!("{opened_text}");
    } else if let Err(e) = outcome {
        return Err(e);
    }
    Ok(())
}

fn load_rows(vault_dir: &Path, store: &VaultStore) -> Vec<PickerRow> {
    let active_id = get_active_context(vault_dir, store);
    let caps = store.list_capsules(false).unwrap_or_default();
    let mut rows: Vec<PickerRow> = caps
        .into_iter()
        .map(|summary| {
            let alias = summary
                .alias
                .clone()
                .unwrap_or_else(|| summary.id.chars().take(12).collect());
            let title = store
                .inspect_capsule(&summary.id, None, ReadActivity::Background)
                .map_or_else(
                    |_| "Untitled".to_string(),
                    |m| capsule_title_snippet(store, &m),
                );
            let age = format_relative_time(&summary.last_user_activity_at);
            let is_active = active_id.as_deref() == Some(summary.id.as_str());
            PickerRow {
                summary,
                alias,
                title,
                age,
                is_active,
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        b.is_active.cmp(&a.is_active).then_with(|| {
            b.summary
                .last_user_activity_at
                .cmp(&a.summary.last_user_activity_at)
        })
    });
    rows
}

fn picker_loop(
    stdout: &mut io::Stdout,
    vault_dir: &Path,
    store: &VaultStore,
) -> Result<Option<String>, ProtocolError> {
    let mut rows = load_rows(vault_dir, store);
    let mut query = String::new();
    let mut selected = 0usize;
    let mut status_msg = String::new();
    let mut mode = Mode::Browse;

    loop {
        let q_lower = query.to_ascii_lowercase();
        let filtered: Vec<&PickerRow> = rows
            .iter()
            .filter(|r| {
                q_lower.is_empty()
                    || r.alias.to_ascii_lowercase().contains(&q_lower)
                    || r.title.to_ascii_lowercase().contains(&q_lower)
            })
            .collect();
        if selected >= filtered.len() {
            selected = filtered.len().saturating_sub(1);
        }

        draw_frame(
            stdout,
            rows.len(),
            &query,
            &filtered,
            selected,
            &status_msg,
            &mode,
        );

        let Ok(ev) = event::read() else {
            break;
        };
        let Event::Key(KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            ..
        }) = ev
        else {
            continue;
        };

        if modifiers.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            return Ok(None);
        }

        match &mut mode {
            Mode::Help => {
                mode = Mode::Browse;
            }
            Mode::AddNote {
                capsule_id,
                alias,
                input,
            } => match code {
                KeyCode::Esc => {
                    mode = Mode::Browse;
                    status_msg.clear();
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Enter => {
                    let text = input.trim().to_string();
                    if text.is_empty() {
                        mode = Mode::Browse;
                        continue;
                    }
                    let sum = store.get_capsule_summary(capsule_id)?;
                    let manifest = store.inspect_capsule(
                        capsule_id,
                        Some(&sum.head_revision),
                        ReadActivity::Background,
                    )?;
                    let mut used = manifest.nodes.into_iter().map(|n| n.id).collect();
                    let nid = safe_node_id_from_label("note", &mut used);
                    let node = make_text_node(nid, &text, "text/plain");
                    if let Err(e) = store.commit_revision(
                        "local:cli",
                        capsule_id,
                        &sum.head_revision,
                        &format!("tui-add-{}", Uuid::now_v7().simple()),
                        &[CommitOperation::UpsertNode { node }],
                    ) {
                        status_msg = format!("Save failed: {}", e.message);
                        continue;
                    }
                    status_msg = match set_active_context(vault_dir, capsule_id) {
                        Ok(()) => format!("Added note to {alias}"),
                        Err(e) => format!("Note saved, activation failed: {}", e.message),
                    };
                    mode = Mode::Browse;
                    rows = load_rows(vault_dir, store);
                }
                KeyCode::Char(c) => input.push(c),
                _ => {}
            },
            Mode::Search => match code {
                KeyCode::Esc => mode = Mode::Browse,
                KeyCode::Char(c) => {
                    query.push(c);
                    selected = 0;
                    mode = Mode::Browse;
                }
                _ => {}
            },
            Mode::Browse => match code {
                KeyCode::Esc => {
                    if query.is_empty() {
                        return Ok(None);
                    }
                    query.clear();
                }
                KeyCode::Up => {
                    selected = selected.saturating_sub(1);
                }
                KeyCode::Down => {
                    if selected + 1 < filtered.len() {
                        selected += 1;
                    }
                }
                KeyCode::Backspace => {
                    query.pop();
                    selected = 0;
                }
                KeyCode::Enter => {
                    if let Some(row) = filtered.get(selected) {
                        set_active_context(vault_dir, &row.summary.id)?;
                        let manifest =
                            store.inspect_capsule(&row.summary.id, None, ReadActivity::User)?;
                        let view = render_quick_view(store, &row.summary, &manifest);
                        return Ok(Some(view));
                    }
                }
                KeyCode::Char('/') if query.is_empty() => {
                    mode = Mode::Search;
                }
                KeyCode::Char('?') if query.is_empty() => {
                    mode = Mode::Help;
                }
                KeyCode::Char('q') if query.is_empty() => {
                    return Ok(None);
                }
                KeyCode::Char('c') if query.is_empty() => {
                    if let Some(row) = filtered.get(selected) {
                        match render_copy_content(
                            store,
                            &row.summary.id,
                            &row.summary.head_revision,
                            false,
                        )
                        .and_then(|(text, red)| write_to_clipboard(&text).map(|()| red))
                        {
                            Ok(red) => {
                                status_msg = if red > 0 {
                                    format!("Copied {} ({red} secrets redacted)", row.alias)
                                } else {
                                    format!("Copied {} to clipboard", row.alias)
                                };
                            }
                            Err(e) => status_msg = format!("Copy failed: {}", e.message),
                        }
                    }
                }
                KeyCode::Char('l') if query.is_empty() => {
                    if let Some(row) = filtered.get(selected) {
                        let uri = crate::canonical_uri_for(&row.summary);
                        match write_to_clipboard(&uri) {
                            Ok(()) => status_msg = format!("Copied {uri}"),
                            Err(e) => status_msg = format!("Link failed: {}", e.message),
                        }
                    }
                }
                KeyCode::Char('a') if query.is_empty() => {
                    if let Some(row) = filtered.get(selected) {
                        status_msg.clear();
                        mode = Mode::AddNote {
                            capsule_id: row.summary.id.clone(),
                            alias: row.alias.clone(),
                            input: String::new(),
                        };
                    }
                }
                KeyCode::Char(c) => {
                    query.push(c);
                    selected = 0;
                }
                _ => {}
            },
        }
    }

    Ok(None)
}

fn draw_frame(
    stdout: &mut io::Stdout,
    total_count: usize,
    query: &str,
    filtered: &[&PickerRow],
    selected: usize,
    status_msg: &str,
    mode: &Mode,
) {
    let _ = execute!(stdout, Clear(ClearType::All), MoveTo(0, 0));

    let noun = if total_count == 1 {
        "context"
    } else {
        "contexts"
    };
    let _ = execute!(
        stdout,
        SetForegroundColor(Color::Rgb {
            r: 255,
            g: 91,
            b: 53
        })
    );
    let _ = write!(stdout, "\r\n  ctx");
    let _ = execute!(stdout, ResetColor);
    let _ = write!(stdout, "{total_count:>42} {noun}\r\n\r\n");

    match mode {
        Mode::Help => {
            let _ = write!(
                stdout,
                "  KEYBOARD SHORTCUTS (when search is empty)\r\n\r\n\
                 \x20   Up / Down   Navigate contexts\r\n\
                 \x20   Enter       Open & set active\r\n\
                 \x20   c           Copy privacy-filtered content\r\n\
                 \x20   l           Copy ctx:// link\r\n\
                 \x20   a           Quick-add a note to selected context\r\n\
                 \x20   Type text   Filter contexts live\r\n\
                 \x20   Esc / q     Quit\r\n\r\n\
                 \x20 Press any key to return...\r\n"
            );
            let _ = stdout.flush();
            return;
        }
        Mode::AddNote { alias, input, .. } => {
            let _ = write!(stdout, "  Add note to {alias}:\r\n\r\n  > {input}_\r\n\r\n");
            let _ = write!(stdout, "  {status_msg}\r\n");
            let _ = write!(stdout, "  Enter Save    Esc Cancel\r\n");
            let _ = stdout.flush();
            return;
        }
        Mode::Search => {
            let _ = write!(stdout, "  Search: _\r\n");
            let _ = stdout.flush();
            return;
        }
        Mode::Browse => {}
    }

    if query.is_empty() {
        let _ = write!(
            stdout,
            "  > Type to search or press / for literal search...\r\n\r\n"
        );
    } else {
        let _ = write!(stdout, "  > {query}_\r\n\r\n");
    }

    if filtered.is_empty() {
        if total_count > 0 {
            let _ = write!(stdout, "  No matches. Press Esc to clear search.\r\n");
        } else {
            let _ = write!(
                stdout,
                "  No contexts yet. Run `ctx \"your note\"` or `ctx file.log` to save one.\r\n"
            );
        }
    } else {
        let mut printed_active_hdr = false;
        let mut printed_recent_hdr = false;
        let height = crossterm::terminal::size().map_or(24, |(_, h)| usize::from(h));
        let visible = height.saturating_sub(13).clamp(1, 12);
        let start = (selected + 1).saturating_sub(visible);
        for (idx, row) in filtered.iter().enumerate().skip(start).take(visible) {
            if row.is_active && !printed_active_hdr {
                let _ = write!(stdout, "  ACTIVE\r\n");
                printed_active_hdr = true;
            } else if !row.is_active && !printed_recent_hdr {
                if printed_active_hdr {
                    let _ = write!(stdout, "\r\n");
                }
                let _ = write!(stdout, "  RECENT\r\n");
                printed_recent_hdr = true;
            }

            let cursor = if idx == selected { ">" } else { " " };
            let bullet = if row.is_active { "*" } else { " " };
            if idx == selected {
                let _ = execute!(
                    stdout,
                    SetForegroundColor(Color::Rgb {
                        r: 255,
                        g: 91,
                        b: 53
                    })
                );
            }
            let _ = write!(
                stdout,
                " {cursor}{bullet} {:<24} {:<26} {}\r\n",
                row.alias, row.title, row.age
            );
            if idx == selected {
                let _ = execute!(stdout, ResetColor);
            }
        }
    }

    let _ = write!(stdout, "\r\n");
    if !status_msg.is_empty() {
        let _ = execute!(
            stdout,
            SetForegroundColor(Color::Rgb {
                r: 255,
                g: 121,
                b: 89
            })
        );
        let _ = write!(stdout, "  {status_msg}\r\n\r\n");
        let _ = execute!(stdout, ResetColor);
    }
    let _ = write!(
        stdout,
        "  Up/Down Navigate   Enter Open   C Copy   L Link   A Add   ? Help   Q Quit\r\n"
    );
    let _ = stdout.flush();
}
