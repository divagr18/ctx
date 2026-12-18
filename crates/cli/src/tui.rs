//! The interactive composer only runs with a terminal on both stdin and stdout.
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crossterm::cursor::{Hide, MoveTo, Show};
use crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers,
};
use crossterm::style::{Color, Print, ResetColor, SetForegroundColor};
use crossterm::terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen};
use crossterm::{execute, queue};
use ctx_protocol::error::{ErrorCode, ProtocolError};
use ctx_protocol::operations::CommitOperation;
use ctx_store::vault::{CapsuleSummary, ReadActivity, RetentionClass, VaultStore};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use uuid::Uuid;

use crate::ux::{
    capsule_title_snippet, format_relative_time, get_active_context, make_text_node,
    render_copy_content, render_quick_view, safe_node_id_from_label, set_active_context,
    write_to_clipboard,
};

type Result<T> = std::result::Result<T, ProtocolError>;

fn failure(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::InvalidRequest, msg.into())
}
#[allow(clippy::needless_pass_by_value)] // Used directly by Result::map_err.
fn io_error(err: io::Error) -> ProtocolError {
    ProtocolError::new(ErrorCode::StorageUnavailable, err.to_string())
}

struct Terminal;

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            ResetColor,
            DisableBracketedPaste,
            Show,
            LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Action {
    New,
    Find,
    Add,
    Copy,
    Link,
    Share,
    Receive,
    History,
    Undo,
    Pin,
    Export,
    Doctor,
    Connect,
    Settings,
    Theme,
    Help,
    Send,
    Pickup,
    Live,
    Folder,
    Quit,
}

const COMMANDS: &[(&str, &str, Action)] = &[
    ("/new", "Start a fresh context", Action::New),
    ("/find", "Switch contexts", Action::Find),
    ("/add", "Attach a file", Action::Add),
    ("/copy", "Preview filtered Markdown", Action::Copy),
    ("/link", "Copy the local address", Action::Link),
    ("/share", "Choose how to send", Action::Share),
    (
        "/share-link",
        "Create an encrypted pickup link",
        Action::Pickup,
    ),
    ("/share-live", "Start a live room", Action::Live),
    ("/receive", "Enter a code privately", Action::Receive),
    ("/history", "Browse saved revisions", Action::History),
    ("/undo", "Revert the last change", Action::Undo),
    ("/pin", "Pin or unpin", Action::Pin),
    ("/export", "Write a portable .ctxpack", Action::Export),
    ("/doctor", "Verify vault integrity", Action::Doctor),
    ("/connect", "Show local MCP setup", Action::Connect),
    ("/settings", "View transfer settings", Action::Settings),
    ("/theme", "Choose accent color", Action::Theme),
    ("/help", "Keyboard shortcuts", Action::Help),
    ("/quit", "Return to the shell", Action::Quit),
];
const SHARE: &[(&str, &str, Action)] = &[
    ("Send now", "Four words · both online", Action::Send),
    ("Create a link", "Encrypted pickup", Action::Pickup),
    ("Collaborate", "Start a live room", Action::Live),
    (
        "Trusted folder",
        "Three words · same folder",
        Action::Folder,
    ),
    ("Export locally", "Portable .ctxpack", Action::Export),
];

#[derive(Clone, Debug)]
enum Choice {
    Run(Action),
    Open(String),
    File(PathBuf),
    Revision(String),
    Color(Color),
}

#[derive(Debug, PartialEq, Eq)]
enum Mode {
    Write,
    Commands,
    Files,
    Find,
    Share,
    Theme,
    History,
    Help,
    Read(&'static str),
    Confirm(Action),
}

#[derive(Default)]
struct Editor {
    text: String,
    pos: usize,
}
impl Editor {
    fn insert(&mut self, s: &str) {
        self.text.insert_str(self.pos, s);
        self.pos += s.len();
    }
    fn prev(&self) -> usize {
        self.text[..self.pos]
            .char_indices()
            .next_back()
            .map_or(0, |(i, _)| i)
    }
    fn next(&self) -> usize {
        self.pos
            + self.text[self.pos..]
                .chars()
                .next()
                .map_or(0, char::len_utf8)
    }
    fn edit(&mut self, code: KeyCode) {
        match code {
            KeyCode::Char(c) if !c.is_control() => self.insert(&c.to_string()),
            KeyCode::Left => self.pos = self.prev(),
            KeyCode::Right => self.pos = self.next(),
            KeyCode::Home => self.pos = self.text[..self.pos].rfind('\n').map_or(0, |i| i + 1),
            KeyCode::End => {
                self.pos += self.text[self.pos..]
                    .find('\n')
                    .unwrap_or(self.text.len() - self.pos);
            }
            KeyCode::Backspace => {
                let start = self.prev();
                self.text.replace_range(start..self.pos, "");
                self.pos = start;
            }
            KeyCode::Delete => {
                let end = self.next();
                self.text.replace_range(self.pos..end, "");
            }
            _ => {}
        }
    }
}

struct Composer<'a> {
    vault: &'a Path,
    store: &'a VaultStore,
    current: Option<CapsuleSummary>,
    preview: String,
    draft: Editor,
    attachments: Vec<PathBuf>,
    mode: Mode,
    query: Editor,
    items: Vec<(String, String, Choice)>,
    cursor: usize,
    folder: PathBuf,
    detail: String,
    status: String,
    accent: Color,
    exit: Option<Action>,
    discard_key: Option<KeyCode>,
    page_rows: usize,
    last_scroll: usize,
}

impl<'a> Composer<'a> {
    fn new(vault: &'a Path, store: &'a VaultStore) -> Result<Self> {
        let mut app = Self {
            vault,
            store,
            current: None,
            preview: String::new(),
            draft: Editor::default(),
            attachments: vec![],
            mode: Mode::Write,
            query: Editor::default(),
            items: vec![],
            cursor: 0,
            folder: PathBuf::new(),
            detail: String::new(),
            status: String::new(),
            accent: Color::Rgb {
                r: 255,
                g: 101,
                b: 58,
            },
            exit: None,
            discard_key: None,
            page_rows: 1,
            last_scroll: 0,
        };
        if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty())
            || std::env::var("CLICOLOR").as_deref() == Ok("0")
        {
            app.accent = Color::Reset;
        }
        if let Some(id) = get_active_context(vault, store) {
            app.load(&id)?;
        }
        Ok(app)
    }

    fn load(&mut self, id: &str) -> Result<()> {
        let summary = self.store.get_capsule_summary(id)?;
        let manifest = self.store.inspect_capsule(
            id,
            Some(&summary.head_revision),
            ReadActivity::Background,
        )?;
        self.preview = render_quick_view(self.store, &summary, &manifest);
        self.current = Some(summary);
        Ok(())
    }
    fn active(&self) -> Result<&CapsuleSummary> {
        self.current
            .as_ref()
            .ok_or_else(|| failure("Save a note or use /find first"))
    }
    fn pending(&self) -> bool {
        !self.draft.text.is_empty() || !self.attachments.is_empty()
    }
    fn require_saved(&self) -> Result<()> {
        if self.pending() {
            return Err(failure("Save this draft first, or press Esc to discard it"));
        }
        Ok(())
    }
    fn save(&mut self) -> Result<()> {
        if self.draft.text.trim().is_empty() && self.attachments.is_empty() {
            return Err(failure("Type a note or attach a file with @"));
        }
        let mut ids = BTreeSet::new();
        if let Some(cap) = &self.current {
            let manifest = self.store.inspect_capsule(
                &cap.id,
                Some(&cap.head_revision),
                ReadActivity::Background,
            )?;
            ids.extend(manifest.nodes.into_iter().map(|n| n.id));
        }
        let mut nodes = Vec::new();
        if !self.draft.text.trim().is_empty() {
            nodes.push(make_text_node(
                safe_node_id_from_label("note", &mut ids),
                &self.draft.text,
                "text/plain",
            ));
        }
        for path in &self.attachments {
            let meta = fs::symlink_metadata(path).map_err(io_error)?;
            if !meta.is_file() {
                return Err(failure("Attachment must be a regular file"));
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
            let bytes = fs::read(path).map_err(io_error)?;
            nodes.push(crate::make_bytes_node(
                safe_node_id_from_label(name, &mut ids),
                &bytes,
                crate::detect_media_type(Some(path)),
            ));
        }
        let id = if let Some(cap) = &self.current {
            // Never overwrite a concurrent edit using the stale preview as a base.
            if self.store.get_capsule_summary(&cap.id)?.head_revision != cap.head_revision {
                let id = cap.id.clone();
                self.load(&id)?;
                return Err(failure(
                    "Updated elsewhere · review the new revision and Enter to append",
                ));
            }
            let ops: Vec<_> = nodes
                .into_iter()
                .map(|node| CommitOperation::UpsertNode { node })
                .collect();
            self.store.commit_revision(
                "local:cli",
                &cap.id,
                &cap.head_revision,
                &format!("composer-{}", Uuid::now_v7()),
                &ops,
            )?;
            cap.id.clone()
        } else {
            self.store
                .create_capsule(
                    "local:cli",
                    None,
                    "local",
                    None,
                    nodes,
                    vec![],
                    RetentionClass::Active,
                )?
                .id
        };
        // Once committed, never offer to submit the same draft again.
        self.draft = Editor::default();
        self.attachments.clear();
        self.load(&id)?;
        self.status = format!("Saved locally · {}", crate::display_alias(self.active()?));
        if let Err(e) = set_active_context(self.vault, &id) {
            self.status = format!("Saved, but could not activate · {}", e.message);
        }
        Ok(())
    }

    fn enter(&mut self, mode: Mode) {
        self.query = Editor::default();
        self.cursor = 0;
        self.items.clear();
        self.discard_key = None;
        self.status.clear();
        self.mode = mode;
    }

    fn choices(&mut self, values: &[(&str, &str, Action)]) {
        self.items = values
            .iter()
            .map(|&(s, h, a)| (s.into(), h.into(), Choice::Run(a)))
            .collect();
    }

    fn files(&mut self, dir: PathBuf) -> Result<()> {
        let mut entries = Vec::new();
        for f in fs::read_dir(&dir).map_err(io_error)?.flatten() {
            let Ok(ty) = f.file_type() else { continue };
            let name = f.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || !(ty.is_dir() || ty.is_file()) {
                continue;
            }
            let kind = if ty.is_dir() {
                "folder".to_string()
            } else {
                f.metadata()
                    .map_or_else(|_| String::new(), |m| crate::format_bytes(m.len()))
            };
            entries.push((name, kind, Choice::File(f.path())));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        if let Some(parent) = dir.parent() {
            entries.insert(
                0,
                (
                    "..".into(),
                    "parent folder".into(),
                    Choice::File(parent.into()),
                ),
            );
        }
        self.enter(Mode::Files);
        self.folder = dir;
        self.items = entries;
        Ok(())
    }
    fn find(&mut self) -> Result<()> {
        let mut summaries = self.store.list_capsules(false)?;
        summaries.sort_by(|a, b| b.last_user_activity_at.cmp(&a.last_user_activity_at));
        self.enter(Mode::Find);
        for cap in summaries {
            let title = self
                .store
                .inspect_capsule(&cap.id, Some(&cap.head_revision), ReadActivity::Background)
                .map_or_else(
                    |_| "Unavailable".into(),
                    |m| capsule_title_snippet(self.store, &m),
                );
            self.items.push((
                title,
                crate::display_alias(&cap).into(),
                Choice::Open(cap.id),
            ));
        }
        Ok(())
    }
    fn filtered(&self) -> Vec<usize> {
        let q = self.query.text.to_lowercase();
        let mut hits = Vec::new();
        for (i, (name, desc, _)) in self.items.iter().enumerate() {
            let text = if self.mode == Mode::Find {
                format!("{name} {desc}")
            } else {
                name.clone()
            }
            .to_lowercase();
            let rank = if text.trim_start_matches('/').starts_with(&q) {
                0
            } else if text.contains(&q) {
                1
            } else {
                let mut chars = text.chars();
                if !q.chars().all(|ch| chars.any(|x| x == ch)) {
                    continue;
                }
                2
            };
            hits.push((rank, i));
        }
        hits.sort_unstable();
        hits.into_iter().map(|(_, i)| i).collect()
    }

    fn run_action(&mut self, action: Action) -> Result<()> {
        use Action::{
            Add, Connect, Copy, Doctor, Export, Find, Folder, Help, History, Link, Live, New,
            Pickup, Pin, Quit, Receive, Send, Settings, Share, Theme, Undo,
        };
        self.enter(Mode::Write);
        match action {
            New => {
                self.require_saved()?;
                self.current = None;
                self.preview.clear();
            }
            Find => {
                self.require_saved()?;
                self.find()?;
            }
            Add => self.files(std::env::current_dir().map_err(io_error)?)?,
            Link => {
                let uri = crate::canonical_uri_for(self.active()?);
                write_to_clipboard(&uri)?;
                self.status = format!("Copied {uri}");
            }
            Share => {
                self.require_saved()?;
                self.active()?;
                self.enter(Mode::Share);
                self.choices(SHARE);
            }
            Send | Pickup | Live | Folder | Export | Undo | Copy => {
                self.require_saved()?;
                let cap = self.active()?;
                self.detail = if action == Copy {
                    render_copy_content(self.store, &cap.id, &cap.head_revision, false)?.0
                } else {
                    self.preview.clone()
                };
                self.enter(Mode::Confirm(action));
            }
            Pin => {
                let cap = self.active()?;
                let pin = !cap.pinned;
                self.store.set_pinned(&cap.id, pin)?;
                self.current.as_mut().unwrap().pinned = pin;
                self.status = if pin { "Pinned" } else { "Unpinned" }.into();
            }
            History => {
                let revisions = self.store.list_revisions(&self.active()?.id)?;
                self.enter(Mode::History);
                self.items = revisions
                    .into_iter()
                    .rev()
                    .map(|r| {
                        (
                            format!("Revision {}", r.local_seq),
                            format_relative_time(&r.created_at),
                            Choice::Revision(r.revision_id),
                        )
                    })
                    .collect();
            }
            Doctor => {
                let report = self.store.verify_vault()?;
                self.status = format!(
                    "Vault verified · {} contexts · {} revisions",
                    report.capsules_checked, report.revisions_checked
                );
            }
            Connect => {
                let helper = std::env::current_exe()
                    .map_err(io_error)?
                    .with_file_name(format!("ctx-mcp{}", std::env::consts::EXE_SUFFIX));
                self.detail = if helper.is_file() {
                    let config = serde_json::json!({"mcpServers":{"ctx":{"command":helper,
                        "env":{"CTX_VAULT_DIR":self.vault.canonicalize().map_err(io_error)?}}}});
                    format!("Manual setup for clients using mcpServers\n\n{config:#}\n\nGrant access separately. No client settings were changed.")
                } else {
                    "No ctx-mcp helper next to this executable.\nInstall the MCP helper from the same release.\nSee docs/guide.md for manual setup.".into()
                };
                self.enter(Mode::Read("Connect · MCP over stdio"));
            }
            Settings => {
                let cfg = ctx_transfer::config::ShareConfig::load(self.vault)?;
                let relay = if cfg.rendezvous_url.is_some() {
                    "configured"
                } else {
                    "not configured"
                };
                self.detail=format!(
                    "Vault  {}\nDefault sharing  {:?}\nSaved relay  {relay}\nRelay only  {}\n\nChange with ctx config set outside the composer.",
                    self.vault.display(),cfg.default_mode,cfg.relay_only
                );
                self.enter(Mode::Read("Local settings"));
            }
            Theme => {
                self.enter(Mode::Theme);
                self.items = [
                    (
                        "Ember",
                        Color::Rgb {
                            r: 255,
                            g: 101,
                            b: 58,
                        },
                    ),
                    ("Ocean", Color::Cyan),
                    ("Leaf", Color::Green),
                    ("Terminal", Color::Reset),
                ]
                .into_iter()
                .map(|(s, c)| (s.into(), "session accent".into(), Choice::Color(c)))
                .collect();
            }
            Help => self.enter(Mode::Help),
            Quit | Receive => {
                self.require_saved()?;
                self.exit = Some(action);
            }
        }
        Ok(())
    }
    fn confirm(&mut self, action: Action) -> Result<()> {
        let cap = self.active()?.clone();
        match action {
            Action::Copy => {
                write_to_clipboard(&self.detail)?;
                self.status = "Copied filtered Markdown".into();
            }
            Action::Undo => {
                crate::undo_revision(self.store, &cap.id, &cap.head_revision)?;
                self.load(&cap.id)?;
                self.status = "Undid last change".into();
            }
            Action::Export => {
                let dest = format!("{}.ctxpack", crate::display_alias(&cap));
                let staging = tempfile::tempdir_in(".").map_err(io_error)?;
                let pack = staging.path().join("export.ctxpack");
                crate::export_ctxpack(
                    self.store,
                    &cap.id,
                    &pack,
                    &crate::ExportOptions {
                        revision: Some(cap.head_revision),
                        ..Default::default()
                    },
                )?;
                fs::hard_link(pack, &dest).map_err(io_error)?;
                self.status = format!("Exported {dest}");
            }
            _ => self.exit = Some(action),
        }
        self.mode = Mode::Write;
        self.cursor = 0;
        Ok(())
    }
    fn choose(&mut self) -> Result<()> {
        let Some(&i) = self.filtered().get(self.cursor) else {
            return Ok(());
        };
        match self.items[i].2.clone() {
            Choice::Run(action) => self.run_action(action)?,
            Choice::Open(id) => {
                self.require_saved()?;
                self.load(&id)?;
                self.enter(Mode::Write);
                if let Err(e) = set_active_context(self.vault, &id) {
                    self.status = format!(
                        "Opened here only. Could not set project default: {}",
                        e.message
                    );
                }
            }
            Choice::Revision(rev) => {
                let cap = self.active()?;
                let manifest =
                    self.store
                        .inspect_capsule(&cap.id, Some(&rev), ReadActivity::User)?;
                self.detail = render_quick_view(self.store, cap, &manifest);
                self.enter(Mode::Read("Revision · read only"));
            }
            Choice::File(path) => {
                if path.is_dir() {
                    return self.files(path);
                }
                if !self.attachments.contains(&path) {
                    self.attachments.push(path);
                }
                self.enter(Mode::Write);
            }
            Choice::Color(color) => {
                self.accent = color;
                self.enter(Mode::Write);
            }
        }
        Ok(())
    }

    fn key(&mut self, key: KeyEvent) -> Result<()> {
        use KeyCode::{Backspace, Char, Down, Enter, Esc, Tab, Up};
        let code = key.code;
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let write = self.mode == Mode::Write;
        let quit = ctrl && code == Char('d');
        let cancel = code == Esc || ctrl && code == Char('c');
        if key.kind == KeyEventKind::Repeat
            && (quit || cancel || matches!(code, Enter | Tab | KeyCode::F(1)))
        {
            return Ok(());
        }
        let armed = self.discard_key.take();
        self.status.clear();
        if code == KeyCode::F(1) && write {
            return self.run_action(Action::Help);
        }
        if self.mode == Mode::Help && matches!(code, KeyCode::F(1) | Char('q')) || cancel && !write
        {
            self.enter(Mode::Write);
            return Ok(());
        }
        if quit && !write && self.pending() {
            self.enter(Mode::Write);
        }
        if quit || cancel {
            if self.pending() && armed != Some(code) {
                self.discard_key = Some(code);
                self.status = match code {
                    Esc => "Discard draft? Press Esc again.",
                    Char('c') => "Discard draft? Press Ctrl+C again.",
                    _ => "Quit without saving? Press Ctrl+D again.",
                }
                .into();
            } else if cancel && self.pending() {
                self.draft = Editor::default();
                self.attachments.clear();
            } else {
                self.exit = Some(Action::Quit);
            }
            return Ok(());
        }
        if matches!(self.mode, Mode::Help | Mode::Read(_) | Mode::Confirm(_)) {
            match code {
                Up => self.cursor = self.cursor.saturating_sub(1),
                Down => self.cursor = (self.cursor + 1).min(self.last_scroll),
                KeyCode::PageUp => self.cursor = self.cursor.saturating_sub(self.page_rows),
                KeyCode::PageDown => {
                    self.cursor = (self.cursor + self.page_rows).min(self.last_scroll);
                }
                KeyCode::Home => self.cursor = 0,
                KeyCode::End => self.cursor = self.last_scroll,
                Enter => {
                    if let Mode::Confirm(a) = self.mode {
                        self.confirm(a)?;
                    } else {
                        self.enter(Mode::Write);
                    }
                }
                _ => {}
            }
            return Ok(());
        }
        if write {
            match code {
                Char('f') if ctrl => self.run_action(Action::Find)?,
                Char('n') if ctrl => self.run_action(Action::New)?,
                Char('j') if ctrl => self.draft.insert("\n"),
                Enter
                    if key
                        .modifiers
                        .intersects(KeyModifiers::SHIFT | KeyModifiers::ALT) =>
                {
                    self.draft.insert("\n");
                }
                Enter => self.save()?,
                Char('/') if self.draft.text.is_empty() => {
                    self.enter(Mode::Commands);
                    self.choices(COMMANDS);
                }
                Char('@')
                    if self.draft.text[..self.draft.pos]
                        .chars()
                        .next_back()
                        .is_none_or(char::is_whitespace) =>
                {
                    self.run_action(Action::Add)?;
                }
                Backspace if self.draft.text.is_empty() => {
                    self.attachments.pop();
                }
                _ if !ctrl => self.draft.edit(code),
                _ => {}
            }
        } else {
            match code {
                Char('/') if self.mode == Mode::Commands && self.query.text.is_empty() => {
                    self.enter(Mode::Write);
                    self.draft.insert("/");
                }
                Char('@') if self.mode == Mode::Files && self.query.text.is_empty() => {
                    self.enter(Mode::Write);
                    self.draft.insert("@");
                }
                Enter | Tab => self.choose()?,
                Up => self.cursor = self.cursor.saturating_sub(1),
                Down => {
                    self.cursor = (self.cursor + 1).min(self.filtered().len().saturating_sub(1));
                }
                Backspace if self.query.text.is_empty() => self.enter(Mode::Write),
                _ if !ctrl => {
                    self.query.edit(code);
                    self.cursor = 0;
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn handle(&mut self, event: Event) -> Result<()> {
        match event {
            Event::Key(k) if k.kind != KeyEventKind::Release => self.key(k)?,
            Event::Paste(text) if self.mode == Mode::Write => {
                self.discard_key = None;
                self.draft
                    .insert(&text.replace("\r\n", "\n").replace('\r', "\n"));
                self.status.clear();
            }
            Event::Paste(text) if !self.items.is_empty() => {
                self.discard_key = None;
                self.query.insert(text.trim());
                self.cursor = 0;
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn run(vault: &Path, store: &VaultStore) -> Result<()> {
    let mut app = Composer::new(vault, store)?;
    let action = {
        terminal::enable_raw_mode().map_err(io_error)?;
        let _guard = Terminal;
        let mut out = io::BufWriter::new(io::stdout());
        execute!(out, EnterAlternateScreen, EnableBracketedPaste, Hide).map_err(io_error)?;
        loop {
            let size = terminal::size().map_err(io_error)?;
            app.draw(&mut out, size).map_err(io_error)?;
            let event = event::read().map_err(io_error)?;
            // Never accept an invisible selection or confirmation while minimized.
            if (size.0 < 22 || size.1 < 10)
                && !matches!(
                    event,
                    Event::Key(KeyEvent {
                        code: KeyCode::Esc,
                        ..
                    })
                )
            {
                continue;
            }
            if let Err(err) = app.handle(event) {
                app.status = err.message;
            }
            if let Some(action) = app.exit {
                break action;
            }
        }
    };
    // Hand off after restoring terminal modes so the existing transfer prompts
    // and Ctrl+C handlers own stdin for the rest of this invocation.
    match action {
        Action::Quit => Ok(()),
        Action::Receive => crate::run_receive(
            vault,
            store,
            &crate::ReceiveArgs {
                code: None,
                code_stdin: false,
                internet: false,
                folder: None,
                relay: None,
                relay_only: false,
                accept: false,
                no_activate: false,
                json_mode: false,
            },
        ),
        _ => {
            let cap = app.active()?;
            crate::run_share(
                vault,
                store,
                &crate::ShareArgs {
                    target: None,
                    capsule_id: cap.id.clone(),
                    revision: cap.head_revision.clone(),
                    display_alias: crate::display_alias(cap).into(),
                    ttl: 10,
                    internet: action == Action::Send,
                    link: action == Action::Pickup,
                    live: action == Action::Live,
                    max_downloads: 1,
                    revoke_link: None,
                    revoke_token: None,
                    qr: false,
                    folder: (action == Action::Folder)
                        .then(ctx_transfer::folder::default_folder_share_dir),
                    relay: None,
                    relay_only: false,
                    preview: false,
                    json_mode: false,
                    plain: false,
                },
            )
        }
    }
}

// All terminal text passes through this boundary, including filenames and
// imported content. Preserve newlines as row breaks without emitting controls.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut rows = Vec::new();
    let mut line = String::new();
    let mut col = 0;
    for ch in text.chars() {
        if ch == '\n' {
            rows.push(std::mem::take(&mut line));
            col = 0;
            continue;
        }
        let c = if ch.is_control() { ' ' } else { ch };
        let n = c.width().unwrap_or(0);
        if col + n > width {
            rows.push(std::mem::take(&mut line));
            col = 0;
        }
        line.push(c);
        col += n;
    }
    rows.push(line);
    rows
}

fn clipped(s: &str, width: usize) -> String {
    let mut t = String::new();
    let mut size = 0;
    for c in s.chars() {
        let c = if c.is_control() { ' ' } else { c };
        size += c.width().unwrap_or(0);
        if size > width {
            break;
        }
        t.push(c);
    }
    t
}

// Keep help usable in a narrow console without splitting a shortcut across lines.
fn help_lines(width: usize, active: bool) -> Vec<(bool, String)> {
    type Section<'a> = (&'a str, &'a [(&'a str, &'a str)]);
    let mut lines = Vec::new();
    let groups: &[Section] = &[
        (
            "Write a note",
            &[
                (
                    "Enter",
                    if active {
                        "Add a note to this context"
                    } else {
                        "Save a note and get a three-word address"
                    },
                ),
                ("Ctrl+J", "Start a new line"),
                ("@", "Choose a file to attach"),
                ("/", "See all commands on an empty line"),
            ],
        ),
        (
            "Find your work",
            &[
                ("Ctrl+F", "Find a context by title or address"),
                ("Ctrl+N", "Start a separate context"),
                ("/history", "Browse earlier versions"),
                ("/undo", "Undo the last change"),
            ],
        ),
        (
            "Use it elsewhere",
            &[
                ("/copy", "Preview text before copying it"),
                ("/link", "Copy the local address"),
                ("/share", "Choose how to send a copy"),
                ("/receive", "Enter a code to receive a context"),
            ],
        ),
    ];
    for &(title, entries) in groups {
        if !lines.is_empty() {
            lines.push((false, String::new()));
        }
        lines.push((true, title.to_owned()));
        for &(key, description) in entries {
            let mut line = format!("  {key:<11}");
            for word in description.split_whitespace() {
                if line.len() + word.len() > width {
                    lines.push((false, line.trim_end().to_owned()));
                    line = if width < 32 {
                        "    ".into()
                    } else {
                        " ".repeat(13)
                    };
                }
                line.push_str(word);
                line.push(' ');
            }
            lines.push((false, line.trim_end().to_owned()));
        }
    }
    lines
}

impl Composer<'_> {
    fn draw(&mut self, out: &mut impl Write, (cols, rows): (u16, u16)) -> io::Result<()> {
        let w = usize::from(cols.saturating_sub(4));
        let h = usize::from(rows);
        queue!(out, Hide, MoveTo(0, 0), Clear(ClearType::All))?;
        if w < 18 || h < 10 {
            queue!(
                out,
                Print(clipped("Resize terminal", cols.saturating_sub(1).into()))
            )?;
            return out.flush();
        }
        let normal = Color::Reset;
        let accent = self.accent;
        let mut row = |y: usize, color: Color, text: &str| -> io::Result<()> {
            queue!(
                out,
                MoveTo(2, y as u16),
                SetForegroundColor(color),
                Print(clipped(text, w)),
                ResetColor
            )
        };
        let name = self.current.as_ref().map_or_else(
            || "New context".to_string(),
            |c| {
                format!(
                    "{}{}  ·  r{}",
                    crate::display_alias(c),
                    if c.pinned { "  pinned" } else { "" },
                    c.local_seq
                )
            },
        );
        if self.mode == Mode::Help {
            let guide = help_lines(w, self.current.is_some());
            let height = h - 4;
            self.page_rows = height;
            self.last_scroll = guide.len().saturating_sub(height);
            self.cursor = self.cursor.min(self.last_scroll);
            row(0, accent, "ctx  /  Quick guide")?;
            for (i, (heading, text)) in guide.iter().skip(self.cursor).take(height).enumerate() {
                row(i + 2, if *heading { accent } else { normal }, text)?;
            }
            let footer = if self.last_scroll == 0 {
                if w < 40 {
                    "Esc  Back"
                } else {
                    "Esc  Back to your note    Ctrl+D  Quit"
                }
            } else if w < 37 {
                "Esc Back   Up/Down"
            } else {
                "Esc  Back    Up/Down  Scroll"
            };
            row(h - 1, normal, footer)?;
            return out.flush();
        }
        row(0, accent, &format!("ctx  /  {name}"))?;
        let read = matches!(self.mode, Mode::Confirm(_) | Mode::Read(_));
        let write = self.mode == Mode::Write;
        let prompt = match self.mode {
            Mode::Commands => "/",
            Mode::Files => "@",
            Mode::Find => "Find  ",
            _ => "> ",
        };
        let editor = if write { &self.draft } else { &self.query };
        let width = w - prompt.width() - 1;
        let buf = wrap(&editor.text, width);
        let before = wrap(&editor.text[..editor.pos], width);
        let caret = before.len() - 1;
        let count = if read {
            0
        } else {
            buf.len().min((h / 4).clamp(1, 6))
        };
        let top = h - 4 - count;
        let limit = top.saturating_sub(3).max(1);
        let footer = if w < 63 {
            "/ Menu  @ File  F1 Help"
        } else {
            "Enter Save   @ File   / Commands   Ctrl+F Find   F1 Help"
        };
        if write {
            if let Some(cap) = &self.current {
                let lines: Vec<_> = self
                    .preview
                    .lines()
                    .skip(2)
                    .filter(|s| !s.trim().is_empty())
                    .collect();
                for (i, line) in lines
                    .iter()
                    .skip(lines.len().saturating_sub(limit))
                    .enumerate()
                {
                    row(i + 2, normal, line.trim())?;
                }
                if cap.archived {
                    row(1, accent, "Archived · read only")?;
                }
            } else {
                row(
                    2,
                    normal,
                    "Type a note, paste text or attach a file with @.",
                )?;
                if limit > 2 {
                    row(4, normal, "Enter saves locally under a three-word address.")?;
                }
                if limit > 5 {
                    row(6, accent, "/find   Open an existing context")?;
                    row(7, accent, "/receive   Receive a shared context")?;
                }
            }
            if !self.attachments.is_empty() {
                let paths = self
                    .attachments
                    .iter()
                    .rev()
                    .map(|p| p.file_name().unwrap_or_default().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                row(
                    top - 1,
                    accent,
                    &format!("+{}  {paths}", self.attachments.len()),
                )?;
            }
            row(h - 1, normal, footer)?;
        } else if read {
            let title = match self.mode {
                Mode::Read(t) => t,
                Mode::Confirm(Action::Copy) => "Filtered Markdown · Enter copies",
                Mode::Confirm(Action::Undo) => "Undo last change? Enter confirms",
                Mode::Confirm(Action::Export) => "Export original .ctxpack here? Enter confirms",
                Mode::Confirm(Action::Pickup) => {
                    "Upload original snapshot for link pickup? Enter confirms"
                }
                Mode::Confirm(Action::Live) => "Start a live room? Enter confirms",
                Mode::Confirm(Action::Folder) => {
                    "Send originals via trusted folder? Enter confirms"
                }
                _ => "Send original content over the internet? Enter confirms",
            };
            row(1, accent, title)?;
            let lines = wrap(&self.detail, w);
            self.page_rows = limit;
            self.last_scroll = lines.len().saturating_sub(limit);
            self.cursor = self.cursor.min(self.last_scroll);
            let start = self.cursor;
            for (i, line) in lines.iter().skip(start).take(limit).enumerate() {
                row(3 + i, normal, line)?;
            }
            row(
                h - 1,
                normal,
                if matches!(self.mode, Mode::Confirm(_)) {
                    "Enter Confirm   Esc Back   Up/Down Scroll"
                } else {
                    "Up/Down Scroll   Esc Back"
                },
            )?;
        } else {
            let title = match self.mode {
                Mode::Commands => "Commands".to_owned(),
                Mode::Files => self.folder.display().to_string(),
                Mode::Find => "Recent contexts".into(),
                Mode::Share => "Share original content · may contain secrets".into(),
                Mode::Theme => "Accent color".into(),
                Mode::History => "Revision history".into(),
                _ => String::new(),
            };
            row(1, accent, &title)?;
            let hits = self.filtered();
            if hits.is_empty() {
                row(3, normal, "No matches · Esc to return")?;
            }
            let start = (self.cursor + 1).saturating_sub(limit);
            let label_width = if w < 42 { w - 2 } else { (w / 2).min(38) };
            for (i, &idx) in hits.iter().skip(start).take(limit).enumerate() {
                let (label, desc, _) = &self.items[idx];
                let selected = i + start == self.cursor;
                let label = clipped(label, label_width);
                let gap = " ".repeat(label_width.saturating_sub(label.width()));
                row(
                    i + 3,
                    if selected { accent } else { normal },
                    &format!("{} {label}{gap}  {desc}", if selected { ">" } else { " " }),
                )?;
            }
            row(
                h - 1,
                normal,
                if w < 44 {
                    "Enter Pick  Esc Back"
                } else {
                    "Enter Choose   Esc Back   Up/Down Navigate"
                },
            )?;
        }
        row(top, accent, &"-".repeat(w))?;
        row(h - 2, accent, &self.status)?;
        if !read {
            let skip = (caret + 1).saturating_sub(count);
            for (i, line) in buf.iter().skip(skip).take(count).enumerate() {
                let p = if i == 0 {
                    prompt.to_string()
                } else {
                    " ".repeat(prompt.width())
                };
                row(top + 1 + i, normal, &format!("{p}{line}"))?;
            }
            let x = 2 + prompt.width() + before[caret].width();
            queue!(out, MoveTo(x as u16, (top + 1 + caret - skip) as u16), Show)?;
        }
        out.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ctx_store::{crypto::PassphraseKeyProtector, vault::VaultConfig};
    use tempfile::tempdir;

    fn with_app(test: impl FnOnce(&mut Composer<'_>)) {
        let dir = tempdir().unwrap();
        let store = VaultStore::open(
            dir.path(),
            &PassphraseKeyProtector::for_testing("composer-test"),
            VaultConfig::default(),
        )
        .unwrap();
        let mut app = Composer::new(dir.path(), &store).unwrap();
        test(&mut app);
    }
    fn press(app: &mut Composer<'_>, code: KeyCode) {
        app.handle(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)))
            .unwrap();
    }
    fn type_keys(app: &mut Composer<'_>, s: &str) {
        for c in s.chars() {
            press(app, KeyCode::Char(c));
        }
        press(app, KeyCode::Enter);
    }

    #[test]
    fn help_fits_a_standard_console_and_wraps_on_narrow_ones() {
        for width in 18..=100 {
            let lines = help_lines(width, false);
            assert!(
                lines.iter().all(|(_, line)| line.width() <= width),
                "{width}"
            );
            if width >= 56 {
                assert!(lines.len() <= 20);
            }
        }
        with_app(|app| {
            type_keys(app, "/help");
            let mut screen = Vec::new();
            app.draw(&mut screen, (80, 24)).unwrap();
            let txt = String::from_utf8(screen).unwrap();
            for label in [
                "Write a note",
                "Find your work",
                "Use it elsewhere",
                "Esc  Back",
            ] {
                assert!(txt.contains(label));
            }
            assert_eq!(app.last_scroll, 0);
            press(app, KeyCode::Esc);
            app.draft.insert("unsaved note");
            press(app, KeyCode::F(1));
            assert_eq!(app.mode, Mode::Help);
            app.draw(&mut Vec::new(), (35, 12)).unwrap();
            assert!(app.last_scroll > 0);
            press(app, KeyCode::End);
            press(app, KeyCode::Down);
            assert_eq!(app.cursor, app.last_scroll);
            press(app, KeyCode::Up);
            assert_eq!(app.cursor + 1, app.last_scroll);
            app.draw(&mut Vec::new(), (80, 24)).unwrap();
            assert_eq!(app.cursor, 0);
            press(app, KeyCode::F(1));
            assert_eq!(app.mode, Mode::Write);
            assert_eq!(app.draft.text, "unsaved note");
        });
    }

    #[test]
    fn quitting_from_help_shows_the_draft_warning() {
        with_app(|app| {
            app.draft.insert("draft");
            press(app, KeyCode::F(1));
            app.key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL))
                .unwrap();
            assert_eq!(app.mode, Mode::Write);
            assert!(app.exit.is_none());
            assert_eq!(app.draft.text, "draft");
            let mut out = Vec::new();
            app.draw(&mut out, (80, 24)).unwrap();
            assert!(String::from_utf8(out)
                .unwrap()
                .contains("Quit without saving?"));
        });
    }

    #[test]
    fn cancel_does_not_confirm_quit_or_drop_a_draft() {
        with_app(|app| {
            let ctrl = |c| Event::Key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
            app.draft.insert("draft");
            press(app, KeyCode::F(1));
            app.handle(ctrl('c')).unwrap();
            assert_eq!(app.mode, Mode::Write);
            press(app, KeyCode::Esc);
            app.handle(ctrl('d')).unwrap();
            assert!(app.exit.is_none());
            assert!(app.pending());
            app.handle(Event::Paste(" more".into())).unwrap();
            app.handle(ctrl('d')).unwrap();
            assert!(app.exit.is_none());
            assert_eq!(app.draft.text, "draft more");
        });
    }

    #[test]
    fn compose_find_preview_and_revert() {
        with_app(|app| {
            assert!(app.current.is_none());
            app.handle(Event::Paste("first\r\n/share".into())).unwrap();
            assert_eq!(app.mode, Mode::Write);
            press(app, KeyCode::Enter);
            let initial = app.active().unwrap().clone();
            type_keys(app, "second");
            assert_ne!(initial.head_revision, app.active().unwrap().head_revision);
            type_keys(app, "/copy");
            assert!(app.detail.contains("second"));
            press(app, KeyCode::Esc);
            type_keys(app, "/undo");
            press(app, KeyCode::Enter);
            assert!(!app.preview.contains("second"));
            type_keys(app, "/new");
            type_keys(app, "unrelated");
            type_keys(app, "/find");
            type_keys(app, "frst");
            assert_eq!(app.active().unwrap().id, initial.id);
            type_keys(app, "/history");
            press(app, KeyCode::Down);
            press(app, KeyCode::Enter);
            assert!(app.detail.contains("second"));
            assert!(!app.preview.contains("second"));
            assert!(app.exit.is_none());
        });
    }

    #[test]
    fn attachments_and_concurrent_edits_preserve_drafts() {
        with_app(|app| {
            let path = app.vault.join("test file.txt");
            fs::write(&path, "source").unwrap();
            app.draft.insert("note ");
            app.files(app.vault.to_path_buf()).unwrap();
            type_keys(app, "tftxt");
            assert_eq!(app.attachments, vec![path.clone()]);
            press(app, KeyCode::Enter);
            assert!(app.preview.contains("2 items"));
            let cap = app.active().unwrap();
            app.store
                .commit_revision(
                    "local:cli",
                    &cap.id,
                    &cap.head_revision,
                    "concurrent",
                    &[CommitOperation::UpsertNode {
                        node: make_text_node("note-2".into(), "another edit", "text/plain"),
                    }],
                )
                .unwrap();
            app.draft.insert("still here");
            assert!(app.save().is_err());
            assert!(app.preview.contains("another edit"));
            assert_eq!(app.draft.text, "still here");
            app.save().unwrap();
            app.attachments.push(path.with_extension("missing"));
            assert!(app.save().is_err());
            assert!(app.pending());
            press(app, KeyCode::Esc);
            assert!(app.pending());
            press(app, KeyCode::Esc);
            assert!(!app.pending());
        });
    }

    #[test]
    fn share_requires_an_explicit_confirmation() {
        with_app(|app| {
            type_keys(app, "test");
            type_keys(app, "/share");
            assert_eq!(app.mode, Mode::Share);
            press(app, KeyCode::Enter);
            assert_eq!(app.mode, Mode::Confirm(Action::Send));
            assert!(app.exit.is_none());
            press(app, KeyCode::Esc);
            assert_eq!(app.mode, Mode::Write);
            type_keys(app, "/share");
            press(app, KeyCode::Down);
            press(app, KeyCode::Enter);
            press(app, KeyCode::Enter);
            assert_eq!(app.exit, Some(Action::Pickup));
        });
    }

    #[test]
    fn unicode_and_control_characters_stay_inside_the_editor() {
        with_app(|app| {
            app.handle(Event::Paste("🙂a界\u{1b}[2J".into())).unwrap();
            press(app, KeyCode::Home);
            press(app, KeyCode::Right);
            press(app, KeyCode::Backspace);
            assert_eq!(app.draft.text, "a界\u{1b}[2J");
            assert_eq!(clipped("a界b", 3), "a界");
            assert_eq!(wrap("a界b", 3), vec!["a界", "b"]);
            assert!(!clipped(&app.draft.text, 20).contains('\u{1b}'));
            for size in [(8, 4), (30, 10), (80, 24)] {
                app.draw(&mut Vec::new(), size).unwrap();
            }
        });
    }
}
