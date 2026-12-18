#![forbid(unsafe_code)]

//! Static shell completion scripts (Phase 6.3).
//!
//! Guarantees:
//! - Never unlocks the vault or reads private context titles.
//! - Never contacts a relay or network endpoint.
//! - Never embeds environment variable values or secrets.

use std::fmt::Write as _;

use clap::ValueEnum;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Powershell,
    Bash,
    Zsh,
    Fish,
}

const SUBCOMMANDS: &[&str] = &[
    "add",
    "use",
    "copy",
    "link",
    "paste",
    "share",
    "receive",
    "find",
    "undo",
    "rm",
    "diff",
    "doctor",
    "health",
    "connect",
    "disconnect",
    "update",
    "completions",
    "migrate-vault",
    "config",
    "text",
    "file",
    "create",
    "list",
    "inspect",
    "export",
    "import",
    "verify",
    "backup",
    "restore",
];

pub fn generate_completion_script(shell: CompletionShell) -> String {
    let words = SUBCOMMANDS.join(" ");
    match shell {
        CompletionShell::Powershell => {
            let quoted = SUBCOMMANDS
                .iter()
                .map(|c| format!("'{c}'"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "# PowerShell completions for ctx (static, secret-free, offline)\n\
Register-ArgumentCompleter -Native -CommandName ctx -ScriptBlock {{\n\
    param($wordToComplete, $commandAst, $cursorPosition)\n\
    $commands = @({quoted})\n\
    $commands | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{\n\
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n\
    }}\n\
}}\n"
            )
        }
        CompletionShell::Bash => format!(
            "# Bash completions for ctx (static, secret-free, offline)\n\
_ctx_completions() {{\n\
    local cur=\"${{COMP_WORDS[COMP_CWORD]}}\"\n\
    if [[ \"$COMP_CWORD\" -eq 1 ]]; then\n\
        COMPREPLY=( $(compgen -W \"{words}\" -- \"$cur\") )\n\
    else\n\
        COMPREPLY=( $(compgen -f -- \"$cur\") )\n\
    fi\n\
}}\n\
complete -F _ctx_completions ctx\n"
        ),
        CompletionShell::Zsh => "#compdef ctx\n\
# Zsh completions for ctx (static, secret-free, offline)\n\
_ctx() {\n\
    local -a commands\n\
    commands=(\n\
        'add:Append text, files, or piped input to active context'\n\
        'use:Switch active context for current project'\n\
        'copy:Copy privacy-filtered Markdown to clipboard'\n\
        'link:Copy local ctx:// reference URI'\n\
        'paste:Capture clipboard text or screenshot into a context'\n\
        'share:Share a frozen snapshot (4 words online, 3 in a folder)'\n\
        'receive:Receive a shared context'\n\
        'find:Search across local contexts'\n\
        'undo:Undo the last change'\n\
        'rm:Move a context to trash'\n\
        'diff:Compare two revisions without mutating head'\n\
        'doctor:Run local installation diagnostics and safe repair'\n\
        'health:Verify encrypted vault integrity'\n\
        'connect:Connect an AI client or browser host'\n\
        'disconnect:Remove a configured client integration'\n\
        'update:Check channel and guide updates'\n\
        'completions:Generate static shell completions'\n\
        'migrate-vault:Safely migrate a legacy working-directory vault'\n\
        'config:Inspect or update sharing configuration'\n\
    )\n\
    if (( CURRENT == 2 )); then\n\
        _describe 'command' commands\n\
    else\n\
        _files\n\
    fi\n\
}\n\
compdef _ctx ctx\n"
            .to_string(),
        CompletionShell::Fish => {
            let mut out =
                String::from("# Fish completions for ctx (static, secret-free, offline)\n");
            for cmd in SUBCOMMANDS {
                let _ = writeln!(out, "complete -c ctx -n '__fish_use_subcommand' -a '{cmd}'");
            }
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_are_static_and_never_embed_env_secrets() {
        let canary = "canary-secret-completions-7731";
        std::env::set_var("CTX_VAULT_PASSPHRASE", canary);
        for shell in [
            CompletionShell::Powershell,
            CompletionShell::Bash,
            CompletionShell::Zsh,
            CompletionShell::Fish,
        ] {
            let script = generate_completion_script(shell);
            assert!(script.contains("doctor"));
            assert!(script.contains("connect"));
            assert!(!script.contains(canary));
        }
    }
}
