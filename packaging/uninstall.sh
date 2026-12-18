#!/bin/sh
# Per-user POSIX uninstaller for ctx on Linux and macOS (Phase 4.2).
# Removes owned binaries, staged versions, and opt-in `# ctx-installer` profile lines.
# Preserves encrypted vaults by default.

set -eu

DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
ROOT_DIR="${CTX_INSTALL_DIR:-$DATA_HOME/ctx/install}"
BIN_DIR="$HOME/.local/bin"

if [ -f "$ROOT_DIR/install-manifest.json" ] && command -v python3 >/dev/null 2>&1; then
  BIN_DIR="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("binDir", ""))' "$ROOT_DIR/install-manifest.json" 2>/dev/null || echo "$BIN_DIR")"
fi

for b in ctx ctx-mcp ctx-native-host; do
  target="$BIN_DIR/$b"
  if [ -L "$target" ]; then
    link_dest="$(readlink "$target" 2>/dev/null || true)"
    case "$link_dest" in
      *"$ROOT_DIR"*)
        rm -f "$target"
        printf 'Removed %s\n' "$target"
        ;;
    esac
  fi
done

if [ -d "$ROOT_DIR" ]; then
  rm -rf "$ROOT_DIR"
  printf 'Removed installation root: %s\n' "$ROOT_DIR"
fi

# Reverse opt-in `# ctx-installer` profile lines safely without touching unrelated settings.
for prof in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.config/fish/conf.d/ctx.fish"; do
  if [ -f "$prof" ] && grep -Fq "# ctx-installer" "$prof" 2>/dev/null; then
    tmp_p="$(mktemp)"
    grep -Fv "# ctx-installer" "$prof" >"$tmp_p" || true
    mv "$tmp_p" "$prof"
    printf 'Removed ctx PATH line from %s\n' "$prof"
  fi
done

if [ "$(uname -s)" = "Darwin" ]; then
  VAULT_DIR="${CTX_VAULT_DIR:-$HOME/Library/Application Support/ctx/vault}"
else
  VAULT_DIR="${CTX_VAULT_DIR:-$DATA_HOME/ctx/vault}"
fi
printf 'Uninstall complete. Encrypted vault preserved at: %s\n' "$VAULT_DIR"
