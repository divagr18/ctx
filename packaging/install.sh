#!/bin/sh
# Per-user POSIX installer for ctx on Linux and macOS (Phase 4 & Phase 6.1).
# Target bootstrap: curl -fsSL https://<owned-host>/install.sh | sh
# Also supports --local-archive, --manifest-url, --version, --dir, --modify-profile, --plain.

set -eu

VERSION=""
INSTALL_DIR="${CTX_INSTALL_DIR:-}"
MANIFEST_URL="${CTX_RELEASE_MANIFEST_URL:-}"
LOCAL_ARCHIVE=""
EXPECTED_SHA256=""
MODIFY_PROFILE=0
NO_MODIFY_PATH="${CTX_NO_MODIFY_PATH:-0}"
PLAIN=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --manifest-url) MANIFEST_URL="$2"; shift 2 ;;
    --local-archive) LOCAL_ARCHIVE="$2"; shift 2 ;;
    --sha256) EXPECTED_SHA256="$2"; shift 2 ;;
    --modify-profile) MODIFY_PROFILE=1; shift ;;
    --no-modify-path) NO_MODIFY_PATH=1; shift ;;
    --plain) PLAIN=1; shift ;;
    -h|--help)
      cat <<'EOF'
Usage: install.sh [OPTIONS]
  --version <ver>          Pin an explicit release version (e.g. 0.1.0)
  --dir <path>             Custom per-user installation root
  --manifest-url <url>     Override release-manifest.json URL
  --local-archive <path>   Install from a local staged .tar.gz archive (offline mode)
  --sha256 <hex>           Expected SHA-256 digest for --local-archive
  --modify-profile         Opt in to adding an idempotent PATH block to your shell profile
  --no-modify-path         Skip shell profile hints/edits (also CTX_NO_MODIFY_PATH=1)
  --plain                  Plain ASCII output
EOF
      exit 0
      ;;
    *) echo "error: unknown option '$1'" >&2; exit 2 ;;
  esac
done

if [ ! -t 1 ] || [ "${NO_COLOR:-}" = "1" ]; then
  PLAIN=1
fi
if [ "$PLAIN" = "1" ]; then
  OK_MARK="[ok]"
  WARN_MARK="[!]"
else
  OK_MARK="✓"
  WARN_MARK="!"
fi

step() { printf '  %s %s\n' "$OK_MARK" "$1"; }
warn() { printf '  %s %s\n' "$WARN_MARK" "$1" >&2; }
die()  { printf 'error: %s\n' "$1" >&2; exit 1; }

detect_target() {
  os_raw="$(uname -s)"
  arch_raw="$(uname -m)"

  case "$os_raw" in
    Linux)  os="linux"; os_label="Linux" ;;
    Darwin) os="macos"; os_label="macOS" ;;
    *)      die "Unsupported operating system: $os_raw" ;;
  esac

  case "$arch_raw" in
    x86_64|amd64)   arch="x86_64"; arch_label="x64" ;;
    aarch64|arm64)  arch="aarch64"; arch_label="ARM64" ;;
    *)              die "Unsupported CPU architecture: $arch_raw" ;;
  esac

  # Check Rosetta translation on Apple Silicon.
  if [ "$os" = "macos" ] && [ "$arch" = "x86_64" ]; then
    if sysctl -n sysctl.proc_translated 2>/dev/null | grep -q '^1$'; then
      warn "Shell is running under Rosetta 2 on Apple Silicon; selecting native Apple Silicon build (aarch64-apple-darwin)."
      arch="aarch64"
      arch_label="ARM64"
    fi
  fi

  # Check Linux libc compatibility (precompiled Linux releases target glibc >= 2.31).
  if [ "$os" = "linux" ]; then
    if command -v ldd >/dev/null 2>&1; then
      ldd_out="$(ldd --version 2>&1 || true)"
      if printf '%s' "$ldd_out" | grep -qi 'musl'; then
        die "Detected musl libc (Alpine/static Linux). Prebuilt Linux binaries target glibc >= 2.31; build from source with 'cargo install --path crates/cli'."
      fi
    fi
    TARGET="${arch}-unknown-linux-gnu"
  else
    TARGET="${arch}-apple-darwin"
  fi
  TARGET_LABEL="${os_label} ${arch_label}"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    die "Neither sha256sum nor shasum is available to verify archive integrity"
  fi
}

verify_tar_paths() {
  tar -tzf "$1" | while IFS= read -r entry; do
    case "$entry" in
      /*|*../*|..|*/..) die "Refusing unsafe archive entry path: $entry" ;;
    esac
  done
}

choose_install_root() {
  if [ -n "$INSTALL_DIR" ]; then
    ROOT_DIR="$INSTALL_DIR"
    BIN_DIR="$ROOT_DIR/bin"
    return
  fi
  DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}"
  ROOT_DIR="$DATA_HOME/ctx/install"
  # Prefer existing user-owned directory already on PATH when available.
  case ":${PATH:-}:" in
    *":$HOME/.local/bin:"*)
      if [ -d "$HOME/.local/bin" ] && [ -w "$HOME/.local/bin" ]; then
        BIN_DIR="$HOME/.local/bin"
        return
      fi
      ;;
  esac
  BIN_DIR="$HOME/.local/bin"
}

detect_target
choose_install_root

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ctx-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

RESOLVED_VERSION="${VERSION#v}"
[ -z "$RESOLVED_VERSION" ] && RESOLVED_VERSION="local"
RESOLVED_REV="unknown"
SOURCE_URL=""

if [ -n "$LOCAL_ARCHIVE" ]; then
  [ -f "$LOCAL_ARCHIVE" ] || die "Local archive not found: $LOCAL_ARCHIVE"
  ARCHIVE_PATH="$LOCAL_ARCHIVE"
  SOURCE_URL="file://$LOCAL_ARCHIVE"
  if [ -z "$EXPECTED_SHA256" ] && [ -f "${LOCAL_ARCHIVE}.sha256" ]; then
    EXPECTED_SHA256="$(awk '{print $1}' "${LOCAL_ARCHIVE}.sha256" | tr 'A-F' 'a-f')"
  fi
  step "Staged local ctx archive for $TARGET_LABEL"
else
  command -v curl >/dev/null 2>&1 || die "curl is required for remote installation"
  if [ -z "$MANIFEST_URL" ]; then
    if [ -n "$VERSION" ]; then
      tag="v${VERSION#v}"
      MANIFEST_URL="https://github.com/divagr18/ctx/releases/download/${tag}/release-manifest.json"
    else
      MANIFEST_URL="https://github.com/divagr18/ctx/releases/latest/download/release-manifest.json"
    fi
  fi
  MANIFEST_FILE="$TMP_DIR/release-manifest.json"
  curl -fsSL "$MANIFEST_URL" -o "$MANIFEST_FILE" || die "Failed downloading release manifest from $MANIFEST_URL"

  # Parse matching customer artifact without requiring jq (python3 or node fallback).
  if command -v python3 >/dev/null 2>&1; then
    PARSED="$(python3 - "$MANIFEST_FILE" "$TARGET" <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
t = sys.argv[2]
arts = [a for a in m.get("artifacts", []) if a.get("bundleKind") == "customer" and a.get("target") == t]
if not arts:
    sys.exit(1)
a = arts[0]
print(m.get("version", "unknown"))
print(m.get("gitRevision", "unknown"))
print(a["archiveUrl"])
print(a["sha256"])
print(a["archiveName"])
PY
)" || die "No customer release artifact for target '$TARGET' in manifest"
  elif command -v node >/dev/null 2>&1; then
    PARSED="$(node -e '
      const fs = require("fs");
      const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
      const a = (m.artifacts || []).find(x => x.bundleKind === "customer" && x.target === process.argv[2]);
      if (!a) process.exit(1);
      console.log(m.version || "unknown");
      console.log(m.gitRevision || "unknown");
      console.log(a.archiveUrl);
      console.log(a.sha256);
      console.log(a.archiveName);
    ' "$MANIFEST_FILE" "$TARGET")" || die "No customer release artifact for target '$TARGET' in manifest"
  else
    die "python3 or node is required to parse release-manifest.json"
  fi

  RESOLVED_VERSION="$(printf '%s\n' "$PARSED" | sed -n '1p')"
  RESOLVED_REV="$(printf '%s\n' "$PARSED" | sed -n '2p')"
  SOURCE_URL="$(printf '%s\n' "$PARSED" | sed -n '3p')"
  EXPECTED_SHA256="$(printf '%s\n' "$PARSED" | sed -n '4p' | tr 'A-F' 'a-f')"
  ARCHIVE_NAME="$(printf '%s\n' "$PARSED" | sed -n '5p')"
  ARCHIVE_PATH="$TMP_DIR/$ARCHIVE_NAME"

  curl -fsSL "$SOURCE_URL" -o "$ARCHIVE_PATH" || die "Failed downloading $SOURCE_URL"
  step "Downloaded ctx v${RESOLVED_VERSION} for $TARGET_LABEL"
fi

ACTUAL_SHA256="$(sha256_file "$ARCHIVE_PATH" | tr 'A-F' 'a-f')"
if [ -n "$EXPECTED_SHA256" ]; then
  if [ "$ACTUAL_SHA256" != "$EXPECTED_SHA256" ]; then
    die "Checksum mismatch! Expected $EXPECTED_SHA256, got $ACTUAL_SHA256. Aborting before activation."
  fi
  step "Verified release checksum"
else
  warn "No expected checksum provided for local archive (sha256:$ACTUAL_SHA256)"
fi

verify_tar_paths "$ARCHIVE_PATH"
EXTRACT_DIR="$TMP_DIR/extract"
mkdir -p "$EXTRACT_DIR"
tar -xzf "$ARCHIVE_PATH" -C "$EXTRACT_DIR"

CTX_BIN="$(find "$EXTRACT_DIR" -type f -name ctx | head -n 1 || true)"
[ -n "$CTX_BIN" ] || die "Extracted archive does not contain ctx binary"
PAYLOAD_DIR="$(dirname "$CTX_BIN")"
chmod 0755 "$CTX_BIN"

VER_OUT="$("$CTX_BIN" --version 2>&1)" || die "Staged ctx binary failed --version check: $VER_OUT"
if [ "$RESOLVED_VERSION" = "local" ]; then
  RESOLVED_VERSION="$(printf '%s' "$VER_OUT" | sed 's/^ctx[[:space:]]*//')"
fi

STAGE_DIR="$ROOT_DIR/versions/v${RESOLVED_VERSION}"
TOOLS_DIR="$ROOT_DIR/tools"
mkdir -p "$STAGE_DIR" "$BIN_DIR" "$TOOLS_DIR"

OWNED_JSON=""
for b in ctx ctx-mcp ctx-native-host; do
  if [ -f "$PAYLOAD_DIR/$b" ]; then
    install -m 0755 "$PAYLOAD_DIR/$b" "$STAGE_DIR/$b"
    ln -sf "$STAGE_DIR/$b" "$BIN_DIR/$b"
    if [ -n "$OWNED_JSON" ]; then OWNED_JSON="${OWNED_JSON}, "; fi
    OWNED_JSON="${OWNED_JSON}\"$b\""
  fi
done
if [ -f "$PAYLOAD_DIR/read-ctxpack.mjs" ]; then
  install -m 0644 "$PAYLOAD_DIR/read-ctxpack.mjs" "$TOOLS_DIR/read-ctxpack.mjs"
fi

CHANNEL="direct"
[ -n "$LOCAL_ARCHIVE" ] && CHANNEL="local-archive"

cat >"$ROOT_DIR/install-manifest.json" <<EOF
{
  "schemaVersion": 1,
  "channel": "$CHANNEL",
  "version": "$RESOLVED_VERSION",
  "gitRevision": "$RESOLVED_REV",
  "target": "$TARGET",
  "installRoot": "$ROOT_DIR",
  "binDir": "$BIN_DIR",
  "activeVersionDir": "$STAGE_DIR",
  "entryPoint": "$BIN_DIR/ctx",
  "ownedBinaries": [$OWNED_JSON],
  "archiveSha256": "$ACTUAL_SHA256",
  "sourceUrl": "$SOURCE_URL",
  "pathModified": false
}
EOF

step "Installed ctx $RESOLVED_VERSION"

IN_PATH=0
case ":${PATH:-}:" in
  *":$BIN_DIR:"*) IN_PATH=1 ;;
esac

if [ "$IN_PATH" = "0" ] && [ "$NO_MODIFY_PATH" != "1" ]; then
  SHELL_NAME="$(basename "${SHELL:-sh}")"
  if [ "$MODIFY_PROFILE" = "1" ]; then
    case "$SHELL_NAME" in
      zsh)
        PROFILE="$HOME/.zshrc"
        LINE="export PATH=\"$BIN_DIR:\$PATH\" # ctx-installer"
        ;;
      bash)
        PROFILE="$HOME/.bashrc"
        LINE="export PATH=\"$BIN_DIR:\$PATH\" # ctx-installer"
        ;;
      fish)
        PROFILE="$HOME/.config/fish/conf.d/ctx.fish"
        mkdir -p "$(dirname "$PROFILE")"
        LINE="fish_add_path \"$BIN_DIR\" # ctx-installer"
        ;;
      *)
        PROFILE=""
        LINE=""
        warn "Unknown shell '$SHELL_NAME'; not editing startup files automatically."
        ;;
    esac
    if [ -n "$PROFILE" ]; then
      touch "$PROFILE"
      if ! grep -Fq "# ctx-installer" "$PROFILE" 2>/dev/null; then
        printf '\n%s\n' "$LINE" >>"$PROFILE"
        step "Added $BIN_DIR to $PROFILE (reversible with uninstall.sh)"
      fi
    fi
  else
    printf '\n  Add to PATH for future shells:\n'
    case "$SHELL_NAME" in
      fish) printf '    fish_add_path "%s"\n' "$BIN_DIR" ;;
      zsh)  printf '    echo '\''export PATH="%s:$PATH"'\'' >> ~/.zshrc\n' "$BIN_DIR" ;;
      *)    printf '    echo '\''export PATH="%s:$PATH"'\'' >> ~/.bashrc\n' "$BIN_DIR" ;;
    esac
    printf '  Or run immediately: %s/ctx\n' "$BIN_DIR"
  fi
fi

printf '\n  Run ctx to get started.\n'
