# ctx Release, Canary & Maintenance Runbook (Phase 11)

## 1. Release Verification Gate

Before tagging and promoting any release `vX.Y.Z`:

1. **Code & lockfile integrity:**
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
   - `cargo test --workspace --locked`
2. **Cross-language conformance & sharing beta matrix:**
   - `npm run test:ts`
   - `npm run conformance`
   - `npm run beta-matrix`
3. **Clean-machine installation & UX acceptance matrix:**
   - `cargo build --workspace --release --locked`
   - `npm run test:install`
4. **Release manifest, SBOMs, and package recipes:**
   - Verify `.github/workflows/release.yml` produces all customer (`ctx-<target>`) and operator (`ctx-share-server-<target>`) archives, per-target SBOMs, `SHA256SUMS`, `release-manifest.json`, and GitHub provenance attestations (once repository or public mirror is public).
   - Generate Homebrew and WinGet manifests from the exact same `release-manifest.json` via `node packaging/generate-package-recipes.mjs`.

## 2. Canary Rollout & Stop Criteria

1. **Internal dogfooding:** Install staged archive into an isolated profile (`packaging/install.ps1 -LocalArchive ...` or `packaging/install.sh --local-archive ...`) and run `ctx doctor` + `ctx health`.
2. **Limited canary:** Publish draft release and verify anonymous download probes (`node scripts/verify-release-truth.mjs`) from outside maintainer credentials.
3. **Broad promotion:** Promote release and submit version-pinned updates to npm (`@divagr18/ctx`), Homebrew (`divagr18/tap/ctx`), and WinGet (`divagr18.ctx`).

**Immediate stop-rollout criteria:**
- Any secret disclosure in `--help`, completions, logs, or `ctx doctor --report`.
- Existing vault fails to unlock or triggers silent vault recreation.
- Checksum mismatch, broken PATH resolution, or silent network access during offline use.
- Repeated upgrade failures or data loss across uninstall/reinstall.

## 3. Rollback Procedure

- **Binary rollback:** Re-run the installer pinned to the last known-good version (`install.ps1 -Version <prev>` or `install.sh --version <prev>`). Previous staged binaries remain under `versions/` until removed, and vaults are never modified destructively by installer rollback.
- **Channel disablement:** Pause distribution in the affected package manager; direct downloads, offline local commands, folder shares, and `.ctxpack` exports continue working uninterrupted.
- **Relay rollback:** Deploy the prior `ctx-share-server` build on `share.divagr.com` (see `deploy/sharing/README.md`). Local capture, recall, copy, and offline export remain 100% functional during any relay outage.

## 4. Ongoing Maintenance Probes

- Run `node scripts/verify-release-truth.mjs` periodically to monitor anonymous release availability, installer script HTTP status, and `https://share.divagr.com/health` TLS certificate health.
- Keep installer telemetry strictly **off by default**.
- Track real-world limitations transparently:
  - Prebuilt Linux binaries target `glibc >= 2.31` (musl users build from source).
  - macOS release signing/notarization requires Apple Developer ID credentials configured in CI before promoting public macOS installers.
  - Native Windows/Linux/macOS package-manager short names (`@divagr18/ctx`, `divagr18/tap/ctx`, `divagr18.ctx`) are scoped explicitly until registry ownership is finalized.
