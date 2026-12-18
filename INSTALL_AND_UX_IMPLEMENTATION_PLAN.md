# ctx installation and everyday use — implementation plan

**18 December 2026 · Companion to [the core plan](IMPLEMENTATION_PLAN.md) and [the sharing plan](SHARING_IMPLEMENTATION_PLAN.md)**

## 1. Product contract

A new user should get from a public download to saving and recalling something locally in under two minutes on a supported machine. They should need one install command, one executable name and no account. A person receiving a context should be able to start with `ctx receive` without creating a sample context first. No mandatory setup questionnaire, cloud service, model download, administrator session or four-binary verification exercise.

The interactive Composer ships in the CLI source and has its own [usage guide](docs/guide.md#the-interactive-composer). This plan covers the surrounding product work. The milestones below are proposals unless explicitly marked implemented. No package registration, public hostname, installer publication or infrastructure deployment is implied.

### Three entry points, one store

| User intent | Entry point | Contract |
|---|---|---|
| Explore | `ctx` on a terminal | Open the Composer immediately. Keep local use independent of account and relay availability. |
| Save | `ctx "Checkout bug" trace.log` | Return one durable local address. Make it active for this project. |
| Recall | `ctx cedar.glass.orbit` | Display the referenced context without activating a different project or contacting the network. |
| Continue | `git diff \| ctx add` | Append to the active project. An explicit valid target wins. Preserve all input. |
| Paste | `ctx copy` | Copy a filtered representation. Say what was omitted. |
| Reference | `ctx link` | Copy a local URI. Do not imply remote access. |
| Transfer | `ctx share` and `ctx receive` | State the chosen mode. Use four words online and retain three-word trusted-folder compatibility. |
| Connect tools | `ctx connect` | Proposed guided integration manager with a local preview and rollback. |
| Troubleshoot | `ctx doctor` | Proposed installation diagnostics. Keep `ctx health` for vault integrity. |
| Automate | Explicit commands with `--json` | Keep stdout machine-readable, avoid prompts and preserve established contracts. |

### Outcomes and sequencing

| Gate | Phases | User-visible result | Required proof |
|---|---|---|---|
| I0 | 0–1 | Safe local defaults and a verified release source | Anonymous availability, key migration and secrecy tests |
| I1 | 2–4 | One reliable installation per supported OS | Clean-machine capture, recall, repair, update and uninstall |
| I2 | 5–6 | Easy discovery, first success and additional package channels | Package parity and time-to-first-save observations |
| I3 | 7–9 | Actionable diagnostics, easy integration and predictable sharing | Failure fixtures, rollback, no unexpected network access |
| I4 | 10–11 | Release and maintenance | Compatibility matrix, canary and recovery evidence |

Suggested ownership is one packaging engineer and one Rust/client engineer, plus platform testers and a security reviewer for vault migration. Estimate I0 at 1–2 weeks, I1 at a further 2–4, I2 at 1–3, I3 at 2–4 and I4 at 1–2. Re-estimate after the baseline. Signing, registry approval and domain ownership are external dependencies. Work on diagnostics and documentation can run alongside packaging. Do not hold a working direct installer for registry approval.

## 2. Implementation phases

### Phase 0 — Reproduce the entire journey

**Owner** Release engineering · **Depends on** existing checkout

#### 0.1 Establish the release truth

Check all documented URLs as an anonymous user from clean networks. The observed latest-release endpoint and both raw GitHub installer paths returned HTTP 404 without authentication. Distinguish private repository, incorrect slug, missing tag, unpublished release and missing asset. Confirm the intended distribution model with the owner. A private source repository can publish verified artifacts through a separate public release channel. Never change repository visibility implicitly.

Inventory the release workflow, installer names, OS targets, archive layouts, expected hashes, attestations, permissions and uninstall ownership. Current release jobs cover x64 Windows and Linux. Existing scripts mention ARM64 and direct macOS users to source. Source and release Windows destinations differ. The guide's four-executable check does not match every package. Compare the version printed by the actual PATH winner with the installed artifact hash and build revision.

#### 0.2 Create clean-machine scenarios

Test new users, returning users, portable installs, existing developer builds, paths with spaces and non-ASCII names, non-administrators, offline machines, machines without GitHub CLI, systems behind a proxy and headless CI. Establish separate temporary home, vault and clipboard destinations. Never touch a developer's actual profile in tests. Record elapsed time, required decisions, shell restarts and failure messages.

#### 0.3 Freeze the acceptance journey

Run install → same-shell version check → capture note plus file → recall → append piped input → filtered copy → reopen from another shell → upgrade → uninstall → reinstall → verify original data. Also test a receiver-first user and an automation-only user. Use synthetic material. Keep test transcripts free of secrets.

**Exit** Publish a baseline matrix with failures reproduced, ownership assigned and clean fixtures available.

### Phase 1 — Protect secrets and fix vault discovery

**Owner** Core/security · **Depends on** 0.1

#### 1.1 Remove accidental disclosure

Implemented in this change: hide the passphrase environment value in CLI help and test it with a synthetic secret. Verify short help, expanded help, subcommands, debug logs, panic paths, generated completions and support bundles. Avoid passphrases, credentials and invitation secrets in command arguments where prompts or stdin are available. Keep labels for environment variables without displaying their contents. Document the risk to anyone who previously shared diagnostic output.

#### 1.2 Replace hardcoded non-Windows protection

The CLI, MCP bridge and native host currently contain a shared non-Windows fallback passphrase. Retire it for new vaults. Centralize unlock and path selection in one library used by every entry point. Keep Windows DPAPI. Use Keychain on macOS and a supported secret service on Linux when available. Generate per-vault random material with OS protection. For environments without a keyring, offer a hidden, confirmed passphrase flow or a documented secret-provider mechanism. Fail with an actionable diagnostic if a noninteractive process lacks a secure source. Never silently create a new vault on unlock failure.

#### 1.3 Stabilize data locations

Honor explicit `--vault`, then `CTX_VAULT_DIR`, then the platform's durable per-user data location. Keep the existing Windows vault location, use Application Support on macOS and the XDG data directory on Linux. Keep the current project as an active-context scope separate from vault identity. Resolve default folder-sharing storage consistently across executables. Exclude vaults, backup material, staging and share secrets from automatic directory capture.

#### 1.4 Migrate existing users safely

Detect a legacy working-directory vault without recursively scanning a home directory. Show the exact path, ownership and action before migrating. Verify a recoverable backup and free space, test migration on a copy, rotate affected credentials and data keys as appropriate, validate payload hashes, then switch atomically. Never merge multiple vaults silently. Preserve an explicit recovery route, explain that old backups may remain sensitive and test locked keychains, interrupted migration and concurrent clients.

**Exit · I0** No new installation uses a shared default secret. All clients resolve the same test vault across working directories. Recovery and noninteractive failure tests pass. Public distribution paths have an owner and a verified staging release.

### Phase 2 — Build one release contract

**Owner** Release engineering · **Depends on** phase 0. Production gate requires I0.

#### 2.1 Produce a machine-readable release manifest

Generate version, source revision, supported OS and CPU, minimum OS and libc requirements, archive URL, length, SHA-256, signing/provenance reference, expected paths and required tools from the release workflow. Pin each install to a resolved version before downloading related artifacts. Never mix a moving latest archive with another revision's hash. Use a versioned mirror only when explicitly configured.

#### 2.2 Define customer and operator bundles

Ship the CLI plus platform-supported helpers in the base archive. Give the CLI one stable entry point. Keep the daemon optional where unsupported. Discover bundled MCP and browser hosts via installation metadata. Package `ctx-share-server` as an operator tool with a separate download, service instructions and version compatibility information. A user receiving a snapshot should never have to deploy a relay. Align local build packaging with release contents or mark development extras explicitly.

#### 2.3 Expand architectures deliberately

Add native Windows ARM64, Linux ARM64, Apple Silicon and Intel macOS build and smoke jobs. Confirm supported macOS key protection and sign/notarize release artifacts before promoting the Mac installer. Check native architecture when running under emulation. Explain any fallback to a compatible x64 binary. Test native execution on real machines or suitable hosted runners. Detect unsupported Linux libc variants and provide a verified fallback or a clear unsupported message.

#### 2.4 Sign and stage

Preserve SHA-256 verification and explicit provenance requirements. Publish signed, version-pinned manifests, per-target SBOMs and checksums from the exact staged artifacts. Verify expected binaries and file modes after extraction, reject unexpected archive paths, and run version checks before activation. Keep a previous known-good installation until the new version passes. Do not change PATH on verification failure.

**Exit** Every advertised target has an installable artifact, a verified hash and a passing clean-run report. Missing files and mixed-version releases fail before activation.

### Phase 3 — Simplify Windows installation and removal

**Owner** Windows client · **Depends on** phase 2 manifest

#### 3.1 Provide one short command

Publish a stable HTTPS PowerShell bootstrap on a verified project-owned host. Use a published, immutable release as a fallback. The proposed format is `irm https://<owned-host>/install.ps1 | iex`. Offer a download, inspect and run equivalent alongside it. Avoid requiring the user to relax machine-wide execution policy. Run as the current user. Keep the bootstrap isolated from the caller's global preferences.

#### 3.2 Choose one installation root

Consolidate release and source scripts on one per-user, versioned application directory with a stable entry point. Inventory the existing Programs, .cargo/bin and local ctx/bin paths. Detect stale earlier PATH winners, foreign binaries and running helpers. Ask before replacing unrelated files. Never delete a Cargo-managed executable just because its name matches. Respect custom destinations and `CTX_NO_MODIFY_PATH`.

#### 3.3 Make PATH behavior honest

Offer a same-shell installation that updates the process and user environment when allowed. If run from a child shell, explain that the parent cannot inherit changes and print a working absolute invocation. Preserve expandable variables, path order and unrelated entries. Compare normalized paths case-insensitively and check actual command resolution. Handle existing registry entries with a stale process PATH. Never report success for an unrelated binary.

#### 3.4 Update, repair and uninstall

Record owned files, version, installation channel and PATH additions. Stage upgrades side-by-side. Handle locked files by asking for a restart or deferring activation. Provide a repair flow, a rollback path and an uninstaller for both current and historical layouts. Remove owned helpers and PATH changes only. Preserve vaults, recovery data and unrelated configuration by default. Explicit data deletion is a separate confirmed action.

**Exit** New install, reinstall, source/release collision, active process, interrupted update, custom directory and uninstall/reinstall all preserve test vaults and unrelated binaries.

### Phase 4 — Simplify Linux and macOS installation

**Owner** Unix clients · **Depends on** phases 1–2

#### 4.1 Publish one POSIX entry point

Target `curl -fsSL https://<owned-host>/install.sh | sh` once the service is public. Detect OS, architecture and ABI early. Support an explicit version and destination. Verify archive, provenance and capabilities before activation. Install per user without sudo. Never pipe interactive questions through the same stdin being used to read the installer.

#### 4.2 Resolve the shell path

Prefer an existing user-owned executable directory already on PATH. Otherwise use a documented per-user location. Print an immediately usable invocation and the exact persistent fix for Bash, Zsh or Fish. Make profile edits opt-in, reversible and idempotent. Check shell command caching. Never edit arbitrary startup files when the shell is unknown.

#### 4.3 Verify first capture on each desktop

Exercise Keychain prompts, Linux secret-service availability, Wayland, X11, SSH and clipboard-unavailable fallback. Detect the platform clipboard provider before a copy attempt. Do not print sensitive content as a fallback without consent. Keep source-build instructions for contributors separate from the main path.

**Exit · I1** Each supported OS can capture, recall, upgrade and uninstall without compilation. Fresh-shell and no-shell-profile cases pass.


### Phase 5 — Offer package managers without forking the product

**Owner** Distribution · **Depends on** I1

#### 5.1 npm wrapper and platform packages

Check scope ownership and available package names before advertising `npm install -g @ctx/cli`. Ship a small launcher with version-matched optional packages for each supported native target. Avoid an install-time compiler and avoid remote postinstall scripts. Resolve the native executable relative to the package. Forward arguments, signals, stdin, stdout, stderr and exit codes exactly. Keep terminal detection intact. Test npm, pnpm, Bun, ignored scripts, omitted optional packages and mismatched architectures. Document that the direct binary path remains available without Node.

#### 5.2 Homebrew and WinGet

Reserve a tap or appropriate formula name and a verified Windows package ID. Use the same immutable artifacts and checksums. Submit only after local install, upgrade, rollback and uninstall trials. Do not promise `brew install ctx` or `winget install ctx` until ownership, disambiguation and registry availability are verified. Detect installation channel so repair and update instructions point to its owner.

#### 5.3 Channel parity and update strategy

Run the same note, binary, stdin, context recall, share preview, MCP discovery and JSON fixtures through each supported channel. Define `ctx update` behavior for direct installations. For manager-owned files, print the exact upgrade command instead of overwriting them. Check the network only on explicit request unless the user opts into update checks. Publish architecture-specific pinned download links for CI and enterprise deployment.

**Exit** Every listed channel installs the same product version, resolves its own helpers and retains the same data after removal and reinstall.

### Phase 6 — Turn installation into a successful first action

**Owner** CLI and documentation · **Depends on** I1

#### 6.1 Reduce the completion screen

Show progress only for operations actually performed. End the normal install with the verified version and one next action. Add instructions only when the current shell needs intervention.

```text
  ✓ Downloaded ctx for Windows x64
  ✓ Verified release checksum
  ✓ Installed ctx

  Run ctx to get started.
```

Do not start an interactive process from a piped installer. Ensure redirects and unattended installation receive plain output. Report attestation separately from checksum verification.

#### 6.2 Replace setup chores with outcomes

Lead the README with one working example using literal text, then a mixed file example with a real fixture. Show the generated three words in the next command. Let people copy an example that does not assume a file already exists. Keep troubleshooting, development builds and optional integrations below the primary action. Distinguish an alias, a share code, a reference and a filtered copy consistently across help, screenshots and guides.

#### 6.3 Keep everyday help short

Group help into everyday actions, sharing, maintenance and scripting. Put detailed node, edge, schema, import, backup and restore flags in command-specific help. Preserve established commands and JSON field names. Include one-line examples and shell completions for PowerShell, Bash, Zsh and Fish. Completions must not unlock the vault, contact a relay or expose private context titles by default.

#### 6.4 Audit ambiguous input and errors

Test word-like filenames, paths with spaces, missing files, aliases that look like URLs, flags as literal content, empty pipes and mixed positional plus stdin input. Keep explicit text/file overrides. Preserve the active-project destination and never silently reroute a misspelled target. Lead errors with the failed action and an immediately usable recovery command. Keep technical codes available for scripts.

**Exit · I2** Fresh users demonstrate capture and recall in under two minutes without a host integration. Record actual median and slowest times, mistakes, restarts and whether participants understand local versus remote access.

### Phase 7 — Build diagnostics and repair

**Owner** Platform and CLI · **Depends on** phases 1–4

#### 7.1 Add `ctx doctor`

Separate installation diagnostics from `ctx health`, which verifies vault integrity. Detect the PATH winner, duplicate installations, architecture, version mismatches, file permissions, key-provider availability, clipboard provider, helper paths, browser registrations, configured MCP hosts and sharing mode. Avoid creating a vault on a diagnostic read. Local checks require no network. Gate connection probes behind an explicit option. Provide structured checks with status, severity and next action.

#### 7.2 Prioritize findings

| Result | Example | Response |
|---|---|---|
| Blocking | Wrong executable or inaccessible vault | Show exact path or provider and safe remediation |
| Degraded | Clipboard provider missing | Offer platform-specific installation directions |
| Optional | Browser integration absent or no online relay configured | Show an optional feature, return success for core use |
| Healthy | Matching CLI and usable vault | End with a brief confirmation |

#### 7.3 Offer safe repairs

Add `ctx doctor --fix` with preview, selective consent and backups for configuration changes. Restrict automatic repairs to owned metadata, known path conflicts and recoverable registrations. Never rotate keys, reset a vault, alter security policy or delete unknown binaries automatically. Provide a redacted report export with local preview. Remove user names, paths, URLs with tokens, payloads, invitation codes and secrets.

**Exit** Synthetic broken installations generate the intended diagnosis without side effects. Repair tests prove rollback and preserve unrelated settings.

### Phase 8 — Make integrations discoverable

**Owner** Integration clients · **Depends on** helper discovery and diagnostics

#### 8.1 Implement `ctx connect`

Show detected, connected, unavailable and manual integrations. Start with Claude Desktop, Cursor, Codex, VS Code, Claude Code, Chrome and a generic MCP client. Detect actual capabilities and supported configuration versions before offering writes. Make platform-specific availability explicit. Keep a copyable manual fallback for unrecognized versions.

#### 8.2 Add adapters incrementally

Maintain an adapter per supported client. Declare discovery paths, configuration format, supported scopes, allowed operations, validation, reload requirements and removal steps. Use a stable absolute helper path. Handle spaces, Windows escaping and per-user versus project scope. Prefer supported registration APIs when available. Require the user to choose a scope and approve the exact changes. Never grant every context to a client just because registration succeeded.

#### 8.3 Preserve and undo configuration

Parse JSON, JSONC, TOML or host-specific config with format-aware tools that preserve comments and unrelated entries. Detect edits since preview, stage changes atomically, keep a backup and offer `ctx disconnect`. Repeated connection should be idempotent. A malformed configuration must remain untouched. Validate with a real handshake and a synthetic scoped read before reporting connected. Distinguish registered, awaiting restart and verified.

#### 8.4 Simplify browser onboarding

Offer the supported extension distribution page, explain requested permissions, register the native host only for approved extension IDs, and verify a local round trip. Handle missing extension, wrong browser profile and missing host separately. Require explicit browser consent. Never silently install extensions or harvest page content.

**Exit** A user connects a supported tool and revokes it without editing configuration by hand. Compare pre/post files and enforce the original capsule access policy.

### Phase 9 — Remove avoidable sharing setup

**Owner** Transfer and release · **Depends on** [sharing gates S2–S3](SHARING_IMPLEMENTATION_PLAN.md)

#### 9.1 Separate consumer setup from operator deployment

Keep trusted-folder use available offline. Once an approved hosted service exists, ship a verified public service profile and clearly explain the first internet transfer. Respect explicit private endpoints, legacy installations and managed restrictions. Never switch silently between trusted folder and public network. Move relay deployment, system service and TLS material to administrator documentation.

#### 9.2 Make every path predictable

Use ordinary four-word pairing for simultaneous transfer. Keep trusted-folder codes clearly labeled as local. Provide expiring pickup links for asynchronous use, live rooms for ongoing access and portable bundles for disconnected handoff. Display the selected scope, transfer size, original-content warning, destination type and actual delivery state. Explain the difference between uploaded, received, saved and delivery unconfirmed. Avoid printing secret codes to logs. Keep the private receive prompt available.

#### 9.3 Deliver scannable handoff and device continuity

Render actual QR modules in capable terminals and desktop clients from the existing versioned invitation payload. Test quiet zones, contrast, narrow windows, high DPI, screen readers and phone cameras. Fall back to word entry. Verify service identity on scan. Validate device handoff without making an address a credential. Expose collaboration presence only to authorized participants and distinguish connected peers from verified people.

#### 9.4 Keep CLI guidance and host tools consistent

Surface missing relay configuration before staging a long transfer. Provide an explicit connection diagnostic, clear guidance for private deployments and a direct route back to offline export. Test sender and receiver on distinct networks with a real service. Do not infer public reachability from local server tests.

**Exit · I3** A clean customer installation can share and receive with no user-supplied server on a supported public release. Offline users retain zero-network capture, copy and export. Optional integrations have understandable and reversible setup.

### Phase 10 — Broaden everyday file and clipboard support

**Owner** Platform and presentation · **Depends on** phases 1 and 6

#### 10.1 Build reusable input providers

Add opt-in clipboard image capture and platform drop handlers. Support images, plain text, URLs, multiple files and directories. Validate actual formats, expand only user-selected folders, detect links and reparse points, enforce limits, report skipped files and preview broad captures. Do not evaluate pasted shell syntax. Make duplicate selection, mixed paths, malformed images and inaccessible files explicit. Require a deliberate action for clipboard reads.

#### 10.2 Build reusable preview providers

Expose bounded plain text, syntax-highlighted code, diffs, image metadata, artifact details, revision comparisons and a safe binary fallback to all supported clients. Keep original bytes separate from rendered text. Never execute embedded markup, follow a URL automatically or print untrusted terminal control sequences. Compare historical revisions without mutating the head. Allow accessible summaries and narrow-screen single-column fallback alongside side-by-side comparisons.

#### 10.3 Make output and automation predictable

Support a plain presentation mode and standard color preferences. Route progress to stderr and preserve stdout contracts. Keep filtered copy and raw disclosure distinct. Make redaction omissions visible and require explicit consent before unfiltered export. Keep status and error vocabulary consistent across native, browser and command-line clients. Test assistive technology, redirected streams and multilingual content.

**Exit** A synthetic mixed-media context survives capture, preview, transfer and export without silent content loss. An unsupported preview cannot widen access or alter the source.

### Phase 11 — Release, measure and maintain

**Owner** Release lead · **Depends on** completed gates for advertised features

#### 11.1 Automate the release matrix

Run locked Rust checks, application tests, cross-language conformance and fresh SBOM generation from staged artifacts. Run scripts from public URLs in disposable clean profiles. Verify response status, content, binary provenance, architecture, key provider, successful capture and recall. Test checksum failure, missing binary, offline proxy, wrong architecture, locked directory, stale PATH, partial release, low disk, interrupted download and old helper versions.

#### 11.2 Canary and rollback

Roll out internally, then to a limited release and finally all supported channels. Validate rollback with a newer vault before changing the installed executable. Stop rollout on secret disclosure, inaccessible existing vaults, conflicting installations, silent networking, integrity failure or repeated upgrade failures. Preserve both user data and offline export while a channel is disabled.

#### 11.3 Keep published instructions working

Monitor anonymous download health with synthetic probes. Verify package recipes, domain renewal, certificate expiry, host configuration changes and current operating-system compatibility regularly. Recheck the guide at every release. Record outcomes with synthetic tasks or opt-in feedback only. Keep installer telemetry off by default. Publish known limitations and release-specific evidence rather than evergreen passing-test counts.

**Exit · I4** Every advertised command works in a clean supported environment. The release owner can repair or roll back installations, and users can uninstall without losing their contexts.

## 3. First ten working days

| Day | Packaging and platform | Core and UX | Evidence |
|---|---|---|---|
| 1 | Recheck public URLs, tags and ownership | Map every vault opener and default path | Recorded failure matrix |
| 2 | Inventory package assets and PATH winners | Add secret canary fixtures | Cross-client baseline |
| 3 | Define release manifest and owned files | Prototype platform key provider | Versioned contract |
| 4 | Stage Windows test archive | Test legacy unlock and recovery | Restore proof |
| 5 | Exercise installation in disposable profiles | Prove consistent paths across processes | I0 review |
| 6 | Unify installer paths and repair checks | Add local doctor checks | Broken-install fixture |
| 7 | Test locked files, PATH and rollback | Add structured results and safe hints | Recovery transcript |
| 8 | Verify Linux paths and macOS signing needs | Simplify everyday help and examples | Fresh-shell walkthrough |
| 9 | Prototype manager packages from staged artifacts | Detect first MCP client read-only | Dependency and config report |
| 10 | Run clean-install matrix | Observe first-time users | Estimate revision and prioritized backlog |

## 4. Final acceptance checklist

- [ ] Both installer commands work anonymously from outside the maintainer's network.
- [ ] A normal install needs no source checkout, compilation, account or manual helper verification.
- [ ] The expected executable wins PATH resolution. Upgrades and uninstall preserve unrelated binaries and vaults.
- [ ] The CLI, browser host, daemon and MCP bridge agree on the vault and its key provider.
- [ ] No shared fallback passphrase protects new installations. Migration has a tested recovery path.
- [ ] Help, screenshots, installation logs, diagnostics and support reports have no credentials.
- [ ] Package-manager installs, optional components, repair and removal have repeatable tests.
- [ ] Ordinary text, mixed files, unknown bytes and piped content survive the complete journey.
- [ ] Optional integrations remain optional. Connecting and disconnecting preserve unrelated configuration.
- [ ] Three-word addresses and four-word online invitations are clearly distinguished in every surface.
- [ ] A new user can save and recall in under two minutes. Record measured results and failures.
- [ ] Public releases have an owner, tested rollback, documented limitations and working support instructions.

