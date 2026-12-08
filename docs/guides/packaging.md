# Packaging & Distribution (desktop)

How to build the desktop app, from a quick local copy to signed release installers. Design notes
are in `docs/ARCHITECTURE.md` §9.1 and ADR-053. Product names (`<display_name>`, `<daemon_name>`,
`<slug>`) come from `brand.toml`.

## 1. Dev staging (fast, default)

```powershell
pwsh scripts/build-desktop.ps1            # web app + release daemon + release agent -> dist/desktop/
pwsh scripts/build-desktop.ps1 -Launch    # ...then start the tray agent (no console window)
pwsh scripts/build-desktop.ps1 -SkipWeb   # reuse apps/web/dist
pwsh scripts/build-desktop.ps1 -Sqlcipher # daemon with page-level SQLCipher, as releases are built
```

The agent looks for the daemon next to itself, so keep both programs in the same folder.
`<ENV_PREFIX>_DAEMON_BIN` overrides the lookup. On Windows MSVC, `-Sqlcipher` needs a full Perl
(Strawberry Perl; Git's Perl is missing modules). Without NASM, OpenSSL is built `no-asm`.

## 2. Installers

```powershell
cargo install tauri-cli --version "^2" --locked   # once
pwsh scripts/build-desktop.ps1 -Bundle -Sqlcipher                 # NSIS + MSI on Windows
pwsh scripts/build-desktop.ps1 -Bundle -Bundles nsis              # just one type
```

`-Bundle` runs the normal staging, then:

1. copies the daemon to `apps/desktop-agent/binaries/<daemon_name>-<target-triple>[.exe]`
   (git-ignored; the triple is `rustc -vV`'s `host`);
2. runs `cargo tauri build --config tauri.bundle.conf.json --bundles <types> -- --locked` in
   `apps/desktop-agent`. The overlay adds `bundle.externalBin: ["binaries/<daemon_name>"]`.

Installers land in `<target>/release/bundle/` (`apps/desktop-agent/target` unless
`CARGO_TARGET_DIR` is set). They install the daemon next to the agent as `<daemon_name>[.exe]`.
Default types: `nsis,msi` (Windows), `app,dmg` (macOS), `appimage,deb` (Linux; needs the WebKitGTK,
appindicator, ALSA and `libxdo` dev packages listed in `release.yml`).

Do **not** add `externalBin` to `tauri.conf.json` or a `tauri.<platform>.conf.json`: `tauri-build`
copies sidecars during every `cargo build`, and then fails on every machine with no staged daemon.

## 3. Daemon lifecycle on Windows

The agent starts the daemon (`serve --stop-on-stdin-close --no-open`) suspended, puts it in a Job
Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, then resumes it. If the agent quits, crashes or
is ended from Task Manager, Windows ends the daemon and everything it started, so port 8420 and the
database lock are released. To keep a daemon running independently of the tray, start it yourself
first (`<daemon_name> serve`): the agent then attaches to it and never manages it.

## 4. Release CI (`.github/workflows/release.yml`)

Triggered by pushing a `v<version>` tag (it must equal `version` in
`apps/desktop-agent/tauri.conf.json`) or by *Run workflow*. It never creates a GitHub Release; the
Owner publishes one from the `release-<tag>` workflow artifact, which holds:

- `<slug>_<version>_<os-arch>-setup.exe`, `.msi`, `.dmg`, `.app.tar.gz`, `.AppImage`, `.deb`;
- `SHA256SUMS.txt` (check with `sha256sum -c SHA256SUMS.txt`);
- when signing is configured: one `.sig` per updater artifact and `latest.json`.

`scripts/release-artifacts.mjs` does the renaming, checksums and manifest
(`node --test scripts/release-artifacts.test.mjs`).

## 5. Updater signing (Ed25519, optional)

`tauri-plugin-updater` verifies update artifacts against an Ed25519 (minisign) public key compiled
into the app. Setting it up is an Owner decision (the private key can push code to every install):

```bash
cargo tauri signer generate -w ~/.tauri/<slug>-updater.key   # keep the private key offline
```

Then, in the GitHub repository settings:

| Name | Kind | Value |
|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | secret | contents of the private key file |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | secret | its password (if any) |
| `TAURI_UPDATER_PUBKEY` | variable | contents of the `.pub` file |

With all of them set, release CI merges `{"bundle":{"createUpdaterArtifacts":true},
"plugins":{"updater":{"pubkey":…}}}`, Tauri writes a `.sig` next to each NSIS/MSI/AppImage/deb
installer and the macOS `.app.tar.gz`, and a tag build writes `latest.json` for
`https://github.com/<owner>/<repo>/releases/download/<tag>/`, which has the keys `windows-x86_64`, `darwin-aarch64`,
`linux-x86_64`, plus per-installer keys such as `windows-x86_64-msi`. Without them (forks, pull
requests) those steps are skipped. Wiring `tauri-plugin-updater` into the agent (pubkey +
`endpoints: [".../releases/latest/download/latest.json"]`) is a follow-up issue.

Code signing (Authenticode, Apple Developer ID + notarization) is not configured yet; unsigned
installers show SmartScreen / Gatekeeper warnings.
