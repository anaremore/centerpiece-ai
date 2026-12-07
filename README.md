# Centerpiece *(Working Title)*

> **An open-source, always-on personal AI operating system that runs privately on your own hardware, connects to your phone in 10 seconds with post-quantum end-to-end encryption, and lets you choose — with real code-enforced guarantees — what stays local and what can use the cloud.**

---

## Why Centerpiece?

Today you have to choose between cloud AI assistants that want your entire private life on someone else's servers, or fragile self-hosted stacks that take a weekend of Docker, VPNs, and YAML to maintain.

**Centerpiece** *(working title — one-command rebrandable via [`brand.toml`](brand.toml))* is a fast, single-binary Rust personal AI OS designed to run 24/7 on your own hardware:

- **Instant PQ E2EE Remote Connect:** Boot your PC, scan a QR code right inside the Android/web companion app, and connect from anywhere via a zero-knowledge relay (`relayd`) — using Hybrid Post-Quantum (`X25519 + ML-KEM-768`) + `ChaCha20-Poly1305` + `SPAKE2` pairing. Configure your relay URL live in **Settings → Devices** — no manual `config.toml`, port forwarding, or VPN required.
- **Seamless Per-Turn Hybrid Local/Cloud Routing:** Ask a private Smart Home, Health, or Finance question and a public web question in the *same* chat thread. Every private turn stays on your local model (`pinned_local`, AEAD-bound in SQLite); public turns route to your Cloud CLI (`claude`, `codex`, `gemini`) or API with **0 bytes** of private history (`TaintedContext<T>` → `CloudCleared<T>`).
- **1-Click Built-In Local Voice (STT + TTS):** Enable on-device **Parakeet TDT 0.6B v3** (speech-to-text) and **Kokoro-82M** (text-to-speech) with one click in **Settings → Models & Voice** — running on CPU ONNX so your GPU VRAM stays free for your LLM. Includes live **Tap-to-Speak** and **Read Aloud** over both loopback and PQ E2EE mobile sessions.
- **Local-Model Reliability Harness:** Built specifically so 7B–35B local models (Qwen, Llama, Gemma, Mistral) feel crisp and dependable: action-aware card grounding, buffered 1-shot `tool_choice: "required"` promise-without-acting recovery, bounded Zone 2 sliding windows, host-generated `[Action run: ...]` breadcrumbs for multi-turn follow-ups (*"make them warmer"*), and Quick Chat 30-minute idle rotation.
- **Interactive Rich Cards & Inline Web Images:** Control **Philips Hue** rooms/lights (toggles, dimmers, color/kelvin pickers, per-light drawer), **Spotify** (Now Playing + podcasts), **Tasks & Reminders** (1-tap checkboxes + due dates), and **Inline Web Image Search** (3-tile bento collages + lightbox via Wikimedia, Openverse, or optional Brave BYOK) directly inside chat.
- **Drag-and-Drop & `Ctrl+V` Paste-to-Attach:** Drop or paste screenshots, photos, text/Markdown/CSV/JSON files, or `.wav` memos straight into the composer. Magic-byte validated in Rust, RAM-only (`Zeroizing`), and automatically forced `LocalOnly` / `Vision` so personal files never touch the cloud.
- **Encrypted Storage & Semantic Recall:** SQLite encrypted at rest (`VaultCipher` + optional `sqlcipher` page encryption), OS keyring key management, FTS5 + encrypted loopback Ollama vector embeddings (hybrid RRF recall), and 1-tap **Pause / Forget** panic controls.
- **Desktop & Mobile Companions:** Tauri v2 desktop spotlight (`Ctrl+Shift+Space` Quick Chat, hands-free Push-to-Talk, inline 1-tap tool approvals) + Capacitor 8 native Android companion (biometric lock, in-app QR scanner, slim pill composer, tap-to-speak, collapsible turn activity pill, Edit & resend, Retry Locally / Retry on Cloud).

---

## Release Status

| Release | Status | Theme & Capabilities |
|---|---|---|
| **v0.1** | **Complete** | **Private Brain + PQ E2EE Remote Connect** — `core-e2ee` (`X25519 + ML-KEM-768` + `SPAKE2` + QR), `relayd` + `EvilRelay` adversarial gate, encrypted SQLite FTS5 store, decoupled Privacy Engine (`TaintedContext<T>` → `CloudCleared<T>`), direct local/cloud Router with inline consent, and embedded Web PWA. |
| **v0.2** | **Complete** | **Subscription Cloud CLIs, Always-On Ears & Proactive Pulse** — Locked-down local authenticated subscription CLIs (`claude`, `codex`, `gemini`), CPU ONNX speech (`core-audio`), 3-stage memory consolidation, deduplicated Heartbeat, redacted push, and local-first recurring scheduler. |
| **v0.3** | **Complete** | **Hub-of-Hubs Context & Gated MCP** — Scoped webhooks, read-only local drop-folder watcher, `.ics` / SimpleFIN / JMAP / IMAP pollers, Gated MCP Host (`<= 4` tools/turn + 1-Tap `/api/v1/approvals`), 2-lane voice memos, privacy presets, and Hard-PII scrubber. |
| **v0.4** | **Complete** | **Desktop & Native Mobile Companions** — Tauri v2 desktop app (`Ctrl+Shift+Space` Quick Chat, hands-free PTT, tray) + Capacitor 8 Android companion (Keystore E2EE, Biometric LockScreen, in-app QR scanner, Share Sheet, Health Connect, Notification Ingest, live Relay URL config). |
| **v0.5–v0.6** | **Complete** (`510/510` web tests, `94.58 KiB / 120 KiB` gzip core bundle, `0` clippy warnings) | **Daily-Driver Polish & Local-Model Harness** — 1-Click Local Voice (`core-voice` Parakeet + Kokoro), Live Tap-to-Speak & E2EE Read Aloud, Seamless Per-Turn Hybrid Routing (`MIGRATION_V10`), Encrypted Loopback Semantic Recall (`MIGRATION_V11`), Interactive Hue/Spotify/Tasks Cards, Inline Web Image Search collages, Drag/Paste Attachments (`ADR-028`), Slim Composer + Collapsible Turn Activity Pill + Message Actions, and Local-Model Tool-Calling & Multi-Turn Context Harness (`ADR-029`). |
| **v0.7** | *Next* | **Production Hardening & Malleable Views** — Default-on SQLCipher release builds, signed desktop/mobile installers, and declarative read-only custom dashboard views (`SurfaceSpec`). |

---

## Run It From Source

Needs Rust, Node.js 22+, and a local model server (Ollama on `127.0.0.1:11434` by default).

```sh
# 1. Build the embedded web app (and PQ E2EE WASM for mobile/remote pairing)
(cd apps/web && npm ci && npm run build)

# 2. Run the daemon + control plane
cargo run --release -p daemon -- serve --local-relay
```

On Windows, you can build & launch the Tauri desktop app + daemon together:

```powershell
pwsh -File scripts/build-desktop.ps1 -Launch
```

The daemon opens the web app at `http://localhost:8420`, already signed in through a one-time `#launch=` link (`--no-open` to skip). Later, `<daemon> open` does the same, `open --print-url` prints the link for a browser behind an SSH port forward, and `pair --pin` / `pair --qr` start pairing a phone without a browser. Add `--features sqlcipher` for page-level database encryption; production builds must have it. `serve --help` and `check-config` cover the rest.

Most connectors, local voice (Parakeet + Kokoro), privacy presets, and your remote Relay URL can be configured directly in **Settings** without editing `config.toml`. Optional advanced settings (webhooks, read-only drop folders, custom MCP servers) live in `config.toml` with secrets in separate files:

```toml
[daemon]
cloud_cli_provider = "auto"        # or claude, codex, gemini: uses your signed-in CLI, no API key

[[daemon.webhooks]]                # POST /api/v1/ingest/share with the token in this file
slug = "share"
preset = "generic_note"            # or health_export, home_assistant_event
token_file = "/path/to/share.token"

[[daemon.drop_folders]]            # read-only
slug = "vault"
path = "/path/to/notes"

[[daemon.mcp_servers]]
id = "home"
domain = "smart_home"
program = "/path/to/server"
keeps_data_local = true            # leave out if it talks to a cloud service
tool_effects = { read_state = "read_only" }   # all others need your approval
```

For UI work, run `npm run dev` in `apps/web` next to the daemon.

---

## Screenshots (`v0.6`)

Captured directly from the compiled `apps/web` control plane & mobile companion:

### 1. Local-First Smart Home Control, Multi-Turn Context & Collapsible Turn Activity Pill
![Smart Home Card and Turn Activity Pill](docs/screenshots/01-chat-smart-home-activity.png)

### 2. Seamless Per-Turn Hybrid Routing & Inline Web Image Collages
![Per-Turn Hybrid Routing and Inline Web Images](docs/screenshots/02-chat-hybrid-web-images.png)

### 3. Pulse Dashboard, Cloud/Local Pool Health & 1-Tap MCP Approvals
![Pulse Dashboard and Approvals](docs/screenshots/03-pulse-and-approvals.png)

### 4. 1-Click Built-In Local Voice (Parakeet STT + Kokoro TTS) & Model Settings
![Settings Models and Local Voice](docs/screenshots/04-settings-models-voice.png)

### 5. Mobile Companion (Slim Pill Composer, Tap-to-Speak & Interactive Cards)
<p align="center">
  <img src="docs/screenshots/05-mobile-chat-cards.png" alt="Mobile Companion Chat and Smart Home Card" width="340" />
</p>

---

## Documentation
- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADRs)](docs/DECISIONS.md)
- [Archived Research Memos](docs/archive/README.md) (shipped; read-only history)
- [Software Factory Contract](AGENTS.md)
- [Active Issue Queue](factory/queue.md)
- [Review Log & Scoreboard](factory/reviews.md)
