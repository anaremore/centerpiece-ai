# Centerpiece *(Working Title)*

> **An open-source, always-on personal AI operating system that runs privately on your own hardware, connects to your phone in 10 seconds with post-quantum end-to-end encryption, and lets you choose — with real code-enforced guarantees — what stays local and what can use the cloud.**

---

## Why Centerpiece?

Today you have to choose between cloud AI assistants that want your entire private life on someone else's servers, or fragile self-hosted stacks that take a weekend of Docker, VPNs, and YAML to maintain.

**Centerpiece** *(working title — one-command rebrandable via [`brand.toml`](brand.toml))* is a fast, single-binary Rust personal AI OS designed to run 24/7 on your own hardware:

- **3-Stage Monotonic Local AI Intent & Privacy Router (`ADR-060`):** Every turn passes an unbypassable `< 1 ms` Rust deterministic floor (PII, secrets, relation words, attachments, back-references), a `< 2 ms` RAM-only vault entity matcher, and a strict-loopback Ollama intent router (`JSON <= 48 tok`, failing closed to `Notes` if offline) before reaching the Rust type-system gate (`TaintedContext<T>` → `CloudCleared<T>`). Private turns stay `pinned_local` forever; strictly `{Public}` turns route cleanly to Cloud CLIs (`claude`, `codex`, `gemini`) or API with **0 bytes** of private history.
- **Encrypted Local Semantic Hybrid Recall (`ADR-061`):** SQLCipher FTS5 lexical search fused via Reciprocal Rank Fusion (RRF) with `VaultCipher` row-bound AAD encrypted vectors across **Memories, Emails, Calendar, and Tasks** — using CPU-pinned loopback embeddings (`num_gpu: 0`) so GPU VRAM stays reserved for your chat and vision models. Includes memory lifecycle (`Active | Outdated | Archived`) and an idle-time local contradiction judge with quiet side-by-side conflict resolution.
- **Strictly-`{Public}` Web Search & Inline Web Images (`ADR-058` / `ADR-059`):** Public questions can search the live web via opt-in Cloud CLI search (`claude`, `codex`) or a daemon-side `web__search` provider (Brave BYOK or SSRF-safe self-hosted SearXNG), rendering numbered inline citations and 3-tile bento image collages proxied through the daemon's RAM cache.
- **`< 30 ms` Reflex Fast-Path, Local Voice & ESP32-S3 Satellites:** Common Philips Hue and Spotify commands execute deterministically in `< 30 ms` with zero LLM latency. Built-in 1-click CPU ONNX voice (**Parakeet TDT 0.6B v3** STT + sentence-pipelined **Kokoro-82M** TTS) powers live Tap-to-Speak, E2EE Read Aloud, desktop Push-to-Talk, and LAN-only Noise-encrypted **ESP32-S3 / ESPHome** room voice satellites.
- **Zero-Cruft Local Vision & Sandboxed Attachments:** Drop or paste photos, screenshots, Markdown/CSV/JSON, `.wav` memos, or PDFs directly into the composer. Images auto-route to an installed local vision model via Ollama `/api/show` capability checks; PDFs extract inside an OS memory-limited sandbox (Windows Job Objects / POSIX `RLIMIT_AS`); personal files never leave your machine.
- **Instant PQ E2EE Remote Connect + LAN-Direct Transport:** Pair the native Capacitor 8 Android companion or remote PWA in 10 seconds via QR/PIN using Hybrid Post-Quantum (`X25519 + ML-KEM-768`) + `ChaCha20-Poly1305` + `SPAKE2`. Connects directly over LAN when home and seamlessly falls back to the zero-knowledge `relayd` relay away from home — zero port forwarding or VPN required.
- **Flagship Warm Obsidian / Archival Paper UI & Local Personal Hub:** Crafted with Mineral Ink domain accents, interactive Hue/Spotify/Tasks/Web cards, actionable calm Pulse insights (`[Mark done]` / `[Snooze]`), 1-tap MCP write approvals, local-first Finance OFX/CSV import, Android Health Connect sync, and a zero-PII **Settings → Usage** telemetry & savings dashboard.
- **Desktop & Mobile Companions:** Bundled Tauri v2 desktop app (`Ctrl+Shift+Space` Quick Chat, keyboard Push-to-Talk, lifecycle-bound daemon supervision via Windows Job Objects) + native Android companion (Keystore E2EE, biometric lock, in-app QR scanner, master-detail 4-tab nav, swipe gestures, edge-back).

---

## End-to-End Turn & Recall Logic (`#99` + `#100`)

```mermaid
flowchart TD
    Entry["User Turn (Desktop / Mobile E2EE / Voice / ESP32)"] --> ReflexCheck{"Deterministic Reflex Match?"}

    ReflexCheck -->|"Yes (< 30 ms)"| Reflex["Reflex Fast-Path (Hue / Spotify -> McpHost::invoke -> pinned_local)"]
    ReflexCheck -->|"No"| S1["Stage 1: Deterministic Security Floor (Unbypassable Rust < 1 ms: PII, Secrets, Relation Words, Attachments, Back-Refs)"]

    S1 --> S2["Stage 2: High-Precision Vault Entities (RAM-only Exact Match < 2 ms: Contacts, Projects, Distinctive Merchants)"]
    S2 --> S3["Stage 3: Local AI Intent Router (Loopback Ollama ~150-300 ms, JSON <= 48 tok, Offline -> Fail Closed to Notes; FinalTaint = S1 U S2 U S3)"]
    S3 --> S4["Stage 4: Encrypted Local Hybrid Recall (SQLCipher FTS5 + VaultCipher Row-Bound AAD Vectors + RRF across Memories, Emails, Calendar, Tasks)"]
    S4 --> Gate["Rust Type-System Gate: TaintedContext&lt;T&gt; -> CloudCleared&lt;T&gt;"]

    Gate -->|"Any Taint / StrictLocal"| LocalExec["Local Execution (Ollama /api/chat + LifeMap + Scoped Local MCP + ActionGuard -> pinned_local forever)"]
    Gate -->|"Strictly {Public} Only"| CloudExec["Cloud Execution (Clean-Room History + Cloud CLI/API + Optional Public WebSearch)"]
```

---

## Release Status

| Release | Status | Theme & Capabilities |
|---|---|---|
| **v0.1** | **Complete** | **Private Brain + PQ E2EE Remote Connect** — `core-e2ee` (`X25519 + ML-KEM-768` + `SPAKE2` + QR), `relayd` + `EvilRelay` adversarial gate, encrypted SQLite FTS5 store, decoupled Privacy Engine (`TaintedContext<T>` → `CloudCleared<T>`), direct local/cloud Router with inline consent, and embedded Web PWA. |
| **v0.2** | **Complete** | **Subscription Cloud CLIs, Always-On Ears & Proactive Pulse** — Locked-down local authenticated subscription CLIs (`claude`, `codex`, `gemini`), CPU ONNX speech (`core-audio`), 3-stage memory consolidation, deduplicated Heartbeat, redacted push, and local-first recurring scheduler. |
| **v0.3** | **Complete** | **Hub-of-Hubs Context & Gated MCP** — Scoped webhooks, read-only local drop-folder watcher, `.ics` / SimpleFIN / JMAP / IMAP pollers, Gated MCP Host (`<= 4` tools/turn + 1-Tap `/api/v1/approvals`), 2-lane voice memos, privacy presets, and Hard-PII scrubber. |
| **v0.4** | **Complete** | **Desktop & Native Mobile Companions** — Tauri v2 desktop app (`Ctrl+Shift+Space` Quick Chat, hands-free PTT, tray) + Capacitor 8 Android companion (Keystore E2EE, Biometric LockScreen, in-app QR scanner, Share Sheet, Health Connect, Notification Ingest, live Relay URL config). |
| **v0.5–v0.6** | **Complete** | **Daily-Driver Polish & Local-Model Harness** — 1-Click Local Voice (`core-voice` Parakeet + Kokoro), Live Tap-to-Speak & E2EE Read Aloud, Seamless Per-Turn Hybrid Routing (`MIGRATION_V10`), Encrypted Loopback Semantic Recall (`MIGRATION_V11`), Interactive Hue/Spotify/Tasks Cards, Inline Web Image Search collages, Drag/Paste Attachments (`ADR-028`), Slim Composer + Collapsible Turn Activity Pill + Message Actions, and Local-Model Tool-Calling & Multi-Turn Context Harness (`ADR-029`). |
| **v0.7** | **Complete** | **Delight, Speed & Daily Ergonomics** — Character & Cadence Zone 1 + CPU-pinned embeddings (`#53`), `< 30 ms` Reflex Fast-Path & Sentence-Pipelined Kokoro TTS (`#56`), Sleep-Time Thread Distillation & LifeMap (`#55`), Usage & Privacy-Savings Telemetry (`#63a`/`#63b`), Mobile Master-Detail 4-Tab Nav & Edge-Back (`#64`), Memory/Task Edit/Delete & Recall Provenance (`#65`), Mid-Stream Disconnect Resilience (`#67`), Full-Text Encrypted Chat Search & Pagination (`#68`), Actionable Pulse Insights & Metadata-Only OS Notifications (`#69`), Keyboard PTT & Archive Undo (`#70`), and Card-Aware Copy/Share/TSV/Markdown Export (`#71`). |
| **v0.8** | **Complete** (measured at `7d9602d`: `1,924` Rust tests pass / `0` fail, `935/935` web tests pass, `99.01 KiB / 120 KiB` gzip core bundle, `0` clippy warnings) | **Intelligent Privacy Routing, Hybrid Vault Recall & Flagship Craft** — 3-Stage Monotonic Local AI Intent & Privacy Router (`#99`, `ADR-060`), Encrypted Local Semantic Hybrid Recall for Memories, Emails, Calendar & Tasks (`#41` + `#100`, `ADR-061`), Strictly-`{Public}` Web Search (Claude/Codex CLI + Brave BYOK & SSRF-safe SearXNG, `#96`/`#97`/`#97b`), Zero-Cruft Local Vision (`#95`), OS-Memory-Limited PDF Sandbox (`#77`/`#77b`), Memory Lifecycle + Contradiction Judge (`#78`/`#79`/`#80`), Calm Proactive Rules (`#81`), Flagship Warm Obsidian / Archival Paper + Mineral Ink UI + Mobile Ergonomics (`#82`/`#93`/`#94`), Native LAN-Direct + `relayd` Fallback (`#86`), Bundled Desktop Packaging & Windows Job Objects (`#87`/`#87b`), Android Health Connect + Local-First Finance OFX/CSV (`#75`/`#76`/`#89`), ESP32-S3 Noise Voice Satellites (`#90`/`#92`/HW PR 3), and 4-Monolith Structural Refactor (`#98a`–`#98d`). |
| **v0.9** | *Next* | **Autonomous Local Scheduling & Hardware Burn-In** — General-Purpose Local Wall-Clock Scheduler (`Notify` / `RunPrompt` / `InvokeTool`), Real-Hardware Burn-In, and First-Class Email/Calendar Tables & Approval-Gated Write Actions. |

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

Most connectors, local voice (Parakeet + Kokoro), web search providers (Brave BYOK or SearXNG), privacy presets, ESP32-S3 voice satellites, and your remote Relay URL can be configured directly in **Settings** without editing `config.toml`. Optional advanced settings (webhooks, read-only drop folders, custom MCP servers) live in `config.toml` with secrets in separate files:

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

## Screenshots (`v0.8`)

Captured at `2x` HiDPI directly from the compiled `apps/web` Warm Obsidian + Mineral Ink control plane & mobile companion using 100% synthetic zero-PII fixtures:

### 1. Local-First Smart Home Control & Expandable Turn Activity Pill
![Smart Home Card and Turn Activity Pill](docs/screenshots/01-chat-smart-home-activity.png)

### 2. Per-Turn Hybrid Routing, Inline Web Search Citations & Web Images Collage
![Per-Turn Hybrid Routing with Web Search and Web Images](docs/screenshots/02-chat-hybrid-web-search.png)

### 3. Pulse Dashboard: 1-Tap MCP Approvals & Calm Actionable Health/Finance Insights
![Pulse Dashboard with Pending Approvals and Actionable Insights](docs/screenshots/03-pulse-and-approvals.png)

### 4. Tasks & Memory: Lifecycle Pills (`Active | Outdated | Archived`) & Side-by-Side Conflict Resolution
![Tasks and Memory Lifecycle and Possible Conflicts](docs/screenshots/04-tasks-memory-conflicts.png)

### 5. Settings → Usage: Zero-PII Telemetry & Pure-SVG Stacked Token Chart
![Settings Usage Stacked Token Chart and Lane Breakdown](docs/screenshots/05-settings-usage.png)

### 6. Mobile Companion: Slim Pill Composer, Tap-to-Speak & Interactive Cards
<p align="center">
  <img src="docs/screenshots/06-mobile-chat-cards.png" alt="Mobile Companion Chat and Smart Home Card" width="340" />
</p>

---

## Documentation
- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADRs)](docs/DECISIONS.md)
- [Archived Research Memos](docs/archive/README.md) (shipped; read-only history)
- [Software Factory Contract](AGENTS.md)
- [Active Issue Queue](factory/queue.md)
- [Review Log & Scoreboard](factory/reviews.md)
