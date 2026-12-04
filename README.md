# Centerpiece *(Working Title)*

> **An open-source, always-on personal AI operating system that runs privately on your own hardware, connects to your phone in 10 seconds with post-quantum end-to-end encryption, and lets you choose — with real code-enforced guarantees — what stays local and what can use the cloud.**

---

## Why Centerpiece?

Today you have to choose between cloud AI assistants that want your entire private life on someone else's servers, or fragile self-hosted stacks that take a weekend of Docker, VPNs, and YAML to maintain.

**Centerpiece** *(working title — one-command rebrandable via [`brand.toml`](brand.toml))* is a fast, single-binary Rust personal AI OS designed to run 24/7 on your own hardware:
- **Instant E2EE Remote Connect:** Boot your box, scan a QR code from your browser or phone, and connect from anywhere in 10 seconds via a zero-knowledge relay — using Hybrid Post-Quantum (`X25519 + ML-KEM-768`) + `ChaCha20-Poly1305` + `SPAKE2` pairing. No server setup, port forwarding, or VPN required (LAN/Tailscale fast-path supported too).
- **Encrypted On-Device Storage:** SQLCipher AES-256 encrypted SQLite + OS keyring/TPM2 key management + encrypted local secrets vault.
- **Code-Enforced, Flexible Privacy Boundaries:** Immutable `DomainTag` decoupled from user-configurable `DomainPolicy` (`LocalOnly | AskBeforeCloud | CloudAllowed`) and orthogonal `TrustTaint` (`TrustedUser | UntrustedExternal`), enforced at compile time (`TaintedContext<T>` -> `CloudCleared<T>`) across **all** outbound sinks (cloud LLMs, push relays, cloud MCPs). Background loops stay `LocalOnly` by default for both privacy and cost.
- **Local-First, Cloud When You Ask:** Direct Ollama / `llama-server` streaming with loopback & `:cloud` guardrails, CPU ONNX speech (Silero VAD + Parakeet TDT/Nemotron keeping GPU VRAM free for the LLM), and inline **`[Keep Local]` / `[Allow Cloud Once]`** consent cards.
- **Two-Tier Extensibility:** Native Rust background sync & webhooks + Gated MCP Host (`<= 4` tools/turn for local models + **1-Tap Approval Queue** for every write action).
- **Opt-In Day-to-Day Context:** Permissioned PC & Phone companions (all sensors OFF by default, Pause/Forget panic controls) capturing activity, notes, voice, email, calendar, finances, health, and smart home without noise sludge.

---

## Release Roadmap

| Release | Status | Theme & Capabilities |
|---|---|---|
| **v0.1** | **Complete** (`201` workspace tests green, `0` clippy warnings) | **Private Brain + Instant E2EE Remote Connect** — `core-e2ee` (Hybrid PQ + SPAKE2 + QR) + `relayd` + `EvilRelay` adversarial test gate, encrypted SQLite FTS5 store, decoupled Privacy Engine, direct local/cloud Router with inline consent, live daemon-to-relay E2EE WSS RPC client (`<100ms` revocation), and embedded Web PWA. *100% locally testable without a phone or hosted server.* |
| **v0.2** | **Complete** (`302` workspace tests green, `0` clippy warnings) | **Subscription Cloud CLIs, Always-On Ears & Proactive Pulse** — Locked-down local authenticated subscription CLIs (`claude`, `codex`, `gemini`) behind `CloudCleared<T>`, CPU ONNX Silero VAD + Parakeet TDT/Nemotron speech (`core-audio`), 3-stage ephemeral-to-consolidated memory, deduplicated Heartbeat + redacted push + local-first recurring scheduler (`MIGRATION_V2`). |
| **v0.3** | **Complete** (`475` workspace tests green across 11 crates, `0` clippy warnings — live & dogfoodable end-to-end) | **Hub-of-Hubs Context, Gated MCP & Live Daemon Wiring** — Scoped Webhooks (`POST /api/v1/ingest/:source_slug`), Dropbox/iCloud/Obsidian-safe Local Drop-Folder Watcher, `.ics`/SimpleFIN/JMAP/IMAP pollers (`MIGRATION_V4`), Gated MCP Host (`<= 4` tools/turn + 1-Tap `/api/v1/approvals`), 2-Lane Voice Memo Ingest (`POST /api/v1/audio/memo` over loopback & E2EE relay), Privacy Presets (`OpenDefault` / `StrictLocal`) + Hard-PII Scrubber, and Subscription CLI / Scheduler / Heartbeat wired live in `centerpieced`. |
| **v0.4** | *Planned* | **Mobile Companion (iOS & Android via Capacitor)** — Native Keychain/Keystore E2EE outbox, Share Sheet, HealthKit / Health Connect, Geofencing, Action-Button Voice Notes, Android Notification Ingest. |
| **v0.5** | *Planned* | **Malleable / Generative Personal UI** — Create custom dashboards and views simply by telling Centerpiece (typed declarative view specs + strictly sandboxed widgets synced across web & mobile). |

---

## Run It From Source
Needs Rust, Node.js 22+ and, for answers, a local model server (Ollama on `127.0.0.1:11434` by default).

```sh
(cd apps/web && npm ci && npm run build)      # first: the daemon embeds the result
cargo run --release -p daemon -- serve --local-relay
```

The daemon opens the web app at `http://localhost:8420`, already signed in through a one-time
`#launch=` link (`--no-open` to skip). Later, `<daemon> open` does the same, `open --print-url` prints
the link for a browser behind an SSH port forward, and `pair --pin` / `pair --qr` start pairing a
phone without a browser. The access token for scripts stays in `bootstrap.token` in the data
directory across restarts (`serve --rotate-token` replaces it and signs out every browser). Add
`--features sqlcipher` for page-level database encryption; production builds must have it.
`serve --help` and `check-config` cover the rest.

Everything else is optional and set up in `config.toml`. Secrets stay in files of their own:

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

## Screenshots (`v0.3` Live Dogfood Walkthrough)

Captured directly against a live `centerpieced serve --local-relay` instance:

### 1. Pulse Dashboard, 1-Tap Approvals, Schedules & Connected MCP Tools
![Pulse Dashboard](docs/screenshots/02-pulse.png)

### 2. Encrypted Tasks & Memory (Domain-Tagged + FTS5 Search)
![Tasks and Memory](docs/screenshots/03-tasks-and-memory.png)

### 3. Domain Privacy Controls & Live Post-Quantum E2EE QR Pairing
![Privacy, Live E2EE QR Pairing, and Audit Log](docs/screenshots/04-privacy-pairing-audit.png)

---

## Documentation
- [Architecture Blueprint](docs/ARCHITECTURE.md)
- [Architecture Decision Records (ADRs)](docs/DECISIONS.md)
- [Research Memos Index](docs/research/README.md) — [Extensibility](docs/research/extensibility.md) · [Local Inference & Post-Training](docs/research/local-inference-and-post-training.md) · [UI/UX & Performance](docs/research/ui-ux-and-performance.md) · [Device & Ecosystem Hubs](docs/research/device-and-ecosystem-hubs.md)
- [Software Factory Contract](AGENTS.md)
- [Active Issue Queue](factory/queue.md)
- [Review Log & Scoreboard](factory/reviews.md)
