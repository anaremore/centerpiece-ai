# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.3.5` Live Wiring & Dogfooding)

### Issue #9a — Live Pull-Connector Daemon Wiring & Dogfood Read/Ack Endpoints (`crates/daemon`, `crates/core-api`, thin `Pulse.tsx`)
- **Risk Tier:** **B** (1 fresh outside reviewer + Planner diff read)
- **Status:** `in-progress` (Google Neon implementing in isolated worktree)
- **Scope:**
  - Add `[[daemon.caldav]]` (`ics_url_file`), `[[daemon.simplefin]]` (`access_url_file`), `[[daemon.jmap]]` (`token_file`), and `[[daemon.imap]]` (`password_file` / `xoauth2_token_file`, explicit loopback-only `allow_insecure_loopback` for Proton Mail Bridge) with `#[serde(deny_unknown_fields)]`, strict `*_file` secrets, and global slug uniqueness across all 6 source types.
  - Share a single `Arc<IngestSink<SqliteStore>>` across webhooks, drop-folders, and pull pollers; run each enabled poller in `Background::spawn` with `tokio::select!` `<5s` shutdown cancellation and count-only logging; show counts in `check-config`.
  - Add `GET /api/v1/connectors/status` (redacting raw cursor blobs), `POST /api/v1/insights/:id/acknowledge`, `GET /api/v1/finance/transactions`, and `GET /api/v1/health/metrics` to `user_routes()`, plus thin Acknowledge button in `Pulse.tsx`.

### Issue #9b — Zero-C-Toolchain Local STT (`LocalHttpAsrEngine`) & Live Voice Memo Wiring (`crates/core-audio`, `crates/core-api`, `crates/daemon`, thin `apps/web`)
- **Risk Tier:** **B** (1 fresh outside reviewer + Planner diff read)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree)
- **Scope:**
  - Implement pure-Rust `LocalHttpAsrEngine` (`impl AsrEngine`) encoding `<= 10s` `16 kHz` `f32` segments into `Zeroizing<Vec<u8>>` 16-bit WAV in RAM (zero disk writes) and posting to a loopback-validated OpenAI-compatible `/v1/audio/transcriptions` endpoint (`.no_proxy()`, no redirects, bounded timeout, redacted errors).
  - Add opt-in `[daemon.audio]` (`stt_base_url`, `model`, `vad_rms_threshold`, `capture_ttl_hours`) in `daemon`, wire `AppState::with_audio` with `EnergyVad`, and surface status in `check-config`.
  - Surface `approval_required` SSE events in `apps/web` (`api.ts` + `Chat.tsx`) and add a minimal `audio/wav` memo upload dogfood control.

---

## Up Next

- **Issue #9c (Tier A — Outbound Push, Persistent Token & Headless `pair`):** Wire `[daemon.push]` (`PushDispatcher` with atomic `PrivacyPolicy` sync across `ModelRouter` + `PushDispatcher`), persist `<data_dir>/bootstrap.token` across restarts (`--rotate-token` opt-in), and add `centerpieced pair [--pin | --qr]`.
- **Issue #9d (Tier A — Multi-Account Subscription CLI Failover & Actionable Chat Errors):** Support multiple configured subscription CLI profiles (`[[daemon.cloud_cli_profiles]]` with per-profile `config_dir` / `CLAUDE_CONFIG_DIR` / `CODEX_HOME` / `GEMINI_CLI_HOME`), classify rate-limit vs. auth errors safely (never leaking prompt/secrets), auto-failover to the next profile on rate-limit, and surface actionable Ollama model-not-found errors in Chat & `check-config`.
- **Issue #10a (Tier A — `v0.4` Prereq #1: WASM `core-e2ee` Client & Multiplexed Relay Transport):** Minimal `wasm-bindgen` wrapper around `core-e2ee` + `RelayRpcTransport` (`Head|Body|End|Reset`) + `/pair#relay=...` fragment handling in `apps/web` over pluggable `DeviceKeyStore`.
- **Issue #10b (Tier A — `v0.4` Prereq #2: E2EE Companion Ingest, Device Metadata, Panic Forget & Approval Auth):** `POST /api/v1/companion/ingest`, device rename/platform metadata, `POST /api/v1/privacy/forget-recent` (`15m`/`1h`), and `VaultCipher`-authenticated `pending_approvals.status` on non-SQLCipher Windows builds.

---

## Deferred (On Hold by Owner Direction)

- **Issue #4c (`apps/web`, Tier B):** Flagship PWA UI & 4-Piece Performance Spine (`docs/research/ui-ux-and-performance.md`, reference mockups in `docs/mockups/`) — held until `#7` + `#6c` are wired so UX grows from real capabilities.
- **v0.4 Mobile Companion (Capacitor iOS/Android):** Native Keychain/Keystore E2EE, HealthKit/Health Connect, Share Sheet, Action-Button Opus voice notes, Android Notification Ingest.
- **v0.5 Declarative Custom Views:** Typed `SurfaceSpec` JSON layouts over read-only SQL views (strictly no coding-agent loop, git writes, or generated-app builds).

---

## Completed (`v0.1`, `v0.2` & `v0.3` — 11 Crates, 475 Tests Green)

| Issue | Milestone | Tier | Commit | Summary |
|---|---|---|---|---|
| **#1** | `v0.1` | A | `72a8d1f` | `core-e2ee` (Hybrid PQ `X25519 + ML-KEM-768` + `SPAKE2` + QR, wasm32 clean) + `relayd` + `EvilRelay` harness |
| **#2** | `v0.1` | A | `b6c0cd0` | `core-types` (`brand.toml` `build.rs`, `DomainTag` × `DomainPolicy` × `TrustTaint`) + `core-store` (SQLCipher + column AEAD + FTS5) |
| **#3** | `v0.1` | A | `a1373a1` | `core-router` (compile-time `CloudCleared<T>`, loopback/`.no_proxy()`/no-redirect, `<context_data>` defense, server-locked local threads) |
| **#4** | `v0.1` | B | `577d528` | `core-api` + `daemon` (`centerpieced`, `--local-relay`, CSP, bearer auth, server-held consent tokens) + embedded Vite/React PWA |
| **#4b** | `v0.1` | A | `26e380c` | Live daemon-to-relay E2EE WSS RPC client (`<100ms` revocation, hourly room rotation, loopback-only policy mutations, device audit actor) |
| **#5a** | `v0.2` | B | `b1dda3f` | `core-heartbeat` (deduplicated `Trigger → Guard → Insight` rules, Stage-3 consolidation, `TaintedContext`-gated redacted `ntfy` push) |
| **#5b** | `v0.2` | B | `4056803` | `core-audio` (`ZeroizeOnDrop` pre-allocated RAM PCM, `<=10s` pause-cut segmenter, deterministic tidying, multi-source `TrustTaint` + `±5s` dedup) |
| **#5c** | `v0.2` | B | `0f267a0` | Local-First Recurring Scheduler (`MIGRATION_V2` encrypted `scheduled_jobs` + `job_runs`, DST-safe triggers, sleep/wake misfire policies, CAS claim) |
| **#3b** | `v0.2` | A | `b3cf039` | Locked-down Subscription CLI Cloud Drivers (`claude`, `codex`, `gemini`) behind `CloudCleared<T>` (argv-only, zero shell, Codex catalog lockdown) |
| **#6a** | `v0.3` | B | `b3c346e` | `core-connectors` (Dropbox/iCloud/Obsidian-safe Local Drop-Folder & RFC 4180 CSV/Markdown Watcher + Scoped Webhook Ingest) |
| **#6b** | `v0.3` | A | `0cf9d87` | `core-mcp` (Gated MCP Host: `<=4` tools/turn, 1-tap `pending_approvals` + server fingerprint + `MIGRATION_V3` provenance, `LocalStdio` & `CloudCleared` Streamable HTTP) |
| **#6c** | `v0.3` | B | `88b929e` | `MIGRATION_V4` encrypted `sync_cursors` + `.ics` (`chrono-tz` TZID/RRULE/ETag), SimpleFIN Bridge (7d lookback), and JMAP Mail (`hasMoreChanges` + backfill) |
| **#8** | `v0.3` | A | `16ea0fd` | Privacy Presets (`OpenDefault` / `BalancedAsk` / `StrictLocal`, `tightened_to_strict_local`) + zero-dep linear-time Hard-PII & Secret Scrubber at every cloud sink |
| **#7** | `v0.3` | A | `d468e74` | Live `centerpieced` & `core-api` wiring: Subscription CLI boot, `POST /api/v1/ingest/:slug`, remote `strict-local`, `/schedules`, 1-tap `/approvals` + `/mcp/tools`, background loops |
| **#7c** | `v0.3` | B | `1fddb4e` | Thin `v0.3` dogfood controls in `apps/web` (1-tap Approvals + inline consent, Schedules, Connected MCP Tools, Open/Strict Local presets, updated live-relay copy; `90.47 kB` gzip) |
| **#6d** | `v0.3` | B | `9465ada` | Read-only async IMAP Mail Poller (`EXAMINE` + `BODY.PEEK`, `tokio-rustls` + loopback Proton Bridge opt-in, `Password`/`XOAuth2`, bounded `UID` windows & sparse-gap cursor advance) |
| **#7b** | `v0.3` | B | *(merged)* | 2-Lane Voice Memo Ingest (`POST /api/v1/audio/memo` loopback + E2EE RPC, pure-Rust WAV/PCM/Ogg framing, `<=2 MiB`/`<=10 min` RAM-only `Zeroizing` decode, `429` admission cap & cancel-safe queue) |
