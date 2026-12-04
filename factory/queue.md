# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.3.6` Seamless Onboarding & Native Desktop Quick-Chat)

### Issue #9e — Phase 1B `< 45s` First-Run Setup Wizard & 3-Layer Live Vault Config (`crates/core-api`, `crates/daemon`, `apps/web`)
- **Risk Tier:** **A** (Setup completion lock, `SecretVaultStore` credential writes, loopback discovery probes — 2 fresh cross-provider reviewers, merges alone)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree)
- **Scope (ADR-014 Phase 1B):**
  - `GET /api/v1/setup/status` & `GET /api/v1/setup/discovery` (parallel loopback-only read-only probes for Ollama `:11434`, LM Studio `:1234`, `llama-server`/STT/TTS `:8080`/`:8000`/`:8880`/`:5000`, and signed-in `claude`/`codex`/`gemini` + `~/.claude*`/`~/.codex*`/`~/.gemini*` profile folders — never reading OAuth secrets).
  - `POST /api/v1/setup/complete` (loopback-only, locks onboarding state once completed; persists chosen local model, cloud CLI profile(s), privacy preset, and optional `[daemon.audio]` STT/TTS URLs into `SecretVaultStore` with live `ModelRouter` hot-reload).
  - 3-Layer Config Precedence (`config.toml` read-only override -> encrypted SQLite `SecretVaultStore` live UI settings -> auto-discovery) + clean 4-step `< 45s` Setup Wizard in `apps/web` + Guided Connector Settings Card (including SimpleFIN Setup Token auto-claim).

### Issue #11a — Native Desktop Tray, Start at Login, `Alt+Space` `<QuickChat />` Spotlight & `cpal` Push-to-Talk (`crates/core-api`, `apps/web`, `apps/desktop-agent`)
- **Risk Tier:** **B** (1 fresh outside reviewer + Planner diff read)
- **Status:** `in-progress` (Google Neon implementing in isolated worktree)
- **Scope:**
  - Add `POST /api/v1/audio/transcribe` in `core-api` (ephemeral RAM-only `Zeroizing` STT sharing `AudioMemoService` semaphores & `LocalHttpAsrEngine`, skipping `raw_captures` staging so quick voice chat questions stay clean).
  - Extract compact `<QuickChat />` surface in `apps/web` behind a thin `ApiTransport` (`fetch` in browser vs. Tauri IPC in desktop-agent, keeping zero-CORS `core-api` intact).
  - Create Tauri v2 `apps/desktop-agent` (`#![forbid(unsafe_code)]`, `brand.toml` driven, 1 pre-warmed hidden frameless Spotlight WebView `< 15ms` reveal, supervising `centerpieced serve --stop-on-stdin-close --no-open`, Start at Login, Tray menu with Open Control Plane via `#launch=` + Strict Local panic toggle, `Alt+Space` global shortcut, and open-on-press/drop-on-release `cpal` + `rtrb` RAM-only 16 kHz PCM16 Push-to-Talk).

---

## Up Next

- **Issue #11b (Tier B — Local Spoken TTS Replies & `< 5ms` Barge-In):** Pure-Rust loopback `LocalHttpTtsEngine` (`POST /v1/audio/speech` for `Kokoro-FastAPI`/`speaches`/`Piper`, zero C deps), `POST /api/v1/audio/speech`, `SentenceChunker` + `strip_markdown_for_speech`, and sentence-pipelined `rodio` playback with instant barge-in in `apps/desktop-agent`.
- **Issue #10a (Tier A — `v0.4` Prereq #1: WASM `core-e2ee` Client & Multiplexed Relay Transport):** Minimal `wasm-bindgen` wrapper around `core-e2ee` + `RelayRpcTransport` (`Head|Body|End|Reset`) + `/pair#relay=...` fragment handling in `apps/web` over pluggable `DeviceKeyStore` (WebCrypto `AES-GCM-256` IndexedDB + Capacitor Keychain/Keystore).
- **Issue #10b (Tier A — `v0.4` Prereq #2: E2EE Companion Ingest, Device Metadata & Role, Panic Forget, Passkeys & Recovery Kit):** `POST /api/v1/companion/ingest`, device rename/platform/`role` (`companion | voice_satellite` seam for future Echo-like satellites), `POST /api/v1/privacy/forget-recent` (`15m`/`1h`), `VaultCipher`-authenticated `pending_approvals.status`, plus `webauthn-rs 0.6` `localhost` Passkeys (Windows Hello/Touch ID/YubiKey), 24-char Argon2id Recovery Kit, and OS Keyring `master.key`.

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
| **#7b** | `v0.3` | B | `468d00f` | 2-Lane Voice Memo Ingest (`POST /api/v1/audio/memo` loopback + E2EE RPC, pure-Rust WAV/PCM/Ogg framing, `<=2 MiB`/`<=10 min` RAM-only `Zeroizing` decode, `429` admission cap & cancel-safe queue) |
| **#9a** | `v0.3.5` | B | `316c93b` | Live pull-connector wiring (`caldav`/`simplefin`/`jmap`/`imap`, file-only secrets, same-host JMAP session guard, global slug uniqueness, `<3s` shutdown) + `/connectors/status`, idempotent `/insights/:id/acknowledge`, `/finance/transactions`, `/health/metrics` |
| **#9b** | `v0.3.5` | B | `44bfce4` | Zero-C `LocalHttpAsrEngine` (loopback-only RAM WAV to `/v1/audio/transcriptions`) + `[daemon.audio]` wiring + `approval_required` SSE & WAV upload in `Chat.tsx` (`91.75 kB` gzip JS) |
| **#9d** | `v0.3.5` | A | `2c58ad2` | Multi-account subscription CLI failover (`[[daemon.cloud_cli_profiles]]`, `cloud_failover` audit, cooldown preflight), fail-closed Ollama `remote_host` guard & `/api/v1/models/local` auto-detect/picker, `event: reasoning` stream (`92.53 kB` gzip JS) |
| **#9c** | `v0.3.5` | A | *(merged)* | Phase 1A Seamless Zero-Paste Auth (`ADR-014`): fail-closed dual-stack `localhost`, `#launch=` auto-open (`open`/`pair` CLI), `MIGRATION_V5` `local_sessions` + 30-day `HttpOnly` cookie (`X-CP-CSRF: 1`), persistent token + digest revocation, `[daemon.push]` atomic policy sync (`92.96 kB` gzip JS) |
