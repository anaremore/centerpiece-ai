# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.3.7` Resilient Failover & First-Class Google/Apple Connectors)

### Issue #12c — Live Failover Banner, Pulse/Tray Cloud Quota Strip & Exhaustion Push (`crates/core-api`, `crates/core-heartbeat`, `apps/web`)
- **Risk Tier:** **B** (1 fresh outside reviewer + Planner diff read)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree in parallel with `#13b`)
- **Scope (Visual Spec: `docs/mockups/failover-quota.html`):**
  - Forward `RoutedStream::switches()` (`StreamChunk::BackendSwitched`) to Chat/QuickChat SSE `event: failover` with a calm inline failover banner + `[Retry <profile>]` button.
  - Add `cloud_health` to `/api/v1/pulse` and render the calm **Cloud & Local Pool Status** quota strip in Pulse (with live cooldown countdowns and `[Retry now]` calling `POST /api/v1/models/cloud/retry`).
  - Add optional deduplicated `ntfy` alert (`notify_on_cloud_exhausted`, metadata-only, zero prompt/stderr text) when all configured cloud profiles enter cooldown.

### Issue #13b — Google BYOC OAuth2 Desktop PKCE Engine, Singleflight Refresh & Revocation (`crates/core-connectors`, `crates/core-api`, `apps/web`)
- **Risk Tier:** **A** (OAuth2 `S256` PKCE/CSRF state, `SecretVaultStore` encryption, concurrency-safe singleflight refresh token rotation, `POST /revoke`, zero-PII audit; merges alone on green `main`)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree in parallel with `#12b`, zero file overlap)
- **Scope:**
  - `client_secret.json` parser + encrypted vault storage (`connector:google_oauth:<slug>:{client,tokens}`), `S256` PKCE loopback flow (`127.0.0.1` callback) with granular scope selection, per-account `tokio::sync::Mutex` singleflight token refresh, `invalid_grant` (7-day Testing mode) → `reauth_required` status + deduplicated `ProactiveInsight`, and loopback-only disconnect/revoke.

---

## Up Next

- **Issue #13c (Tier B — Native Google Workspace Pull Sync: Gmail `historyId`, Calendar v3 `syncToken`, Tasks v1 & Contacts):** Read-only pull connectors atop `#13b` normalizing into provider-agnostic `core-store` tables (`UntrustedExternal` isolation on every field).
- **Issue #13d (Tier B — Google Health API + Photos Picker & Takeout Sidecars):** `GoogleHealthPoller` (`health.googleapis.com` for Pixel Watch / Fitbit), interactive `GooglePhotosPicker`, and Takeout `.json` sidecars in `DropFolderWatcher`.
- **Issue #12e (Tier B — Adaptive Reasoning Effort Controls):** Live Ollama `/api/show` capability probing (`1 MiB` body cap: `none` / `toggle` / `levels`), normalized `ReasoningEffort` (`auto | off | low | medium | high`) mapped to Ollama `reasoning_effort`, Claude CLI `--effort`, Codex `-c model_reasoning_effort=...`, and Cloud HTTP APIs (with pre-stream `400` fallback), deterministic headless `Auto` policy (`TurnSurface`, retrieval/tool complexity, quota pressure, `TrustedUser`-only cues, `consent_token` effort binding), and zero-knob UI (hidden for non-thinking models, resets to `Auto` after each send).
- **Issue #11b (Tier B — Live Audio Feedback, Streaming Transcription, Local Spoken TTS & `< 5ms` Barge-In):** Add live RMS/waveform audio feedback + live streaming transcription to QuickChat PTT (removing `"RAM only"` copy, folding `#11a` notes: `bytes = "1.10.1"`, PTT cancel generation counter, `QuickChat` PTT ref, query-string `%2F` path-only check), plus pure-Rust loopback `LocalHttpTtsEngine` (`POST /v1/audio/speech` for `Kokoro-FastAPI`/`speaches`/`Piper`, zero C deps), `SentenceChunker` + `strip_markdown_for_speech`, and sentence-pipelined `rodio` playback with instant barge-in in `apps/desktop-agent`.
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
| **#9c** | `v0.3.5` | A | `67cb3fc` | Phase 1A Seamless Zero-Paste Auth (`ADR-014`): fail-closed dual-stack `localhost`, `#launch=` auto-open (`open`/`pair` CLI), `MIGRATION_V5` `local_sessions` + 30-day `HttpOnly` cookie (`X-CP-CSRF: 1`), persistent token + digest revocation, `[daemon.push]` atomic policy sync (`92.96 kB` gzip JS) |
| **#9e** | `v0.3.6` | A | `3a3c5c1` | Phase 1B `< 45s` Setup Wizard & 3-Layer Vault Config (`ADR-014`): loopback discovery + GPU VRAM model recommendation + opt-in 1-click Ollama pull, `privacy_strict_latch_v1` & `config.toml` precedence, SSRF-hardened SimpleFIN setup-token claim, live `ModelRouter` hot-reload (`97.16 kB` gzip JS) |
| **#11a** | `v0.3.6` | B | `6a1736e` | Native Tauri v2 Desktop Companion (`apps/desktop-agent`, `#![forbid(unsafe_code)]`, `brand.toml` driven): System Tray, Start at Login, pre-warmed `Alt+Space` `<QuickChat />` Spotlight, Tauri 2.13 ordered Channel IPC, `cpal` + `rtrb` zero-copy `Zeroizing` PTT, and ephemeral `POST /api/v1/audio/transcribe` (`100.63 kB` gzip JS) |
| **#12a** | `v0.3.7` | A | `2cda133` | Automatic Domain Classification (`< 5.3 µs` Layer A classifier + hard-PII override), Layer B multi-store salient retrieval (`32`-token head+tail, `1,500`-char memory cap, `public_only` personal-store skip), fail-closed empty-domain guard, `ConsentStore` `domain_override` binding & quiet `<TopicPill />` (`103.55 kB` gzip JS) |
| **#12d** | `v0.3.7` | A | `01f2dd9` | Living System Prompts (`ADR-016`): `(DomainTag, TrustTaint)` `Consolidator` + compile-time `TrustedProposalSource`, `MIGRATION_V6` encrypted profile/goals/proposals/revisions with scoped `revision_id` undo, byte-stable Zone-1 OS Self-Awareness, non-widening `<active_goals>` with delimiter sanitization, loopback-only in-flow apply/`[Undo]` & inline `[Yes]`/`[No]` (`107.23 kB` gzip JS) |
| **#13a** | `v0.3.7` | A | `08dda02` | Vault-backed IMAP & `.ics` onboarding (`netguard.rs` SSRF/DNS-rebinding guard, built-in Gmail/iCloud presets, live `ConnectorSupervisor` hot-spawn/stop + `OsTopology` refresh), SimpleFIN account balance upserts (`source_ref_prefix` SQL lookup), and broad `Finance`/`Health` recent-record retrieval fallback (`108.43 kB` gzip JS) |
| **#12b** | `v0.3.7` | A | `d682105` | Adaptive Rate-Limit Cooldowns & Cross-Service Failover (`cooldown.rs` zero-echo bounded 8 KiB/40B reset-time parser, encrypted `cloud_cooldowns_v1` persistence, heterogeneous CLI → opt-in budget-gated `without_tools` Paid API → non-locking `Auto` Local GPU fallback, loopback-only `POST /api/v1/models/cloud/retry`) |
