# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.5` Structured Domain Responses & Durable Mobile Outbox)

### Issue #17a — Deterministic Structured Domain Cards (`card.v1`), `MIGRATION_V8`, Retrieval Fix & 7B Prompt Grounding (`crates/core-types`, `crates/core-store`, `crates/core-connectors`, `crates/core-router`, `crates/core-api`, `crates/core-audio`)
- **Risk Tier:** **A** (2 fresh cross-provider reviewers + re-check; merges **alone** on green `main`)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree in parallel with `#16c`)
- **Scope:**
  - `core-types::cards`: `HydratedCard`, `ResponseCard` (`Finance`, `Email`, `Calendar`, `Tasks`, `Health`), `DomainSyncState` (`NotConnected`, `ReauthRequired`, `PendingFirstSync`, `Synced`, `LocalOnlyStore`), redacted `Debug`, `MAX_TURN_CARDS = 3`.
  - `MIGRATION_V8` (`chat_messages.cards_enc` encrypted with row-bound AAD), `RawCaptureFilter::newest_first` (`ORDER BY captured_at DESC`, `unconsolidated_only: false`), domain-scoped salient filtering (fixing Email/Calendar/Tasks blind spots), and structured `metadata_json` on `GoogleCalendarPoller`.
  - `core-api/src/cards.rs` 5-domain deterministic hydrator + `event: cards` SSE after `event: start`, `TaintedContext` merge before `CloudCleared<T>`, `ConsentStore` card binding (zero cards emitted before consent), empty-prose persistence guard, 7B Zone-3 `<verified_cards>` grounding + conditional tool guardrail, and GFM pipe-table stripping in `strip_markdown_for_speech`.

### Issue #16c — Persistent Encrypted Mobile Outbox & Durable Health Watermarks (`packages/mobile-bridge`, `apps/mobile`)
- **Risk Tier:** **B** (1 fresh outside reviewer + Planner diff read)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree in parallel with `#17a`)
- **Scope:**
  - Persist `EncryptedOfflineOutbox` entries and a dedicated AES-GCM-256 outbox wrapping key stored in native Keychain/Keystore (`DeviceSecureStorage`) so queued offline batches and voice memos survive mobile app restarts.
  - Persist encrypted `HealthDeltaTracker` watermarks + `forgetUntilMs` cutoff alongside the outbox so app restarts never re-send forgotten or already-synced HealthKit/Health Connect records, and `unpair()` / `forget_recent` scrub persisted state atomically.

---

## Up Next

- **Issue #17b (Tier B — `apps/web` Structured Domain Cards in `Chat` & `QuickChat` + TTS Pipe-Table Guard):** Presentational micro-primitives (`<CardShell>`, `<StatStrip>`, `<CompactTable>`, `<ItemFeed>`, `<EmptySyncState>`), `event: cards` rendering in `Chat` & `QuickChat`, `SentenceChunker` pipe-table strip (`~3.5 KiB` gzip, stays well under `120 KiB`), ready right after `#17a` merges.
- **Issue #16b (Tier B — Zero-Config Voice Auto-Detect & Zero-`config.toml` UI Polish):** Auto-detect loopback STT/TTS servers (`speaches`, `whisper.cpp`, `Kokoro-FastAPI`) at daemon startup and remove any "edit `config.toml`" copy from UI error banners.
- **Native Mobile Build (`Xcode` / `Android Studio`):** Run `npx cap add ios && npx cap add android` following `apps/mobile/README.md` to compile & test `#15c`'s Swift/Kotlin shims on real devices.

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
| **#12c** | `v0.3.7` | B | `07c1edb` | Live Failover Banner (`event: failover` SSE in Chat/QuickChat with loopback `[Retry]`), Pulse Cloud & Local Pool Status strip (`cloud_health` on `/api/v1/pulse` with live countdowns), and opt-in deduplicated metadata-only `ntfy` exhaustion push (`110.29 kB` gzip JS) |
| **#13b** | `v0.3.7` | A | `93d6438` | Google BYOC OAuth2 Desktop PKCE (`S256`, single-use `SHA-256(state)`, endpoint pinning, staged replacement client until consent succeeds, per-account singleflight refresh, `invalid_grant` → `reauth_required` + deduplicated insight, unconditional dual vault wipe + revoke, Setup card; `111.15 kB` gzip JS) |
| **#13c** | `v0.3.8` | B | `ca38918` | Native Google Workspace Pull Sync (`GmailApiPoller` `historyId` + `404` fallback + 8 KiB cap + SPAM/TRASH skip, `GoogleCalendarPoller` `syncToken` + `410` resync, `GoogleTasksPoller`, `GoogleContactsPoller`, all `UntrustedExternal`, namespaced `google:<account>:<service>` cursors, live hot-spawn & `ReauthRequired` clean stop) |
| **#12e** | `v0.3.8` | B | `3959f47` | Adaptive Reasoning Effort Controls (live Ollama `/api/show` capability probe, `ReasoningEffort` wire mapping for Ollama/Claude/Codex/HTTP APIs with pre-stream `400` fallback, headless `Auto` policy immune to untrusted context, `consent_token` effort binding, zero-knob auto-resetting UI; `111.52 kB` gzip JS) |
| **#13d** | `v0.3.9` | B | `0aadbb5` | Google Health API (`health.googleapis.com` steps/sleep/RHR/workouts), interactive Google Photos Picker (`photospicker.mediaitems.readonly`, loopback-only routes, `<=200` items, zero `baseUrl` storage), Google Takeout `.json` sidecars (`<=256 KiB`), host-pinned `GOOGLE_API_HOSTS`, all `UntrustedExternal` (`111.55 kB` gzip JS) |
| **#11b** | `v0.3.9` | B | `cce1831` | Live Audio Feedback (5-bar RMS meter + single-flight streaming STT preview, `#11a` notes folded), loopback `LocalHttpTtsEngine` (`POST /api/v1/audio/tts`, `SentenceChunker` + markdown strip), pure-`cpal` sentence playback with `< 5ms` off-lock barge-in & dead-stream recovery (`113.76 kB` gzip JS) |
| **#10a** | `v0.4` | A | `c56854f` | `v0.4` Prereq #1: `core-e2ee-wasm` (`wasm32-unknown-unknown`, zero custom crypto), multiplexed `RelayRpcTransport` (shared `rpc-wire.json` fixture, fail-closed teardown, hourly rooms), `WebCryptoIndexedDbKeyStore` (non-extractable AES-GCM-256), immediate `/pair#...` fragment scrubbing (`115.56 kB` gzip main JS) |
| **#10b** | `v0.4` | A | `979ecc7` | `v0.4` Prereq #2: `POST /api/v1/companion/ingest` (`UntrustedExternal`, `voice_satellite` 403), `MIGRATION_V7` device `role`/`platform` + loopback `PATCH`, atomic `POST /api/v1/privacy/forget-recent` (`15m`/`1h` incl. derived tables & FTS5), HKDF HMAC-tagged `pending_approvals.status`, `webauthn-rs` `localhost` Passkeys, 24-char Argon2id Recovery Kit & OS Keyring `master.key` (`ADR-018`) |
| **#14a** | `v0.3.10` | B | `337b34a` | Voice memo upload (`POST /api/v1/audio/memo`) routed through `RelayRpcTransport` in remote mode + automated live E2EE browser-to-daemon E2E (`npm run test:e2e`: real `core-e2ee-wasm` + `relayd` + `centerpieced`, 7/7 steps incl. WAV upload, reconnect & 2 ms revocation drop) |
| **#14b** | `v0.3.10` | B | `c85bad6` | Thin `apps/web` controls: 1-click Google Photos Picker import in Setup, `localhost` Passkeys enroll/remove & lock-screen sign-in, 1-tap `Forget last 15m / 1h` (local + remote) & device rename/role editor in Privacy & Devices (`118.38 kB` gzip main JS, `149/149` Node tests) |
| **#15b** | `v0.4` | B | `72ce183` | `packages/mobile-bridge`: AES-GCM-256 `EncryptedOfflineOutbox` (sealed TTL, `wipeRecent`/`wipeAll` with in-flight abort), HealthKit/Health Connect delta sync, `http`/`https`-only Share Sheet, default-deny OTP-filtered Android Notifications & voice memo bridge (`50/50` tests, Rust wire-parity checked) |
| **#15a** | `v0.4` | A | `c30c88f` | `apps/mobile`: `brand.toml`-driven Capacitor shell (`loggingBehavior: "none"`, no cleartext/mixed content), fail-closed `CapacitorSecureKeyStore` (`AfterFirstUnlockThisDeviceOnly`, zero `localStorage`/IndexedDB fallback even on `capacitor:` without bridge), `BiometricGate`, QR scanner & `ADR-019` (`36/36` mobile + `163/163` web tests, `118.52 kB` gzip) |
| **#16a** | `v0.4` | B | `3a228ad` | Live-rebindable QuickChat global shortcut (`desktop-agent.json`, register-before-unregister rollback, startup conflict badge, inline `ShortcutRecorder`, tray label update) + `apps/web` lazy route splitting dropping main JS from `118.52 kB` → **`94.36 kB` gzip** (`39/39` desktop + `168/168` web tests) |
| **#15c** | `v0.4` | A | `907b794` | Native iOS Swift & Android Kotlin Capacitor plugin shims (iOS Keychain `AfterFirstUnlockThisDeviceOnly` / `kCFBooleanFalse`, Android Keystore AES-256-GCM + AAD, `BiometricPrompt`/`LAContext`, QR-only scanners, HealthKit/Health Connect, default-deny `NotificationIngestService`, `backup_rules.xml` & `data_extraction_rules.xml`) + `bootstrap.ts` with wipe-race & health-forget protection (`53/53` bridge + `82/82` mobile tests) |
