# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.3` — Privacy Presets, Daemon Wiring & Protocol Connectors)

### Issue #8 — Privacy Presets & Hard-PII Secret Scrubber (`crates/core-types` + `crates/core-router`)
- **Risk Tier:** **A** (Outbound privacy presets & deterministic credential/PII scrubbing)
- **Status:** `in-progress` (Claude Opus 5.5 implementing in isolated worktree; runs right before `#7` so subscription CLIs go live in `centerpieced` with Open-Except-Extreme-PII + Strict Local + scrubber already active)
- **Scope:**
  - Explicit named presets (`OpenDefault`, `BalancedAsk`, `StrictLocal`) keeping `PrivacyPolicy::default()` test-compatible and respecting `#[serde(deny_unknown_fields)]`: `OpenDefault` keeps everyday productivity frictionless while protecting extreme PII (`Health`/`Finance`/`Vision`/raw `Audio` + `background_allow_cloud = false`), with a 1-click **Strict Local** toggle (including tightening-only remote support).
  - Microsecond deterministic hard-PII / secret scrubber (`sk-...`, `ghp_...`, bearer tokens, PEM blocks, SSNs, tightly bounded Luhn PANs so timestamps/IDs are never corrupted) on outbound cloud payloads.

---

## Up Next (Sequenced by Carbon Plan Audit: `#8` -> `#7` -> `#7b` / `#6d`)

### Issue #7 — Daemon & API Wiring (`crates/core-api` + `crates/daemon`)
- **Risk Tier:** **A** (Turns all finished `v0.2` + `v0.3` crates into a live, dogfoodable `centerpieced`)
- **Status:** `queued` (launches immediately after `#8` merges)
- **Scope:**
  - Wire `SubscriptionCliCloudDispatcher` auto-probe (`claude` / `codex` / `gemini`) into `centerpieced` startup (`ADR-012`), without requiring `CLOUD_API_KEY`; gate MCP tool attachment on `CloudBackendInfo::supports_tools` (running MCP tool turns locally or via API-key cloud since subscription CLIs are strictly zero-tool).
  - Mount `POST /api/v1/ingest/:source_slug` **outside** the global `256 KiB` / `require_same_origin` / bootstrap-bearer middleware (with its own `8 MiB` cap and uniform `401` per-source token auth) and start the drop-folder watcher lifecycle.
  - Run `HeartbeatEngine` + `SchedulerEngine` background tick loop in `centerpieced`, add `tracing` targets for `core_heartbeat`, `core_audio`, `core_connectors`, and `core_mcp`, and expose `/api/v1/schedules` + `/api/v1/approvals` (1-tap approve/reject/execute for `core-mcp`, using `McpHost::approval_text` for scheduler proposals).

### Issue #7b — 2-Lane Voice Memo Ingest & Optional `ort` ONNX Adapter (`crates/core-audio` + `crates/core-api`)
- **Risk Tier:** **B** (Opus audio decode in RAM, chunked E2EE upload, opt-in local ONNX adapter)
- **Status:** `queued`
- **Scope:**
  - Add `POST /api/v1/audio/memo` (chunked `16–24 kbps` Opus decode in RAM → `core-audio` `AudioPipeline`, extending `rpc.rs` for chunked binary memos over E2EE relay; quick phone notes remain zero-compute via OS keyboard dictation).
  - Add opt-in, user-provisioned `ort` Silero VAD + Parakeet TDT adapter (never auto-downloading multi-GB weights without explicit user action).

### Issue #6d — IMAP Mail Poller (Follow-Up)
- **Risk Tier:** **B** (`async-imap` for Gmail, Outlook/M365, iCloud, Proton Bridge; deferred from `#6c` which shipped `.ics` + SimpleFIN + JMAP)
- **Status:** `queued`

---

## Deferred (On Hold by Owner Direction)

- **Issue #4c (`apps/web`, Tier B):** Flagship PWA UI & 4-Piece Performance Spine (`docs/research/ui-ux-and-performance.md`, reference mockups in `docs/mockups/`) — held until `#7` + `#6c` are wired so UX grows from real capabilities.
- **v0.4 Mobile Companion (Capacitor iOS/Android):** Native Keychain/Keystore E2EE, HealthKit/Health Connect, Share Sheet, Action-Button Opus voice notes, Android Notification Ingest.
- **v0.5 Declarative Custom Views:** Typed `SurfaceSpec` JSON layouts over read-only SQL views (strictly no coding-agent loop, git writes, or generated-app builds).

---

## Completed (`v0.1`, `v0.2` & `v0.3` In Progress — 11 Crates, 385 Tests Green)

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
| **#6c** | `v0.3` | B | *(merged)* | `MIGRATION_V4` encrypted `sync_cursors` + `.ics` (`chrono-tz` TZID/RRULE/ETag), SimpleFIN Bridge (7d lookback), and JMAP Mail (`hasMoreChanges` + backfill) |
