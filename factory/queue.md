# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now (`v0.3` Dogfood Controls, IMAP & 2-Lane Voice Memo)

### Issue #7c — Thin `v0.3` Dogfood Controls in Existing PWA (`apps/web`)
- **Risk Tier:** **B** (Frontend wiring to live `v0.3` APIs — no premature UIX redesign)
- **Status:** `in-progress` (Google Neon implementing in isolated worktree)
- **Scope:**
  - Add compact **1-Tap Approvals** section on `Pulse` (`GET /api/v1/approvals`, `POST .../decide`, `POST .../execute` with inline cloud consent prompt when needed).
  - Add clean **Schedules** list/create/delete panel (`GET/POST/DELETE /api/v1/schedules` + run history) and read-only **Connected Tools** list (`GET /api/v1/mcp/tools`).
  - Add **Open Default / Strict Local** preset controls (`POST /api/v1/privacy/strict-local` + preset apply) and fix the outdated `v0.1` pairing copy on `Privacy & Devices` to reflect live E2EE relay.
  - Stay under `< 120 KiB` gzip JS budget and verify `npm run build`.

### Issue #6d — IMAP Mail Poller (`crates/core-connectors`)
- **Risk Tier:** **B** (External IMAP parser, TLS/Proton Bridge loopback hygiene, `UIDVALIDITY`/`UIDNEXT` cursors, `UntrustedExternal` taint)
- **Status:** `in-progress` (Google Neon implementing in isolated worktree)
- **Scope:**
  - Clean async IMAP poller (`imap.rs`) supporting Gmail, Outlook/M365, iCloud, and local Proton Mail Bridge (`127.0.0.1:1143` loopback allowed; TLS required for all non-loopback hosts).
  - Encrypted `UIDVALIDITY` + `UIDNEXT` incremental sync via `sync_cursors`, bounded batch size, redacted `Zeroizing<String>` credentials, and local loopback mock IMAP server integration tests.

### Issue #7b — 2-Lane Voice Memo Ingest (`crates/core-audio` + `crates/core-api`)
- **Risk Tier:** **B** (RAM-only voice memo decode, chunked E2EE upload, `core-audio` wiring)
- **Status:** `in-progress` (Claude 2 Opus implementing in isolated worktree)
- **Scope:**
  - Add `POST /api/v1/audio/memo` accepting bounded voice memo uploads (decoded strictly in RAM into `EphemeralPcmBuffer` → `AudioPipeline`, zero disk writes, returning cleaned transcript summary + `RawCapture` IDs) and extend `rpc.rs` so paired phones can upload memos cleanly over E2EE relay.
  - Keep quick phone dictation zero-compute via OS keyboard dictation into standard chat/capture routes.

---

## Up Next

---

## Deferred (On Hold by Owner Direction)

- **Issue #4c (`apps/web`, Tier B):** Flagship PWA UI & 4-Piece Performance Spine (`docs/research/ui-ux-and-performance.md`, reference mockups in `docs/mockups/`) — held until `#7` + `#6c` are wired so UX grows from real capabilities.
- **v0.4 Mobile Companion (Capacitor iOS/Android):** Native Keychain/Keystore E2EE, HealthKit/Health Connect, Share Sheet, Action-Button Opus voice notes, Android Notification Ingest.
- **v0.5 Declarative Custom Views:** Typed `SurfaceSpec` JSON layouts over read-only SQL views (strictly no coding-agent loop, git writes, or generated-app builds).

---

## Completed (`v0.1`, `v0.2` & `v0.3` Core — 11 Crates, 440 Tests Green)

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
| **#7** | `v0.3` | A | *(merged)* | Live `centerpieced` & `core-api` wiring: Subscription CLI boot, `POST /api/v1/ingest/:slug`, remote `strict-local`, `/schedules`, 1-tap `/approvals` + `/mcp/tools`, background loops |
