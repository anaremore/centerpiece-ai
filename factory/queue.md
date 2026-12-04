# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge.

---

## Active Now (`v0.3` — Hub-of-Hubs Context & Gated MCP)

### Issue #6a — Hub-of-Hubs Ingestion Foundation (`crates/core-connectors`: Drop-Folder + Scoped Webhooks)
- **Risk Tier:** **B** (Local filesystem hygiene, webhook auth, CSV/Markdown parsing, taint enforcement)
- **Status:** `in-polish` (Round 1 fixes in progress after Claude Opus review caught 5 Blockers + key Should-Fix items)
- **Scope:**
  - Read-only Local Drop-Folder & Markdown/CSV Watcher compatible with Dropbox, iCloud Drive, OneDrive, Obsidian, Logseq, and Syncthing (OS placeholder stub detection before `canonicalize`, temp/conflict ignores, subfolder case-insensitive `DomainTag` rules, RFC 4180 CSV parser, SHA-256 content dedup, iterative bounded walk).
  - Scoped Webhook / Push Ingest engine (constant-time SHA-256 token auth >= 32 chars, `8 MiB` cap, server-pinned `DomainTag` + `UntrustedExternal`, presets for Shortcuts/Share Sheet, Health Auto Export, Home Assistant).

### Issue #6b — Gated MCP Host (`crates/core-mcp`)
- **Risk Tier:** **A** (Outbound cloud MCP gate, write-approval enforcement, child-process isolation)
- **Status:** `in-progress` (Claude Opus 5.5 implementing in isolated worktree)
- **Scope:**
  - `EffectClass::{ReadOnly, LowRiskLocal, Mutating}` defaulting to `Mutating`; `<= 4` tools per local LLM turn (`ADR-007`).
  - `LocalStdio` argv-only JSON-RPC 2.0 transport (unlocks `hue-mcp`, `ha-mcp`, `actual-budget-mcp`, GitHub, Linear, Notion) + `RemoteCloud` compile-time `CloudCleared<McpToolCall>` gate.
  - 1-Tap `ApprovalStore` (`pending_approvals`) enforcement for all `Mutating` / unattended actions + verbatim replay-protected `execute_approved`.
- **Merge Rule:** Tier A — merges alone on green `main` after 2 cross-provider reviews + re-check.

---

## Up Next (Ready to Dispatch in Order)

### Issue #6c — Core Protocol Connectors (`crates/core-connectors`: CalDAV/`.ics` + SimpleFIN + JMAP/IMAP)
- **Risk Tier:** **B** (External HTTP/IMAP/JMAP parsers, credential hygiene, `UntrustedExternal` taint)
- **Status:** `queued`
- **Scope:**
  - **CalDAV + `.ics` Poller** (`ETag`/cursor incremental sync for Google, Outlook, iCloud, Proton Calendar).
  - **SimpleFIN Bridge Poller** (single HTTPS `GET /accounts` → `LedgerTransaction`, `DomainTag::Finance`).
  - **JMAP + IMAP Poller** (Gmail, Outlook/M365, iCloud, Fastmail, Proton Bridge, Stalwart → `RawCapture` / receipts / action items, `UntrustedExternal`).

### Issue #7 — Daemon & API Wiring (`crates/core-api` + `crates/daemon`)
- **Risk Tier:** **A** (Wires subscription CLIs, webhook HTTP endpoint, recurring scheduler, and MCP approval queue into live `centerpieced`)
- **Status:** `queued`
- **Scope:**
  - Wire `SubscriptionCliCloudDispatcher` auto-probe (`claude` / `codex` / `gemini`) into `centerpieced` startup (`ADR-012`), with HTTP API-key fallback.
  - Mount `POST /api/v1/ingest/:source_slug` with uniform `401` auth, `8 MiB` body cap, and drop-folder watcher lifecycle.
  - Run `HeartbeatEngine` + `SchedulerEngine` background tick loop in `centerpieced` and expose `/api/v1/schedules` + `/api/v1/approvals` endpoints.
  - Expose read-only MCP tool discovery + 1-tap approve/reject/execute flow for `core-mcp`.

### Issue #8 — Privacy Presets & Hard-PII Secret Scrubber (`crates/core-types` + `crates/core-router`)
- **Risk Tier:** **A** (Outbound privacy defaults & deterministic credential/PII scrubbing)
- **Status:** `queued`
- **Scope:**
  - Support clean privacy presets (e.g., **Open / Balanced Default** vs **Strict Local-First** 1-click toggle) so everyday productivity has low friction while extreme PII stays protected.
  - Add a microsecond deterministic hard-PII / secret scrubber (`sk-...`, `ghp_...`, bearer tokens, PEM blocks, SSNs, card numbers) on outbound cloud payloads.

---

## Deferred (On Hold by Owner Direction)

- **Issue #4c (`apps/web`, Tier B):** Flagship PWA UI & 4-Piece Performance Spine (`docs/research/ui-ux-and-performance.md`, reference mockups in `docs/mockups/`) — held until core `v0.3` backend capabilities are wired so UX grows from real features.
- **v0.4 Mobile Companion (Capacitor iOS/Android):** Native Keychain/Keystore E2EE, HealthKit/Health Connect, Share Sheet, Action-Button Opus voice notes (`16–24 kbps` → home `core-audio`), Android Notification Ingest.
- **v0.5 Declarative Custom Views:** Typed `SurfaceSpec` JSON layouts over read-only SQL views (strictly no coding-agent loop or generated-app builds).

---

## Completed (`v0.1` & `v0.2` — 9 Crates, 302 Tests Green)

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
