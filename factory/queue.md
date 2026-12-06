# Factory Queue & Merge Order

Live source of truth for what is **Active Now**, **Up Next**, **Deferred**, and **Completed**.
Updated by the Planner on every dispatch, review transition, and merge (periodically audited by Gemini 4 Carbon against live `centerpieced` wiring).

---

## Active Now

- **Issue #45 (Tier A — Dispatching to Claude 1):** Drag-and-Drop & Clipboard `Ctrl+V` Paste-to-Attach (images, PDFs, text/CSV/Markdown, `.wav` memos) with automatic `Vision` / `LocalOnly` privacy tainting, bounded magic-byte/size validation, removable chips in the composer pill, and local-model multimodal/text extraction.
- **Issue #46 (Tier B — Dispatching to Claude 1):** T3 Code-style Compact Collapsible Turn Activity Pill (`"Recalled N memories · Tool · Stayed Local"`) + Message Actions (**Edit & resend** on user messages, **Retry Locally / Retry on Cloud** on assistant replies).

---

## Up Next (Ordered Execution Plan)

- *(Next wave queued after `#45` & `#46` land.)*

---

## Deferred (On Hold by Owner Direction)

- **Issue #4c (`apps/web`, Tier B):** Flagship PWA UI & 4-Piece Performance Spine (`docs/archive/research/ui-ux-and-performance.md`, reference mockups in `docs/mockups/`) — held until `#7` + `#6c` are wired so UX grows from real capabilities.
- **v0.4 Mobile Companion (Capacitor iOS/Android):** Native Keychain/Keystore E2EE, HealthKit/Health Connect, Share Sheet, Action-Button Opus voice notes, Android Notification Ingest.
- **v0.5 Declarative Custom Views:** Typed `SurfaceSpec` JSON layouts over read-only SQL views (strictly no coding-agent loop, git writes, or generated-app builds).

---

## Completed (`v0.6`)

Completed `v0.1`–`v0.5` rows (`#1` → `#28`, 11 crates) are archived in [archive/queue-v0.1-v0.5.md](archive/queue-v0.1-v0.5.md).

| Issue | Milestone | Tier | Commit | Summary |
|---|---|---|---|---|
| **#31** | `v0.6` | B | `174c984` | Anti-Noise Stage-3 Consolidation (`is_card_served_capture` marks Gmail/IMAP/JMAP/Calendar/Spotify/Health rows consolidated without polluting `memories`, archived LLM triage threads), `LowSleepRecoveryRule` `sleep_minutes`+`sleep_hours` fix, and scheduled briefing Hue/Spotify cards + deduplicated metadata-only Pulse insight & `PushDispatcher` notification |
| **#29a** | `v0.6` | A | `8b4e79e` | Built-in Personal OS local MCP tools (`personal__create_task`, `personal__update_task`, `personal__remember_note`, `personal__schedule_reminder` as `EffectClass::LowRiskLocal`), `LocalMcpTransport::call_tool_tainted` (preserving trust + strictest `LocalOnly` domain + fail-closed `force_local_only`), `McpServerConfig::required_keywords`, SQL status filtering, `Tasks` card live refresh & `ADR-023` |
| **#30** | `v0.6` | B | `4dac6bc` | Zero-bounce hands-free PTT auto-submit (`cp.pttAutoSend` default `true`, Shift-to-edit) in `QuickChat.tsx` + inline 1-tap `[Approve & Run]` / `[Reject]` tool approvals (`InlineApproval.tsx` + `inlineApprovalModel.ts`, inline `409 consent_required` flow, `human_diff` + `expires_at` on SSE `event: approval_required`; `268/268` web tests, `113.95 KiB / 120.00 KiB` gzip) |
| **#29b** | `v0.6` | B | `792a481` | 1-tap interactive `Tasks` checkboxes (`PATCH /api/v1/tasks/:id`) & `SmartHome` Mushroom room toggles (`POST /api/v1/hue/room` with per-light smart-plug guard, local + remote), inline `due_at` picker/editor in `TasksMemory.tsx`, and lazy-split `Chat` in `App.tsx` dropping core bundle from `113.95 KiB` → **`91.16 KiB / 120.00 KiB` gzip** (`275/275` web tests) |
| **#32** | `v0.6` | B | `a29a705` | Hue color (`xy`, named colors, `#rrggbb`), color-temperature (`mirek`/Kelvin), live dimmer slider, per-light room drawer (`POST /api/v1/hue/light`, local + remote), and shared `write_room` smart-plug guard parity on `hue__set_room_light` (`279/279` web tests, **`91.24 KiB / 120.00 KiB` gzip**) |
| **#33** | `v0.6` | B | `c91baf0` | Responsive Design & Desktop Window Bounds (`tauri.conf.json` `minWidth: 420`, `minHeight: 360`, default `680×480` + Rust test; `@container`-first `QuickChat` header with shrinkable compact `PrivacyPill`, `CardShell` `wrap-normal`, responsive `SmartHome`/`StatStrip`/`LightControl` grids & `responsive.test.ts`; `288/288` web + `66/66` desktop tests) |
| **#34** | `v0.6` | B | `e34631b` | Settings vs. Setup Wizard IA Consolidation (first-run-only `<SetupWizard>`, 4-tab lazy `Settings` replacing `Privacy & Devices` with `/privacy` alias & 2-tab remote gating, live `PUT /setup/settings` auto-save with rollback + Day-2 hydration fixes; `299/299` web tests, **`92.11 KiB / 120.00 KiB` gzip**) |
| **#37** | `v0.6` | B | `cbfb85d` | Spotify `Content-Length: 0` 411 transport fix (`Prev`/`Play-Pause`/`Next`/`Volume`/`Shuffle`/`Repeat`), live podcast `Now Playing` (`additional_types=track,episode`) + `/v1/me/episodes` sync, `"play something"` fallback, plain-English MCP privacy refusals, short follow-up domain continuity + generic-verb FTS5 filter & `Music → Media` label (`299/299` web tests, **`92.11 KiB / 120.00 KiB` gzip**) |
| **#35a** | `v0.6` | A | `97053d4` | 1-Click Managed Local Voice Wave 1: `#![forbid(unsafe_code)]` `crates/core-voice` (`ort =2.0.0-rc.10` `load-dynamic` Parakeet TDT 0.6B v3 INT8 + Kokoro-82M v1.0 INT8), Tier A pinned/SHA-256 loopback-only installer (`/api/v1/setup/voice/*`), `centerpieced voice-serve` env-isolated sidecar supervisor, `#16b` 3-layer precedence & `ADR-024` (merges alone; `479/479` tests + live Windows x64 Kokoro WAV synthesis green) |
| **#35b** | `v0.6` | B | `aff53cd` | 1-Click Managed Local Voice Wave 2 UI: `<VoiceCard />` in Setup & Settings → Models & Voice, live SSE download progress + cancel + reload recovery, RAM-freeing On/Off toggle, `[Test speaker]` & 3s RAM-only `[Test mic]`, `voiceModel.ts` + 21 unit tests (`320/320` web tests, **`92.48 KiB / 120.00 KiB` gzip**) |
| **#36** | `v0.6` | C | `d94bb03` | Rust test speedup (−48% cold build, −43% cold build+run, −41% incremental, `core-e2ee` 26.5s → 2.6s via `[profile.dev.package]` `opt-level=3` crypto, 67 → 41 merged integration binaries, `live.rs` cached `fake_claude`, 0 deleted tests: `1,143/1,143`), `packages/mobile-bridge` `'media'` fix (`66/66` + `103/103`), JS/mobile/Windows-desktop CI wiring & −52.9% active doc compaction (`382.9 KB → 180.3 KB`) |
| **#38** | `v0.6` | A | `9baa9f1` | Seamless Per-Turn Hybrid Local/Cloud Routing within a single thread: `MIGRATION_V10` AEAD-bound `pinned_local`, `CloudCleared` clean-room history projection (0 bytes of `LocalOnly`/pinned turns in Cloud), transitive local-model laundering defense, fail-closed back-reference guard, AEAD-backed `continues_clean_turn` tool follow-up, per-turn MCP taint scoping, enabled QuickChat/Chat model picker & `ADR-025` (merges alone; `328/328` web tests, **`92.48 KiB / 120.00 KiB` gzip**) |
| **#39a** | `v0.6` | A | `1683326` | Inline Web Image Search Wave 1: `DomainTag::Public` world-image vs. personal-photo classifier, SSRF-hardened `Zeroizing` RAM `ImageCache` + magic-byte/pixel-bomb raster guard + `GET /api/v1/media/image/:id` (local + E2EE RPC) + thread/forget erasure, zero-key Wikimedia Commons + Openverse + optional Brave Search BYOK (`/api/v1/connectors/brave-search/*`), `ResponseCard::WebImages` `card.v1`, built-in `web__search_images` tool, text-only cloud pre-hydration & `ADR-026` (merges alone; `331/331` web tests, **`92.48 KiB / 120.00 KiB` gzip**) |
| **#39b** | `v0.6` | B | `04dda05` | Inline Web Image Search Wave 2 UI: `fetchMediaBlob` (local CSRF, E2EE binary, Tauri `media_image` command with 1 MiB cap + `is_opaque_id`), `blob:` CSP in `tauri.conf.json`, `<WebImagesBody />` 3-tile `@container` bento collage + native `<dialog>` lightbox + `404` fallback + `URL.revokeObjectURL`, and optional Brave Search BYOK card in `Settings → Connections` (`350/350` web tests, **`93.45 KiB / 120.00 KiB` gzip**, `68/68` desktop tests) |
| **#40** | `v0.6` | B | `1b56da9` | Native Mobile Companion Live Entrypoint & Build Readiness (Carbon #4): lazy `boot()` -> `startMobileCompanion` before `<App />` mounts (`+0.48 KiB` core, `16.21 KiB` lazy `nativeEntry`), ciphertext-only IndexedDB `idbStorage`, `forget_recent`/`unpair` privacy event bus, `LockScreen` `BiometricGate` overlay, background sync & `prepare:native` (`386/386` web, `66/66` `mobile-bridge`, `103/103` `apps/mobile`, **`93.93 KiB / 120.00 KiB` gzip**) |
| **#41** | `v0.6` | A | `4dde9e5` | Encrypted Loopback Semantic Recall (Carbon #5): `MIGRATION_V11` `VaultCipher`-encrypted `memories.embedding_enc` + `embedding_model` with row-bound AAD (`memories:embedding:{id}:{domain}:{trust}:{model}`) + legacy plaintext wipe, `set_memory_embedding_if_unchanged` `updated_at` CAS, strictly loopback local Ollama `/api/embed` `LocalEmbedder`, `search_memories_hybrid` RRF in `chat.rs` + memory writes + resilient 5-min backfill & `ADR-027` (merges alone) |
| **#42** | `v0.6` | B | `257c801` | Live Relay URL in Settings → Devices: `RwLock` `DeviceService::set_relay_url` (`wss://`/loopback-only), encrypted `VaultSettings.relay_url`, `config.toml`/`--local-relay` pinning (`409`), live `RelayClient` supervisor restart, and lazy `RelaySettings.tsx` (`1.89 KiB` gzip) card — zero manual `config.toml` editing (`391/391` web tests, **`93.94 KiB / 120.00 KiB` gzip**) |
| **#43** | `v0.6` | B | `d125f59` | Mobile Polish & Cloud Image Routing: Capacitor 8 `SystemBars` CSS safe-area insets (`--safe-top/bottom/left/right`) across shell/Pair/LockScreen/BottomSheet, in-app native QR scanner button in `Pair.tsx` (registered before `<App />`), and clearing stray tools after pre-hydrating `WebImages` so `Auto` routes public image turns to text-only Cloud CLIs (`407/407` web, `108/108` mobile, **`94.09 KiB / 120.00 KiB` gzip**) |
| **#44** | `v0.6` | B | `389a5d0` | Live Tap-to-Speak Mobile & Web STT + E2EE Reply TTS: RAM-only 16 kHz mono WAV `micRecorder.ts` (`<= 55s`, zeroed buffers on stop/cancel/unmount/tab-hide, synchronous double-tap guard), live `LiveMicButton` in `Chat.tsx` over local & E2EE `/audio/transcribe`, remote `POST /api/v1/audio/tts` on `user_routes()` with `RIFF....WAVE` validation & `<ReadAloudButton />` (`436/436` web, **`94.38 KiB / 120.00 KiB` gzip**, `core-api` 14+6 audio/TTS tests) |
