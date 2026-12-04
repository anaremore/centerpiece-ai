# Factory Queue & Merge Order

File-based source of truth for active issues, risk tiers, and merge order.

---

## Active Milestone: `v0.1` — Private Brain + Zero-VPS E2EE Remote Connect
**Goal:** 100% locally testable on a single dev machine (zero VPS, zero physical phone required).

### Issue #1 — Zero-VPS E2EE Remote Connect (`core-e2ee` + `relayd` + `EvilRelay` Harness)
- **Risk Tier:** **A** (Cryptography, pairing, remote transport, device revocation)
- **Status:** `merged` (2 cross-provider Tier A approvals, 83/83 E2EE + relayd tests + wasm32 check green)
- **Scope:**
  - Create zero-IO `crates/core-e2ee` (compiling to native + `wasm32-unknown-unknown`):
    - Hardcoded `protocol_version = 1`, `suite_id = 1` (no cipher-suite negotiation).
    - Hybrid PQ key exchange (`X25519 + ML-KEM-768`), `ChaCha20-Poly1305` AEAD, `Ed25519` static device/daemon identities, `SPAKE2` for 6-digit manual pairing, `zeroize` on secret buffers.
    - Mode 1 QR Pairing: URL `#`-fragment secrets (`daemon_pk`, single-use 256-bit `psk`, `TTL <= 120s`).
    - Mode 2 6-Digit Pairing: `SPAKE2` with strict **single-attempt burn** + `90s` TTL.
    - Per-connection forward secrecy, directional `k_c2d`/`k_d2c` keys, strictly monotonic 64-bit `seq` counters, AEAD AAD (`version || suite_id || session_id || direction || seq || frame_type`), encrypted `CLOSE` anti-truncation frame.
    - Blinded rotating room IDs (`HKDF-SHA256(routing_secret, "relay-room" || utc_hour_bucket)`).
  - Create `crates/relayd`: stateless WSS relay with `64 KiB` frame cap, per-IP connection/room/bandwidth rate limits, idle eviction, zero payload persistence, zero HTML/JS serving.
  - Create in-process local `EvilRelay` adversarial test harness (`127.0.0.1:0`, deterministic clock/RNG) asserting failure on:
    1. Active pubkey-swap MITM on QR & SPAKE2 handshakes + 2nd PIN guess after single-attempt burn.
    2. Frame replay, `c2d -> c2c` reflection, frame reordering, ciphertext bit-flip, unauthenticated EOF truncation.
    3. Mid-stream device revocation (`<100ms` drop + blocked reconnect).
    4. Buffer/log inspection proving zero plaintext leaks in `relayd`.
- **Merge Rule:** Merges alone on green `main` after 2 cross-provider Tier A reviews + re-check.

### Issue #2 — Core Contracts, Decoupled Privacy Engine & Encrypted SQLite Store (`core-types` + `core-store`)
- **Risk Tier:** **A** (Privacy boundaries, taint propagation, at-rest encryption, DB schema)
- **Status:** `merged` (`b6c0cd0` — 2 cross-provider Tier A approvals, 32/32 tests green on Windows + WSL Linux `--features core-store/sqlcipher`)
- **Scope:**
  - `crates/core-types`: `build.rs` reading `brand.toml`, immutable `DomainTag`, configurable `DomainPolicy` (`LocalOnly | AskBeforeCloud | CloudAllowed`), `TrustTaint` (`TrustedUser | UntrustedExternal`), `background_allow_cloud = false`, `TaintedContext<T>` -> `CloudCleared<T>` with policy & consent grant checks.
  - `crates/core-store`: Async repository traits + encrypted SQLite (SQLCipher AES-256 + WAL + pooled writer/readers), real FTS5 (`BM25`) + vector search, all filters pushed into SQL `WHERE` clauses.
  - Tables: `paired_devices`, `chat_threads` (server-authoritative taint lock), `chat_messages`, `tasks`, `pending_approvals`, `raw_captures`, `memories`, `health_metrics`, `ledger_transactions`, `proactive_insights`, `insight_fingerprints`, `audit_events`.

### Issue #3 — Privacy-Enforcing Model Router (`core-router`)
- **Risk Tier:** **A** (Outbound LLM privacy boundary, prompt injection defense)
- **Status:** `merged` (2 cross-provider Tier A approvals; 134/134 workspace tests + clippy green)
- **Scope:**
  - Direct SSE streaming to local Ollama/`llama-server` and cloud OpenAI/Anthropic/Gemini.
  - Loopback-only local URL check + `:cloud`/`-cloud` tag rejection.
  - Server-authoritative `chat_threads` taint locking.
  - `<context_data trust="...">` inside `User` blocks (never `System`), critical system instructions **last**.
  - `AskBeforeCloud` returns `ConsentRequired { request_id, domains, preview_summary, est_cost_usd }`.
  - Immutable `AuditEvent` logging + mock-server integration tests proving tainted payloads hit cloud `0` times.

### Issue #4 — Thin Axum Daemon & Embedded PWA Shell (`core-api` + `daemon` + `apps/web`)
- **Risk Tier:** **B** (Product vertical slice; loopback `Origin`/`Host`/`Sec-Fetch-Site` + auth + consent tokens reviewed at Tier A rigor)
- **Status:** `merged` (Cross-provider Gemini Carbon approval; 161/161 workspace tests + clippy + Vite build green)
- **Scope:**
  - `crates/core-api` + `crates/daemon` (`centerpieced`): Axum HTTP/SSE server, `Host`/`Origin`/`Sec-Fetch-Site` + constant-time Bearer auth on `127.0.0.1`, strict CSP (`connect-src 'self'`), server-minted thread-bound consent tokens, `/api/v1/brand`, `rust-embed` PWA.
  - `apps/web`: Vite + React + TypeScript + Tailwind PWA (`Pulse`, `Chat` with inline `[Keep Local]` / `[Allow Cloud Once]` consent card, `Tasks & Memory`, `Privacy & Devices` with QR + `<nameplate>-<pin>` pairing & Revoke All).

### Issue #4b — Live Daemon-to-Relay E2EE WSS Client Loop (`daemon` + `core-api`)
- **Risk Tier:** **A** (Remote E2EE transport, live revocation enforcement, RPC multiplexing)
- **Status:** `ready`
- **Scope:**
  - Connect `centerpieced` outbound to `relayd` over WSS for active QR/PIN pairing rooms and hourly-rotated per-device reconnect rooms (`core-e2ee`).
  - Route decrypted E2EE RPC frames cleanly into `core-api` handlers, drop live sockets in `<100ms` on device revocation, and verify end-to-end locally with `--local-relay` + headless E2EE client tests.

---

## Upcoming Milestones
- **Issue #5 (`v0.2`, Tier B):** CPU ONNX Speech (`core-audio`: Silero VAD + Parakeet TDT/Nemotron, `<=10s` pause cuts, ephemeral RAM, rule tidying) + 3-Stage Ephemeral-to-Consolidated Memory + Deduplicated Heartbeat & Redacted Push.
- **Issue #6 (`v0.3`, Tier A/B):** Tier 1 Native Connectors (Markdown, IMAP/JMAP, CalDAV, SimpleFIN, Health webhook) + Tier 2 Gated MCP Host (`core-mcp`, `<=4` tools/turn + 1-Tap Approval Queue).
