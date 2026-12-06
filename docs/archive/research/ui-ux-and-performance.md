# UI/UX & Frontend Performance Design Study: Calm, Zero-Jank Personal AI OS

> **Scope:** Read-only UI/UX, design-system, and frontend performance study across [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md), [apps/web/](../../../apps/web/package.json), [docs/mockups/setup-wizard.html](../../../docs/mockups/setup-wizard.html), and [docs/mockups/pwa-workspace.html](../../../docs/mockups/pwa-workspace.html).  
> **Core Thesis:** **Calm Instrument, Not AI Cockpit.** A personal AI OS that touches health, finances, voice notes, and home state must feel like a high-precision physical instrument (Braun / Linear / Tailscale / Obsidian) — **quiet when safe, tactile and zero-latency under the fingers, and unmistakable the instant data crosses a machine or trust boundary.**

---

## 0. Epistemic Grounding (Measured vs. Read)

Per [AGENTS.md](../../../AGENTS.md#L15-L18) §2.3:
- **Measured locally at `HEAD = 577d528052df6a656913b580e8d1af7fa2a81658`** (`git status --short` showed only pre-existing untracked `?? docs/mockups/`; zero workspace files were created or modified):
  - **Production bundle sizes ([apps/web/dist/assets/](../../../apps/web/vite.config.ts#L50-L55)):**
    - `index-Dsk0ZLcx.js`: `273,251 B` raw → **`86,438 B` (`84.4 KiB`) gzip**
    - `index-CSkstH3I.css`: `22,842 B` raw → **`5,744 B` (`5.6 KiB`) gzip**
    - **Total core JS + CSS:** **`92,182 B` (`90.0 KiB`) gzip** (`29.9 KiB` headroom below `< 120 KiB` gzip budget)
    - **Self-hosted Latin subset variable fonts:** `geist-latin-wght-normal` (`29,400 B` `.woff2`) + `geist-mono-latin-wght-normal` (`23,128 B` `.woff2`) = `52,528 B` (`51.3 KiB`), zero external CDN calls.
  - **Rendered headless browser inspection (`html_preview`):**
    - [setup-wizard.html](../../../docs/mockups/setup-wizard.html) at `780px` dark (`contentHeight: 780px`, `0` console errors)
    - [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html) at `840px` light (`contentHeight: 843px`, `0` console errors) and `390px` dark (`contentHeight: 1294px`, `0` console errors — which exposed a real `@media (max-width: 620px)` navigation fallback bug documented in §3.2).
- **Read:** All source files in [apps/web/src/](../../../apps/web/src/App.tsx), [vite.config.ts](../../../apps/web/vite.config.ts), [brand.toml](../../../brand.toml), [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md), [docs/research/README.md](../../../docs/archive/research/README.md), [docs/research/extensibility.md](../../../docs/archive/research/extensibility.md), [setup-wizard.html](../../../docs/mockups/setup-wizard.html#L1-L1445), and [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L1-L1508).
- **Not tested:** Live frame-time profiling against a 140 tok/s `llama-server` SSE stream, physical iOS/Android Capacitor WebView keyboard/safe-area transitions, or VoiceOver/TalkBack screen-reader traversal.

---

## 1. Best-in-Class Open-Source UI/UX Inspiration (Borrow vs. Avoid)

### 1.1 Pattern Matrix Across Reference Open-Source Projects

| Category & Project | What Makes It Best-in-Class (Borrow Directly) | Traps & Anti-Patterns (Strictly Avoid) | Concrete Translation to Our UI |
|---|---|---|---|
| **Actual Budget** *(Local-first SQLite)* | Instant optimistic ledger mutations (`0ms` perceived write), strict `tabular-nums` column alignment, quiet sync/encryption pill that only speaks up on conflict/error. | Dense desktop-only multi-column tables that require horizontal scrolling on phones. | Optimistic local cache updates for Tasks/Policy/Approvals; right-aligned `tabular-nums` mono currency/metrics; collapse secondary columns cleanly on `<768px` ([DataTable.tsx](../../../apps/web/src/components/DataTable.tsx#L27-L29)). |
| **Obsidian** *(Local Vault & Malleability)* | Warm, low-glare reading surfaces; durable local ownership feel; universal `Cmd/Ctrl+K` command palette as the primary nervous system; progressive disclosure. | "Settings modal labyrinth" (dozens of toggles) and un-sandboxed community CSS/JS plugins causing layout jank. | Warm-graphite surfaces, `Cmd/Ctrl+K` launcher, and closed declarative `SurfaceSpec` primitives ([extensibility.md](../../../docs/archive/research/extensibility.md#L77-L88)) — never arbitrary plugin CSS. |
| **Home Assistant + Mushroom Cards** | Mushroom fixed default Lovelace by enforcing soft squircle tiles, 1-metric-per-card restraint, neutral `Off` states, and state color **only when active/anomalous**. HA's **Automation Traces** build deep trust. | Default Lovelace "wall-of-switches" cockpit sprawl; raw entity IDs (`sensor.bedroom_2`) leaking into titles. | Keep idle sensors (`Off`) muted neutral; light up emerald/amber only for active capture or anomalies; hide Rust struct/table identifiers behind human labels. |
| **Tailscale Admin** *(Zero-Config Crypto UX)* | The gold standard for making hardcore crypto (WireGuard keys, DERP relay vs. direct P2P, key expiry, instant node revocation) feel calm, plain-English, and human. | Never screams `ChaCha20-Poly1305` on every screen; technical packet/key metadata lives one click deeper. | Device rows show `iPhone 16 Pro · Direct LAN (3ms)` or `Relayed (E2EE)` + `Last seen` + 1-tap `Revoke`, tucking `Ed25519` fingerprints & `ML-KEM-768` into an expandable detail row. |
| **Zed Agent Panel** *(120fps AI + Diffs)* | Sub-frame responsiveness, **inline unified diff cards** with keyboard-bound `Approve` / `Reject` / `Edit`, and compact `@context` pills with token counts. | IDE multi-pane chrome that overwhelms non-coding daily workflows. | Model both `pending_approvals` (`EffectClass::Mutating`) and `AskBeforeCloud` consent directly on Zed's crisp inline diff/gate card with single-keystroke shortcuts (`⌘↵` / `Esc`). |
| **Jan (`janhq/jan`)** *(Local Model Fit)* | Best-in-class hardware transparency: visual GPU VRAM fit bar ("16.4 / 24 GB — Fits comfortably"), quantization badge, and tok/s expectations during model pick. | Exposing `top_p`, `repeat_penalty`, `min_p`, and context sliders in daily chat sidebars. | Keep VRAM fit bar strictly in First-Run Setup ([setup-wizard.html](../../../docs/mockups/setup-wizard.html#L942-L969)) and Settings; keep daily Chat model picker to 3 plain choices (`Auto`, `Local`, `Cloud`). |
| **Open WebUI / LobeChat / LibreChat** | Clean citation chips, conversation branching (`+ New Clean Chat`), mobile PWA responsiveness (LobeChat), MCP tool status indicators (LibreChat). | **#1 Cautionary Tale:** Composer toolbars with 12+ tiny icons, megabyte JS bundles (`antd` + `shiki` + `mermaid` + `katex` loaded eagerly), and mid-thread model switching that silently leaks prior private turns to cloud APIs. | Minimal 3-control composer (`Domain`, `Route`, `Mic/Send`); server-enforced `locked_local` thread badge + 1-click `+ New Clean Chat` fork ([Chat.tsx](../../../apps/web/src/views/Chat.tsx#L190-L193)). |
| **Raycast + Plane / Twenty + Radix / Base UI** | Strict 4-step monochrome surface elevation (`bg` → `panel` → `raised` → `floating`), `1px` hairlines, roving-tabindex keyboard ergonomics, accessible unstyled dialog/drawer primitives. | B2B 11px dense table rows and `26px` buttons exported unchanged onto touchscreens. | Keep crisp desktop density on `md:` (`36px` controls) while enforcing `44px+` (`min-h-11`) touch targets and bottom sheets below `768px`. |

### 1.2 The #1 Mistake Open-Source AI Dashboards Make — And How We Beat It
Most open-source AI dashboards suffer from **Cockpit Syndrome**:
1. **Visual Noise:** Every card wears 4–6 colored pills (`Model`, `Quantization`, `Tokens`, `Latency`, `RAG`, `Tool`, `Encrypted`), training users' eyes to ignore *all* badges — including real security warnings.
2. **Developer Ego Copy:** UI chrome recites internal implementation details (`EffectClass::Mutating`, `SQLCipher`, `SSE`, `sqlite-vec`) instead of user outcomes.
3. **Main-Thread Thrashing:** Appending each SSE token into top-level React state and re-running `react-markdown` over the entire message history at 80+ tok/s drops frames, spikes mobile battery, and breaks scroll anchoring.

**Our Counter-Principle ("Ambient Calm, Boundary Clarity"):**
- **Silence = Local & Safe.** Because local-first encryption is our baseline invariant, local cards should look like calm editorial paper/slate — *not* wear neon green security stickers on every paragraph.
- **Color Speaks Only for Data Egress & Risk.** Preserve the exact law already written in [apps/web/src/index.css](../../../apps/web/src/index.css#L5-L6): *"Colour carries one meaning here: where data may go. Green stays on this machine, blue leaves it, amber asks first. Everything else is neutral."*

---

## 2. Architecture for Best-in-Class Performance & UIX (`apps/web` + Capacitor)

### 2.1 Sub-16ms Streaming & Zero Jank (Fixing Current Bottlenecks in `Chat.tsx`)

**Diagnosis of current [Chat.tsx](../../../apps/web/src/views/Chat.tsx#L136-L140) & [Chat.tsx](../../../apps/web/src/views/Chat.tsx#L248-L283):**
1. **Full-Tree Token Re-renders:** Every SSE `delta` invokes `setTurn(current => ({ ...current, answer: current.answer + event.data.text }))` on the root `<Chat>` component ([Chat.tsx](../../../apps/web/src/views/Chat.tsx#L136-L140)). At 60–142 tok/s, React re-renders `<aside>` (all threads), `<header>`, `<PrivacyPill>`, every historical `<Bubble>` (none are `memo`ized), and `<Composer>` on every single token.
2. **Forced Synchronous Layout Reflow per Token:** `<Transcript length={messages.length + (turn ? 1 + turn.answer.length : 0)}>` ([Chat.tsx](../../../apps/web/src/views/Chat.tsx#L248)) runs `box.current?.scrollTo({ top: box.current.scrollHeight })` inside `useEffect` ([Chat.tsx](../../../apps/web/src/views/Chat.tsx#L379-L381)) on every delta, forcing browser layout recalculation (`scrollHeight`) up to 140 times/sec.
3. **Plaintext-Only Bubbles Today, Bundle Trap Tomorrow:** `<Bubble>` currently uses `whitespace-pre-wrap` ([Chat.tsx](../../../apps/web/src/views/Chat.tsx#L406)). Dropping in naive `react-markdown` + `rehype-highlight` later would both blow the `< 120 KiB` bundle budget and cause $O(N^2)$ token re-parsing jank.

**Target Sub-16ms Streaming Pipeline:**
1. **Isolated `StreamStore` + `requestAnimationFrame` Batching (`useSyncExternalStore`):**
   - Accumulate SSE `delta` chunks inside a plain mutable class/ref (`streamBuffer.append(chunk)`), scheduling at most **one** `requestAnimationFrame` notification per display frame (`16.6ms` @ 60Hz / `8.3ms` @ 120Hz).
   - Subscribe **only** the leaf `<StreamingAssistantBubble store={streamStore} />` via `useSyncExternalStore`. Root `<Chat>`, `<ThreadSidebar>`, `<MessageHistory>` (`React.memo`), and `<Composer>` re-render **0 times** while streaming.
2. **Block-Settled Incremental Markdown (Zero XSS, `~14 KiB` Gzip Total):**
   - Run a tiny ~1.5 KiB tail-healer (`remend` pattern: auto-closes open ```` ``` ```` fences, `**`, and `` ` `` on the active frontier) → lex top-level blocks with `marked.lexer()` (~11 KiB gzip).
   - All completed blocks `blocks.slice(0, -1)` render through `<MemoBlock key={idx} raw={block.raw} />` (`React.memo` comparing `prev.raw === next.raw`). Only the active final block `blocks.at(-1)` reconciles on each animation frame — turning $O(N^2)$ Markdown parsing into **$O(1)$ per frame** even on 4,000-token answers.
   - Map AST tokens directly to React elements (**never** `dangerouslySetInnerHTML`), guaranteeing `UntrustedExternal` email/web summaries can never inject DOM XSS or external `<img>` beacons. Use `sugar-high` (~1.5 KiB gzip) or lazy-imported code highlighting so cold-load JS stays tiny.
3. **Zero-CLS Scroll Anchoring:**
   - Replace per-token `scrollTo(scrollHeight)` with CSS `overflow-anchor: auto` on a bottom sentinel `<div>` plus a `ResizeObserver` on the active turn container that calls `scrollTop = scrollHeight` inside `rAF` **only** while `isPinnedToBottom` is `true` (and pauses immediately if the user scrolls up ≥32px, showing a quiet floating `↓ Jump to live` pill).
   - Reserve explicit `min-height` (`min-h-[88px]`) on `ConsentCard` and `ApprovalCard` transitions so inline gates never jump the composer (`CLS = 0.00`).

### 2.2 Instant Feel (`0ms` Nav, Optimistic Mutations, Virtualization & `< 120 KiB` Budget)

**Diagnosis of current [App.tsx](../../../apps/web/src/App.tsx#L98-L105), [hooks.ts](../../../apps/web/src/hooks.ts#L11-L62), [TasksMemory.tsx](../../../apps/web/src/views/TasksMemory.tsx#L44-L62), & [Privacy.tsx](../../../apps/web/src/views/Privacy.tsx#L137-L160):**
- Switching away from `Pulse`, `Tasks & Memory`, or `Privacy` unmounts the view (`App.tsx:100-102`), destroying `useResource` state (`hooks.ts:12`) and flashing `"Loading…"` ([DataTable.tsx](../../../apps/web/src/components/DataTable.tsx#L58-L63)) every time the user returns.
- Checking a single task (`TasksMemory.tsx:44-49, 61`) or changing one domain's policy (`Privacy.tsx:137-142, 154`) sets `action.busy = true`, **disabling every checkbox/fieldset on the page** until a round-trip write + full list reload completes.

**Target Instant-Feel Architecture:**
1. **Stale-While-Revalidate (SWR) In-Memory Cache (`< 60` LOC in `hooks.ts`):**
   - Back `useResource(key, fetcher)` with a module-level `Map<string, { data, updatedAt, subscribers }>` (cleared on `signOut()`). Navigating between `Pulse ↔ Memory ↔ Privacy` paints cached data in **`0ms`** and revalidates quietly in the background without ever flashing `"Loading…"`.
2. **Optimistic Mutations with Per-Item Rollback:**
   - Add `mutateOptimistic(key, updater, commitFn)`:
     - **Task toggle:** Flips `task.status` immediately (`0ms`), tracks `pendingIds: Set<string>` per row (never locking the whole table), and rolls back with an `ErrorNote` toast only on HTTP failure.
     - **Domain policy switch:** Updates the segmented control in `0ms` and coalesces rapid clicks via `AbortController` + latest-wins `PUT /privacy/policy`.
     - **1-Tap MCP Approval:** Collapses the card into a `✓ Dispatched` receipt in `0ms` while the daemon executes the gated action.
3. **Virtualized Lists & Audit Tables (`@tanstack/react-virtual`, `~2.5 KiB` gzip):**
   - Keep `<DataTable>` and `<Timeline>` API-compatible, switching to row virtualization once `rows.length > 50`. `audit_events` (`Privacy.tsx:119`), `memories` (`TasksMemory.tsx:197`), and `tasks` (`limit: 500`) maintain `< 40` live DOM nodes and 120fps scrolling across 10,000+ entries.
4. **Hard Bundle & Font Budget (`< 120 KiB` Gzip Core Enforced at Build Time):**

   | Layer / Asset | Current Measured Gzip | Post-Upgrade Target Gzip | Notes |
   |---|---:|---:|---|
   | React 19 + App Views + Tailwind v4 CSS | `90.0 KiB` (`84.4` JS + `5.6` CSS) | `91.5 KiB` | Already built & measured in `apps/web/dist/assets/` |
   | Streaming Markdown (`marked` + tail healer + `sugar-high`) | `0 KiB` (plain text today) | `+13.5 KiB` | Zero `rehype`/`shiki` bloat; React-element safe |
   | `@tanstack/react-virtual` | `0 KiB` | `+2.5 KiB` | Virtualizes Audit, Tasks, Memories, long Chats |
   | Native `<dialog>` `Cmd+K` Palette + Bottom Sheet | `0 KiB` | `+1.5 KiB` | Uses HTML `<dialog>` + CSS transitions (no heavy library) |
   | **Total Core JS + CSS Budget** | **`90.0 KiB`** | **`~109.0 KiB`** | **Enforce `< 120 KiB` hard fail in `vite.config.ts` `generateBundle`** |
   | Self-hosted Geist + Geist Mono (Latin `.woff2`) | `51.3 KiB` (`29.4` + `21.9`) | `51.3 KiB` | Add `<link rel="preload" as="font" crossorigin>` for Geist Latin in `index.html` |

5. **Universal `Cmd/Ctrl+K` Command Palette:**
   - Built on native `<dialog>` (`showModal()` gives top-layer rendering, focus trap, and `Escape` close for free in 0 KB of dependencies).
   - Instant actions: Jump to `Pulse` / `Chat` / `Memory` / `Privacy`, `+ New Clean Chat`, `Quick Add Task`, `Search Memories (FTS5)`, `Pause Sensors 1h`, `Forget Last 15m`, `Pair Phone (QR)`, and `Emergency Revoke All Devices`.

### 2.3 Mobile Thumb-Zone Ergonomics (Capacitor iOS & Android)
1. **Bottom Navigation + Dedicated 1-Tap Voice Capture:**
   - Keep `App.tsx`'s responsive split (`md:w-56` left rail on desktop; `order-last` sticky bottom bar with `pb-[env(safe-area-inset-bottom)]` on mobile, [App.tsx](../../../apps/web/src/App.tsx#L58-L60)).
   - Add a **5th center or floating right-thumb Quick-Capture / Mic pill** (`min-h-12 min-w-12`) on mobile that starts local Opus + on-device VAD voice capture on 1 tap (or press-and-hold), queuing encrypted into the native Keychain/Keystore outbox when offline ([docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md#L164) §9).
2. **Bottom-Sheet Drawers for High-Stakes Decisions:**
   - On `<768px`, render `AskBeforeCloud` consent gates, `EffectClass::Mutating` approval diffs, and QR/PIN pairing inside a **bottom-anchored `<dialog>` sheet** (`rounded-t-2xl`, `pb-[calc(1rem+env(safe-area-inset-bottom))]`, swipe/backdrop dismiss) so `[Keep Local]` / `[Approve]` sit directly under the user's thumb.
3. **Strict `44×44px` Touch Floor & Destructive Separation:**
   - Upgrade mobile interactive rows, segmented policy radios ([Privacy.tsx](../../../apps/web/src/views/Privacy.tsx#L219)), and action buttons from `min-h-9` (`36px`) / `btn-sm` (`26px`) to `max-md:min-h-11` (`44px`).
   - Never place `Approve` and `Reject` adjacent with an `8px` gap on mobile: stack primary actions (`[Approve]` full-width or right-aligned, `[Edit]` neutral, `[Reject]` separated left or ghost-destructive).
4. **Viewport & Haptics Polish:**
   - Add `interactive-widget=resizes-content` to `<meta name="viewport">` in [index.html](../../../apps/web/index.html#L5) so soft keyboards smoothly lift `<Composer>` without scrolling the header off-screen. Trigger light native haptics on task completion/approval and warning haptics on `Revoke` / `Forget Last 15m`.

### 2.4 The Visual Language of Privacy (Zero "Christmas-Tree" Syndrome)

Because data carries **two orthogonal axes** (`DomainPolicy` = *where it may go* and `TrustTaint` = *who authored it*, [docs/ARCHITECTURE.md](../../../docs/ARCHITECTURE.md#L108-L120) §5), encoding both axes with colored pill badges guarantees visual chaos. Instead, map them to **two distinct visual channels**:

| Axis & State | Visual Channel | Exact UI Treatment | Anti-Noise Rule |
|---|---|---|---|
| **`LocalOnly`** *(Axis 1: Egress)* | **Ambient Container Lock** (`--local` emerald) | Shown **once** on the active Chat header (`🔒 Local · Privacy locked`) or Settings matrix. | **Never** stamp green `🔒 LocalOnly` badges on every child card inside an already-local view (`Pulse`, `Memories`). Silence = Local. |
| **`AskBeforeCloud`** *(Axis 1: Egress)* | **Amber Gate** (`--ask` amber) | Quiet neutral label at rest; lights up with an **amber hairline + cost estimate (`~$0.003`)** *only* when an inline consent decision or approval is waiting. | Once resolved, collapses into a quiet 1-line receipt (`✓ Allowed once · $0.003` or `✓ Kept local`). |
| **`CloudAllowed` / Cloud Turn** *(Axis 1: Egress)* | **Cobalt Shift** (`--cloud` blue) | Chat header pill shifts to `☁ Cloud · Claude Sonnet` (`--cloud`), and cloud-generated assistant turns show a subtle blue model footnote + left hairline. | Makes leaving the machine visually unmistakable without scolding the user with red error styling when they chose Cloud intentionally. |
| **`TrustedUser`** *(Axis 2: Provenance)* | **Default Solid Surface** | Standard solid `1px` border (`--line`), **zero provenance badge**. | Delete `<Badge>From you</Badge>` ([ui.tsx](../../../apps/web/src/components/ui.tsx#L30-L32)) — user-authored is the silent default! |
| **`UntrustedExternal`** *(Axis 2: Provenance)* | **Structural Border + Footnote** *(no competing hue at rest)* | **Dashed `1px` border** (`border-dashed border-line`) + compact monochrome provenance tag (`↗ External · Email`). Escalates to an **amber callout banner** *only* when triggering a `Mutating` approval or cloud prompt. | Preserves `LocalOnly` + `UntrustedExternal` clarity (e.g., Screen OCR, Android Notifications) without mixing green and yellow pills on the same item. |

---

## 3. Candid Critique of Current Draft Mockups

### 3.1 What Is Already Great (Preserve in Production)
1. **Warm Editorial Surface Hierarchy:** The warm stone/paper light mode (`#f6f5f1` / `#ffffff`) and warm obsidian dark mode (`#181817` / `#21211f`) in [setup-wizard.html](../../../docs/mockups/setup-wizard.html#L10-L58) and [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L10-L60) feel noticeably calmer, warmer, and more consumer-flagship than typical cold dev-dashboard UIs.
2. **Hardware + VRAM Fit Bar ([setup-wizard.html](../../../docs/mockups/setup-wizard.html#L942-L969), [:1014-1025](../../../docs/mockups/setup-wizard.html#L1014-L1025)):** Showing `LLM: 16.4 GB · Audio: 0 GB (CPU ONNX)` on a live bar immediately sells *why* local speech won't starve GPU headroom.
3. **Explicit "Sent vs. Stripped" Consent Receipt ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L1018-L1034)):** Showing both `• Sending: 2 Email bodies (~$0.003)` **and** `• Kept on this machine: Yesterday's Voice Memo (Audio)` is category-defining privacy UX — it proves `CloudCleared<T>` tangibly at the moment of doubt.
4. **Unified Diff Approval Card ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L896-L934)):** Grouping the CalDAV shift + JMAP email reply into one scannable `- / +` diff with inline `Edit` is vastly superior to raw JSON tool-argument modals.
5. **Malleable View Tweak + `Rev #` Rollback ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L1199-L1320)):** Nail-on-the-head demonstration of `v0.5` declarative `SurfaceSpec` composition without iframes.

### 3.2 Honest Critique: What Feels Generic, Dense, or Broken
1. **Internal Rust & SQL Jargon Leaking Into Human UI ("Architecture-Doc Leakage"):**
   - Primary cards expose raw compiler/database identifiers: `CORE-MCP · EFFECTCLASS::MUTATING` ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L900)), `PAUSED IN PENDING_APPROVALS` ([:927](../../../docs/mockups/pwa-workspace.html#L927)), `CloudCleared<T> Gate` ([:1021](../../../docs/mockups/pwa-workspace.html#L1021)), `<context_data trust="untrusted">` ([:1027](../../../docs/mockups/pwa-workspace.html#L1027)), `SQLCipher · audit_events` ([:1176](../../../docs/mockups/pwa-workspace.html#L1176)), `v1_health_daily ⋈ v1_transactions` ([:1215](../../../docs/mockups/pwa-workspace.html#L1215)), `MetricCard · Weekly Volume` ([:1229](../../../docs/mockups/pwa-workspace.html#L1229)), and `seq #00001` ([setup-wizard.html](../../../docs/mockups/setup-wizard.html#L1264)). It reads like an engineering demo for reviewers rather than a product you live in every morning.
2. **Badge Confetti on Screen 1 ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L875-L981)):**
   - The `Pulse` screen renders **12 pill badges** in a single `843px`-tall frame, including four separate green `🔒` pills even though the entire Pulse synthesis is local. Every card shouting `🔒 LocalOnly` dilutes the amber `1-Tap Approval` card right beside it.
3. **Confirmed Mobile Layout & Ergonomic Bugs (`390px` Headless Render):**
   - **Broken Real-Viewport Mobile Nav ([pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L759-L799)):** `.mobile-dock` only activates when JS toggles `.mobile-preview`. On an actual `390px` mobile screen (`@media (max-width: 620px)` at `:781`), `.viewport-switch` hides, `.mobile-dock` remains `display: none`, and `.nav-tabs` collapses into a **2×2 top button grid** completely out of thumb reach. Even inside `.mobile-preview`, `.mobile-dock` sits statically at the bottom of a `1,294px` scrolling flow instead of sticky/fixed to the bottom safe area.
   - **Undersized Touch Targets:** `.btn-sm` (`padding: 4px 9px`, ~`25px` tall at [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L473-L477)) and `.domain-chip` (`padding: 5px 9px`, ~`28px` tall at [setup-wizard.html](../../../docs/mockups/setup-wizard.html#L533-L548)) fail Apple/Android `44px` touch minimums, and `Approve` / `Edit` / `Reject` sit `8px` apart ([:922-926](../../../docs/mockups/pwa-workspace.html#L922-L926)).
4. **Awkward One-Way Domain Cycling & Missing Cloud Setup in Step 2 ([setup-wizard.html](../../../docs/mockups/setup-wizard.html#L1332-L1337)):**
   - Clicking a domain chip cycles `Local → Ask → Cloud → Local` (`cycleDomain`). Moving `Notes` from `Ask Before Cloud` to `Local Only` forces the user to click it *into `Cloud Allowed` first* — a jarring anti-pattern in a privacy wizard! Additionally, the wizard has no optional step/drawer to either paste a Cloud API key or explicitly choose **"100% Local (No Cloud Providers)"**.
5. **Shell, Palette, & Branding Drift vs. `apps/web`:**
   - [apps/web/src/App.tsx](../../../apps/web/src/App.tsx#L11-L16) uses a full-height app shell (`Pulse | Chat | Tasks & Memory | Privacy & Devices`) with cool green-tinted dark tokens ([index.css](../../../apps/web/src/index.css#L9-L19)) and sources names from [brand.toml](../../../brand.toml), whereas [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html#L95-L103) uses a centered `820px` boxed card, omits `Tasks & Memory`, and hardcodes `"Centerpiece"` and `centerpiece.local` ([AGENTS.md](../../../AGENTS.md#L21) §2.7).

---

## 4. Top 5 Upgrades to Reach Flagship Product Design

### Upgrade 1: Unify the Design Tokens — *Warm Graphite Surfaces + Bundled Geist + Strict Tri-Color Semantics*
Adopt the mockups' warm, tactile stone neutrals (eliminating `apps/web`'s slightly cold terminal-green tint) while keeping `apps/web`'s self-hosted **Geist Variable / Geist Mono Variable** and strict 3-hue privacy semantics in [apps/web/src/index.css](../../../apps/web/src/index.css):

```css
/* Unified Flagship Token Palette (WCAG AA+ verified) */
:root {
  color-scheme: dark;
  --bg:     #111110; /* Warm obsidian canvas */
  --panel:  #181816; /* Primary surface / sidebar */
  --raised: #22221f; /* Hover / input well / secondary badge */
  --float:  #292926; /* Command palette / bottom sheet */
  --line:   #2e2e2b; /* 1px crisp hairline */
  --text:   #ededeb; /* Warm off-white primary copy */
  --muted:  #9a9992; /* Secondary metadata */
  --local:  #4cc38a; /* Stays on this machine */
  --ask:    #f0b45b; /* Paused — needs your 1-tap decision */
  --cloud:  #7cb0ff; /* Leaves this machine */
  --danger: #f07575; /* Destructive / revoke / blocked */
}
@media (prefers-color-scheme: light) {
  :root {
    color-scheme: light;
    --bg:     #f6f5f1; /* Warm archival paper */
    --panel:  #ffffff; /* Crisp elevated card */
    --raised: #edece6; /* Tactile inset well */
    --float:  #ffffff;
    --line:   #dfddd5;
    --text:   #161615;
    --muted:  #65645e;
    --local:  #117a4c;
    --ask:    #995c00;
    --cloud:  #1d5bbf;
    --danger: #bf2e3b;
  }
}
```

### Upgrade 2: Replace Developer Jargon with *"Human Outcome First, Proof One Click Deep"*
Rewrite every visible eyebrow/caption across mockups and views so non-cryptographer humans feel calm while security auditors still get exact technical truth inside a collapsible `[Inspect proof]` drawer:
- `CORE-MCP · EFFECTCLASS::MUTATING` → **`Needs your approval · Calendar & Email`** *(with expandable technical detail: `Tool: jmap.send_email · Trigger: external email`)*
- `CloudCleared<T> Gate` / `<context_data trust="untrusted">` → **`Nothing sent yet · Voice memo stripped automatically`**
- `MetricCard · Weekly Volume` → **`Weekly Volume`** (never print React component names as user-visible eyebrows!).
- Template all brand strings in static mockups/docs via a single top-of-script `BRAND` constant mirroring [brand.toml](../../../brand.toml) (`display_name`, `daemon_name`, `default_domain`).

### Upgrade 3: Enforce the *"Silence = Local"* Badge Diet & Dashed External Provenance
Cut pill count per screen by **65–70%**:
- Remove `🔒 LocalOnly` pills from child cards inside `Pulse`, `Tasks`, and `Memories` (keep a single quiet `🔒 All local` status in the shell rail/header).
- Remove `<Badge>From you</Badge>` in [ui.tsx](../../../apps/web/src/components/ui.tsx#L30-L35); style `UntrustedExternal` items with a `1px` dashed border + `↗ External` muted tag, reserving amber fills strictly for active `AskBeforeCloud` and `Pending Approval` cards.

### Upgrade 4: True Responsive Shell (`Left Rail` ↔ `Sticky Bottom Bar + 1-Tap Voice + Bottom Sheets`)
Align [pwa-workspace.html](../../../docs/mockups/pwa-workspace.html) and [App.tsx](../../../apps/web/src/App.tsx) on one canonical layout:
- **Navigation (`5` destinations as `v0.5` lands, `4` in `v0.1`):** `Pulse` (with live pending-approval count dot), `Chat`, `Tasks & Memory`, `Views` (`v0.5`), and `Privacy & Devices` — plus a persistent 1-tap **Voice / Quick Capture** button and `⌘K` search trigger in the rail/bottom bar.
- **Fix Mobile Viewport CSS:** Drive bottom dock visibility via `@media (max-width: 767px)` with `position: sticky; bottom: 0; padding-bottom: env(safe-area-inset-bottom)`, enforce `min-h-11` (`44px`) touch targets on mobile, and present mobile `ConsentCard` / `ApprovalCard` as bottom-sheet drawers.
- **Fix Setup Wizard Step 2:** Replace cycle-on-click chips with explicit 3-way segmented radios per domain (matching [Privacy.tsx](../../../apps/web/src/views/Privacy.tsx#L202-L237)) plus quick presets (`Strict Local`, `Balanced Default`) and an optional `"Configure Cloud Provider (or stay 100% Local)"` toggle.

### Upgrade 5: Land the 4-Piece Frontend Performance Spine in `apps/web`
Before adding rich Markdown or `v0.3` approval queues to [apps/web/](../../../apps/web/package.json), implement:
1. `rAF`-coalesced `StreamStore` + `React.memo` historical bubbles + `marked.lexer` block-memoized Markdown in [Chat.tsx](../../../apps/web/src/views/Chat.tsx#L124-L166).
2. Module-scoped SWR cache + per-row optimistic mutations in [hooks.ts](../../../apps/web/src/hooks.ts#L11-L62).
3. `@tanstack/react-virtual` integration in [DataTable.tsx](../../../apps/web/src/components/DataTable.tsx) and [Timeline.tsx](../../../apps/web/src/components/Timeline.tsx).
4. Native `<dialog>` `Cmd/Ctrl+K` command palette + Vite `generateBundle` `< 120 KiB` gzip budget assertion in [vite.config.ts](../../../apps/web/vite.config.ts#L50-L55) + `<link rel="preload">` for Geist Latin `.woff2` in [index.html](../../../apps/web/index.html#L10).