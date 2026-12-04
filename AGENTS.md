# AGENTS.md — Software Factory Operating Contract

This repository (`anaremore/centerpiece-ai`) is operated as a disciplined, high-velocity **AI Software Factory**. Every agent working in this repo must follow these rules.

---

## 1. Roles
- **Owner (Human):** Sets priorities, product direction, UI look/feel, spending decisions, and when a public release ships.
- **Planner (Coordinator Agent):** Maintains `factory/queue.md` and `docs/ARCHITECTURE.md`, dispatches issues to worktrees, runs fresh cross-provider reviews, verifies final diffs and test outputs, merges green batches, and reports plainly to the Owner.
- **Implementers:** Own focused areas in isolated git worktrees. Write idiomatic code, adversarial/regression tests, and address all review findings in a single clean push per round.
- **Reviewers (Fresh Context, Zero Author History):** Receive only the diff, relevant files, and the review checklist — never the author's reasoning. Reviewers do not modify branches.

---

## 2. Core Engineering Principles (Non-Negotiable)
1. **Prior-Art & Proven Primitives First:** Before designing any subsystem, study best-in-class open source (Noise/PAKE/ML-KEM/Signal/Iroh, Chord, SQLCipher, Silero/Parakeet, ActivityWatch/Screenpipe, Home Assistant, Actual Budget, `rmcp`). Never roll custom cryptography or reinvent mature protocols.
2. **Enforce Security & Privacy in Code, Never Prompts:** Outbound network sinks (cloud LLMs, push relays, cloud MCPs) must accept only `CloudCleared<T>` from `TaintedContext<T>`.
3. **Measured vs. Read:** Always state explicitly what was **measured/reproduced** (with exact command output and commit hash), what was **only read**, and what was **not tested**. Never quote hashes or test results from memory.
4. **Tests Must Fail Without the Fix:** A passing test proves nothing unless it fails when the bug/invariant is broken. For Tier A security/concurrency work, include adversarial or property/fuzz tests.
5. **No Silent Workarounds:** If a tool, permission check, or security control blocks an action, stop and report it.
6. **Owner-Approval Boundaries:** Agents never spend money, download multi-GB models onto the owner's machine without asking, touch the owner's personal accounts/apps, or publish public GitHub Releases without an explicit yes. Never commit PII, API keys, tokens, or personal data.
7. **Easy Rebranding:** Never hardcode the working title ("Centerpiece") in Rust or TypeScript business logic. Always source display names, slugs, env prefixes, and bundle IDs from `brand.toml` (`core_types::APP_NAME`, `/api/v1/brand`).

---

## 3. Risk Tiers & Review Contract

Every issue and PR is assigned a Risk Tier before coding starts:

| Tier | Scope | Required Review Gate |
|---|---|---|
| **Tier A (High Risk)** | `core-e2ee`, `relayd`, auth/pairing, `TaintedContext`/privacy router, outbound sinks, SQLite encryption/migrations, MCP write-approval gates | Threat checklist + **2 fresh reviewers from different AI providers** (e.g., Gemini + Claude), plus re-check after fixes. Merges **alone** on green `main`. |
| **Tier B (Standard Product)** | Normal backend features, connectors, audio pipeline, PWA/UI views | **1 fresh outside reviewer** + Planner diff read. Merges in small green batches. |
| **Tier C (Low Risk)** | Docs, tests, scripts, tooling, refactors with no behavior change | Planner diff read + green checks. |

### Review Output Format
Every review classifies findings into:
- **Blocker** (must fix before merge)
- **Should-Fix** (fix unless explicitly deferred as a follow-up issue)
- **Note** (minor observation)

Each finding must include:
1. File and line range
2. Exact sequence of events that triggers it
3. Whether it was **reproduced** or **only read**

**Stop Rule:** An issue requiring an exotic or physically hostile setup becomes a documented limit in `docs/ARCHITECTURE.md` rather than triggering endless review rounds. If the same module fails review repeatedly, redesign it instead of layering patches.

---

## 4. Workflow & File-Based State
1. Every change starts from a written issue spec in `factory/queue.md` (and/or GitHub Issues).
2. Implement in a dedicated git worktree (`git worktree add ...`).
3. Run fast local checks (`cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, frontend `npm run build`) and quote actual output.
4. Log review outcomes and merge order in `factory/reviews.md` and `factory/queue.md`.
5. Keep `docs/ARCHITECTURE.md` and `docs/DECISIONS.md` updated whenever a contract changes.
