# Review Log & Scoreboard

Tracks cross-provider reviews, findings (reproduced vs. read), and resolutions.

| Issue / PR | Tier | Reviewers | Blockers Found | Status | Notes |
|---|---|---|---|---|---|
| Architecture Baseline | A | Gemini 4 Carbon (2 passes) | 6 footguns + 6 draft bugs caught pre-code | Locked | Incorporated into `docs/ARCHITECTURE.md` & `docs/DECISIONS.md` |
| Issue #2 (`core-types` + `core-store`, `8ba91e6` -> `1d671b9`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 3 in R1, 2 in R2 (all fixed & verified on Windows + WSL SQLCipher) | **MERGED (`b6c0cd0`)** | 32/32 tests green, 0 clippy warnings |
| Issue #1 (`core-e2ee` + `relayd`, `d95084bb` -> `83e07c0`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 0 Blockers, 4 Should-Fix (all fixed & 8/8 mutation checks verified) | **MERGED** | 83/83 tests + `wasm32-unknown-unknown` green, 0 clippy warnings |
| Issue #3 (`core-router`, `b8cbc04`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 4 (redirect/proxy exfil, per-thread race, tag breakout, SSE BOM panic) + 4 Should-Fix | Round 1 Fixes In Flight | Sent single combined fix batch to implementer |
