# Review Log & Scoreboard

Tracks cross-provider reviews, findings (reproduced vs. read), and resolutions.

| Issue / PR | Tier | Reviewers | Blockers Found | Status | Notes |
|---|---|---|---|---|---|
| Architecture Baseline | A | Gemini 4 Carbon (2 passes) | 6 footguns + 6 draft bugs caught pre-code | Locked | Incorporated into `docs/ARCHITECTURE.md` & `docs/DECISIONS.md` |
| Issue #2 (`core-types` + `core-store`, `8ba91e6` -> `1d671b9`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 3 in R1, 2 in R2 (all fixed & verified on Windows + WSL SQLCipher) | **MERGED (`b6c0cd0`)** | 32/32 tests green, 0 clippy warnings |
| Issue #1 (`core-e2ee` + `relayd`, `d95084bb` -> `83e07c0`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 0 Blockers, 4 Should-Fix (all fixed & 8/8 mutation checks verified) | **MERGED** | 83/83 tests + `wasm32-unknown-unknown` green, 0 clippy warnings |
| Issue #3 (`core-router`, `b8cbc04` -> `a9f9b10`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 4 in R1 (all fixed & verified by mutation checks) | **MERGED (`a1373a1`)** | 134/134 workspace tests green, 0 clippy warnings |
| Issue #4 (`core-api` + `daemon` + `apps/web`, `e95ffbe`) | B (Tier A auth rigor) | Gemini 4 Carbon high | 0 Blockers, 4 Should-Fix (all folded on merge: consent thread-state binding, `connect-src 'self'`, safe audit JSON parse, `.gitignore` secrets) | **MERGED (`577d528`)** | 161/161 workspace tests + Vite build + headless Chrome verified |
| Issue #5a (`core-heartbeat`, `58578a24` -> `d39a8aab`) | B (Tier A push rigor) | Claude Opus 5.5 high | 1 in R1 (overdue Health task domain leak), 0 in R2 (loopback `cloud_http` `.no_proxy()` folded on merge) | **MERGED (`b1dda3f`)** | 175/175 workspace tests + `HTTP_PROXY` loopback check green |
| Issue #4b (`core-api` + `daemon` E2EE WSS relay loop, `c84ea7d` -> `213a4d3`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 0 Blockers, 3 Should-Fix + 1 Note (all fixed with mutation-checked regression tests; Carbon re-check `APPROVE_WITH_NOTES`) | **MERGED (`26e380c`)** | 201/201 workspace tests + clippy green — **`v0.1` COMPLETE** |
| Issue #5b (`core-audio`, `abe716e` -> `78457bd`) | B | Claude Opus 5.5 high | 2 in R1 (end-anchored taint horizon, zero-realloc PCM buffer), 1 in R2 (lockstep 100ms chunk hold) — all fixed & mutation-verified (`APPROVE_WITH_NOTES`) | **MERGED (`4056803`)** | 232/232 workspace tests + clippy green; deferred WASAPI idle-silence adapter note |
| Issue #5c (`core-heartbeat` + `core-store` recurring scheduler, `5f4dd1a` -> `3176c37`) | B | Claude Opus 5.5 high | 1 in R1 (stale-snapshot write-back + CAS claim), 0 in R2 (SF-A catchup live re-read & SF-B unchanged-trigger preservation fixed + Planner diff verified) | **MERGED** | 258/258 workspace tests + clippy green; 3M+ DST zone steps verified |
