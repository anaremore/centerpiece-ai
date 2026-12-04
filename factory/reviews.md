# Review Log & Scoreboard

Tracks cross-provider reviews, findings (reproduced vs. read), and resolutions.

| Issue / PR | Tier | Reviewers | Blockers Found | Status | Notes |
|---|---|---|---|---|---|
| Architecture Baseline | A | Gemini 4 Carbon (2 passes) | 6 footguns + 6 draft bugs caught pre-code | Locked | Incorporated into `docs/ARCHITECTURE.md` & `docs/DECISIONS.md` |
| Issue #2 (`core-types` + `core-store`, `8ba91e6`) | A | Claude Opus 5.5 high + Gemini 4 Carbon high | 3 (unencrypted SQLite pages, mutable domain/trust + AAD, unscoped `CloudConsentGrant`) + 7 Should-Fix | Round 1 Fixes In Flight | Sent single combined fix batch to implementer; fresh re-check required after fixes |
