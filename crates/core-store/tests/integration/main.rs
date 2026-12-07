//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

mod chat_cards;
mod custom_views;
mod hardening;
mod pinned_messages;
mod profile_store;
mod sqlite_store_integration;
mod surface_eval;
mod thread_lifecycle;
mod usage_ledger;
