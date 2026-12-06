//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

mod api;
mod failover;
mod local_models;
mod passkey;
mod relay;
mod relay_settings;
mod semantic_recall;
mod session;
mod setup;
mod voice_detect;
mod wiring;
