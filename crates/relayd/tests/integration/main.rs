//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

#[path = "../support/mod.rs"]
mod support;

mod evil_relay;
mod relay;
mod zero_knowledge;
