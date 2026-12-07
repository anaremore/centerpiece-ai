//! Every integration test of this crate in one binary, so that it is linked once instead of
//! once per file (Issue #36). Each module is one former `tests/*.rs` file, unchanged apart
//! from its imports. Tests that change the process environment keep their own binaries.

mod finance_import_tests;
mod imap_tests;
mod ingest_tests;
mod local_repo_tests;
mod protocol_connectors_tests;
