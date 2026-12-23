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

/// A plain SQLite connection to a store's file, past every check the store makes. The page key only
/// matters to a SQLCipher build; plain SQLite ignores the pragma.
fn raw_open(path: &std::path::Path, key: [u8; 32]) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).expect("raw open");
    conn.execute_batch(&core_store::StoreKey::from_bytes(key).to_sqlcipher_key_pragma())
        .expect("page key");
    conn
}
