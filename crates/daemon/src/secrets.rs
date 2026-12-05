//! Secrets that have to exist before the encrypted vault can be opened, kept in owner-only files.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use anyhow::{bail, ensure, Context};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_store::{LocalSessionStore, SecretVaultStore, StoreKey};
use sha2::{Digest, Sha256};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

/// Random 32 bytes as text, usable in a header or a file.
pub fn random_secret() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(bytes.as_mut());
    Zeroizing::new(Base64UrlUnpadded::encode_string(bytes.as_ref()))
}

pub fn read_secret(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let raw = Zeroizing::new(
        fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?,
    );
    let secret = raw.trim();
    ensure!(!secret.is_empty(), "{} is empty", path.display());
    Ok(Zeroizing::new(secret.to_owned()))
}

/// Creates `path`, readable by the owner only. Fails if it exists.
///
/// Windows has no mode bits; there the file inherits the access list of the user's profile folder.
pub fn create_secret(path: &Path, secret: &str) -> anyhow::Result<()> {
    ensure!(!path.exists(), "{} exists", path.display());
    write_new_file(path, secret.as_bytes(), false)
}

/// Writes `bytes` to a new owner-only file; an existing one is replaced only if `replace`.
pub fn write_new_file(path: &Path, bytes: &[u8], replace: bool) -> anyhow::Result<()> {
    if path.exists() {
        ensure!(replace, "{} exists; pass --force to replace it", path.display());
        fs::remove_file(path).with_context(|| format!("cannot replace {}", path.display()))?;
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Like [`create_secret`], but replaces an existing file instead of reusing its permissions.
pub fn replace_secret(path: &Path, secret: &str) -> anyhow::Result<()> {
    match fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
            Err(err).with_context(|| format!("cannot replace {}", path.display()))
        }
        _ => create_secret(path, secret),
    }
}

pub fn read_master_key(path: &Path) -> anyhow::Result<StoreKey> {
    let text = read_secret(path)?;
    let mut key = Zeroizing::new([0u8; 32]);
    match Base64UrlUnpadded::decode(&*text, key.as_mut()) {
        Ok(bytes) if bytes.len() == 32 => Ok(StoreKey::from_bytes(*key)),
        _ => bail!("{} does not contain a 32-byte base64url key", path.display()),
    }
}

/// Reads the master key, or creates it along with a new database.
///
/// A missing key next to an existing database is an error: a new key could not open that database.
pub fn open_master_key(path: &Path, database: &Path) -> anyhow::Result<StoreKey> {
    if !path.exists() {
        ensure!(
            !database.exists(),
            "the master key {} is missing, but {} was encrypted with it; restore the key file",
            path.display(),
            database.display()
        );
        create_secret(path, &random_secret())?;
    }
    read_master_key(path)
}

/// Whether the bootstrap token file was kept or written anew.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenOrigin {
    Reused,
    Created,
    Rotated,
}

/// Reads the generated bootstrap token, or creates it if it is missing or unusable. It stays the
/// same across restarts, so that scripts and `<daemon> open` keep working; `rotate` replaces it.
pub fn open_bootstrap_token(
    path: &Path,
    rotate: bool,
) -> anyhow::Result<(Zeroizing<String>, TokenOrigin)> {
    if !rotate {
        match fs::read_to_string(path) {
            Ok(raw) => {
                let raw = Zeroizing::new(raw);
                let token = raw.trim();
                if usable_token(token) {
                    return Ok((Zeroizing::new(token.to_owned()), TokenOrigin::Reused));
                }
                // Empty, short or garbled: a new one is safer than refusing to start.
                tracing::warn!(file = %path.display(), "the bootstrap token file is unusable; replacing it");
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err).with_context(|| format!("cannot read {}", path.display()));
            }
        }
    }
    let token = random_secret();
    replace_secret(path, &token)?;
    let origin = if rotate {
        TokenOrigin::Rotated
    } else {
        TokenOrigin::Created
    };
    Ok((token, origin))
}

/// Vault key of the SHA-256 of the bootstrap token the browser sessions were started under.
const SESSION_TOKEN_DIGEST_KEY: &str = "bootstrap_token_digest";

/// Revokes every browser session if `token` is not the token of the previous start (or none was
/// recorded), then records it. Returns how many sessions ended. Revoking comes first, so that a
/// failure is retried at the next start.
pub async fn revoke_sessions_of_other_tokens<S>(store: &S, token: &str) -> anyhow::Result<u64>
where
    S: SecretVaultStore + LocalSessionStore,
{
    let digest = Sha256::digest(token.as_bytes());
    let previous = store.get_secret(SESSION_TOKEN_DIGEST_KEY).await?;
    if previous.as_deref().map(Vec::as_slice) == Some(digest.as_slice()) {
        return Ok(0);
    }
    let revoked = store.revoke_all_local_sessions(chrono::Utc::now()).await?;
    store.put_secret(SESSION_TOKEN_DIGEST_KEY, &digest).await?;
    Ok(revoked)
}

fn usable_token(token: &str) -> bool {
    token.len() >= core_api::MIN_TOKEN_LEN && token.bytes().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_token_survives_restarts_until_rotated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("data/bootstrap.token");

        let (first, origin) = open_bootstrap_token(&path, false).expect("create");
        assert_eq!(origin, TokenOrigin::Created);
        assert!(usable_token(&first));
        let (again, origin) = open_bootstrap_token(&path, false).expect("reuse");
        assert_eq!(origin, TokenOrigin::Reused);
        assert_eq!(*again, *first);

        let (rotated, origin) = open_bootstrap_token(&path, true).expect("rotate");
        assert_eq!(origin, TokenOrigin::Rotated);
        assert_ne!(*rotated, *first);
        assert_eq!(*read_secret(&path).expect("read"), *rotated);
        let (after, _) = open_bootstrap_token(&path, false).expect("reuse rotated");
        assert_eq!(*after, *rotated);

        // A damaged or empty file is replaced instead of weakening the daemon or stopping it.
        for damaged in ["short", "", "  \n"] {
            fs::write(&path, damaged).expect("damage");
            let (fixed, origin) = open_bootstrap_token(&path, false).expect("replace");
            assert_eq!(origin, TokenOrigin::Created, "{damaged:?}");
            assert!(usable_token(&fixed));
        }
    }

    #[tokio::test]
    async fn sessions_end_whenever_the_token_changes() {
        use core_store::{LocalSession, SqliteStore};

        let store = SqliteStore::open_in_memory(StoreKey::from_bytes([9; 32])).expect("store");
        let add = |n: u8| {
            let now = chrono::Utc::now();
            let session = LocalSession {
                id: uuid::Uuid::new_v4(),
                label: "launch-ticket".to_owned(),
                created_at: now,
                expires_at: now + chrono::Duration::days(30),
                last_seen_at: now,
                revoked_at: None,
            };
            let store = &store;
            async move { store.create_local_session(&session, &[n; 32]).await.expect("session") }
        };
        let active = || async { store.list_local_sessions(false).await.expect("list").len() };

        // First start: nothing recorded yet, so sessions of unknown origin end.
        add(1).await;
        assert_eq!(revoke_sessions_of_other_tokens(&store, "token-a").await.expect("first"), 1);
        add(2).await;
        // Same token: sessions stay.
        assert_eq!(revoke_sessions_of_other_tokens(&store, "token-a").await.expect("same"), 0);
        assert_eq!(active().await, 1);
        // Another token, from wherever: they end.
        assert_eq!(revoke_sessions_of_other_tokens(&store, "token-b").await.expect("other"), 1);
        assert_eq!(active().await, 0);
    }

    #[test]
    fn master_key_is_created_once_and_never_replaced_under_a_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (key, database) = (dir.path().join("config/master.key"), dir.path().join("x.db"));

        let first = open_master_key(&key, &database).expect("create");
        fs::write(&database, "data").expect("database");
        let second = open_master_key(&key, &database).expect("reuse");
        assert_eq!(first.as_bytes(), second.as_bytes());

        fs::remove_file(&key).expect("lose the key");
        assert!(open_master_key(&key, &database).is_err());
        assert!(!key.exists());

        fs::write(&key, "short").expect("damage the key");
        assert!(open_master_key(&key, &database).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_readable_by_the_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("token");
        fs::write(&path, "old").expect("world-readable file");
        replace_secret(&path, "new").expect("replace");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(&**read_secret(&path).expect("read"), "new");
    }
}
