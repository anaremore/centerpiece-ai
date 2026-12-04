//! Secrets that have to exist before the encrypted vault can be opened, kept in owner-only files.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

use anyhow::{bail, ensure, Context};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_store::StoreKey;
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
    file.write_all(secret.as_bytes())?;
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
    if !rotate && path.exists() {
        let token = read_secret(path)?;
        if usable_token(&token) {
            return Ok((token, TokenOrigin::Reused));
        }
        tracing::warn!(file = %path.display(), "the bootstrap token file is unusable; replacing it");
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

        // A damaged file is replaced instead of weakening the daemon.
        fs::write(&path, "short").expect("damage");
        let (fixed, origin) = open_bootstrap_token(&path, false).expect("replace");
        assert_eq!(origin, TokenOrigin::Created);
        assert!(usable_token(&fixed));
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
