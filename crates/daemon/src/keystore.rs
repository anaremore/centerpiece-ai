//! Where the database master key is kept: the OS credential store (Windows Credential Manager,
//! macOS Keychain) through the `keyring` crate, or an owner-only file.
//!
//! An existing `master.key` file moves into the credential store on the first start that can
//! reach it: the key is written, read back and compared, and only then is the file deleted. If the
//! store cannot be reached, `auto` keeps using the file and `keyring` refuses to start. Systems
//! without a supported store (Linux and the BSDs for now: the Secret Service needs a desktop
//! session a daemon may not have) keep the file.

use std::path::{Path, PathBuf};

use anyhow::{bail, ensure, Context};
use base64ct::{Base64UrlUnpadded, Encoding};
use core_store::StoreKey;
use core_types::SLUG;
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use zeroize::Zeroizing;

use crate::secrets::{create_secret, read_master_key};

/// Where the configuration says the master key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyLocation {
    File(PathBuf),
    /// In the OS credential store under `(SLUG, account)`. `file` is where an older key may be
    /// waiting to move in, and where it stays if the store fails and it is not `required`.
    Keyring {
        account: String,
        file: PathBuf,
        required: bool,
    },
}

/// The credential store entry's account name. One per database, so two data directories on one
/// machine do not share a key; every spelling of the same path names the same entry.
pub fn keyring_account(database: &Path) -> String {
    let digest = Sha256::digest(canonical_spelling(database).as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("master-key:{hex}")
}

/// One spelling per file: absolute, with the longest existing ancestor resolved by the file system
/// (`.`, `..`, links, the case Windows stores) and the rest appended, without the `\\?\` prefix,
/// and on Windows, where paths ignore case, in lower case. Resolving only what exists gives the
/// same answer before and after the data directory is created.
fn canonical_spelling(path: &Path) -> String {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut existing = absolute.as_path();
    let mut missing = Vec::new();
    let resolved = loop {
        if let Ok(resolved) = existing.canonicalize() {
            break missing
                .iter()
                .rev()
                .fold(resolved, |path: std::path::PathBuf, name| path.join(name));
        }
        match (existing.parent(), existing.file_name()) {
            (Some(parent), Some(name)) => {
                missing.push(name.to_owned());
                existing = parent;
            }
            _ => break absolute.clone(),
        }
    };
    let text = resolved.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_owned()
    }
}

/// A place for one secret string. The OS store in production, a map in tests: tests never write
/// to the owner's real credential store.
pub trait SecretSlot {
    /// `Ok(None)` if there is no entry.
    fn get(&self) -> anyhow::Result<Option<Zeroizing<String>>>;
    fn set(&self, secret: &str) -> anyhow::Result<()>;
    fn delete(&self) -> anyhow::Result<()>;
}

#[cfg(any(windows, target_os = "macos"))]
pub struct OsKeyring(keyring::Entry);

#[cfg(any(windows, target_os = "macos"))]
impl SecretSlot for OsKeyring {
    fn get(&self) -> anyhow::Result<Option<Zeroizing<String>>> {
        match self.0.get_password() {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(err).context("cannot read the OS credential store"),
        }
    }

    fn set(&self, secret: &str) -> anyhow::Result<()> {
        self.0
            .set_password(secret)
            .context("cannot write to the OS credential store")
    }

    fn delete(&self) -> anyhow::Result<()> {
        match self.0.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(err).context("cannot delete from the OS credential store"),
        }
    }
}

/// The OS credential store entry, or why there is none.
pub fn os_keyring(account: &str) -> anyhow::Result<Box<dyn SecretSlot>> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        let entry =
            keyring::Entry::new(SLUG, account).context("cannot open the OS credential store")?;
        Ok(Box::new(OsKeyring(entry)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = (account, SLUG);
        bail!("this system has no supported OS credential store")
    }
}

fn encode(key: &StoreKey) -> Zeroizing<String> {
    Zeroizing::new(Base64UrlUnpadded::encode_string(key.as_bytes()))
}

fn decode(text: &str, origin: &str) -> anyhow::Result<StoreKey> {
    let mut key = Zeroizing::new([0u8; 32]);
    match Base64UrlUnpadded::decode(text.trim(), key.as_mut()) {
        Ok(bytes) if bytes.len() == 32 => Ok(StoreKey::from_bytes(*key)),
        _ => bail!("{origin} does not hold a 32-byte base64url key"),
    }
}

/// Writes `key` and reads it back: a store that accepts writes but returns something else must
/// not be trusted with the only copy.
fn store_verified(slot: &dyn SecretSlot, key: &StoreKey) -> anyhow::Result<()> {
    let text = encode(key);
    slot.set(&text)?;
    let back = slot.get()?;
    ensure!(
        back.as_deref().map(String::as_str) == Some(text.as_str()),
        "the OS credential store returned something else than was written"
    );
    Ok(())
}

/// Reads the master key from the file at `path` or the OS store, without creating anything.
/// `None` if there is none yet.
pub fn load_master_key(location: &KeyLocation) -> anyhow::Result<Option<StoreKey>> {
    load_with(location, &os_keyring)
}

fn load_with(
    location: &KeyLocation,
    slot: &dyn Fn(&str) -> anyhow::Result<Box<dyn SecretSlot>>,
) -> anyhow::Result<Option<StoreKey>> {
    let file = match location {
        KeyLocation::File(file) => file,
        KeyLocation::Keyring {
            account,
            file,
            required,
        } => {
            match slot(account).and_then(|slot| slot.get()) {
                Ok(Some(text)) => return decode(&text, "the OS credential store entry").map(Some),
                Ok(None) => {}
                Err(err) if *required => return Err(err),
                Err(err) => warn!("{err:#}; looking for the key file instead"),
            }
            file
        }
    };
    if file.exists() {
        read_master_key(file).map(Some)
    } else {
        Ok(None)
    }
}

/// Reads the master key, moving it from the file into the OS store where configured, or creates
/// it along with a new database.
///
/// A missing key next to an existing database is an error: a new key could not open that database.
pub fn open_master_key(location: &KeyLocation, database: &Path) -> anyhow::Result<StoreKey> {
    open_with(location, database, &os_keyring)
}

fn open_with(
    location: &KeyLocation,
    database: &Path,
    slot: &dyn Fn(&str) -> anyhow::Result<Box<dyn SecretSlot>>,
) -> anyhow::Result<StoreKey> {
    let (account, file, required) = match location {
        KeyLocation::File(file) => return crate::secrets::open_master_key(file, database),
        KeyLocation::Keyring {
            account,
            file,
            required,
        } => (account, file, *required),
    };
    let fall_back = |err: anyhow::Error| -> anyhow::Result<StoreKey> {
        if required {
            return Err(err.context("`master_key_store = \"keyring\"` is set"));
        }
        warn!("{err:#}; keeping the master key in {}", file.display());
        crate::secrets::open_master_key(file, database)
    };
    let slot = match slot(account) {
        Ok(slot) => slot,
        Err(err) => return fall_back(err),
    };
    let stored = match slot.get() {
        Ok(stored) => stored,
        Err(err) => return fall_back(err),
    };
    if let Some(text) = stored {
        let key = decode(&text, "the OS credential store entry")?;
        if file.exists() {
            // A move that stopped before the file was deleted, or a key file put back by hand.
            let from_file = read_master_key(file)?;
            ensure!(
                from_file.as_bytes() == key.as_bytes(),
                "{} and the OS credential store hold different master keys; \
                 remove the one that does not open the database",
                file.display()
            );
            remove_moved_file(file);
        }
        return Ok(key);
    }
    if file.exists() {
        let key = read_master_key(file)?;
        if let Err(err) = store_verified(slot.as_ref(), &key) {
            // Never leave a half-written entry that a later start would prefer over the file.
            let _ = slot.delete();
            return fall_back(err);
        }
        remove_moved_file(file);
        info!(
            "moved the master key from {} into the OS credential store",
            file.display()
        );
        return Ok(key);
    }
    ensure!(
        !database.exists(),
        "the master key is missing from the OS credential store and {}, but {} was \
         encrypted with it; restore the key, or run `recover` with the recovery kit",
        file.display(),
        database.display()
    );
    let key = StoreKey::generate();
    if let Err(err) = store_verified(slot.as_ref(), &key) {
        let _ = slot.delete();
        if required {
            return Err(err.context("`master_key_store = \"keyring\"` is set"));
        }
        warn!("{err:#}; keeping the master key in {}", file.display());
        create_secret(file, &encode(&key))?;
    }
    Ok(key)
}

/// Puts `key` where the configuration says, replacing what is there only if `replace`. Used by
/// `recover`.
pub fn store_master_key(
    location: &KeyLocation,
    key: &StoreKey,
    replace: bool,
) -> anyhow::Result<()> {
    store_with(location, key, replace, &os_keyring)
}

fn store_with(
    location: &KeyLocation,
    key: &StoreKey,
    replace: bool,
    slot: &dyn Fn(&str) -> anyhow::Result<Box<dyn SecretSlot>>,
) -> anyhow::Result<()> {
    if let Some(existing) = load_with(location, slot)? {
        if existing.as_bytes() == key.as_bytes() {
            return Ok(());
        }
        ensure!(
            replace,
            "a different master key is already in place; pass --force to replace it"
        );
    }
    match location {
        KeyLocation::File(file) => crate::secrets::replace_secret(file, &encode(key)),
        KeyLocation::Keyring {
            account,
            file,
            required,
        } => match slot(account).and_then(|slot| {
            store_verified(slot.as_ref(), key).inspect_err(|_| {
                // Never leave a half-written entry that the next start would prefer.
                let _ = slot.delete();
            })
        }) {
            Ok(()) => {
                // A stale file would otherwise conflict with the store at the next start.
                if file.exists() {
                    std::fs::remove_file(file)
                        .with_context(|| format!("cannot remove {}", file.display()))?;
                }
                Ok(())
            }
            Err(err) if *required => Err(err),
            Err(err) => {
                warn!("{err:#}; writing the master key to {}", file.display());
                crate::secrets::replace_secret(file, &encode(key))
            }
        },
    }
}

fn remove_moved_file(file: &Path) {
    if let Err(err) = std::fs::remove_file(file) {
        warn!(file = %file.display(), "the master key is in the OS credential store, but the old file could not be removed: {err}");
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::HashMap, fs, rc::Rc};

    use super::*;

    /// An in-memory credential store, optionally broken in one way.
    #[derive(Clone, Default)]
    struct Fake {
        entries: Rc<RefCell<HashMap<String, String>>>,
        unreachable: bool,
        corrupting: bool,
    }

    struct FakeSlot(Fake, String);

    impl SecretSlot for FakeSlot {
        fn get(&self) -> anyhow::Result<Option<Zeroizing<String>>> {
            ensure!(!self.0.unreachable, "locked");
            Ok(self
                .0
                .entries
                .borrow()
                .get(&self.1)
                .cloned()
                .map(Zeroizing::new))
        }
        fn set(&self, secret: &str) -> anyhow::Result<()> {
            ensure!(!self.0.unreachable, "locked");
            let value = if self.0.corrupting {
                "garbage".to_owned()
            } else {
                secret.to_owned()
            };
            self.0.entries.borrow_mut().insert(self.1.clone(), value);
            Ok(())
        }
        fn delete(&self) -> anyhow::Result<()> {
            self.0.entries.borrow_mut().remove(&self.1);
            Ok(())
        }
    }

    impl Fake {
        fn opener(&self) -> impl Fn(&str) -> anyhow::Result<Box<dyn SecretSlot>> + '_ {
            move |account| {
                Ok(Box::new(FakeSlot(self.clone(), account.to_owned())) as Box<dyn SecretSlot>)
            }
        }
        fn get(&self, account: &str) -> Option<String> {
            self.entries.borrow().get(account).cloned()
        }
    }

    fn keyring(dir: &Path, required: bool) -> KeyLocation {
        KeyLocation::Keyring {
            account: keyring_account(&dir.join("x.db")),
            file: dir.join("config/master.key"),
            required,
        }
    }

    #[test]
    fn an_existing_key_file_moves_into_the_store_once_and_keeps_opening_the_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (file, database) = (
            dir.path().join("config/master.key"),
            dir.path().join("x.db"),
        );
        let old = crate::secrets::open_master_key(&file, &database).expect("old install");
        fs::write(&database, "data").expect("database");

        let store = Fake::default();
        let location = keyring(dir.path(), false);
        let moved = open_with(&location, &database, &store.opener()).expect("move");
        assert_eq!(moved.as_bytes(), old.as_bytes());
        assert!(
            !file.exists(),
            "the file is deleted once the store holds the key"
        );
        let account = keyring_account(&database);
        assert_eq!(store.get(&account).as_deref(), Some(encode(&old).as_str()));

        let again = open_with(&location, &database, &store.opener()).expect("reopen");
        assert_eq!(again.as_bytes(), old.as_bytes());
        // A key file put back with the same key is tidied away; a different one is refused.
        fs::write(&file, &*encode(&old)).expect("same file");
        open_with(&location, &database, &store.opener()).expect("same key");
        assert!(!file.exists());
        fs::write(&file, &*encode(&StoreKey::generate())).expect("other file");
        assert!(open_with(&location, &database, &store.opener()).is_err());
    }

    #[test]
    fn an_unusable_store_keeps_the_file_unless_the_store_is_required() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (file, database) = (
            dir.path().join("config/master.key"),
            dir.path().join("x.db"),
        );
        let old = crate::secrets::open_master_key(&file, &database).expect("old install");
        fs::write(&database, "data").expect("database");

        for broken in [
            Fake {
                unreachable: true,
                ..Fake::default()
            },
            Fake {
                corrupting: true,
                ..Fake::default()
            },
        ] {
            let key = open_with(&keyring(dir.path(), false), &database, &broken.opener())
                .expect("falls back to the file");
            assert_eq!(key.as_bytes(), old.as_bytes());
            assert!(file.exists(), "the only copy is never deleted");
            assert!(
                broken.entries.borrow().is_empty(),
                "no half-written entry is left"
            );
            assert!(open_with(&keyring(dir.path(), true), &database, &broken.opener()).is_err());
            assert!(file.exists());
        }
    }

    #[test]
    fn a_new_install_keeps_its_key_in_the_store_and_a_lost_key_is_never_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let database = dir.path().join("x.db");
        let store = Fake::default();
        let location = keyring(dir.path(), true);
        let key = open_with(&location, &database, &store.opener()).expect("create");
        assert!(!dir.path().join("config/master.key").exists());
        assert_eq!(
            load_with(&location, &store.opener())
                .expect("load")
                .expect("some")
                .as_bytes(),
            key.as_bytes()
        );

        fs::write(&database, "data").expect("database");
        store.entries.borrow_mut().clear();
        assert!(open_with(&location, &database, &store.opener()).is_err());
        assert!(
            store.entries.borrow().is_empty(),
            "no new key under an existing database"
        );
        assert!(load_with(&location, &store.opener())
            .expect("load")
            .is_none());

        // `recover` puts it back; a different key is replaced only when forced.
        store_with(&location, &key, false, &store.opener()).expect("restore");
        assert_eq!(
            open_with(&location, &database, &store.opener())
                .expect("open")
                .as_bytes(),
            key.as_bytes()
        );
        let other = StoreKey::generate();
        assert!(store_with(&location, &other, false, &store.opener()).is_err());
        store_with(&location, &other, true, &store.opener()).expect("forced");
        assert_eq!(
            load_with(&location, &store.opener())
                .expect("load")
                .expect("some")
                .as_bytes(),
            other.as_bytes()
        );
    }

    /// Review S1: `./data`, `Z:\...\data` and `z:\...\data` must name one entry, before and after
    /// the data directory exists, or a moved key would be orphaned.
    #[test]
    fn every_spelling_of_a_database_path_names_the_same_entry() {
        // Relative to the working directory, where the test runs.
        let dir = tempfile::tempdir_in(".").expect("tempdir");
        let name = dir.path().file_name().expect("name").to_owned();
        let absolute = dir.path().join("data").join("x.db");
        let relative = Path::new(".").join(&name).join(".").join("data").join("x.db");
        let before = keyring_account(&absolute);
        assert_eq!(keyring_account(&relative), before);
        // One plain spelling: no verbatim `\\?\` prefix, the same text as the plain absolute path.
        let spelled = canonical_spelling(&absolute);
        assert!(!spelled.starts_with(r"\\?\"), "{spelled}");
        assert!(Path::new(&spelled).is_absolute(), "{spelled}");
        if cfg!(windows) {
            let text = std::path::absolute(&absolute).expect("absolute");
            let text = text.to_string_lossy();
            for spelling in [text.to_uppercase(), text.to_lowercase()] {
                assert_eq!(keyring_account(Path::new(&spelling)), before, "{spelling}");
            }
        }
        fs::create_dir_all(dir.path().join("data")).expect("data dir");
        assert_eq!(keyring_account(&absolute), before, "unchanged once the directory exists");
        assert_eq!(keyring_account(&relative), before);
        fs::write(&absolute, "db").expect("database");
        assert_eq!(keyring_account(&absolute), before, "unchanged once the database exists");
    }

    /// Review S2: a `recover` whose write to the store comes back wrong leaves no entry behind,
    /// writes the file, and the next start opens the database with that key.
    #[test]
    fn a_failed_store_write_during_recover_leaves_no_entry_and_uses_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (file, database) = (dir.path().join("config/master.key"), dir.path().join("x.db"));
        fs::write(&database, "data").expect("database");
        let broken = Fake {
            corrupting: true,
            ..Fake::default()
        };
        let location = keyring(dir.path(), false);
        let key = StoreKey::generate();
        store_with(&location, &key, false, &broken.opener()).expect("falls back to the file");
        assert!(broken.entries.borrow().is_empty(), "no half-written entry");
        assert_eq!(read_master_key(&file).expect("file").as_bytes(), key.as_bytes());

        // The store works again: the key moves in from the file, it is not refused or replaced.
        let healthy = Fake {
            entries: Rc::clone(&broken.entries),
            ..Fake::default()
        };
        let opened = open_with(&location, &database, &healthy.opener()).expect("open");
        assert_eq!(opened.as_bytes(), key.as_bytes());
        // Required: the error is reported and nothing is left behind either.
        let required = keyring(dir.path(), true);
        let other = StoreKey::generate();
        let broken_again = Fake {
            entries: Rc::default(),
            corrupting: true,
            ..Fake::default()
        };
        assert!(store_with(&required, &other, true, &broken_again.opener()).is_err());
        assert!(broken_again.entries.borrow().is_empty());
    }

    #[test]
    fn databases_get_their_own_entries() {
        assert_ne!(
            keyring_account(Path::new("/a/x.db")),
            keyring_account(Path::new("/b/x.db"))
        );
        assert!(keyring_account(Path::new("/a/x.db")).starts_with("master-key:"));
    }
}
