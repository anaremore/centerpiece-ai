//! The Quick Chat global shortcut: a pure-Rust accelerator parser/formatter, its persistence in
//! `<config_dir>/desktop-agent.json`, and live rebinding with rollback.
//!
//! Launchers such as PowerToys Run, Raycast or Alfred often own `Alt+Space`, so the shortcut can
//! be changed while the app runs. A shortcut that cannot be registered never stops startup: the
//! conflict is recorded and shown in Quick Chat instead.

use std::{
    fmt, fs, io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    },
};

use serde::Serialize;
use tauri_plugin_global_shortcut::{Code, Modifiers, Shortcut};

/// The shortcut used when none was chosen, or the saved one is unreadable.
pub const DEFAULT_SHORTCUT: &str = "Alt+Space";
/// File next to `config.toml` holding desktop-companion preferences.
pub const SETTINGS_FILE_NAME: &str = "desktop-agent.json";
/// Key of the chosen shortcut inside [`SETTINGS_FILE_NAME`].
const SHORTCUT_KEY: &str = "quick_chat_shortcut";

/// How the `Super` modifier is written: `Cmd` on macOS, `Super` elsewhere.
pub const SUPER_LABEL: &str = if cfg!(target_os = "macos") {
    "Cmd"
} else {
    "Super"
};

const CTRL: u8 = 1;
const ALT: u8 = 2;
const SHIFT: u8 = 4;
const SUPER: u8 = 8;

/// Why a shortcut string was rejected. The messages are shown to the user as they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutError {
    Empty,
    UnknownPart(String),
    NoKey,
    TwoKeys,
    NoModifier,
    ShiftOnly,
    Reserved(&'static str),
}

impl fmt::Display for ShortcutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("Press a shortcut, such as Alt+Space."),
            Self::UnknownPart(part) => write!(
                f,
                "\u{201c}{part}\u{201d} is not a key this shortcut can use."
            ),
            Self::NoKey => f.write_str("Add a key after the modifiers, such as Ctrl+Shift+Space."),
            Self::TwoKeys => f.write_str("Use one key with modifiers, such as Ctrl+Shift+Space."),
            Self::NoModifier => f.write_str(
                "Include Ctrl, Alt or Super so that the shortcut does not take over normal typing.",
            ),
            Self::ShiftOnly => {
                f.write_str("Shift alone would take over normal typing. Add Ctrl, Alt or Super.")
            }
            Self::Reserved(key) => write!(f, "{key} is reserved for hiding Quick Chat."),
        }
    }
}

impl std::error::Error for ShortcutError {}

/// A key that can be the non-modifier part of the shortcut: its canonical label, the
/// [`Code`] registered with the OS, and whether it types a character (so `Shift` alone is
/// not enough to keep it from hijacking typing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Key {
    label: &'static str,
    code: Code,
    printable: bool,
}

const fn key(label: &'static str, code: Code, printable: bool) -> Key {
    Key {
        label,
        code,
        printable,
    }
}

/// Every key accepted, by canonical label. Lookup is case-insensitive.
const KEYS: &[Key] = &[
    key("A", Code::KeyA, true),
    key("B", Code::KeyB, true),
    key("C", Code::KeyC, true),
    key("D", Code::KeyD, true),
    key("E", Code::KeyE, true),
    key("F", Code::KeyF, true),
    key("G", Code::KeyG, true),
    key("H", Code::KeyH, true),
    key("I", Code::KeyI, true),
    key("J", Code::KeyJ, true),
    key("K", Code::KeyK, true),
    key("L", Code::KeyL, true),
    key("M", Code::KeyM, true),
    key("N", Code::KeyN, true),
    key("O", Code::KeyO, true),
    key("P", Code::KeyP, true),
    key("Q", Code::KeyQ, true),
    key("R", Code::KeyR, true),
    key("S", Code::KeyS, true),
    key("T", Code::KeyT, true),
    key("U", Code::KeyU, true),
    key("V", Code::KeyV, true),
    key("W", Code::KeyW, true),
    key("X", Code::KeyX, true),
    key("Y", Code::KeyY, true),
    key("Z", Code::KeyZ, true),
    key("0", Code::Digit0, true),
    key("1", Code::Digit1, true),
    key("2", Code::Digit2, true),
    key("3", Code::Digit3, true),
    key("4", Code::Digit4, true),
    key("5", Code::Digit5, true),
    key("6", Code::Digit6, true),
    key("7", Code::Digit7, true),
    key("8", Code::Digit8, true),
    key("9", Code::Digit9, true),
    key("F1", Code::F1, false),
    key("F2", Code::F2, false),
    key("F3", Code::F3, false),
    key("F4", Code::F4, false),
    key("F5", Code::F5, false),
    key("F6", Code::F6, false),
    key("F7", Code::F7, false),
    key("F8", Code::F8, false),
    key("F9", Code::F9, false),
    key("F10", Code::F10, false),
    key("F11", Code::F11, false),
    key("F12", Code::F12, false),
    key("F13", Code::F13, false),
    key("F14", Code::F14, false),
    key("F15", Code::F15, false),
    key("F16", Code::F16, false),
    key("F17", Code::F17, false),
    key("F18", Code::F18, false),
    key("F19", Code::F19, false),
    key("F20", Code::F20, false),
    key("F21", Code::F21, false),
    key("F22", Code::F22, false),
    key("F23", Code::F23, false),
    key("F24", Code::F24, false),
    key("Space", Code::Space, true),
    key("Enter", Code::Enter, true),
    key("Tab", Code::Tab, true),
    key("Backspace", Code::Backspace, true),
    key("Delete", Code::Delete, false),
    key("Insert", Code::Insert, false),
    key("Home", Code::Home, false),
    key("End", Code::End, false),
    key("PageUp", Code::PageUp, false),
    key("PageDown", Code::PageDown, false),
    key("Up", Code::ArrowUp, false),
    key("Down", Code::ArrowDown, false),
    key("Left", Code::ArrowLeft, false),
    key("Right", Code::ArrowRight, false),
    key("-", Code::Minus, true),
    key("=", Code::Equal, true),
    key(",", Code::Comma, true),
    key(".", Code::Period, true),
    key("/", Code::Slash, true),
    key(";", Code::Semicolon, true),
    key("'", Code::Quote, true),
    key("`", Code::Backquote, true),
    key("[", Code::BracketLeft, true),
    key("]", Code::BracketRight, true),
    key("\\", Code::Backslash, true),
];

/// Other spellings, including the DOM `KeyboardEvent.code` names, mapped to canonical labels.
const KEY_ALIASES: &[(&str, &str)] = &[
    ("spacebar", "Space"),
    ("return", "Enter"),
    ("del", "Delete"),
    ("ins", "Insert"),
    ("pgup", "PageUp"),
    ("pgdn", "PageDown"),
    ("pagedn", "PageDown"),
    ("arrowup", "Up"),
    ("arrowdown", "Down"),
    ("arrowleft", "Left"),
    ("arrowright", "Right"),
    ("minus", "-"),
    ("equal", "="),
    ("comma", ","),
    ("period", "."),
    ("slash", "/"),
    ("semicolon", ";"),
    ("quote", "'"),
    ("backquote", "`"),
    ("bracketleft", "["),
    ("bracketright", "]"),
    ("backslash", "\\"),
];

fn find_key(part: &str) -> Option<Key> {
    let lower = part.to_ascii_lowercase();
    // DOM codes: `KeyA`, `Digit1`.
    let bare = lower
        .strip_prefix("key")
        .filter(|rest| rest.len() == 1)
        .or_else(|| lower.strip_prefix("digit").filter(|rest| rest.len() == 1))
        .unwrap_or(&lower);
    let canonical = KEY_ALIASES
        .iter()
        .find(|(alias, _)| *alias == bare)
        .map_or(bare, |(_, label)| label);
    KEYS.iter()
        .find(|key| key.label.eq_ignore_ascii_case(canonical))
        .copied()
}

fn find_modifier(part: &str) -> Option<u8> {
    match part.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "controlleft" | "controlright" => Some(CTRL),
        "alt" | "option" | "opt" | "altleft" | "altright" | "altgr" => Some(ALT),
        "shift" | "shiftleft" | "shiftright" => Some(SHIFT),
        "super" | "cmd" | "command" | "meta" | "win" | "windows" | "metaleft" | "metaright" => {
            Some(SUPER)
        }
        "cmdorctrl" | "commandorcontrol" | "cmdorcontrol" | "commandorctrl" => {
            Some(if cfg!(target_os = "macos") {
                SUPER
            } else {
                CTRL
            })
        }
        _ => None,
    }
}

/// A validated global shortcut: at least one modifier and exactly one non-modifier key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accelerator {
    mods: u8,
    key: Key,
}

impl Accelerator {
    /// Parses `"Ctrl+Shift+Space"`-style text (case-insensitive, spaces around `+` ignored).
    pub fn parse(text: &str) -> Result<Self, ShortcutError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(ShortcutError::Empty);
        }
        let mut mods = 0u8;
        let mut found: Option<Key> = None;
        // `+` itself is not a key: on most layouts it is `Shift+=`, written `=` here.
        for raw in text.split('+') {
            let part = raw.trim();
            if part.is_empty() {
                return Err(ShortcutError::UnknownPart(raw.to_owned()));
            }
            if let Some(modifier) = find_modifier(part) {
                mods |= modifier;
                continue;
            }
            let lower = part.to_ascii_lowercase();
            if lower == "escape" || lower == "esc" {
                return Err(ShortcutError::Reserved("Esc"));
            }
            let Some(key) = find_key(part) else {
                return Err(ShortcutError::UnknownPart(part.to_owned()));
            };
            if found.is_some() {
                return Err(ShortcutError::TwoKeys);
            }
            found = Some(key);
        }
        let key = found.ok_or(ShortcutError::NoKey)?;
        if mods == 0 {
            return Err(ShortcutError::NoModifier);
        }
        if mods == SHIFT && key.printable {
            return Err(ShortcutError::ShiftOnly);
        }
        Ok(Self { mods, key })
    }

    /// The default `Alt+Space`.
    pub fn default_shortcut() -> Self {
        Self {
            mods: ALT,
            key: key("Space", Code::Space, true),
        }
    }

    /// The shortcut as registered with the OS.
    pub fn to_shortcut(self) -> Shortcut {
        let mut mods = Modifiers::empty();
        if self.mods & CTRL != 0 {
            mods |= Modifiers::CONTROL;
        }
        if self.mods & ALT != 0 {
            mods |= Modifiers::ALT;
        }
        if self.mods & SHIFT != 0 {
            mods |= Modifiers::SHIFT;
        }
        if self.mods & SUPER != 0 {
            mods |= Modifiers::SUPER;
        }
        Shortcut::new(Some(mods), self.key.code)
    }
}

impl fmt::Display for Accelerator {
    /// Canonical form: `Ctrl+Alt+Shift+Super+Key`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (bit, label) in [
            (CTRL, "Ctrl"),
            (ALT, "Alt"),
            (SHIFT, "Shift"),
            (SUPER, SUPER_LABEL),
        ] {
            if self.mods & bit != 0 {
                write!(f, "{label}+")?;
            }
        }
        f.write_str(self.key.label)
    }
}

/// Where the shortcut is saved: `desktop-agent.json` next to `config.toml`.
pub fn settings_path() -> PathBuf {
    let config = core_types::config_file_path();
    match config.parent() {
        Some(dir) => dir.join(SETTINGS_FILE_NAME),
        None => PathBuf::from(SETTINGS_FILE_NAME),
    }
}

/// Reads the saved shortcut, falling back to [`DEFAULT_SHORTCUT`] when the file is missing,
/// unreadable, or holds something invalid.
pub fn load_shortcut(path: &Path) -> Accelerator {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), error = %err, "could not read the Quick Chat shortcut; using the default");
            }
            return Accelerator::default_shortcut();
        }
    };
    let saved = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .and_then(|value| value.get(SHORTCUT_KEY)?.as_str().map(str::to_owned));
    match saved.as_deref().map(Accelerator::parse) {
        Some(Ok(accelerator)) => accelerator,
        Some(Err(err)) => {
            tracing::warn!(error = %err, "the saved Quick Chat shortcut is invalid; using the default");
            Accelerator::default_shortcut()
        }
        None => Accelerator::default_shortcut(),
    }
}

/// Saves the shortcut, keeping any other keys in the file. Written to a temporary file first and
/// renamed into place, so a crash never leaves half a file.
pub fn save_shortcut(path: &Path, accelerator: Accelerator) -> io::Result<()> {
    save_setting(
        path,
        SHORTCUT_KEY,
        serde_json::Value::String(accelerator.to_string()),
    )
}

/// Saves one key of `desktop-agent.json`, keeping the others (Issue #72: the notification mute
/// sits next to the shortcut). Written to a temporary file first and renamed into place.
pub fn save_setting(path: &Path, key: &str, value: serde_json::Value) -> io::Result<()> {
    let mut object = fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .and_then(|value| match value {
            serde_json::Value::Object(map) => Some(map),
            _ => None,
        })
        .unwrap_or_default();
    object.insert(key.to_owned(), value);
    let text = serde_json::to_string_pretty(&serde_json::Value::Object(object))
        .map_err(io::Error::other)?;
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

/// Registers shortcuts with the OS. Implemented over the Tauri plugin in `lib.rs`, and by a
/// fake in tests.
pub trait HotkeyBackend {
    fn register(&self, accelerator: Accelerator) -> Result<(), String>;
    fn unregister(&self, accelerator: Accelerator) -> Result<(), String>;
}

/// What Quick Chat shows about the shortcut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShortcutStatus {
    pub shortcut: String,
    pub registered: bool,
    pub conflict: Option<String>,
    /// The shortcut Reset goes back to.
    pub default_shortcut: String,
}

fn conflict_message(accelerator: Accelerator) -> String {
    format!("{accelerator} is already in use by another app")
}

/// The active Quick Chat shortcut and whether the OS accepted it.
pub struct QuickChatShortcut {
    active: Accelerator,
    registered: bool,
    conflict: Option<String>,
    path: PathBuf,
    /// Id of the active shortcut, read lock-free by the global shortcut handler on the main
    /// thread (which must never wait on a lock held while registering).
    active_id: Arc<AtomicU32>,
}

impl QuickChatShortcut {
    /// Loads the saved shortcut from `path`; nothing is registered yet.
    pub fn load(path: PathBuf) -> Self {
        let active = load_shortcut(&path);
        Self {
            active,
            registered: false,
            conflict: None,
            path,
            active_id: Arc::new(AtomicU32::new(active.to_shortcut().id())),
        }
    }

    /// Handle the global shortcut handler compares pressed shortcuts against.
    pub fn active_id(&self) -> Arc<AtomicU32> {
        Arc::clone(&self.active_id)
    }

    pub fn active(&self) -> Accelerator {
        self.active
    }

    /// Text for the tray menu item.
    pub fn menu_label(&self) -> String {
        format!("Quick Chat ({})", self.active)
    }

    pub fn status(&self) -> ShortcutStatus {
        ShortcutStatus {
            shortcut: self.active.to_string(),
            registered: self.registered,
            conflict: self.conflict.clone(),
            default_shortcut: Accelerator::default_shortcut().to_string(),
        }
    }

    /// Registers the active shortcut at startup. A failure is recorded, never fatal.
    pub fn register_at_startup(&mut self, backend: &impl HotkeyBackend) {
        match backend.register(self.active) {
            Ok(()) => {
                self.registered = true;
                self.conflict = None;
            }
            Err(err) => {
                tracing::warn!(shortcut = %self.active, error = %err, "could not register the Quick Chat shortcut");
                self.registered = false;
                self.conflict = Some(conflict_message(self.active));
            }
        }
    }

    /// Switches to `text`. The new shortcut is registered and saved before the old one is
    /// released, so any failure leaves the old shortcut working exactly as it was.
    pub fn rebind(
        &mut self,
        text: &str,
        backend: &impl HotkeyBackend,
    ) -> Result<ShortcutStatus, String> {
        let next = Accelerator::parse(text).map_err(|err| err.to_string())?;
        let already_ours = self.registered && next == self.active;
        if !already_ours {
            if let Err(err) = backend.register(next) {
                tracing::info!(shortcut = %next, error = %err, "could not register the new Quick Chat shortcut");
                return Err(conflict_message(next));
            }
        }
        if let Err(err) = save_shortcut(&self.path, next) {
            if !already_ours {
                if let Err(err) = backend.unregister(next) {
                    tracing::warn!(error = %err, "could not release the new shortcut after a failed save");
                }
            }
            tracing::warn!(path = %self.path.display(), error = %err, "could not save the Quick Chat shortcut");
            return Err("The shortcut could not be saved. Nothing was changed.".to_owned());
        }
        if self.registered && next != self.active {
            if let Err(err) = backend.unregister(self.active) {
                tracing::warn!(shortcut = %self.active, error = %err, "could not release the previous Quick Chat shortcut");
            }
        }
        self.active = next;
        self.registered = true;
        self.conflict = None;
        self.active_id
            .store(next.to_shortcut().id(), Ordering::Release);
        Ok(self.status())
    }
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, collections::BTreeSet};

    use super::*;

    /// Fake OS: `taken` shortcuts belong to other apps; `held` are ours.
    #[derive(Default)]
    struct FakeOs {
        taken: BTreeSet<String>,
        held: RefCell<BTreeSet<String>>,
        log: RefCell<Vec<String>>,
    }

    impl FakeOs {
        fn taken(list: &[&str]) -> Self {
            Self {
                taken: list.iter().map(|s| (*s).to_owned()).collect(),
                ..Self::default()
            }
        }
        fn held(&self) -> Vec<String> {
            self.held.borrow().iter().cloned().collect()
        }
    }

    impl HotkeyBackend for FakeOs {
        fn register(&self, accelerator: Accelerator) -> Result<(), String> {
            let name = accelerator.to_string();
            self.log.borrow_mut().push(format!("+{name}"));
            if self.taken.contains(&name) || !self.held.borrow_mut().insert(name) {
                return Err("HotKey already registered".to_owned());
            }
            Ok(())
        }
        fn unregister(&self, accelerator: Accelerator) -> Result<(), String> {
            let name = accelerator.to_string();
            self.log.borrow_mut().push(format!("-{name}"));
            self.held.borrow_mut().remove(&name);
            Ok(())
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "desktop-agent-shortcut-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("temp dir");
            Self(dir)
        }
        fn file(&self) -> PathBuf {
            self.0.join(SETTINGS_FILE_NAME)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn fmt(text: &str) -> String {
        Accelerator::parse(text).expect(text).to_string()
    }

    #[test]
    fn parses_and_normalizes_common_shortcuts() {
        assert_eq!(fmt("Alt+Space"), "Alt+Space");
        assert_eq!(fmt("ctrl+shift+space"), "Ctrl+Shift+Space");
        assert_eq!(fmt("Shift + Alt + Space"), "Alt+Shift+Space");
        assert_eq!(fmt("Control+Alt+k"), "Ctrl+Alt+K");
        assert_eq!(
            fmt("Shift+Super+Space"),
            format!("Shift+{SUPER_LABEL}+Space")
        );
        assert_eq!(fmt("Cmd+Shift+Space"), format!("Shift+{SUPER_LABEL}+Space"));
        assert_eq!(fmt("Meta+KeyJ"), format!("{SUPER_LABEL}+J"));
        assert_eq!(fmt("Ctrl+Digit1"), "Ctrl+1");
        assert_eq!(fmt("Alt+ArrowUp"), "Alt+Up");
        assert_eq!(fmt("Ctrl+Alt+BracketLeft"), "Ctrl+Alt+[");
        assert_eq!(fmt("Shift+F5"), "Shift+F5");
        assert_eq!(fmt("Ctrl+Ctrl+Space"), "Ctrl+Space");
        // Formatting is a fixed point.
        for text in [
            "Ctrl+Alt+Shift+Space",
            "Alt+Shift+Space",
            "Ctrl+Alt+K",
            "Alt+F12",
        ] {
            assert_eq!(fmt(&fmt(text)), fmt(text));
        }
    }

    #[test]
    fn maps_to_the_plugin_shortcut() {
        assert_eq!(
            Accelerator::default_shortcut().to_string(),
            DEFAULT_SHORTCUT
        );
        assert_eq!(
            Accelerator::parse(DEFAULT_SHORTCUT),
            Ok(Accelerator::default_shortcut())
        );
        assert_eq!(
            Accelerator::default_shortcut().to_shortcut(),
            Shortcut::new(Some(Modifiers::ALT), Code::Space)
        );
        assert_eq!(
            Accelerator::parse("Ctrl+Shift+Space")
                .unwrap()
                .to_shortcut(),
            Shortcut::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::Space)
        );
        assert_eq!(
            Accelerator::parse("Super+K").unwrap().to_shortcut(),
            Shortcut::new(Some(Modifiers::SUPER), Code::KeyK)
        );
    }

    #[test]
    fn rejects_bare_keys_and_shift_only_typing() {
        for bare in ["A", "Space", "k", "F5", "Enter"] {
            assert_eq!(
                Accelerator::parse(bare),
                Err(ShortcutError::NoModifier),
                "{bare}"
            );
        }
        for typing in ["Shift+A", "Shift+Space", "Shift+1", "Shift+/"] {
            assert_eq!(
                Accelerator::parse(typing),
                Err(ShortcutError::ShiftOnly),
                "{typing}"
            );
        }
    }

    #[test]
    fn rejects_malformed_shortcuts() {
        assert_eq!(Accelerator::parse("  "), Err(ShortcutError::Empty));
        assert_eq!(Accelerator::parse("Ctrl+Alt"), Err(ShortcutError::NoKey));
        assert_eq!(Accelerator::parse("Ctrl+A+B"), Err(ShortcutError::TwoKeys));
        assert!(matches!(
            Accelerator::parse("Ctrl+Banana"),
            Err(ShortcutError::UnknownPart(_))
        ));
        assert!(matches!(
            Accelerator::parse("Ctrl++Space"),
            Err(ShortcutError::UnknownPart(_))
        ));
        assert_eq!(
            Accelerator::parse("Ctrl+Escape"),
            Err(ShortcutError::Reserved("Esc"))
        );
    }

    #[test]
    fn persistence_round_trips_and_keeps_other_keys() {
        let dir = TempDir::new("roundtrip");
        let path = dir.file();
        assert_eq!(load_shortcut(&path), Accelerator::default_shortcut());

        fs::write(&path, r#"{"other":42}"#).unwrap();
        let chosen = Accelerator::parse("Ctrl+Shift+Space").unwrap();
        save_shortcut(&path, chosen).unwrap();
        assert_eq!(load_shortcut(&path), chosen);
        let value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(value["other"], 42);
        assert_eq!(value[SHORTCUT_KEY], "Ctrl+Shift+Space");
        assert!(!path.with_extension("json.tmp").exists());
    }

    #[test]
    fn unreadable_or_invalid_files_fall_back_to_the_default() {
        let dir = TempDir::new("fallback");
        let path = dir.file();
        for junk in [
            "not json",
            "[]",
            r#"{"quick_chat_shortcut":"A"}"#,
            r#"{"quick_chat_shortcut":7}"#,
        ] {
            fs::write(&path, junk).unwrap();
            assert_eq!(
                load_shortcut(&path),
                Accelerator::default_shortcut(),
                "{junk}"
            );
        }
    }

    #[test]
    fn startup_conflict_is_recorded_not_fatal() {
        let dir = TempDir::new("startup");
        let os = FakeOs::taken(&["Alt+Space"]);
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        let status = state.status();
        assert_eq!(status.shortcut, "Alt+Space");
        assert!(!status.registered);
        assert_eq!(
            status.conflict.as_deref(),
            Some("Alt+Space is already in use by another app")
        );
        assert_eq!(state.menu_label(), "Quick Chat (Alt+Space)");
    }

    #[test]
    fn rebind_registers_new_before_releasing_old_and_persists() {
        let dir = TempDir::new("rebind");
        let os = FakeOs::default();
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        let id = state.active_id();

        let status = state.rebind("ctrl+shift+space", &os).unwrap();
        assert_eq!(status.shortcut, "Ctrl+Shift+Space");
        assert!(status.registered);
        assert_eq!(status.conflict, None);
        assert_eq!(os.held(), vec!["Ctrl+Shift+Space".to_owned()]);
        assert_eq!(
            *os.log.borrow(),
            vec!["+Alt+Space", "+Ctrl+Shift+Space", "-Alt+Space"]
        );
        assert_eq!(
            id.load(Ordering::Acquire),
            Accelerator::parse("Ctrl+Shift+Space")
                .unwrap()
                .to_shortcut()
                .id()
        );
        assert_eq!(state.menu_label(), "Quick Chat (Ctrl+Shift+Space)");
        // Survives a restart.
        assert_eq!(
            QuickChatShortcut::load(dir.file()).active().to_string(),
            "Ctrl+Shift+Space"
        );
    }

    #[test]
    fn rebind_to_a_taken_shortcut_rolls_back_to_the_old_one() {
        let dir = TempDir::new("rollback");
        let os = FakeOs::taken(&["Ctrl+Alt+K"]);
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        let before = state.active_id().load(Ordering::Acquire);

        let err = state.rebind("Ctrl+Alt+K", &os).unwrap_err();
        assert_eq!(err, "Ctrl+Alt+K is already in use by another app");
        assert_eq!(state.status().shortcut, "Alt+Space");
        assert!(state.status().registered);
        assert_eq!(os.held(), vec!["Alt+Space".to_owned()]);
        assert_eq!(state.active_id().load(Ordering::Acquire), before);
        assert!(!dir.file().exists(), "a failed rebind must not be saved");
    }

    #[test]
    fn rebind_rejects_invalid_text_without_touching_the_os() {
        let dir = TempDir::new("invalid");
        let os = FakeOs::default();
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        os.log.borrow_mut().clear();
        assert!(state.rebind("Space", &os).is_err());
        assert!(state.rebind("Shift+A", &os).is_err());
        assert!(os.log.borrow().is_empty());
        assert_eq!(state.status().shortcut, "Alt+Space");
    }

    #[test]
    fn rebind_resolves_a_startup_conflict() {
        let dir = TempDir::new("resolve");
        let os = FakeOs::taken(&["Alt+Space"]);
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        let status = state.rebind("Alt+Shift+Space", &os).unwrap();
        assert!(status.registered);
        assert_eq!(status.conflict, None);
        // The old shortcut was never ours, so it is not released.
        assert!(!os.log.borrow().contains(&"-Alt+Space".to_owned()));
    }

    #[test]
    fn rebind_to_the_same_shortcut_is_a_no_op_for_the_os() {
        let dir = TempDir::new("same");
        let os = FakeOs::default();
        let mut state = QuickChatShortcut::load(dir.file());
        state.register_at_startup(&os);
        let status = state.rebind("alt+space", &os).unwrap();
        assert!(status.registered);
        assert_eq!(os.held(), vec!["Alt+Space".to_owned()]);
        assert_eq!(*os.log.borrow(), vec!["+Alt+Space"]);
    }

    #[test]
    fn failed_save_releases_the_new_shortcut_and_keeps_the_old() {
        let dir = TempDir::new("savefail");
        // A directory where the file should be makes the rename fail.
        let path = dir.file();
        fs::create_dir_all(&path).unwrap();
        let os = FakeOs::default();
        let mut state = QuickChatShortcut::load(path);
        state.register_at_startup(&os);
        let err = state.rebind("Ctrl+Shift+Space", &os).unwrap_err();
        assert!(err.contains("could not be saved"), "{err}");
        assert_eq!(os.held(), vec!["Alt+Space".to_owned()]);
        assert_eq!(state.status().shortcut, "Alt+Space");
    }
}
