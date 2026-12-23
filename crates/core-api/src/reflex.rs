//! Issue #56 (`ADR-034`): the deterministic reflex fast path (Lane 0).
//!
//! An unambiguous, single-intent physical or media command ("turn off the office lights", "dim
//! the living room to 30%", "make the office purple", "activate Relax in Living room", "pause",
//! "next song", "volume 30") is matched here, in memory, before the turn reaches `ModelRouter`:
//! no model is asked and nothing goes over the network while matching. The matched call is then
//! run by the chat handler through [`core_mcp::McpHost::invoke`], the same privacy gate, approval
//! queue and audit log a model's tool call goes through ([`crate::chat`]).
//!
//! Matching is strict by design. Anything it is not certain about returns `None`, and the turn
//! goes to the model as before:
//! - Single intent only: no conjunctions ("and", "then", "also", ...), no question marks, commas,
//!   colons or semicolons, no negation, nothing longer than [`MAX_REFLEX_CHARS`].
//! - A closed grammar per command: fuzzy or mood phrasing ("make it cozy in here") never parses.
//! - Hue names are matched only *exactly* (case, spacing and a leading "the" ignored) against the
//!   live in-RAM snapshots of every paired bridge, across rooms, zones and lights together: an
//!   unknown name, or one that names more than one thing, is not a reflex.
//! - A smart plug is never a reflex target (it may power anything); "turn off the coffee machine"
//!   goes to the model, which can only use `hue__set_plug`, which always asks first.
//! - Hue reflexes need the built-in `hue` tools and at least one paired bridge; Spotify reflexes
//!   need the built-in `spotify` tools registered on the host.

use chrono::{DateTime, Local};
use core_connectors::{hue::parse_hue_color, HueSnapshot};
use serde_json::{json, Map, Value};

use crate::hue_tools::{ACTIVATE_SCENE, ALL_LIGHTS_OFF, HUE_SERVER_ID, SET_LIGHT, SET_ROOM_LIGHT};
use crate::spotify_tools::{CONTROL, PLAY, SPOTIFY_SERVER_ID};
use crate::AppState;

/// Longest message (in characters) that can be a reflex. Commands are short; anything longer is
/// for the model.
pub(crate) const MAX_REFLEX_CHARS: usize = 80;

/// Words that make a message more than one intent, conditional, or negated.
const NOT_SINGLE_INTENT: &[&str] = &[
    "and", "then", "also", "after", "afterwards", "before", "but", "or", "if", "when", "whenever",
    "until", "while", "unless", "plus", "except", "because", "not", "don't", "dont", "never",
    "no", "maybe", "later", "tomorrow", "tonight", "minutes", "minute", "hours", "hour",
    "seconds", "every",
];

/// Words that end a Hue target phrase without being part of a name ("the office lights").
const LIGHT_WORDS: &[&str] = &["lights", "light", "lamps"];
/// Words that can end a verbless Hue command (`"desk lamp off"`), including singular `"lamp"`
/// without treating `"lamp"` as a strippable room suffix in [`resolve_entity`].
const COMMAND_LIGHT_WORDS: &[&str] = &["lights", "light", "lamps", "lamp"];

/// One call the reflex path runs, and what it says when the call succeeded.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReflexAction {
    /// `hue` or `spotify`.
    pub server: &'static str,
    /// The tool on that server, e.g. `set_room_light`.
    pub tool: &'static str,
    pub arguments: Map<String, Value>,
    /// One short sentence in the assistant's voice: "Office lights are off.", "Paused."
    pub confirmation: String,
}

/// What the matcher may act on.
pub(crate) struct ReflexSources<'a> {
    /// The live snapshots of every paired bridge; `None` (or empty) when the built-in Hue tools
    /// are not registered or no bridge is paired.
    pub hue: Option<&'a [HueSnapshot]>,
    /// The built-in `spotify` tools are registered on the host.
    pub spotify: bool,
}

/// The reflex for `message` on this hub, if it is one. Reads only in-RAM state.
pub(crate) fn match_for_state(state: &AppState, message: &str) -> Option<ReflexAction> {
    use std::sync::atomic::Ordering;
    // Cheap first: most messages are not commands, and the snapshots are only copied for one.
    let utterance = utterance(message)?;
    let spotify = state.spotify.tools_registered.load(Ordering::SeqCst)
        && state.mcp.locality(SPOTIFY_SERVER_ID).is_some();
    let hue_on = state.hue.builtin_tools.load(Ordering::SeqCst) && state.hue.has_bridges();
    let snapshots: Vec<HueSnapshot> = if hue_on {
        state.hue.bridges().into_iter().map(|bridge| bridge.snapshot).collect()
    } else {
        Vec::new()
    };
    let sources = ReflexSources {
        hue: hue_on.then_some(snapshots.as_slice()),
        spotify,
    };
    match_utterance(&utterance, &sources)
}

/// The reflex for `message`, if it is one (see the module docs for what qualifies).
#[cfg(test)]
pub(crate) fn match_reflex(message: &str, sources: &ReflexSources<'_>) -> Option<ReflexAction> {
    match_utterance(&utterance(message)?, sources)
}

fn match_utterance(utterance: &str, sources: &ReflexSources<'_>) -> Option<ReflexAction> {
    if sources.spotify {
        if let Some(action) = spotify_action(utterance) {
            return Some(action);
        }
    }
    match sources.hue {
        Some(snapshots) if !snapshots.is_empty() => hue_action(utterance, snapshots),
        _ => None,
    }
}

/// `message` lowercased and single-spaced, without a closing `.`/`!` or a leading or trailing
/// "please", or `None` if it cannot be a single, unconditional command.
fn utterance(message: &str) -> Option<String> {
    let trimmed = message.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REFLEX_CHARS {
        return None;
    }
    let lower = trimmed.to_lowercase().replace('\u{2019}', "'");
    let body = lower.trim_end_matches(['.', '!']).trim_end();
    // Letters, digits, spaces, commas (ASR pause punctuation like "Office lights, purple."),
    // apostrophes, hyphens and `%` only: no `?`, no colons/semicolons, no markup, and no `.`
    // inside (a decimal, an abbreviation, a second sentence). Multi-clause sentences with commas
    // are still rejected by `NOT_SINGLE_INTENT` and the closed per-command grammar.
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_alphanumeric() || c == ' ' || matches!(c, ',' | '\'' | '-' | '%'))
    {
        return None;
    }
    let normalized = body.replace(',', " ");
    let mut words: Vec<&str> = normalized.split_whitespace().collect();
    if words.first() == Some(&"please") {
        words.remove(0);
    }
    if words.last() == Some(&"please") {
        words.pop();
    }
    if words.is_empty() || words.iter().any(|w| NOT_SINGLE_INTENT.contains(w)) {
        return None;
    }
    Some(words.join(" "))
}

// --- Spotify -------------------------------------------------------------------------------

fn spotify_action(utterance: &str) -> Option<ReflexAction> {
    let (action, confirmation) = match utterance {
        "pause" | "pause music" | "pause the music" | "pause spotify" | "pause playback" => {
            ("pause", "Paused.".to_owned())
        }
        "stop" | "stop music" | "stop the music" | "stop playing" | "stop spotify"
        | "stop playback" => ("pause", "Stopped.".to_owned()),
        "resume" | "resume music" | "resume the music" | "resume spotify" | "resume playback"
        | "unpause" | "unpause music" | "unpause the music" | "continue" | "continue playing"
        | "continue music" | "continue the music" => ("resume", "Playing.".to_owned()),
        "next" | "next song" | "next track" | "skip" | "skip song" | "skip track"
        | "skip this song" | "skip this track" | "skip the song" | "skip the track" => {
            ("next", "Skipped.".to_owned())
        }
        "previous" | "previous song" | "previous track" | "go back" | "last song"
        | "last track" | "back a song" | "back one song" | "back a track" | "back one track" => {
            ("previous", "Back one track.".to_owned())
        }
        "mute" | "mute music" | "mute the music" | "mute spotify" | "mute volume"
        | "mute the volume" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("volume"));
            arguments.insert("volume_percent".to_owned(), json!(0));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Muted.".to_owned(),
            });
        }
        "shuffle" | "shuffle on" | "turn shuffle on" | "turn on shuffle" | "enable shuffle" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("shuffle"));
            arguments.insert("on".to_owned(), json!(true));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Shuffle is on.".to_owned(),
            });
        }
        "shuffle off" | "turn shuffle off" | "turn off shuffle" | "disable shuffle" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("shuffle"));
            arguments.insert("on".to_owned(), json!(false));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Shuffle is off.".to_owned(),
            });
        }
        "repeat on" | "turn repeat on" | "turn on repeat" | "repeat this song"
        | "repeat song" | "repeat track" | "repeat this track" | "play this on repeat"
        | "play this on loop" | "loop this" | "loop this song" | "loop this track" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("repeat"));
            arguments.insert("mode".to_owned(), json!("track"));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Repeating this track.".to_owned(),
            });
        }
        "repeat playlist" | "repeat album" | "repeat all" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("repeat"));
            arguments.insert("mode".to_owned(), json!("context"));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Repeat is on.".to_owned(),
            });
        }
        "repeat off" | "turn repeat off" | "turn off repeat" | "stop repeating" | "loop off" => {
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("repeat"));
            arguments.insert("mode".to_owned(), json!("off"));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: "Repeat is off.".to_owned(),
            });
        }
        _ => {
            if let Some(transfer) = spotify_transfer_action(utterance) {
                return Some(transfer);
            }
            if let Some(play) = spotify_play_action(utterance) {
                return Some(play);
            }
            if let Some(delta) = relative_volume_change(utterance) {
                let mut arguments = Map::new();
                arguments.insert("action".to_owned(), json!("volume"));
                arguments.insert("volume_change".to_owned(), json!(delta));
                return Some(ReflexAction {
                    server: SPOTIFY_SERVER_ID,
                    tool: CONTROL,
                    arguments,
                    confirmation: if delta > 0 {
                        "Turned the volume up.".to_owned()
                    } else {
                        "Turned the volume down.".to_owned()
                    },
                });
            }
            let percent = volume_percent(utterance)?;
            let mut arguments = Map::new();
            arguments.insert("action".to_owned(), json!("volume"));
            arguments.insert("volume_percent".to_owned(), json!(percent));
            return Some(ReflexAction {
                server: SPOTIFY_SERVER_ID,
                tool: CONTROL,
                arguments,
                confirmation: format!("Volume is at {percent}%."),
            });
        }
    };
    let mut arguments = Map::new();
    arguments.insert("action".to_owned(), json!(action));
    Some(ReflexAction {
        server: SPOTIFY_SERVER_ID,
        tool: CONTROL,
        arguments,
        confirmation,
    })
}

/// Hints that a trailing `" on <speaker>"` phrase refers to a playback device or room rather
/// than part of a song title (`"knockin on heavens door"`) or playback mode (`"on repeat"`).
const DEVICE_HINTS: &[&str] = &[
    "speaker", "speakers", "satellite", "echo", "sonos", "homepod", "tv", "room", "office",
    "kitchen", "bedroom", "desk", "studio", "garage", "patio", "mac", "pc", "computer",
    "phone", "ipad", "iphone",
];

fn has_device_hint(text: &str) -> bool {
    text.split_whitespace().any(|w| DEVICE_HINTS.contains(&w))
}

/// Strips conversational prefixes (`"the "`, `"my "`, `"this "`) from a spoken speaker target.
fn clean_speaker_target(raw: &str) -> &str {
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("the ")
        .or_else(|| trimmed.strip_prefix("my "))
        .or_else(|| trimmed.strip_prefix("this "))
        .unwrap_or(trimmed)
        .trim()
}

/// Matches explicit speaker transfer commands such as `"move music to the kitchen"`,
/// `"transfer spotify to my office speaker"`, `"switch playback to living room"`, or
/// `"play this on the office speaker"`.
fn spotify_transfer_action(utterance: &str) -> Option<ReflexAction> {
    const PREFIXES: &[&str] = &[
        "move music to ",
        "move the music to ",
        "move spotify to ",
        "move playback to ",
        "move this to ",
        "transfer music to ",
        "transfer the music to ",
        "transfer spotify to ",
        "transfer playback to ",
        "transfer to ",
        "switch music to ",
        "switch the music to ",
        "switch spotify to ",
        "switch playback to ",
        "play this on ",
    ];
    let (prefix, tail) = PREFIXES
        .iter()
        .find_map(|p| utterance.strip_prefix(p).map(|t| (*p, t)))?;
    let device = clean_speaker_target(tail);
    if device.is_empty()
        || matches!(
            device,
            "next" | "previous" | "spotify" | "repeat" | "loop" | "shuffle" | "vinyl"
        )
    {
        return None;
    }
    if prefix == "play this on " && !has_device_hint(device) {
        return None;
    }
    let mut arguments = Map::new();
    arguments.insert("action".to_owned(), json!("transfer"));
    arguments.insert("device_name".to_owned(), json!(device));
    Some(ReflexAction {
        server: SPOTIFY_SERVER_ID,
        tool: CONTROL,
        arguments,
        confirmation: format!("Moved playback to {device}."),
    })
}

/// Returns `true` for unambiguous spoken now-playing questions (`"what's playing?"`,
/// `"what song is this?"`, `"who sings this?"`) that voice satellites can answer directly via
/// `spotify__status` with zero LLM latency.
pub(crate) fn is_spotify_status_query(message: &str) -> bool {
    let trimmed = message
        .trim()
        .to_lowercase()
        .replace('\u{2019}', "'");
    let body = trimmed.trim_end_matches(['?', '.', '!']).trim();
    let compact = body.split_whitespace().collect::<Vec<_>>().join(" ");
    matches!(
        compact.as_str(),
        "what's playing"
            | "whats playing"
            | "what is playing"
            | "what's currently playing"
            | "whats currently playing"
            | "what song is this"
            | "what track is this"
            | "what song is playing"
            | "what track is playing"
            | "who sings this"
            | "who plays this"
            | "what artist is this"
            | "what album is this"
    )
}

/// Splits a trailing `" on <speaker>"` target off a Spotify play query when `<speaker>` looks
/// like a playback device/room (e.g. `"office speaker"`, `"kitchen echo"`, `"living room"`),
/// without breaking song titles like `"knockin on heavens door"`.
fn split_play_device(rest: &str) -> (&str, Option<&str>) {
    let Some((head, tail)) = rest.rsplit_once(" on ") else {
        return (rest, None);
    };
    let tail_clean = clean_speaker_target(tail);
    if head.trim().is_empty() || tail_clean.is_empty() {
        return (rest, None);
    }
    if has_device_hint(tail_clean) {
        (head.trim(), Some(tail_clean))
    } else {
        (rest, None)
    }
}

/// Matches `"play <query> [on <speaker>] [on spotify]"` (e.g. `"play the rolling stones on spotify"`,
/// `"play the rolling stones on office speaker"`, `"play some jazz"`, `"play playlist chill"`).
/// Rejects non-playback idioms (`"play chess"`, `"play around with rust"`) via
/// [`crate::spotify_tools::asks_for_playback`].
fn spotify_play_action(utterance: &str) -> Option<ReflexAction> {
    if !crate::spotify_tools::asks_for_playback(utterance) {
        return None;
    }
    let rest = if utterance == "play" {
        ""
    } else if let Some(after) = utterance.strip_prefix("play ") {
        after.trim()
    } else {
        utterance.strip_prefix("put on ")?.trim()
    };
    let rest = rest
        .strip_suffix(" on spotify")
        .or_else(|| rest.strip_suffix(" from spotify"))
        .or_else(|| rest.strip_suffix(" in spotify"))
        .unwrap_or(rest)
        .trim();
    let (rest, device_name) = split_play_device(rest);

    let (kind, query) = if let Some(q) = rest
        .strip_prefix("playlist ")
        .or_else(|| rest.strip_prefix("the playlist "))
        .or_else(|| rest.strip_prefix("my playlist "))
    {
        (Some("playlist"), q.trim())
    } else if let Some(q) = rest.strip_suffix(" playlist") {
        let q = q.strip_prefix("the ").or_else(|| q.strip_prefix("my ")).unwrap_or(q);
        (Some("playlist"), q.trim())
    } else if let Some(q) = rest
        .strip_prefix("album ")
        .or_else(|| rest.strip_prefix("the album "))
    {
        (Some("album"), q.trim())
    } else if let Some(q) = rest.strip_suffix(" album") {
        let q = q.strip_prefix("the ").unwrap_or(q);
        (Some("album"), q.trim())
    } else if let Some(q) = rest
        .strip_prefix("artist ")
        .or_else(|| rest.strip_prefix("the artist "))
    {
        (Some("artist"), q.trim())
    } else {
        (None, rest)
    };

    let mut arguments = Map::new();
    if let Some(dev) = device_name {
        arguments.insert("device_name".to_owned(), json!(dev));
    }
    let on_suffix = device_name
        .map(|d| format!(" on {d}"))
        .unwrap_or_default();
    let confirmation = match query {
        // Ambiguous pronoun/placeholder queries ("play that song", "play it") must fall through
        // to the model for clarification rather than searching Spotify for the literal words.
        "it" | "this" | "that" | "that song" | "this song" | "that track" | "this track"
        | "the song" | "a song" | "that one" | "this one" => return None,
        q if q.starts_with("this on ") || q.starts_with("that on ") || q.starts_with("it on ") => {
            return None;
        }
        "" | "music" | "some music" | "something" | "spotify" => {
            if on_suffix.is_empty() {
                "Playing.".to_owned()
            } else {
                format!("Playing{on_suffix}.")
            }
        }
        q => {
            let q = q.strip_prefix("some ").unwrap_or(q).trim();
            // Spotify's search API matches `"<song> <artist>"` more reliably than literal
            // `" by "`, but only strip the *last* `" by "` when followed by an artist name (not
            // pronouns in song titles like `"stand by me"`).
            let search_q = if kind.is_none() {
                match q.rsplit_once(" by ") {
                    Some((head, artist))
                        if !head.trim().is_empty()
                            && !artist.trim().is_empty()
                            && !matches!(
                                artist.trim(),
                                "me" | "you" | "us" | "it" | "him" | "her" | "them" | "now"
                                    | "myself" | "yourself"
                            ) =>
                    {
                        format!("{} {}", head.trim(), artist.trim())
                    }
                    _ => q.to_owned(),
                }
            } else {
                q.to_owned()
            };
            arguments.insert("query".to_owned(), json!(search_q));
            if let Some(k) = kind {
                arguments.insert("kind".to_owned(), json!(k));
            }
            format!("Playing {q}{on_suffix}.")
        }
    };
    Some(ReflexAction {
        server: SPOTIFY_SERVER_ID,
        tool: PLAY,
        arguments,
        confirmation,
    })
}

/// Relative Spotify volume step (`+15` / `-15`) for "turn the volume up/down", "volume up/down",
/// "louder", "quieter", "turn it up/down".
fn relative_volume_change(utterance: &str) -> Option<i8> {
    match utterance {
        "turn the volume up"
        | "turn up the volume"
        | "turn volume up"
        | "turn up volume"
        | "volume up"
        | "louder"
        | "turn it up"
        | "turn the music up"
        | "turn up the music" => Some(15),
        "turn the volume down"
        | "turn down the volume"
        | "turn volume down"
        | "turn down volume"
        | "volume down"
        | "quieter"
        | "softer"
        | "turn it down"
        | "turn the music down"
        | "turn down the music" => Some(-15),
        _ => None,
    }
}

/// `volume 30`, `volume 30%`, `volume to 30 percent`, `set volume to 30%`, `set the volume to 30`,
/// plus Amazon Echo's 1–10 scale (`volume 4` → `40%`, `set volume to 7` → `70%` when no `%` or
/// `"percent"` unit is spoken).
fn volume_percent(utterance: &str) -> Option<u8> {
    let explicit_percent = utterance.ends_with('%') || utterance.ends_with(" percent");
    let (rest, raw) = trailing_percent(utterance, 0)?;
    let matches_prefix = matches!(
        rest,
        "volume" | "volume to" | "set volume to" | "set the volume to" | "spotify volume"
            | "spotify volume to"
    );
    if !matches_prefix {
        return None;
    }
    if !explicit_percent && (1..=10).contains(&raw) {
        Some(raw * 10)
    } else {
        Some(raw)
    }
}

/// Splits a trailing `N`, `N%` or `N percent` off `text`: what comes before it, and `N` if it is
/// a whole number from `min` to 100.
fn trailing_percent(text: &str, min: u8) -> Option<(&str, u8)> {
    let text = text.strip_suffix(" percent").unwrap_or(text);
    let (rest, number) = text.rsplit_once(' ')?;
    let number = number.strip_suffix('%').unwrap_or(number);
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) || number.len() > 3 {
        return None;
    }
    let value: u8 = number.parse().ok()?;
    (min..=100).contains(&value).then_some((rest.trim_end(), value))
}

// --- Hue -----------------------------------------------------------------------------------

/// What a Hue command does to its target.
#[derive(Debug, Clone, PartialEq)]
enum LightOp {
    Switch(bool),
    Brightness(u8),
    BrightnessDelta(i8),
    Color(String),
    ColorTempK(u16),
    BrightnessAndColor { brightness: u8, color: String },
}

/// One way of reading a Hue command; a message can have more than one ("turn office warm
/// white" splits as "office warm" + "white" too), and only one may resolve.
#[derive(Debug, Clone, PartialEq)]
enum HueParse {
    Light { target: String, op: LightOp },
    Scene { scene: String, room: Option<String> },
}

fn hue_action(utterance: &str, snapshots: &[HueSnapshot]) -> Option<ReflexAction> {
    if matches!(
        utterance,
        "all lights off"
            | "turn off all lights"
            | "turn off all the lights"
            | "shut off all lights"
            | "shut off all the lights"
            | "switch off all lights"
            | "switch off all the lights"
            | "lights out"
    ) {
        return Some(ReflexAction {
            server: HUE_SERVER_ID,
            tool: ALL_LIGHTS_OFF,
            arguments: Map::new(),
            confirmation: "All lights are off.".to_owned(),
        });
    }
    let mut found: Vec<ReflexAction> = Vec::new();
    for parse in hue_parses(utterance) {
        if let Some(action) = resolve(&parse, snapshots) {
            if !found.contains(&action) {
                found.push(action);
            }
        }
    }
    // Two readings that both name something real: not certain, so not a reflex.
    match found.len() {
        1 => found.pop(),
        _ => None,
    }
}

/// Strips leading `"the lights in "` / `"lights in "` / `"the lamp in "` from a Hue target so
/// `"turn off the lights in the office"` resolves cleanly to `"the office"`.
fn clean_hue_target(raw: &str) -> &str {
    let t = raw.trim();
    for prefix in [
        "the lights in ",
        "lights in ",
        "the light in ",
        "light in ",
        "the lamps in ",
        "lamps in ",
        "the lamp in ",
        "lamp in ",
    ] {
        if let Some(room) = t.strip_prefix(prefix) {
            return room.trim();
        }
    }
    t
}

/// Parses a trailing Kelvin temperature (`2700k`, `3000 kelvin`, `4000 k`) clamped to 2000–6500K.
fn trailing_kelvin(text: &str) -> Option<(&str, u16)> {
    let trimmed = text.trim_end();
    let (rest, raw_num) = if let Some(before) = trimmed.strip_suffix(" kelvin") {
        before.trim_end().rsplit_once(' ')?
    } else if let Some(before) = trimmed.strip_suffix(" k") {
        before.trim_end().rsplit_once(' ')?
    } else {
        let (r, last) = trimmed.rsplit_once(' ')?;
        let num = last.strip_suffix('k')?;
        (r, num)
    };
    if raw_num.len() != 4 || !raw_num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let k: u16 = raw_num.parse().ok()?;
    (2000..=6500).contains(&k).then_some((rest.trim_end(), k))
}

fn hue_parses(u: &str) -> Vec<HueParse> {
    let mut out = Vec::new();
    let light = |target: &str, op: LightOp| HueParse::Light {
        target: clean_hue_target(target).to_owned(),
        op,
    };

    // On / off: "turn off X", "switch on X", "turn X off", "shut X off", "X lights off".
    for (prefix, on) in [
        ("turn off ", false),
        ("switch off ", false),
        ("shut off ", false),
        ("turn on ", true),
        ("switch on ", true),
    ] {
        if let Some(target) = u.strip_prefix(prefix) {
            out.push(light(target, LightOp::Switch(on)));
        }
    }
    for (suffix, on) in [(" off", false), (" on", true)] {
        if let Some(head) = u.strip_suffix(suffix) {
            for prefix in ["turn ", "switch ", "shut "] {
                if let Some(target) = head.strip_prefix(prefix) {
                    out.push(light(target, LightOp::Switch(on)));
                }
            }
            if ends_with_light_word(head) {
                out.push(light(head, LightOp::Switch(on)));
            }
        }
    }

    // Named brightness shortcuts: "set X to full/half/minimum brightness", "X full brightness".
    for (phrase, pct) in [
        ("full brightness", 100u8),
        ("max brightness", 100u8),
        ("maximum brightness", 100u8),
        ("half brightness", 50u8),
        ("minimum brightness", 1u8),
        ("lowest brightness", 1u8),
    ] {
        if let Some(rest) = u.strip_suffix(phrase) {
            let head = rest.trim_end().strip_suffix(" to").unwrap_or(rest.trim_end()).trim_end();
            let target = head
                .strip_prefix("set ")
                .or_else(|| head.strip_prefix("make "))
                .unwrap_or(head);
            if !target.is_empty() {
                out.push(light(target, LightOp::Brightness(pct)));
            }
        }
    }

    // Relative brightness: "dim X", "brighten X", "dim X by 20%", "make X dimmer/brighter".
    for (prefix, sign) in [("dim ", -1i8), ("brighten ", 1i8)] {
        if let Some(rest) = u.strip_prefix(prefix) {
            if let Some((before_pct, pct)) = trailing_percent(rest, 1) {
                if let Some(target) = before_pct.strip_suffix(" by") {
                    let step = i8::try_from(pct.min(99)).unwrap_or(20) * sign;
                    out.push(light(target, LightOp::BrightnessDelta(step)));
                }
            } else {
                // Bare "dim office" / "brighten living room" (no trailing percent) -> ±20%.
                out.push(light(rest, LightOp::BrightnessDelta(20 * sign)));
            }
        }
    }
    for (suffix, delta) in [(" dimmer", -20i8), (" brighter", 20i8)] {
        if let Some(head) = u.strip_suffix(suffix) {
            let target = head
                .strip_prefix("make ")
                .or_else(|| head.strip_prefix("turn "))
                .unwrap_or(head);
            out.push(light(target, LightOp::BrightnessDelta(delta)));
        }
    }

    // Relative white temperature: "make X warmer/cooler".
    for (suffix, color) in [(" warmer", "warm white"), (" cooler", "cool white")] {
        if let Some(head) = u.strip_suffix(suffix) {
            if let Some(target) = head
                .strip_prefix("make ")
                .or_else(|| head.strip_prefix("turn "))
            {
                out.push(light(target, LightOp::Color(color.to_owned())));
            }
        }
    }

    // Absolute Kelvin: "set X to 2700k", "make X 3000 kelvin".
    if let Some((rest, k)) = trailing_kelvin(u) {
        let head = rest.strip_suffix(" to").unwrap_or(rest).trim_end();
        if let Some(target) = head
            .strip_prefix("set ")
            .or_else(|| head.strip_prefix("make "))
            .or_else(|| head.strip_prefix("turn "))
            .or_else(|| head.strip_prefix("change "))
        {
            out.push(light(target, LightOp::ColorTempK(k)));
        } else if ends_with_light_word(head) {
            out.push(light(head, LightOp::ColorTempK(k)));
        }
    }

    // Brightness (and combined brightness + color):
    // "dim X to 30%", "set X to 40%", "set X 40%", "turn X down to 30%",
    // "set X to warm white at 30%", "make X purple at 50%", "X lights 50%".
    if let Some((rest, pct)) = trailing_percent(u, 1) {
        let (head, had_to) = match rest.strip_suffix(" to") {
            Some(head) => (head, true),
            None => (rest, false),
        };
        let (head_at, had_at) = match rest.strip_suffix(" at") {
            Some(h) => (h, true),
            None => (rest, false),
        };
        // Combined color + brightness: "set office to warm white at 30%" or "office purple 50%".
        let combo_base = if had_at { head_at } else { rest };
        for (color_rest, color) in color_splits(combo_base) {
            let target = color_rest
                .strip_prefix("make ")
                .or_else(|| color_rest.strip_prefix("turn "))
                .or_else(|| color_rest.strip_prefix("change ").and_then(|a| a.strip_suffix(" to")))
                .or_else(|| color_rest.strip_prefix("set ").map(|a| a.strip_suffix(" to").unwrap_or(a)));
            if let Some(target) = target {
                out.push(light(
                    target,
                    LightOp::BrightnessAndColor {
                        brightness: pct,
                        color,
                    },
                ));
            } else if ends_with_light_word(color_rest.strip_suffix(" to").unwrap_or(color_rest)) {
                out.push(light(
                    color_rest.strip_suffix(" to").unwrap_or(color_rest),
                    LightOp::BrightnessAndColor {
                        brightness: pct,
                        color,
                    },
                ));
            }
        }
        if let Some(target) = head
            .strip_prefix("dim ")
            .or_else(|| head.strip_prefix("brighten "))
        {
            if !target.ends_with(" by") {
                out.push(light(target, LightOp::Brightness(pct)));
            }
        } else if had_to {
            if let Some(target) = head
                .strip_prefix("turn ")
                .and_then(|a| a.strip_suffix(" down").or_else(|| a.strip_suffix(" up")))
            {
                out.push(light(target, LightOp::Brightness(pct)));
            } else if let Some(after) = head.strip_prefix("set ") {
                let target = after
                    .strip_prefix("the brightness of ")
                    .or_else(|| after.strip_prefix("brightness of "))
                    .or_else(|| after.strip_suffix(" brightness"))
                    .unwrap_or(after);
                out.push(light(target, LightOp::Brightness(pct)));
            }
        } else if let Some(after) = head.strip_prefix("set ") {
            let target = after.strip_suffix(" brightness").unwrap_or(after);
            out.push(light(target, LightOp::Brightness(pct)));
        } else if let Some(target) = head.strip_suffix(" brightness") {
            out.push(light(target, LightOp::Brightness(pct)));
        } else if ends_with_light_word(head) {
            out.push(light(head, LightOp::Brightness(pct)));
        }
    }

    // Color: "make X purple", "turn X [to] blue", "change X to gold", "set X [to] warm white",
    // "X lights warm white".
    for (rest, color) in color_splits(u) {
        if let Some(target) = rest
            .strip_prefix("make ")
            .or_else(|| rest.strip_prefix("turn "))
            .or_else(|| rest.strip_prefix("change "))
        {
            let target = target.strip_suffix(" to").unwrap_or(target);
            out.push(light(target, LightOp::Color(color.clone())));
        } else if let Some(after) = rest.strip_prefix("set ") {
            let target = after.strip_suffix(" to").unwrap_or(after);
            out.push(light(target, LightOp::Color(color.clone())));
        } else if ends_with_light_word(rest.strip_suffix(" to").unwrap_or(rest)) {
            out.push(light(
                rest.strip_suffix(" to").unwrap_or(rest),
                LightOp::Color(color.clone()),
            ));
        }
    }

    // Scenes:
    // - "activate Relax [in Living room]"
    // - "turn on Relax [in Living room]"
    // - "set <room> to <scene>" / "put <room> on <scene>"
    // - "<scene> mode [in <room>]"
    let mut push_scene_with_in = |rest: &str| {
        out.push(HueParse::Scene {
            scene: scene_name(rest),
            room: None,
        });
        let mut at = 0;
        while let Some(found) = rest[at..].find(" in ") {
            let split = at + found;
            out.push(HueParse::Scene {
                scene: scene_name(&rest[..split]),
                room: Some(rest[split + 4..].trim().to_owned()),
            });
            at = split + 4;
        }
    };
    if let Some(rest) = u.strip_prefix("activate ") {
        push_scene_with_in(rest);
    }
    if let Some(rest) = u.strip_prefix("turn on ") {
        push_scene_with_in(rest);
    }
    if let Some((room_part, scene_part)) = u
        .strip_prefix("set ")
        .and_then(|r| r.split_once(" to "))
        .or_else(|| u.strip_prefix("put ").and_then(|r| r.split_once(" on ")))
    {
        out.push(HueParse::Scene {
            scene: scene_name(scene_part),
            room: Some(clean_hue_target(room_part).to_owned()),
        });
    }
    if let Some(before_mode) = u.strip_suffix(" mode") {
        out.push(HueParse::Scene {
            scene: scene_name(before_mode),
            room: None,
        });
    } else if let Some((scene_part, room_part)) = u.split_once(" mode in ") {
        out.push(HueParse::Scene {
            scene: scene_name(scene_part),
            room: Some(clean_hue_target(room_part).to_owned()),
        });
    }
    out.retain(|parse| match parse {
        HueParse::Light { target, .. } => !target.is_empty(),
        HueParse::Scene { scene, room } => {
            !scene.is_empty() && room.as_ref().is_none_or(|room| !room.is_empty())
        }
    });
    out
}

/// "the Relax scene" -> "relax".
fn scene_name(phrase: &str) -> String {
    let phrase = phrase.trim();
    phrase.strip_suffix(" scene").unwrap_or(phrase).trim().to_owned()
}

fn ends_with_light_word(phrase: &str) -> bool {
    phrase
        .rsplit_once(' ')
        .is_some_and(|(head, last)| !head.trim().is_empty() && COMMAND_LIGHT_WORDS.contains(&last))
}

/// Every split of `u` into `(rest, color)` whose last one or two words are a named Hue color
/// (`purple`, `warm white`). Never a `#rrggbb` code: those are for the model.
fn color_splits(u: &str) -> Vec<(&str, String)> {
    let words: Vec<&str> = u.split(' ').collect();
    let mut out = Vec::new();
    for take in [2usize, 1] {
        if words.len() <= take {
            continue;
        }
        let color = words[words.len() - take..].join(" ");
        if color.chars().all(|c| c.is_alphabetic() || c == ' ') && parse_hue_color(&color).is_some() {
            let rest_len = words[..words.len() - take].join(" ").len();
            out.push((&u[..rest_len], color));
        }
    }
    out
}

/// Lowercase, single-spaced, straight apostrophes, without a leading "the" or "my".
fn normalize_name(name: &str) -> String {
    let joined = name
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
        .replace('\u{2019}', "'");
    for article in ["the ", "my "] {
        if let Some(rest) = joined.strip_prefix(article) {
            return rest.to_owned();
        }
    }
    joined
}

/// A thing a target phrase can name.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Entity {
    /// A room or zone.
    Group { bridge: usize, id: String, name: String },
    Light { bridge: usize, id: String, name: String, is_plug: bool },
}

/// Returns `true` when `haystack` contains `needle` as a contiguous whole-word sequence
/// (e.g. `"home office"` contains `"office"`, while `"office"` does NOT contain `"off"`).
fn contains_whole_words(haystack: &str, needle: &str) -> bool {
    let hay: Vec<&str> = haystack.split_whitespace().collect();
    let ned: Vec<&str> = needle.split_whitespace().collect();
    !ned.is_empty() && hay.windows(ned.len()).any(|w| w == ned.as_slice())
}

/// The one room, zone or light `phrase` names (exact normalized match first, else a unique
/// whole-word room/zone/light match across all paired bridges), or `None` if it names nothing or
/// more than one thing.
fn resolve_entity(phrase: &str, snapshots: &[HueSnapshot]) -> Option<Entity> {
    let full = normalize_name(phrase);
    let mut variants = vec![full.clone()];
    if let Some((head, last)) = full.rsplit_once(' ') {
        if LIGHT_WORDS.contains(&last) && !head.trim().is_empty() {
            variants.push(normalize_name(head));
        }
    }
    let mut found: Vec<Entity> = Vec::new();
    let push_unique = |list: &mut Vec<Entity>, entity: Entity| {
        if !list.contains(&entity) {
            list.push(entity);
        }
    };
    for (bridge, snapshot) in snapshots.iter().enumerate() {
        for group in snapshot.rooms.values().chain(snapshot.zones.values()) {
            if variants.contains(&normalize_name(&group.name)) {
                push_unique(
                    &mut found,
                    Entity::Group {
                        bridge,
                        id: group.id.clone(),
                        name: group.name.clone(),
                    },
                );
            }
        }
        for light in snapshot.lights.values() {
            if variants.contains(&normalize_name(&light.name)) {
                push_unique(
                    &mut found,
                    Entity::Light {
                        bridge,
                        id: light.id.clone(),
                        name: light.name.clone(),
                        is_plug: light.is_plug(),
                    },
                );
            }
        }
    }
    if found.is_empty() {
        // Unique whole-word fallback so `"office lights purple"` resolves to `"Home Office"`
        // when no exact `"Office"` room exists.
        let fallback_target = variants.last().map(String::as_str).unwrap_or("");
        if !fallback_target.is_empty() {
            for (bridge, snapshot) in snapshots.iter().enumerate() {
                for group in snapshot.rooms.values().chain(snapshot.zones.values()) {
                    if contains_whole_words(&normalize_name(&group.name), fallback_target) {
                        push_unique(
                            &mut found,
                            Entity::Group {
                                bridge,
                                id: group.id.clone(),
                                name: group.name.clone(),
                            },
                        );
                    }
                }
                for light in snapshot.lights.values() {
                    if contains_whole_words(&normalize_name(&light.name), fallback_target) {
                        push_unique(
                            &mut found,
                            Entity::Light {
                                bridge,
                                id: light.id.clone(),
                                name: light.name.clone(),
                                is_plug: light.is_plug(),
                            },
                        );
                    }
                }
            }
        }
    }
    match found.as_slice() {
        [one] => Some(one.clone()),
        _ => None,
    }
}

fn resolve(parse: &HueParse, snapshots: &[HueSnapshot]) -> Option<ReflexAction> {
    match parse {
        HueParse::Light { target, op } => resolve_light(target, op, snapshots),
        HueParse::Scene { scene, room } => resolve_scene(scene, room.as_deref(), snapshots),
    }
}

fn resolve_light(target: &str, op: &LightOp, snapshots: &[HueSnapshot]) -> Option<ReflexAction> {
    let (tool, key, name, is_group) = match resolve_entity(target, snapshots)? {
        Entity::Group { name, .. } => (SET_ROOM_LIGHT, "room", name, true),
        // Never a smart plug: switching one always asks first (`hue__set_plug`, `Mutating`).
        Entity::Light { is_plug: true, .. } => return None,
        Entity::Light { name, .. } => (SET_LIGHT, "light", name, false),
    };
    let mut arguments = Map::new();
    arguments.insert(key.to_owned(), json!(name));
    let state = match op {
        LightOp::Switch(on) => {
            arguments.insert("on".to_owned(), json!(on));
            if *on { "on" } else { "off" }.to_owned()
        }
        LightOp::Brightness(pct) => {
            arguments.insert("brightness".to_owned(), json!(pct));
            format!("at {pct}%")
        }
        LightOp::BrightnessDelta(delta) => {
            arguments.insert("brightness_delta".to_owned(), json!(delta));
            if *delta < 0 { "dimmer" } else { "brighter" }.to_owned()
        }
        LightOp::Color(color) => {
            arguments.insert("color".to_owned(), json!(color));
            color.clone()
        }
        LightOp::ColorTempK(k) => {
            arguments.insert("color_temp_k".to_owned(), json!(k));
            format!("{k}K")
        }
        LightOp::BrightnessAndColor { brightness, color } => {
            arguments.insert("brightness".to_owned(), json!(brightness));
            arguments.insert("color".to_owned(), json!(color));
            format!("{color} at {brightness}%")
        }
    };
    Some(ReflexAction {
        server: HUE_SERVER_ID,
        tool,
        arguments,
        confirmation: light_confirmation(&name, is_group, &state),
    })
}

/// "Office lights are off.", "Upstairs lights are at 30%.", "Desk lamp is purple."
fn light_confirmation(name: &str, is_group: bool, state: &str) -> String {
    let name = name.trim();
    let plural = name
        .rsplit(' ')
        .next()
        .is_some_and(|last| last.eq_ignore_ascii_case("lights"));
    if is_group && !plural {
        format!("{} lights are {state}.", capitalized(name))
    } else if plural {
        format!("{} are {state}.", capitalized(name))
    } else {
        format!("{} is {state}.", capitalized(name))
    }
}

fn capitalized(name: &str) -> String {
    let mut chars = name.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

fn resolve_scene(scene: &str, room: Option<&str>, snapshots: &[HueSnapshot]) -> Option<ReflexAction> {
    let room = match room {
        Some(phrase) => match resolve_entity(phrase, snapshots)? {
            Entity::Group { bridge, id, name } => Some((bridge, id, name)),
            Entity::Light { .. } => return None,
        },
        None => None,
    };
    let wanted = normalize_name(scene);
    let mut found: Vec<&str> = Vec::new();
    for (bridge, snapshot) in snapshots.iter().enumerate() {
        for candidate in snapshot.scenes.values() {
            if normalize_name(&candidate.name) != wanted {
                continue;
            }
            let in_room = room.as_ref().is_none_or(|(b, id, _)| {
                *b == bridge && candidate.group.as_deref() == Some(id.as_str())
            });
            if in_room {
                found.push(candidate.name.as_str());
            }
        }
    }
    // The same scene name in several rooms (very common: "Relax"): the model asks which.
    let [name] = found.as_slice() else {
        return None;
    };
    let mut arguments = Map::new();
    arguments.insert("scene".to_owned(), json!(name));
    let confirmation = match &room {
        Some((_, _, room_name)) => {
            arguments.insert("room".to_owned(), json!(room_name));
            format!("{} is on in {room_name}.", capitalized(name))
        }
        None => format!("{} is on.", capitalized(name)),
    };
    Some(ReflexAction {
        server: HUE_SERVER_ID,
        tool: ACTIVATE_SCENE,
        arguments,
        confirmation,
    })
}

/// Deterministic zero-LLM local replies (time, date, day of week) that need no MCP tool call and
/// run in `< 1 ms` from the host's local clock. Returns `None` for anything ambiguous (e.g. a
/// different city's timezone or relative days like "tomorrow") so the model handles it.
pub(crate) fn match_local_reply(message: &str) -> Option<String> {
    match_local_reply_at(message, Local::now())
}

pub(crate) fn match_local_reply_at(message: &str, now: DateTime<Local>) -> Option<String> {
    let trimmed = message.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_REFLEX_CHARS {
        return None;
    }
    if let Some(calc) = match_quick_calc_or_unit(trimmed) {
        return Some(calc);
    }
    let lower = trimmed.to_lowercase().replace('\u{2019}', "'");
    let body = lower.trim_end_matches(['.', '!', '?']).trim_end();
    if body.is_empty()
        || !body
            .chars()
            .all(|c| c.is_alphanumeric() || c == ' ' || c == '\'')
    {
        return None;
    }
    let mut words: Vec<&str> = body.split_whitespace().collect();
    if words.first() == Some(&"please") {
        words.remove(0);
    }
    if words.last() == Some(&"please") {
        words.pop();
    }
    if words.is_empty() || words.iter().any(|w| NOT_SINGLE_INTENT.contains(w)) {
        return None;
    }
    let normalized = words.join(" ");
    match normalized.as_str() {
        "what time is it"
        | "what's the time"
        | "whats the time"
        | "what is the time"
        | "tell me the time"
        | "current time" => {
            let formatted = now.format("%-I:%M %p").to_string();
            Some(format!("It's {formatted}."))
        }
        "what's the date"
        | "whats the date"
        | "what is the date"
        | "what's today's date"
        | "whats todays date"
        | "what is today's date"
        | "what is todays date"
        | "today's date"
        | "todays date"
        | "what day is it"
        | "what day is today" => {
            let formatted = now.format("%A, %B %-d").to_string();
            Some(format!("Today is {formatted}."))
        }
        _ => None,
    }
}

/// Maximum magnitude handled by the zero-LLM quick calculator (well inside exact `f64` integer
/// precision and everyday assistant queries; anything larger falls through to the model).
const MAX_CALC_MAGNITUDE: f64 = 1e12;
/// Minimum non-zero magnitude kept exact under 4-decimal formatting.
const MIN_CALC_NONZERO: f64 = 1e-4;

/// Parses an everyday decimal number without scientific notation or ambiguous decimal commas
/// (commas are accepted only as standard 3-digit thousands separators like `1,250.50`).
fn parse_safe_num(raw: &str) -> Option<f64> {
    let s = raw.trim();
    if s.is_empty() || s.contains(['e', 'E']) {
        return None;
    }
    let unsigned = s.strip_prefix('-').unwrap_or(s);
    if unsigned.contains(',') {
        let int_part = unsigned.split('.').next().unwrap_or("");
        let mut groups = int_part.split(',');
        let first = groups.next()?;
        if first.is_empty() || first.len() > 3 || !first.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        for g in groups {
            if g.len() != 3 || !g.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
    }
    let cleaned = s.replace(',', "");
    let v: f64 = cleaned.parse().ok()?;
    if !v.is_finite() || v.abs() > MAX_CALC_MAGNITUDE {
        return None;
    }
    if v != 0.0 && v.abs() < MIN_CALC_NONZERO {
        return None;
    }
    Some(v)
}

fn check_safe_result(v: f64) -> Option<f64> {
    if !v.is_finite() || v.abs() > MAX_CALC_MAGNITUDE {
        return None;
    }
    if v != 0.0 && v.abs() < MIN_CALC_NONZERO {
        return None;
    }
    Some(if v == 0.0 { 0.0 } else { v })
}

/// Deterministic zero-LLM arithmetic and temperature conversions (`< 1 ms`, exact within everyday
/// bounds; scientific notation, extreme magnitudes, or sub-`1e-4` results fall through to the LLM):
/// - Percentage: `"15% of 84"`, `"what is 20% of $150?"`
/// - Temperature: `"72 F to C"`, `"22°C to F"`, `"convert 98.6 f to c"`
/// - Simple binary arithmetic: `"48 * 12"`, `"1250 / 4"`, `"184 + 97"`, `"500 - 137"`
fn match_quick_calc_or_unit(trimmed: &str) -> Option<String> {
    let lower = trimmed
        .to_lowercase()
        .replace('\u{2019}', "'")
        .replace('°', " ");
    let mut s = lower.trim().trim_end_matches(['?', '!', '.']).trim();
    for prefix in ["what is ", "what's ", "whats ", "calculate ", "convert "] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.trim();
            break;
        }
    }
    if s.is_empty() {
        return None;
    }

    // 1. Percentage: "<pct>% of <base>"
    if let Some((pct_raw, base_raw)) = s.split_once("% of ") {
        let pct = parse_safe_num(pct_raw)?;
        let base_trimmed = base_raw.trim();
        let currency = base_trimmed.starts_with('$');
        let base_num_str = base_trimmed.strip_prefix('$').unwrap_or(base_trimmed);
        let base = parse_safe_num(base_num_str)?;
        if currency && (pct < 0.0 || base < 0.0) {
            return None;
        }
        let res = check_safe_result(pct * base / 100.0)?;
        return Some(if currency {
            format!("{}% of {} is ${:.2}.", fmt_num(pct), base_trimmed, res)
        } else {
            format!("{}% of {} is {}.", fmt_num(pct), fmt_num(base), fmt_num(res))
        });
    }

    // 2. Temperature: "<val> <f|c> to/in <c|f>"
    let tokens: Vec<&str> = s.split_whitespace().collect();
    if tokens.len() == 4 && matches!(tokens[2], "to" | "in") {
        if let Some(val) = parse_safe_num(tokens[0]) {
            if val.abs() > 1e6 {
                return None;
            }
            let from = parse_temp_unit(tokens[1]);
            let to = parse_temp_unit(tokens[3]);
            match (from, to) {
                (Some('F'), Some('C')) => {
                    let c = (val - 32.0) * 5.0 / 9.0;
                    let c = if c.abs() < 0.05 { 0.0 } else { c };
                    return Some(format!("{}°F is {:.1}°C.", fmt_num(val), c));
                }
                (Some('C'), Some('F')) => {
                    let f = val * 9.0 / 5.0 + 32.0;
                    let f = if f.abs() < 0.05 { 0.0 } else { f };
                    return Some(format!("{}°C is {:.1}°F.", fmt_num(val), f));
                }
                _ => {}
            }
        }
    }

    // 3. Simple binary arithmetic: "<a> <op> <b>" (strictly 3 tokens, no variables/parens)
    if tokens.len() == 3 {
        let a = parse_safe_num(tokens[0])?;
        let b = parse_safe_num(tokens[2])?;
        // Avoid misreading year ranges like "2024 - 2025" as subtraction.
        if tokens[1] == "-"
            && (1900.0..=2100.0).contains(&a)
            && (1900.0..=2100.0).contains(&b)
            && a.fract() == 0.0
            && b.fract() == 0.0
        {
            return None;
        }
        let (sym, raw_res) = match tokens[1] {
            "+" => ("+", a + b),
            "-" => ("-", a - b),
            "*" | "x" | "×" => ("×", a * b),
            "/" | "÷" if b != 0.0 => ("÷", a / b),
            _ => return None,
        };
        let res = check_safe_result(raw_res)?;
        return Some(format!("{} {sym} {} = {}.", fmt_num(a), fmt_num(b), fmt_num(res)));
    }

    None
}

fn parse_temp_unit(token: &str) -> Option<char> {
    match token {
        "f" | "fahrenheit" => Some('F'),
        "c" | "celsius" | "centigrade" => Some('C'),
        _ => None,
    }
}

fn fmt_num(v: f64) -> String {
    let mut rounded = (v * 10_000.0).round() / 10_000.0;
    if rounded == 0.0 {
        rounded = 0.0;
    }
    if (rounded - rounded.trunc()).abs() < 1e-9 {
        format!("{:.0}", rounded)
    } else {
        let s = format!("{rounded:.4}");
        s.trim_end_matches('0').trim_end_matches('.').to_owned()
    }
}

/// Zero-LLM spoken Hue status answers directly from in-RAM [`HueSnapshot`]s:
/// - Whole-home: `"which lights are on?"`, `"what lights are on?"`, `"are any lights on?"`
///   (names active rooms aloud so headless voice satellites answer in `< 1 ms`).
/// - Room / single light: `"are the office lights on?"`, `"is the desk lamp on?"`,
///   `"what brightness is the office?"`.
pub(crate) fn match_hue_status_reply(message: &str, snapshots: &[HueSnapshot]) -> Option<String> {
    if snapshots.is_empty() {
        return None;
    }
    let lower = message.trim().to_lowercase().replace('\u{2019}', "'");
    let body = lower.trim_end_matches(['?', '.', '!']).trim();
    let q = body.split_whitespace().collect::<Vec<_>>().join(" ");

    if matches!(
        q.as_str(),
        "which lights are on" | "what lights are on" | "are any lights on"
    ) {
        let mut active_rooms: Vec<String> = Vec::new();
        let mut any_non_plug_light = false;
        let mut any_light_on = false;
        for snap in snapshots {
            for light in snap.lights.values().filter(|l| !l.is_plug()) {
                any_non_plug_light = true;
                if light.on {
                    any_light_on = true;
                }
            }
            for room in snap.rooms.values() {
                if snap.lights_in(&room.id).iter().any(|l| !l.is_plug() && l.on) {
                    active_rooms.push(room.name.clone());
                }
            }
        }
        if !any_non_plug_light {
            return None;
        }
        active_rooms.sort();
        active_rooms.dedup();
        if !any_light_on {
            return Some("All lights are off.".to_owned());
        }
        return Some(match active_rooms.as_slice() {
            [] => "Some lights are on.".to_owned(),
            [one] => format!("{one} lights are on."),
            [a, b] => format!("{a} and {b} lights are on."),
            [head @ .., last] if active_rooms.len() <= 4 => {
                format!("{}, and {last} lights are on.", head.join(", "))
            }
            many => format!("{} rooms have lights on.", many.len()),
        });
    }

    let target = q
        .strip_prefix("are ")
        .and_then(|r| r.strip_suffix(" on"))
        .or_else(|| q.strip_prefix("is ").and_then(|r| r.strip_suffix(" on")))
        .or_else(|| q.strip_prefix("what brightness is "))
        .or_else(|| q.strip_prefix("what is the brightness of "))
        .or_else(|| q.strip_prefix("what's the brightness of "))?;
    let entity = resolve_entity(clean_hue_target(target), snapshots)?;
    match entity {
        Entity::Light { is_plug: true, .. } => None,
        Entity::Light {
            bridge, id, name, ..
        } => {
            let light = snapshots.get(bridge)?.lights.get(&id)?;
            if !light.on {
                Some(format!("{name} is off."))
            } else if let Some(bri) = light.brightness {
                Some(format!("{name} is on at {:.0}%.", bri.round()))
            } else {
                Some(format!("{name} is on."))
            }
        }
        Entity::Group { bridge, id, name } => {
            let snap = snapshots.get(bridge)?;
            let non_plug_lights: Vec<_> = snap
                .lights_in(&id)
                .into_iter()
                .filter(|l| !l.is_plug())
                .collect();
            if non_plug_lights.is_empty() {
                return None;
            }
            let on_lights: Vec<_> = non_plug_lights.into_iter().filter(|l| l.on).collect();
            if on_lights.is_empty() {
                return Some(format!("{name} lights are off."));
            }
            let bris: Vec<f64> = on_lights.iter().filter_map(|l| l.brightness).collect();
            if bris.is_empty() {
                Some(format!("{name} lights are on."))
            } else {
                let avg = (bris.iter().sum::<f64>() / bris.len() as f64).round();
                Some(format!("{name} lights are on at {avg:.0}%."))
            }
        }
    }
}

#[cfg(test)]
#[path = "reflex_tests.rs"]
mod tests;
