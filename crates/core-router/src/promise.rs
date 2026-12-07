//! Issue #48: "promise without acting". A small local model asked to change something sometimes
//! answers in prose ("I'll turn them purple") and calls no tool, so nothing happens while the reply
//! says it did. These deterministic checks decide whether a finished, tool-less reply is such a
//! promise, so the router can hold it back and retry once with `tool_choice: "required"`.
//!
//! Deliberately narrow: a first-person claim or promise of a *state-changing* verb ("turn", "set",
//! "add", "pause", ...), a leaked raw tool call, or a reply that opens with "Done". Never for a
//! read-only question ("which lights are on?"), and never for verbs that only read ("check",
//! "look"), so a forced retry cannot turn a question into an action.

/// What the user reads instead of an unexecuted promise when the single retry did not call a tool
/// either. Says plainly that nothing changed.
pub const UNEXECUTED_ACTION_NOTE: &str =
    "I didn't make that change: no action was run. Please try asking again.";

/// First words of a message that only asks about something.
const READ_ONLY_LEADS: &[&str] = &[
    "which", "what", "whats", "is", "are", "how", "show", "list", "where", "when", "who", "why",
];

/// Words that may stand between a lead and its verb ("I'll go ahead and turn", "I've now set").
const FILLERS: &[&str] = &[
    "go", "gone", "ahead", "and", "now", "just", "also", "quickly", "first", "then", "right",
    "away", "immediately", "successfully",
];

const BASE_VERBS: &[&str] = &[
    "turn", "set", "switch", "dim", "brighten", "change", "add", "create", "remind", "schedule",
    "pause", "play", "resume", "skip", "start", "stop", "activate", "make", "mark", "complete",
    "update", "delete", "remove", "move", "adjust", "lower", "raise", "increase", "decrease",
    "queue", "save", "cancel", "put", "shut", "color", "colour", "finish", "enable", "disable",
    "paint", "tint", "toggle", "lock", "unlock", "mute", "unmute", "shuffle", "send", "note",
    "log", "book", "reschedule", "rename", "archive", "snooze", "open", "close",
];

const PAST_VERBS: &[&str] = &[
    "turned", "set", "switched", "dimmed", "brightened", "changed", "added", "created",
    "reminded", "scheduled", "paused", "played", "resumed", "skipped", "started", "stopped",
    "activated", "made", "marked", "completed", "updated", "deleted", "removed", "moved",
    "adjusted", "lowered", "raised", "increased", "decreased", "queued", "saved", "cancelled",
    "canceled", "put", "shut", "colored", "coloured", "finished", "enabled", "disabled",
    "painted", "tinted", "toggled", "locked", "unlocked", "muted", "unmuted", "shuffled", "sent",
    "noted", "logged", "booked", "rescheduled", "renamed", "archived", "snoozed", "opened",
    "closed",
];

const ING_VERBS: &[&str] = &[
    "turning", "setting", "switching", "dimming", "brightening", "changing", "adding",
    "creating", "reminding", "scheduling", "pausing", "playing", "resuming", "skipping",
    "starting", "stopping", "activating", "making", "marking", "completing", "updating",
    "deleting", "removing", "moving", "adjusting", "lowering", "raising", "increasing",
    "decreasing", "queueing", "queuing", "saving", "cancelling", "canceling", "putting",
    "shutting", "coloring", "colouring", "finishing", "enabling", "disabling", "painting",
    "tinting", "toggling", "locking", "unlocking", "muting", "unmuting", "shuffling", "sending",
    "noting", "logging", "booking", "rescheduling", "renaming", "archiving", "snoozing",
    "opening", "closing",
];

#[derive(Clone, Copy)]
enum Forms {
    Any,
    Past,
    Ing,
}

impl Forms {
    fn contains(self, word: &str) -> bool {
        match self {
            Self::Any => {
                BASE_VERBS.contains(&word) || PAST_VERBS.contains(&word) || ING_VERBS.contains(&word)
            }
            Self::Past => PAST_VERBS.contains(&word),
            Self::Ing => ING_VERBS.contains(&word),
        }
    }
}

/// First-person and passive/third-person leads, longest first, and the verb forms that may follow
/// them (e.g. "I'll turn them purple", "They will now turn purple", "It has been added").
const LEADS: &[(&[&str], Forms)] = &[
    (&["i", "am", "going", "to"], Forms::Any),
    (&["i'm", "going", "to"], Forms::Any),
    (&["i'm", "about", "to"], Forms::Any),
    (&["they", "have", "been"], Forms::Past),
    (&["it", "has", "been"], Forms::Past),
    (&["i", "will"], Forms::Any),
    (&["i'll"], Forms::Any),
    (&["let", "me"], Forms::Any),
    (&["they", "will"], Forms::Any),
    (&["they'll"], Forms::Any),
    (&["it", "will"], Forms::Any),
    (&["it'll"], Forms::Any),
    (&["will", "now"], Forms::Any),
    (&["have", "been"], Forms::Past),
    (&["has", "been"], Forms::Past),
    (&["are", "now"], Forms::Past),
    (&["is", "now"], Forms::Past),
    (&["i", "have"], Forms::Past),
    (&["i've"], Forms::Past),
    (&["i", "am"], Forms::Ing),
    (&["i'm"], Forms::Ing),
    (&["i"], Forms::Past),
];

/// Lowercase words (letters, digits and apostrophes), with typographic apostrophes made plain.
fn words(text: &str) -> Vec<String> {
    text.to_lowercase()
        .replace(['\u{2019}', '\u{2018}'], "'")
        .split(|c: char| !(c.is_alphanumeric() || c == '\''))
        .map(|w| w.trim_matches('\''))
        .filter(|w| !w.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Whether `user_message` only asks about something: its first word is a question word such as
/// "which", "what", "is" or "show". Such a turn is never held back or retried.
#[must_use]
pub fn is_read_only_question(user_message: &str) -> bool {
    words(user_message)
        .first()
        .is_some_and(|first| READ_ONLY_LEADS.contains(&first.trim_end_matches("'s")))
}

/// Whether `text` contains a tool call written out as text instead of made: `<tool_call>`, or a
/// JSON object with a `"name"` key.
fn leaks_tool_call(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("<tool_call>") || lower.contains("</tool_call>") {
        return true;
    }
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("{\"name\":") || compact.contains("\"tool_calls\":")
}

/// Whether the words claim or promise a state-changing action in the first person.
fn promises_action(words: &[String]) -> bool {
    // "Done!", "Okay, done." at the very start.
    if words.iter().take(3).any(|w| w == "done") {
        return true;
    }
    for start in 0..words.len() {
        for (lead, forms) in LEADS {
            let end = start + lead.len();
            if end > words.len() || words[start..end].iter().zip(lead.iter()).any(|(w, l)| w != l)
            {
                continue;
            }
            let verb = words[end..]
                .iter()
                .find(|w| !FILLERS.contains(&w.as_str()));
            if verb.is_some_and(|verb| forms.contains(verb)) {
                return true;
            }
            // The longest lead that matched here decides.
            break;
        }
    }
    false
}

/// Issue #48: whether a finished local reply that called **no** tool claims or promises an action
/// it never took (or wrote a tool call out as text, or, Issue #50, an `[Action run: ...]`
/// breadcrumb copied from Zone 2), for a `user_message` that is not a read-only question.
/// Deterministic; the caller checks that no tool call was made.
#[must_use]
pub fn looks_like_unexecuted_promise(text: &str, user_message: &str) -> bool {
    if text.trim().is_empty() || is_read_only_question(user_message) {
        return false;
    }
    leaks_tool_call(text)
        || crate::breadcrumb::mentions_action_breadcrumb(text)
        || promises_action(&words(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promises_and_claims_of_actions_are_caught() {
        let ask = "office lights purple";
        for reply in [
            "I'll turn them purple.",
            "Sure! I will turn the office lights purple now.",
            "I've turned the office lights purple.",
            "I’ve added “buy milk” to your tasks.",
            "I'll set a reminder for 9am tomorrow.",
            "I'll pause the music.",
            "Sure! I'll paint the lamp red.",
            "I've locked the front door.",
            "Let me turn the lights purple for you.",
            "I'm going to dim the office to 40%.",
            "I'll go ahead and switch them off.",
            "I have now set the office to purple.",
            "I'm turning the lights off.",
            "I turned the office lights purple.",
            "Done! The office is purple now.",
            "{\"name\": \"hue__set_room_light\", \"arguments\": {\"room\": \"Office\"}}",
            "<tool_call>hue__set_room_light</tool_call>",
            // Real-world third-person / passive-voice promises from local 7B models.
            "At 7:44 PM on Sunday, December 6th, the Office lights were set to 100% brightness in 4 of 4 lights. They will now turn purple.",
            "The office lights have been turned purple.",
            "They are now set to purple.",
            "The reminder has been added.",
            // Issue #50: a breadcrumb copied from Zone 2 instead of a call.
            "[Action run: hue__set_room_light(room=\"Office\", brightness=30)]",
            "Sure.
[action run: hue__set_room_light(room=\"Office\")]",
        ] {
            assert!(looks_like_unexecuted_promise(reply, ask), "{reply}");
        }
    }

    #[test]
    fn honest_answers_and_read_only_questions_are_left_alone() {
        let ask = "office lights purple";
        for reply in [
            "",
            "Which room do you mean: Office or Office 2?",
            "I'll need the name of the room first.",
            "Let me know which room you mean.",
            "I can't find a light called Office.",
            "I'm not able to change that light.",
            "Let me check which lights are on.",
            "The office has 2 of 3 lights on at 30% brightness.",
            "I don't have a tool to do that.",
        ] {
            assert!(!looks_like_unexecuted_promise(reply, ask), "{reply}");
        }
        // A read-only question is never retried, whatever the reply says.
        for ask in [
            "Which lights are on?",
            "what's playing",
            "Is the office light on?",
            "are my lights on",
            "How bright is the office?",
            "show my tasks",
            "list my reminders",
        ] {
            assert!(is_read_only_question(ask), "{ask}");
            assert!(!looks_like_unexecuted_promise("I've turned them off.", ask), "{ask}");
        }
        for ask in ["turn the office purple", "dim to 40%", "Isolate the office lights"] {
            assert!(!is_read_only_question(ask), "{ask}");
        }
    }
}
