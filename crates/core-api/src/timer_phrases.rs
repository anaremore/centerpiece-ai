//! Reads "set a timer" commands: how long, and what the timer is called.
//!
//! No timer is better than one for the wrong time. A duration is therefore read only where such a
//! command has one ("a 5 minute timer", "a timer for 5 minutes", "a timer called tea, 5 minutes"),
//! from its first word, and what follows it must not look like more of it. Otherwise the command
//! is not taken, and the assistant answers it.

use std::time::Duration;

/// A lowercase command without a "please" at its start or end.
pub(crate) fn without_please(low: &str) -> &str {
    let low = low.trim();
    let low = low
        .strip_prefix("please")
        .filter(|rest| rest.starts_with([' ', ',']))
        .unwrap_or(low);
    let low = low
        .strip_suffix("please")
        .filter(|rest| rest.ends_with([' ', ',']))
        .unwrap_or(low);
    low.trim_matches([' ', ','])
}

/// The name and duration of a lowercase "set / start a … timer …" command.
pub(crate) fn parse_set_command(low: &str) -> Option<(Option<String>, Duration)> {
    let words: Vec<&str> = low
        .split_whitespace()
        .map(|word| word.trim_matches(',').trim_end_matches(['.', ':']))
        .filter(|word| !word.is_empty())
        .collect();
    let words = match words.as_slice() {
        ["set" | "start", "me", rest @ ..] | ["set" | "start", rest @ ..] => rest,
        rest @ ["timer", ..] => rest,
        _ => return None,
    };
    let at = words.iter().position(|word| *word == "timer")?;
    let (before, after) = (&words[..at], &words[at + 1..]);
    let (after, called) = match after
        .iter()
        .position(|word| matches!(*word, "called" | "named" | "labeled" | "labelled"))
    {
        Some(i) => (&after[..i], Some(&after[i + 1..])),
        None => (after, None),
    };

    let mut found = Found::default();
    before_timer(before, !after.is_empty() || called.is_some(), &mut found)?;
    after_timer(after, &mut found)?;
    if let Some(name) = called {
        after_called(name, &mut found)?;
    }
    let secs = found.secs.filter(|secs| *secs >= 1.0)?;
    let secs = secs.min(f64::from(u32::MAX)).round();
    Some((found.name, Duration::from_secs_f64(secs)))
}

#[derive(Default)]
struct Found {
    secs: Option<f64>,
    name: Option<String>,
}

impl Found {
    /// `None` when there is a duration already: two of them contradict each other.
    fn set_secs(&mut self, secs: f64) -> Option<()> {
        self.secs.replace(secs).is_none().then_some(())
    }

    fn set_name(&mut self, words: &[&str]) {
        let name = without_articles(words).join(" ");
        if !name.is_empty() && name.len() <= 40 && !matches!(name.as_str(), "second" | "timer") {
            self.name = Some(name);
        }
    }
}

/// `"a 5 minute"`, `"a pasta"`, `"a 5 minute pasta"`, `"an hour and a half"`: what stands before
/// the word "timer". `more` says whether anything stands after it.
fn before_timer(words: &[&str], more: bool, found: &mut Found) -> Option<()> {
    let bare = without_articles(words);
    if bare.is_empty() {
        return Some(());
    }
    // "A second timer" is one more timer, never one of a second.
    if let ["second", rest @ ..] = bare {
        if rest.is_empty() || read_duration(without_articles(rest)).is_some() {
            return before_timer(rest, more, found);
        }
        if (1..rest.len()).any(|i| read_duration(&rest[i..]).is_some()) {
            return None;
        }
        found.set_name(bare);
        return more.then_some(());
    }
    for start in 0..=words.len() - bare.len() {
        let words = &words[start..];
        let Some(read) = read_duration(words) else {
            continue;
        };
        if read.rest.is_empty() {
            return found.set_secs(read.secs);
        }
        // "A 90s workout timer for 20 minutes": 90s is part of the name.
        if read.abbreviated {
            break;
        }
        let rest: Vec<&str> = read.rest.iter().map(String::as_str).collect();
        if !is_name(&rest, false) {
            return None;
        }
        found.set_name(&rest);
        return found.set_secs(read.secs);
    }
    // "A kitchen 5 minute timer".
    if let Some((name, secs)) = name_then_duration(bare, &[]) {
        found.set_name(name);
        return found.set_secs(secs);
    }
    found.set_name(words);
    more.then_some(())
}

/// `"for 5 minutes"`, `"to 5 minutes"`, `"for pasta for 5 minutes"`, `"right now"`, or nothing.
fn after_timer(words: &[&str], found: &mut Found) -> Option<()> {
    if found.secs.is_some() && is_harmless_tail(words) {
        return Some(());
    }
    let fillers = words
        .iter()
        .take_while(|word| matches!(**word, "please" | "right" | "now" | "here"))
        .count();
    let words = &words[fillers..];
    let time = without_lead_in(words);
    if let Some(read) = read_duration(time) {
        let rest: Vec<&str> = read.rest.iter().map(String::as_str).collect();
        return is_harmless_tail(&rest).then(|| found.set_secs(read.secs)).flatten();
    }
    if let ["for", about @ ..] = words {
        let (name, secs) = name_then_duration(about, &["for"])?;
        if found.name.is_none() && !matches!(name, ["me" | "us" | "myself"]) {
            found.set_name(name);
        }
        return found.set_secs(secs);
    }
    words.is_empty().then_some(())
}

/// `"pasta"`, or `"pasta for 10 minutes"` when the time has not been said yet.
fn after_called(words: &[&str], found: &mut Found) -> Option<()> {
    if let Some((name, secs)) = name_then_duration(words, &["for", "to", "of", ""]) {
        found.set_name(name);
        return found.set_secs(secs);
    }
    if contains_duration(words) {
        return None;
    }
    found.set_name(words);
    Some(())
}

/// A name followed by one of `joints` (`""` for none) and a duration that ends the phrase. With no
/// `joints` at all the duration follows directly.
fn name_then_duration<'a>(words: &'a [&'a str], joints: &[&str]) -> Option<(&'a [&'a str], f64)> {
    (1..words.len()).find_map(|end| {
        let (name, rest) = words.split_at(end);
        let joined = joints.contains(&rest[0]);
        if !joined && !joints.is_empty() && !joints.contains(&"") {
            return None;
        }
        let read = read_duration(if joined { without_lead_in(rest) } else { rest })?;
        let tail: Vec<&str> = read.rest.iter().map(String::as_str).collect();
        let clear = is_name(name, joined && rest[0] == "for")
            && (tail.is_empty() || (!joints.is_empty() && is_harmless_tail(&tail)));
        clear.then_some((name, read.secs))
    })
}

/// Whether words next to a duration are a name, and not more of that duration: `"pasta"`, but not
/// `"30"`, `"and 30"`, `"5 or"`, `"pasta for 5"` or `"1/2"`. A name may start or end with a number
/// (`"batch 2"`) only if `apart`, that is if "for" stands between it and the duration.
fn is_name(words: &[&str], apart: bool) -> bool {
    let connects = |word: &str| {
        matches!(
            word,
            "for" | "to" | "of" | "or" | "and" | "in" | "at" | "about" | "by" | "than" | "not"
                | "no"
        )
    };
    let clear_number = |(i, word): (usize, &&str)| {
        let alone = words.len() == 1;
        let edge = i == 0 || i + 1 == words.len();
        !is_number_like(word) || (!alone && (apart || !edge) && (i == 0 || !connects(words[i - 1])))
    };
    let (Some(first), Some(last)) = (words.first(), words.last()) else {
        return false;
    };
    !connects(first)
        && !connects(last)
        && !looks_like_time(words)
        && !names_a_moment(words)
        && words.iter().enumerate().all(clear_number)
}

/// Whether what follows a duration leaves it as it is: `"for two eggs"`, `"from now"`, `"thanks"`.
fn is_harmless_tail(words: &[&str]) -> bool {
    let harmless = match words {
        [] => true,
        ["from" | "starting", rest @ ..] => matches!(rest, ["now", ..]),
        // Not "on the 3rd".
        ["on" | "in", rest @ ..] => !rest.iter().any(|w| w.starts_with(|c: char| c.is_ascii_digit())),
        ["to", rest @ ..] => {
            !rest.is_empty() && !looks_like_time(rest) && !rest.iter().any(|w| is_number_like(w))
        }
        ["for", rest @ ..] => match rest {
            [] => false,
            // "For 10" may be another time, "for 2 eggs" is not.
            [only] => !is_number_like(only),
            [first, second, ..] => {
                !is_number_like(first) || !(is_number_like(second) || is_joint(second))
            }
        },
        [first, ..] => matches!(*first, "now" | "right" | "thanks" | "thank" | "please"),
    };
    harmless && !contains_duration(words) && !names_a_moment(words) && !names_a_part(words)
}

fn is_joint(word: &str) -> bool {
    matches!(word, "to" | "or" | "of" | "and")
}

/// Words for a time of day, a day or a repetition, none of which a timer has.
fn names_a_moment(words: &[&str]) -> bool {
    words.iter().any(|word| {
        matches!(
            *word,
            "am" | "pm" | "a.m" | "p.m" | "o'clock" | "noon" | "midnight" | "today" | "tonight"
                | "tomorrow" | "later" | "every" | "each" | "daily" | "monday" | "tuesday"
                | "wednesday" | "thursday" | "friday" | "saturday" | "sunday"
        ) || word.strip_suffix("am").or_else(|| word.strip_suffix("pm")).is_some_and(is_number_like)
            || (word.contains(':') && is_number_like(word))
    })
}

/// "Half", "a couple" and the like, which leave open how long is meant.
fn names_a_part(words: &[&str]) -> bool {
    words.iter().any(|word| {
        matches!(
            *word,
            "half" | "halves" | "quarter" | "quarters" | "third" | "thirds" | "hundred"
                | "thousand" | "point" | "couple" | "few" | "while" | "bit" | "or" | "plus" | "minus"
        )
    })
}

fn without_articles<'a>(words: &'a [&'a str]) -> &'a [&'a str] {
    let articles = words
        .iter()
        .take_while(|word| matches!(**word, "a" | "an" | "the" | "my" | "another" | "new"))
        .count();
    &words[articles..]
}

/// Skips what may stand between "timer" and its duration.
fn without_lead_in<'a>(words: &'a [&'a str]) -> &'a [&'a str] {
    let words = match words {
        ["to", "go", "off", rest @ ..] | ["that", "goes", "off", rest @ ..] => rest,
        _ => words,
    };
    let skipped = words
        .iter()
        .take_while(|word| {
            matches!(
                **word,
                "for" | "of" | "to" | "in" | "about" | "around" | "exactly" | "roughly" | "like"
                    | "the" | "next" | "um" | "uh"
            )
        })
        .count();
    &words[skipped..]
}

/// Whether some words belong to a time ("half of", "5 or", "minutes").
fn looks_like_time(words: &[&str]) -> bool {
    names_a_part(words) || words.iter().any(|word| word.len() > 1 && unit_seconds(word).is_some())
}

/// Whether a duration stands anywhere in some words. One like `"90s"` counts only if it ends them:
/// else it is part of a name.
fn contains_duration(words: &[&str]) -> bool {
    (0..words.len()).any(|i| {
        read_duration(&words[i..]).is_some_and(|read| !read.abbreviated || read.rest.is_empty())
    })
}

/// A duration at the start of some words.
struct Read {
    secs: f64,
    /// It is written like `"90s"` or `"3m"`, which is also how names are written.
    abbreviated: bool,
    rest: Vec<String>,
}

/// Reads amounts of time that follow each other: `"1 hour, 5 minutes and 10 seconds"`.
fn read_duration(words: &[&str]) -> Option<Read> {
    let abbreviated = words.first().is_some_and(|word| split_amounts(word).is_some());
    let words: Vec<String> = words.iter().flat_map(|word| amount_words(word)).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let (mut secs, mut end) = read_amount(&words)?;
    loop {
        let joint = usize::from(matches!(words.get(end), Some(&("and" | "plus" | "&" | "+"))));
        let Some((more, used)) = words.get(end + joint..).and_then(read_amount) else {
            break;
        };
        secs += more;
        end += joint + used;
    }
    let rest = words[end..].iter().map(|word| (*word).to_owned()).collect();
    Some(Read { secs, abbreviated, rest })
}

/// `"10min"` as `10 min`, `"1h30m"` as `1 h 30 m`, `"twenty-five"` as `twenty five`; any other
/// word (`"b12"`, `"-5"`) as it is.
fn amount_words(word: &str) -> Vec<String> {
    if let Some(parts) = split_amounts(word) {
        return parts;
    }
    if word.contains('-') && word.split('-').all(|part| !part.is_empty()) {
        return word.split('-').map(str::to_owned).collect();
    }
    vec![word.to_owned()]
}

/// The parts of a word made only of numbers with a unit each.
fn split_amounts(word: &str) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut rest = word;
    while !rest.is_empty() {
        let unit = rest.find(|c: char| !is_number_char(c))?;
        let (number, tail) = rest.split_at(unit);
        let end = tail.find(is_number_char).unwrap_or(tail.len());
        let (unit, tail) = tail.split_at(end);
        parse_digits(number)?;
        unit_seconds(unit)?;
        parts.push(number.to_owned());
        parts.push(unit.to_owned());
        rest = tail;
    }
    (!parts.is_empty()).then_some(parts)
}

fn is_number_char(c: char) -> bool {
    c.is_ascii_digit() || c == '.'
}

/// `"90"`, `"1.5"`, `".5"`.
fn parse_digits(word: &str) -> Option<f64> {
    (word.contains(|c: char| c.is_ascii_digit()) && word.chars().all(is_number_char))
        .then(|| word.parse().ok())
        .flatten()
}

fn unit_seconds(word: &str) -> Option<f64> {
    match word {
        "second" | "seconds" | "sec" | "secs" | "s" => Some(1.0),
        "minute" | "minutes" | "min" | "mins" | "m" => Some(60.0),
        "hour" | "hours" | "hr" | "hrs" | "h" => Some(3600.0),
        _ => None,
    }
}

fn is_number_word(word: &str) -> bool {
    parse_digits(word).is_some() || small_number(word).is_some() || tens(word).is_some()
}

/// A number however it is written, also ways that are not understood: `"1/2"`, `"1:30"`, `"-5"`.
fn is_number_like(word: &str) -> bool {
    is_number_word(word)
        || (!word.is_empty()
            && word.chars().all(|c| {
                c.is_ascii_digit() || ".:/-+~".contains(c) || "\u{bd}\u{bc}\u{be}\u{2013}".contains(c)
            }))
}

fn small_number(word: &str) -> Option<u32> {
    const NUMBERS: [&str; 19] = [
        "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven",
        "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen",
    ];
    (1..).zip(NUMBERS).find(|(_, name)| *name == word).map(|(n, _)| n)
}

fn tens(word: &str) -> Option<u32> {
    const TENS: [&str; 8] =
        ["twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"];
    (2..).zip(TENS).find(|(_, name)| *name == word).map(|(n, _)| n * 10)
}

/// A number at the start of `words` (`"90"`, `"an"`, `"twenty five"`, `"a hundred and twenty"`)
/// and how many words it takes.
fn read_number(words: &[&str]) -> Option<(f64, usize)> {
    let first = *words.first()?;
    if let Some(n) = parse_digits(first) {
        return Some((n, 1));
    }
    let (n, used) = match first {
        "a" | "an" => (1, 1),
        _ => below_hundred(words)?,
    };
    if n < 10 && words.get(used) == Some(&"hundred") {
        let used = used + 1;
        let and = usize::from(words.get(used) == Some(&"and"));
        return Some(match words.get(used + and..).and_then(below_hundred) {
            Some((rest, more)) => (f64::from(n * 100 + rest), used + and + more),
            None => (f64::from(n * 100), used),
        });
    }
    Some((f64::from(n), used))
}

fn below_hundred(words: &[&str]) -> Option<(u32, usize)> {
    let first = words.first()?;
    let Some(ten) = tens(first) else {
        return small_number(first).map(|n| (n, 1));
    };
    match words.get(1).and_then(|word| small_number(word)).filter(|n| *n < 10) {
        Some(one) => Some((ten + one, 2)),
        None => Some((ten, 1)),
    }
}

/// `"half"`, `"a half"`, `"a quarter"`, `"three quarters"` at the start of `words`.
fn read_fraction(words: &[&str]) -> Option<(f64, usize)> {
    match words {
        ["half", ..] => Some((0.5, 1)),
        ["a", "half", ..] => Some((0.5, 2)),
        ["quarter", ..] => Some((0.25, 1)),
        ["a", "quarter", ..] => Some((0.25, 2)),
        ["three", "quarters", ..] => Some((0.75, 2)),
        _ => None,
    }
}

/// One amount of time at the start of `words`, in seconds, and how many words it takes:
/// `"half an hour"`, `"an hour and a half"`, `"two and a half minutes"`, `"20 minutes"`.
fn read_amount(words: &[&str]) -> Option<(f64, usize)> {
    let unit_at = |i: usize| words.get(i).and_then(|word| unit_seconds(word));
    let and_fraction = |i: usize| {
        let (part, used) = match words.get(i..)? {
            ["and", rest @ ..] => read_fraction(rest)?,
            _ => return None,
        };
        Some((part, used + 1))
    };
    if let Some((part, mut used)) = read_fraction(words) {
        used += usize::from(words.get(used) == Some(&"of"));
        used += usize::from(matches!(words.get(used), Some(&("a" | "an"))));
        return unit_at(used).map(|unit| (part * unit, used + 1));
    }
    let (n, used) = read_number(words)?;
    if let Some(unit) = unit_at(used) {
        // "An h" or "ten s" is not a time.
        if words[used].len() == 1 && parse_digits(words[0]).is_none() {
            return None;
        }
        let used = used + 1;
        return Some(match and_fraction(used) {
            // Not "an hour and half a minute", where the half has a unit of its own.
            Some((part, more)) if read_amount(&words[used + 1..]).is_none() => {
                ((n + part) * unit, used + more)
            }
            _ => (n * unit, used),
        });
    }
    let (part, more) = and_fraction(used)?;
    unit_at(used + more).map(|unit| ((n + part) * unit, used + more + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60;
    const HOUR: u64 = 3600;

    fn parse(said: &str) -> Option<(Option<String>, u64)> {
        parse_set_command(said).map(|(name, duration)| (name, duration.as_secs()))
    }

    #[test]
    fn durations_are_read_whole() {
        for (said, secs) in [
            ("5 minutes", 5 * MIN),
            ("half an hour", 30 * MIN),
            ("a half hour", 30 * MIN),
            ("half-hour", 30 * MIN),
            ("an hour and a half", 90 * MIN),
            ("one and a half hours", 90 * MIN),
            ("1.5 hours", 90 * MIN),
            (".5 hours", 30 * MIN),
            (".5h", 30 * MIN),
            ("two and a half minutes", 150),
            ("a minute and a half", 90),
            ("a quarter of an hour", 15 * MIN),
            ("three quarters of an hour", 45 * MIN),
            ("an hour and a quarter", 75 * MIN),
            ("an hour and half a minute", HOUR + 30),
            ("twenty five minutes", 25 * MIN),
            ("twenty-five minutes", 25 * MIN),
            ("thirteen minutes", 13 * MIN),
            ("seventy minutes", 70 * MIN),
            ("a hundred and twenty seconds", 120),
            ("one hundred minutes", 100 * MIN),
            ("10min", 10 * MIN),
            ("1h30m", 90 * MIN),
            ("90 s", 90),
            ("1 hour, 5 minutes and 10 seconds", HOUR + 5 * MIN + 10),
            ("1 hour plus 30 minutes", 90 * MIN),
            ("1 hour & 30 minutes", 90 * MIN),
            ("about 5 minutes", 5 * MIN),
            ("the next 5 minutes", 5 * MIN),
            ("5 minutes for two eggs", 5 * MIN),
            ("5 minutes from now", 5 * MIN),
            ("5 minutes starting now", 5 * MIN),
        ] {
            assert_eq!(parse(&format!("set a timer for {said}")), Some((None, secs)), "{said}");
            // And after a name, in every way it can be joined.
            for joint in ["for", "to", "of"] {
                let named = parse(&format!("set a timer called pasta {joint} {said}"));
                assert_eq!(named, Some((Some("pasta".to_owned()), secs)), "{joint} {said}");
            }
            let about = parse(&format!("set a timer for pasta for {said}"));
            assert_eq!(about, Some((Some("pasta".to_owned()), secs)), "about: {said}");
        }
    }

    #[test]
    fn an_unclear_duration_sets_no_timer() {
        for said in [
            "5 or 10 minutes",
            "5 to 10 minutes",
            "a couple or 5 minutes",
            "5 minutes or 10 minutes",
            "5 minutes or a couple minutes",
            "5 minutes and another for 10 minutes",
            "5 minutes and a couple seconds",
            "5 minutes and a few seconds",
            "5 minutes and a thousand seconds",
            "5 minutes 30",
            "5 minute thirty",
            "1 hour and 30",
            "5 minute to 10",
            "20 to 30 minutes",
            "one to two hours",
            "5-10 minutes",
            "1/2 of an hour",
            "1/2 an hour",
            "\u{bd} an hour",
            "1/2 of 10 minutes",
            "5 minutes minus 30",
            "5 minutes plus 30",
            "5 minutes every hour",
            "5 minutes for 10 minutes",
            "1 hour and a third",
            "1 hour and a half and a quarter",
            "half of a half hour",
            "half of 10 minutes",
            "a quarter of 20 minutes",
            "three quarters of 2 hours",
            "a third of an hour",
            "two thirds of an hour",
            "a couple of half hours",
            "a couple of minutes",
            "a couple hours",
            "one point five hours",
            "one thousand two hundred seconds",
            "two thousand seconds",
            "1:30 minutes",
            "minus 5 minutes",
            "-5 minutes",
            "half a second",
            ".5s",
            "0 minutes",
            "a while",
            "an h",
            "pasta",
        ] {
            for frame in [
                "set a timer for {}",
                "set a timer to {}",
                "set a timer {}",
                "set a timer called pasta for {}",
                "set a timer called pasta to {}",
                "set a timer called pasta of {}",
                "set a timer called pasta {}",
                "set a timer for pasta for {}",
                "set a {} timer",
                "set a {} pasta timer",
                "set a pasta {} timer",
                "set a second {} timer",
                "set {} timer",
            ] {
                let said = frame.replace("{}", said);
                assert_eq!(parse(&said), None, "{said}");
            }
        }
        for said in [
            "set a timer every 5 minutes",
            "set a timer",
            "set a pasta timer",
            "set a second pasta timer",
            "set a timer for 5 for 10 minutes",
            "set a timer at 3 pm for 5 minutes",
            "set a timer at 3:30 for 5 minutes",
            "set a timer tomorrow for 5 minutes",
            "set a timer for tomorrow for 5 minutes",
            "set a timer not for 5 minutes",
            "set a timer for 5 minutes from 3 pm",
            "set a timer for 5 minutes on friday",
            "set a timer for 5 minutes on the 3rd",
            "set a timer for 5 minutes starting at 3",
            "set a 5 minute timer in a while",
            "set a ten no twenty minute timer",
            "set a 5, maybe 10 minute timer",
            "set a timer for 5 minutes for every hour",
            "set a 5 minute timer for 3 pm",
            "set a 5 minute timer for 3pm",
            "set a 5 minute timer for 10 to 20 minutes",
            "set a 5 minute timer for 10",
            "set a 5 minute timer called pasta for 1/2 an hour",
            "set a second timer",
            "set a 5 minute timer for 10 minutes",
            "set a 5 minute pasta timer for 10 minutes",
            "set a 5 or 10 minute timer",
            "start an 80s playlist timer",
            "set two timers for 5 minutes",
            "set a timer called pasta",
            "set a timer called twenty five minutes",
            "set a 5 minute timer called pasta for 10 minutes",
            "set the oven for 5 minutes",
        ] {
            assert_eq!(parse(said), None, "{said}");
        }
    }

    #[test]
    fn names_are_kept_as_they_were_said() {
        for (said, name, secs) in [
            ("set a pasta timer for 8 minutes", "pasta", 8 * MIN),
            ("set a second pasta timer for 5 minutes", "second pasta", 5 * MIN),
            ("set a timer called batch 2 for 10 minutes", "batch 2", 10 * MIN),
            ("set a timer called 3 cheese pizza for 10 minutes", "3 cheese pizza", 10 * MIN),
            ("set a 20 minute timer called 90s workout", "90s workout", 20 * MIN),
            ("set a timer called pasta for 5 minutes, thanks", "pasta", 5 * MIN),
            ("set a timer called pasta for 5 minutes from now", "pasta", 5 * MIN),
            ("set me a pasta timer for 8 minutes", "pasta", 8 * MIN),
            ("start me a pasta timer for 8 minutes", "pasta", 8 * MIN),
            ("set a 5 minute pasta timer", "pasta", 5 * MIN),
            ("set a kitchen 5 minute timer", "kitchen", 5 * MIN),
            ("set a timer for pasta for 10 minutes", "pasta", 10 * MIN),
            ("set a 90s workout timer for 20 minutes", "90s workout", 20 * MIN),
            ("set a 3m tape timer for 10 minutes", "3m tape", 10 * MIN),
            ("set a 100m race timer for 5 minutes", "100m race", 5 * MIN),
            ("set an h2o timer for 5 minutes", "h2o", 5 * MIN),
            ("set an m2 mac timer for 10 minutes", "m2 mac", 10 * MIN),
            ("set an s3 upload timer for 5 minutes", "s3 upload", 5 * MIN),
            ("set a vitamin b12 timer for 5 minutes", "vitamin b12", 5 * MIN),
            ("set a ps5 timer for 30 minutes", "ps5", 30 * MIN),
            ("set a 2nd laundry timer for 30 minutes", "2nd laundry", 30 * MIN),
            ("set a timer called pasta for 10 minutes", "pasta", 10 * MIN),
            ("set a timer called pasta to 10 minutes", "pasta", 10 * MIN),
            ("set a timer called pasta, 10 minutes", "pasta", 10 * MIN),
            ("set a timer for 10 minutes called pasta", "pasta", 10 * MIN),
            ("set a 10 minute timer called tea for two", "tea for two", 10 * MIN),
            ("set a 5 minute timer named ready for bed", "ready for bed", 5 * MIN),
            ("set a timer called set me free for 5 minutes", "set me free", 5 * MIN),
        ] {
            assert_eq!(parse(said), Some((Some(name.to_owned()), secs)), "{said}");
        }
        for (said, secs) in [
            ("set a 10min timer", 10 * MIN),
            ("set a 3m timer", 3 * MIN),
            ("set a 5-minute timer", 5 * MIN),
            ("set a half hour timer", 30 * MIN),
            ("start an hour and a half timer", 90 * MIN),
            ("start a 1 hour and 30 minute timer", 90 * MIN),
            ("set another 5 minute timer", 5 * MIN),
            ("set a second timer for 5 minutes", 5 * MIN),
            ("set a second 5 minute timer", 5 * MIN),
            ("set a second half hour timer", 30 * MIN),
            ("set a timer, please, for 5 minutes", 5 * MIN),
            ("set a timer for me for 5 minutes", 5 * MIN),
            ("set a timer right now for 5 minutes", 5 * MIN),
            ("set a 5 minute timer, thanks", 5 * MIN),
            ("set a 5 minute timer right now", 5 * MIN),
            ("set a 5 minute timer starting now", 5 * MIN),
            ("set a 5 minute timer from now", 5 * MIN),
            ("set a timer: 5 minutes", 5 * MIN),
            ("set a timer for 5 minutes to check the oven", 5 * MIN),
            ("set a timer for 5 minutes for 2 eggs", 5 * MIN),
            ("set a 5 minute timer for the pasta", 5 * MIN),
            ("set a 5 minute timer in the kitchen", 5 * MIN),
            ("set the timer to 5 minutes", 5 * MIN),
            ("set a timer of 5 minutes", 5 * MIN),
            ("set a timer to go off in 5 minutes", 5 * MIN),
            ("timer for 2 minutes", 2 * MIN),
        ] {
            assert_eq!(parse(said), Some((None, secs)), "{said}");
        }
    }

    /// Nothing said to the hub may make it panic, however odd.
    #[test]
    fn odd_input_is_only_not_understood() {
        let long = "9".repeat(400);
        for odd in [
            "set timer", "timer", "set", "", "set a . timer for .", "set a timer for 1.2.3 hours",
            "set a timer for ..", "set a timer for \u{e9}5\u{e9} minutes", "set a - timer for -",
            "set a timer called", "set a timer called for", "set a timer for and a half",
        ] {
            assert_eq!(parse(odd), None, "{odd}");
        }
        let (_, secs) = parse(&format!("set a timer for {long} hours")).expect("very long");
        assert_eq!(secs, u64::from(u32::MAX));
    }

    #[test]
    fn please_is_ignored_at_both_ends() {
        for said in ["please set it", "set it please", "please, set it, please", " set it "] {
            assert_eq!(without_please(said), "set it", "{said}");
        }
        assert_eq!(without_please("pleased to meet you"), "pleased to meet you");
        assert_eq!(without_please("displease"), "displease");
    }
}
