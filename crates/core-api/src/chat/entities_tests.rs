//! Stage 2 (Issue #99, `ADR-060`): what the vault entity index holds, what it never holds, and
//! how fast it matches.

use std::time::{Duration, Instant};

use core_types::{DomainTag, TrustTaint};

use super::*;

fn name(text: &str, domain: DomainTag, kind: EntityKind) -> (String, DomainTag, TrustTaint, EntityKind) {
    (text.to_owned(), domain, TrustTaint::TrustedUser, kind)
}

fn index(names: Vec<(String, DomainTag, TrustTaint, EntityKind)>) -> EntitySet {
    EntitySet::build(EntitySources {
        names,
        emails: Vec::new(),
    })
}

/// A private contact is caught by its full name, possessive and curly apostrophe included, but
/// not by one of its words alone. Fails without the index (no hit) or with single-word names
/// (the bare first name would hit).
#[test]
fn a_contact_is_caught_by_its_full_name_only() {
    let set = index(vec![name("Zephyrine Okafor", DomainTag::Notes, EntityKind::Contact)]);
    for message in [
        "what is zephyrine okafor?",
        "Who is Zephyrine Okafor",
        "remind me what Zephyrine Okafor\u{2019}s number is",
        "ZEPHYRINE   OKAFOR",
    ] {
        let found = set.matches(message);
        assert!(found.is_hit(), "{message}");
        assert_eq!(found.domains, BTreeSet::from([DomainTag::Notes]), "{message}");
        assert!(found.kinds.contains(&EntityKind::Contact), "{message}");
    }
    for message in ["what is zephyrine?", "okafor", "zephyrine and okafor", ""] {
        assert!(!set.matches(message).is_hit(), "{message}");
    }
}

/// One-word everyday merchants and brands never match; a distinctive one does, and so do the
/// first two words of a longer merchant. Fails without `COMMON_WORDS` (`APPLE` matched "apple").
#[test]
fn merchants_are_indexed_only_when_distinctive() {
    let finance = |merchant: &str| name(merchant, DomainTag::Finance, EntityKind::Merchant);
    let set = index(vec![
        finance("APPLE.COM/BILL"),
        finance("SHELL OIL 57444"),
        finance("TARGET 00012345"),
        finance("AMAZON MKTPL*2K4"),
        finance("WHOLE FOODS MARKET"),
        finance("UBER   TRIP"),
        finance("COSTCO WHSE #0123"),
        finance("SQ *BLUE BOTTLE COFFEE"),
        finance("Zorvex Plumbing LLC"),
    ]);
    for coincidence in [
        "what's new at apple?",
        "is shell oil a good stock?",
        "target audience for a podcast",
        "amazon rainforest facts",
        "whole foods diet",
        "uber vs lyft",
        "best coffee in seattle",
    ] {
        assert!(!set.matches(coincidence).is_hit(), "{coincidence}");
    }
    for named in [
        "how much at costco?",
        "blue bottle coffee charges",
        "what did blue bottle cost",
        "zorvex plumbing invoice",
    ] {
        let found = set.matches(named);
        assert_eq!(found.domains, BTreeSet::from([DomainTag::Finance]), "{named}");
    }
}

/// Titles, rooms and events made only of everyday words are not entities; distinctive multi-word
/// ones are. `public` records are never indexed.
#[test]
fn everyday_names_and_public_records_are_not_entities() {
    let set = index(vec![
        name("Living Room", DomainTag::SmartHome, EntityKind::HueName),
        name("Austin's Desk Lamp", DomainTag::SmartHome, EntityKind::HueName),
        name("Team Meeting", DomainTag::Calendar, EntityKind::CalendarEvent),
        name("Dr. Patel follow-up", DomainTag::Calendar, EntityKind::CalendarEvent),
        name("Rust async notes", DomainTag::Public, EntityKind::Memory),
        name("Groceries", DomainTag::Tasks, EntityKind::Task),
        name("Renew Quillfeather passport", DomainTag::Tasks, EntityKind::Task),
    ]);
    for message in [
        "the living room of versailles",
        "how to run a team meeting",
        "rust async notes for beginners",
        "groceries list ideas",
    ] {
        assert!(!set.matches(message).is_hit(), "{message}");
    }
    assert_eq!(
        set.matches("turn on austin's desk lamp").domains,
        BTreeSet::from([DomainTag::SmartHome])
    );
    assert_eq!(
        set.matches("when is the dr patel follow up").domains,
        BTreeSet::from([DomainTag::Calendar])
    );
    assert_eq!(
        set.matches("renew quillfeather passport").domains,
        BTreeSet::from([DomainTag::Tasks])
    );
}

/// Correspondents: a personal sender's name and address are entities, a bulk sender's never.
#[test]
fn bulk_senders_are_never_correspondents() {
    for bulk in [
        "AI Weekly <newsletter@aiweekly.example>",
        "The Batch <noreply@deeplearning.example>",
        "GitHub <notifications@github.example>",
        "Digest <digest@news.example>",
        "no-reply@accounts.example",
    ] {
        let (_, address) = parse_mailbox(bulk);
        assert!(address.as_deref().is_some_and(is_bulk_address), "{bulk}");
    }
    let (person, address) = parse_mailbox("\"Zephyrine Okafor\" <Z.Okafor@clinic.example>");
    assert_eq!(person.as_deref(), Some("Zephyrine Okafor"));
    assert_eq!(address.as_deref(), Some("z.okafor@clinic.example"));
    assert!(!is_bulk_address("z.okafor@clinic.example"));

    let set = EntitySet::build(EntitySources {
        names: Vec::new(),
        emails: vec![(
            "z.okafor@clinic.example".to_owned(),
            DomainTag::Email,
            TrustTaint::UntrustedExternal,
            EntityKind::Correspondent,
        )],
    });
    let found = set.matches("draft a reply to Z.Okafor@clinic.example.");
    assert_eq!(found.domains, BTreeSet::from([DomainTag::Email]));
    assert_eq!(found.trust, Some(TrustTaint::UntrustedExternal));
    assert!(!set.matches("email okafor@clinic.example").is_hit());
}

/// Contact memories are recognized by their structured lines only.
#[test]
fn contact_memories_are_read_from_their_structured_lines() {
    let content = "Contact: Zephyrine Okafor\nEmail: z.okafor@clinic.example, zo@home.example\nOrganization: Okafor Family Therapy";
    let refs = vec!["google:me@example.com:contacts:people/c123".to_owned()];
    assert!(is_contact(content, &refs));
    assert!(!is_contact(content, &["notes:abc".to_owned()]));
    assert!(!is_contact("AI Weekly: Contact: us", &refs));
    assert_eq!(
        contact_values(content, "Email"),
        vec!["z.okafor@clinic.example", "zo@home.example"]
    );
    assert_eq!(contact_values(content, "Organization"), vec!["Okafor Family Therapy"]);
    assert!(contact_values(content, "Phone").is_empty());
}

/// Bounded: at most `MAX_ENTITIES`, and a 200-word message matches against a full index in
/// well under 2 ms (measured over 500 calls; unoptimized builds included).
#[test]
fn the_index_is_bounded_and_fast() {
    let names: Vec<_> = (0..MAX_ENTITIES + 500)
        .map(|i| {
            let word = format!("zq{}", char::from_u32(0x61 + (i % 26) as u32).unwrap_or('a'))
                + &"x".repeat(i % 7)
                + &i.to_string().chars().map(|c| char::from(b'a' + (c as u8 - b'0'))).collect::<String>();
            name(&format!("{word} okafor"), DomainTag::Notes, EntityKind::Contact)
        })
        .collect();
    let set = index(names);
    assert!(set.count() <= MAX_ENTITIES);
    let message = "tell me about the history of the roman empire and its many wars ".repeat(16);
    let runs = 500_u32;
    let started = Instant::now();
    for _ in 0..runs {
        std::hint::black_box(set.matches(std::hint::black_box(&message)));
    }
    let per_call = started.elapsed() / runs;
    eprintln!("entity match: {per_call:?} per call over {} entities", set.count());
    assert!(per_call < Duration::from_millis(2), "{per_call:?}");
}

/// The index is cached for its TTL and rebuilt after `invalidate`.
#[tokio::test]
async fn the_index_is_cached_until_its_ttl_or_an_invalidation() {
    let index = VaultEntityIndex::with_ttl(Duration::from_secs(60));
    let first = || EntitySources {
        names: vec![name("Zephyrine Okafor", DomainTag::Notes, EntityKind::Contact)],
        emails: Vec::new(),
    };
    let second = || EntitySources {
        names: vec![name("Quillfeather Okafor", DomainTag::Health, EntityKind::Memory)],
        emails: Vec::new(),
    };
    assert!(index.matches_from(first, "zephyrine okafor").await.is_hit());
    // Cached: the second source is not read yet.
    assert!(index.matches_from(second, "zephyrine okafor").await.is_hit());
    assert!(!index.matches_from(second, "quillfeather okafor").await.is_hit());
    index.invalidate();
    assert!(index.matches_from(second, "quillfeather okafor").await.is_hit());
    assert!(!index.matches_from(first, "zephyrine okafor").await.is_hit());
    // A zero TTL rebuilds every time.
    let fresh = VaultEntityIndex::with_ttl(Duration::ZERO);
    assert!(fresh.matches_from(first, "zephyrine okafor").await.is_hit());
    assert!(fresh.matches_from(second, "quillfeather okafor").await.is_hit());
}

/// Review SF1/SF4: `invalidate` drops the built index (plaintext names) from RAM at once, even
/// with a long TTL, not at the next turn's rebuild. Fails if it only bumps the generation.
#[tokio::test]
async fn invalidate_drops_the_index_from_ram_at_once() {
    let index = VaultEntityIndex::with_ttl(Duration::from_secs(60));
    let sources = || EntitySources {
        names: vec![name("Zephyrine Okafor", DomainTag::Notes, EntityKind::Contact)],
        emails: Vec::new(),
    };
    assert!(index.matches_from(sources, "zephyrine okafor").await.is_hit());
    assert!(index.is_cached());
    index.invalidate();
    assert!(!index.is_cached(), "the names stayed in RAM after invalidate");
    // The next turn rebuilds it from what the vault holds now.
    let empty = || EntitySources::default();
    assert!(!index.matches_from(empty, "zephyrine okafor").await.is_hit());
}
