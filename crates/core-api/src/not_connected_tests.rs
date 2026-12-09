//! Issue #66: when [`guide_reply`] answers a turn instead of the model, and when it leaves it.

use std::collections::BTreeSet;

use chrono::Utc;
use core_router::{RetrievedContext, RouteRequest, RouteTarget, ToolDefinition};
use core_types::{
    ChatMessage, ChatRole, DomainSyncState, DomainTag, HydratedCard, ResponseCard, TrustTaint,
};
use uuid::Uuid;

use super::*;

const GUIDE: &str = "reflex";
const BLOOD: &str = "I'm trying to understand my blood test";

fn empty_card(domain: DomainTag, sync: DomainSyncState) -> HydratedCard {
    let card = match domain {
        DomainTag::Health => ResponseCard::Health {
            as_of_date: String::new(),
            metrics: Vec::new(),
            latest_workout: None,
        },
        DomainTag::Email => ResponseCard::Email {
            messages: Vec::new(),
            total_matched: None,
        },
        DomainTag::Finance => ResponseCard::Finance {
            balances: Vec::new(),
            transactions: Vec::new(),
            period_net: Vec::new(),
        },
        other => panic!("no test card for {other:?}"),
    };
    HydratedCard {
        domain,
        trust: TrustTaint::TrustedUser,
        sync,
        card,
    }
}

fn turn(message: &str, domains: &[DomainTag], cards: Vec<HydratedCard>) -> RouteRequest {
    let mut request = RouteRequest::new(
        Uuid::nil(),
        message.to_owned(),
        domains.iter().copied(),
        TrustTaint::TrustedUser,
    );
    request.verified_cards = cards;
    request
}

fn health_turn(message: &str) -> RouteRequest {
    turn(
        message,
        &[DomainTag::Health],
        vec![empty_card(DomainTag::Health, DomainSyncState::NotConnected)],
    )
}

fn stored(role: ChatRole, content: &str, domain: DomainTag, model: Option<&str>) -> ChatMessage {
    ChatMessage {
        id: Uuid::new_v4(),
        thread_id: Uuid::nil(),
        role,
        content: content.to_owned(),
        domains: BTreeSet::from([domain]),
        trust: TrustTaint::TrustedUser,
        model_used: model.map(ToOwned::to_owned),
        created_at: Utc::now(),
        cards: Vec::new(),
        pinned_local: false,
    }
}

#[test]
fn an_unconnected_question_gets_one_plain_sentence() {
    let reply = guide_reply(&health_turn(BLOOD), &[], GUIDE).expect("guide");
    assert_eq!(
        reply,
        "Nothing is connected for Health yet — connect a source in Settings → Connections, or \
         paste or attach the details here and I'll walk through them locally."
    );
    // Never claims anything exists, never the old "Setup" wording.
    for word in ["ready", "results", "Setup"] {
        assert!(!reply.contains(word), "{word}: {reply}");
    }
    // The starters of an empty chat.
    for (message, domain, label) in [
        ("Check my recent emails", DomainTag::Email, "Email"),
        ("How's my spending this week?", DomainTag::Finance, "Finance"),
    ] {
        let request = turn(
            message,
            &[domain],
            vec![empty_card(domain, DomainSyncState::NotConnected)],
        );
        let reply = guide_reply(&request, &[], GUIDE).expect(message);
        assert!(reply.starts_with(&format!("Nothing is connected for {label} yet")), "{reply}");
    }
}

#[test]
fn a_card_that_needs_signing_in_again_says_so() {
    let request = turn(
        "Check my recent emails",
        &[DomainTag::Email],
        vec![empty_card(
            DomainTag::Email,
            DomainSyncState::ReauthRequired {
                source_label: "gmail".to_owned(),
            },
        )],
    );
    assert_eq!(
        guide_reply(&request, &[], GUIDE).as_deref(),
        Some(
            "Your Email connection needs to be re-authorized in Settings → Connections before I \
             can check it."
        )
    );
    // Two cards: one sentence each, plain lists.
    let request = turn(
        "Check my emails and my spending",
        &[DomainTag::Email, DomainTag::Finance],
        vec![
            empty_card(DomainTag::Finance, DomainSyncState::NotConnected),
            empty_card(
                DomainTag::Email,
                DomainSyncState::ReauthRequired {
                    source_label: "gmail".to_owned(),
                },
            ),
        ],
    );
    let reply = guide_reply(&request, &[], GUIDE).expect("guide");
    assert!(reply.starts_with("Nothing is connected for Finance yet"), "{reply}");
    assert!(reply.ends_with("Your Email connection needs to be re-authorized in Settings → Connections before I can check it."), "{reply}");
}

/// Anything the model could answer from leaves the turn to it.
#[test]
fn anything_to_answer_from_leaves_the_turn_to_the_model() {
    // A retrieved record.
    let mut request = health_turn(BLOOD);
    request.retrieved_memories.push(RetrievedContext {
        content: "LDL 160".to_owned(),
        domain: DomainTag::Health,
        trust: TrustTaint::TrustedUser,
        source_ref: None,
    });
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "record");
    // An offered tool.
    let mut request = health_turn(BLOOD);
    request.tools.push(ToolDefinition {
        name: "personal__create_task".to_owned(),
        description: "d".to_owned(),
        parameters: serde_json::json!({}),
    });
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "tool");
    // The user asked for the cloud model explicitly.
    let mut request = health_turn(BLOOD);
    request.target = RouteTarget::ForceCloud;
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "force cloud");
    // No card at all.
    assert_eq!(guide_reply(&turn(BLOOD, &[DomainTag::Health], Vec::new()), &[], GUIDE), None);
    // A card with records, or one that is synced, pending or stored on this device.
    let mut with_record = empty_card(
        DomainTag::Email,
        DomainSyncState::ReauthRequired {
            source_label: "gmail".to_owned(),
        },
    );
    with_record.card = ResponseCard::Email {
        messages: vec![core_types::EmailCardItem {
            sender: "a@b.example".to_owned(),
            subject: "s".to_owned(),
            received_at: Utc::now(),
            snippet: String::new(),
            source_label: "gmail".to_owned(),
            has_attachment: false,
            account: None,
        }],
        total_matched: Some(1),
    };
    let request = turn("Check my recent emails", &[DomainTag::Email], vec![with_record]);
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "stale records");
    for sync in [
        DomainSyncState::PendingFirstSync { sources: Vec::new() },
        DomainSyncState::LocalOnlyStore,
        DomainSyncState::Synced {
            sources: vec!["health".to_owned()],
            last_synced_at: Utc::now(),
        },
    ] {
        let request = turn(BLOOD, &[DomainTag::Health], vec![empty_card(DomainTag::Health, sync.clone())]);
        assert_eq!(guide_reply(&request, &[], GUIDE), None, "{sync:?}");
    }
    // One card connected, one not: the model answers from the connected one.
    let request = turn(
        "Check my emails and my spending",
        &[DomainTag::Email, DomainTag::Finance],
        vec![
            empty_card(DomainTag::Finance, DomainSyncState::LocalOnlyStore),
            empty_card(DomainTag::Email, DomainSyncState::NotConnected),
        ],
    );
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "mixed");
    // The message is also about something without a card (a carried or public topic).
    let request = turn(
        BLOOD,
        &[DomainTag::Health, DomainTag::Public],
        vec![empty_card(DomainTag::Health, DomainSyncState::NotConnected)],
    );
    assert_eq!(guide_reply(&request, &[], GUIDE), None, "other topic");
}

/// Typed details and general-knowledge questions are the model's: the guide would be wrong.
#[test]
fn typed_details_and_general_questions_go_to_the_model() {
    for message in [
        "My blood test says LDL 160, what does it mean?",
        "Here is my blood test:\nLDL high\nHDL low",
        "How do I lower my cholesterol?",
        "What is a normal LDL level?",
        "What does a high LDL in my blood test mean",
        "Why is my blood pressure high in the morning",
        // Not about the user's own data.
        "Explain blood tests",
        // Very long: details, not a question.
        "my blood test came back from the lab and the doctor said some of the values were a bit off \
         and I would like to know more about what they could mean for me",
    ] {
        assert_eq!(guide_reply(&health_turn(message), &[], GUIDE), None, "{message}");
    }
}

/// A thread that already talked about the domain, or a message that points back, is the model's.
/// The guide's own earlier answer is not something to answer from: asking twice gets it twice.
#[test]
fn the_thread_history_decides_too() {
    let asked = stored(ChatRole::User, BLOOD, DomainTag::Health, None);
    let guided = stored(ChatRole::Assistant, "Nothing is connected for Health yet …", DomainTag::Health, Some(GUIDE));
    assert!(guide_reply(&health_turn(BLOOD), &[asked.clone(), guided.clone()], GUIDE).is_some());

    // Details pasted earlier in the thread.
    let pasted = stored(ChatRole::User, "my labs: LDL 160, HDL 40", DomainTag::Health, None);
    assert_eq!(guide_reply(&health_turn(BLOOD), &[pasted], GUIDE), None);
    // A model already answered about health here.
    let answered = stored(ChatRole::Assistant, "LDL is the …", DomainTag::Health, Some("qwen3:8b"));
    assert_eq!(guide_reply(&health_turn(BLOOD), &[asked.clone(), answered], GUIDE), None);
    // History about something else does not count…
    let public = stored(ChatRole::Assistant, "Heat pumps move heat.", DomainTag::Public, Some("qwen3:8b"));
    assert!(guide_reply(&health_turn(BLOOD), std::slice::from_ref(&public), GUIDE).is_some());
    // …unless the message points back at it.
    let back = "How does that relate to my blood test";
    assert_eq!(guide_reply(&health_turn(back), std::slice::from_ref(&public), GUIDE), None);
    // Without history, "that" points at nothing.
    assert!(guide_reply(&health_turn("Check that my blood test is in"), &[], GUIDE).is_some());
}

/// A `tasks` card is stored on this device: there is nothing to connect, so no guide.
#[test]
fn a_tasks_card_never_gets_the_guide() {
    let mut request = turn("What are my open tasks", &[DomainTag::Tasks], Vec::new());
    request.verified_cards.push(HydratedCard {
        domain: DomainTag::Tasks,
        trust: TrustTaint::TrustedUser,
        sync: DomainSyncState::NotConnected,
        card: ResponseCard::Tasks {
            items: Vec::new(),
            total_open: 0,
            overdue_count: 0,
            task_domains: Vec::new(),
        },
    });
    assert_eq!(guide_reply(&request, &[], GUIDE), None);
}

/// Issue #112: cardless personal domains (`Vision`, `Audio`, `Activity`) get deterministic plain
/// guidance when nothing is in the vault yet, while drafting/advice negative controls, recalled
/// memories, prior domain turns, and `ForceCloud` still pass through to the model.
#[test]
fn cardless_personal_domains_get_deterministic_guides_and_respect_negative_controls() {
    // Vision: plain Google Photos explanation + Settings → Connections → Google Photos + local image attach.
    let vision = turn("Find my vacation photos in Google Photos", &[DomainTag::Vision], Vec::new());
    let reply = guide_reply(&vision, &[], GUIDE).expect("vision guide");
    assert!(reply.contains("Settings → Connections → Google Photos"), "{reply}");
    assert!(reply.contains("attach or paste an image"), "{reply}");
    assert!(!reply.contains("Centerpiece"), "{reply}");

    // Audio & Activity: plain local-device empty message.
    let audio = turn("Check my voice memos", &[DomainTag::Audio], Vec::new());
    let audio_reply = guide_reply(&audio, &[], GUIDE).expect("audio guide");
    assert!(audio_reply.contains("audio recordings"), "{audio_reply}");

    let activity = turn("Show my activity today", &[DomainTag::Activity], Vec::new());
    let activity_reply = guide_reply(&activity, &[], GUIDE).expect("activity guide");
    assert!(activity_reply.contains("activity records"), "{activity_reply}");

    // Asking twice still gets the guide (a stored guide reply is not model content).
    let asked = stored(ChatRole::User, "Find my vacation photos in Google Photos", DomainTag::Vision, None);
    let guided = stored(ChatRole::Assistant, &reply, DomainTag::Vision, Some(GUIDE));
    assert!(guide_reply(&vision, &[asked.clone(), guided], GUIDE).is_some());

    // Negative controls: drafting / advice / general questions pass through.
    for (message, domain) in [
        ("Draft an email about my trip", DomainTag::Email),
        ("Draft an email to my boss about my photos", DomainTag::Vision),
        ("How do I take better photos?", DomainTag::Vision),
        ("Write a caption for my vacation photo", DomainTag::Vision),
        ("How can I improve my audio recordings?", DomainTag::Audio),
        ("Help me plan my daily activity", DomainTag::Activity),
        ("Show the 1 photo we imported from google photos", DomainTag::Vision),
    ] {
        let req = turn(message, &[domain], Vec::new());
        assert_eq!(guide_reply(&req, &[], GUIDE), None, "should pass through: {message}");
    }

    // Recalled memory -> pass through to model.
    let mut with_mem = vision.clone();
    with_mem.retrieved_memories.push(RetrievedContext {
        content: "IMG_0001.JPG (2026-07-04)".to_owned(),
        domain: DomainTag::Vision,
        trust: TrustTaint::UntrustedExternal,
        source_ref: Some("google:photos:1".to_owned()),
    });
    assert_eq!(guide_reply(&with_mem, &[], GUIDE), None, "recalled vision memory");

    // Prior model answer in the same domain -> pass through.
    let answered = stored(ChatRole::Assistant, "Earlier photo note", DomainTag::Vision, Some("qwen3:8b"));
    assert_eq!(guide_reply(&vision, &[asked, answered], GUIDE), None, "prior model turn");

    // Mixed cardless + Public -> pass through.
    let mixed = turn(
        "Show my photos and explain cameras",
        &[DomainTag::Vision, DomainTag::Public],
        Vec::new(),
    );
    assert_eq!(guide_reply(&mixed, &[], GUIDE), None, "mixed with public");

    // ForceCloud -> pass through.
    let mut forced = vision;
    forced.target = RouteTarget::ForceCloud;
    assert_eq!(guide_reply(&forced, &[], GUIDE), None, "force cloud");
}
