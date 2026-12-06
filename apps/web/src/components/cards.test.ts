import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { DomainSyncState, HydratedCard, ResponseCard } from "../api.ts";
import {
  amountClass,
  amountTone,
  cardsFromEvent,
  drawableCards,
  emptyNotice,
  eventWhen,
  itemCount,
  knownKind,
  lightsSummary,
  metricProgress,
  nowPlaying,
  roomTiles,
  shellBorder,
  shortDate,
  syncCaption,
  trackTime,
} from "./cardModel.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");

function card(
  body: ResponseCard,
  sync: DomainSyncState = { state: "local_only_store" },
  trust: HydratedCard["trust"] = "trusted_user",
): HydratedCard {
  const domain = body.kind;
  return { domain, trust, sync, card: body };
}

const emailCard = card(
  {
    kind: "email",
    messages: [
      {
        sender: "Ana <ana@example.com>",
        subject: "<b>Hi</b>",
        received_at: "2026-12-05T11:00:00Z",
        snippet: "plain text",
        source_label: "Gmail",
        has_attachment: false,
      },
    ],
  },
  { state: "synced", sources: ["Gmail"], last_synced_at: "2026-12-05T11:57:00Z" },
  "untrusted_external",
);
const emptyTasks = (sync: DomainSyncState) =>
  card({ kind: "tasks", total_open: 0, overdue_count: 0, items: [] }, sync);

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("structured domain cards (card.v1, Issue #17b)", () => {
  it("skips unknown and malformed cards instead of crashing the thread", () => {
    const future = { ...emailCard, card: { kind: "weather", forecast: [] } };
    assert.equal(knownKind(future), null);
    assert.equal(knownKind(null), null);
    assert.equal(knownKind({ domain: "email" }), null);
    assert.equal(knownKind({ card: { kind: 7 } }), null);
    assert.equal(knownKind(emailCard), "email");
    assert.deepEqual(drawableCards([future, emailCard, null, "x"]), [emailCard]);
    assert.deepEqual(drawableCards(undefined), []);
    assert.deepEqual(drawableCards({ cards: [emailCard] }), []);
  });

  it("keeps the renderer's switch closed with a silent default", () => {
    const tsx = source("./cards.tsx");
    const body = tsx.slice(tsx.indexOf("function cardBody"), tsx.indexOf("// Primitives"));
    assert.match(body, /switch \(card\.kind\)/u);
    assert.match(body, /default:[\s\S]*return null;/u);
    // And the outer component drops a card whose body is null.
    assert.match(tsx, /if \(body === null\) return null;/u);
  });

  it("offers Setup on loopback and only names the home machine when remote", () => {
    const local = emptyNotice(emptyTasks({ state: "not_connected" }), false);
    assert.deepEqual(local?.cta, { label: "Connect in Setup", interactive: true });
    const remote = emptyNotice(emptyTasks({ state: "not_connected" }), true);
    assert.deepEqual(remote?.cta, { label: "Connect on your home machine", interactive: false });

    const reauth: DomainSyncState = { state: "reauth_required", source_label: "Todoist" };
    assert.deepEqual(emptyNotice(emptyTasks(reauth), false)?.cta, {
      label: "Reconnect in Setup",
      interactive: true,
    });
    assert.deepEqual(emptyNotice(emptyTasks(reauth), true)?.cta, {
      label: "Reconnect on your home machine",
      interactive: false,
    });
    assert.match(emptyNotice(emptyTasks(reauth), true)?.text ?? "", /Todoist/u);

    const pending = emptyNotice(emptyTasks({ state: "pending_first_sync", sources: ["X"] }), false);
    assert.equal(pending?.cta, null);
    assert.equal(emptyNotice(emptyTasks({ state: "local_only_store" }), false)?.cta, null);
    assert.equal(emptyNotice(emailCard, false), null, "a card with records is not empty");
  });

  it("marks only external cards, and says nothing loud about local ones", () => {
    assert.match(shellBorder(emailCard), /border-dashed/u);
    const local = emptyTasks({ state: "local_only_store" });
    assert.doesNotMatch(shellBorder(local), /dashed/u);
    assert.equal(syncCaption(local.sync, NOW), "Local");
    assert.equal(syncCaption(emailCard.sync, NOW), "Synced · Gmail · 3m ago");
    assert.equal(syncCaption({ state: "not_connected" }, NOW), "Not connected");
    const tsx = source("./cards.tsx");
    assert.match(tsx, /isExternal\(card\) && <span>External/u);
    assert.doesNotMatch(tsx, /text-local[^"]*">\s*Local/u, "no green Local badge");
  });

  it("keeps outflows neutral and accents inflows", () => {
    assert.equal(amountTone("-84.12"), "outflow");
    assert.equal(amountTone("1,204.10"), "inflow");
    assert.equal(amountTone("-84.12 USD"), "outflow");
    assert.equal(amountTone("0.00"), "zero");
    assert.equal(amountClass("-84.12"), "text-text");
    assert.equal(amountClass("+12.00"), "text-local");
    assert.doesNotMatch(amountClass("-9999.99"), /danger/u);
  });

  it("formats dates without time-zone drift and fills health bars sensibly", () => {
    assert.equal(shortDate("2026-01-01"), "Jan 1");
    assert.equal(shortDate("unknown"), "unknown");
    assert.equal(
      eventWhen({ all_day: true, local_date: "2026-12-05", start_utc: null, end_utc: null }),
      "Dec 5 · All day",
    );
    assert.equal(metricProgress("steps", "5000"), 0.5);
    assert.equal(metricProgress("steps", "25000"), 1);
    assert.equal(metricProgress("sleep", "7.5 h"), 7.5 / 8);
    assert.equal(metricProgress("sleep", "240 min"), 0.5);
    assert.equal(metricProgress("resting heart rate", "70 bpm"), 0.5);
    assert.equal(metricProgress("hrv ms", "45 ms"), null);
    assert.equal(metricProgress("steps", "n/a"), null);
  });

  it("renders untrusted fields as text only: no raw HTML, links, images or brand names", () => {
    for (const file of ["./cards.tsx", "./cardModel.ts"]) {
      const text = source(file);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, file);
      assert.doesNotMatch(text, /<a[\s>]/u, file);
      assert.doesNotMatch(text, /<img[\s>]/u, file);
      assert.doesNotMatch(text, /href=|src=/u, file);
      assert.doesNotMatch(text, /centerpiece/iu, file);
    }
  });

  it("explains voice setup in plain words, not config keys", () => {
    for (const file of ["../views/Chat.tsx", "../views/QuickChat.tsx"]) {
      const text = source(file);
      assert.doesNotMatch(text, /\[daemon\.audio\]/u, file);
      assert.match(text, /local speech-to-text server \(for example, Speaches or whisper\.cpp/u);
    }
  });

  it("draws smart home cards as calm off rooms and warm lit ones (Issue #25b)", () => {
    const body: Extract<ResponseCard, { kind: "smart_home" }> = {
      kind: "smart_home",
      rooms: [
        { name: "Office", on: true, lights_on: 2, lights_total: 3, brightness_pct: 30 },
        { name: "Bedroom", on: false, lights_on: 0, lights_total: 1 },
        { name: "<img src=x>", on: true, lights_on: 9, lights_total: 1, brightness_pct: 250 },
      ],
      total_on: 3,
      total_lights: 5,
    };
    const home = card(body, {
      state: "synced",
      sources: ["hue:hue"],
      last_synced_at: "2026-12-05T11:59:30Z",
    });
    assert.equal(knownKind(home), "smart_home");
    assert.equal(itemCount(home.card), 3);
    assert.equal(emptyNotice(home, false), null);
    assert.deepEqual(roomTiles(body), [
      { name: "Office", on: true, status: "2 of 3 on · 30%", level: 0.3 },
      { name: "Bedroom", on: false, status: "Off", level: null },
      { name: "<img src=x>", on: true, status: "On · 100%", level: 1 },
    ]);
    assert.equal(lightsSummary(body), "3 of 5 lights on");
    assert.equal(lightsSummary({ ...body, total_on: 0 }), "All 5 lights off");
    assert.equal(syncCaption(home.sync, NOW), "Synced · hue:hue · just now");

    // No bridge: an empty card that offers Setup.
    const none = card(
      { kind: "smart_home", rooms: [], total_on: 0, total_lights: 0 },
      { state: "not_connected" },
    );
    assert.equal(itemCount(none.card), 0);
    assert.deepEqual(emptyNotice(none, false)?.cta, { label: "Connect in Setup", interactive: true });

    // Malformed smart home payloads are skipped.
    assert.equal(knownKind({ ...home, card: { kind: "smart_home", rooms: {} } }), null);
    assert.equal(knownKind({ ...home, card: { kind: "smart_home", rooms: [] } }), null);

    const tsx = source("./cards.tsx");
    assert.match(tsx, /case "smart_home":\s*return <SmartHomeBody/u);
    assert.match(tsx, /tile\.level !== null && <WarmBar/u, "the warm bar shows only when on");
  });

  it("renders the media Now Playing card from clamped wire numbers, without images (Issue #26b)", () => {
    const body: Extract<ResponseCard, { kind: "media" }> = {
      kind: "media",
      now_playing: { name: "<b>Song</b>", artists: "Ana, Bo", album: "LP", played_at: null },
      is_playing: true,
      progress_ms: 61_000,
      duration_ms: 200_000,
      device_name: "Kitchen",
      volume_percent: 40,
      devices: [{ name: "Kitchen", device_type: "Speaker", is_active: true, volume_percent: 40 }],
      recent: [],
      premium_required: false,
    };
    const media = card(
      body,
      { state: "synced", sources: ["spotify:spotify"], last_synced_at: "2026-12-05T11:57:00Z" },
      "untrusted_external",
    );
    assert.equal(knownKind(media), "media");
    assert.deepEqual(nowPlaying(body), {
      title: "<b>Song</b>",
      subtitle: "Ana, Bo · LP",
      isPlaying: true,
      progress: 0.305,
      times: "1:01 / 3:20",
      speaker: "Kitchen · 40%",
    });
    // Hostile numbers are clamped; a missing volume is not shown as 0%.
    const wild = nowPlaying({ ...body, progress_ms: 9e9, volume_percent: 250 });
    assert.equal(wild?.progress, 1);
    assert.equal(wild?.times, "3:20 / 3:20");
    assert.equal(wild?.speaker, "Kitchen · 100%");
    assert.equal(nowPlaying({ ...body, volume_percent: null })?.speaker, "Kitchen");
    assert.equal(nowPlaying({ ...body, duration_ms: null })?.progress, null);
    assert.equal(trackTime(-1), null);
    assert.equal(trackTime(5_000), "0:05");

    // Nothing playing: the recent list is the body.
    const idle = {
      ...body,
      now_playing: null,
      is_playing: false,
      recent: [{ name: "Old", artists: "Cy", album: null, played_at: "2026-12-05T11:00:00Z" }],
    };
    assert.equal(nowPlaying(idle), null);
    assert.equal(itemCount(idle), 2, "one recent play and one speaker");

    // Malformed media payloads are skipped.
    assert.equal(knownKind({ ...media, card: { kind: "media", devices: {}, recent: [] } }), null);
    assert.equal(knownKind({ ...media, card: { kind: "media", devices: [] } }), null);

    const tsx = source("./cards.tsx");
    assert.match(tsx, /case "media":\s*return <MediaBody/u);
    assert.match(tsx, /api\.spotifyPlayerAction\(/u, "the buttons are deterministic, not a chat turn");
    assert.doesNotMatch(tsx, /<img/u, "no album art: CSP is img-src 'self' data: blob:");
    assert.doesNotMatch(tsx, /dangerouslySetInnerHTML/u);
    assert.doesNotMatch(tsx, /scdn\.co/u);
  });

  it("keeps Spotify setup loopback-only, secret-free and brand-neutral (Issue #26b)", () => {
    const setup = source("../views/Setup.tsx");
    assert.match(
      setup,
      /function SpotifyCard\(.*\) \{\s*\/\/[^\n]*\n\s*if \(useRemote\(\)\.mode === "remote"\) return null;/u,
    );
    assert.match(setup, /<SpotifyCard connectors=/u);
    assert.match(setup, /href=\{SPOTIFY_DASHBOARD\}\s*target="_blank"\s*rel="noopener noreferrer"/u);
    assert.match(setup, /navigator\.clipboard\?\.writeText\(redirectUri\)/u);
    assert.match(setup, /api\.spotifySetPreferredDevice\(/u);
    assert.match(setup, /Spotify Premium is needed for playback control — listening history still syncs/u);
    const card = setup.slice(setup.indexOf("const SPOTIFY_DASHBOARD"), setup.indexOf("function HueCard()"));
    assert.ok(card.length > 0);
    assert.doesNotMatch(card, /client_secret|type="password"/u, "PKCE: no secret field");
    assert.doesNotMatch(card, /Centerpiece/u);
    assert.doesNotMatch(card, /dangerouslySetInnerHTML/u);
    // "Sync now" must hit the static `/connectors/spotify/sync` route, whatever the account slug.
    assert.match(card, /return found && \{ \.\.\.found, slug: "spotify" \};/u);
  });

  it("drops unsupported schema versions and malformed card envelopes", () => {
    const valid = card({ kind: "tasks", total_open: 2, overdue_count: 0, items: [] });
    assert.equal(cardsFromEvent({ schema: "card.v2", cards: [valid] }).length, 0);
    assert.equal(cardsFromEvent({ schema: "card.v1", cards: [valid] }).length, 1);
    assert.equal(knownKind({ card: { kind: "tasks", items: [] } }), null);
    assert.equal(knownKind({ sync: { state: "local_only_store" }, card: { kind: "tasks" } }), null);
    assert.equal(itemCount(valid.card), 2);
  });
});
