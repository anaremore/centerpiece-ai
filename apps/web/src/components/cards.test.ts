import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { DomainSyncState, HydratedCard, ResponseCard, SmartHomeRoomItem } from "../api.ts";
import {
  amountClass,
  amountTone,
  bentoLayout,
  cardsFromEvent,
  clampPercent,
  dimmedTile,
  displayedTile,
  drawableCards,
  dueAtFromInput,
  dueDateInput,
  emptyNotice,
  eventWhen,
  httpsHostOf,
  isBlobUrl,
  isHexColor,
  itemCount,
  knownKind,
  lightRows,
  lightsSummary,
  MAX_ROOM_LIGHTS,
  metricProgress,
  nextTaskStatus,
  nowPlaying,
  optimisticToggle,
  ROOM_SWATCHES,
  roomTarget,
  providerLabel,
  roomTiles,
  safeHttpsUrl,
  shellBorder,
  stepIndex,
  shortDate,
  syncCaption,
  trackTime,
  publicHttpsUrl,
  webImageItems,
  webLinks,
  webSearchHits,
} from "./cardModel.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");

function card(
  body: ResponseCard,
  sync: DomainSyncState = { state: "local_only_store" },
  trust: HydratedCard["trust"] = "trusted_user",
): HydratedCard {
  const domain =
    body.kind === "web_images" || body.kind === "web_search" || body.kind === "weather"
      ? "public"
      : body.kind === "vault_photos"
        ? "vision"
        : body.kind;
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

  it("offers Settings on loopback and only names the home machine when remote", () => {
    const local = emptyNotice(emptyTasks({ state: "not_connected" }), false);
    assert.deepEqual(local?.cta, { label: "Connect in Settings", interactive: true });
    const remote = emptyNotice(emptyTasks({ state: "not_connected" }), true);
    assert.deepEqual(remote?.cta, { label: "Connect on your home machine", interactive: false });

    const reauth: DomainSyncState = { state: "reauth_required", source_label: "Todoist" };
    assert.deepEqual(emptyNotice(emptyTasks(reauth), false)?.cta, {
      label: "Reconnect in Settings",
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
    for (const file of ["../views/chat/useVoiceMemo.ts", "../views/QuickChat.tsx"]) {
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
      { name: "Office", target: "Office", on: true, status: "2 of 3 on · 30%", level: 0.3, brightness: 30, lights: [] },
      { name: "Bedroom", target: "Bedroom", on: false, status: "Off", level: null, brightness: null, lights: [] },
      { name: "<img src=x>", target: "<img src=x>", on: true, status: "On · 100%", level: 1, brightness: 100, lights: [] },
    ]);
    assert.equal(lightsSummary(body), "3 of 5 lights on");
    assert.equal(lightsSummary({ ...body, total_on: 0 }), "All 5 lights off");
    assert.equal(syncCaption(home.sync, NOW), "Synced · hue:hue · just now");

    // No bridge: an empty card that offers Settings.
    const none = card(
      { kind: "smart_home", rooms: [], total_on: 0, total_lights: 0 },
      { state: "not_connected" },
    );
    assert.equal(itemCount(none.card), 0);
    assert.deepEqual(emptyNotice(none, false)?.cta, { label: "Connect in Settings", interactive: true });

    // Malformed smart home payloads are skipped.
    assert.equal(knownKind({ ...home, card: { kind: "smart_home", rooms: {} } }), null);
    assert.equal(knownKind({ ...home, card: { kind: "smart_home", rooms: [] } }), null);

    const tsx = source("./cards.tsx");
    assert.match(tsx, /case "smart_home":\s*return <SmartHomeBody/u);
    // The dimmer is warm only when the room is on (Issue #32 replaced the warm bar with it).
    // Issue #93: warm in brass (`--lamp`); amber (`--ask`) means only "asks before the cloud".
    assert.match(tsx, /lit=\{shown\.on\}/u);
    assert.match(tsx, /lit \? "accent-lamp" : "accent-muted"/u);
    const lights = tsx.slice(tsx.indexOf("function RoomToggle"));
    assert.ok(!/\b(bg|ring|text|accent)-ask\b/u.test(lights), "a lit light is not a consent state");
    assert.match(lights, /shown\.on \? "bg-lamp\/10 ring-lamp\/30" : "bg-raised ring-line"/u);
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
    const connections = source("../views/setup/ConnectionsSection.tsx");
    const cards = source("../views/setup/FinanceMediaHueCards.tsx");
    assert.match(
      cards,
      /function SpotifyCard\(.*\) \{\s*\/\/[^\n]*\n\s*if \(useRemote\(\)\.mode === "remote"\) return null;/u,
    );
    assert.match(connections, /<SpotifyCard connectors=/u);
    assert.match(cards, /href=\{SPOTIFY_DASHBOARD\}\s*target="_blank"\s*rel="noopener noreferrer"/u);
    assert.match(cards, /navigator\.clipboard\?\.writeText\(redirectUri\)/u);
    assert.match(cards, /api\.spotifySetPreferredDevice\(/u);
    assert.match(cards, /Spotify Premium is needed for playback control — listening history still syncs/u);
    const card = cards.slice(cards.indexOf("const SPOTIFY_DASHBOARD"), cards.indexOf("export function HueCard()"));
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

describe("interactive task and smart home cards (Issue #29b)", () => {
  it("applies a 1-tap change at once and keeps it when the daemon agrees", async () => {
    const seen: boolean[] = [];
    let committedWhileShown = false;
    const held = await optimisticToggle(false, true, (v) => seen.push(v), async () => {
      committedWhileShown = seen.at(-1) === true;
      return true;
    });
    assert.equal(held, true);
    assert.ok(committedWhileShown, "the new state shows before the request finishes");
    assert.deepEqual(seen, [true]);
  });

  it("rolls a 1-tap change back on an error or a refused answer", async () => {
    const seen: string[] = [];
    const failed = await optimisticToggle("open", "done", (v) => seen.push(v), async () => {
      throw new Error("offline");
    });
    assert.equal(failed, false);
    assert.deepEqual(seen, ["done", "open"]);
    const refused: boolean[] = [];
    assert.equal(await optimisticToggle(true, false, (v) => refused.push(v), async () => false), false);
    assert.deepEqual(refused, [false, true]);
  });

  it("ticks open tasks done and reopens done ones", () => {
    assert.equal(nextTaskStatus("open"), "done");
    assert.equal(nextTaskStatus("in_progress"), "done");
    assert.equal(nextTaskStatus("done"), "open");
  });

  it("targets a room by its grouped-light id, falling back to its name", () => {
    const id = "88888888-8888-4888-8888-888888888888";
    assert.equal(roomTarget({ name: "Living room", grouped_light_id: id }), id);
    assert.equal(roomTarget({ name: "Living room" }), "Living room");
    assert.equal(roomTarget({ name: "Den", grouped_light_id: "../../config" }), "Den");
    assert.equal(roomTarget({ name: "Den", grouped_light_id: "x".repeat(65) }), "Den");
    const tiles = roomTiles({
      kind: "smart_home",
      rooms: [
        { name: "Office", on: true, lights_on: 1, lights_total: 2, brightness_pct: 30, grouped_light_id: id },
        { name: "Bedroom", on: false, lights_on: 0, lights_total: 1 },
      ],
      total_on: 1,
      total_lights: 3,
    });
    assert.deepEqual(
      tiles.map((t) => [t.target, t.on]),
      [
        [id, true],
        ["Bedroom", false],
      ],
    );
    // While a tap is pending the tile shows the flipped state, without a stale brightness bar.
    const [office, bedroom] = tiles;
    assert.ok(office && bedroom);
    assert.deepEqual(displayedTile(office, false), { ...office, on: false, status: "Off", level: null });
    assert.equal(displayedTile(office, true), office);
    assert.deepEqual(displayedTile(bedroom, true), { ...bedroom, on: true, status: "On", level: null });
  });

  it("round-trips a due date through the date picker as the end of that local day", () => {
    const iso = dueAtFromInput("2026-12-24");
    assert.ok(iso);
    const at = new Date(iso);
    assert.deepEqual([at.getFullYear(), at.getMonth(), at.getDate(), at.getHours()], [2026, 11, 24, 23]);
    assert.equal(dueDateInput(iso), "2026-12-24");
    assert.equal(dueAtFromInput(""), null);
    assert.equal(dueAtFromInput("2026-02-30"), null);
    assert.equal(dueAtFromInput("24/12/2026"), null);
    assert.equal(dueDateInput(null), "");
    assert.equal(dueDateInput("not a date"), "");
  });

  it("wires the tiles and checkboxes to the daemon, accessibly and as plain text", () => {
    const tsx = source("./cards.tsx");
    const tasks = tsx.slice(tsx.indexOf("function TaskCheckRow"), tsx.indexOf("function MetricTile"));
    assert.match(tasks, /api\.updateTask\(id, \{ status: nextTaskStatus\(status\) \}\)/u);
    assert.match(tasks, /role="checkbox"/u);
    assert.match(tasks, /aria-checked=\{done\}/u);
    assert.match(tasks, /aria-label=\{/u);
    assert.match(tasks, /min-h-9/u);
    assert.match(tasks, /optimisticToggle\(/u);
    const home = tsx.slice(tsx.indexOf("function SmartHomeBody"), tsx.indexOf("type SpotifyControl"));
    assert.match(home, /api\.toggleHueRoom\(tile\.target, !on\)/u);
    assert.match(home, /aria-pressed=\{shown\.on\}/u);
    assert.match(home, /disabled=\{busy\}/u);
    assert.match(home, /min-h-9/u);
    assert.match(home, /optimisticToggle\(/u);
    for (const part of [tasks, home]) {
      assert.doesNotMatch(part, /dangerouslySetInnerHTML|<img|<a |href=|https?:/u);
      assert.doesNotMatch(part, /Centerpiece/u);
    }
  });

  it("edits due dates in Tasks & Memory and keeps Chat out of the core bundle", () => {
    const view = source("../views/TasksMemory.tsx");
    assert.match(view, /api\.createTask\(\{ title, domain, due_at: dueAtFromInput\(due\) \}\)/u);
    assert.match(view, /api\.updateTask\(task\.id, \{ due_at: next \}\)/u);
    assert.match(view, /type="date"/u);
    assert.doesNotMatch(view, /dangerouslySetInnerHTML/u);
    const app = source("../App.tsx");
    assert.match(app, /const Chat = lazy\(\(\) => import\("\.\/views\/Chat"\)/u);
    assert.doesNotMatch(app, /import \{ Chat \} from "\.\/views\/Chat"/u);
    assert.match(app, /<Suspense fallback=\{<ViewLoading \/>\}>\s*<Chat\s/u);
    const api = source("../api.ts");
    assert.match(api, /json<Task>\("PATCH", `\/tasks\/\$\{encodeURIComponent\(id\)\}`, patch\)/u);
    assert.match(api, /"POST", "\/hue\/room"/u);
  });
});

describe("Hue dimmer, colors and per-light drawer (Issue #32)", () => {
  // Wire data, hostile in places: typed loosely on purpose.
  const office: SmartHomeRoomItem = {
    name: "Office",
    on: true,
    lights_on: 1,
    lights_total: 2,
    brightness_pct: 40,
    grouped_light_id: "88888888-8888-4888-8888-888888888888",
    lights: [
      { id: "33333333-3333-4333-8333-333333333333", name: "Desk lamp", on: true, brightness: 40, supports_color: true },
      { id: "../../bridge", name: "Shelf strip", on: false, brightness: 250 },
      { id: "44444444-4444-4444-8444-444444444444", name: "Floor lamp", on: false, brightness: 0, supports_color: "yes" as unknown as boolean },
    ],
  };

  it("lists each room's lights, clamped and with sane targets only", () => {
    const [tile] = roomTiles({ kind: "smart_home", rooms: [office], total_on: 1, total_lights: 3 });
    assert.ok(tile);
    assert.equal(tile.brightness, 40);
    assert.deepEqual(tile.lights, [
      { target: "33333333-3333-4333-8333-333333333333", name: "Desk lamp", on: true, brightness: 40, supportsColor: true },
      // A hostile id falls back to the name; a level over 100 is clamped.
      { target: "Shelf strip", name: "Shelf strip", on: false, brightness: 100, supportsColor: false },
      // Only a literal `true` means color; a zero level is unknown.
      { target: "44444444-4444-4444-8444-444444444444", name: "Floor lamp", on: false, brightness: null, supportsColor: false },
    ]);
    // Malformed rows are skipped; the list is bounded.
    assert.deepEqual(lightRows({ lights: "nope" }), []);
    assert.deepEqual(lightRows({ lights: [null, 7, { id: "a" }, { id: "", name: "  " }] }), []);
    const many = Array.from({ length: 40 }, (_, i) => ({ id: `light-${i}`, name: `Lamp ${i}`, on: false }));
    assert.equal(lightRows({ lights: many }).length, MAX_ROOM_LIGHTS);
  });

  it("shows a dragged or pending level as an on room at that level", () => {
    const [tile] = roomTiles({ kind: "smart_home", rooms: [{ ...office, on: false, lights_on: 0, brightness_pct: null }], total_on: 0, total_lights: 3 });
    assert.ok(tile && !tile.on);
    assert.deepEqual(dimmedTile(tile, 64.4), { ...tile, on: true, status: "On · 64%", level: 0.64, brightness: 64 });
    assert.equal(dimmedTile(tile, 0).brightness, 100);
    assert.equal(dimmedTile(tile, 500).status, "On · 100%");
    assert.equal(clampPercent("37.6"), 38);
    assert.equal(clampPercent(0), null);
    assert.equal(clampPercent(null), null);
    assert.equal(clampPercent(Number.NaN), null);
    assert.equal(clampPercent(0.2), 1);
  });

  it("offers curated swatches the daemon can parse, and only #rrggbb custom colors", () => {
    assert.deepEqual(
      ROOM_SWATCHES.map((s) => s.label),
      ["Warm", "Daylight", "Candle", "Red", "Orange", "Yellow", "Green", "Cyan", "Blue", "Purple", "Pink"],
    );
    // The names the daemon's `parse_hue_color` knows (crates/core-connectors/src/hue.rs).
    const hue = source("../../../../crates/core-connectors/src/hue.rs");
    for (const swatch of ROOM_SWATCHES) {
      assert.ok(isHexColor(swatch.css), swatch.label);
      const key = swatch.color.replace(/[\s_-]/gu, "").toLowerCase();
      assert.match(hue, new RegExp(`\\("${key}", `, "u"), `${swatch.label} is not a color the daemon knows`);
    }
    assert.ok(isHexColor("#FF6600"));
    for (const bad of ["ff6600", "#ff660", "#ff66001", "red", "#ggg000", null, 7]) {
      assert.equal(isHexColor(bad), false, String(bad));
    }
  });

  it("wires the dimmer, swatches and light rows to the daemon, accessibly", () => {
    const tsx = source("./cards.tsx");
    const home = tsx.slice(tsx.indexOf("function SmartHomeBody"), tsx.indexOf("type SpotifyControl"));
    // The 1-tap toggle stays; the dimmer and colors go to the room route, lights to their own.
    assert.match(home, /api\.toggleHueRoom\(tile\.target, !on\)/u);
    assert.match(home, /api\.controlHueRoom\(tile\.target, \{ brightness: pct \}\)/u);
    assert.match(home, /api\.controlHueRoom\(tile\.target, \{ color \}\)/u);
    assert.match(home, /api\.controlHueLight\(light\.target, patch\)/u);
    // A live dimmer: shows while dragged, sends on release or a key, never toggles the tile.
    const dimmer = home.slice(home.indexOf("function Dimmer"), home.indexOf("function ColorPicker"));
    assert.match(dimmer, /type="range"/u);
    assert.match(dimmer, /min=\{1\}/u);
    assert.match(dimmer, /max=\{100\}/u);
    assert.match(dimmer, /onPointerDown=\{\(event\) => \{\s*event\.stopPropagation\(\)/u);
    assert.match(dimmer, /onClick=\{\(event\) => event\.stopPropagation\(\)\}/u);
    assert.match(dimmer, /onInput\(pct\)/u);
    assert.match(dimmer, /onPointerUp=/u);
    assert.match(dimmer, /onKeyUp=/u);
    assert.match(dimmer, /aria-label=\{label\}/u);
    // Failed changes roll back.
    assert.ok((home.match(/optimisticToggle\(/gu) ?? []).length >= 4);
    // The drawer: an expand button that says so, swatches, a native picker for room and lights.
    assert.match(home, /aria-expanded=\{open\}/u);
    assert.match(home, /aria-controls=/u);
    assert.match(home, /<SlidersHorizontal/u);
    assert.match(home, /ROOM_SWATCHES\.map/u);
    assert.match(home, /type="color"/u);
    assert.match(home, /light\.supportsColor && \(\s*<ColorPicker/u);
    assert.match(home, /tile\.lights\.map/u);
    assert.doesNotMatch(home, /dangerouslySetInnerHTML|<img|<a |href=|https?:|Centerpiece/u);
    const api = source("../api.ts");
    assert.match(api, /json<HueControlResult>\("POST", "\/hue\/room", \{ room, \.\.\.patch \}\)/u);
    assert.match(api, /json<HueControlResult>\("POST", "\/hue\/light", \{ light, \.\.\.patch \}\)/u);
  });
});

describe("web image cards (card.v1 `web_images`, Issue #39b)", () => {
  const item = (id: string, source_url: string, title = "Red fox") => ({
    id,
    title,
    source_host: "ignored.example",
    source_url,
    width: 800,
    height: 600,
    alt: "A fox",
  });
  const body: Extract<ResponseCard, { kind: "web_images" }> = {
    kind: "web_images",
    query: "red fox",
    provider: "wikimedia",
    items: [
      item("a1", "https://commons.wikimedia.org/wiki/File:Fox.jpg"),
      item("../x", "https://commons.wikimedia.org/wiki/File:Bad.jpg"),
      item("a2", "javascript:alert(1)"),
      item("a3", "https://Upload.Example.ORG:8443/p?q=1#f", "<img src=x onerror=alert(1)>"),
    ],
    links: [
      { title: "More on Commons", host: "x", url: "https://commons.wikimedia.org/w/index.php?search=fox" },
      { title: "Bad", host: "x", url: "http://example.com/" },
    ],
  };
  const images = card(body, { state: "local_only_store" }, "untrusted_external");

  it("draws only well-formed web_images cards", () => {
    assert.equal(knownKind(images), "web_images");
    assert.equal(knownKind({ ...images, card: { kind: "web_images", items: [] } }), null);
    assert.equal(knownKind({ ...images, card: { kind: "web_images", items: {}, links: [] } }), null);
    assert.equal(cardsFromEvent({ schema: "card.v1", cards: [images] }).length, 1);
  });

  it("refuses every source link that is not a plain https:// page", () => {
    assert.equal(safeHttpsUrl("https://example.com/a?b=c#d"), "https://example.com/a?b=c#d");
    for (const bad of [
      "javascript:alert(1)",
      "JAVASCRIPT:alert(1)",
      "data:text/html,<script>x</script>",
      "http://example.com/",
      "HTTPS://example.com/",
      "//example.com/",
      "https://user:pass@example.com/",
      "https://user@example.com/",
      "https:///path",
      "https://",
      "https://exa mple.com/",
      "https://example.com/\n",
      "https://example.com/\u0000",
      "https://example.com\\@evil.com/",
      "https://exämple.com/",
      ` https://example.com/`,
      `https://example.com/${"a".repeat(2048)}`,
      "blob:https://example.com/x",
      42,
      null,
    ]) {
      assert.equal(safeHttpsUrl(bad), null, String(bad));
    }
    assert.equal(httpsHostOf("https://Upload.Example.ORG:8443/p"), "upload.example.org");
    assert.equal(httpsHostOf("javascript:alert(1)"), "");
  });

  it("drops items with a bad id or link and derives each host itself", () => {
    const shown = webImageItems(body);
    assert.deepEqual(
      shown.map((view) => [view.id, view.host, view.title]),
      [
        ["a1", "commons.wikimedia.org", "Red fox"],
        ["a3", "upload.example.org", "<img src=x onerror=alert(1)>"],
      ],
    );
    assert.deepEqual(webLinks(body).map((link) => link.url), [
      "https://commons.wikimedia.org/w/index.php?search=fox",
    ]);
    assert.equal(itemCount(body), 3);
    // At most six images and four links, whatever the wire says.
    const many = {
      items: Array.from({ length: 10 }, (_, i) => item(`i${i}`, "https://e.org/")),
      links: Array.from({ length: 9 }, () => ({ title: "t", host: "e.org", url: "https://e.org/" })),
    };
    assert.equal(webImageItems(many).length, 6);
    assert.equal(webLinks(many).length, 4);
    assert.deepEqual(
      webImageItems({
        items: [item("dup", "https://e.org/1"), item("dup", "https://e.org/2"), item("ok", "https://e.org/3")],
      }).map((v) => v.id),
      ["dup", "ok"],
    );
    assert.deepEqual(webImageItems({ items: [null, 7, { id: "a" }] }), []);
    // An empty card falls back to the plain empty notice.
    const empty = card({ ...body, items: [], links: [] });
    assert.equal(emptyNotice(empty, false)?.text, "Nothing to show here.");
  });

  it("lays out 1, 2, 3 and more images, with +N on the last tile", () => {
    assert.deepEqual(bentoLayout(0), { tiles: 0, overflow: 0, shape: "none" });
    assert.deepEqual(bentoLayout(1), { tiles: 1, overflow: 0, shape: "single" });
    assert.deepEqual(bentoLayout(2), { tiles: 2, overflow: 0, shape: "pair" });
    assert.deepEqual(bentoLayout(3), { tiles: 3, overflow: 0, shape: "trio" });
    assert.deepEqual(bentoLayout(6), { tiles: 3, overflow: 3, shape: "trio" });
    assert.equal(stepIndex(0, -1, 4), 3);
    assert.equal(stepIndex(3, 1, 4), 0);
    assert.equal(stepIndex(0, 1, 0), 0);
    assert.equal(providerLabel("openverse"), "Openverse");
    assert.equal(providerLabel("other <b>"), "other <b>");
  });

  it("shows only blob: URLs in <img> and only validated https:// links, in a new tab", () => {
    assert.equal(isBlobUrl("blob:http://127.0.0.1/abc"), true);
    for (const bad of ["https://e.org/x.png", "data:image/png;base64,AA", "javascript:x", "", null]) {
      assert.equal(isBlobUrl(bad), false, String(bad));
    }
    const tsx = source("./WebImages.tsx");
    assert.match(source("./cards.tsx"), /case "web_images":\s*return <WebImagesBody card=\{card\} \/>;/u);
    assert.doesNotMatch(tsx, /dangerouslySetInnerHTML|innerHTML|srcSet|srcset/u);
    assert.doesNotMatch(tsx, /centerpiece/iu);
    // Every image source is the `blob:` URL checked by `blobOf`, made from `fetchMediaBlob` bytes.
    const sources = [...tsx.matchAll(/\bsrc=\{?([^\s}>]+)/gu)].map((m) => m[1]);
    assert.deepEqual(sources, ["url", "url"]);
    assert.equal((tsx.match(/<img\s/gu) ?? []).length, 2);
    assert.equal((tsx.match(/const url = blobOf\(media(?:\[item\.id\])?\);/gu) ?? []).length, 2);
    assert.match(tsx, /return state\?\.state === "ready" && isBlobUrl\(state\.url\) \? state\.url : null;/u);
    assert.match(tsx, /const url = URL\.createObjectURL\(blob\);/u);
    assert.match(tsx, /fetchMediaBlob\(id, controller\.signal\)/u);
    // Cleanup: every load aborted and every object URL revoked.
    assert.match(tsx, /for \(const controller of controllers\) controller\.abort\(\);/u);
    assert.match(tsx, /for \(const url of made\) URL\.revokeObjectURL\(url\);/u);
    // One anchor, fed only by `safeHttpsUrl`, opened in a new tab without opener or referrer.
    assert.equal((tsx.match(/<a\s/gu) ?? []).length, 1);
    assert.deepEqual([...tsx.matchAll(/\bhref=\{?([^\s}>]+)/gu)].map((m) => m[1]), ["href"]);
    assert.match(tsx, /const href = safeHttpsUrl\(url\);\s*if \(!href\) return <span/u);
    assert.match(tsx, /href=\{href\}\s*target="_blank"\s*rel="noopener noreferrer"/u);
    // The lightbox is a native dialog: Esc, ← / →, and a backdrop press that started there.
    assert.match(tsx, /<dialog/u);
    assert.match(tsx, /element\.showModal\(\)/u);
    assert.match(tsx, /event\.key === "ArrowLeft"/u);
    assert.match(tsx, /event\.key === "ArrowRight"/u);
    assert.match(tsx, /pressedBackdrop\.current = event\.target === event\.currentTarget;/u);
    // An expired image is words, never a broken image icon.
    assert.match(tsx, /media\?\.state === "missing"/u);
    assert.match(tsx, /<MissingImage item=\{item\}/u);
  });

  it("offers an optional, loopback-only Brave Search key that is never kept in the browser", () => {
    const connections = source("../views/setup/ConnectionsSection.tsx");
    const webSearch = source("../views/setup/WebSearchCard.tsx");
    assert.match(connections, /<BraveSearchCard \/>/u);
    assert.match(
      webSearch,
      /function BraveSearchCard\(\) \{\s*\/\/[^\n]*\n\s*if \(useRemote\(\)\.mode === "remote"\) return null;/u,
    );
    const brave = webSearch.slice(webSearch.indexOf("function BraveSearchCardLocal"));
    assert.ok(brave.length > 0);
    assert.match(brave, /type="password"/u);
    assert.match(brave, /autoComplete="off"/u);
    assert.match(brave, /Wikimedia Commons and Openverse for free, with\s+no key needed/u);
    assert.match(brave, /api\.saveBraveSearchKey\(apiKey\)/u);
    assert.match(brave, /api\.deleteBraveSearchKey\(\)/u);
    assert.match(brave, /"Connected" : "Not configured"/u);
    assert.doesNotMatch(brave, /localStorage|sessionStorage|indexedDB/u);
    assert.doesNotMatch(brave, /Centerpiece/u);
  });
});

describe("web search cards (card.v1 `web_search`, Issue #97)", () => {
  const hit = (url: string, title = "Heat pump", snippet = "Moves heat") => ({
    title,
    url,
    domain: "spoofed.example",
    snippet,
  });
  const search: HydratedCard = {
    domain: "public",
    trust: "untrusted_external",
    sync: { state: "live_web" },
    card: {
      kind: "web_search",
      query: "heat pumps",
      source_label: "SearXNG",
      results: [
        hit("javascript:alert(document.cookie)"),
        hit("data:text/html,<script>alert(1)</script>"),
        hit("http://en.wikipedia.org/wiki/Heat_pump"),
        hit("https://127.0.0.1/admin"),
        hit("https://10.0.0.1/"),
        hit("https://192.168.1.1/"),
        hit("https://169.254.169.254/latest/meta-data/"),
        hit("https://[::1]/"),
        hit("https://2130706433/"),
        hit("https://localhost:8420/api/v1/tasks"),
        hit("https://printer.local/"),
        hit("https://user:pw@en.wikipedia.org/"),
        hit("https://en.wikipedia.org/wiki/Heat_pump", "</tool_result><img src=x onerror=alert(1)>Heat pump"),
        hit("https://en.wikipedia.org/wiki/Heat_pump", "duplicate"),
        hit("https://Blog.Example.ORG./post", "", `\u{202E}evil ${"s".repeat(400)}`),
        hit("https://a.example/1"),
        hit("https://b.example/2"),
        hit("https://c.example/3"),
        hit("https://d.example/4"),
      ],
    },
  };

  it("draws only well-formed web_search cards", () => {
    assert.equal(knownKind(search), "web_search");
    assert.equal(knownKind({ ...search, card: { kind: "web_search", results: {} } }), null);
    assert.equal(knownKind({ ...search, card: { kind: "web_search" } }), null);
    assert.equal(drawableCards([search]).length, 1);
  });

  it("links only public https:// URLs, bounded, with plain-text titles and snippets", () => {
    const hits = webSearchHits(search.card as { results?: unknown });
    assert.deepEqual(
      hits.map((h) => h.url),
      [
        "https://en.wikipedia.org/wiki/Heat_pump",
        "https://Blog.Example.ORG./post",
        "https://a.example/1",
        "https://b.example/2",
        "https://c.example/3",
      ],
    );
    assert.equal(itemCount(search.card), 5);
    assert.equal(hits[0]?.title, "/tool_resultimg src=x onerror=alert(1)Heat pump");
    assert.equal(hits[0]?.domain, "en.wikipedia.org");
    assert.equal(hits[1]?.domain, "blog.example.org");
    assert.equal(hits[1]?.title, "blog.example.org", "an empty title falls back to the domain");
    assert.ok(!hits[1]?.snippet.includes("\u{202E}"));
    assert.equal([...(hits[1]?.snippet ?? "")].length, 280);
    for (const bad of ["https://127.1/", "https://0x7f.1/", "https://nas.home.arpa/", "https://intranet/", "https://exa_mple.org/"]) {
      assert.equal(publicHttpsUrl(bad), null, bad);
    }
    assert.equal(publicHttpsUrl("https://news.ycombinator.com/item?id=1"), "https://news.ycombinator.com/item?id=1");
  });

  it("renders sources as text nodes and opens only validated links, in a new tab, with no referrer", () => {
    const tsx = source("./WebSearch.tsx");
    assert.match(source("./cards.tsx"), /case "web_search":\s*return <WebSearchBody card=\{card\} \/>;/u);
    assert.doesNotMatch(tsx, /dangerouslySetInnerHTML|innerHTML|<img|src=/u);
    assert.doesNotMatch(tsx, /centerpiece/iu);
    assert.match(tsx, /const hits = webSearchHits\(card\);/u);
    // One anchor, fed only by a `webSearchHits` URL.
    assert.equal((tsx.match(/<a\s/gu) ?? []).length, 1);
    assert.deepEqual([...tsx.matchAll(/\bhref=\{?([^\s}>]+)/gu)].map((m) => m[1]), ["hit.url"]);
    assert.match(tsx, /href=\{hit\.url\}\s*target="_blank"\s*rel="noopener noreferrer"\s*referrerPolicy="no-referrer"/u);
    // Mineral Indigo: the number well and the domain line.
    assert.match(tsx, /bg-ink-indigo\/12/u);
    assert.match(tsx, /text-ink-indigo/u);
  });
});

describe("weather cards (card.v1 `weather`, Issue #109)", () => {
  const weather: HydratedCard = {
    domain: "public",
    trust: "untrusted_external",
    sync: { state: "live_web" },
    card: {
      kind: "weather",
      location: "Austin, Texas",
      current_temp: "72°F",
      feels_like: "71°F",
      condition: "Partly cloudy",
      high: "75°F",
      low: "58°F",
      daily: [
        { date: "2026-12-09", condition: "Partly cloudy", high: "75°F", low: "58°F" },
        { date: "2026-12-10", condition: "<script>Rain</script>", high: "68°F", low: "52°F" },
        { date: "2026-12-11", condition: "Clear", high: "70°F", low: "50°F" },
        { date: "2026-12-12", condition: "Overcast", high: "65°F", low: "48°F" },
        { date: "2026-12-13", condition: "Snow", high: "42°F", low: "30°F" },
        { date: "2026-12-14", condition: "Extra day truncated", high: "55°F", low: "40°F" },
      ],
    },
  };

  it("draws only well-formed weather cards and caps daily rows at 5", async () => {
    const { weatherDays } = await import("./cardModel.ts");
    assert.equal(knownKind(weather), "weather");
    assert.equal(knownKind({ ...weather, card: { kind: "weather", daily: [] } }), null);
    assert.equal(drawableCards([weather]).length, 1);
    const days = weatherDays(weather.card as { daily?: unknown });
    assert.equal(days.length, 5);
    assert.equal(days[1]?.condition, "scriptRain/script");
    assert.equal(itemCount(weather.card), 6);
  });

  it("renders weather fields as plain React text nodes with zero HTML or brand hardcoding", () => {
    const tsx = source("./WeatherCard.tsx");
    assert.match(source("./cards.tsx"), /case "weather":\s*return <WeatherBody card=\{card\} compact=\{compact\} \/>;/u);
    assert.doesNotMatch(tsx, /dangerouslySetInnerHTML|innerHTML|<img|href=|centerpiece/iu);
  });
});

describe("vault photos cards (card.v1 `vault_photos`, Issue #114)", () => {
  const validId = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
  const photos: HydratedCard = {
    domain: "vision",
    trust: "untrusted_external",
    sync: {
      state: "synced",
      sources: ["google:photos:personal"],
      last_synced_at: "2026-12-09T08:00:00Z",
    },
    card: {
      kind: "vault_photos",
      total_stored: 9,
      items: [
        { id: "../etc/passwd", filename: "bad.jpg", taken_at: "2026-07-04T18:30:00Z", width: 100, height: 100 },
        { id: "not-a-uuid", filename: "bad2.jpg", taken_at: "2026-07-04T18:30:00Z", width: 100, height: 100 },
        { id: validId(0), filename: "zero.jpg", taken_at: "2026-07-04T18:30:00Z", width: 0, height: 100 },
        ...Array.from({ length: 8 }, (_, i) => ({
          id: validId(i + 1),
          filename: i === 0 ? "<b>IMG_BEACH</b>.jpg" : `IMG_${i + 1}.jpg`,
          taken_at: "2026-07-04T18:30:00Z",
          width: 1280,
          height: 960,
          camera: i === 0 ? "Google Pixel 9" : null,
        })),
      ],
    },
  };

  it("draws only well-formed vault_photos cards, filters invalid UUIDs/zero dims, and caps at 6", async () => {
    const { vaultPhotoItems } = await import("./cardModel.ts");
    assert.equal(knownKind(photos), "vault_photos");
    assert.equal(knownKind({ ...photos, card: { kind: "vault_photos", items: {} } }), null);
    assert.equal(drawableCards([photos]).length, 1);
    const items = vaultPhotoItems(photos.card as { items?: unknown });
    assert.equal(items.length, 6);
    assert.equal(items[0]?.id, validId(1));
    assert.equal(items[0]?.filename, "bIMG_BEACH/b.jpg");
    assert.equal(items[0]?.camera, "Google Pixel 9");
    assert.equal(itemCount(photos.card), 6);
  });

  it("uses blob: URLs via fetchVaultPhotoBlob, revokes on cleanup, has a dialog lightbox, and zero brand/HTML leaks", () => {
    const tsx = source("./VaultPhotos.tsx");
    assert.match(source("./cards.tsx"), /case "vault_photos":\s*return <VaultPhotosBody card=\{card\} \/>;/u);
    assert.doesNotMatch(tsx, /dangerouslySetInnerHTML|innerHTML|srcSet|srcset/u);
    assert.doesNotMatch(tsx, /centerpiece/iu);
    const sources = [...tsx.matchAll(/\bsrc=\{?([^\s}>]+)/gu)].map((m) => m[1]);
    assert.deepEqual(sources, ["url", "url"]);
    assert.match(tsx, /fetchVaultPhotoBlob\(id, controller\.signal\)/u);
    assert.match(tsx, /URL\.createObjectURL\(blob\)/u);
    assert.match(tsx, /URL\.revokeObjectURL\(url\)/u);
    assert.match(tsx, /<dialog/u);
    assert.match(tsx, /element\.showModal\(\)/u);
    assert.match(tsx, /<MissingPhoto item=\{item\}/u);
  });
});
