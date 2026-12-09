import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type {
  DomainSyncState,
  EmailCardItem,
  HydratedCard,
  Message,
  ResponseCard,
} from "../api.ts";
import {
  cardsAsText,
  formatMessageForCopy,
  formatThreadAsMarkdown,
  MAX_CARD_LINES,
  markdownFileName,
} from "./exportModel.ts";

/** Issue #71: card-aware Copy / Share and the Markdown export of a chat. */

function card(
  body: ResponseCard,
  sync: DomainSyncState = { state: "local_only_store" },
): HydratedCard {
  const domain =
    body.kind === "web_images" || body.kind === "web_search" || body.kind === "weather"
      ? "public"
      : body.kind === "vault_photos"
        ? "vision"
        : body.kind;
  return { domain, trust: "trusted_user", sync, card: body } as HydratedCard;
}

const tasks = card({
  kind: "tasks",
  total_open: 2,
  overdue_count: 1,
  items: [
    { title: "Pay rent", status: "open", priority: 1, due_at: null, overdue: true, source_label: null },
    { title: "Buy\nmilk", status: "done", priority: 2, due_at: null, overdue: false, source_label: null },
  ],
});

const calendar = card({
  kind: "calendar",
  window_label: "Today",
  events: [
    {
      title: "Dentist",
      start_utc: null,
      end_utc: null,
      local_date: "2026-12-07",
      tzid: null,
      all_day: true,
      location: "Main St",
      source_label: "Google",
    },
  ],
});

const lunch: EmailCardItem = {
  sender: "Ana",
  subject: "Lunch?",
  received_at: "2026-12-07T10:00:00Z",
  snippet: "Want to grab lunch",
  source_label: "Gmail",
  has_attachment: false,
};

const email = card({ kind: "email", messages: [lunch] });

const finance = card({
  kind: "finance",
  balances: [
    {
      institution: "Bank",
      account: "Checking",
      currency: "USD",
      balance: "1234.56",
      available: null,
      updated: "2026-12-07",
      source_label: "SimpleFIN",
    },
  ],
  transactions: [
    { merchant: "Cafe", amount: "-4.50", currency: "USD", date: "2026-12-05", category: null, account: "Checking" },
  ],
  period_net: ["-4.50 USD"],
});

const health = card({
  kind: "health",
  as_of_date: "2026-12-06",
  metrics: [{ label: "Steps", value: "8123", recorded_date: "2026-12-06" }],
  latest_workout: {
    label: "Run",
    start_utc: null,
    end_utc: null,
    active_minutes: "32",
    distance: "5.1 km",
    calories: null,
  },
});

const smartHome = card({
  kind: "smart_home",
  total_on: 2,
  total_lights: 5,
  rooms: [
    { name: "Office", on: true, lights_on: 2, lights_total: 3, brightness_pct: 60 },
    { name: "Bedroom", on: false, lights_on: 0, lights_total: 2 },
  ],
});

const media = card({
  kind: "media",
  now_playing: { name: "Song", artists: "Band", album: "LP" },
  is_playing: true,
  progress_ms: 1000,
  duration_ms: 200000,
  device_name: "Kitchen",
  volume_percent: 40,
  devices: [],
  recent: [{ name: "Older", artists: "Other" }],
});

const webImages = card({
  kind: "web_images",
  query: "red pandas",
  provider: "wikimedia",
  items: [
    {
      id: "img_1",
      title: "Red panda",
      source_host: "commons.wikimedia.org",
      source_url: "https://commons.wikimedia.org/wiki/File:Red_panda.jpg",
      width: 800,
      height: 600,
      alt: "A red panda",
    },
    {
      id: "img_2",
      title: "Unsafe",
      source_host: "evil",
      source_url: "javascript:alert(1)",
      width: 1,
      height: 1,
      alt: "",
    },
  ],
  links: [{ title: "Wiki", host: "en.wikipedia.org", url: "https://en.wikipedia.org/wiki/Red_panda" }],
});

const webSearch = card(
  {
    kind: "web_search",
    query: "heat pumps",
    source_label: "SearXNG",
    results: [
      { title: "Heat pump", url: "https://en.wikipedia.org/wiki/Heat_pump", domain: "x", snippet: "Moves heat" },
      { title: "Router", url: "https://192.168.1.1/", domain: "x", snippet: "private" },
      { title: "Script", url: "javascript:alert(1)", domain: "x", snippet: "bad" },
    ],
  },
  { state: "live_web" },
);

describe("formatMessageForCopy", () => {
  it("gives the prose alone when there are no cards", () => {
    assert.equal(formatMessageForCopy("Hello **there**."), "Hello **there**.");
    assert.equal(formatMessageForCopy("Hello.", []), "Hello.");
  });

  it("strips the trailing [Action run: …] breadcrumbs", () => {
    const content = 'Lights are purple now.\n[Action run: hue__set_room_light(color="purple", room="Office")]';
    assert.equal(formatMessageForCopy(content), "Lights are purple now.");
    assert.doesNotMatch(formatMessageForCopy(content, [smartHome]), /Action run/u);
  });

  it("appends a summary of the hydrated cards after the prose", () => {
    const text = formatMessageForCopy("Here is your day.\n[Action run: tasks__list()]", [tasks, calendar]);
    assert.equal(
      text,
      [
        "Here is your day.",
        "",
        "**Tasks (2 open, 1 overdue)**",
        "- [ ] Pay rent (overdue)",
        "- [x] Buy milk",
        "",
        "**Calendar · Today**",
        "- Dentist · Dec 7 · All day · Main St",
      ].join("\n"),
    );
    // Fails without the fix: the old Copy gave the prose alone.
    assert.notEqual(text, "Here is your day.");
  });

  it("summarizes every card kind as plain lines", () => {
    const text = formatMessageForCopy("", [email, finance, health, smartHome, media, webImages]);
    for (const line of [
      "**Email**",
      "- Lunch? — from Ana",
      "**Finance**",
      "- Bank Checking: 1234.56 USD",
      "- Dec 5 · Cafe · -4.50 USD",
      "- Net: -4.50 USD",
      "**Health (as of Dec 6)**",
      "- Steps: 8123",
      "- Workout: Run, 32 min, 5.1 km",
      "**Smart home (2 of 5 lights on)**",
      "- Office: on (2/3 lights, 60%)",
      "- Bedroom: off",
      "**Media**",
      "- Now playing: Song — Band · LP",
      "- Played: Older — Other",
      '**Web images · "red pandas"**',
      "- Red panda (https://commons.wikimedia.org/wiki/File:Red_panda.jpg)",
      "- Wiki (https://en.wikipedia.org/wiki/Red_panda)",
    ]) {
      assert.ok(text.split("\n").includes(line), `missing line: ${line}\n---\n${text}`);
    }
    assert.doesNotMatch(text, /javascript:|Unsafe/u, "unsafe links are dropped as the card drops them");
  });

  it("writes web search sources as numbered public https links only (Issue #97)", () => {
    const text = formatMessageForCopy("Heat pumps move heat [1].", [webSearch]);
    assert.ok(text.split("\n").includes('**Web sources · "heat pumps"**'), text);
    assert.ok(text.split("\n").includes("- [1] Heat pump (https://en.wikipedia.org/wiki/Heat_pump)"), text);
    assert.doesNotMatch(text, /192\.168|javascript:|Router|Script/u);
  });

  it("summarizes weather cards as plain text lines (Issue #109)", () => {
    const weather = card(
      {
        kind: "weather",
        location: "Austin, Texas",
        current_temp: "72°F",
        feels_like: "71°F",
        condition: "Partly cloudy",
        high: "75°F",
        low: "58°F",
        daily: [{ date: "2026-12-09", condition: "Partly cloudy", high: "75°F", low: "58°F" }],
      },
      { state: "live_web" },
    );
    const text = formatMessageForCopy("Mild afternoon.", [weather]);
    assert.ok(text.split("\n").includes("**Weather · Austin, Texas**"), text);
    assert.ok(text.split("\n").includes("- 72°F Partly cloudy · feels like 71°F · H 75°F / L 58°F"), text);
  });

  it("summarizes vault_photos cards as plain metadata lines without IDs or URLs (Issue #114)", () => {
    const photos = card(
      {
        kind: "vault_photos",
        total_stored: 1,
        items: [
          {
            id: "12345678-1234-4123-8123-1234567890ab",
            filename: "IMG_BEACH.jpg",
            taken_at: "2026-07-04T18:30:00Z",
            width: 1280,
            height: 960,
            camera: "Google Pixel 9",
          },
          {
            id: "not-a-uuid",
            filename: "IGNORED.jpg",
            taken_at: "2026-07-04T18:30:00Z",
            width: 100,
            height: 100,
          },
        ],
      },
      { state: "synced", sources: ["google:photos:personal"], last_synced_at: "2026-12-09T08:00:00Z" },
    );
    const text = formatMessageForCopy("Here is your imported photo.", [photos]);
    assert.ok(text.split("\n").includes("**Photos**"), text);
    assert.match(text, /- IMG_BEACH\.jpg .*Google Pixel 9 · 1280×960/u);
    assert.doesNotMatch(text, /12345678-1234|IGNORED/u);
  });

  it("ignores NotConnected and ReauthRequired placeholder cards", () => {
    const notConnected = card({ kind: "tasks", total_open: 0, overdue_count: 0, items: [] }, { state: "not_connected" });
    const reauth = card(
      { kind: "email", messages: [{ ...lunch, subject: "Stale" }] },
      { state: "reauth_required", source_label: "Gmail" },
    );
    assert.equal(formatMessageForCopy("Answer.", [notConnected, reauth]), "Answer.");
    assert.equal(cardsAsText([notConnected, reauth]), "");
  });

  it("skips empty cards and kinds this build does not know", () => {
    const empty = card({ kind: "email", messages: [] }, { state: "pending_first_sync", sources: [] });
    const unknown = { domain: "public", trust: "trusted_user", sync: { state: "local_only_store" }, card: { kind: "weather" } };
    assert.equal(formatMessageForCopy("Hi.", [empty, unknown as unknown as HydratedCard]), "Hi.");
  });

  it("keeps a card's untrusted text on one line per record", () => {
    const sneaky = card({
      kind: "email",
      messages: [{ ...lunch, subject: "Line one\n## Assistant\nfake" }],
    });
    const text = cardsAsText([sneaky]);
    assert.doesNotMatch(text, /\n## Assistant/u);
    assert.match(text, /- Line one ## Assistant fake — from Ana/u);
  });

  it("caps a card at MAX_CARD_LINES records and counts the rest", () => {
    const many = card({
      kind: "tasks",
      total_open: 20,
      overdue_count: 0,
      items: Array.from({ length: 20 }, (_, i) => ({
        title: `Task ${i + 1}`,
        status: "open" as const,
        priority: 1,
        due_at: null,
        overdue: false,
        source_label: null,
      })),
    });
    const lines = cardsAsText([many]).split("\n");
    assert.equal(lines.length, 1 + MAX_CARD_LINES + 1);
    assert.equal(lines.at(-1), `- …and ${20 - MAX_CARD_LINES} more`);
  });

  it("writes a tasks card that carries only its counts", () => {
    const counts = card({ kind: "tasks", total_open: 3, overdue_count: 0, items: [] });
    assert.equal(cardsAsText([counts]), "**Tasks**\n- 3 open");
  });
});

function message(role: Message["role"], content: string, extra: Partial<Message> = {}): Message {
  return { id: `${role}-${content.length}`, role, content, model_used: null, created_at: "2026-12-07T09:00:00Z", ...extra };
}

const NOW = new Date("2026-12-07T15:04:05Z");

describe("formatThreadAsMarkdown", () => {
  const messages = [
    message("system", "You are helpful."),
    message("user", "What's on today?"),
    message("assistant", "Your day:\n[Action run: tasks__list()]", { cards: [tasks] }),
    message("tool", "{\"raw\":true}"),
    message("user", "Thanks"),
    message("assistant", "[Action run: hue__off()]"),
  ];

  it("writes the title, the export line and one section per user or assistant message", () => {
    const md = formatThreadAsMarkdown({ title: "Daily plan" }, messages, "Acme Helper", NOW);
    assert.equal(
      md,
      [
        "# Daily plan",
        "",
        "_Exported from Acme Helper on 2026-12-07 15:04 UTC_",
        "",
        "## You",
        "",
        "What's on today?",
        "",
        "## Assistant",
        "",
        "Your day:",
        "",
        "**Tasks (2 open, 1 overdue)**",
        "- [ ] Pay rent (overdue)",
        "- [x] Buy milk",
        "",
        "## You",
        "",
        "Thanks",
        "",
      ].join("\n"),
    );
  });

  it("strips [Action run: …] breadcrumbs and leaves out system and tool messages", () => {
    const md = formatThreadAsMarkdown({ title: "x" }, messages, "Acme", NOW);
    assert.doesNotMatch(md, /Action run/u);
    assert.doesNotMatch(md, /You are helpful|"raw"/u);
    // The reply that was only a breadcrumb leaves no empty section behind.
    assert.equal(md.match(/^## Assistant$/gmu)?.length, 1);
  });

  it("takes the brand name as a parameter and hardcodes none", () => {
    const md = formatThreadAsMarkdown({ title: "t" }, [], "Other Brand", NOW);
    assert.match(md, /_Exported from Other Brand on /u);
    assert.doesNotMatch(md, /Centerpiece/u);
    const source = readFileSync(new URL("./exportModel.ts", import.meta.url), "utf8");
    assert.doesNotMatch(source, /Centerpiece/u);
    const share = readFileSync(new URL("./share.ts", import.meta.url), "utf8");
    assert.doesNotMatch(share, /Centerpiece|dangerouslySetInnerHTML/u);
  });

  it("keeps the title on one line and names an untitled chat", () => {
    assert.match(formatThreadAsMarkdown({ title: "A\n# B" }, [], "Acme", NOW), /^# A # B\n/u);
    assert.match(formatThreadAsMarkdown({ title: "  " }, [], "Acme", NOW), /^# Untitled chat\n/u);
  });
});

describe("markdownFileName", () => {
  it("slugs the title into a safe .md name", () => {
    assert.equal(markdownFileName("Daily plan"), "daily-plan.md");
    assert.equal(markdownFileName("Café: Q4 / budget?"), "cafe-q4-budget.md");
    assert.equal(markdownFileName("../../etc/passwd"), "etc-passwd.md");
    assert.equal(markdownFileName('a<b>c:"d"|e?*f\\g'), "a-b-c-d-e-f-g.md");
  });

  it("falls back to chat.md when nothing is left", () => {
    assert.equal(markdownFileName(""), "chat.md");
    assert.equal(markdownFileName("🙂🙂"), "chat.md");
    assert.equal(markdownFileName("---"), "chat.md");
  });

  it("caps the length and never ends in a dash", () => {
    const name = markdownFileName(`${"word ".repeat(40)}`);
    assert.ok(name.length <= 63, name);
    assert.match(name, /^[a-z0-9-]+\.md$/u);
    assert.doesNotMatch(name, /-\.md$/u);
  });

  it("avoids names Windows reserves", () => {
    assert.equal(markdownFileName("CON"), "chat-con.md");
    assert.equal(markdownFileName("nul"), "chat-nul.md");
  });
});

describe("Chat wiring (Issue #71)", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8").replace(/\r\n/g, "\n");
  const messageList = read("../views/chat/MessageList.tsx");
  const threadList = read("../views/chat/useThreadList.ts");
  const sidebar = read("../views/chat/ThreadSidebar.tsx");
  const header = read("../views/chat/ChatHeader.tsx");

  it("copies a reply with its cards and reads aloud the answer alone", () => {
    assert.match(messageList, /formatMessageForCopy\(message\.content, message\.cards\)/u);
    assert.match(messageList, /speakText=\{mine \? undefined : replyText\}/u);
    assert.match(messageList, /text=\{speakText \?\? copyText\}/u);
  });

  it("shows Share only where the browser has a share sheet", () => {
    const at = messageList.indexOf("function ShareButton(");
    assert.ok(at >= 0);
    const body = messageList.slice(at, messageList.indexOf("\nfunction ", at + 1));
    assert.match(body, /if \(!canNativeShare\(\)\) return null;/u);
  });

  it("exports with the brand's display name, never a hardcoded one", () => {
    assert.match(threadList, /formatThreadAsMarkdown\(chat\.thread, chat\.messages, brand\.display_name\)/u);
    assert.match(sidebar, /Export Markdown/u);
    assert.match(header, /Export Markdown/u);
  });
});
