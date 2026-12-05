import assert from "node:assert/strict";
import { test } from "node:test";

import { looksLikeOtp, mapNotification, type AndroidNotification, type NotificationBridgeOptions } from "./notificationBridge.ts";
import { validateCompanionBatch } from "./wire.ts";

const NOW = Date.parse("2026-12-05T12:00:00Z");
const CHAT = "org.example.chat";
const SMS = "com.google.android.apps.messaging";
const options: NotificationBridgeOptions = { allowedPackages: new Set([CHAT, SMS, "com.x8bit.bitwarden", "com.authy.authy"]) };

function note(overrides: Partial<AndroidNotification> = {}): AndroidNotification {
  return {
    packageName: CHAT,
    key: "0|org.example.chat|42|null|10123",
    postTime: NOW - 60_000,
    appLabel: "Chat",
    category: "msg",
    title: "Sam",
    text: "Lunch on Thursday?",
    ...overrides,
  };
}

test("an allowlisted message maps to the exact notification schema", async () => {
  const r = await mapNotification(note(), options, NOW);
  assert.ok(r.ok);
  assert.deepEqual(r.item, {
    kind: "notification",
    external_id: r.item.external_id,
    app: "Chat",
    title: "Sam",
    text: "Lunch on Thursday?",
    posted_at: new Date(NOW - 60_000).toISOString(),
  });
  assert.match(r.item.external_id, /^notif:[0-9a-f]{32}$/);
  const again = await mapNotification(note(), options, NOW + 5000);
  assert.ok(again.ok && again.item.external_id === r.item.external_id, "deterministic");
  assert.deepEqual(validateCompanionBatch({ items: [r.item] }, NOW), []);
  // bigText wins over text; app falls back to the package name.
  const big = await mapNotification(note({ bigText: "Lunch on Thursday? At noon by the park.", appLabel: null }), options, NOW);
  assert.ok(big.ok && big.item.text === "Lunch on Thursday? At noon by the park." && big.item.app === CHAT);
});

test("default deny: packages not on the allowlist are dropped, including an empty allowlist", async () => {
  assert.deepEqual(await mapNotification(note({ packageName: "com.other.app" }), options, NOW), { ok: false, reason: "not_allowlisted" });
  assert.deepEqual(await mapNotification(note({ packageName: "org.example.chat.evil" }), options, NOW), { ok: false, reason: "not_allowlisted" });
  assert.deepEqual(await mapNotification(note(), { allowedPackages: new Set() }, NOW), { ok: false, reason: "not_allowlisted" });
  assert.deepEqual(await mapNotification(note({ packageName: "not a package" }), options, NOW), { ok: false, reason: "bad_package" });
});

test("password managers and authenticators are dropped even when allowlisted", async () => {
  for (const pkg of ["com.x8bit.bitwarden", "com.authy.authy", "com.x8bit.bitwarden.beta"]) {
    const allow = { allowedPackages: new Set([pkg]) };
    assert.deepEqual(await mapNotification(note({ packageName: pkg, text: "Vault unlocked" }), allow, NOW), { ok: false, reason: "sensitive_app" }, pkg);
  }
  const blocked = { allowedPackages: new Set([CHAT]), blockedPackages: new Set([CHAT]) };
  assert.deepEqual(await mapNotification(note(), blocked, NOW), { ok: false, reason: "sensitive_app" });
  assert.deepEqual(await mapNotification(note(), { ...options, selfPackage: CHAT }, NOW), { ok: false, reason: "self" });
});

test("system categories, secret, redacted, ongoing and summary notifications are dropped", async () => {
  for (const category of ["alarm", "transport", "service", "call", "navigation", "progress", "sys", "TRANSPORT"]) {
    assert.deepEqual(await mapNotification(note({ category }), options, NOW), { ok: false, reason: "blocked_category" }, category);
  }
  assert.deepEqual(await mapNotification(note({ visibility: -1 }), options, NOW), { ok: false, reason: "secret_or_redacted" });
  assert.deepEqual(await mapNotification(note({ hasSensitiveContent: true }), options, NOW), { ok: false, reason: "secret_or_redacted" });
  assert.deepEqual(await mapNotification(note({ isRedacted: true }), options, NOW), { ok: false, reason: "secret_or_redacted" });
  assert.deepEqual(await mapNotification(note({ isOngoing: true }), options, NOW), { ok: false, reason: "ongoing" });
  assert.deepEqual(await mapNotification(note({ isGroupSummary: true }), options, NOW), { ok: false, reason: "ongoing" });
  assert.deepEqual(await mapNotification(note({ postTime: NOW + 3_600_000 }), options, NOW), { ok: false, reason: "bad_time" });
  assert.deepEqual(await mapNotification(note({ text: " \u0000 ", bigText: null }), options, NOW), { ok: false, reason: "empty" });
});

test("adversarial: OTP and 2FA notifications are never ingested", async () => {
  const otps: Array<Partial<AndroidNotification>> = [
    { packageName: SMS, title: "+1 555 0100", text: "Your verification code is 482913" },
    { packageName: SMS, text: "G-582913 is your Google verification code." },
    { packageName: SMS, text: "Use 4829 13 to log in to Example. Don't share it." },
    { packageName: SMS, text: "Your one-time password: 77812044" },
    { packageName: SMS, text: "Your 2FA code: 551 204" },
    { packageName: SMS, text: "Security code 1234 for your bank" },
    { packageName: SMS, text: "123-456" },
    { packageName: SMS, text: "Sign-in attempt: enter 990011 to confirm" },
    { packageName: SMS, text: "Your Example login code expires in 10 minutes: 8812" },
    { packageName: SMS, text: "Ｖｅｒｉｆｉｃａｔｉｏｎ code ４８２９１３" }, // full-width
    { packageName: SMS, text: "veri​fication c​ode 482913" }, // zero-width split
    { packageName: SMS, title: "Your code", text: "Tap to copy" },
    { packageName: SMS, text: "Tu código de verificación es 482913" },
    { packageName: SMS, text: "Ihr Bestätigungscode lautet 482913" },
    { packageName: SMS, text: "您的验证码是482913" },
    { packageName: SMS, text: "Ваш код: 482913" },
    { packageName: SMS, subText: "Verification", text: "482913" },
    { packageName: CHAT, title: "Is it you trying to sign in?", text: "Tap yes on your phone" },
    { packageName: CHAT, text: "Your MFA token 66123401" },
  ];
  for (const overrides of otps) {
    const r = await mapNotification(note(overrides), options, NOW);
    assert.deepEqual(r, { ok: false, reason: "otp" }, JSON.stringify(overrides));
  }
});

test("ordinary messages with numbers still pass", async () => {
  for (const text of [
    "Lunch on Thursday?",
    "The meeting moved to room 12",
    "Your package has shipped and arrives Tuesday",
    "Happy birthday! 🎂",
  ]) {
    assert.equal(looksLikeOtp(text), false, text);
    const r = await mapNotification(note({ text }), options, NOW);
    assert.ok(r.ok, text);
  }
});

test("lengths are bounded to the daemon's caps", async () => {
  const r = await mapNotification(
    note({ appLabel: "A".repeat(500), title: "T\n".repeat(500), text: "lorem ipsum ".repeat(1000) }),
    options,
    NOW,
  );
  assert.ok(r.ok);
  assert.equal(r.item.app.length, 128);
  assert.ok([...r.item.title!].length <= 256 && !r.item.title!.includes("\n"));
  assert.ok([...r.item.text].length <= 4000);
  assert.deepEqual(validateCompanionBatch({ items: [r.item] }, NOW), []);
});
