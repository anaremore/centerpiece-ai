import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { isClockTime, isValidCap, privacyPreview, quietWraps, RULE_MODES, ruleModePatch } from "./notificationsModel.ts";

/** Issue #72: Settings → Notifications. */

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("notificationsModel", () => {
  it("builds the fixed privacy line from the brand's display name", () => {
    assert.equal(
      privacyPreview("Acme"),
      "Notifications only say 'Acme - 1 item in Pulse needs your attention.' Never what it's about.",
    );
    assert.match(privacyPreview("Other Name"), /^Notifications only say 'Other Name - /u);
  });

  it("accepts exactly the HH:MM times the daemon accepts", () => {
    for (const good of ["00:00", "07:00", "22:00", "23:59"]) assert.equal(isClockTime(good), true, good);
    for (const bad of ["24:00", "7:00", "07:60", "07:00:00", "", " 07:00", "ab:cd"]) {
      assert.equal(isClockTime(bad), false, bad);
    }
  });

  it("bounds the daily cap to whole numbers within the daemon's range", () => {
    assert.equal(isValidCap(1, 1, 50), true);
    assert.equal(isValidCap(50, 1, 50), true);
    for (const bad of [0, 51, 2.5, Number.NaN, -1]) assert.equal(isValidCap(bad, 1, 50), false, String(bad));
  });

  it("sets or clears one rule's choice", () => {
    assert.deepEqual(ruleModePatch("builtin.overdue_tasks", "digest"), {
      rule_overrides: { "builtin.overdue_tasks": "digest" },
    });
    assert.deepEqual(ruleModePatch("builtin.overdue_tasks", "auto"), {
      rule_overrides: { "builtin.overdue_tasks": null },
    });
    assert.deepEqual(
      RULE_MODES.map((mode) => mode.value),
      ["auto", "now", "digest", "pulse_only", "off"],
    );
  });

  it("knows overnight quiet hours wrap past midnight", () => {
    assert.equal(quietWraps("22:00", "07:00"), true);
    assert.equal(quietWraps("13:00", "14:00"), false);
  });
});

describe("NotificationsPanel source invariants", () => {
  it("is lazy-loaded from Settings, never in the core bundle", () => {
    const settings = source("./Settings.tsx");
    assert.match(settings, /const NotificationsPanel = lazy\(\(\) => import\("\.\/NotificationsPanel"\)\)/u);
    assert.match(settings, /active === "notifications" && <NotificationsPanel \/>/u);
    for (const core of ["../App.tsx", "../main.tsx", "../settingsRoute.ts"]) {
      assert.doesNotMatch(source(core), /NotificationsPanel|notificationsModel/u, core);
    }
  });

  it("names the app only through useBrand and never offers content in notifications", () => {
    const panel = source("./NotificationsPanel.tsx");
    assert.match(panel, /privacyPreview\(brand\.display_name\)/u);
    assert.match(panel, /useBrand\(\)/u);
    assert.doesNotMatch(panel, /centerpiece/iu);
    assert.doesNotMatch(source("./notificationsModel.ts"), /centerpiece/iu);
    // No preference can put an insight's title, body or domain into a notification.
    assert.doesNotMatch(panel, /show_content|include_title|preview_text|insight\.title/u);
    assert.doesNotMatch(panel, /dangerouslySetInnerHTML/u);
  });

  it("offers Pulse's dismiss and the fatigue guard's undo", () => {
    const pulse = source("./Pulse.tsx");
    assert.match(pulse, /api\.dismissInsight\(id\)/u);
    assert.match(pulse, /api\.undoNotificationFatigue\(ruleId\)/u);
    assert.match(pulse, /demoted_rules/u);
  });
});
