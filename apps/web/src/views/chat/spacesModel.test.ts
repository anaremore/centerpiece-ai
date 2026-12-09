import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { PrivacyPolicy } from "../../api.ts";
import {
  briefCounter,
  filterThreadsBySpace,
  isSpaceLocalOnly,
  MAX_SPACE_BRIEF_CHARS,
  MAX_SPACE_NAME_CHARS,
  MAX_SPACE_PINNED_SOURCES,
  selectableSources,
  sourceSlugLabel,
  SPACE_DELETE_COPY,
  togglePinnedSource,
  validateSpaceDraft,
} from "./spacesModel.ts";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("spacesModel (Issue #107, ADR-072)", () => {
  const openPolicy: PrivacyPolicy = {
    domain_policies: {
      audio: "local_only",
      health: "local_only",
      finance: "local_only",
      email: "cloud_allowed",
      calendar: "cloud_allowed",
      notes: "cloud_allowed",
      tasks: "cloud_allowed",
      smart_home: "cloud_allowed",
      activity: "cloud_allowed",
      public: "cloud_allowed",
      vision: "local_only",
      media: "cloud_allowed",
    },
    background_allow_cloud: false,
    monthly_cloud_budget_usd: 10,
  };

  it("enforces local_only_floor and LocalOnly policy domains", () => {
    assert.equal(isSpaceLocalOnly({ domain: "public", local_only_floor: true }, openPolicy), true);
    assert.equal(isSpaceLocalOnly({ domain: "public", local_only_floor: false }, openPolicy), false);
    assert.equal(isSpaceLocalOnly({ domain: "finance", local_only_floor: false }, openPolicy), true);
    assert.equal(isSpaceLocalOnly({ domain: "health", local_only_floor: false }, openPolicy), true);
    assert.equal(isSpaceLocalOnly({ domain: "notes", local_only_floor: false }, openPolicy), false);
    // Without loaded policy yet, fails closed on sensitive default-local domains.
    assert.equal(isSpaceLocalOnly({ domain: "finance", local_only_floor: false }, undefined), true);
    assert.equal(isSpaceLocalOnly({ domain: "notes", local_only_floor: false }, undefined), false);
  });

  it("filters threads by selected Space and shows all when unset", () => {
    const threads = [
      { id: "t1", space_id: "s1" },
      { id: "t2", space_id: "s2" },
      { id: "t3", space_id: null },
      { id: "t4" },
    ];
    assert.deepEqual(
      filterThreadsBySpace(threads, undefined).map((t) => t.id),
      ["t1", "t2", "t3", "t4"],
    );
    assert.deepEqual(
      filterThreadsBySpace(threads, "s1").map((t) => t.id),
      ["t1"],
    );
    assert.deepEqual(filterThreadsBySpace(threads, "missing"), []);
  });

  it("validates name, brief, and pinned source caps", () => {
    assert.ok(validateSpaceDraft({ name: "   ", brief: "", pinnedSources: [] }));
    assert.ok(
      validateSpaceDraft({
        name: "a".repeat(MAX_SPACE_NAME_CHARS + 1),
        brief: "",
        pinnedSources: [],
      }),
    );
    assert.ok(
      validateSpaceDraft({
        name: "Bad\u0007Name",
        brief: "",
        pinnedSources: [],
      }),
    );
    assert.ok(
      validateSpaceDraft({
        name: "Taxes",
        brief: "b".repeat(MAX_SPACE_BRIEF_CHARS + 1),
        pinnedSources: [],
      }),
    );
    assert.equal(
      validateSpaceDraft({
        name: "Taxes 2026",
        brief: "Keep everything local.",
        pinnedSources: ["drop_folder:taxes"],
      }),
      undefined,
    );
    assert.deepEqual(briefCounter("hello\r\nworld"), {
      count: 11,
      max: MAX_SPACE_BRIEF_CHARS,
      over: false,
    });
  });

  it("toggles pinned sources up to the cap and formats labels", () => {
    let list = togglePinnedSource([], "drop_folder:taxes");
    assert.deepEqual(list, ["drop_folder:taxes"]);
    list = togglePinnedSource(list, "local_repo:app");
    assert.deepEqual(list, ["drop_folder:taxes", "local_repo:app"]);
    list = togglePinnedSource(list, "drop_folder:taxes");
    assert.deepEqual(list, ["local_repo:app"]);

    const full = Array.from({ length: MAX_SPACE_PINNED_SOURCES }, (_, i) => `drop_folder:s${i}`);
    assert.equal(togglePinnedSource(full, "drop_folder:extra").length, MAX_SPACE_PINNED_SOURCES);

    assert.equal(sourceSlugLabel("drop_folder:taxes-2026"), "Folder: taxes-2026");
    assert.equal(sourceSlugLabel("local_repo:my-app"), "Repo: my-app");
    assert.equal(sourceSlugLabel("imap:work"), "imap:work");
    assert.deepEqual(
      selectableSources(["drop_folder:b", "drop_folder:a"], ["drop_folder:c", "drop_folder:a"]),
      ["drop_folder:a", "drop_folder:b", "drop_folder:c"],
    );
  });

  it("enforces lazy SpaceModal loading, non-destructive copy, zero brand hardcoding, and zero raw HTML injection", () => {
    const chatSrc = read(["..", "Chat.tsx"].join("/"));
    const modalSrc = read("./SpaceModal.tsx");
    const sidebarSrc = read("./ThreadSidebar.tsx");
    const headerSrc = read("./ChatHeader.tsx");
    const modelSrc = read("./spacesModel.ts");

    // SpaceModal MUST be lazy-loaded so core bundle stays lean.
    assert.match(chatSrc, /lazy\(\(\)\s*=>\s*import\(["']\.\/chat\/SpaceModal["']\)\)/u);
    assert.doesNotMatch(chatSrc, /import\s+.*SpaceModal\s+from\s+["']\.\/chat\/SpaceModal/u);

    // Explicit non-destructive deletion copy.
    assert.match(SPACE_DELETE_COPY, /Deleting this Space keeps all its chats intact/i);
    assert.match(modalSrc, /SPACE_DELETE_COPY/u);

    const forbiddenHtml = new RegExp(["dangerously", "SetInnerHTML"].join(""), "u");
    const forbiddenBrand = new RegExp(["center", "piece"].join(""), "iu");
    const targets: readonly (readonly [string, string])[] = [
      ["SpaceModal.tsx", modalSrc],
      ["spacesModel.ts", modelSrc],
      ["ThreadSidebar.tsx", sidebarSrc],
      ["ChatHeader.tsx", headerSrc],
    ];
    for (const [name, src] of targets) {
      assert.doesNotMatch(src, forbiddenHtml, `${name} must not inject raw HTML`);
      assert.doesNotMatch(src, forbiddenBrand, `${name} must not hardcode working brand title`);
    }
  });
});
