import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { searxngUrlProblem, webSearchStatusLine } from "./webSearchModel.ts";

describe("webSearchStatusLine (Issue #97b)", () => {
  it("names the one provider local and API models use, or how to add one", () => {
    assert.equal(webSearchStatusLine("searxng"), "Local & API models search via SearXNG.");
    assert.equal(webSearchStatusLine("brave"), "Local & API models search via Brave Search.");
    assert.equal(
      webSearchStatusLine(null),
      "Active for Cloud CLIs. For local & API models, add Brave Search or SearXNG in Connections.",
    );
    assert.equal(webSearchStatusLine(undefined), "", "nothing while the status loads");
    assert.equal(webSearchStatusLine("wikipedia" as never), "", "an unknown provider is never named");
  });
});

describe("searxngUrlProblem (Issue #97b)", () => {
  it("accepts loopback over http and private LAN IP literals with an explicit port", () => {
    for (const good of [
      "http://127.0.0.1:8888",
      " http://localhost:8888/ ",
      "http://[::1]:8888",
      "http://192.168.1.20:8080/searx",
      "https://10.0.0.5:8443",
      "https://[fd00::2]:8443",
    ]) {
      assert.equal(searxngUrlProblem(good), null, good);
    }
  });

  it("refuses public hosts, metadata, low or default ports, credentials, queries and fragments", () => {
    for (const bad of [
      "",
      "127.0.0.1:9999",
      "ftp://127.0.0.1:8888",
      "https://127.0.0.1:8888",
      "https://localhost:8888",
      "http://searx.example.org:8888",
      "http://searx.lan:8888",
      "http://8.8.8.8:8888",
      "http://169.254.169.254:8888",
      "http://100.64.0.1:8888",
      "http://0.0.0.0:8888",
      "http://127.0.0.2:8888",
      "http://[::ffff:192.168.1.20]:8888",
      "http://127.0.0.1",
      "http://127.0.0.1:80",
      "https://192.168.1.20:443",
      "http://192.168.1.20:1023",
      "http://user:pass@127.0.0.1:8888",
      "http://127.0.0.1:8888/?q=x",
      "http://127.0.0.1:8888/?",
      "http://127.0.0.1:8888/#x",
    ]) {
      const problem = searxngUrlProblem(bad);
      assert.ok(problem, bad);
      assert.ok(!bad.trim() || !problem.includes(bad.trim()), `never echoes the address: ${bad}`);
    }
  });
});

describe("the web search card and settings (Issue #97b)", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

  it("names only Brave Search and SearXNG as sources", () => {
    const card = read("../components/WebSearch.tsx");
    assert.match(card, /new Set\(\["Brave Search", "SearXNG"\]\)/u);
    assert.doesNotMatch(card, /Wikipedia|Hacker News/u);
  });

  it("keeps the SearXNG settings on this machine and renders no raw HTML", () => {
    const setup = read("./setup/WebSearchCard.tsx");
    assert.match(setup, /Web &amp; image search \(optional\)|Web & image search \(optional\)/u);
    assert.doesNotMatch(setup, /Web image search \(optional\)/u);
    assert.match(setup, /api\.saveSearxngUrl/u);
    const privacy = read("./Privacy.tsx");
    assert.match(privacy, /webSearchStatusLine/u);
    const setupFiles = readdirSync(new URL("./setup/", import.meta.url))
      .filter((name) => name.endsWith(".ts") || name.endsWith(".tsx"))
      .map((name) => read(`./setup/${name}`));
    for (const source of [read("./Setup.tsx"), ...setupFiles, privacy, read("../components/WebSearch.tsx")]) {
      assert.doesNotMatch(source, /dangerouslySetInnerHTML/u);
    }
  });
});
