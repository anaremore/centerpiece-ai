import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type PageLocation, scrubPairFragment } from "./fragment.ts";

const SECRET = "relay=wss://relay.example&room=R&daemon_pk=D&psk=SECRETPSK&exp=1";

/** A page whose history records every replacement. */
function page(path: string, hash: string, search = "") {
  const entries: string[] = [];
  const location = { pathname: path, search, hash, href: `https://app.example${path}${search}${hash}` };
  const fake: PageLocation = {
    location,
    history: {
      replaceState(_data, _unused, url) {
        entries.push(String(url));
        // What a browser does: the address bar now shows the new URL.
        location.hash = "";
        location.search = "";
        location.href = `https://app.example${url}`;
      },
    },
  };
  return { fake, entries, location };
}

describe("pairing fragment", () => {
  it("is taken out of the address bar and history at once", () => {
    const { fake, entries, location } = page("/pair", `#${SECRET}`);
    const url = scrubPairFragment(fake);
    assert.equal(url, `https://app.example/pair#${SECRET}`);
    assert.deepEqual(entries, ["/pair"]);
    assert.equal(location.hash, "");
    assert.ok(!location.href.includes("SECRETPSK"));
  });

  it("drops a query that someone added to the pairing link", () => {
    const { fake, entries } = page("/pair", `#${SECRET}`, "?utm=x");
    assert.ok(scrubPairFragment(fake));
    assert.deepEqual(entries, ["/pair"]);
  });

  it("leaves other pages and an empty fragment alone", () => {
    for (const [path, hash] of [
      ["/", `#${SECRET}`],
      ["/chat", "#launch=abc"],
      ["/pair", ""],
      ["/pair", "#"],
    ] as const) {
      const { fake, entries } = page(path, hash);
      assert.equal(scrubPairFragment(fake), null, `${path}${hash}`);
      assert.deepEqual(entries, []);
    }
  });
});
