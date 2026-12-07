/**
 * Issue #56 (`ADR-034`): the Quick Chat speech queue (strict order, one sentence fetched ahead,
 * every object URL revoked, cancel aborts everything) and its wiring in `QuickChat.tsx`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { AudioLike } from "../micRecorder.ts";
import { createSpeechQueue, MAX_QUEUED_SENTENCES } from "./speechQueue.ts";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

interface Pending {
  text: string;
  signal: AbortSignal;
  resolve: (blob: Blob) => void;
  reject: (error: unknown) => void;
}

interface FakeClip extends AudioLike {
  url: string;
  paused: boolean;
  src: boolean;
  end(): void;
  fail(): void;
}

/** A fake daemon and `<audio>`: synthesis resolves only when the test says so. */
function fakes(options: { playRejects?: boolean } = {}) {
  const requests: Pending[] = [];
  const clips: FakeClip[] = [];
  const created: string[] = [];
  const revoked: string[] = [];
  const errors: unknown[] = [];
  let next = 0;
  const queue = createSpeechQueue({
    speak: (text, signal) =>
      new Promise<Blob>((resolve, reject) => {
        requests.push({ text, signal, resolve, reject });
        signal.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      }),
    createUrl: (blob) => {
      const url = `blob:${next++}:${(blob as Blob & { text?: string }).size}`;
      created.push(url);
      return url;
    },
    revokeUrl: (url) => revoked.push(url),
    createAudio: (url) => {
      const clip: FakeClip = {
        url,
        paused: false,
        src: true,
        onended: null,
        onerror: null,
        play: () => (options.playRejects ? Promise.reject(new Error("NotAllowedError")) : Promise.resolve()),
        pause() {
          this.paused = true;
        },
        removeAttribute(name: string) {
          if (name === "src") this.src = false;
        },
        load() {},
        end() {
          this.onended?.(new Event("ended"));
        },
        fail() {
          this.onerror?.(new Event("error"));
        },
      };
      clips.push(clip);
      return clip;
    },
    onError: (error) => errors.push(error),
  });
  return { queue, requests, clips, created, revoked, errors };
}

const wav = () => new Blob([new Uint8Array(44)], { type: "audio/wav" });
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

describe("speech queue (Issue #56)", () => {
  it("plays sentences in strict order with one fetched ahead and one request in flight", async () => {
    const f = fakes();
    f.queue.push("First sentence here.");
    f.queue.push("Second sentence here.");
    f.queue.push("Third sentence here.");
    // Only the first is requested until something plays.
    assert.deepEqual(f.requests.map((r) => r.text), ["First sentence here."]);

    f.requests[0]!.resolve(wav());
    await settle();
    assert.equal(f.clips.length, 1);
    assert.equal(f.clips[0]!.url, f.created[0]);
    // While the first plays, exactly one more is fetched.
    assert.deepEqual(f.requests.map((r) => r.text), ["First sentence here.", "Second sentence here."]);

    f.requests[1]!.resolve(wav());
    await settle();
    // Buffered, not played over the first, and the third is not fetched yet.
    assert.equal(f.clips.length, 1);
    assert.equal(f.requests.length, 2);

    f.clips[0]!.end();
    await settle();
    assert.deepEqual(f.revoked, [f.created[0]]);
    assert.equal(f.clips.length, 2);
    assert.equal(f.clips[1]!.url, f.created[1]);
    assert.deepEqual(f.requests.map((r) => r.text).at(-1), "Third sentence here.");

    f.requests[2]!.resolve(wav());
    await settle();
    f.clips[1]!.end();
    await settle();
    f.clips[2]!.end();
    await settle();
    assert.deepEqual(f.clips.map((clip) => clip.url), f.created);
    assert.deepEqual(f.revoked, f.created, "every object URL is revoked once its clip ends");
    assert.ok(f.queue.isIdle());
    assert.deepEqual(f.errors, []);
  });

  it("keeps order when a later sentence would have synthesized faster", async () => {
    const f = fakes();
    for (const text of ["One is a long sentence.", "Two.", "Three."]) f.queue.push(text);
    f.requests[0]!.resolve(wav());
    await settle();
    f.requests[1]!.resolve(wav());
    await settle();
    f.clips[0]!.end();
    await settle();
    f.requests[2]!.resolve(wav());
    await settle();
    f.clips[1]!.end();
    await settle();
    assert.deepEqual(
      f.clips.map((clip) => f.created.indexOf(clip.url)),
      [0, 1, 2],
    );
  });

  it("cancel aborts the request in flight, stops the clip and revokes every URL", async () => {
    const f = fakes();
    f.queue.push("First sentence here.");
    f.queue.push("Second sentence here.");
    f.queue.push("Third sentence here.");
    f.requests[0]!.resolve(wav());
    await settle();
    f.requests[1]!.resolve(wav());
    await settle();
    // Playing: #1. Buffered: #2. Waiting: #3.
    f.queue.cancel();
    const clip = f.clips[0]!;
    assert.ok(clip.paused && !clip.src);
    assert.equal(clip.onended, null);
    assert.deepEqual([...f.revoked].sort(), [...f.created].sort());
    assert.ok(f.queue.isIdle());
    // Nothing more is requested, and a late `ended` does nothing.
    await settle();
    clip.end();
    assert.equal(f.requests.length, 2);
    assert.equal(f.clips.length, 1);

    // A request in flight at cancel is aborted, and its late answer creates no URL.
    f.queue.push("After cancel.");
    const inFlight = f.requests.at(-1)!;
    f.queue.cancel();
    assert.ok(inFlight.signal.aborted);
    inFlight.resolve(wav());
    await settle();
    assert.equal(f.created.length, 2);
    assert.deepEqual(f.errors, []);
  });

  it("a failed synthesis is reported once and drops the rest; cancel makes it usable again", async () => {
    const f = fakes();
    f.queue.push("First sentence here.");
    f.queue.push("Second sentence here.");
    f.requests[0]!.reject(new Error("tts_unavailable"));
    await settle();
    f.queue.push("Third sentence here.");
    assert.equal(f.requests.length, 1);
    assert.equal(f.errors.length, 1);
    assert.ok(f.queue.isIdle());
    f.queue.cancel();
    f.queue.push("Fresh turn.");
    assert.equal(f.requests.length, 2);
  });

  it("revokes the URL of a clip the browser refuses to play or cannot decode", async () => {
    const refused = fakes({ playRejects: true });
    refused.queue.push("First sentence here.");
    refused.requests[0]!.resolve(wav());
    await settle();
    await settle();
    assert.deepEqual(refused.revoked, refused.created);
    assert.equal(refused.errors.length, 1);

    const broken = fakes();
    broken.queue.push("First sentence here.");
    broken.queue.push("Second sentence here.");
    broken.requests[0]!.resolve(wav());
    await settle();
    assert.equal(broken.requests.length, 2);
    broken.clips[0]!.fail();
    await settle();
    assert.equal(broken.requests[1]!.signal.aborted, true);
    broken.requests[1]!.resolve(wav());
    await settle();
    assert.deepEqual(broken.revoked, broken.created);
    assert.equal(broken.clips.length, 1);
    assert.equal(broken.errors.length, 1);
    assert.ok(broken.queue.isIdle());

    // Buffered ready URL is also drained and revoked when the active clip fails.
    const buffered = fakes();
    buffered.queue.push("First sentence here.");
    buffered.queue.push("Second sentence here.");
    buffered.requests[0]!.resolve(wav());
    await settle();
    buffered.requests[1]!.resolve(wav());
    await settle();
    buffered.clips[0]!.fail();
    await settle();
    assert.deepEqual(buffered.revoked.slice().sort(), buffered.created.slice().sort());
    assert.equal(buffered.clips.length, 1);
    assert.equal(buffered.errors.length, 1);
    assert.ok(buffered.queue.isIdle());
  });

  it("bounds the queue", () => {
    const f = fakes();
    for (let n = 0; n < MAX_QUEUED_SENTENCES + 10; n += 1) f.queue.push(`Sentence ${n}.`);
    f.queue.push("   ");
    assert.equal(f.requests.length, 1);
  });
});

describe("sentence-pipelined speech wiring in QuickChat.tsx (Issue #56)", () => {
  const quick = source("../views/QuickChat.tsx");

  it("streams sentences from the deltas into the queue and flushes on done", () => {
    assert.match(quick, /import \{ SentenceStream \} from "\.\.\/lib\/sentenceStream";/u);
    assert.match(quick, /import \{ createSpeechQueue, type SpeechQueue \} from "\.\.\/lib\/speechQueue";/u);
    assert.match(quick, /case "delta":[\s\S]*?if \(sentences\) say\(sentences\.push\(event\.data\.text\)\);/u);
    assert.match(quick, /if \(sentences\) say\(sentences\.flush\(\)\);/u);
    // A reflex reply is one complete delta: spoken at once, not after the card refresh.
    assert.match(quick, /reflexReply = event\.data\.reflex === true;/u);
    assert.match(quick, /if \(sentences && reflexReply\) say\(sentences\.flush\(\)\);/u);
  });

  it("synthesizes through api.speakReply and plays object URLs that are revoked", () => {
    assert.match(quick, /speak: \(text, signal\) => api\.speakReply\(text, signal\)/u);
    assert.match(quick, /createUrl: \(blob\) => URL\.createObjectURL\(blob\)/u);
    assert.match(quick, /revokeUrl: \(url\) => URL\.revokeObjectURL\(url\)/u);
  });

  it("stops speech on a new turn, on leave, when spoken replies are turned off, and on unmount", () => {
    assert.match(quick, /function stopSpeech\(\) \{\s*void desktop\.stopSpeaking\(\);\s*speechQueue\.current\?\.cancel\(\);/u);
    assert.match(quick, /function leave\([^)]*\)[^{]*\{\s*stopSpeech\(\);/u);
    assert.match(quick, /async function run\([\s\S]*?stopSpeech\(\);[\s\S]*?for await/u);
    assert.match(quick, /if \(!next\) \{\s*speakTurn\.current = false;\s*stopSpeech\(\);\s*\}/u);
    assert.match(quick, /if \(!signal\.aborted && speakTurn\.current\) speakSentence\(sentence\);/u);
    assert.match(quick, /useEffect\(\(\) => \(\) => speechQueue\.current\?\.cancel\(\), \[\]\);/u);
  });

  it("keeps the sentence stream and queue out of the core entry chunk", () => {
    for (const core of ["../main.tsx", "../App.tsx", "../api.ts", "../boot.ts"]) {
      assert.doesNotMatch(source(core), /sentenceStream|speechQueue/u, core);
    }
    assert.match(source("../App.tsx"), /const QuickChat = lazy\(/u);
  });

  it("never renders raw HTML or a hardcoded product name", () => {
    for (const file of [quick, source("./sentenceStream.ts"), source("./speechQueue.ts")]) {
      assert.doesNotMatch(file, /dangerouslySetInnerHTML/u);
      assert.doesNotMatch(file, /Centerpiece/u);
    }
  });
});
