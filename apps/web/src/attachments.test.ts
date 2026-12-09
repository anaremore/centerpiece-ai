/**
 * Issue #45: drag-and-drop, paste and paperclip attachments — routing and validation, the chip
 * tray (object URLs revoked on remove, send and unmount), `.wav` memos routed to transcription,
 * the privacy preview that keeps a turn with files local, and the Chat wiring.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { MAX_VOICE_MEMO_BYTES } from "./apiCore.ts";
import {
  ATTACHMENT_ONLY_PROMPT,
  attachmentDomains,
  createAttachmentTray,
  createDragCounter,
  DROP_HINT,
  dragHasFiles,
  encodeAttachments,
  filesOf,
  formatSize,
  MAX_ATTACHMENTS,
  MAX_IMAGE_BYTES,
  MAX_PDF_BYTES,
  MAX_TABULAR_BYTES,
  MAX_TEXT_BYTES,
  MAX_TOTAL_BYTES,
  MAX_WAV_BYTES,
  pastedFiles,
  routeFile,
  sortFiles,
  splitAttachmentBadges,
  toBase64,
} from "./attachments.ts";
import { MAX_CHAT_REQUEST_BODY, MAX_REQUEST_BODY } from "./relay/wire.ts";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

/** A file of `size` bytes without allocating them (only `name`, `type` and `size` are read). */
const fake = (name: string, type: string, size: number) => ({ name, type, size }) as File;
const real = (name: string, type: string, bytes: number[] | string) =>
  new File([typeof bytes === "string" ? bytes : new Uint8Array(bytes)], name, { type });

function trayWithUrls() {
  const created: string[] = [];
  const revoked: string[] = [];
  let n = 0;
  const tray = createAttachmentTray({
    createUrl: () => {
      const url = `blob:test/${(n += 1)}`;
      created.push(url);
      return url;
    },
    revokeUrl: (url) => revoked.push(url),
  });
  return { tray, created, revoked };
}

describe("routeFile", () => {
  it("attaches PNG, JPEG and WebP images, by type or by extension", () => {
    assert.deepEqual(routeFile(fake("a.png", "image/png", 10)), {
      route: "attach",
      kind: "image",
      mime: "image/png",
    });
    assert.equal(routeFile(fake("a.jpg", "image/jpg", 10)).route, "attach");
    assert.deepEqual(routeFile(fake("shot.webp", "", 10)), {
      route: "attach",
      kind: "image",
      mime: "image/webp",
    });
  });

  it("does not trust an image name on a file that says it is something else", () => {
    // A `.png` the browser calls `application/x-msdownload` is not an image here (and the daemon
    // sniffs the bytes anyway).
    assert.equal(routeFile(fake("evil.png", "application/x-msdownload", 10)).route, "reject");
    assert.equal(routeFile(fake("a.gif", "image/gif", 10)).route, "reject");
    assert.equal(routeFile(fake("a.svg", "image/svg+xml", 10)).route, "reject");
  });

  it("attaches text, Markdown, CSV and JSON, also when the browser gives no type", () => {
    assert.deepEqual(routeFile(fake("notes.md", "", 10)), {
      route: "attach",
      kind: "text",
      mime: "text/markdown",
    });
    assert.equal((routeFile(fake("a.csv", "text/csv", 10)) as { mime: string }).mime, "text/csv");
    assert.equal(
      (routeFile(fake("a.json", "application/json", 10)) as { mime: string }).mime,
      "application/json",
    );
    assert.equal(
      (routeFile(fake("main.rs", "application/octet-stream", 10)) as { mime: string }).mime,
      "text/plain",
    );
    assert.equal((routeFile(fake("x", "text/x-weird", 10)) as { mime: string }).mime, "text/plain");
  });

  it("attaches PDFs for the daemon to read locally (Issue #77)", () => {
    const pdf = { route: "attach", kind: "pdf", mime: "application/pdf" };
    assert.deepEqual(routeFile(fake("report.pdf", "application/pdf", 10)), pdf);
    assert.deepEqual(routeFile(fake("report.PDF", "", 10)), pdf);
    assert.deepEqual(routeFile(fake("report.pdf", "application/octet-stream", 10)), pdf);
    // A type the browser gives wins over the extension.
    assert.equal((routeFile(fake("notes.pdf", "text/plain", 10)) as { kind: string }).kind, "text");
    assert.equal(routeFile(fake("a.pdf", "application/pdf", MAX_PDF_BYTES)).route, "attach");
    assert.match(
      (routeFile(fake("a.pdf", "application/pdf", MAX_PDF_BYTES + 1)) as { reason: string }).reason,
      /PDFs can be at most 8 MiB/,
    );
  });

  it("refuses archives and binaries in plain English", () => {
    const zip = routeFile(fake("a.zip", "application/zip", 10));
    assert.equal(zip.route, "reject");
    assert.match((zip as { reason: string }).reason, /images \(PNG, JPEG, WebP\), PDFs, text files/);
    assert.equal(routeFile(fake("a.exe", "", 10)).route, "reject");
  });

  it("refuses files over the daemon's caps before reading them", () => {
    assert.equal(routeFile(fake("a.png", "image/png", MAX_IMAGE_BYTES)).route, "attach");
    assert.match(
      (routeFile(fake("a.png", "image/png", MAX_IMAGE_BYTES + 1)) as { reason: string }).reason,
      /at most 4 MiB/,
    );
    assert.equal(routeFile(fake("a.txt", "text/plain", MAX_TEXT_BYTES)).route, "attach");
    assert.match(
      (routeFile(fake("a.txt", "text/plain", MAX_TEXT_BYTES + 1)) as { reason: string }).reason,
      /at most 256 KiB/,
    );
  });

  it("supports tabular CSV, TSV and JSONL/NDJSON up to 8 MiB while capping .txt at 256 KiB (Issue #105)", () => {
    const threeHundredKib = 300 * 1024;
    // 300 KiB CSV accepted (up to 8 MiB); > 8 MiB rejected.
    assert.deepEqual(routeFile(fake("expenses.csv", "text/csv", threeHundredKib)), {
      route: "attach",
      kind: "text",
      mime: "text/csv",
    });
    assert.equal(routeFile(fake("expenses.csv", "text/csv", MAX_TABULAR_BYTES)).route, "attach");
    assert.match(
      (routeFile(fake("expenses.csv", "text/csv", MAX_TABULAR_BYTES + 1)) as { reason: string })
        .reason,
      /at most 8 MiB/,
    );

    // 50 B JSONL & NDJSON accepted with empty type or standard NDJSON/JSONL MIME types.
    for (const [name, mime] of [
      ["events.jsonl", ""],
      ["events.ndjson", ""],
      ["events.jsonl", "application/x-ndjson"],
      ["events.jsonl", "application/jsonl"],
      ["events.jsonl", "application/jsonlines"],
      ["events.jsonl", "application/octet-stream"],
    ] as const) {
      assert.deepEqual(routeFile(fake(name, mime, 50)), {
        route: "attach",
        kind: "text",
        mime: "application/x-ndjson",
      });
    }

    // TSV preserves `text/tab-separated-values` (never rewritten to `text/csv`).
    assert.deepEqual(routeFile(fake("report.tsv", "text/tab-separated-values", threeHundredKib)), {
      route: "attach",
      kind: "text",
      mime: "text/tab-separated-values",
    });
    assert.deepEqual(routeFile(fake("report.tsv", "", threeHundredKib)), {
      route: "attach",
      kind: "text",
      mime: "text/tab-separated-values",
    });

    // 300 KiB plain text is still rejected at 256 KiB.
    const bigTxt = routeFile(fake("notes.txt", "text/plain", threeHundredKib));
    assert.equal(bigTxt.route, "reject");
    assert.match((bigTxt as { reason: string }).reason, /at most 256 KiB/);

    // File picker `accept` includes .jsonl and .ndjson.
    const attachmentsSource = source("./views/chat/Attachments.tsx");
    assert.match(attachmentsSource, /\.jsonl,\.ndjson/);
    assert.match(attachmentsSource, /application\/x-ndjson/);
  });

  it("sends .wav memos to transcription, not into the chat request", () => {
    assert.deepEqual(routeFile(fake("memo.wav", "audio/wav", 10)), { route: "wav" });
    assert.deepEqual(routeFile(fake("memo.WAV", "", 10)), { route: "wav" });
    assert.deepEqual(routeFile(fake("memo", "audio/x-wav", 10)), { route: "wav" });
    assert.equal(routeFile(fake("memo.wav", "audio/wav", MAX_WAV_BYTES + 1)).route, "reject");
    assert.equal(MAX_WAV_BYTES, MAX_VOICE_MEMO_BYTES);
  });

  it("sorts a drop into attachments, memos and refusals", () => {
    const sorted = sortFiles([
      fake("a.png", "image/png", 1),
      fake("m.wav", "audio/wav", 1),
      fake("b.pdf", "application/pdf", 1),
      fake("c.md", "", 1),
      fake("d.zip", "application/zip", 1),
    ]);
    assert.deepEqual(
      sorted.attach.map((a) => [a.file.name, a.kind]),
      [
        ["a.png", "image"],
        ["b.pdf", "pdf"],
        ["c.md", "text"],
      ],
    );
    assert.deepEqual(
      sorted.wav.map((f) => f.name),
      ["m.wav"],
    );
    assert.equal(sorted.rejected.length, 1);
  });
});

describe("clipboard and drag", () => {
  const png = fake("image.png", "image/png", 5);
  const item = (file: File | null, kind = "file") => ({ kind, getAsFile: () => file });

  it("reads files from `files`, else from file items", () => {
    assert.deepEqual(filesOf({ files: [png] }), [png]);
    assert.deepEqual(filesOf({ files: [], items: [item(null, "string"), item(png)] }), [png]);
    assert.deepEqual(filesOf(null), []);
  });

  it("attaches a pasted screenshot but never swallows a text paste", () => {
    assert.deepEqual(pastedFiles({ files: [png], getData: () => "" }), [png]);
    // An office app copies the text and a picture of it: the text wins.
    assert.deepEqual(pastedFiles({ files: [png], getData: () => "Q3 total 42" }), []);
    assert.deepEqual(pastedFiles({ files: [], items: [], getData: () => "hello" }), []);
  });

  it("only reacts to drags that carry files", () => {
    assert.equal(dragHasFiles(["Files"]), true);
    assert.equal(dragHasFiles(["text/plain", "text/uri-list"]), false);
    assert.equal(dragHasFiles(undefined), false);
  });

  it("keeps the overlay up while moving over children of the drop zone", () => {
    const counter = createDragCounter();
    assert.equal(counter.enter(), true); // the section
    assert.equal(counter.enter(), true); // a child
    assert.equal(counter.leave(), true); // left the child, still inside
    assert.equal(counter.leave(), false); // left the section
    assert.equal(counter.leave(), false); // never below zero
    counter.enter();
    counter.enter();
    assert.equal(counter.reset(), false); // a drop hides it at once
    assert.equal(counter.depth, 0);
  });

  it("says the files stay local", () => {
    assert.equal(DROP_HINT, "Drop images, PDFs, text files, or .wav memos — stays local");
  });
});

describe("attachment tray", () => {
  const pick = (name: string, kind: "image" | "text", size: number) => ({
    file: fake(name, kind === "image" ? "image/png" : "text/plain", size),
    kind,
    mime: kind === "image" ? "image/png" : "text/plain",
  });

  it("makes a thumbnail URL for images only, and revokes it when the chip is removed", () => {
    const { tray, created, revoked } = trayWithUrls();
    const { added } = tray.add([pick("a.png", "image", 3), pick("b.txt", "text", 3)]);
    assert.equal(created.length, 1);
    assert.equal(added[0]?.previewUrl, "blob:test/1");
    assert.equal(added[1]?.previewUrl, undefined);
    tray.remove(added[0]!.id);
    assert.deepEqual(revoked, ["blob:test/1"]);
    assert.deepEqual(
      tray.getSnapshot().map((a) => a.name),
      ["b.txt"],
    );
  });

  it("revokes every URL when cleared for sending and when disposed on unmount", () => {
    const { tray, revoked } = trayWithUrls();
    tray.add([pick("a.png", "image", 1), pick("b.png", "image", 1)]);
    const held = tray.clear();
    assert.equal(held.length, 2);
    assert.deepEqual(revoked, ["blob:test/1", "blob:test/2"]);
    assert.equal(tray.getSnapshot().length, 0);
    tray.add([pick("c.png", "image", 1)]);
    tray.dispose();
    assert.deepEqual(revoked, ["blob:test/1", "blob:test/2", "blob:test/3"]);
  });

  it("notifies subscribers and gives a new snapshot on every change", () => {
    const { tray } = trayWithUrls();
    let calls = 0;
    const unsubscribe = tray.subscribe(() => (calls += 1));
    const before = tray.getSnapshot();
    tray.add([pick("a.txt", "text", 1)]);
    assert.notEqual(tray.getSnapshot(), before);
    tray.remove("nope");
    tray.clear();
    assert.equal(calls, 2);
    unsubscribe();
    tray.add([pick("b.txt", "text", 1)]);
    assert.equal(calls, 2);
  });

  it("holds at most four files and 8 MiB per message", () => {
    const { tray } = trayWithUrls();
    const five = ["1", "2", "3", "4", "5"].map((n) => pick(`${n}.txt`, "text", 1));
    const result = tray.add(five);
    assert.equal(result.added.length, MAX_ATTACHMENTS);
    assert.match(result.rejected[0] ?? "", /at most 4 files/);

    const big = trayWithUrls().tray;
    const nearlyFull = big.add([
      pick("a.png", "image", MAX_IMAGE_BYTES),
      pick("b.png", "image", MAX_IMAGE_BYTES),
    ]);
    assert.equal(nearlyFull.added.length, 2);
    assert.equal(MAX_IMAGE_BYTES * 2, MAX_TOTAL_BYTES);
    assert.match(big.add([pick("c.txt", "text", 1)]).rejected[0] ?? "", /8 MiB together/);
  });

  it("names pasted files that come without a name", () => {
    const { tray } = trayWithUrls();
    const { added } = tray.add([{ file: fake("", "image/png", 1), kind: "image", mime: "image/png" }]);
    assert.equal(added[0]?.name, "pasted-image.png");
  });
});

describe("privacy preview", () => {
  it("adds Vision for images and Notes for text files, both local only in every preset", () => {
    assert.deepEqual(attachmentDomains([]), []);
    assert.deepEqual(attachmentDomains([{ kind: "image" }]), ["vision"]);
    assert.deepEqual(attachmentDomains([{ kind: "text" }, { kind: "image" }]), ["vision", "notes"]);
    // Issue #77: a PDF is the user's own document, like a text file.
    assert.deepEqual(attachmentDomains([{ kind: "pdf" }]), ["notes"]);
    assert.deepEqual(attachmentDomains([{ kind: "pdf" }, { kind: "text" }]), ["notes"]);
  });

  it("locks the pill and the topic chip to Local while files are attached or in a LocalOnly Space", () => {
    const chat = source("./views/Chat.tsx");
    const composer = source("./views/chat/ComposerBar.tsx");
    assert.match(
      chat,
      /locked=\{composer\.pillLocked \|\| headerSpaceLocalOnly \|\| \(!turn && files\.length > 0\)\}/,
    );
    assert.match(
      composer,
      /local=\{\s*target === "force_local" \|\|\s*!cloudModel \|\|\s*attachedDomains\.length > 0 \|\|\s*spaceLocalOnly\s*\}/,
    );
    // A forced-cloud message with files or in a LocalOnly Space is not sent at all (the daemon refuses it anyway).
    assert.match(chat, /const filesBlocked = files\.length > 0 && target === "force_cloud"/);
    assert.match(chat, /const spaceBlocksCloud = headerSpaceLocalOnly && target === "force_cloud"/);
    assert.match(chat, /const cloudBlocked = filesBlocked \|\| spaceBlocksCloud/);
    assert.match(chat, /canSend=\{\(Boolean\(draft\.trim\(\)\) \|\| files\.length > 0\) && !cloudBlocked\}/);
  });
});

describe("encoding and history", () => {
  it("base64-encodes the exact bytes, also past one chunk", async () => {
    assert.equal(toBase64(new Uint8Array([0, 1, 2, 250, 255])), "AAEC+v8=");
    const big = new Uint8Array(0x8000 * 2 + 7).map((_, i) => i % 251);
    assert.deepEqual(new Uint8Array(Buffer.from(toBase64(big), "base64")), big);

    const [encoded] = await encodeAttachments([
      {
        id: "1",
        file: real("n.md", "text/markdown", "# hi"),
        name: "n.md",
        kind: "text",
        mime: "text/markdown",
        size: 4,
      },
    ]);
    assert.deepEqual(encoded, { name: "n.md", mime_type: "text/markdown", data_base64: "IyBoaQ==" });
  });

  it("shows stored badges as chips and keeps what was typed", () => {
    assert.deepEqual(
      splitAttachmentBadges(
        "What is this?\n[Attached: photo.png (image/png, 42 KiB)]\n[Attached: a b.csv (text/csv, 30 B)]",
      ),
      {
        text: "What is this?",
        badges: [
          { name: "photo.png", mime: "image/png", size: "42 KiB" },
          { name: "a b.csv", mime: "text/csv", size: "30 B" },
        ],
      },
    );
    // Only trailing lines are badges; a typed lookalike in the middle stays text.
    const typed = "[Attached: x.png (image/png, 1 B)]\nreally";
    assert.deepEqual(splitAttachmentBadges(typed), { text: typed, badges: [] });
    assert.deepEqual(splitAttachmentBadges(`${ATTACHMENT_ONLY_PROMPT}\n[Attached: a.txt (text/plain, 2.0 MiB)]`).text, ATTACHMENT_ONLY_PROMPT);
  });

  it("formats sizes like the daemon's badge", () => {
    assert.equal(formatSize(63), "63 B");
    assert.equal(formatSize(42 * 1024), "42 KiB");
    assert.equal(formatSize(3.4 * 1024 * 1024), "3.4 MiB");
  });

  it("lets the relay carry a chat with the largest allowed files", () => {
    // Daemon: base64_len(8 MiB) + 256 KiB.
    assert.equal(MAX_CHAT_REQUEST_BODY, Math.ceil(MAX_TOTAL_BYTES / 3) * 4 + 256 * 1024);
    assert.equal(MAX_CHAT_REQUEST_BODY, 11_446_956);
    assert.ok(MAX_REQUEST_BODY >= MAX_CHAT_REQUEST_BODY);
  });
});

describe("Chat wiring", () => {
  const chat = source("./views/Chat.tsx");
  const attachments = source("./views/chat/Attachments.tsx");
  const composer = source("./views/chat/ComposerBar.tsx");
  const voiceMemo = source("./views/chat/useVoiceMemo.ts");
  const messageList = source("./views/chat/MessageList.tsx");

  it("routes dropped, pasted and picked .wav memos to RAM-only transcription", () => {
    assert.match(chat, /for \(const file of wav\) void transcribeWav\(file\)/);
    assert.match(voiceMemo, /api\.transcribeEphemeral\(new Blob\(\[file\], \{ type: "audio\/wav" \}\)\)/);
  });

  it("handles drops with a nested-drag counter and pastes without breaking text paste", () => {
    // The drop zone is the shared `useFileDrop` hook (Chat and, since Issue #51, Quick Chat).
    assert.match(attachments, /onDragEnter\(event: DragEvent\) \{\s+if \(!dragHasFiles\(event\.dataTransfer\?\.types\)\) return;\s+event\.preventDefault\(\);/);
    assert.match(attachments, /onDragOver\(event: DragEvent\) \{\s+if \(!dragHasFiles\(event\.dataTransfer\?\.types\)\) return;\s+event\.preventDefault\(\);/);
    assert.match(attachments, /setDropping\(dragDepth\.current\.leave\(\)\)/);
    assert.match(attachments, /latest\.current\(filesOf\(event\.dataTransfer\)\)/);
    assert.match(chat, /const drop = useFileDrop\(addFiles\);/);
    assert.match(chat, /\{\.\.\.drop\.handlers\}\s+>\s+\{drop\.dropping && <DropOverlay \/>\}/);
    assert.match(attachments, /\{DROP_HINT\}/);
    assert.match(composer, /const pasted = pastedFiles\(event\.clipboardData\);\s+if \(pasted\.length === 0\) return;\s+event\.preventDefault\(\);/);
  });

  it("revokes thumbnails on remove, send, chat switch and unmount", () => {
    assert.match(attachments, /revokeUrl: \(url\) => URL\.revokeObjectURL\(url\)/);
    // `clear`, not `dispose`: `useSyncExternalStore` owns the listeners (StrictMode remounts).
    assert.match(attachments, /useEffect\(\(\) => \(\) => void tray\.clear\(\), \[tray\]\)/);
    assert.doesNotMatch(attachments, /tray\.dispose\(\)/);
    assert.doesNotMatch(chat, /tray\.dispose\(\)/);
    assert.match(chat, /for \(const file of sent\) tray\.remove\(file\.id\)/);
    assert.match(chat, /onRemoveFile=\{\(id\) => tray\.remove\(id\)\}/);
    // Leaving a chat (another chat, "Open in Chat", a new chat) drops its pending files; Stop keeps them.
    // Checkouts with autocrlf have CRLF line endings.
    const lf = chat.replace(/\r\n/g, "\n");
    const at = lf.indexOf("function leave(");
    const end = lf.indexOf("\n  }\n", at);
    assert.ok(at >= 0 && end > at, "leave() exists");
    const leave = lf.slice(at, end);
    assert.match(leave, /if \(!keepFiles\) \{\s+tray\.clear\(\);\s+setFileNote\(undefined\);/);
    // Issue #67: Stop asks the hub to stop first, as hanging up no longer does.
    assert.match(chat, /async function stop\(id: string\) \{\s+(?:\/\/[^\n]*\n\s+)*const cancelled = api\.cancelThread\(id\)\.catch\(\(\) => undefined\);\s+const signal = leave\(\{ keepFiles: true \}\);/);
    assert.equal((chat.match(/= leave\(\);|\bleave\(\);/g) ?? []).length, 3);
  });

  it("takes the drop overlay down when a drag ends anywhere", () => {
    assert.match(attachments, /const events = \["blur", "dragend", "drop"\] as const;/);
    assert.match(attachments, /window\.addEventListener\(name, reset\)/);
    assert.match(attachments, /window\.removeEventListener\(name, reset\)/);
    assert.match(attachments, /const reset = \(\) => setDropping\(dragDepth\.current\.reset\(\)\);/);
  });

  it("sends the files with the message and never renders stored content as HTML", () => {
    assert.match(chat, /attachments = await encodeAttachments\(sent\)/);
    assert.match(messageList, /<UserText content=\{message\.content\} \/>/);
    for (const file of [chat, attachments, composer, voiceMemo, messageList]) {
      assert.doesNotMatch(file, /dangerouslySetInnerHTML/);
    }
  });
});

describe("Quick Chat wiring (Issue #51)", () => {
  // Checkouts with autocrlf have CRLF line endings.
  const quick = source("./views/QuickChat.tsx").replace(/\r\n/g, "\n");
  const attachments = source("./views/chat/Attachments.tsx").replace(/\r\n/g, "\n");
  const messageList = source("./views/chat/MessageList.tsx").replace(/\r\n/g, "\n");
  /** The body of `function name(` up to its closing brace at two-space indent. */
  const body = (name: string) => {
    const at = quick.indexOf(`function ${name}(`);
    const end = quick.indexOf("\n  }\n", at);
    assert.ok(at >= 0 && end > at, `${name}() exists`);
    return quick.slice(at, end);
  };

  it("makes the whole window a drop zone with the shared overlay", () => {
    assert.match(quick, /const drop = useFileDrop\(addFiles\);/);
    assert.match(
      quick,
      /<div\s+className="@container relative flex h-dvh[^"]*"\s+\{\.\.\.drop\.handlers\}\s+>\s+\{drop\.dropping && <DropOverlay \/>\}/,
    );
    // The overlay (`DROP_HINT`) and its blur / dragend / drop reset live in the shared hook.
    assert.match(attachments, /export function DropOverlay\(\)[\s\S]*?\{DROP_HINT\}/);
    assert.match(attachments, /export function useFileDrop\([\s\S]*?const events = \["blur", "dragend", "drop"\] as const;/);
    assert.equal(DROP_HINT, "Drop images, PDFs, text files, or .wav memos — stays local");
  });

  it("attaches pasted files without breaking a text paste", () => {
    const paste = body("onComposerPaste");
    assert.match(paste, /const pasted = pastedFiles\(event\.clipboardData\);\s+if \(pasted\.length === 0\) return;\s+event\.preventDefault\(\);\s+addFiles\(pasted\);/);
    assert.match(quick, /aria-label="Quick message"[\s\S]*?onPaste=\{onComposerPaste\}/);
  });

  it("has a paperclip and removable chips with thumbnails", () => {
    assert.match(quick, /<AttachButton onFiles=\{addFiles\} \/>/);
    assert.match(quick, /<AttachmentChips files=\{files\} onRemove=\{\(id\) => tray\.remove\(id\)\}/);
    assert.match(attachments, /export function AttachButton\([\s\S]*?type="file"/);
    assert.match(attachments, /export function AttachmentChips\([\s\S]*?<img src=\{file\.previewUrl\} alt=""/);
  });

  it("revokes thumbnails on remove, send, + New, idle rotation and unmount", () => {
    // The tray (and its unmount `clear`) is the shared hook.
    assert.match(quick, /const \{ tray, files \} = useAttachmentTray\(\);/);
    assert.match(attachments, /export function useAttachmentTray\(\)[\s\S]*?useEffect\(\(\) => \(\) => void tray\.clear\(\), \[tray\]\);/);
    assert.match(body("leave"), /if \(!keepFiles\) \{\s+tray\.clear\(\);\s+setFileNote\(undefined\);/);
    assert.match(body("startClean"), /leave\(\{ keepFiles \}\);/);
    // + New and the idle rotation on focus or show drop the files; a rotating send and Stop keep them.
    assert.match(quick, /aria-label="New quick chat"[\s\S]*?onClick=\{\(\) => startClean\(\)\}/);
    assert.match(body("rotateIfIdle"), /startClean\(\{ keepFiles \}\);/);
    assert.match(quick, /const onFocus = \(\) => \{\s+rotateIfIdle\(\);/);
    assert.match(quick, /async function stop\(id: string\) \{\s+(?:\/\/[^\n]*\n\s+)*const cancelled = api\.cancelThread\(id\)\.catch\(\(\) => undefined\);\s+const signal = leave\(\{ keepFiles: true \}\);/);
    assert.match(body("submit"), /for \(const file of sent\) tray\.remove\(file\.id\);/);
  });

  it("transcribes .wav memos into the draft and wipes their bytes", () => {
    assert.match(body("addFiles"), /for \(const file of wav\) void transcribeWav\(file\);/);
    const wav = body("transcribeWav");
    assert.match(wav, /wav = new Uint8Array\(await file\.arrayBuffer\(\)\);\s+const result = await api\.transcribeEphemeral\(wav\);/);
    assert.match(wav, /setDraft\(\(current\) => appendTranscript\(current, result\.text\)\)/);
    assert.match(wav, /\} finally \{\s+wav\?\.fill\(0\);\s+\}/);
  });

  it("sends files, even without text, and only to this machine", () => {
    const submit = body("submit");
    assert.match(submit, /if \(\(!text && sent\.length === 0\) \|\| turn \|\| filesBlocked \|\| encoding\.current\) return;/);
    assert.match(submit, /attachments = await encodeAttachments\(sent\);/);
    assert.match(submit, /surface: "quick",\s+attachments,/);
    assert.match(body("run"), /\} finally \{\s+\/\/[^\n]*\n\s+request\.attachments = undefined;/);
    assert.match(quick, /const filesBlocked = files\.length > 0 && target === "force_cloud";/);
    assert.match(quick, /const notice = filesBlocked \? FILES_STAY_LOCAL : \(fileNote \?\? memoNote\);/);
    assert.match(quick, /FILES_STAY_LOCAL =\s+"Attached files stay on this machine, so this message can't go to the cloud model\./);
    assert.match(quick, /disabled=\{Boolean\(turn\) \|\| \(!draft\.trim\(\) && files\.length === 0\) \|\| filesBlocked\}/);
    // The header's privacy pill says Local while files wait in the composer.
    assert.match(quick, /const filesLocal = files\.length > 0 && !turn;/);
    assert.match(quick, /target=\{filesLocal \? "force_local" : target\}/);
  });

  it("shows stored badges as chips and puts an unstored message back with its files", () => {
    // History bubbles: the shared HistoryMessage renders `[Attached: …]` lines as chips.
    assert.match(quick, /<HistoryMessage\s/);
    assert.match(messageList, /<UserText content=\{message\.content\} \/>/);
    assert.match(quick, /<Bubble mine>\s+\{turn\.request\.message\}\s+\{turn\.files && \(\s+<SentFiles/);
    // Issue #67: only once the stored history confirms the message was not kept.
    assert.match(body("run"), /if \(reconcile\(stored, sentText, lost, true\) === "take_back"\) takeBack\(request, files\);/);
    assert.match(body("takeBack"), /if \(sent\?\.length\) tray\.add\(sent\);/);
    assert.doesNotMatch(quick, /dangerouslySetInnerHTML/);
    assert.doesNotMatch(quick, /Centerpiece/);
  });
});
