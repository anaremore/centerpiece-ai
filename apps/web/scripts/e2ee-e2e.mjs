// Live end-to-end check of the remote web client (Issue #14a): the real `core-e2ee-wasm` module, the
// app's `RelayRpcTransport`, connector and WebCrypto key store, over Node's built-in WebSocket, through
// a real `relayd` to a real daemon (`serve`) running on a temporary data directory.
//
//   npm run test:e2e
//
// Needs, built beforehand (nothing is built or downloaded here):
//   - the daemon and relayd binaries: `cargo build -p daemon -p relayd` (debug profile), found in
//     `$CARGO_TARGET_DIR` (else `<repo>/target`), or `E2E_DAEMON_BIN` / `E2E_RELAYD_BIN`;
//   - the WASM module in `apps/web/public/e2ee` (`npm run build:wasm`).
//
// Everything listens on 127.0.0.1. The daemon gets its own config file, data directory, key file and
// access token, and no variable of the user's with the brand's prefix, so it never touches the
// user's configuration, data or OS credential store. A stand-in speech-to-text server on loopback
// answers the memo's transcription. Both processes and the temporary directory are removed at the end.
// Not part of `npm test`.

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parse as parseToml } from "smol-toml";

import { uploadVoiceMemoOver } from "../src/apiCore.ts";
import { relayApiTransport } from "../src/relay/apiAdapter.ts";
import { browserSocketFactory, pairWithQr, reconnector } from "../src/relay/connector.ts";
import { release } from "../src/relay/e2ee.ts";
import { WebCryptoIndexedDbKeyStore } from "../src/relay/keyStore.ts";
import { RelayRpcTransport } from "../src/relay/transport.ts";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const brand = parseToml(readFileSync(join(root, "brand.toml"), "utf8")).brand;
const exe = process.platform === "win32" ? ".exe" : "";
const targetDir = process.env.CARGO_TARGET_DIR ?? join(root, "target");
const profile = process.env.E2E_PROFILE ?? "debug";
const daemonBin = process.env.E2E_DAEMON_BIN ?? join(targetDir, profile, `${brand.daemon_name}${exe}`);
const relaydBin = process.env.E2E_RELAYD_BIN ?? join(targetDir, profile, `relayd${exe}`);
const wasmDir = join(root, "apps", "web", "public", "e2ee");

const STEP_TIMEOUT_MS = 20_000;
const TRANSCRIPT = "live relay memo";

function log(message) {
  process.stdout.write(`[e2e] ${message}\n`);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** Polls `check` until it returns a value other than `undefined`. */
async function waitFor(what, check, timeoutMs = STEP_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  let last;
  for (;;) {
    try {
      const value = await check();
      if (value !== undefined) return value;
    } catch (error) {
      last = error;
    }
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}${last ? `: ${last}` : ""}`);
    await sleep(100);
  }
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createNetServer();
    server.unref();
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

/** A 16-bit mono 16 kHz WAV: a tone the energy VAD counts as speech, then silence. */
function toneWav() {
  const rate = 16_000;
  const samples = rate * 2;
  const data = Buffer.alloc(samples * 2);
  for (let i = 0; i < samples; i++) {
    const voiced = i < rate * 1.5;
    const value = voiced ? Math.round(Math.sin((2 * Math.PI * 220 * i) / rate) * 0.5 * 32767) : 0;
    data.writeInt16LE(value, i * 2);
  }
  const header = Buffer.alloc(44);
  header.write("RIFF", 0);
  header.writeUInt32LE(36 + data.length, 4);
  header.write("WAVE", 8);
  header.write("fmt ", 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20); // PCM
  header.writeUInt16LE(1, 22); // mono
  header.writeUInt32LE(rate, 24);
  header.writeUInt32LE(rate * 2, 28);
  header.writeUInt16LE(2, 32);
  header.writeUInt16LE(16, 34);
  header.write("data", 36);
  header.writeUInt32LE(data.length, 40);
  return new Uint8Array(Buffer.concat([header, data]));
}

/** Loads the `wasm-bindgen --target web` output the way `e2ee.ts` does, from disk. */
async function loadWasm() {
  const glue = await import(pathToFileURL(join(wasmDir, "core_e2ee_wasm.js")).href);
  glue.initSync({ module: readFileSync(join(wasmDir, "core_e2ee_wasm_bg.wasm")) });
  return {
    parseQr: (url, now) => glue.QrPairing.parse(url, now),
    parsePin: (code) => glue.PinPairing.parse(code),
    importDevice: (record) => glue.PairedDevice.importRecord(record),
  };
}

/** The key store's `KeyValueBackend` in memory, as Node has no IndexedDB. WebCrypto is real. */
class MapBackend {
  map = new Map();
  async get(key) {
    return this.map.get(key);
  }
  async put(key, value) {
    this.map.set(key, value);
  }
  async delete(key) {
    this.map.delete(key);
  }
}

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** A child process whose output is kept (for failures) and scanned. */
function launch(name, command, args, env) {
  const child = spawn(command, args, { env, stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
  const output = [];
  const onData = (chunk) => output.push(chunk.toString("utf8").replace(/\x1b\[[0-9;]*m/g, ""));
  child.stdout.on("data", onData);
  child.stderr.on("data", onData);
  const exited = new Promise((resolve) => child.once("exit", (code, signal) => resolve({ code, signal })));
  return { name, child, output, exited, text: () => output.join("") };
}

/** Stops a child: the daemon by closing its standard input (`--stop-on-stdin-close`), else killed. */
async function stop(proc, graceful) {
  if (proc.child.exitCode !== null || proc.child.signalCode !== null) return "had exited";
  if (graceful) {
    proc.child.stdin.end();
    const clean = await Promise.race([proc.exited.then(() => true), sleep(5_000).then(() => false)]);
    if (clean) return "stopped cleanly";
  }
  proc.child.kill();
  await Promise.race([proc.exited, sleep(5_000)]);
  return "killed";
}

describe("live E2EE: browser client ↔ relayd ↔ daemon", { timeout: 180_000 }, () => {
  const tmp = mkdtempSync(join(tmpdir(), `${brand.slug}-e2e-`));
  const token = randomBytes(32).toString("base64url");
  const procs = [];
  let relayUrl;
  let adminBase;
  let stt;
  let sttRequests = 0;
  let e2ee;
  const keyStore = new WebCryptoIndexedDbKeyStore({ backend: new MapBackend() });
  /** The device's key id (`PairedDevice.deviceId`) and the daemon's record id for it. */
  let deviceId;
  let recordId;
  let rpc;
  let device;
  let api;
  /** Sockets of the reconnected transport that the far end has closed. */
  const socketsEnded = [];

  const admin = async (method, path, body) => {
    const response = await fetch(`${adminBase}/api/v1${path}`, {
      method,
      headers: {
        authorization: `Bearer ${token}`,
        ...(body === undefined ? {} : { "content-type": "application/json" }),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    return { status: response.status, json: text ? JSON.parse(text) : null };
  };

  const remote = async (method, path, body) => {
    const response = await api.request(method, path, body);
    const text = await new Response(response.body).text();
    return { status: response.status, json: text ? JSON.parse(text) : null };
  };

  before(async () => {
    assert.ok(existsSync(daemonBin), `daemon binary missing: ${daemonBin} (cargo build -p daemon)`);
    assert.ok(existsSync(relaydBin), `relayd binary missing: ${relaydBin} (cargo build -p relayd)`);
    assert.ok(
      existsSync(join(wasmDir, "core_e2ee_wasm_bg.wasm")),
      `WASM module missing in ${wasmDir} (npm run build:wasm)`,
    );
    e2ee = await loadWasm();

    // Stand-in for the owner's local speech-to-text server (`/v1/audio/transcriptions`).
    stt = createServer((request, response) => {
      request.resume();
      request.on("end", () => {
        if (request.method === "POST" && request.url === "/v1/audio/transcriptions") {
          sttRequests++;
          response.writeHead(200, { "content-type": "application/json" });
          response.end(JSON.stringify({ text: TRANSCRIPT }));
        } else {
          response.writeHead(404).end();
        }
      });
    });
    await new Promise((resolve) => stt.listen(0, "127.0.0.1", resolve));
    const sttUrl = `http://127.0.0.1:${stt.address().port}`;

    // Only our own variables with the brand's prefix reach the children.
    const prefix = `${brand.env_prefix}_`;
    const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !key.toUpperCase().startsWith(prefix)));
    env[`${prefix}BOOTSTRAP_TOKEN`] = token;
    env[`${prefix}LOG`] = "info";

    const relayd = launch("relayd", relaydBin, ["--listen", "127.0.0.1:0", "--log", "info"], env);
    procs.push(relayd);
    const relayAddr = await waitFor("relayd to listen", () => {
      const match = /relay listening addr=(127\.0\.0\.1:\d+)/.exec(relayd.text());
      if (relayd.child.exitCode !== null) throw new Error(`relayd exited:\n${relayd.text()}`);
      return match?.[1];
    });
    relayUrl = `ws://${relayAddr}`;
    log(`relayd pid ${relayd.child.pid} listening on ${relayUrl}`);

    const port = await freePort();
    adminBase = `http://127.0.0.1:${port}`;
    const dataDir = join(tmp, "data");
    const configFile = join(tmp, "config.toml");
    const q = (value) => JSON.stringify(value);
    writeFileSync(
      configFile,
      [
        `bind_addr = ${q(`127.0.0.1:${port}`)}`,
        `relay_url = ${q(relayUrl)}`,
        // Nothing listens here: the daemon must not reach a model server of the user's.
        `local_llm_base_url = ${q(`http://127.0.0.1:${await freePort()}`)}`,
        "",
        "[daemon]",
        `master_key_file = ${q(join(tmp, "master.key"))}`,
        `master_key_store = "file"`,
        "",
        "[daemon.audio]",
        `stt_base_url = ${q(sttUrl)}`,
        "",
      ].join("\n"),
    );
    const daemon = launch(
      "daemon",
      daemonBin,
      ["serve", "--config", configFile, "--data-dir", dataDir, "--no-open", "--stop-on-stdin-close"],
      env,
    );
    procs.push(daemon);
    await waitFor("the daemon's loopback API", async () => {
      if (daemon.child.exitCode !== null) throw new Error(`daemon exited:\n${daemon.text()}`);
      const { status } = await admin("GET", "/health");
      return status === 200 ? true : undefined;
    });
    log(`daemon pid ${daemon.child.pid} serving ${adminBase} (data dir in ${tmp})`);
  });

  after(async () => {
    try {
      rpc?.close();
      release(device);
    } catch {
      // Already gone.
    }
    for (const proc of [...procs].reverse()) {
      log(`${proc.name} pid ${proc.child.pid}: ${await stop(proc, proc.name === "daemon")}`);
    }
    await new Promise((resolve) => (stt ? stt.close(resolve) : resolve()));
    const orphans = procs.filter((proc) => isAlive(proc.child.pid)).map((proc) => `${proc.name} ${proc.child.pid}`);
    rmSync(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
    log(`teardown: ${procs.length} processes stopped, ${orphans.length} orphaned${orphans.length ? `: ${orphans.join(", ")}` : ""}; temp dir removed: ${!existsSync(tmp)}`);
    if (orphans.length > 0 || process.env.E2E_VERBOSE) {
      for (const proc of procs) log(`--- ${proc.name} output ---\n${proc.text()}`);
    }
    assert.equal(orphans.length, 0, "orphaned processes");
  });

  it("pairs through relayd with a QR offer minted on the daemon's loopback API", async () => {
    const offer = await admin("POST", "/devices/pair/qr");
    assert.equal(offer.status, 200, JSON.stringify(offer.json));
    assert.equal(offer.json.relay_url, relayUrl);
    const paired = await pairWithQr(e2ee, offer.json.url, browserSocketFactory);
    deviceId = paired.device.deviceId;
    const record = paired.device.exportRecord();
    try {
      await keyStore.save({ relayUrl: paired.relayUrl, record, pairedAt: Date.now() });
    } finally {
      record.fill(0);
    }
    device = paired.device;
    rpc = new RelayRpcTransport({
      connect: reconnector({ relayUrl: paired.relayUrl, device, sockets: browserSocketFactory }),
      initial: paired.connection,
    });
    api = relayApiTransport(rpc);
    const listed = await admin("GET", "/devices");
    assert.equal(listed.status, 200);
    // `deviceId` is the record's UUID in base64url (`core_e2ee::DeviceId`).
    const hex = Buffer.from(deviceId, "base64url").toString("hex");
    recordId = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
    assert.deepEqual(
      listed.json.devices.map((d) => [d.id, d.revoked_at]),
      [[recordId, null]],
      "the daemon lists exactly the new device",
    );
    log(`paired device ${deviceId} (daemon record ${recordId})`);
  });

  it("GET /pulse → 200 over the E2EE session", async () => {
    const pulse = await remote("GET", "/pulse");
    assert.equal(pulse.status, 200, JSON.stringify(pulse.json));
    log(`GET /api/v1/pulse → ${pulse.status}`);
  });

  it("POST /privacy/forget-recent → 200", async () => {
    const forget = await remote("POST", "/privacy/forget-recent", { window: "15m" });
    assert.equal(forget.status, 200, JSON.stringify(forget.json));
    log(`POST /api/v1/privacy/forget-recent {window:"15m"} → ${forget.status}`);
  });

  it("POST /audio/memo → 200: a binary WAV upload, transcribed", async () => {
    const wav = toneWav();
    const result = await uploadVoiceMemoOver(api, new Blob([wav], { type: "audio/wav" }), { source: "user_mic" });
    // The daemon tidies transcripts (capitals, final stop).
    assert.equal(result.transcript.toLowerCase().replace(/[^a-z ]/g, "").trim(), TRANSCRIPT);
    assert.ok(result.segments_transcribed >= 1);
    assert.ok(result.captures_persisted >= 1);
    assert.ok(sttRequests >= 1, "the daemon called the speech-to-text server");
    log(
      `POST /api/v1/audio/memo (${wav.length} bytes, audio/wav, user_mic) → 200: ` +
        `${result.decoded_duration_ms} ms decoded, ${result.segments_transcribed} segment(s), transcript ${JSON.stringify(result.transcript)}`,
    );
  });

  it("refuses this-machine-only routes: PATCH /devices/<id>, pairing, policy", async () => {
    // `rpc.rs` admits only GET, POST and PUT, so PATCH is refused before routing (405); a route that
    // `remote_app` leaves out answers 404.
    const patch = await remote("PATCH", `/devices/${recordId}`, { role: "admin" });
    assert.equal(patch.status, 405, JSON.stringify(patch.json));
    assert.equal(patch.json.error.code, "method_not_allowed");
    log(`PATCH /api/v1/devices/${recordId} → ${patch.status} (${patch.json.error.code})`);
    const pair = await remote("POST", "/devices/pair/qr");
    assert.equal(pair.status, 404, JSON.stringify(pair.json));
    log(`POST /api/v1/devices/pair/qr → ${pair.status} (${pair.json.error.code})`);
    // Only `GET /privacy/policy` exists remotely, so the router answers 405 for PUT.
    const policy = await remote("PUT", "/privacy/policy", {});
    assert.equal(policy.status, 405, JSON.stringify(policy.json));
    log(`PUT /api/v1/privacy/policy → ${policy.status} (${policy.json?.error?.code ?? "no body"})`);
    const after = await admin("GET", "/devices");
    const entry = after.json.devices.find((d) => d.id === recordId);
    assert.ok(entry && !JSON.stringify(entry).includes('"admin"'), "the device's record is unchanged");
  });

  it("reconnects from the stored pairing with a fresh handshake", async () => {
    rpc.close();
    release(device);
    const stored = await keyStore.load();
    assert.ok(stored, "the key store holds the pairing");
    device = e2ee.importDevice(stored.record);
    assert.ok(stored.record.every((byte) => byte === 0), "import wipes the loaded record");
    assert.equal(device.deviceId, deviceId);
    let handshakes = 0;
    // The real socket factory, watched: records when the relay or daemon ends a socket.
    const watched = async (url, signal) => {
      const socket = await browserSocketFactory(url, signal);
      const index = socketsEnded.push(null) - 1;
      return {
        send: (frame) => socket.send(frame),
        close: () => socket.close(),
        listen: (handlers) =>
          socket.listen(
            handlers && {
              ...handlers,
              closed: () => {
                socketsEnded[index] ??= Date.now();
                handlers.closed();
              },
            },
          ),
      };
    };
    const connect = reconnector({ relayUrl: stored.relayUrl, device, sockets: watched });
    rpc = new RelayRpcTransport({
      connect: async (signal) => {
        handshakes++;
        return connect(signal);
      },
    });
    api = relayApiTransport(rpc);
    // The daemon re-opens the device's room once the previous session has ended.
    const pulse = await waitFor("a reconnect", async () => {
      rpc.retry();
      return remote("GET", "/pulse");
    });
    assert.equal(pulse.status, 200);
    assert.ok(handshakes >= 1);
    log(`reconnected after close: GET /api/v1/pulse → ${pulse.status} (${handshakes} dial attempt(s))`);
  });

  it("revoking the device on the daemon drops the live session; later requests fail", async () => {
    const live = socketsEnded.length - 1;
    assert.ok(live >= 0 && socketsEnded[live] === null, "a live session is open before revocation");
    const revokedAt = Date.now();
    const revoked = await admin("POST", `/devices/${recordId}/revoke`);
    assert.equal(revoked.status, 200, JSON.stringify(revoked.json));
    assert.equal(revoked.json.revoked, true);
    log(`POST /api/v1/devices/${recordId}/revoke (loopback) → ${revoked.status}`);
    // Without any request of ours, the live session's socket is ended from the far side.
    const endedAt = await waitFor("the live session to drop", () => socketsEnded[live] ?? undefined, 5_000);
    log(`live E2EE session dropped by the daemon ${endedAt - revokedAt} ms after the revocation request`);

    const codes = [];
    const deadline = Date.now() + 5_000;
    // The first request may race the daemon dropping the session; none may succeed after that.
    for (;;) {
      try {
        const response = await api.request("GET", "/pulse");
        await response.json();
        if (codes.length > 0) assert.fail(`a request succeeded after failing with ${codes.join(", ")}`);
        assert.ok(Date.now() < deadline, "the session was not dropped");
        await sleep(100);
      } catch (error) {
        if (error?.code === undefined) throw error;
        codes.push(error.code);
        if (codes.length === 3) break;
      }
    }
    for (const code of codes) {
      assert.ok(
        ["relay_connection_lost", "relay_unreachable", "relay_rejected"].includes(code),
        `unexpected failure ${code}`,
      );
    }
    assert.notEqual(codes.at(-1), "relay_connection_lost", "a revoked device cannot reconnect");
    const listed = await admin("GET", "/devices");
    const entry = listed.json.devices.find((d) => d.id === recordId);
    log(`after revocation: ${codes.join(" → ")}; transport state ${rpc.state}; daemon record revoked_at ${entry?.revoked_at ?? "?"}`);
  });
});
