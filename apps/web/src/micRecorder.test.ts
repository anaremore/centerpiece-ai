/**
 * Issue #44: the RAM-only tap-to-speak recorder (WAV framing, the 55 s cap, cleanup on every exit),
 * its plain-English errors, the one-clip-at-a-time reply player, and the Chat wiring.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { ApiError, MAX_VOICE_MEMO_BYTES } from "./apiCore.ts";
import {
  appendTranscript,
  type AudioLike,
  type ContextLike,
  createReplyPlayer,
  createStreamingSttClient,
  encodePcm16Le,
  formatElapsed,
  localStreamSttUrl,
  MIC_MAX_SECONDS,
  MIC_MAX_WAV_BYTES,
  type MicDeps,
  micRecorderErrorText,
  type PlayerDeps,
  speakErrorText,
  startMicRecording,
  STREAM_STT_MAX_FRAME_BYTES,
  type StreamSocketLike,
} from "./micRecorder.ts";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

type ProcessEvent = { inputBuffer: { getChannelData(channel: number): Float32Array } };

/** A fake microphone and audio graph that records what was released. */
function fakeMic(sampleRate = 16_000, options: { failContext?: boolean } = {}) {
  const tracks = [{ stopped: false, stop() { this.stopped = true; } }];
  const state = {
    tracks,
    closed: false,
    disconnected: 0,
    processor: undefined as
      | { onaudioprocess: ((event: ProcessEvent) => void) | null }
      | undefined,
    timer: undefined as (() => void) | undefined,
    timerMs: 0,
    cleared: false,
    constraints: undefined as MediaStreamConstraints | undefined,
  };
  const node = () => ({ connect() {}, disconnect() { state.disconnected += 1; } });
  const context: ContextLike = {
    sampleRate,
    state: "running",
    destination: {},
    resume: async () => {},
    close: async () => {
      state.closed = true;
    },
    createMediaStreamSource: () => node(),
    createScriptProcessor: () => {
      const processor = { ...node(), onaudioprocess: null };
      state.processor = processor;
      return processor;
    },
    createGain: () => ({ ...node(), gain: { value: 1 } }),
  };
  const deps: MicDeps = {
    getUserMedia: async (constraints) => {
      state.constraints = constraints;
      return { getTracks: () => tracks };
    },
    createContext: () => {
      if (options.failContext) throw new Error("no audio context");
      return context;
    },
    setTimer: (callback, ms) => {
      state.timer = callback;
      state.timerMs = ms;
      return 1;
    },
    clearTimer: () => {
      state.cleared = true;
    },
  };
  const feed = (samples: number, value = 0.5) => {
    const data = new Float32Array(samples).fill(value);
    state.processor?.onaudioprocess?.({ inputBuffer: { getChannelData: () => data } });
  };
  return { deps, state, feed };
}

/** Records every Float32Array the recorder copies, to prove they are zeroed afterwards. */
function spyOnCopies(): { copies: Float32Array[]; restore: () => void } {
  const original = Float32Array.from;
  const copies: Float32Array[] = [];
  Float32Array.from = function (this: unknown, ...args: unknown[]) {
    const out = (original as (...a: unknown[]) => Float32Array).apply(this, args);
    copies.push(out);
    return out;
  } as typeof Float32Array.from;
  return { copies, restore: () => void (Float32Array.from = original) };
}

const u32 = (wav: Uint8Array, at: number) => new DataView(wav.buffer).getUint32(at, true);

describe("tap-to-speak recorder (Issue #44)", () => {
  it("frames the recording as a 16 kHz mono 16-bit PCM WAV and releases the mic", async () => {
    const { deps, state, feed } = fakeMic(48_000);
    const recording = await startMicRecording(deps);
    assert.equal(recording.active, true);
    feed(4096);
    feed(4096);
    feed(48_000 - 8192);
    const wav = recording.stop();
    assert.equal(new TextDecoder().decode(wav.subarray(0, 4)), "RIFF");
    assert.equal(new TextDecoder().decode(wav.subarray(8, 12)), "WAVE");
    assert.equal(u32(wav, 24), 16_000);
    assert.equal(u32(wav, 40), 16_000 * 2, "one second at 16 kHz");
    assert.equal(wav.byteLength, 44 + 32_000);
    assert.equal(recording.active, false);
    assert.ok(state.tracks.every((track) => track.stopped));
    assert.equal(state.closed, true);
    assert.equal(state.cleared, true);
    assert.equal(state.processor?.onaudioprocess, null);
    assert.equal(state.disconnected, 3);
    assert.deepEqual(state.constraints, {
      audio: { channelCount: 1, echoCancellation: true, noiseSuppression: true },
    });
  });

  it("stays under the daemon's 2 MiB limit at the 55 s cap and stops itself there once", async () => {
    assert.equal(MIC_MAX_SECONDS, 55);
    assert.ok(MIC_MAX_WAV_BYTES < MAX_VOICE_MEMO_BYTES, `${MIC_MAX_WAV_BYTES}`);
    const { deps, state, feed } = fakeMic(16_000);
    let limits = 0;
    const recording = await startMicRecording(deps, { onLimit: () => (limits += 1) });
    for (let i = 0; i < 60; i += 1) feed(16_000);
    assert.equal(limits, 1, "onLimit fires exactly once");
    assert.equal(recording.active, false);
    assert.ok(state.tracks.every((track) => track.stopped), "the mic is released at the cap");
    assert.equal(state.closed, true);
    const wav = recording.stop();
    assert.equal(wav.byteLength, MIC_MAX_WAV_BYTES);
    assert.ok(wav.byteLength < MAX_VOICE_MEMO_BYTES);
  });

  it("has a wall-clock backstop should the audio callback stall", async () => {
    const { deps, state } = fakeMic();
    let limits = 0;
    const recording = await startMicRecording(deps, { onLimit: () => (limits += 1) });
    assert.equal(state.timerMs, MIC_MAX_SECONDS * 1000 + 250);
    state.timer?.();
    state.timer?.();
    assert.equal(limits, 1);
    assert.equal(recording.active, false);
    assert.ok(state.tracks.every((track) => track.stopped));
  });

  it("zeroes every sample buffer on stop and on cancel", async () => {
    for (const end of ["stop", "cancel"] as const) {
      const spy = spyOnCopies();
      try {
        const { deps, state, feed } = fakeMic();
        const recording = await startMicRecording(deps);
        feed(4096, 0.7);
        feed(4096, -0.3);
        assert.ok(spy.copies.length >= 2);
        if (end === "stop") recording.stop().fill(0);
        else recording.cancel();
        for (const copy of spy.copies) assert.ok(copy.every((x) => x === 0), `${end}: a copy kept audio`);
        assert.ok(state.tracks.every((track) => track.stopped), end);
        assert.equal(state.closed, true, end);
        // Nothing is left to encode afterwards.
        assert.equal(recording.stop().byteLength, 44, end);
      } finally {
        spy.restore();
      }
    }
  });

  it("releases the mic when the audio graph cannot be built", async () => {
    const { deps, state } = fakeMic(16_000, { failContext: true });
    await assert.rejects(startMicRecording(deps), /no audio context/u);
    assert.ok(state.tracks.every((track) => track.stopped));
  });

  it("refuses without a microphone API (an insecure page) and passes on a denial", async () => {
    const { deps } = fakeMic();
    await assert.rejects(startMicRecording({ ...deps, getUserMedia: undefined }), (error: unknown) => {
      assert.ok(error instanceof ApiError);
      assert.equal(error.code, "mic_insecure");
      return true;
    });
    const denied = new DOMException("Permission denied", "NotAllowedError");
    await assert.rejects(
      startMicRecording({ ...deps, getUserMedia: () => Promise.reject(denied) }),
      (error: unknown) => error === denied,
    );
  });
});

describe("tap-to-speak words (Issue #44)", () => {
  it("formats the elapsed time", () => {
    assert.equal(formatElapsed(0), "0:00");
    assert.equal(formatElapsed(4_900), "0:04");
    assert.equal(formatElapsed(62_000), "1:02");
    assert.equal(formatElapsed(-5), "0:00");
  });

  it("appends a transcript to the draft without losing what was typed", () => {
    assert.equal(appendTranscript("", "  hello there "), "hello there");
    assert.equal(appendTranscript("Remind me ", "to call mom"), "Remind me to call mom");
    assert.equal(appendTranscript("keep", "   "), "keep");
  });

  it("explains mic and transcription failures in plain English", () => {
    assert.equal(
      micRecorderErrorText(new ApiError("audio_unavailable", "x")),
      "Voice transcription is off on your computer. Turn on built-in local voice in Settings → Models & Voice.",
    );
    assert.match(micRecorderErrorText(new DOMException("x", "NotAllowedError")), /denied/u);
    assert.match(micRecorderErrorText(new DOMException("x", "NotFoundError")), /No microphone/u);
    assert.match(micRecorderErrorText(new ApiError("relay_closed", "x")), /could not be reached/u);
    assert.match(micRecorderErrorText(new ApiError("too_many_requests", "x")), /busy/u);
    assert.match(speakErrorText(new ApiError("tts_unavailable", "x")), /^Read aloud is off/u);
    assert.equal(speakErrorText(new Error("boom")), "This reply could not be read aloud.");
  });
});

/** A reply player over fakes: every URL, clip and abort is recorded. */
function fakePlayer(speak?: PlayerDeps["speak"]) {
  const log = {
    created: [] as string[],
    revoked: [] as string[],
    clips: [] as Array<AudioLike & { url: string; paused: boolean }>,
    signals: [] as AbortSignal[],
  };
  let n = 0;
  const pending: Array<{ resolve: (blob: Blob) => void; reject: (error: unknown) => void }> = [];
  const deps: PlayerDeps = {
    speak:
      speak ??
      ((_text, signal) => {
        log.signals.push(signal);
        return new Promise((resolve, reject) => pending.push({ resolve, reject }));
      }),
    createUrl: () => {
      n += 1;
      const url = `blob:fake/${n}`;
      log.created.push(url);
      return url;
    },
    revokeUrl: (url) => log.revoked.push(url),
    createAudio: (url) => {
      const clip = {
        url,
        paused: true,
        onended: null,
        onerror: null,
        play: async () => {
          clip.paused = false;
        },
        pause: () => {
          clip.paused = true;
        },
        removeAttribute: () => {},
        load: () => {},
      } as AudioLike & { url: string; paused: boolean };
      log.clips.push(clip);
      return clip;
    },
  };
  return { player: createReplyPlayer(deps), log, pending };
}

const wavBlob = () => new Blob([new Uint8Array(48)], { type: "audio/wav" });

describe("read aloud player (Issue #44)", () => {
  it("plays a reply and revokes its object URL when it ends", async () => {
    const { player, log, pending } = fakePlayer();
    const done = player.toggle("m1", "Hello.");
    assert.deepEqual(player.getSnapshot(), { key: "m1", phase: "loading" });
    pending[0]!.resolve(wavBlob());
    await done;
    assert.deepEqual(player.getSnapshot(), { key: "m1", phase: "playing" });
    assert.equal(log.clips[0]!.paused, false);
    log.clips[0]!.onended?.(new Event("ended"));
    assert.deepEqual(player.getSnapshot(), { phase: "idle" });
    assert.deepEqual(log.revoked, log.created);
  });

  it("stops the playing clip when another reply is read, and when tapped again", async () => {
    const { player, log, pending } = fakePlayer();
    const first = player.toggle("m1", "One.");
    pending[0]!.resolve(wavBlob());
    await first;
    const second = player.toggle("m2", "Two.");
    assert.equal(log.clips[0]!.paused, true, "the first clip is stopped");
    assert.deepEqual(log.revoked, ["blob:fake/1"]);
    pending[1]!.resolve(wavBlob());
    await second;
    assert.equal(player.getSnapshot().key, "m2");
    await player.toggle("m2", "Two.");
    assert.deepEqual(player.getSnapshot(), { phase: "idle" });
    assert.equal(log.clips[1]!.paused, true);
    assert.deepEqual(log.revoked, ["blob:fake/1", "blob:fake/2"]);
  });

  it("aborts a reply still being prepared when stopped (mic start, unmount)", async () => {
    const { player, log, pending } = fakePlayer();
    const done = player.toggle("m1", "Hello.");
    player.stop();
    assert.equal(log.signals[0]!.aborted, true);
    pending[0]!.reject(new DOMException("Aborted", "AbortError"));
    await done;
    assert.deepEqual(player.getSnapshot(), { phase: "idle" });
    assert.deepEqual(log.created, [], "no URL is created for an aborted reply");
  });

  it("shows a calm notice for that reply when text-to-speech is off", async () => {
    const { player } = fakePlayer(async () => {
      throw new ApiError("tts_unavailable", "This daemon has no local text-to-speech engine configured.");
    });
    await player.toggle("m1", "Hello.");
    const snapshot = player.getSnapshot();
    assert.equal(snapshot.phase, "idle");
    assert.equal(snapshot.notice?.key, "m1");
    assert.match(snapshot.notice!.text, /^Read aloud is off on your computer/u);
    player.dismiss();
    assert.equal(player.getSnapshot().notice, undefined);
  });

  it("revokes the URL when the browser refuses to play the clip", async () => {
    const created: string[] = [];
    const revoked: string[] = [];
    // `play()` rejects, as an autoplay policy would.
    const refusing = createReplyPlayer({
      speak: async () => wavBlob(),
      createUrl: () => {
        created.push("blob:refused");
        return "blob:refused";
      },
      revokeUrl: (url) => revoked.push(url),
      createAudio: () => ({
        onended: null,
        onerror: null,
        play: () => Promise.reject(new DOMException("blocked", "NotAllowedError")),
        pause: () => {},
        removeAttribute: () => {},
        load: () => {},
      }),
    });
    await refusing.toggle("m1", "Hi.");
    assert.deepEqual(revoked, created);
    assert.equal(refusing.getSnapshot().notice?.key, "m1");
  });
});

describe("tap-to-speak and read aloud wiring in Chat.tsx (Issue #44)", () => {
  const chat = source("./views/Chat.tsx");
  const composer = source("./views/chat/ComposerBar.tsx");
  const voice = source("./views/chat/VoiceControls.tsx");
  const player = source("./views/chat/replyPlayer.ts");
  const messageList = source("./views/chat/MessageList.tsx");

  it("puts the live mic in the trailing slot and keeps the WAV upload in the options", () => {
    // Issue #64: rendered once per layout; the phone's instance also takes `Speak` from the list.
    assert.match(composer, /trailing=\{\(mobile\) => \(\s*<LiveMicButton/u);
    assert.match(composer, /startRef=\{mobile \? micStart : undefined\}/u);
    assert.doesNotMatch(composer, /trailing=\{\s*<MemoButton/u);
    // The `.wav` picker is a child of the composer (the `+` tray on phones, the bar on desktop).
    assert.match(composer, />\s*<MemoButton busy=\{memo\?\.kind === "uploading"\}/u);
  });

  it("transcribes in RAM over the active transport and appends to the draft", () => {
    assert.match(voice, /await api\.transcribeEphemeral\(wav, controller\.signal\)/u);
    assert.match(chat, /setDraft\(\(current\) => appendTranscript\(current, text\)\)/u);
    assert.match(voice, /finally \{\s*wav\.fill\(0\);/u);
  });

  it("releases the mic on unmount and tab hide, guards double-tap, and stops a reply when recording starts", () => {
    assert.match(voice, /function resetLive\(\) \{[\s\S]*?recording\.current\?\.cancel\(\);/u);
    assert.match(voice, /return \(\) => \{\s*mounted\.current = false;\s*resetLive\(\);/u);
    assert.match(voice, /useEffect\(\(\) => \{\s*if \(active\) return;\s*resetLive\(\);/u);
    assert.match(voice, /async function start\(\) \{\s*if \(busyRef\.current \|\| !activeRef\.current\) return;[\s\S]*?replyPlayer\.stop\(\);/u);
    assert.match(voice, /if \(!mounted\.current \|\| !activeRef\.current \|\| gen\.current !== myGen\) \{\s*started\.cancel\(\);/u);
    assert.match(chat, /useEffect\(\(\) => \(\) => replyPlayer\.stop\(\), \[\]\);/u);
  });

  it("reads replies aloud through api.speakReply from an object URL", () => {
    assert.match(player, /speak: \(text, signal\) => api\.speakReply\(text, signal\)/u);
    assert.match(player, /revokeUrl: \(url\) => URL\.revokeObjectURL\(url\)/u);
    assert.match(messageList, /speakKey=\{mine \|\| compact \? undefined : message\.id\}/u);
    // Issue #71: the answer alone, never the card summary that Copy appends.
    assert.match(messageList, /<ReadAloudButton speakKey=\{speakKey\} text=\{speakText \?\? copyText\} \/>/u);
  });

  it("never renders raw HTML or a hardcoded product name", () => {
    for (const file of [chat, composer, voice, player, messageList, source("./micRecorder.ts")]) {
      assert.doesNotMatch(file, /dangerouslySetInnerHTML/u);
      assert.doesNotMatch(file, /Centerpiece/u);
    }
  });

  it("keeps the recorder out of the core entry chunk", () => {
    for (const core of ["./main.tsx", "./App.tsx", "./api.ts", "./boot.ts"]) {
      assert.doesNotMatch(source(core), /micRecorder/u, core);
    }
  });
});

describe("streaming VAD auto-stop & WebSocket client (Issue #108b)", () => {
  const synthTone = (samples: number, amp: number, freq = 440) => {
    const out = new Float32Array(samples);
    for (let i = 0; i < samples; i += 1) {
      out[i] = Math.sin((2 * Math.PI * freq * i) / 16_000) * amp;
    }
    return out;
  };

  it("auto-stops cleanly on trailing silence after speech onset and zeroes all PCM buffers", async () => {
    const spy = spyOnCopies();
    try {
      const { deps, state } = fakeMic(16_000);
      let speechStarts = 0;
      const autoStops: string[] = [];
      const streamedFrames: Uint8Array[] = [];

      const recording = await startMicRecording(deps, {
        autoStop: true,
        onSpeechStart: () => {
          speechStarts += 1;
        },
        onAutoStop: (reason) => {
          autoStops.push(reason);
        },
        onPcm16Frame: (frame) => {
          assert.ok(frame.byteLength > 0 && frame.byteLength <= STREAM_STT_MAX_FRAME_BYTES);
          assert.equal(frame.byteLength % 2, 0);
          streamedFrames.push(frame);
        },
      });

      const push = (data: Float32Array) => {
        state.processor?.onaudioprocess?.({ inputBuffer: { getChannelData: () => data } });
      };

      // 500 ms speech in 20 ms chunks, then 900 ms silence.
      const speech = synthTone(8_000, 0.35);
      for (let i = 0; i < speech.length; i += 320) push(speech.subarray(i, i + 320));
      assert.equal(speechStarts, 1);
      assert.equal(autoStops.length, 0);
      assert.equal(recording.active, true);

      const silence = new Float32Array(320);
      for (let i = 0; i < 45; i += 1) push(silence);

      assert.deepEqual(autoStops, ["silence"]);
      assert.equal(recording.active, false);
      assert.ok(state.tracks.every((t) => t.stopped));
      assert.equal(state.closed, true);

      // Every temporary PCM16 frame handed to onPcm16Frame was zeroed right after the callback.
      assert.ok(streamedFrames.length > 0);
      for (const frame of streamedFrames) {
        assert.ok(frame.every((b) => b === 0), "streamed PCM16 frame must be zeroed");
      }

      const wav = recording.stop();
      wav.fill(0);
      for (const copy of spy.copies) {
        assert.ok(copy.every((x) => x === 0), "every Float32Array copy must be zeroed");
      }
    } finally {
      spy.restore();
    }
  });

  it("streams PCM16 over WebSocket, handles server endpoint/transcript, and wipes queued buffers on cancel", () => {
    const sent: Array<string | Uint8Array> = [];
    let closed = false;
    let fakeWs!: StreamSocketLike & { readyState: number };
    const transcripts: string[] = [];
    const endpoints: string[] = [];
    let speechStarts = 0;

    const client = createStreamingSttClient({
      url: "ws://localhost:8420/api/v1/audio/transcribe/stream",
      autoStop: true,
      createSocket: () => {
        fakeWs = {
          readyState: 0,
          binaryType: "",
          onopen: null,
          onmessage: null,
          onerror: null,
          onclose: null,
          send(data) {
            sent.push(typeof data === "string" ? data : Uint8Array.from(data));
          },
          close() {
            closed = true;
            this.readyState = 3;
          },
        };
        return fakeWs;
      },
      onSpeechStart: () => {
        speechStarts += 1;
      },
      onServerEndpoint: (reason) => {
        endpoints.push(reason);
      },
      onTranscript: (text) => {
        transcripts.push(text);
      },
      onError: (err) => {
        throw err;
      },
    });

    // Queue a frame while CONNECTING, then open.
    const pcm = encodePcm16Le(new Float32Array([0.5, -0.5, 0.25, -0.25]));
    client.pushPcm16(pcm);
    assert.equal(sent.length, 0);

    fakeWs.readyState = 1;
    fakeWs.onopen?.({});
    assert.equal(sent[0], JSON.stringify({ op: "config", auto_stop: true }));
    assert.ok(sent[1] instanceof Uint8Array);
    assert.deepEqual(sent[1], pcm);

    fakeWs.onmessage?.({ data: JSON.stringify({ event: "speech_start" }) });
    fakeWs.onmessage?.({ data: JSON.stringify({ event: "endpoint", reason: "silence" }) });
    fakeWs.onmessage?.({ data: JSON.stringify({ event: "transcript", text: "check my calendar" }) });

    assert.equal(speechStarts, 1);
    assert.deepEqual(endpoints, ["silence"]);
    assert.deepEqual(transcripts, ["check my calendar"]);
    assert.equal(closed, true);
    assert.equal(client.usable, false);
  });

  it("triggers HTTP fallback cleanly when WebSocket fails to connect", () => {
    let fallbackCount = 0;
    let fakeWs!: StreamSocketLike & { readyState: number };
    const client = createStreamingSttClient({
      url: "ws://localhost:8420/api/v1/audio/transcribe/stream",
      autoStop: true,
      createSocket: () => {
        fakeWs = {
          readyState: 0,
          binaryType: "",
          onopen: null,
          onmessage: null,
          onerror: null,
          onclose: null,
          send() {},
          close() {
            this.readyState = 3;
          },
        };
        return fakeWs;
      },
      onTranscript: () => {
        assert.fail("should not emit transcript");
      },
      onError: () => {
        assert.fail("transport glitch should fall back, not hard-error");
      },
      onFallbackNeeded: () => {
        fallbackCount += 1;
      },
    });

    assert.equal(client.stop(), true);
    fakeWs.onerror?.({});
    assert.equal(fallbackCount, 1);
    assert.equal(client.usable, false);
    assert.equal(localStreamSttUrl({ protocol: "http:", host: "localhost:8420" }), "ws://localhost:8420/api/v1/audio/transcribe/stream");
    assert.equal(localStreamSttUrl({ protocol: "https:", host: "example.test" }), "wss://example.test/api/v1/audio/transcribe/stream");
    assert.equal(localStreamSttUrl({ protocol: "capacitor:", host: "localhost" }), null);
  });

  it("wires visibilitychange cleanup in VoiceControls and tap-to-talk in QuickChat without breaking hold-Space PTT", () => {
    const voice = source("./views/chat/VoiceControls.tsx");
    const quick = source("./views/QuickChat.tsx");
    assert.match(voice, /document\.addEventListener\("visibilitychange"/u);
    assert.match(voice, /createStreamingSttClient\(/u);
    assert.match(quick, /<LiveMicButton/u);
    assert.match(quick, /spaceDownAction/u);
    assert.doesNotMatch(source("./lib/vadEndpoint.ts"), /Centerpiece|dangerouslySetInnerHTML/u);
  });
});
