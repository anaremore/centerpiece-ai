import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import type { DiscoveredVoiceSatellite, VoiceSatellite } from "../api.ts";
import {
  bridgeSpeakerName,
  buildRoomSpeakerPatch,
  builtInSpotifyBridgeHint,
  canManageSatellites,
  canTestSatelliteMedia,
  dedupeDiscoveredSatellites,
  formatMac,
  humanizeInstanceName,
  isLanUnicastIp,
  LIBRESPOT_MISSING_NOTE,
  normalizeSatelliteMac,
  REMOTE_SATELLITES_NOTE,
  resolveRoomSpeakerSelection,
  SATELLITE_BRIDGE_OPTION,
  SATELLITE_DEFAULT_PORT,
  satelliteStatusInfo,
  validatePairingForm,
  validateSatelliteHostIp,
  validateSatelliteMac,
  validateSatelliteName,
  validateSatellitePort,
  validateSatellitePsk,
  validateSatelliteRoom,
  validateSatelliteSpotifyDevice,
} from "./satellitesModel.ts";

// Matches the 32-byte test key in crates/core-api/src/satellites_tests.rs.
const VALID_PSK = Buffer.from([
  0x5a, 0x11, 0x2b, 0x9c, 0x07, 0xe4, 0x3d, 0x88, 0x61, 0xf0, 0x1a, 0xc3, 0x4e, 0x92, 0x27, 0xb5,
  0x0d, 0x73, 0xae, 0x19, 0x64, 0xcf, 0x38, 0x81, 0xd6, 0x2f, 0x95, 0x4a, 0xe7, 0x0c, 0xb1, 0x56,
]).toString("base64");

const ZERO_PSK = "A".repeat(43) + "=";

function pairedSat(overrides: Partial<VoiceSatellite> = {}): VoiceSatellite {
  return {
    id: "kitchen",
    name: "Kitchen Satellite",
    room: "Kitchen",
    host_ip: "192.168.1.40",
    port: 6053,
    mac: "aabbccddeeff",
    connected: true,
    state: "connected",
    last_error: null,
    ...overrides,
  };
}

function discoveredSat(overrides: Partial<DiscoveredVoiceSatellite> = {}): DiscoveredVoiceSatellite {
  return {
    instance: "office-satellite",
    mac: "112233445566",
    host_ip: "192.168.1.41",
    addresses: ["192.168.1.41"],
    port: 6053,
    noise: true,
    ...overrides,
  };
}

describe("satellite PSK validation", () => {
  it("accepts a canonical 44-character base64 32-byte key and trims ASCII whitespace", () => {
    assert.equal(VALID_PSK.length, 44);
    assert.deepEqual(validateSatellitePsk(VALID_PSK), { ok: true, value: VALID_PSK });
    assert.deepEqual(validateSatellitePsk(`  ${VALID_PSK}\r\n`), { ok: true, value: VALID_PSK });
  });

  it("rejects the all-zero ESPHome provisioning key", () => {
    const result = validateSatellitePsk(ZERO_PSK);
    assert.equal(result.ok, false);
    if (!result.ok) {
      assert.match(result.error, /all-zero/iu);
      assert.ok(!result.error.includes(ZERO_PSK));
    }
  });

  it("rejects non-canonical trailing padding bits, bad length, missing '=' and bad characters", () => {
    // Flip the 43rd char to 'B' (index 1: trailing padding bits 01 != 00).
    const nonCanonical = `${VALID_PSK.slice(0, 42)}B=`;
    assert.equal(validateSatellitePsk(nonCanonical).ok, false);

    const badKeys = [
      "",
      "not-base64",
      VALID_PSK.slice(0, 43),
      `${VALID_PSK}A`,
      VALID_PSK.replace("=", "A"),
      `${VALID_PSK.slice(0, 42)}-=`,
      `${VALID_PSK.slice(0, 10)} ${VALID_PSK.slice(11)}`,
    ];
    for (const bad of badKeys) {
      const result = validateSatellitePsk(bad);
      assert.equal(result.ok, false, `expected invalid PSK: ${bad}`);
      if (!result.ok && bad.length >= 8) {
        assert.ok(!result.error.includes(bad), "error must never echo PSK input");
      }
    }
  });
});

describe("satellite host IP and port validation", () => {
  it("accepts RFC 1918 IPv4 and IPv6 ULA unicast addresses", () => {
    for (const ip of ["192.168.1.40", "10.0.0.20", "172.16.0.1", "172.31.255.254", "fd00::1", "fc00::2"]) {
      assert.equal(isLanUnicastIp(ip), true, ip);
      assert.deepEqual(validateSatelliteHostIp(ip), { ok: true, value: ip });
    }
    assert.deepEqual(validateSatelliteHostIp(" [fd00::1] "), { ok: true, value: "fd00::1" });
  });

  it("rejects loopback, link-local, metadata, CGNAT, public IPs, IPv4-mapped IPv6 and hostnames", () => {
    for (const bad of [
      "127.0.0.1",
      "::1",
      "169.254.169.254",
      "fe80::1",
      "100.64.0.1",
      "8.8.8.8",
      "172.15.255.255",
      "172.32.0.1",
      "0.0.0.0",
      "224.0.0.251",
      "::ffff:192.168.1.40",
      "fd00::1%eth0",
      "kitchen.local",
      "localhost",
      "192.168.1.40:6053",
      "[192.168.1.40]",
      "192.168.01.40",
      "",
    ]) {
      assert.equal(validateSatelliteHostIp(bad).ok, false, `expected invalid IP: ${bad}`);
    }
  });

  it("defaults empty port to 6053 and enforces 1024..=65535", () => {
    assert.deepEqual(validateSatellitePort(""), { ok: true, value: SATELLITE_DEFAULT_PORT });
    assert.deepEqual(validateSatellitePort(undefined), { ok: true, value: 6053 });
    assert.deepEqual(validateSatellitePort("1024"), { ok: true, value: 1024 });
    assert.deepEqual(validateSatellitePort("65535"), { ok: true, value: 65535 });
    for (const bad of ["0", "80", "1023", "65536", "abc", "6053.5", -1]) {
      assert.equal(validateSatellitePort(bad).ok, false, `expected invalid port: ${String(bad)}`);
    }
  });
});

describe("MAC, name, room and pairing form validation", () => {
  it("normalizes and formats MAC addresses matching the backend", () => {
    assert.equal(normalizeSatelliteMac("AA:BB:CC:DD:EE:FF"), "aabbccddeeff");
    assert.equal(normalizeSatelliteMac("aa-bb-cc-dd-ee-ff"), "aabbccddeeff");
    assert.equal(normalizeSatelliteMac("aabbccddeeff"), "aabbccddeeff");
    assert.equal(formatMac("aabbccddeeff"), "aa:bb:cc:dd:ee:ff");
    assert.equal(validateSatelliteMac("nope").ok, false);
    assert.equal(validateSatelliteMac("AA:BB:CC:DD:EE:FF:00").ok, false);
  });

  it("validates names and rooms matching core_satellites::valid_room", () => {
    assert.deepEqual(validateSatelliteName(" Kitchen "), { ok: true, value: "Kitchen" });
    assert.equal(validateSatelliteName("   ").ok, false);
    assert.equal(validateSatelliteName("a\nb").ok, false);

    assert.deepEqual(validateSatelliteRoom(""), { ok: true, value: null });
    assert.deepEqual(validateSatelliteRoom("   "), { ok: true, value: null });
    assert.deepEqual(validateSatelliteRoom(" Living Room "), { ok: true, value: "Living Room" });
    assert.equal(validateSatelliteRoom("<b>Kitchen</b>").ok, false);
    assert.equal(validateSatelliteRoom("r".repeat(65)).ok, false);
    assert.equal(validateSatelliteRoom("room\u0000").ok, false);
  });

  it("builds a clean payload on valid form and reports per-field errors without leaking PSK", () => {
    const valid = validatePairingForm({
      name: " Kitchen Satellite ",
      room: "   ",
      host_ip: "192.168.1.40",
      port: "",
      mac: "AA:BB:CC:DD:EE:FF",
      psk: VALID_PSK,
    });
    assert.deepEqual(valid, {
      ok: true,
      payload: {
        name: "Kitchen Satellite",
        host_ip: "192.168.1.40",
        port: 6053,
        mac: "aabbccddeeff",
        psk: VALID_PSK,
      },
    });

    const invalid = validatePairingForm({
      name: "",
      room: "<script>",
      host_ip: "127.0.0.1",
      port: "80",
      mac: "bad",
      psk: "secret-bad-key",
    });
    assert.equal(invalid.ok, false);
    if (!invalid.ok) {
      assert.ok(invalid.errors.name);
      assert.ok(invalid.errors.room);
      assert.ok(invalid.errors.host_ip);
      assert.ok(invalid.errors.port);
      assert.ok(invalid.errors.mac);
      assert.ok(invalid.errors.psk);
      assert.ok(!invalid.errors.psk.includes("secret-bad-key"));
    }
  });

  it("humanizes mDNS instance names for pairing defaults", () => {
    assert.equal(humanizeInstanceName("kitchen-satellite"), "Kitchen Satellite");
    assert.equal(humanizeInstanceName("esphome_den_mic"), "Esphome Den Mic");
    assert.equal(humanizeInstanceName("   "), "Voice Satellite");
  });
});

describe("discovery deduplication", () => {
  it("filters out already-paired satellites by MAC (even after DHCP IP move) and by IP:port", () => {
    const paired = [
      pairedSat({ id: "kitchen", mac: "aabbccddeeff", host_ip: "192.168.1.40", port: 6053 }),
      pairedSat({ id: "den", mac: "998877665544", host_ip: "192.168.1.50", port: 6053 }),
    ];
    const discovered = [
      // Same MAC as kitchen, new DHCP IP -> already paired.
      discoveredSat({ instance: "kitchen-sat", mac: "AA:BB:CC:DD:EE:FF", host_ip: "192.168.1.77", addresses: ["192.168.1.77"] }),
      // No MAC advertised, but same host_ip:port as den -> already paired.
      discoveredSat({ instance: "den-sat", mac: null, host_ip: "192.168.1.50", addresses: ["192.168.1.50"] }),
      // Genuinely new office satellite.
      discoveredSat({ instance: "office-sat", mac: "112233445566", host_ip: "192.168.1.41", addresses: ["192.168.1.41"] }),
      // Duplicate mDNS entry for the same new office satellite.
      discoveredSat({ instance: "office-sat-dup", mac: "11:22:33:44:55:66", host_ip: "192.168.1.41", addresses: ["192.168.1.41"] }),
    ];

    const kept = dedupeDiscoveredSatellites(discovered, paired);
    assert.equal(kept.length, 1);
    assert.equal(kept[0]?.instance, "office-sat");
  });
});

describe("status formatting and remote-mode guard", () => {
  it("formats live states with mineral accents and never privacy hues", () => {
    assert.deepEqual(satelliteStatusInfo({ connected: true, state: "connected", last_error: null }), {
      state: "connected",
      label: "Connected",
      detail: null,
      canChime: true,
      accent: "lamp",
    });
    assert.deepEqual(satelliteStatusInfo({ connected: false, state: "connecting", last_error: null }), {
      state: "connecting",
      label: "Connecting",
      detail: null,
      canChime: false,
      accent: "accent",
    });
    assert.deepEqual(satelliteStatusInfo({ connected: false, state: "disconnected", last_error: null }), {
      state: "disconnected",
      label: "Offline",
      detail: null,
      canChime: false,
      accent: "neutral",
    });
    assert.deepEqual(
      satelliteStatusInfo({
        connected: false,
        state: "error",
        last_error: "Authentication failed — check the encryption key.",
      }),
      {
        state: "error",
        label: "Offline",
        detail: "Authentication failed — check the encryption key.",
        canChime: false,
        accent: "danger",
      },
    );
    // Fallback for older daemons that omit `state`.
    assert.equal(satelliteStatusInfo({ connected: true }).label, "Connected");
    assert.equal(satelliteStatusInfo({ connected: false }).label, "Offline");
  });

  it("blocks satellite management in remote mode with a calm hub note", () => {
    assert.equal(canManageSatellites(true), false);
    assert.equal(canManageSatellites(false), true);
    assert.equal(REMOTE_SATELLITES_NOTE, "Manage voice satellites from your hub computer.");
  });
});

describe("SatellitesPanel source invariants", () => {
  const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  const panel = source("./SatellitesPanel.tsx");
  const model = source("./satellitesModel.ts");
  const privacy = source("./Privacy.tsx");

  it("contains zero hardcoded brand names and zero dangerouslySetInnerHTML", () => {
    for (const [name, text] of [
      ["SatellitesPanel.tsx", panel],
      ["satellitesModel.ts", model],
    ] as const) {
      assert.doesNotMatch(text, /centerpiece/iu, name);
      assert.doesNotMatch(text, /dangerouslySetInnerHTML/u, name);
    }
  });

  it("masks the PSK input and clears it from state on submit and cancel", () => {
    assert.match(panel, /type="password"/u);
    assert.match(panel, /api\.encryption\.key/u);
    assert.match(panel, /setDraft\(\(prev\) => \(\{ \.\.\.prev, psk: "" \}\)\)/u);
    assert.match(panel, /function cancelForm\(\) \{\s*\/\/[^\n]*\n\s*setDraft\(EMPTY_DRAFT\)/u);
  });

  it("keeps privacy hues strictly out of satellite status badges", () => {
    assert.doesNotMatch(panel, /\b(text|bg|border|accent)-(local|cloud|ask)\b/u);
    assert.doesNotMatch(panel, /tone="(local|cloud|ask)"/u);
    assert.doesNotMatch(model, /"(local|cloud|ask)"/u);
  });

  it("guards remote mode before mounting SatellitesLocal and is lazy-loaded in Privacy.tsx", () => {
    assert.match(panel, /if \(!canManageSatellites\(isRemote\)\)/u);
    assert.match(panel, /return <SatellitesLocal onChange=\{onChange\} \/>;/u);
    assert.match(privacy, /const SatellitesPanel = lazy\(\(\) =>\s*import\("\.\/SatellitesPanel"\)/u);
  });

  it("wires media player badge, test speaker button, and room Spotify speaker picker in SatellitesPanel", () => {
    assert.match(panel, /Media player ready/u);
    assert.match(panel, /Test speaker/u);
    assert.match(panel, /api\.testSatelliteMedia/u);
    assert.match(panel, /Room Spotify speaker/u);
    assert.match(panel, /On-device ESP32 speaker \(/u);
    assert.match(panel, /builtInSpotifyBridgeHint\(speakerLabel\)/u);
    assert.match(panel, /LIBRESPOT_MISSING_NOTE/u);
  });
});

describe("media player and room Spotify speaker model", () => {
  it("enables Test speaker only when connected and media_player_ready", () => {
    assert.equal(canTestSatelliteMedia({ connected: true, state: "connected", media_player_ready: true }), true);
    assert.equal(canTestSatelliteMedia({ connected: true, state: "connected", media_player_ready: false }), false);
    assert.equal(canTestSatelliteMedia({ connected: false, state: "disconnected", media_player_ready: true }), false);
    assert.equal(canTestSatelliteMedia({ connected: true, state: "connected" }), false);
  });

  it("derives bridge speaker name from daemon field, room, or satellite name", () => {
    assert.equal(
      bridgeSpeakerName({ name: "Kitchen Sat", room: "Kitchen", spotify_bridge_speaker_name: "Kitchen Speaker" }),
      "Kitchen Speaker",
    );
    assert.equal(bridgeSpeakerName({ name: "Kitchen Sat", room: "Kitchen" }), "Kitchen Speaker");
    assert.equal(bridgeSpeakerName({ name: "Desk Sat", room: null }), "Desk Sat Speaker");
  });

  it("maps room Spotify speaker selection to and from PATCH payloads", () => {
    assert.equal(resolveRoomSpeakerSelection({ spotify_device_id: null, spotify_bridge_enabled: false }), "");
    assert.equal(
      resolveRoomSpeakerSelection({ spotify_device_id: "Kitchen Sonos", spotify_bridge_enabled: false }),
      "Kitchen Sonos",
    );
    assert.equal(
      resolveRoomSpeakerSelection({ spotify_device_id: "Kitchen Sonos", spotify_bridge_enabled: true }),
      SATELLITE_BRIDGE_OPTION,
    );

    assert.deepEqual(buildRoomSpeakerPatch(""), {
      spotify_device_id: null,
      spotify_bridge_enabled: false,
    });
    assert.deepEqual(buildRoomSpeakerPatch(SATELLITE_BRIDGE_OPTION), {
      spotify_device_id: null,
      spotify_bridge_enabled: true,
    });
    assert.deepEqual(buildRoomSpeakerPatch("Kitchen Sonos"), {
      spotify_device_id: "Kitchen Sonos",
      spotify_bridge_enabled: false,
    });
  });

  it("formats built-in Spotify Connect ready hint and fallback librespot_path note", () => {
    assert.equal(
      builtInSpotifyBridgeHint("Office Speaker"),
      'Built-in Spotify Connect receiver ready — select "Office Speaker" in Spotify or ask your hub to play music here.',
    );
    assert.match(LIBRESPOT_MISSING_NOTE, /librespot_path/u);
  });

  it("validates custom Spotify device names safely", () => {
    assert.deepEqual(validateSatelliteSpotifyDevice("  Kitchen Sonos  "), {
      ok: true,
      value: "Kitchen Sonos",
    });
    assert.deepEqual(validateSatelliteSpotifyDevice("   "), { ok: true, value: null });
    assert.equal(validateSatelliteSpotifyDevice("<script>").ok, false);
    assert.equal(validateSatelliteSpotifyDevice("a".repeat(129)).ok, false);
  });
});
