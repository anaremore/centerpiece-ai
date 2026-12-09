import type {
  DiscoveredVoiceSatellite,
  NewVoiceSatellite,
  SatelliteState,
  VoiceSatellite,
  VoiceSatellitePatch,
} from "../api.ts";

export const SATELLITE_DEFAULT_PORT = 6053;
export const SATELLITE_MIN_PORT = 1024;
export const SATELLITE_MAX_PORT = 65535;
export const SATELLITE_PSK_LEN = 44;
export const SATELLITE_MAX_NAME_LEN = 128;
export const SATELLITE_MAX_ROOM_LEN = 64;
export const SATELLITE_MAX_SPOTIFY_DEVICE_LEN = 128;
export const SATELLITE_MAX_COUNT = 16;

/** Sentinel `<select>` value for the opt-in on-device ESP32 `librespot` speaker bridge. */
export const SATELLITE_BRIDGE_OPTION = "__bridge__";

export const REMOTE_SATELLITES_NOTE = "Manage voice satellites from your hub computer.";
export const LIBRESPOT_MISSING_NOTE =
  "Spotify Connect receiver is unavailable in this build. Set [daemon.satellites] librespot_path in config.toml (or install librespot on PATH) to stream Spotify directly to this ESP32 speaker.";

/** Friendly status hint shown when the built-in Spotify Connect bridge is ready. */
export function builtInSpotifyBridgeHint(speakerName: string): string {
  return `Built-in Spotify Connect receiver ready — select "${speakerName}" in Spotify or ask your hub to play music here.`;
}

const BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CONTROL_CHAR = /[\u0000-\u001f\u007f-\u009f]/u;

export type ValidationResult<T> = { ok: true; value: T } | { ok: false; error: string };

/** Paired mobile devices cannot reach loopback-only satellite routes (`404` on `remote_app`). */
export function canManageSatellites(isRemote: boolean): boolean {
  return !isRemote;
}

function trimAscii(raw: string): string {
  return raw.replace(/^[ \t\n\r\f]+|[ \t\n\r\f]+$/gu, "");
}

/**
 * Matches `core_satellites::SatellitePsk::from_base64`:
 * exactly 44 characters of canonical standard base64 (`A-Za-z0-9+/`, one `=`), decoding to 32
 * bytes that are not all zeros (the ESPHome unprovisioned key). Never echoes the input in errors.
 */
export function validateSatellitePsk(raw: string): ValidationResult<string> {
  const encoded = trimAscii(raw);
  if (encoded.length !== SATELLITE_PSK_LEN || !/^[A-Za-z0-9+/]{43}=$/u.test(encoded)) {
    return {
      ok: false,
      error: "Encryption key must be 44 characters of standard base64 (ending with '=').",
    };
  }
  const lastIdx = BASE64_ALPHABET.indexOf(encoded[42]!);
  // 32 bytes = 256 bits; 43 base64 chars = 258 bits, so the trailing 2 padding bits must be 0.
  if (lastIdx < 0 || (lastIdx & 0x03) !== 0) {
    return {
      ok: false,
      error: "Encryption key is not canonical base64. Copy it directly from ESPHome YAML.",
    };
  }
  let anyNonZero = false;
  for (let i = 0; i < 43; i++) {
    const idx = BASE64_ALPHABET.indexOf(encoded[i]!);
    if (idx < 0) {
      return {
        ok: false,
        error: "Encryption key must be 44 characters of standard base64 (ending with '=').",
      };
    }
    if (idx !== 0) anyNonZero = true;
  }
  if (!anyNonZero) {
    return {
      ok: false,
      error: "The all-zero provisioning key is not accepted. Generate a unique encryption key.",
    };
  }
  return { ok: true, value: encoded };
}

function parseIpv4Octets(raw: string): [number, number, number, number] | null {
  const match = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/u.exec(raw);
  if (!match) return null;
  const parts = [Number(match[1]), Number(match[2]), Number(match[3]), Number(match[4])];
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return parts as [number, number, number, number];
}

function parseIpv6Segments(raw: string): number[] | null {
  if (!raw || raw.includes("%") || raw.includes(".")) return null;
  const halves = raw.split("::");
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const pieces = side.split(":");
    const out: number[] = [];
    for (const piece of pieces) {
      if (!/^[0-9a-fA-F]{1,4}$/u.test(piece)) return null;
      out.push(Number.parseInt(piece, 16));
    }
    return out;
  };
  const left = parseSide(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseSide(halves[1]!);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Matches `core_connectors::lan_guard::is_lan_unicast_ip`:
 * RFC 1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`) and IPv6 ULA (`fc00::/7`) only.
 */
export function isLanUnicastIp(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return false;
  const ipv4 = parseIpv4Octets(trimmed);
  if (ipv4) {
    const [a, b] = ipv4;
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  const ipv6 = parseIpv6Segments(trimmed);
  if (ipv6) {
    return (ipv6[0]! & 0xfe00) === 0xfc00;
  }
  return false;
}

/** Validates a satellite LAN IP (strips `[...]` around IPv6 ULA literals). */
export function validateSatelliteHostIp(raw: string): ValidationResult<string> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: "Enter the satellite's private LAN IP address." };
  }
  const bracketed = trimmed.startsWith("[") && trimmed.endsWith("]");
  const candidate = bracketed ? trimmed.slice(1, -1) : trimmed;
  if (bracketed && parseIpv4Octets(candidate)) {
    return { ok: false, error: "Enter an IPv4 address without brackets, e.g. 192.168.1.40." };
  }
  if (!isLanUnicastIp(candidate)) {
    return {
      ok: false,
      error: "Must be a private LAN IP address (e.g. 192.168.1.40, 10.0.0.20, or fd00::1).",
    };
  }
  return { ok: true, value: candidate };
}

/** Validates port (`1024..=65535`); empty input defaults to `6053`. */
export function validateSatellitePort(raw: string | number | undefined): ValidationResult<number> {
  if (raw === undefined) return { ok: true, value: SATELLITE_DEFAULT_PORT };
  if (typeof raw === "number") {
    if (!Number.isInteger(raw) || raw < SATELLITE_MIN_PORT || raw > SATELLITE_MAX_PORT) {
      return { ok: false, error: `Port must be between ${SATELLITE_MIN_PORT} and ${SATELLITE_MAX_PORT}.` };
    }
    return { ok: true, value: raw };
  }
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: SATELLITE_DEFAULT_PORT };
  if (!/^\d{1,5}$/u.test(trimmed)) {
    return { ok: false, error: `Port must be a number between ${SATELLITE_MIN_PORT} and ${SATELLITE_MAX_PORT}.` };
  }
  const port = Number(trimmed);
  if (port < SATELLITE_MIN_PORT || port > SATELLITE_MAX_PORT) {
    return { ok: false, error: `Port must be between ${SATELLITE_MIN_PORT} and ${SATELLITE_MAX_PORT}.` };
  }
  return { ok: true, value: port };
}

/** Matches `core_satellites::registry::normalize_mac` (12 lowercase hex digits). */
export function normalizeSatelliteMac(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length > 17) return null;
  const hex = trimmed.replace(/[:-]/gu, "").toLowerCase();
  return /^[0-9a-f]{12}$/u.test(hex) ? hex : null;
}

/** Formats a normalized 12-hex MAC as `aa:bb:cc:dd:ee:ff` for display. */
export function formatMac(mac: string): string {
  const normalized = normalizeSatelliteMac(mac);
  if (!normalized) return mac;
  return normalized.match(/.{2}/gu)?.join(":") ?? normalized;
}

export function validateSatelliteMac(raw: string): ValidationResult<string> {
  const normalized = normalizeSatelliteMac(raw);
  if (!normalized) {
    return {
      ok: false,
      error: "Enter the satellite's 12-hex MAC address (e.g. AA:BB:CC:DD:EE:FF).",
    };
  }
  return { ok: true, value: normalized };
}

export function validateSatelliteName(raw: string): ValidationResult<string> {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: "Give the satellite a name (e.g. Kitchen Satellite)." };
  }
  if (trimmed.length > SATELLITE_MAX_NAME_LEN || CONTROL_CHAR.test(trimmed)) {
    return {
      ok: false,
      error: `Name must be at most ${SATELLITE_MAX_NAME_LEN} printable characters.`,
    };
  }
  return { ok: true, value: trimmed };
}

/** Matches `core_satellites::registry::valid_room`. Blank input clears the room (`null`). */
export function validateSatelliteRoom(raw: string): ValidationResult<string | null> {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  if ([...trimmed].length > SATELLITE_MAX_ROOM_LEN || CONTROL_CHAR.test(trimmed) || /[<>]/u.test(trimmed)) {
    return {
      ok: false,
      error: `Room must be at most ${SATELLITE_MAX_ROOM_LEN} characters of plain text (no < or >).`,
    };
  }
  return { ok: true, value: trimmed };
}

export interface PairingDraft {
  name: string;
  room: string;
  host_ip: string;
  port: string;
  mac: string;
  psk: string;
}

export type PairingField = keyof PairingDraft;

export function validatePairingForm(
  draft: PairingDraft,
): { ok: true; payload: NewVoiceSatellite } | { ok: false; errors: Partial<Record<PairingField, string>> } {
  const errors: Partial<Record<PairingField, string>> = {};
  const name = validateSatelliteName(draft.name);
  if (!name.ok) errors.name = name.error;
  const room = validateSatelliteRoom(draft.room);
  if (!room.ok) errors.room = room.error;
  const host = validateSatelliteHostIp(draft.host_ip);
  if (!host.ok) errors.host_ip = host.error;
  const port = validateSatellitePort(draft.port);
  if (!port.ok) errors.port = port.error;
  const mac = validateSatelliteMac(draft.mac);
  if (!mac.ok) errors.mac = mac.error;
  const psk = validateSatellitePsk(draft.psk);
  if (!psk.ok) errors.psk = psk.error;

  if (Object.keys(errors).length > 0 || !name.ok || !room.ok || !host.ok || !port.ok || !mac.ok || !psk.ok) {
    return { ok: false, errors };
  }
  return {
    ok: true,
    payload: {
      name: name.value,
      ...(room.value !== null ? { room: room.value } : {}),
      host_ip: host.value,
      port: port.value,
      mac: mac.value,
      psk: psk.value,
    },
  };
}

/** Turns an mDNS instance slug (`kitchen-satellite`) into a readable default name (`Kitchen Satellite`). */
export function humanizeInstanceName(instance: string): string {
  const words = instance
    .trim()
    .split(/[-_\s]+/u)
    .filter(Boolean)
    .map((word) => word[0]!.toUpperCase() + word.slice(1));
  return words.length > 0 ? words.join(" ") : "Voice Satellite";
}

function endpointKey(host: string, port: number): string {
  return `${host.toLowerCase()}:${port}`;
}

/**
 * Filters out discovered devices that are already paired (by normalized MAC or by LAN IP + port)
 * and removes duplicate discovery entries.
 */
export function dedupeDiscoveredSatellites(
  discovered: readonly DiscoveredVoiceSatellite[],
  paired: readonly VoiceSatellite[],
): DiscoveredVoiceSatellite[] {
  const pairedMacs = new Set<string>();
  const pairedEndpoints = new Set<string>();
  for (const sat of paired) {
    const mac = normalizeSatelliteMac(sat.mac);
    if (mac) pairedMacs.add(mac);
    pairedEndpoints.add(endpointKey(sat.host_ip, sat.port));
  }

  const seenMacs = new Set<string>();
  const seenEndpoints = new Set<string>();
  const out: DiscoveredVoiceSatellite[] = [];

  for (const device of discovered) {
    const mac = device.mac ? normalizeSatelliteMac(device.mac) : null;
    const allIps = device.addresses.length > 0 ? device.addresses : [device.host_ip];
    const endpoints = allIps.map((ip) => endpointKey(ip, device.port));

    if (mac && (pairedMacs.has(mac) || seenMacs.has(mac))) continue;
    if (endpoints.some((ep) => pairedEndpoints.has(ep) || seenEndpoints.has(ep))) continue;

    if (mac) seenMacs.add(mac);
    for (const ep of endpoints) seenEndpoints.add(ep);
    out.push(device);
  }
  return out;
}

/**
 * Mineral Color System (#93) status presentation:
 * uses `--lamp` (brass), `--accent` (terracotta), neutral and `--danger` only — never privacy hues
 * (`--local`, `--cloud`, `--ask`).
 */
export type StatusAccent = "lamp" | "accent" | "neutral" | "danger";

export interface SatelliteStatusInfo {
  state: SatelliteState;
  label: string;
  detail: string | null;
  canChime: boolean;
  accent: StatusAccent;
}

export function satelliteStatusInfo(
  sat: Pick<VoiceSatellite, "connected" | "state" | "last_error">,
): SatelliteStatusInfo {
  const state: SatelliteState = sat.state ?? (sat.connected ? "connected" : "disconnected");
  const detail = sat.last_error?.trim() || null;
  switch (state) {
    case "connected":
      return { state, label: "Connected", detail: null, canChime: true, accent: "lamp" };
    case "connecting":
      return { state, label: "Connecting", detail: null, canChime: false, accent: "accent" };
    case "error":
      return {
        state,
        label: "Offline",
        detail: detail ?? "Could not connect to the satellite.",
        canChime: false,
        accent: "danger",
      };
    case "disconnected":
    default:
      return { state: "disconnected", label: "Offline", detail, canChime: false, accent: "neutral" };
  }
}

/** Whether the `[Test speaker]` button (`POST /satellites/:id/test-media`) can run right now. */
export function canTestSatelliteMedia(
  sat: Pick<VoiceSatellite, "connected" | "state" | "media_player_ready">,
): boolean {
  return satelliteStatusInfo(sat).state === "connected" && sat.media_player_ready === true;
}

/** Spotify Connect name advertised by the on-device bridge (`"<Room> Speaker"` or `"<Name> Speaker"`). */
export function bridgeSpeakerName(
  sat: Pick<VoiceSatellite, "name" | "room" | "spotify_bridge_speaker_name">,
): string {
  if (sat.spotify_bridge_speaker_name?.trim()) return sat.spotify_bridge_speaker_name.trim();
  const base = sat.room?.trim() || sat.name.trim() || "Satellite";
  return `${base} Speaker`;
}

/** Current `<select>` value for a satellite's room Spotify speaker picker. */
export function resolveRoomSpeakerSelection(
  sat: Pick<VoiceSatellite, "spotify_device_id" | "spotify_bridge_enabled">,
): string {
  if (sat.spotify_bridge_enabled) return SATELLITE_BRIDGE_OPTION;
  return sat.spotify_device_id?.trim() || "";
}

/** Builds the `PATCH /satellites/:id` body for a room Spotify speaker picker change. */
export function buildRoomSpeakerPatch(selection: string): VoiceSatellitePatch {
  const trimmed = selection.trim();
  if (!trimmed) {
    return { spotify_device_id: null, spotify_bridge_enabled: false };
  }
  if (trimmed === SATELLITE_BRIDGE_OPTION) {
    return { spotify_device_id: null, spotify_bridge_enabled: true };
  }
  return { spotify_device_id: trimmed, spotify_bridge_enabled: false };
}

/** Matches `core_satellites::registry::valid_spotify_device`. Blank clears (`null`). */
export function validateSatelliteSpotifyDevice(raw: string): ValidationResult<string | null> {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  if (
    [...trimmed].length > SATELLITE_MAX_SPOTIFY_DEVICE_LEN ||
    CONTROL_CHAR.test(trimmed) ||
    /[<>]/u.test(trimmed)
  ) {
    return {
      ok: false,
      error: `Speaker name must be at most ${SATELLITE_MAX_SPOTIFY_DEVICE_LEN} printable characters.`,
    };
  }
  return { ok: true, value: trimmed };
}
