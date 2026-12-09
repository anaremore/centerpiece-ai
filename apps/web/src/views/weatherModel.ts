/**
 * Pure validation helpers for the opt-in Weather settings card (Issue #109).
 * Matches the daemon's exact bounds in `core-types::WeatherLocation::validated`.
 */
import type { TemperatureUnit, WeatherLocation } from "../api.ts";

export const MAX_WEATHER_LABEL_CHARS = 80;

export type WeatherValidation =
  | { ok: true; value: WeatherLocation }
  | { ok: false; error: string };

/**
 * Validates user-entered label and coordinate strings before sending to `PUT /setup/settings`.
 * Never uses GPS or IP geolocation; rejects out-of-range, non-finite, empty, or control-char input.
 */
export function validateWeatherInput(
  rawLabel: string,
  rawLat: string,
  rawLon: string,
  units: TemperatureUnit,
): WeatherValidation {
  if (/[\p{Cc}]/u.test(rawLabel)) {
    return { ok: false, error: "Location label must not contain control characters." };
  }
  const label = rawLabel.trim();
  const labelLen = [...label].length;
  if (labelLen === 0 || labelLen > MAX_WEATHER_LABEL_CHARS) {
    return { ok: false, error: `Location label must be 1 to ${MAX_WEATHER_LABEL_CHARS} characters.` };
  }
  const latTrim = rawLat.trim();
  const lonTrim = rawLon.trim();
  if (latTrim === "" || lonTrim === "") {
    return { ok: false, error: "Enter both latitude and longitude, or pick a city from search." };
  }
  const latitude = Number(latTrim);
  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90) {
    return { ok: false, error: "Latitude must be a number between -90 and 90." };
  }
  const longitude = Number(lonTrim);
  if (!Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    return { ok: false, error: "Longitude must be a number between -180 and 180." };
  }
  return {
    ok: true,
    value: {
      label,
      latitude: Object.is(latitude, -0) ? 0 : latitude,
      longitude: Object.is(longitude, -0) ? 0 : longitude,
      units: units === "celsius" ? "celsius" : "fahrenheit",
    },
  };
}

/** Formats a saved coordinate cleanly for display or editing (up to 4 decimals). */
export function formatCoord(value: number): string {
  if (!Number.isFinite(value)) return "";
  return Number(value.toFixed(4)).toString();
}
