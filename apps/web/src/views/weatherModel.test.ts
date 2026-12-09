import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { formatCoord, MAX_WEATHER_LABEL_CHARS, validateWeatherInput } from "./weatherModel.ts";

describe("weather location settings model (Issue #109)", () => {
  it("validates coordinates, units, and trimmed labels within bounds", () => {
    const ok = validateWeatherInput("  Austin, Texas  ", "30.2672", "-97.7431", "fahrenheit");
    assert.deepEqual(ok, {
      ok: true,
      value: {
        label: "Austin, Texas",
        latitude: 30.2672,
        longitude: -97.7431,
        units: "fahrenheit",
      },
    });

    const zero = validateWeatherInput("Null Island", "-0", "-0", "celsius");
    assert.equal(zero.ok, true);
    if (zero.ok) {
      assert.equal(Object.is(zero.value.latitude, -0), false);
      assert.equal(Object.is(zero.value.longitude, -0), false);
      assert.equal(zero.value.units, "celsius");
    }

    assert.equal(formatCoord(30.26715), "30.2672");
    assert.equal(formatCoord(Number.NaN), "");
  });

  it("refuses out-of-range coordinates, empty/long labels, and control characters", () => {
    for (const [label, lat, lon] of [
      ["", "30", "-97"],
      ["   ", "30", "-97"],
      ["Austin\nTX", "30", "-97"],
      ["a".repeat(MAX_WEATHER_LABEL_CHARS + 1), "30", "-97"],
      ["Austin", "", "-97"],
      ["Austin", "91", "-97"],
      ["Austin", "-90.1", "-97"],
      ["Austin", "NaN", "-97"],
      ["Austin", "30", "181"],
      ["Austin", "30", "-180.5"],
      ["Austin", "30", "Infinity"],
    ] as const) {
      assert.equal(
        validateWeatherInput(label, lat, lon, "fahrenheit").ok,
        false,
        `expected invalid: ${label} (${lat}, ${lon})`,
      );
    }
  });

  it("keeps WeatherSettingsCard loopback-only with no geolocation API, raw HTML, or hardcoded brand", () => {
    const tsx = readFileSync(new URL("./setup/WeatherSettingsCard.tsx", import.meta.url), "utf8");
    assert.match(tsx, /useRemote\(\)\.mode === "remote"/u);
    assert.doesNotMatch(tsx, /navigator\.geolocation|dangerouslySetInnerHTML|innerHTML|centerpiece/iu);
  });
});
