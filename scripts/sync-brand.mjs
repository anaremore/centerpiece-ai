#!/usr/bin/env node
/**
 * Writes `apps/mobile/brand.generated.json` from `brand.toml`, so the Capacitor shell takes its
 * bundle id, name and slug from the single source of truth and never repeats them.
 *
 * `brand.toml` holds one `[brand]` table of `key = "string"` lines. This reads exactly that and
 * refuses anything else, so it needs no TOML library (the mobile app has no runtime dependencies).
 *
 *   node scripts/sync-brand.mjs            # writes apps/mobile/brand.generated.json
 *   node scripts/sync-brand.mjs --check    # fails if the generated file is missing or stale
 */

import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = new URL("../", import.meta.url);
export const BRAND_TOML = fileURLToPath(new URL("brand.toml", ROOT));
export const GENERATED = fileURLToPath(new URL("apps/mobile/brand.generated.json", ROOT));

/** The keys the mobile shell uses. */
export const MOBILE_KEYS = ["display_name", "slug", "bundle_id", "tagline"];

/** Reverse-DNS id that both App Store Connect and the Android application id accept. */
const BUNDLE_ID = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
const SLUG = /^[a-z][a-z0-9-]*$/;

/** Parses the `[brand]` table. Throws on anything that is not a plain string assignment. */
export function parseBrandToml(text) {
  const brand = {};
  let table = null;
  text.split(/\r?\n/).forEach((raw, index) => {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) return;
    const header = /^\[([A-Za-z0-9_]+)\]$/.exec(line);
    if (header) {
      table = header[1];
      return;
    }
    const assignment = /^([A-Za-z0-9_]+)\s*=\s*"((?:[^"\\]|\\["\\])*)"\s*(?:#.*)?$/.exec(line);
    if (!assignment) throw new Error(`brand.toml line ${index + 1}: expected key = "value"`);
    if (table !== "brand") return;
    const [, key, value] = assignment;
    if (Object.hasOwn(brand, key)) throw new Error(`brand.toml: duplicate key ${key}`);
    brand[key] = value.replace(/\\(["\\])/g, "$1");
  });
  return brand;
}

/** The mobile subset, validated. */
export function mobileBrand(brand) {
  const out = {};
  for (const key of MOBILE_KEYS) {
    const value = brand[key];
    if (typeof value !== "string" || value.trim() === "") {
      throw new Error(`brand.toml: [brand].${key} is required`);
    }
    out[key] = value;
  }
  if (!BUNDLE_ID.test(out.bundle_id)) throw new Error("brand.toml: bundle_id is not a reverse-DNS id");
  if (!SLUG.test(out.slug)) throw new Error("brand.toml: slug must be lowercase letters, digits and -");
  return out;
}

export function generatedJson(tomlText) {
  return `${JSON.stringify(mobileBrand(parseBrandToml(tomlText)), null, 2)}\n`;
}

function main(argv) {
  const json = generatedJson(readFileSync(BRAND_TOML, "utf8"));
  if (argv.includes("--check")) {
    let current = null;
    try {
      current = readFileSync(GENERATED, "utf8");
    } catch {
      // Reported below.
    }
    if (current !== json) {
      console.error("apps/mobile/brand.generated.json is stale; run `node scripts/sync-brand.mjs`.");
      process.exit(1);
    }
    return;
  }
  writeFileSync(GENERATED, json);
  console.log("wrote apps/mobile/brand.generated.json");
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) main(process.argv.slice(2));
