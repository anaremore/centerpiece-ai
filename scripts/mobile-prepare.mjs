#!/usr/bin/env node
/**
 * Checks that the phone companion is ready for `npm run cap:sync`:
 * 1. `apps/web/dist` holds a production build that includes the native entry chunk (the shell
 *    serves it; a build from before the native entry existed would boot no companion);
 * 2. `brand.generated.json` is regenerated from `brand.toml`;
 * 3. `packages/mobile-bridge` and `apps/mobile` typecheck and pass their tests.
 *
 *   node scripts/mobile-prepare.mjs      # or: npm --prefix apps/mobile run prepare:native
 *
 * It builds nothing and installs nothing; run `npm --prefix apps/web run build` first.
 */

import { spawnSync } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../", import.meta.url));
const DIST = fileURLToPath(new URL("../apps/web/dist/", import.meta.url));

function fail(message) {
  console.error(`mobile-prepare: ${message}`);
  process.exit(1);
}

function checkWebBuild() {
  if (!existsSync(`${DIST}index.html`)) {
    fail("apps/web/dist/index.html is missing; run `npm --prefix apps/web run build` first.");
  }
  const assets = existsSync(`${DIST}assets`) ? readdirSync(`${DIST}assets`) : [];
  if (!assets.some((name) => /^nativeEntry-.*\.js$/.test(name))) {
    fail("apps/web/dist has no nativeEntry chunk (stale build); run `npm --prefix apps/web run build` again.");
  }
  console.log("mobile-prepare: apps/web/dist ok");
}

/** Runs a fixed command from the repo root; stops at the first failure. */
function run(label, command, args) {
  console.log(`mobile-prepare: ${label}`);
  const result =
    command === "npm" && process.env.npm_execpath
      ? spawnSync(process.execPath, [process.env.npm_execpath, ...args], { cwd: ROOT, stdio: "inherit" })
      : spawnSync(command === "npm" && process.platform === "win32" ? "npm.cmd" : command, args, {
          cwd: ROOT,
          stdio: "inherit",
        });
  if (result.status !== 0) fail(`${label} failed`);
}

checkWebBuild();
run("sync brand", process.execPath, ["scripts/sync-brand.mjs"]);
run("mobile-bridge typecheck", "npm", ["--prefix", "packages/mobile-bridge", "run", "typecheck"]);
run("mobile-bridge tests", "npm", ["--prefix", "packages/mobile-bridge", "test"]);
run("mobile typecheck", "npm", ["--prefix", "apps/mobile", "run", "typecheck"]);
run("mobile tests", "npm", ["--prefix", "apps/mobile", "test"]);
console.log("mobile-prepare: ready for `npm --prefix apps/mobile run cap:sync`");
