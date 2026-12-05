// Builds crates/core-e2ee-wasm for the browser into public/e2ee, where src/relay/e2ee.ts loads it.
// Needs the wasm32-unknown-unknown target and a wasm-bindgen CLI of the same version as the
// `wasm-bindgen` crate in Cargo.lock. Without its output the app still builds; only remote pairing
// is then unavailable, and the pairing view says so.
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { join } from "node:path";

const root = fileURLToPath(new URL("../../../", import.meta.url));
const targetDir = process.env.CARGO_TARGET_DIR ?? join(root, "target");
const run = (command, args) => execFileSync(command, args, { cwd: root, stdio: "inherit" });

run("cargo", [
  "build",
  "--locked",
  "--release",
  "-p",
  "core-e2ee-wasm",
  "--target",
  "wasm32-unknown-unknown",
  "--target-dir",
  targetDir,
]);
run("wasm-bindgen", [
  "--target",
  "web",
  "--no-typescript",
  "--out-dir",
  join(root, "apps", "web", "public", "e2ee"),
  join(targetDir, "wasm32-unknown-unknown", "release", "core_e2ee_wasm.wasm"),
]);
