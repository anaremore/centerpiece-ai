/**
 * Capacitor shell around the web app's production build. Every name comes from `brand.toml` via
 * `brand.generated.json` (`node ../../scripts/sync-brand.mjs`); nothing here names the product.
 *
 * The WebView origin is `https://localhost` on Android and `capacitor://localhost` on iOS (WKWebView
 * cannot serve the bundle under `https`). The web app treats both as a paired device over the E2EE
 * relay, never as the loopback daemon (`apps/web/src/relay/runtime.ts`).
 */

import { readFileSync } from "node:fs";
import type { CapacitorConfig } from "@capacitor/cli";

interface MobileBrand {
  display_name: string;
  slug: string;
  bundle_id: string;
  tagline: string;
}

function loadBrand(): MobileBrand {
  const file = new URL("./brand.generated.json", import.meta.url);
  try {
    return JSON.parse(readFileSync(file, "utf8")) as MobileBrand;
  } catch {
    throw new Error("brand.generated.json is missing; run `node ../../scripts/sync-brand.mjs`.");
  }
}

const brand = loadBrand();

const config: CapacitorConfig = {
  appId: brand.bundle_id,
  appName: brand.display_name,
  webDir: "../web/dist",
  // Plugin calls (and so Keychain values) are never written to the system log, debug builds included.
  loggingBehavior: "none",
  server: {
    androidScheme: "https",
    iosScheme: "capacitor",
    cleartext: false,
    // The app only ever shows its own bundle; the relay is reached over wss://, not navigation.
    allowNavigation: [],
  },
  ios: {
    allowsLinkPreview: false,
    webContentsDebuggingEnabled: false,
  },
  android: {
    allowMixedContent: false,
    webContentsDebuggingEnabled: false,
  },
  plugins: {
    // Capacitor 8 has no `android.adjustMarginsForEdgeToEdge` (that was Capacitor 7); SystemBars
    // replaces it. On Android 15+ edge-to-edge, "css" pads the WebView natively on WebViews before
    // Chromium 140 and injects `--safe-area-inset-*` (used by `apps/web/src/index.css`) everywhere,
    // so the app never draws under the status bar or the gesture bar.
    SystemBars: {
      insetsHandling: "css",
      // `apps/web/index.html` is `viewport-fit=cover`; saying so up front avoids a layout jump.
      initialViewportFitValueHint: "cover",
    },
  },
};

export default config;
