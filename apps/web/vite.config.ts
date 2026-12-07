import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { parse } from "smol-toml";
import { defineConfig, type Plugin } from "vite";
import { type BundleItem, checkBundleBudget, formatReport } from "./src/bundleBudget.ts";
import { THEME_COLOR } from "./src/theme.ts";

const brandFile = fileURLToPath(new URL("../../brand.toml", import.meta.url));
const { brand } = parse(readFileSync(brandFile, "utf8")) as {
  brand: Record<"display_name" | "slug" | "daemon_name" | "tagline" | "bundle_id", string>;
};

// Vite exposes VITE_* variables as import.meta.env.* and as %NAME% in index.html.
Object.assign(process.env, {
  VITE_APP_NAME: brand.display_name,
  VITE_SLUG: brand.slug,
  VITE_DAEMON_NAME: brand.daemon_name,
  VITE_TAGLINE: brand.tagline,
  // The phone companion drops its own app's notifications by this id.
  VITE_BUNDLE_ID: brand.bundle_id,
});

/** Writes the web app manifest from brand.toml, so that no static file repeats the name. */
function brandedManifest(): Plugin {
  const fileName = "manifest.webmanifest";
  const source = JSON.stringify({
    name: brand.display_name,
    short_name: brand.display_name,
    description: brand.tagline,
    start_url: "/",
    display: "standalone",
    background_color: THEME_COLOR.dark,
    theme_color: THEME_COLOR.dark,
    icons: [
      { src: "/icon.svg", sizes: "any", type: "image/svg+xml", purpose: "any" },
    ],
  });
  return {
    name: "branded-manifest",
    apply: "build",
    generateBundle() {
      this.emitFile({ type: "asset", fileName, source });
    },
    transformIndexHtml: () => [
      { tag: "link", attrs: { rel: "manifest", href: `/${fileName}` }, injectTo: "head" },
    ],
  };
}

/**
 * Fails the build when the first paint (entry JS, its static imports and their CSS) grows past
 * the gzip budget. Lazy chunks are free: that is where new weight belongs.
 */
function bundleBudget(): Plugin {
  return {
    name: "core-bundle-budget",
    apply: "build",
    generateBundle: {
      // Last: Vite still rewrites the entry in this hook (its preload map), so measure the bytes
      // that reach the disk. Throwing here fails the build before anything is written.
      order: "post",
      handler(_options, bundle) {
        const report = checkBundleBudget(bundle as unknown as Record<string, BundleItem>);
        this.info(`core bundle budget ok: ${formatReport(report)}`);
      },
    },
  };
}

// `localhost`, not `127.0.0.1`: the daemon accepts its session cookie on its canonical origin only.
const daemon = process.env.DAEMON_URL ?? "http://localhost:8420";

export default defineConfig({
  plugins: [react(), tailwindcss(), brandedManifest(), bundleBudget()],
  build: {
    // The daemon's content security policy allows no data: fonts.
    assetsInlineLimit: 0,
  },
  server: {
    host: "127.0.0.1",
    proxy: {
      "/api": {
        target: daemon,
        changeOrigin: true,
        configure(proxy) {
          // The daemon accepts its own origin only. Requests from any other page keep theirs.
          proxy.on("proxyReq", (proxied, request) => {
            if (request.headers.origin === `http://${request.headers.host}`) {
              proxied.setHeader("origin", daemon);
            }
          });
        },
      },
    },
  },
});
