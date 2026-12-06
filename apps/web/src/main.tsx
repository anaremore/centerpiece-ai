// First, so that a pairing secret leaves the address bar before any other module runs or fetches.
import "./relay/fragment";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { boot } from "./boot";
import "./index.css";

// Web, PWA and desktop: renders now, no mobile code loaded. iOS/Android shell: the companion
// registers the native key store first, then renders (`boot.ts`).
void boot({
  win: typeof window === "undefined" ? undefined : window,
  render: () =>
    createRoot(document.getElementById("root")!).render(
      <StrictMode>
        <App />
      </StrictMode>,
    ),
  loadNative: () => import("./mobile/nativeEntry"),
}).catch(() => undefined);
