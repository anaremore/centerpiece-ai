/**
 * Dark / Light / System appearance. The choice lives in `localStorage` under `cp.theme`; an
 * explicit choice sets `data-theme` on `<html>`, and "System" removes it so the
 * `prefers-color-scheme` media query in `index.css` decides.
 *
 * Pure apart from the default storage and root, which tests replace.
 */

export type ThemeChoice = "dark" | "light" | "system";

export const THEME_KEY = "cp.theme";
export const THEMES: readonly ThemeChoice[] = ["dark", "light", "system"];
export const themeLabel: Record<ThemeChoice, string> = {
  dark: "Dark",
  light: "Light",
  system: "System",
};

type Reader = Pick<Storage, "getItem">;
type Writer = Pick<Storage, "setItem">;
type Root = Pick<Element, "setAttribute" | "removeAttribute">;
/** A `<meta name="theme-color">`: its `media` says which system scheme it is for. */
type ThemeMeta = Pick<Element, "getAttribute" | "setAttribute">;

/**
 * Issue #82: the page colour (`--bg` in `index.css`) of each scheme, for the browser and OS chrome
 * (`<meta name="theme-color">`, the web app manifest). Tests keep the three in step.
 */
export const THEME_COLOR = { dark: "#111110", light: "#f6f5f1" } as const;

function defaultStorage(): Storage | undefined {
  try {
    return globalThis.localStorage;
  } catch {
    // Storage can throw outright when site data is blocked.
    return undefined;
  }
}

/** Anything unknown, including a missing value, is "system". */
export function parseTheme(raw: unknown): ThemeChoice {
  return raw === "dark" || raw === "light" ? raw : "system";
}

/** Dark → Light → System → Dark. */
export function nextTheme(current: ThemeChoice): ThemeChoice {
  return THEMES[(THEMES.indexOf(current) + 1) % THEMES.length] ?? "system";
}

export function readTheme(storage: Reader | undefined = defaultStorage()): ThemeChoice {
  try {
    return parseTheme(storage?.getItem(THEME_KEY));
  } catch {
    return "system";
  }
}

export function saveTheme(choice: ThemeChoice, storage: Writer | undefined = defaultStorage()) {
  try {
    storage?.setItem(THEME_KEY, choice);
  } catch {
    // Private browsing or quota errors: the choice holds for this page only.
  }
}

export function applyTheme(
  choice: ThemeChoice,
  root: Root | undefined = globalThis.document?.documentElement,
  metas: Iterable<ThemeMeta> = globalThis.document?.querySelectorAll('meta[name="theme-color"]') ?? [],
) {
  if (root) {
    if (choice === "system") root.removeAttribute("data-theme");
    else root.setAttribute("data-theme", choice);
  }
  syncThemeColor(choice, metas);
}

/**
 * Issue #82: points every `<meta name="theme-color">` at the chosen scheme's page colour, so the
 * status bar and title bar match an explicit Dark or Light whatever the system says. "System"
 * gives each tag back the colour of the scheme its `media` names.
 */
export function syncThemeColor(choice: ThemeChoice, metas: Iterable<ThemeMeta>) {
  for (const meta of metas) {
    const scheme =
      choice === "system"
        ? (meta.getAttribute("media") ?? "").includes("light")
          ? "light"
          : "dark"
        : choice;
    meta.setAttribute("content", THEME_COLOR[scheme]);
  }
}

/** Saves and applies the choice after `current`, and returns it. */
export function cycleTheme(current: ThemeChoice): ThemeChoice {
  const next = nextTheme(current);
  saveTheme(next);
  applyTheme(next);
  return next;
}
