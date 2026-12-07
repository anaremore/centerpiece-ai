/**
 * Issue #71: the system share sheet (Web Share API) and a client-side file download. The browser
 * parts are passed in, so `node --test` checks the logic without a DOM.
 */

/** What Share hands the sheet. Text only: no files and no URL of ours. */
export interface ShareTextData {
  title?: string;
  text: string;
}

/** The parts of `navigator` that sharing reads. */
export interface ShareNavigator {
  share?: (data: ShareTextData) => Promise<void>;
  canShare?: (data: ShareTextData) => boolean;
}

interface CapacitorSharePlugin {
  share?: (data: ShareTextData) => Promise<unknown>;
}

function capacitorSharePlugin(): CapacitorSharePlugin | undefined {
  const cap = (globalThis as { Capacitor?: { Plugins?: { Share?: CapacitorSharePlugin } } }).Capacitor;
  const plugin = cap?.Plugins?.Share;
  return typeof plugin?.share === "function" ? plugin : undefined;
}

function defaultNavigator(): ShareNavigator | undefined {
  const plugin = capacitorSharePlugin();
  if (plugin?.share) {
    const nativeShare = plugin.share.bind(plugin);
    return {
      share: async (payload) => {
        try {
          await nativeShare(payload);
        } catch (cause) {
          const msg = String((cause as { message?: unknown } | null)?.message ?? "");
          if (/cancel/i.test(msg)) {
            const abort = new Error("Share canceled");
            abort.name = "AbortError";
            throw abort;
          }
          throw cause;
        }
      },
    };
  }
  return typeof navigator === "undefined" ? undefined : (navigator as ShareNavigator);
}

/** Whether this browser has a share sheet. No Share button without one. */
export function canNativeShare(nav: ShareNavigator | undefined = defaultNavigator()): boolean {
  return typeof nav?.share === "function";
}

/**
 * Opens the share sheet with `data`. Must run inside the click that asked for it (browsers require
 * a user gesture), so nothing is awaited first. `true` once shared; `false` when there is no share
 * sheet, the browser refuses this data, or the user closed the sheet (`AbortError`), none of which
 * is an error. Anything else (e.g. `NotAllowedError`) is thrown.
 */
export async function shareText(
  data: ShareTextData,
  nav: ShareNavigator | undefined = defaultNavigator(),
): Promise<boolean> {
  if (!nav || typeof nav.share !== "function") return false;
  const payload: ShareTextData = data.title ? { title: data.title, text: data.text } : { text: data.text };
  if (typeof nav.canShare === "function" && !nav.canShare(payload)) return false;
  try {
    await nav.share(payload);
    return true;
  } catch (cause) {
    if ((cause as { name?: unknown } | null)?.name === "AbortError") return false;
    throw cause;
  }
}

/** The browser parts a download uses. */
export interface DownloadEnv {
  createObjectURL: (blob: Blob) => string;
  revokeObjectURL: (url: string) => void;
  /** Clicks a hidden `<a download>` for `url`, then removes it. */
  clickLink: (url: string, fileName: string) => void;
  /** Runs `fn` later (the object URL must outlive the click that starts the download). */
  later: (fn: () => void, ms: number) => void;
}

/** How long an object URL lives after its download started. */
export const REVOKE_AFTER_MS = 10_000;

function browserDownloadEnv(): DownloadEnv {
  return {
    createObjectURL: (blob) => URL.createObjectURL(blob),
    revokeObjectURL: (url) => URL.revokeObjectURL(url),
    clickLink: (url, fileName) => {
      const link = document.createElement("a");
      link.href = url;
      link.download = fileName;
      link.rel = "noopener";
      link.style.display = "none";
      document.body.append(link);
      try {
        link.click();
      } finally {
        link.remove();
      }
    },
    later: (fn, ms) => void setTimeout(fn, ms),
  };
}

/**
 * Saves `text` as a file named `fileName`, entirely in the browser (a `Blob` object URL, nothing
 * uploaded). The object URL is always revoked, even when the click throws.
 */
export function downloadText(
  fileName: string,
  text: string,
  type = "text/markdown;charset=utf-8",
  env: DownloadEnv = browserDownloadEnv(),
): void {
  const url = env.createObjectURL(new Blob([text], { type }));
  try {
    env.clickLink(url, fileName);
  } finally {
    env.later(() => env.revokeObjectURL(url), REVOKE_AFTER_MS);
  }
}
