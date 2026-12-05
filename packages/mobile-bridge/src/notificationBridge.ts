/**
 * Android notification ingest (`NotificationListenerService`): posted notifications in,
 * companion `notification` items out, for the apps the user picked and nothing else.
 *
 * Default deny: a notification is dropped unless its package is in `allowedPackages`. Even then,
 * as defense in depth, it is dropped when it is
 * - from a password manager or authenticator (`SENSITIVE_PACKAGES`, matched with sub-packages),
 * - in a system category (`alarm`, `transport`, `service`, `call`, `navigation`, `progress`,
 *   `sys`, `stopwatch`, `status`, `err`),
 * - secret on the lock screen (`VISIBILITY_SECRET`), redacted or flagged as sensitive content,
 * - ongoing or a group summary (state, not messages),
 * - or anything in its title or text looks like a one-time code or 2FA prompt (`looksLikeOtp`).
 * Drop reasons are codes only; notification text is never logged.
 */

import type { CompanionDomain, NotificationItem } from "./wire.ts";
import {
  COMPANION_DOMAINS,
  MAX_APP_CHARS,
  MAX_TEXT_CHARS,
  MAX_TITLE_CHARS,
  cleanText,
  isEmittableTime,
  sha256Hex,
  toRfc3339,
} from "./wire.ts";

/** A posted notification as the Android shim reports it. */
export interface AndroidNotification {
  packageName: string;
  /** `StatusBarNotification.getKey()`. */
  key: string;
  /** `StatusBarNotification.getPostTime()`, epoch ms. */
  postTime: number;
  /** The app's label, if the shim resolved it. */
  appLabel?: string | null;
  /** `Notification.category`. */
  category?: string | null;
  /** `EXTRA_TITLE`. */
  title?: string | null;
  /** `EXTRA_TEXT`. */
  text?: string | null;
  /** `EXTRA_BIG_TEXT`, preferred over `text` when present. */
  bigText?: string | null;
  /** `EXTRA_SUB_TEXT`. Checked for codes, never sent. */
  subText?: string | null;
  /** `Notification.visibility`: `VISIBILITY_SECRET` is -1. */
  visibility?: number | null;
  /** Android 15+ sensitive-content flag (OTPs the system itself redacts). */
  hasSensitiveContent?: boolean | null;
  /** The shim saw the content already redacted. */
  isRedacted?: boolean | null;
  isOngoing?: boolean | null;
  isGroupSummary?: boolean | null;
}

export interface NotificationBridgeOptions {
  /** The only packages whose notifications may be ingested. Empty means none. */
  allowedPackages: ReadonlySet<string>;
  /** This app's own package, never ingested. */
  selfPackage?: string;
  /** More packages to always drop, on top of `SENSITIVE_PACKAGES`. */
  blockedPackages?: ReadonlySet<string>;
  /** Domain to file items under; the daemon defaults to `activity`. */
  domain?: CompanionDomain;
}

export const VISIBILITY_SECRET = -1;

/** Password managers and authenticators. A package or any sub-package of it is dropped. */
export const SENSITIVE_PACKAGES: ReadonlySet<string> = new Set([
  // Password managers
  "com.agilebits.onepassword",
  "com.onepassword.android",
  "com.x8bit.bitwarden",
  "com.bitwarden.authenticator",
  "com.lastpass.lpandroid",
  "com.dashlane",
  "com.callpod.android_apps.keeper",
  "io.enpass.app",
  "com.nordpass.android.app.password.manager",
  "proton.android.pass",
  "me.proton.android.pass",
  "keepass2android.keepass2android",
  "keepass2android.keepass2android_nonet",
  "com.kunzisoft.keepass.free",
  "com.kunzisoft.keepass.libre",
  "com.google.android.apps.passwordmanager",
  "com.roboform.android",
  // Authenticators
  "com.google.android.apps.authenticator2",
  "com.authy.authy",
  "com.azure.authenticator",
  "com.duosecurity.duomobile",
  "com.okta.android.auth",
  "com.beemdevelopment.aegis",
  "org.fedorahosted.freeotp",
  "org.liberty.android.freeotpplus",
  "com.yubico.yubioath",
  "com.lastpass.authenticator",
  "com.salesforce.authenticator",
  "com.symantec.mobile.idsafe",
  "com.twofasapp",
  "com.entrust.identityGuard.mobile",
  // Account-security prompts ("Is it you trying to sign in?")
  "com.google.android.gms",
]);

/** System categories that carry state or controls, not messages (`Notification.CATEGORY_*`). */
export const BLOCKED_CATEGORIES: ReadonlySet<string> = new Set([
  "alarm",
  "transport",
  "service",
  "call",
  "navigation",
  "progress",
  "sys",
  "stopwatch",
  "status",
  "err",
]);

export type NotificationDropReason =
  | "not_allowlisted"
  | "sensitive_app"
  | "self"
  | "blocked_category"
  | "secret_or_redacted"
  | "ongoing"
  | "bad_package"
  | "bad_time"
  | "empty"
  | "otp";

export type NotificationResult =
  | { ok: true; item: NotificationItem }
  | { ok: false; reason: NotificationDropReason };

const PACKAGE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;

function inPackageSet(set: ReadonlySet<string>, pkg: string): boolean {
  if (set.has(pkg)) return true;
  // Sub-packages (`com.x8bit.bitwarden.beta`) belong to their parent.
  let dot = pkg.lastIndexOf(".");
  while (dot > 0) {
    if (set.has(pkg.slice(0, dot))) return true;
    dot = pkg.lastIndexOf(".", dot - 1);
  }
  return false;
}

/** Zero-width and bidi formatting characters used to split words past a filter. */
const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/gu;

/** Phrases that mark a one-time code, 2FA prompt or "don't share" warning. */
const OTP_PHRASES: readonly RegExp[] = [
  /verification/,
  /verify\s*code/,
  /one[\s-]*time\s*(pass\s*(word|code)?|code|pin|login|link|key)/,
  /\botp\b/,
  /\b[23]fa\b/,
  /\bmfa\b/,
  /\btotp\b/,
  /(two|2)[\s-]*(factor|step)/,
  /multi[\s-]*factor/,
  /security\s*(code|key|pin)/,
  /(log[\s-]*in|sign[\s-]*in|signin|auth(entication|orization)?|access|confirmation|activation|pass|pin|single[\s-]*use|temporary)\s*code/,
  /\bpass\s*code\b/,
  /your\s*code/,
  /code\s*(is|:)/,
  /(do\s*not|don'?t|never)\s*share/,
  /is\s*it\s*you\b/,
  /\bg-\d{4,8}\b/,
  // Spanish, Portuguese, French, German, Italian, Dutch, Russian, Chinese, Japanese, Korean
  /c[oó]digo/,
  /code\s*(de\s*)?(v[ée]rification|s[ée]curit[ée]|confirmation)/,
  /(best[äa]tigungs|sicherheits|verifizierungs|anmelde)code/,
  /codice\s*(di\s*)?(verifica|sicurezza)/,
  /verificatiecode|beveiligingscode/,
  /код/,
  /验证码|驗證碼|校验码|动态码|動態碼/,
  /認証|確認コード|ワンタイム/,
  /인증/,
];

/** A standalone 4–8 digit code, also as `123 456` or `123-456`. */
const DIGIT_CODE = /(?<![\d.,])(\d{4,8}|\d{3}[\s-]\d{3}|\d{4}[\s-]\d{4})(?![\d.,])/;
/** Words that make a nearby code a login code. */
const CODE_CUES = /code|pin\b|log[\s-]*in|sign[\s-]*in|verif|confirm|password|token|auth|expire|valid\s*for|security|account/;

/**
 * Whether `text` looks like it carries a one-time code or 2FA prompt. Deliberately broad: a
 * missed code would put a live credential into memory, a false positive only skips one item.
 */
export function looksLikeOtp(text: string): boolean {
  const t = text.normalize("NFKC").replace(INVISIBLE, "").toLowerCase();
  if (t.length === 0) return false;
  if (OTP_PHRASES.some((re) => re.test(t))) return true;
  if (DIGIT_CODE.test(t)) {
    if (CODE_CUES.test(t)) return true;
    // Little more than a code on its own ("482913", "Code 4829 13").
    if (t.replace(/[\d\s\-:.,!#()]/g, "").length <= 12) return true;
  }
  return false;
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** Maps one posted notification to a wire item, or says why it was dropped. */
export async function mapNotification(
  n: AndroidNotification,
  options: NotificationBridgeOptions,
  now: number,
): Promise<NotificationResult> {
  const pkg = str(n.packageName);
  if (!PACKAGE.test(pkg) || pkg.length > 255) return { ok: false, reason: "bad_package" };
  // Default deny comes first: nothing else about an app the user did not pick is looked at.
  if (!options.allowedPackages.has(pkg)) return { ok: false, reason: "not_allowlisted" };
  if (pkg === options.selfPackage) return { ok: false, reason: "self" };
  if (inPackageSet(SENSITIVE_PACKAGES, pkg) || (options.blockedPackages && inPackageSet(options.blockedPackages, pkg))) {
    return { ok: false, reason: "sensitive_app" };
  }
  const category = str(n.category).toLowerCase();
  if (BLOCKED_CATEGORIES.has(category)) return { ok: false, reason: "blocked_category" };
  if (n.visibility === VISIBILITY_SECRET || n.hasSensitiveContent === true || n.isRedacted === true) {
    return { ok: false, reason: "secret_or_redacted" };
  }
  if (n.isOngoing === true || n.isGroupSummary === true) return { ok: false, reason: "ongoing" };
  if (typeof n.postTime !== "number" || !isEmittableTime(n.postTime, now)) return { ok: false, reason: "bad_time" };
  const postedAt = toRfc3339(n.postTime);
  if (postedAt === null) return { ok: false, reason: "bad_time" };

  // Codes are looked for in everything the notification carries, before anything is cut.
  const raw = [str(n.title), str(n.text), str(n.bigText), str(n.subText), str(n.appLabel)];
  if (raw.some(looksLikeOtp) || looksLikeOtp(raw.join("\n"))) return { ok: false, reason: "otp" };

  const body = str(n.bigText).trim().length > 0 ? str(n.bigText) : str(n.text);
  const text = cleanText(body.trim(), MAX_TEXT_CHARS).trim();
  const title = cleanText(str(n.title).trim(), MAX_TITLE_CHARS, true).trim();
  const label = cleanText(str(n.appLabel).trim(), MAX_APP_CHARS, true).trim();
  const app = label.length > 0 ? label : cleanText(pkg, MAX_APP_CHARS, true);
  if (text.length === 0) return { ok: false, reason: "empty" };
  // A cut can make a code out of what was not one; check what is actually sent too.
  if (looksLikeOtp(`${title}\n${text}`)) return { ok: false, reason: "otp" };

  const hash = await sha256Hex("notification", pkg, str(n.key), String(n.postTime));
  const item: NotificationItem = {
    kind: "notification",
    external_id: `notif:${hash.slice(0, 32)}`,
    app,
    text,
    posted_at: postedAt,
  };
  if (title.length > 0) item.title = title;
  if (options.domain !== undefined) {
    if (!(COMPANION_DOMAINS as readonly string[]).includes(options.domain)) throw new RangeError("unknown domain");
    item.domain = options.domain;
  }
  return { ok: true, item };
}
