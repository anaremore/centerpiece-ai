import type { ChatAttachmentInput } from "./attachments.ts";
import type {
  DoctorCheck,
  DoctorReport,
  DoctorStatus,
  DoctorSummary,
} from "./views/doctorModel.ts";
import { CSRF_HEADERS, currentEpoch, markSignedOut } from "./session";
import type { TurnStatus } from "./streamStore";
import type { RelayState } from "./relayUrl";
import {
  openTauriChannel,
  streamTauriChat,
  type TauriChannelHandle,
  type TauriChannelInternals,
} from "./tauriChannel";
import {
  ApiError,
  type AudioSource,
  fetchMediaBlobOver,
  fetchVaultPhotoBlobOver,
  readSse,
  responseError,
  type SpeakReplyOptions,
  speakReplyOver,
  streamSseChat,
  uploadVoiceMemoOver,
  type VoiceMemoOptions,
  type VoiceMemoResult,
} from "./apiCore.ts";

export {
  ApiError,
  type AudioSource,
  isMediaImageId,
  isVaultPhotoId,
  MAX_MEDIA_IMAGE_BYTES,
  MAX_VOICE_MEMO_BYTES,
  type SpeakReplyOptions,
  streamSseChat,
  type VoiceMemoOptions,
  type VoiceMemoResult,
} from "./apiCore.ts";
export type { DoctorCheck, DoctorReport, DoctorStatus, DoctorSummary };

export const DOMAINS = [
  "audio",
  "health",
  "finance",
  "email",
  "calendar",
  "notes",
  "tasks",
  "smart_home",
  "activity",
  "public",
  "vision",
  "media",
] as const;

export type Domain = (typeof DOMAINS)[number];
export type DomainPolicy = "local_only" | "ask_before_cloud" | "cloud_allowed";
export type Trust = "trusted_user" | "untrusted_external";
export type TaskStatus = "open" | "in_progress" | "done" | "cancelled";
export type RouteTarget = "auto" | "force_local" | "force_cloud";
export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "executed";
export type ApprovalDecision = "approved" | "rejected";
export type EffectClass = "read_only" | "low_risk_local" | "low_risk" | "mutating";
export type McpServerLocality = "local_stdio" | "remote_cloud";
export type JobRunOutcome = "succeeded" | "failed" | "skipped_stale" | "approval_queued";

export interface Brand {
  display_name: string;
  daemon_name: string;
  tagline: string;
}

export interface Insight {
  id: string;
  title: string;
  body: string;
  domain: Domain;
  trust: Trust;
  severity: "info" | "warning" | "urgent";
  acknowledged: boolean;
  created_at: string;
  /** Issue #69: hidden from Pulse until then; back by itself afterwards. */
  snoozed_until?: string | null;
  /** Issue #69: the one task "Mark done" also completes. */
  task_id?: string | null;
  /** Issue #72: when the tray and phones may notify about it; `null`: never (Pulse only). */
  notify_at?: string | null;
}

/** Issue #72: what a user chose for one heartbeat rule. */
export type RuleOverride = "off" | "pulse_only" | "digest" | "now";
/** Issue #72: a rule's mode after the user's choice and the fatigue guard. */
export type RuleMode = "auto" | RuleOverride;

/** Issue #72: `GET/PUT /notifications/prefs`'s `prefs`, as stored in the vault. */
export interface NotificationPrefs {
  enabled: boolean;
  urgent_only: boolean;
  quiet_hours_enabled: boolean;
  /** `HH:MM`, local time of the daemon's machine. */
  quiet_start: string;
  quiet_end: string;
  allow_urgent_in_quiet: boolean;
  daily_cap: number;
  rule_overrides: Record<string, RuleOverride>;
}

export interface NotificationRule {
  id: string;
  name: string;
  mode: RuleMode;
  override: RuleOverride | null;
  /** Set while the fatigue guard has the rule in Pulse only. */
  demoted_at: string | null;
  consecutive_dismissals: number;
}

export interface NotificationSettings {
  prefs: NotificationPrefs;
  rules: NotificationRule[];
  policy: {
    daily_cap_min: number;
    daily_cap_max: number;
    min_gap_minutes: number;
    digest_time: string;
    fatigue_dismissals: number;
  };
}

/** Issue #72: a partial `PUT`; `null` in `rule_overrides` clears that rule's choice. */
export type NotificationPrefsPatch = Partial<Omit<NotificationPrefs, "rule_overrides">> & {
  rule_overrides?: Record<string, RuleOverride | null>;
};

/** Issue #72: a rule the fatigue guard moved to Pulse only, with Pulse's undo. */
export interface DemotedRule {
  rule_id: string;
  name: string;
  demoted_at: string;
}

/** How hard a model thinks for a turn. `auto` lets the daemon decide (Issue #12e). */
export type ReasoningEffort = "auto" | "off" | "low" | "medium" | "high";
/** How far a model's thinking can be controlled. */
export type EffortSupport = "none" | "toggle" | "levels";
/** Where a message was typed: the full chat or the quick chat. */
export type TurnSurface = "full" | "quick";

export interface Pulse {
  insights: Insight[];
  /** Issue #72: rules the fatigue guard moved to Pulse only. */
  demoted_rules?: DemotedRule[];
  active_devices: number;
  cloud_model: string | null;
  /** Every model a cloud answer may come from (several with failover profiles). */
  cloud_models: string[];
  /** The cloud pool, in the order profiles are tried. Empty without a cloud backend. */
  cloud_health: CloudProfileHealth[];
  /** Whether the next cloud turn's thinking can be controlled. */
  cloud_effort_support?: EffortSupport;
}

export type CooldownKind = "session_window" | "weekly_cap" | "rate_limited" | "auth_error";

/** Sanitized state of one cloud profile: no paths, credentials or CLI output. */
export interface CloudProfileHealth {
  label: string;
  provider: string;
  model: string;
  /** The pay-per-token API fallback. */
  paid: boolean;
  state: "active" | "standby" | "cooldown";
  cooldown_until: string | null;
  kind: CooldownKind | null;
}

/** Issue #63a (ADR-040): which kind of backend answered a turn. */
export type UsageLane = "reflex" | "local" | "cloud_cli" | "cloud_api";
/** The windows `GET /usage` covers. */
export type UsageWindow = "5h" | "7d" | "30d";

/** Sums over a set of zero-PII ledger rows (`core_store::UsageTotals`). */
export interface UsageTotals {
  turns: number;
  prompt_tokens: number;
  cached_tokens: number;
  completion_tokens: number;
  /** Rows whose token counts are estimates (a subscription CLI, say). */
  estimated_turns: number;
  /** Millionths of a USD. `0` for flat-rate and local lanes. */
  cost_micro_usd: number;
  omitted_turns: number;
  redaction_count: number;
  failover_hops: number;
  duration_ms: number;
}

export interface LaneTotals extends UsageTotals {
  lane: UsageLane;
}

export interface ProfileTotals extends UsageTotals {
  lane: UsageLane;
  provider_kind: string;
  profile_label: string;
}

/** One lane's share of one time bucket; `start` is `since + n * bucket_secs`. */
export interface UsageBucket {
  start: string;
  lane: UsageLane;
  turns: number;
  prompt_tokens: number;
  cached_tokens: number;
  completion_tokens: number;
  cost_micro_usd: number;
}

/** A recent turn that moved between backends. No thread, message or reason text. */
export interface UsageFailover {
  created_at: string;
  lane: UsageLane;
  provider_kind: string;
  profile_label: string;
  model: string;
  failover_hops: number;
}

export interface PrivacySavings {
  local_turns: number;
  reflex_turns: number;
  cloud_cli_turns: number;
  cloud_api_turns: number;
  omitted_turns: number;
  redaction_count: number;
  cached_tokens: number;
  prompt_tokens: number;
  avg_reflex_ms: number | null;
}

/** The paid fallback's monthly budget (`monthly_cloud_budget_usd`). */
export interface MonthlyBudget {
  /** `null` if this month's spending cannot be read right now. */
  spent_usd: number | null;
  limit_usd: number;
  resets_at: string;
}

/** One provider's last official rate-limit headers (BYOK APIs). Numbers and times only. */
export interface RateLimitSnapshot {
  /** `anthropic` or `open_ai_compatible`. */
  provider: string;
  observed_at: string;
  requests_limit: number | null;
  requests_remaining: number | null;
  requests_reset_at: string | null;
  tokens_limit: number | null;
  tokens_remaining: number | null;
  tokens_reset_at: string | null;
}

/** One profile's plan usage as the owner's optional `quota_probe_cmd` reported it. */
export interface ExternalQuota {
  profile_label: string;
  session_pct_left: number | null;
  session_resets_at: string | null;
  weekly_pct_left: number | null;
  weekly_resets_at: string | null;
}

/** `GET /usage?window=…` (Issue #63a, `crates/core-api/src/usage.rs`). */
export interface UsageReport {
  window: UsageWindow;
  since: string;
  until: string;
  bucket_secs: number;
  totals: UsageTotals;
  by_lane: LaneTotals[];
  by_profile: ProfileTotals[];
  buckets: UsageBucket[];
  privacy_savings: PrivacySavings;
  monthly_budget: MonthlyBudget;
  official_rate_limits: RateLimitSnapshot[];
  cloud_health: CloudProfileHealth[];
  recent_failovers: UsageFailover[];
  external_quotas: ExternalQuota[];
}

/** One subscription CLI's `--version` check (`POST /models/cloud/probe`). */
export interface CloudProbe {
  label: string;
  provider: string;
  available: boolean;
  version: string | null;
}

/** A backend switch during a turn (`event: failover`). Metadata only. */
export interface Failover {
  /** The profile the turn was on, when known. */
  from_profile?: string;
  to_profile: string;
  to_model: string;
  to_backend: "local" | "cloud";
  to_provider: string;
  reason: CooldownKind | "cloud_exhausted" | "unavailable";
  /** When `from_profile` is due back. */
  resets_at?: string;
  paid: boolean;
}

export interface Thread {
  id: string;
  title: string;
  taint_domains: Domain[];
  trust: Trust;
  locked_local: boolean;
  updated_at: string;
  /** When the user archived the thread. Absent while it is active. */
  archived_at?: string;
  /** Issue #107 (ADR-072): optional taint-scoped Space this thread belongs to. */
  space_id?: string | null;
}

/** Issue #107 (ADR-072): a taint-scoped Space binding domain, privacy floor, brief, and sources. */
export interface Space {
  id: string;
  name: string;
  brief: string;
  domain: Domain;
  local_only_floor: boolean;
  pinned_sources: string[];
  created_at: string;
  updated_at: string;
}

export interface SpacesList {
  spaces: Space[];
  available_sources: string[];
}

export interface CreateSpaceInput {
  name: string;
  brief?: string;
  domain: Domain;
  local_only_floor?: boolean;
  pinned_sources?: string[];
}

export interface UpdateSpaceInput {
  name?: string;
  brief?: string;
  domain?: Domain;
  local_only_floor?: boolean;
  pinned_sources?: string[];
}

/** Which threads `api.threads` lists: active ones (the default), archived ones, or both. */
export type ThreadArchiveFilter = boolean | "all";

/** Issue #68: one page of `GET /threads`; `next_cursor` asks for the next one. */
export interface ThreadPage {
  threads: Thread[];
  next_cursor: string | null;
  has_more: boolean;
}

/**
 * Issue #68: a chat whose title (`message_id: null`) or one of whose messages matched a search.
 * `snippet` is plain text: render it as text, never as HTML.
 */
export interface SearchHit {
  thread_id: string;
  thread_title: string;
  message_id: string | null;
  role: "user" | "assistant" | null;
  snippet: string;
  created_at: string;
  archived: boolean;
  pinned_local: boolean;
}

export interface Message {
  id: string;
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  model_used: string | null;
  created_at: string;
  /** Structured domain cards shown with an assistant reply (`card.v1`). Absent when none. */
  cards?: HydratedCard[];
  /** What the message touched (`ChatMessage.domains`). Absent from older daemons. */
  domains?: Domain[];
  trust?: Trust;
  /**
   * Issue #38: the message never leaves this machine. Always sent by daemons that have it, so its
   * absence means "cannot tell" and the UI treats the message as private.
   */
  pinned_local?: boolean;
}

/** Issue #91 (`ADR-074`): 3-layer Rust de-identification scan output. */
export interface AskCloudScan {
  has_hard_pii: boolean;
  hard_pii_categories: string[];
  entity_warnings: string[];
  overlap_warnings: string[];
}

export interface AskCloudDraftResponse {
  draft_id: string;
  draft_text: string;
  payload_sha256: string;
  scan: AskCloudScan;
  expires_at: string;
  disclosure: string;
}

export interface AskCloudScanResponse {
  payload_sha256: string;
  scan: AskCloudScan;
}

export interface AskCloudExecuteResponse {
  message: Message;
  cloud_provider: string;
  cloud_model: string;
  payload_sha256: string;
}

// ---------------------------------------------------------------------------------------------
// Structured domain cards (`card.v1`, `core_types::cards`). Built by the daemon from stored records,
// never by a model. Every text field is untrusted plain text: render it as text, never as HTML or
// as a link.
// ---------------------------------------------------------------------------------------------

/** Whether, and from where, the data behind a card is synced. Tagged by `state`. */
export type DomainSyncState =
  | { state: "not_connected" }
  | { state: "reauth_required"; source_label: string }
  | { state: "pending_first_sync"; sources: string[] }
  | { state: "synced"; sources: string[]; last_synced_at: string }
  | { state: "local_only_store" }
  /** Read live from the public web for this turn (`web_images`, `web_search`). */
  | { state: "live_web" };

/** A SimpleFIN account balance. Amounts are pre-formatted (`1234.56`). */
export interface AccountBalanceItem {
  institution: string;
  account: string;
  currency: string;
  balance: string;
  available: string | null;
  /** `YYYY-MM-DD`, or `unknown`. */
  updated: string;
  source_label: string;
}

/** A ledger row. `amount` is pre-formatted with its sign (`-84.12`). */
export interface TransactionItem {
  merchant: string;
  amount: string;
  currency: string;
  /** `YYYY-MM-DD`. */
  date: string;
  category: string | null;
  account: string;
}

export interface EmailCardItem {
  sender: string;
  subject: string;
  received_at: string;
  /** Plain text, at most 180 characters. */
  snippet: string;
  source_label: string;
  has_attachment: boolean;
  /** Short account name (`work`), only when the card mixes two or more accounts. Plain text. */
  account?: string;
}

export interface CalendarCardItem {
  title: string;
  start_utc: string | null;
  end_utc: string | null;
  /** `YYYY-MM-DD` in the event's own time zone. */
  local_date: string;
  tzid: string | null;
  all_day: boolean;
  location: string | null;
  source_label: string;
}

export interface TaskCardItem {
  /** The task's id, for the card's 1-tap checkbox (Issue #29b); absent from older daemons. */
  id?: string | null;
  title: string;
  status: TaskStatus;
  priority: number;
  due_at: string | null;
  overdue: boolean;
  source_label: string | null;
}

/** The latest reading of one metric, its value pre-formatted (`8123`, `7.5 h`). */
export interface HealthMetricItem {
  label: string;
  value: string;
  /** `YYYY-MM-DD`. */
  recorded_date: string;
}

export interface WorkoutCardItem {
  label: string;
  start_utc: string | null;
  end_utc: string | null;
  active_minutes: string;
  distance: string | null;
  calories: string | null;
}

/** A Hue room or zone on a `smart_home` card (Issue #25b). `name` is plain text. */
export interface SmartHomeRoomItem {
  name: string;
  on: boolean;
  lights_on: number;
  lights_total: number;
  /** 1–100, the mean of the lights that are on; absent when all are off. */
  brightness_pct?: number | null;
  /** The room's grouped-light id, for the tile's 1-tap toggle (Issue #29b). */
  grouped_light_id?: string | null;
  /** The room's lights, never its smart plugs, for the tile's drawer (Issue #32). */
  lights?: SmartHomeLightItem[];
}

/** One light of a smart home room (Issue #32). `name` is plain text. */
export interface SmartHomeLightItem {
  /** The bridge's light id, for `POST /hue/light`. */
  id: string;
  name: string;
  on: boolean;
  /** 0–100, its last dimming level (kept while off). */
  brightness?: number | null;
  /** It can show any color (else white only, or plain on/off). */
  supports_color?: boolean;
}

/**
 * What a room tile or light row asks the bridge for (Issue #32). A brightness or color without
 * `on` switches on; `color` is a name (`purple`, `warm white`) or `#rrggbb`, exclusive with
 * `color_temp_k` (2000–6500).
 */
export interface HueLightPatch {
  on?: boolean;
  brightness?: number;
  color?: string;
  color_temp_k?: number;
}

/** The answer to a room or light control: `ok: false` when no bridge is connected. */
export interface HueControlResult {
  ok: boolean;
  on: boolean;
  brightness: number | null;
}

/** A track on a `media` card (Issue #26b). Plain text only: never a URI or an image. */
export interface MediaTrackItem {
  name: string;
  /** Artist names, joined with `, `. */
  artists: string;
  album?: string | null;
  /** When it was played (recently played tracks only). */
  played_at?: string | null;
}

/** A Spotify Connect device on a `media` card. */
export interface MediaDeviceItem {
  name: string;
  device_type: string;
  is_active: boolean;
  volume_percent?: number | null;
}

/** The body of a card, one kind per domain. Tagged by `kind`. */
export type ResponseCard =
  | {
      kind: "finance";
      balances: AccountBalanceItem[];
      transactions: TransactionItem[];
      /** Pre-formatted net totals of the transactions shown, one per currency (`-84.12 USD`). */
      period_net: string[];
    }
  | { kind: "email"; messages: EmailCardItem[]; total_matched?: number }
  | {
      kind: "calendar";
      window_label: string;
      events: CalendarCardItem[];
      total_in_window?: number;
      coverage_note?: string;
    }
  | { kind: "tasks"; total_open: number; overdue_count: number; items: TaskCardItem[] }
  | {
      kind: "health";
      /** `YYYY-MM-DD` of the newest reading shown, or empty. */
      as_of_date: string;
      metrics: HealthMetricItem[];
      latest_workout: WorkoutCardItem | null;
    }
  | { kind: "smart_home"; rooms: SmartHomeRoomItem[]; total_on: number; total_lights: number }
  | {
      kind: "media";
      now_playing: MediaTrackItem | null;
      is_playing: boolean;
      progress_ms: number | null;
      duration_ms: number | null;
      device_name: string | null;
      volume_percent: number | null;
      devices: MediaDeviceItem[];
      /** Newest first. */
      recent: MediaTrackItem[];
      premium_required?: boolean;
    }
  | {
      kind: "web_images";
      /** The search as it was sent (after the hard-PII scrub). Plain text. */
      query: string;
      /** Which backend answered: `wikimedia`, `openverse` or `brave`. */
      provider: string;
      items: WebImageItem[];
      links: WebLinkItem[];
    }
  | {
      /** Issue #97 (`ADR-059`): the sources of a daemon-side web search (`web__search`). */
      kind: "web_search";
      /** The search as it was sent (after the hard-PII scrub). Plain text. */
      query: string;
      /** `Brave Search` or `SearXNG` (Issue #97b). Plain text. */
      source_label: string;
      results: WebSearchHit[];
    }
  | {
      /** Issue #109: current conditions and up to 5-day forecast via Open-Meteo. Plain text. */
      kind: "weather";
      location: string;
      current_temp: string;
      feels_like: string;
      condition: string;
      high: string;
      low: string;
      daily: WeatherDayItem[];
    }
  | {
      /** Issue #114 (`ADR-067`): imported encrypted vault photo thumbnails (`vision`, `LocalOnly`). */
      kind: "vault_photos";
      items: VaultPhotoCardItem[];
      total_stored?: number | null;
    };

/** One imported photo thumbnail of a `vault_photos` card (Issue #114, ADR-067). No external URL. */
export interface VaultPhotoCardItem {
  /** Canonical UUID of the `vault_photos` row, loaded via `GET /media/vault-photo/:id`. */
  id: string;
  filename: string;
  taken_at: string;
  width: number;
  height: number;
  camera?: string | null;
  source_label?: string | null;
}

/** One day of a `weather` card's forecast (Issue #109). Plain text only. */
export interface WeatherDayItem {
  /** `YYYY-MM-DD`. */
  date: string;
  condition: string;
  high: string;
  low: string;
}

/** Temperature display unit for opt-in weather forecasts (Issue #109). */
export type TemperatureUnit = "fahrenheit" | "celsius";

/** Opt-in weather location stored in encrypted `VaultSettings` (Issue #109). */
export interface WeatherLocation {
  label: string;
  latitude: number;
  longitude: number;
  units: TemperatureUnit;
}

/** One city candidate returned by `GET /api/v1/weather/geocode?q=...` (Issue #109). */
export interface WeatherGeocodeResult {
  label: string;
  latitude: number;
  longitude: number;
}

/**
 * One image of a `web_images` card (Issue #39a). There is deliberately no image URL: `id` names
 * the copy the daemon holds in RAM, loaded with `fetchMediaBlob` from `GET /media/image/:id`.
 */
export interface WebImageItem {
  id: string;
  title: string;
  /** The host of `source_url`, as the daemon derived it. */
  source_host: string;
  /** The page the image comes from (`https://` only). Validated again before it is a link. */
  source_url: string;
  width: number;
  height: number;
  alt: string;
}

/** One source of a `web_search` card (Issue #97). Every field is untrusted plain text. */
export interface WebSearchHit {
  title: string;
  /** `https://` to a public host only. Validated again before it is a link. */
  url: string;
  /** The host of `url`, as the daemon derived it. Derived again here before it is shown. */
  domain: string;
  snippet: string;
}

/** A plain web link of a `web_images` card (Issue #39a). */
export interface WebLinkItem {
  title: string;
  host: string;
  /** `https://` only. Validated again before it is a link. */
  url: string;
}

/** `GET /connectors/brave-search/status`: whether a Brave Search key is saved (never the key). */
export interface BraveSearchStatus {
  configured: boolean;
}

/** Issue #97b: the one provider the daemon's `web__search` uses. */
export type WebSearchProvider = "searxng" | "brave";

/** `GET /connectors/web-search/status` (this machine only). Never an address or a key. */
export interface WebSearchStatus {
  /** `searxng` when an address is configured, else `brave` with a saved key, else `null`. */
  provider: WebSearchProvider | null;
  searxng: { configured: boolean; from_config: boolean };
  brave: { configured: boolean };
}

export type CardKind = ResponseCard["kind"];

/** A card with what it is about, how far it can be trusted and where its data comes from. */
export interface HydratedCard {
  domain: Domain;
  /** The least trust of the records shown. */
  trust: Trust;
  sync: DomainSyncState;
  card: ResponseCard;
}

/** The `event: cards` payload, sent right after `start` (`schema` is `card.v1`). */
export interface CardsEvent {
  schema: string;
  cards: HydratedCard[];
}

export interface Task {
  id: string;
  title: string;
  notes: string | null;
  status: TaskStatus;
  /** RFC 3339, or `null` without a due date. */
  due_at?: string | null;
  domain: Domain;
  trust: Trust;
  created_at: string;
}

export interface Memory {
  id: string;
  title: string;
  content: string;
  domain: Domain;
  trust: Trust;
  /** Where the memory came from (Issue #65 provenance), e.g. `thread_distill:<thread id>`. */
  source_refs?: string[];
  created_at: string;
  /**
   * Issue #78/#79 lifecycle, present only in lists that ask for it: the memory that replaced this
   * one ("Outdated") and when, and when it was archived. Absent while active.
   */
  superseded_by?: string;
  superseded_at?: string;
  archived_at?: string;
}

/** Issue #79: how a conflict between an older and a newer memory is settled. */
export type ConflictKeep = "old" | "new" | "both";
export type ConflictStatus = "open" | "resolved" | "dismissed";

/** Issue #78/#79: a possible conflict (same subject, other content) with both memories. */
export interface MemoryConflict {
  id: string;
  old_memory_id: string;
  new_memory_id: string;
  /** `same_subject`: same title, other content (#78); `judged_*`: the idle-time local judge (#80). */
  kind: "same_subject" | "judged_same" | "judged_contradicts";
  status: ConflictStatus;
  resolution: "keep_old" | "keep_new" | "keep_both" | null;
  created_at: string;
  resolved_at: string | null;
  old: Memory;
  new: Memory;
}

export interface PrivacyPolicy {
  domain_policies: Record<Domain, DomainPolicy>;
  background_allow_cloud: boolean;
  monthly_cloud_budget_usd: number;
  /**
   * Issue #96 (`ADR-058`): cloud CLIs may run their own web search on strictly-`public` turns.
   * Off by default; changed on this machine only.
   */
  allow_cloud_web_search?: boolean;
}

export interface AuditEvent {
  id: string;
  event_type: string;
  actor: string;
  domains: Domain[];
  trust: Trust;
  outcome: string;
  detail_json: string;
  created_at: string;
}

/** Issue #117: one keyset-paginated page of `GET /audit`. */
export interface AuditPage {
  events: AuditEvent[];
  next_cursor: string | null;
  has_more: boolean;
}

/** Issue #117: query options for `GET /audit`. */
export interface AuditQueryOptions {
  eventType?: string;
  q?: string;
  before?: string;
  limit?: number;
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  paired_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
  /** Since #10b. */
  role?: "companion" | "voice_satellite";
}

export interface Devices {
  devices: Device[];
  pairing: { relay_url: string | null; qr_open: boolean; pin_open: boolean };
}

export interface QrOffer {
  url: string;
  relay_url: string;
  expires_at: string;
}

export interface PinOffer {
  code: string;
  nameplate: string;
  relay_url: string;
  expires_at: string;
}

/** Live supervisor state of a paired ESPHome voice satellite (loopback only). */
export type SatelliteState = "connected" | "connecting" | "disconnected" | "error";

/** A paired ESP32-S3 / ESPHome voice satellite (`GET /satellites`). Never includes the Noise PSK. */
export type SatelliteVaultAccess = "household" | "personal";

export interface VoiceSatellite {
  id: string;
  name: string;
  room: string | null;
  host_ip: string;
  port: number;
  /** 12 lowercase hex digits. */
  mac: string;
  connected: boolean;
  /** Absent on older daemons; falls back to `connected`. */
  state?: SatelliteState;
  last_error?: string | null;
  /** Issue #116: whether the satellite exposed an ESPHome `media_player` entity. */
  media_player_ready?: boolean;
  /** Latest reported ESPHome `MediaPlayerState` (`idle`, `playing`, `paused`, ...). */
  media_player_state?: string | null;
  /** Optional per-room Spotify Connect device ID or speaker name. */
  spotify_device_id?: string | null;
  /** Opt-in local `librespot` → ESPHome `media_player` Spotify Connect bridge. */
  spotify_bridge_enabled?: boolean;
  /** Spotify Connect speaker name advertised by the bridge (e.g. `Kitchen Speaker`). */
  spotify_bridge_speaker_name?: string;
  /** Whether a local `librespot` binary was detected on this hub. */
  librespot_available?: boolean;
  /** Per-satellite vault access (`household` default fail-closed, or `personal` opt-in). */
  vault_access?: SatelliteVaultAccess;
}

/** Response from `GET /satellites` (loopback only). */
export interface VoiceSatelliteList {
  satellites: VoiceSatellite[];
  librespot_available?: boolean;
}

/** One `_esphomelib._tcp.local.` mDNS hint returned by `POST /satellites/discover`. */
export interface DiscoveredVoiceSatellite {
  instance: string;
  /** Normalized 12 lowercase hex digits when announced in mDNS TXT, else `null`. */
  mac: string | null;
  host_ip: string;
  addresses: string[];
  port: number;
  /** Whether TXT `api_encryption` advertised the Noise protocol. */
  noise: boolean;
}

/** Payload for `POST /satellites`. The PSK is 44-char base64 and never echoed back. */
export interface NewVoiceSatellite {
  id?: string;
  name: string;
  room?: string | null;
  host_ip: string;
  port?: number;
  mac: string;
  psk: string;
}

/** Payload for `PATCH /satellites/:id`. `room: null` / `spotify_device_id: null` clears them. */
export interface VoiceSatellitePatch {
  name?: string;
  room?: string | null;
  spotify_device_id?: string | null;
  spotify_bridge_enabled?: boolean;
  vault_access?: SatelliteVaultAccess;
}

export interface Approval {
  id: string;
  server_name: string;
  tool_name: string;
  human_diff: string;
  status: ApprovalStatus;
  requested_at: string;
  decided_at: string | null;
  expires_at: string;
  domains: Domain[] | null;
  trust: Trust;
}

export interface ApprovalConsentRequired {
  kind: "consent_required";
  message: string;
  consent_token: string;
  expires_at: string;
  domains: Domain[];
  trust: Trust;
}

export interface ApprovalExecuted {
  kind: "executed";
  status: "executed";
  is_error: boolean;
  text: string;
  structured_content: unknown;
  domains: Domain[];
  trust: Trust;
}

export type ApprovalExecutionResult = ApprovalExecuted | ApprovalConsentRequired;

export interface McpTool {
  server_id: string;
  name: string;
  description: string;
  effect: EffectClass;
  domain: Domain | null;
  locality: McpServerLocality | null;
}

export type TriggerSpec =
  | { kind: "interval"; every_secs: number }
  | { kind: "wall_clock"; hour: number; minute: number; weekdays: number[]; timezone: string }
  | { kind: "once"; run_at: string }
  | { kind: "idle_maintenance"; min_interval_secs: number };

export type MisfirePolicy =
  | { kind: "coalesce_once" }
  | { kind: "skip_if_stale"; max_staleness_secs: number }
  | { kind: "catch_up"; max_catchup_runs: number };

export type JobAction =
  | { kind: "heartbeat_sweep" }
  | { kind: "consolidate_memories" }
  | { kind: "morning_briefing" }
  | { kind: "weekly_review" }
  | { kind: "custom_prompt"; prompt: string; domains: Domain[] }
  // Issue #101 (ADR-062): the wall-clock scheduler's primitives.
  | { kind: "notify"; message: string; task_id?: string }
  | { kind: "run_prompt"; prompt: string; domains: Domain[] }
  | { kind: "invoke_tool"; server_id: string; tool_name: string; arguments_json: string };

export interface JobStatus {
  enabled: boolean;
  next_run_at: string | null;
  last_run_at: string | null;
  last_outcome: string | null;
}

export interface ScheduledJob {
  id: string;
  name: string;
  trigger: TriggerSpec;
  misfire_policy: MisfirePolicy;
  action: JobAction;
  status: JobStatus;
  allow_cloud: boolean;
  mutating_actions_require_approval: boolean;
  /** Issue #101: whose schedule it is; an untrusted one's tool calls always wait for approval. */
  created_trust: "trusted_user" | "untrusted_external";
  /** Issue #101 review: the privacy domains of the turn that created it (empty when made here). */
  origin_domains: Domain[];
  /** Issue #101 review: the creating turn was locked to this device, so its calls stay local. */
  origin_local_only: boolean;
  created_at: string;
  updated_at: string;
}

export interface NewSchedule {
  id?: string;
  name: string;
  trigger: TriggerSpec;
  misfire_policy?: MisfirePolicy;
  action: JobAction;
  enabled?: boolean;
  allow_cloud?: boolean;
}

export interface JobRun {
  id: string;
  job_id: string;
  scheduled_for: string;
  started_at: string;
  finished_at: string;
  outcome: JobRunOutcome;
  summary: string | null;
  error: string | null;
  approval_ids: string[];
}

/** `POST /schedules/:id/run` (Issue #22): the run, and the thread its answer was stored in. */
export interface ScheduleRunResult {
  run: JobRun;
  thread_id: string | null;
}

export interface ChatRequest {
  thread_id: string;
  message: string;
  /** Left out: the daemon decides what the message is about. */
  domains?: Domain[];
  target: RouteTarget;
  /** Search saved memories and records for this turn. The daemon's default is on. */
  use_memory: boolean;
  consent_token?: string;
  /** An installed local model for this turn instead of the daemon's default. */
  local_model?: string;
  /** Left out: `auto`. A consent answer must repeat the effort it was asked about. */
  effort?: ReasoningEffort;
  surface?: TurnSurface;
  /**
   * Issue #45: files attached to this turn (at most 4). Any of them keeps the turn on this
   * machine; the daemon stores only a badge per file.
   */
  attachments?: ChatAttachmentInput[];
}

/** What `GET /models/local` reports about the local inference server. */
export interface LocalModels {
  reachable: boolean;
  default_model: string;
  models: { name: string; size_bytes: number | null; effort_support?: EffortSupport }[];
  /** The default model's thinking control. */
  effort_support?: EffortSupport;
  /** Issue #95: configured local backend (`ollama` or `llama_server`). */
  backend?: LocalBackend;
  /** Issue #95: VRAM-appropriate local vision model tag (e.g. `qwen2.5vl:7b` or `gemma3:4b`). */
  recommended_vision_model?: string;
}

export type PrivacyPreset = "open_default" | "balanced_ask" | "strict_local";
export type LocalBackend = "ollama" | "llama_server";
export type CliProvider = "claude" | "codex" | "gemini";

export interface CliProfileSetting {
  provider: CliProvider;
  label?: string | null;
  config_dir?: string | null;
  /** Issue #96: the model this account runs (`sonnet`, `opus`, …). Left out: the CLI's default. */
  model?: string | null;
}

/** What the setup wizard saves. Fields left out stay as they are; an empty URL clears it. */
export interface SetupSettings {
  local_llm_backend?: LocalBackend;
  local_llm_base_url?: string;
  local_llm_model?: string;
  cloud_cli_profiles?: CliProfileSetting[];
  privacy_preset?: PrivacyPreset;
  audio_stt_base_url?: string;
  audio_tts_base_url?: string;
  /** The managed local voice (Issue #35a). Left out: on whenever installed; `false` stops it. */
  voice_managed_enabled?: boolean;
  /** The relay for pairing (Issue #42): `wss://`, or `ws://` on this machine. Empty removes it. */
  relay_url?: string | null;
  /** Opt-in weather location (Issue #109). `null` clears it; omitted leaves it unchanged. */
  weather_location?: WeatherLocation | null;
  /** Preferred Kokoro voice id (Issue #108a). Empty string resets to default (`af_heart`). */
  tts_voice?: string;
  /** Preferred Kokoro speaking rate in `0.75..=1.50` (Issue #108a). `null` resets to `1.0`. */
  tts_speed?: number | null;
}

export interface ManagedByConfig {
  local_model: boolean;
  cloud: boolean;
  privacy: boolean;
  audio: boolean;
  /** `relay_url` in config.toml or `--local-relay` (Issue #42); left out by older daemons. */
  relay?: boolean;
}

export interface SetupStatus {
  completed: boolean;
  /** The preset the policy in force matches, or `custom`. */
  active_preset: PrivacyPreset | "custom";
  managed_by_config: ManagedByConfig;
  settings: SetupSettings & { completed: boolean };
  effective: {
    local_llm_backend: LocalBackend;
    local_llm_base_url: string;
    local_llm_model: string;
    cloud_models: string[];
    audio_stt: boolean;
  };
  relay_configured: boolean;
  /** The relay in force (Issue #42); left out by older daemons. */
  relay_url?: string | null;
  relay_pinned?: boolean;
  relay_state?: RelayState;
  simplefin_connected?: boolean;
}

export type ConnectorKind = "imap" | "caldav" | "simplefin" | "jmap" | "google" | "spotify";
export type ImapPreset = "gmail" | "icloud" | "custom";
export type CaldavPreset = "google_ics" | "icloud_ics" | "custom";

/** A pull connector as `/connectors/status` lists it: metadata only, never a secret. */
export interface ConfiguredConnector {
  kind: ConnectorKind;
  slug: string;
  /** `config` connectors are changed in config.toml only. */
  origin: "config" | "vault";
  preset: string | null;
  running: boolean;
  /** Live sync health (Issue #24); left out by older daemons. */
  syncing?: boolean;
  last_attempt_at?: string | null;
  last_synced_at?: string | null;
  /** A fixed, plain-English reason for the last failed sync; never upstream text. */
  last_error?: string | null;
}

export interface ConnectorStatus {
  connectors: { source_slug: string; last_synced_at: string; updated_at: string }[];
  configured: ConfiguredConnector[];
}

/** Google scopes the user may grant one by one (read-only by default; write scopes are opt-in). */
export type GoogleScope =
  | "gmail_readonly"
  | "calendar_readonly"
  | "tasks_readonly"
  | "contacts_readonly"
  | "health_readonly"
  | "photos_picker"
  | "gmail_send"
  | "calendar_events";

/** A Google OAuth account as `/connectors/google/status` lists it: never a secret or token. */
export interface GoogleAccount {
  slug: string;
  status: "active" | "reauth_required" | "client_only";
  scopes: GoogleScope[];
  has_client: boolean;
}

/** A connected Spotify account as `/connectors/spotify/status` lists it: never a token. */
export interface SpotifyAccount {
  slug: string;
  status: "active" | "reauth_required" | "premium_required" | "client_only";
  scopes: string[];
  redirect_uri: string;
}

/** `GET /connectors/spotify/status` (Issue #26a/#26b). */
export interface SpotifyStatus {
  accounts: SpotifyAccount[];
  /** The exact redirect URI to register in the Spotify dashboard. */
  redirect_uri: string;
}

/** A Spotify Connect device as `GET /spotify/player` lists it. */
export interface SpotifyDevice {
  id: string | null;
  name: string;
  device_type: string;
  is_active: boolean;
  volume_percent: number | null;
}

/** `GET /spotify/player` (Issue #26b): the live player, plain text only. */
export interface SpotifyPlayer {
  connected: boolean;
  status?: string;
  is_playing: boolean;
  track_uri: string | null;
  track_name: string | null;
  artists: string[];
  album_name: string | null;
  progress_ms: number | null;
  duration_ms: number | null;
  device_id: string | null;
  device_name: string | null;
  device_type: string | null;
  volume_percent: number | null;
  preferred_device_name: string | null;
  devices: SpotifyDevice[];
  premium_required: boolean;
}

/** The deterministic 1-tap player commands. */
export type SpotifyPlayerAction = "pause" | "play" | "next" | "previous" | "transfer";

/** A Hue bridge that answered the LAN scan (`GET /connectors/hue/discover`). */
export interface HueDiscoveredBridge {
  /** 16 lowercase hex digits. */
  bridge_id: string;
  /** Its private LAN address. */
  ip: string;
  model_id?: string;
}

/** A paired Hue bridge as `/connectors/hue/status` lists it: never a key. */
export interface HueBridgeStatus {
  slug: string;
  bridge_id: string;
  ip: string;
  /** Its live event stream is open now. */
  connected: boolean;
  rooms_count: number;
  lights_count: number;
}

/** One link-button pairing attempt: ask again every 2 s until `connected`. */
export type HuePairResult =
  | { status: "link_button_not_pressed" }
  | {
      status: "connected";
      slug: string;
      bridge_id: string;
      rooms_count: number;
      lights_count: number;
    };

export interface ConnectorAdded {
  stored: boolean;
  kind: ConnectorKind;
  slug: string;
}

export interface Discovery {
  local_servers: {
    kind: "ollama" | "lm_studio" | "llama_server";
    label: string;
    backend: LocalBackend;
    base_url: string;
    reachable: boolean;
    models: { name: string; size_bytes: number | null }[];
  }[];
  audio_servers: {
    port: number;
    base_url: string;
    reachable: boolean;
    openai_compatible: boolean;
    role_hint: "stt" | "tts" | "llm";
  }[];
  clis: { provider: CliProvider; installed: boolean; version: string | null }[];
  cli_profiles: {
    provider: CliProvider;
    folder: string;
    config_dir: string | null;
    is_default: boolean;
    signed_in: boolean;
  }[];
  hardware: { gpu_name: string | null; memory_gib: number | null; unified_memory: boolean };
  recommendation: {
    models: string[];
    installed_pick: string | null;
    installed_on: string | null;
  };
  /** The speech servers in use and where each came from (Issue #16b). Absent on older daemons. */
  voice?: VoiceStatus;
  /** The managed local voice (Issue #35a). Absent on older daemons. */
  managed_voice?: ManagedVoiceStatus;
}

/** Where a speech endpoint in use came from (ADR-014). */
export type VoiceSource = "config" | "settings" | "auto_detected" | "managed" | "none";

/** `discovery.voice`: the speech servers in use. */
export interface VoiceStatus {
  stt_available: boolean;
  stt_endpoint: string | null;
  stt_source: VoiceSource;
  stt_server?: string | null;
  tts_available: boolean;
  tts_endpoint: string | null;
  tts_source: VoiceSource;
  tts_server?: string | null;
}

/** Which parts of the managed voice an install asks for. */
export type VoiceComponents = "both" | "stt" | "tts";

/** Which parts of the managed voice are installed. */
export interface InstalledVoice {
  runtime: boolean;
  stt: boolean;
  tts: boolean;
}

/** The one managed voice install: the SSE `progress` payload and `GET /setup/voice/status`'s `install`. */
export interface VoiceInstallProgress {
  state: "idle" | "running" | "done" | "failed" | "cancelled";
  components: VoiceComponents | null;
  /** The file being downloaded (`stt/encoder-model.int8.onnx`). */
  file: string | null;
  completed_bytes: number;
  total_bytes: number;
  error: string | null;
}

/** One curated Kokoro voice returned by `GET /setup/voice/status` (Issue #108a, ADR-068). */
export interface KokoroVoiceInfo {
  id: string;
  label: string;
  accent: string;
  gender: string;
}

/** `GET /setup/voice/status` (Issue #35a / #108a). */
export interface ManagedVoiceStatus {
  /** There are pins for this platform and a voice directory. */
  available: boolean;
  installed: InstalledVoice;
  /** The sidecar can serve something (the runtime and at least one model). */
  managed_installed: boolean;
  managed_enabled: boolean;
  managed_running: boolean;
  /** `[daemon.audio]` in `config.toml` wins; the managed voice is never started. */
  managed_by_config: boolean;
  /** Bytes still to download, per choice. */
  installable_bytes: Record<VoiceComponents, number>;
  install: VoiceInstallProgress;
  /** Curated Kokoro voices available on this machine (Issue #108a). */
  voices?: KokoroVoiceInfo[];
  /** Effective selected TTS voice id (Issue #108a). */
  tts_voice?: string;
  /** Effective selected TTS speaking rate (Issue #108a). */
  tts_speed?: number;
}

/** One event of `POST /setup/voice/install`. */
export type VoiceInstallEvent =
  | { type: "progress"; data: VoiceInstallProgress }
  | { type: "ready"; data: { installed: InstalledVoice } }
  | { type: "error"; data: { code: string; message: string } };

export interface PullStatus {
  model: string;
  state: "running" | "done" | "failed";
  detail: string | null;
  completed_bytes: number | null;
  total_bytes: number | null;
}

export interface TurnStart {
  backend: "local" | "cloud";
  model: string;
  /** Older name of `pinned_local`. */
  locked_local: boolean;
  /**
   * Issue #38: this turn ran locally with local-only data in front of the model, so it never
   * leaves this machine. Says nothing about the next turn, which is routed on its own.
   */
  pinned_local?: boolean;
  /**
   * Issue #58: the turn is pinned only because the daemon put its local day summary (the LifeMap)
   * in front of the local model. Display only: `pinned_local` stays `true` and every cloud guard
   * keeps reading it.
   */
  pinned_by_ambient?: boolean;
  /** Issue #38: earlier turns of the chat its prompt left out because they stay on this machine. */
  omitted_turns?: number;
  /** Everything the turn put in front of the model: the message, the records retrieved for it,
   * and the earlier turns it carried. */
  domains: Domain[];
  /** Saved memories and records the daemon added to this turn. */
  retrieved_count: number;
  /** Issue #65: which of them, at most 8 (absent from older daemons). */
  recalled_items?: RecalledItem[];
  /** The thinking level the turn runs at, and a short reason code. */
  effort?: Exclude<ReasoningEffort, "auto">;
  effort_reason?: string;
  /** Issue #56: a deterministic reflex ran the command through the MCP host; no model answered. */
  reflex?: boolean;
  /** Issue #95: this image turn was auto-routed to a locally installed sibling vision model. */
  vision_routed?: boolean;
}

/** A stored record a turn recalled (Issue #65), named on its `start` event. */
export interface RecalledItem {
  /** The memory's or task's id; `null` for a summary line. */
  id: string | null;
  kind: "memory" | "task" | "ledger" | "health" | "capture";
  /** One line, at most 80 characters. */
  label: string;
  domain: Domain;
}

export interface ConsentQuestion {
  consent_token: string;
  expires_at: string;
  domains: Domain[];
  trust: Trust;
  preview_summary: string;
  est_cost_usd: number;
  cloud_model: string | null;
  /** Saved memories and records that would go along with the message. */
  retrieved_count: number;
}

/** A tool call that waits in Pulse's Pending Approvals. */
export interface ApprovalQuestion {
  approval_id: string;
  expires_at: string;
  server_name: string;
  tool_name: string;
}

/** A profile change applied from this conversation (Living System Prompts), with 1-tap undo. */
export interface ProfileUpdate {
  revision_id: string;
  kind: "goal_added" | "goal_archived" | "style_added" | "style_removed";
  summary: string;
  domain: Domain | null;
  /** `true` when the change was rolled back rather than made. */
  undone: boolean;
}

export interface ProfileGoal {
  id: string;
  domain: Domain;
  text: string;
  created_at: string;
}

export interface ProfileProposal {
  id: string;
  kind: "goal" | "style";
  domain: Domain;
  text: string;
  created_at: string;
  expires_at: string;
}

export interface Profile {
  style: string[];
  goals: ProfileGoal[];
  proposals: ProfileProposal[];
  can_undo: boolean;
}

export type ChatEvent =
  | { type: "profile_updated"; data: ProfileUpdate }
  | { type: "start"; data: TurnStart }
  | { type: "cards"; data: CardsEvent }
  | { type: "failover"; data: Failover }
  | { type: "delta"; data: { text: string } }
  | { type: "reasoning"; data: { text: string } }
  /** Before the first chunk, e.g. `{phase: "loading_model", model}` for a cold local model. */
  | { type: "status"; data: TurnStatus }
  | { type: "consent_required"; data: ConsentQuestion }
  | { type: "approval_required"; data: ApprovalQuestion }
  | { type: "done"; data: { message_id: string; model?: string } }
  | { type: "error"; data: { code: string; message: string } };

export interface EphemeralTranscript {
  text: string;
  duration_ms: number;
  segments: number;
}

/** A Push-to-Talk voice level from the desktop companion, both in `0..=1`. */
export interface AudioLevel {
  level: number;
  peak: number;
}

export interface TransportResponse {
  status: number;
  ok: boolean;
  json<T = unknown>(): Promise<T>;
  /** The raw body, for streamed answers. Absent where the transport has none (Tauri). */
  body?: ReadableStream<Uint8Array<ArrayBuffer>> | null;
}

export interface ApiTransport {
  request(
    method: string,
    path: string,
    body?: unknown,
    signal?: AbortSignal,
  ): Promise<TransportResponse>;
  streamChat(request: ChatRequest, signal: AbortSignal): AsyncGenerator<ChatEvent>;
  /**
   * Uploads raw audio (`POST /audio/memo` or `/audio/transcribe`) with its `Content-Type` and
   * optional `X-Audio-Source`. Absent where the transport cannot carry a binary body (Tauri).
   */
  uploadAudio?(
    path: string,
    audio: Blob,
    contentType: string,
    source?: AudioSource,
    signal?: AbortSignal,
  ): Promise<TransportResponse>;
  pttStart?(onLevel?: (level: AudioLevel) => void): Promise<void>;
  pttPreview?(): Promise<EphemeralTranscript | null>;
  pttStop?(): Promise<EphemeralTranscript>;
  speak?(text: string): Promise<boolean>;
  stopSpeaking?(): Promise<void>;
  hideQuickChat?(): Promise<void>;
  openControlPlane?(): Promise<void>;
  quickChatShortcut?(): Promise<ShortcutStatus>;
  setQuickChatShortcut?(shortcut: string): Promise<ShortcutStatus>;
  /**
   * The bytes of a cached web image (`GET /media/image/:id`), `null` when the daemon no longer
   * holds it. Only where `request` cannot carry a binary body (Tauri); elsewhere the image is
   * read from `request`'s `body`.
   */
  mediaImage?(id: string, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer> | null>;
  /**
   * The bytes of an encrypted imported vault photo (`GET /media/vault-photo/:id`), `null` when
   * unknown/forgotten (`404`). Only on Tauri; elsewhere read from `request`'s `body`.
   */
  mediaVaultPhoto?(id: string, signal?: AbortSignal): Promise<Uint8Array<ArrayBuffer> | null>;
}

/** The desktop companion's Quick Chat global shortcut. */
export interface ShortcutStatus {
  shortcut: string;
  /** False when another app (a launcher such as PowerToys Run) already owns it. */
  registered: boolean;
  conflict: string | null;
  default_shortcut: string;
}

/** True when running inside the native Tauri desktop companion WebView. */
export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function tauri(): TauriChannelInternals {
  return (window as unknown as { __TAURI_INTERNALS__: TauriChannelInternals }).__TAURI_INTERNALS__;
}

/** Default browser transport: same-origin fetch with `HttpOnly` session cookie + `X-CP-CSRF`. */
const fetchTransport: ApiTransport = {
  async request(method, path, body, signal) {
    const sentAt = currentEpoch();
    const headers = new Headers(CSRF_HEADERS);
    if (body !== undefined) headers.set("content-type", "application/json");
    let response: Response;
    try {
      response = await fetch(`/api/v1${path}`, {
        method,
        headers,
        credentials: "same-origin",
        body: body === undefined ? undefined : JSON.stringify(body),
        signal,
      });
    } catch (cause) {
      if (signal?.aborted) throw cause;
      throw new ApiError("unreachable", "The daemon is not answering. Check that it is running.");
    }
    if (response.status === 401) markSignedOut(true, sentAt);
    return response;
  },

  streamChat(request, signal) {
    return streamSseChat(fetchTransport, request, signal);
  },

  async uploadAudio(path, audio, contentType, source, signal) {
    const sentAt = currentEpoch();
    const headers = new Headers({ ...CSRF_HEADERS, "content-type": contentType });
    if (source) headers.set("x-audio-source", source);
    let response: Response;
    try {
      response = await fetch(`/api/v1${path}`, {
        method: "POST",
        headers,
        credentials: "same-origin",
        body: audio,
        signal,
      });
    } catch (cause) {
      if (signal?.aborted) throw cause;
      throw new ApiError("unreachable", "The daemon is not answering. Check that it is running.");
    }
    if (response.status === 401) markSignedOut(true, sentAt);
    return response;
  },
};

interface TauriApiResponse {
  status: number;
  body: string;
}

/** The voice level channel of the recording in progress, if any. */
let levelChannel: TauriChannelHandle | undefined;

function closeLevelChannel() {
  levelChannel?.close();
  levelChannel = undefined;
}

/** What the desktop companion's `media_image` command fails with for an unknown or expired id. */
const TAURI_MEDIA_NOT_FOUND = "not_found";

/** Native Tauri desktop transport: routes loopback API calls through Rust `reqwest` with zero CORS. */
const tauriTransport: ApiTransport = {
  async request(method, path, body) {
    let result: TauriApiResponse;
    try {
      result = await tauri().invoke<TauriApiResponse>("api_request", {
        method,
        path,
        body: body === undefined ? null : body,
      });
    } catch (cause) {
      const message =
        typeof cause === "string"
          ? cause
          : cause instanceof Error
            ? cause.message
            : "The daemon is not answering. Check that it is running.";
      throw new ApiError("unreachable", message);
    }
    return {
      status: result.status,
      ok: result.status >= 200 && result.status < 300,
      async json<T = unknown>(): Promise<T> {
        return JSON.parse(result.body) as T;
      },
    };
  },

  async *streamChat(request, signal) {
    yield* streamTauriChat<ChatRequest, ChatEvent>(
      tauri(),
      request,
      signal,
      (code, message) => new ApiError(code, message),
    );
  },

  async pttStart(onLevel) {
    closeLevelChannel();
    const channel = openTauriChannel<AudioLevel>(tauri(), (level) => onLevel?.(level));
    levelChannel = channel;
    try {
      await tauri().invoke<void>("ptt_start", { onLevel: channel.arg });
    } catch (cause) {
      channel.close();
      throw cause;
    }
  },
  pttPreview: () => tauri().invoke<EphemeralTranscript | null>("ptt_preview"),
  async pttStop() {
    try {
      return await tauri().invoke<EphemeralTranscript>("ptt_stop");
    } finally {
      closeLevelChannel();
    }
  },
  // A raw `tauri::ipc::Response`: the bytes arrive as an `ArrayBuffer`, not JSON.
  async mediaImage(id, signal) {
    signal?.throwIfAborted();
    let bytes: unknown;
    try {
      bytes = await tauri().invoke<unknown>("media_image", { id });
    } catch (cause) {
      if (cause === TAURI_MEDIA_NOT_FOUND) return null;
      throw new ApiError(
        "unreachable",
        typeof cause === "string" ? cause : "The daemon is not answering. Check that it is running.",
      );
    }
    signal?.throwIfAborted();
    if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
    if (Array.isArray(bytes)) return Uint8Array.from(bytes as number[]);
    throw new ApiError("http", "The image came back in an unexpected shape.");
  },
  async mediaVaultPhoto(id, signal) {
    signal?.throwIfAborted();
    let bytes: unknown;
    try {
      bytes = await tauri().invoke<unknown>("media_vault_photo", { id });
    } catch (cause) {
      if (cause === TAURI_MEDIA_NOT_FOUND) return null;
      throw new ApiError(
        "unreachable",
        typeof cause === "string" ? cause : "The daemon is not answering. Check that it is running.",
      );
    }
    signal?.throwIfAborted();
    if (bytes instanceof ArrayBuffer) return new Uint8Array(bytes);
    if (Array.isArray(bytes)) return Uint8Array.from(bytes as number[]);
    throw new ApiError("http", "The photo came back in an unexpected shape.");
  },
  speak: (text) => tauri().invoke<boolean>("tts_speak", { text }),
  stopSpeaking: () => tauri().invoke<void>("tts_stop"),
  async hideQuickChat() {
    closeLevelChannel();
    await tauri().invoke<void>("hide_quick_chat");
  },
  openControlPlane: () => tauri().invoke<void>("open_control_plane"),
  quickChatShortcut: () => tauri().invoke<ShortcutStatus>("get_quick_chat_shortcut"),
  setQuickChatShortcut: (shortcut) =>
    tauri().invoke<ShortcutStatus>("set_quick_chat_shortcut", { shortcut }),
};

let activeTransport: ApiTransport = isTauri() ? tauriTransport : fetchTransport;

/** The transport requests go over now (the phone companion's outbox sends on it). */
export function activeApiTransport(): ApiTransport {
  return activeTransport;
}

export function setApiTransport(next: ApiTransport) {
  activeTransport = next;
}

export const desktop = {
  get isDesktop(): boolean {
    return isTauri();
  },
  pttStart: async (onLevel?: (level: AudioLevel) => void): Promise<void> => {
    if (!activeTransport.pttStart) {
      throw new ApiError("unsupported", "Push-to-Talk requires the desktop companion.");
    }
    try {
      await activeTransport.pttStart(onLevel);
    } catch (cause) {
      throw new ApiError(
        "ptt_error",
        typeof cause === "string" ? cause : cause instanceof Error ? cause.message : "Mic error.",
      );
    }
  },
  pttStop: async (): Promise<EphemeralTranscript> => {
    if (!activeTransport.pttStop) {
      throw new ApiError("unsupported", "Push-to-Talk requires the desktop companion.");
    }
    try {
      return await activeTransport.pttStop();
    } catch (cause) {
      const msg =
        typeof cause === "string"
          ? cause
          : cause instanceof Error
            ? cause.message
            : "Transcription failed.";
      const code = msg.includes("audio_unavailable") ? "audio_unavailable" : "ptt_error";
      throw new ApiError(code, msg);
    }
  },
  /** Live transcription of the recording so far; `null` when there is nothing new to show. */
  pttPreview: async (): Promise<EphemeralTranscript | null> => {
    try {
      return (await activeTransport.pttPreview?.()) ?? null;
    } catch {
      return null;
    }
  },
  /** Queues one sentence of a spoken reply. Never throws: speech is best effort. */
  speak: async (text: string): Promise<boolean> => {
    try {
      return (await activeTransport.speak?.(text)) ?? false;
    } catch {
      return false;
    }
  },
  /** Stops speaking at once and drops anything queued (barge-in). */
  stopSpeaking: async (): Promise<void> => {
    try {
      await activeTransport.stopSpeaking?.();
    } catch {
      // Nothing is playing.
    }
  },
  hideQuickChat: async (): Promise<void> => {
    await activeTransport.hideQuickChat?.();
  },
  openControlPlane: async (): Promise<void> => {
    await activeTransport.openControlPlane?.();
  },
  /** The Quick Chat global shortcut; `null` outside the desktop companion. */
  quickChatShortcut: async (): Promise<ShortcutStatus | null> =>
    (await activeTransport.quickChatShortcut?.()) ?? null,
  /** Rebinds the Quick Chat global shortcut. Rejects with a message to show as it is. */
  setQuickChatShortcut: async (shortcut: string): Promise<ShortcutStatus> => {
    if (!activeTransport.setQuickChatShortcut) {
      throw new ApiError("unsupported", "Shortcuts need the desktop companion.");
    }
    try {
      return await activeTransport.setQuickChatShortcut(shortcut);
    } catch (cause) {
      throw new ApiError(
        "shortcut",
        typeof cause === "string"
          ? cause
          : cause instanceof Error
            ? cause.message
            : "The shortcut could not be changed.",
      );
    }
  },
};

async function rawSend(method: string, path: string, body?: unknown, signal?: AbortSignal) {
  return activeTransport.request(method, path, body, signal);
}

async function send(method: string, path: string, body?: unknown, signal?: AbortSignal) {
  const response = await rawSend(method, path, body, signal);
  if (!response.ok) {
    const error = await response.json<{ error?: { code?: string; message?: string } }>().then(
      (payload) => payload?.error,
      () => undefined,
    );
    throw new ApiError(
      error?.code ?? "http",
      error?.message ?? `The daemon answered with status ${response.status}.`,
    );
  }
  return response;
}

/** One JSON request over the active transport (loopback or E2EE relay), for feature modules. */
export async function apiJson<T>(method: string, path: string, body?: unknown): Promise<T> {
  return (await send(method, path, body)).json();
}

async function executeApproval(
  id: string,
  consentToken?: string,
): Promise<ApprovalExecutionResult> {
  const body = consentToken ? { consent_token: consentToken } : undefined;
  const response = await rawSend("POST", `/approvals/${id}/execute`, body);
  if (response.ok) {
    const data = (await response.json()) as Omit<ApprovalExecuted, "kind">;
    return { kind: "executed", ...data };
  }
  const payload = await response
    .json<{
      error?: { code?: string; message?: string };
      consent_token?: string;
      expires_at?: string;
      domains?: Domain[];
      trust?: Trust;
    }>()
    .then(
      (data) => data,
      () => undefined,
    );
  if (
    response.status === 409 &&
    payload?.error?.code === "consent_required" &&
    typeof payload?.consent_token === "string"
  ) {
    return {
      kind: "consent_required",
      message: payload.error.message ?? "This call sends data to a cloud service.",
      consent_token: payload.consent_token,
      expires_at: payload.expires_at ?? "",
      domains: Array.isArray(payload.domains) ? payload.domains : [],
      trust: payload.trust ?? "untrusted_external",
    };
  }
  throw new ApiError(
    payload?.error?.code ?? "http",
    payload?.error?.message ?? `The daemon answered with status ${response.status}.`,
  );
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  return (await send(method, path, body)).json();
}

/**
 * A transport that carries binary and streamed bodies: the active one, or same-origin `fetch`
 * inside the desktop app, whose native transport has neither (as for voice memos).
 */
function bodyTransport(): ApiTransport {
  return activeTransport.uploadAudio ? activeTransport : fetchTransport;
}

/**
 * `POST /setup/voice/install`: streams `progress`, then `ready` or `error`, to `onEvent`, and
 * resolves when the stream ends. Aborting `signal` only stops listening: the install goes on
 * (`GET /setup/voice/status` reports it; `cancelVoiceInstall` stops it).
 */
async function startVoiceInstall(
  components: VoiceComponents,
  onEvent: (event: VoiceInstallEvent) => void,
  signal?: AbortSignal,
): Promise<void> {
  const response = await bodyTransport().request(
    "POST",
    "/setup/voice/install",
    { components },
    signal,
  );
  if (!response.ok) throw await responseError(response);
  if (!response.body) return;
  for await (const event of readSse(response.body)) {
    if (event.type === "error" && !event.data) {
      onEvent({ type: "error", data: { code: "install_failed", message: "The install failed." } });
    } else if (event.type === "progress" || event.type === "ready" || event.type === "error") {
      onEvent(event as VoiceInstallEvent);
    }
  }
}

/** `POST /audio/tts`: the spoken `text` as `audio/wav` bytes. Nothing is stored. */
async function testVoiceTts(
  text: string,
  signal?: AbortSignal,
  options?: SpeakReplyOptions,
): Promise<ArrayBuffer> {
  return (await speakReplyOver(bodyTransport(), text, signal, options)).arrayBuffer();
}

/**
 * Reads a reply aloud (Issue #44): `POST /audio/tts` over the relay when this is a paired device,
 * else same-origin `fetch`. The `audio/wav` Blob lives only in this tab's memory.
 */
function speakReply(text: string, signal?: AbortSignal): Promise<Blob> {
  return speakReplyOver(bodyTransport(), text, signal);
}

/** `POST /audio/transcribe`: a WAV transcribed in RAM, never written to `raw_captures`. */
async function transcribeEphemeral(
  wav: Blob | Uint8Array<ArrayBuffer>,
  signal?: AbortSignal,
): Promise<EphemeralTranscript> {
  const transport = bodyTransport();
  if (!transport.uploadAudio) throw new ApiError("unsupported", "Audio upload is unavailable.");
  const audio = wav instanceof Blob ? wav : new Blob([wav], { type: "audio/wav" });
  const response = await transport.uploadAudio(
    "/audio/transcribe",
    audio,
    "audio/wav",
    undefined,
    signal,
  );
  if (!response.ok) throw await responseError(response);
  return response.json<EphemeralTranscript>();
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, String(value));
  }
  return search.size > 0 ? `?${search}` : "";
}

/** Issue #68: a page of chats, newest first; `before` is the previous page's `next_cursor`. */
const threadPage = ({ archived, before }: { archived?: ThreadArchiveFilter; before?: string } = {}) =>
  json<ThreadPage>("GET", `/threads${query({ archived: archived?.toString(), before })}`);

export const api = {
  brand: () => json<Brand>("GET", "/brand"),
  pulse: () => json<Pulse>("GET", "/pulse"),
  localModels: () => json<LocalModels>("GET", "/models/local"),
  /** Ends the cooldown of `profile`, or of every profile. Loopback only. */
  retryCloud: (profile?: string) =>
    json<{ cleared: number; cloud_health: CloudProfileHealth[] }>(
      "POST",
      "/models/cloud/retry",
      profile ? { profile } : {},
    ),
  /** Issue #63a: the zero-PII usage report for one window. Loopback and paired devices. */
  usage: (window: UsageWindow) =>
    json<UsageReport>("GET", `/usage${query({ window })}`),
  /** Runs `--version` of every subscription CLI profile (zero tokens). Loopback only. */
  probeCloudClis: async () =>
    (await json<{ profiles: CloudProbe[] }>("POST", "/models/cloud/probe")).profiles,
  /** Issue #72: dismisses an insight (counts toward its rule's fatigue guard). */
  dismissInsight: (id: string) => json<unknown>("POST", `/insights/${id}/acknowledge`),
  /** Issue #72: notification preferences, here and on paired devices. */
  notificationPrefs: () => json<NotificationSettings>("GET", "/notifications/prefs"),
  updateNotificationPrefs: (patch: NotificationPrefsPatch) =>
    json<NotificationSettings>("PUT", "/notifications/prefs", patch),
  /** Issue #72: Pulse's undo after the fatigue guard demoted a rule. */
  undoNotificationFatigue: (ruleId: string) =>
    json<{ undone: boolean }>("POST", `/notifications/fatigue/${encodeURIComponent(ruleId)}/undo`),
  /** Issue #69: acknowledges the insight and completes its linked task, if any. */
  completeInsight: (id: string) =>
    json<{ task_completed: boolean }>("POST", `/insights/${id}/done`),
  /** Issue #69: hides the insight for 1 to 10080 minutes. */
  snoozeInsight: (id: string, minutes: number) =>
    json<{ snoozed_until: string }>("POST", `/insights/${id}/snooze`, { minutes }),
  threads: async (options: { archived?: ThreadArchiveFilter } = {}) => (await threadPage(options)).threads,
  threadPage,
  /** Issue #68: chats whose title or recent messages match `q` (2+ characters), archived too. */
  searchThreads: async (q: string, options: { archived?: ThreadArchiveFilter } = {}) =>
    (
      await json<{ hits: SearchHit[] }>(
        "GET",
        `/threads/search${query({ q, archived: options.archived === undefined ? undefined : String(options.archived) })}`,
      )
    ).hits,
  /** Renames, archives/unarchives, or moves a thread into/out of a Space. */
  updateThread: (
    id: string,
    patch: { title?: string; archived?: boolean; space_id?: string | null },
  ) => json<Thread>("PATCH", `/threads/${id}`, patch),
  /** Permanently deletes a thread with its messages; stops its running turn first. */
  deleteThread: async (id: string) => {
    await send("DELETE", `/threads/${id}`);
  },
  /** Issue #67: Stop. Hanging up no longer stops the hub's answer, so stopping is explicit. */
  cancelThread: async (id: string) => {
    await send("POST", `/threads/${id}/cancel`);
  },
  createThread: (title: string, spaceId?: string) =>
    json<Thread>("POST", "/threads", spaceId ? { title, space_id: spaceId } : { title }),
  /** Issue #107 (ADR-072): taint-scoped Spaces, here and on paired E2EE devices. */
  listSpaces: () => json<SpacesList>("GET", "/spaces"),
  createSpace: (input: CreateSpaceInput) => json<Space>("POST", "/spaces", input),
  updateSpace: (id: string, patch: UpdateSpaceInput) =>
    json<Space>("PATCH", `/spaces/${encodeURIComponent(id)}`, patch),
  deleteSpace: async (id: string) => {
    await send("DELETE", `/spaces/${encodeURIComponent(id)}`);
  },
  messages: (thread: string) =>
    json<{ thread: Thread; messages: Message[] }>("GET", `/threads/${thread}/messages?limit=500`),
  /** Issue #91 (`ADR-074`): Local Boss -> Cloud Consultant -> Local Join. */
  askCloudDraft: (threadId: string, messageId: string) =>
    json<AskCloudDraftResponse>(
      "POST",
      `/threads/${encodeURIComponent(threadId)}/ask-cloud/draft`,
      { message_id: messageId },
    ),
  askCloudScan: (threadId: string, draftId: string, text: string) =>
    json<AskCloudScanResponse>(
      "POST",
      `/threads/${encodeURIComponent(threadId)}/ask-cloud/scan`,
      { draft_id: draftId, text },
    ),
  askCloudExecute: (
    threadId: string,
    body: {
      draft_id: string;
      text: string;
      approved_sha256: string;
      ack_warnings: boolean;
    },
  ) =>
    json<AskCloudExecuteResponse>(
      "POST",
      `/threads/${encodeURIComponent(threadId)}/ask-cloud/execute`,
      body,
    ),
  tasks: async (filter: { status?: TaskStatus; domain?: Domain; limit?: number } = {}) =>
    (await json<{ tasks: Task[] }>("GET", `/tasks${query(filter)}`)).tasks,
  createTask: (task: { title: string; domain: Domain; due_at?: string | null }) =>
    json<Task>("POST", "/tasks", task),
  setTaskStatus: (id: string, status: TaskStatus) =>
    json<Task>("POST", `/tasks/${id}/status`, { status }),
  /**
   * Status, due date (Issue #29b), title and notes (Issue #65). `due_at: null` clears the due
   * date, `notes: null` (or blank) the notes.
   */
  updateTask: (
    id: string,
    patch: { status?: TaskStatus; due_at?: string | null; title?: string; notes?: string | null },
  ) => json<Task>("PATCH", `/tasks/${encodeURIComponent(id)}`, patch),
  /** Issue #65: deletes a task for good. */
  deleteTask: async (id: string) => {
    await send("DELETE", `/tasks/${encodeURIComponent(id)}`);
  },
  /** Chat digests (`thread_distill:`) only with `include_digests: true` (Issue #65). */
  /** Issue #79: outdated (superseded) and archived memories only with their flags set. */
  memories: async (
    filter: {
      q?: string;
      domain?: Domain;
      limit?: number;
      include_digests?: boolean;
      include_superseded?: boolean;
      include_archived?: boolean;
    } = {},
  ) => {
    const { include_digests, include_superseded, include_archived, ...rest } = filter;
    const params = {
      ...rest,
      include_digests: include_digests ? "true" : undefined,
      include_superseded: include_superseded ? "true" : undefined,
      include_archived: include_archived ? "true" : undefined,
    };
    return (await json<{ memories: Memory[] }>("GET", `/memory${query(params)}`)).memories;
  },
  createMemory: (memory: { title: string; content: string; domain: Domain }) =>
    json<Memory>("POST", "/memory", memory),
  /** Issue #65: a new domain moves the memory to a new id, which the answer carries. */
  updateMemory: (id: string, patch: { title?: string; content?: string; domain?: Domain }) =>
    json<Memory>("PATCH", `/memory/${encodeURIComponent(id)}`, patch),
  /** Issue #65: forgets a memory for good. */
  deleteMemory: async (id: string) => {
    await send("DELETE", `/memory/${encodeURIComponent(id)}`);
  },
  /** Issue #79: hides a memory from recall and the default list; restorable. */
  archiveMemory: (id: string) => json<Memory>("POST", `/memory/${encodeURIComponent(id)}/archive`),
  /** Issue #79: makes an archived or outdated memory active again. */
  restoreMemory: (id: string) => json<Memory>("POST", `/memory/${encodeURIComponent(id)}/restore`),
  /** Issue #79: open possible conflicts, newest first. */
  memoryConflicts: async (status?: ConflictStatus) =>
    (await json<{ conflicts: MemoryConflict[] }>("GET", `/memory/conflicts${query({ status })}`))
      .conflicts,
  /**
   * Issue #79: settles a conflict. `409` with `untrusted_cannot_supersede`, `memory_inactive` or
   * `conflict_settled` when the daemon refuses.
   */
  resolveMemoryConflict: (id: string, keep: ConflictKeep) =>
    json<Omit<MemoryConflict, "old" | "new">>(
      "POST",
      `/memory/conflicts/${encodeURIComponent(id)}/resolve`,
      { keep },
    ),
  policy: () => json<PrivacyPolicy>("GET", "/privacy/policy"),
  savePolicy: (policy: PrivacyPolicy) => json<PrivacyPolicy>("PUT", "/privacy/policy", policy),
  tightenStrictLocal: () => json<PrivacyPolicy>("POST", "/privacy/strict-local"),
  listApprovals: async (status?: ApprovalStatus, limit?: number) =>
    (await json<{ approvals: Approval[] }>("GET", `/approvals${query({ status, limit })}`))
      .approvals,
  decideApproval: (id: string, decision: ApprovalDecision) =>
    json<Approval>("POST", `/approvals/${id}/decide`, { decision }),
  executeApproval,
  listSchedules: async () =>
    (await json<{ schedules: ScheduledJob[] }>("GET", "/schedules")).schedules,
  createSchedule: (body: NewSchedule) => json<ScheduledJob>("POST", "/schedules", body),
  deleteSchedule: (id: string) => json<{ deleted: boolean }>("DELETE", `/schedules/${id}`),
  /** Issue #101: also on paired devices. */
  pauseSchedule: (id: string) => json<ScheduledJob>("POST", `/schedules/${id}/pause`),
  /** Issue #101: this machine only. */
  resumeSchedule: (id: string) => json<ScheduledJob>("POST", `/schedules/${id}/resume`),
  listScheduleRuns: async (id: string, limit?: number) =>
    (await json<{ runs: JobRun[] }>("GET", `/schedules/${id}/runs${query({ limit })}`)).runs,
  /** Runs a schedule once, now; its next scheduled run stays where it was. */
  runSchedule: (id: string) => json<ScheduleRunResult>("POST", `/schedules/${id}/run`),
  listMcpTools: async () => (await json<{ tools: McpTool[] }>("GET", "/mcp/tools")).tools,
  /** Issue #117: keyset-paginated audit log with optional in-RAM search. */
  audit: async (options: AuditQueryOptions = {}): Promise<AuditPage> => {
    const raw = await json<{
      events?: AuditEvent[];
      next_cursor?: string | null;
      has_more?: boolean;
    }>(
      "GET",
      `/audit${query({
        event_type: options.eventType,
        q: options.q?.trim() || undefined,
        before: options.before,
        limit: options.limit,
      })}`,
    );
    const next_cursor = typeof raw.next_cursor === "string" ? raw.next_cursor : null;
    const has_more = typeof raw.has_more === "boolean" ? raw.has_more : next_cursor !== null;
    return {
      events: Array.isArray(raw.events) ? raw.events : [],
      next_cursor,
      has_more,
    };
  },
  devices: () => json<Devices>("GET", "/devices"),
  pairQr: () => json<QrOffer>("POST", "/devices/pair/qr"),
  pairPin: () => json<PinOffer>("POST", "/devices/pair/pin"),
  revoke: (id: string) => json<{ revoked: boolean }>("POST", `/devices/${id}/revoke`),
  revokeAll: () => json<{ revoked: number }>("POST", "/devices/revoke-all"),
  /** Local ESPHome voice satellites (loopback only; `404` on paired devices). */
  satellites: async () =>
    (await json<VoiceSatelliteList>("GET", "/satellites")).satellites,
  /** Full `GET /satellites` payload including top-level `librespot_available` (loopback only). */
  satellitesList: () => json<VoiceSatelliteList>("GET", "/satellites"),
  /** 3 s LAN-only mDNS scan for `_esphomelib._tcp.local.` devices (loopback only). */
  discoverSatellites: async () =>
    (await json<{ satellites: DiscoveredVoiceSatellite[] }>("POST", "/satellites/discover"))
      .satellites,
  /** Pairs a satellite into the encrypted vault and starts its LAN supervisor. Never returns the PSK. */
  pairSatellite: (body: NewVoiceSatellite) => json<VoiceSatellite>("POST", "/satellites", body),
  /** Renames a satellite or updates its room / Spotify speaker routing. */
  updateSatellite: (id: string, patch: VoiceSatellitePatch) =>
    json<VoiceSatellite>("PATCH", `/satellites/${encodeURIComponent(id)}`, patch),
  /** Stops the supervisor gracefully and removes the satellite from the vault. */
  removeSatellite: (id: string) =>
    json<{ deleted: boolean; id: string }>("DELETE", `/satellites/${encodeURIComponent(id)}`),
  /** Plays a short synthesized test chime over the live voice session (`202`, or `409` if offline/busy). */
  testSatelliteChime: (id: string) =>
    json<{ status: string }>("POST", `/satellites/${encodeURIComponent(id)}/test-chime`),
  /** Plays a RAM-only 400 ms dual-tone sine chime via the satellite's ESPHome `media_player` (loopback only). */
  testSatelliteMedia: (id: string) =>
    json<{ status: string }>("POST", `/satellites/${encodeURIComponent(id)}/test-media`),
  /**
   * Uploads a voice memo to be transcribed by the daemon's local speech-to-text: over the relay
   * when this is a paired device, else same-origin `fetch` (also inside the desktop app, whose
   * native transport carries no binary bodies).
   */
  uploadVoiceMemo: (file: Blob, options?: VoiceMemoOptions): Promise<VoiceMemoResult> =>
    uploadVoiceMemoOver(activeTransport.uploadAudio ? activeTransport : fetchTransport, file, options),
  setupStatus: () => json<SetupStatus>("GET", "/setup/status"),
  discovery: () => json<Discovery>("GET", "/setup/discovery"),
  completeSetup: (settings: SetupSettings) =>
    json<{ completed: boolean }>("POST", "/setup/complete", settings),
  saveSettings: (settings: SetupSettings) =>
    json<{ completed: boolean }>("PUT", "/setup/settings", settings),
  /** Loopback-only Open-Meteo city search helper for Settings (Issue #109). */
  geocodeWeather: (query: string) =>
    json<{ results: WeatherGeocodeResult[] }>("GET", `/weather/geocode?q=${encodeURIComponent(query)}`),
  pullModel: (model: string) =>
    json<{ pull: PullStatus | null }>("POST", "/setup/ollama/pull", { model }),
  pullStatus: () => json<{ pull: PullStatus | null }>("GET", "/setup/ollama/pull"),
  /** The managed local voice (Issue #35a): installed, enabled, running, and its download size. */
  voiceInstallStatus: () => json<ManagedVoiceStatus>("GET", "/setup/voice/status"),
  startVoiceInstall,
  /** Stops the running voice install; staged files are removed. */
  cancelVoiceInstall: () => json<{ cancelled: boolean }>("DELETE", "/setup/voice/install"),
  testVoiceTts,
  speakReply,
  transcribeEphemeral,
  profile: () => json<Profile>("GET", "/profile"),
  decideProposal: (id: string, decision: "approve" | "dismiss") =>
    json<{ revision: ProfileUpdate | null }>("POST", `/profile/proposals/${id}/decide`, {
      decision,
    }),
  archiveGoal: (id: string) => json<ProfileUpdate>("POST", `/profile/goals/${id}/archive`),
  /** Undoes the latest change; with `revisionId`, only that change (`409` if a newer one exists). */
  undoProfile: (revisionId?: string) =>
    json<{ undone: ProfileUpdate | null; can_undo: boolean }>(
      "POST",
      "/profile/undo",
      revisionId ? { revision_id: revisionId } : {},
    ),
  removeStyle: (directive: string) =>
    json<ProfileUpdate>("POST", "/profile/style/remove", { directive }),
  claimSimplefin: (setup_token: string, replace = false) =>
    json<{ stored: boolean; slug: string }>("POST", "/connectors/simplefin/claim", {
      setup_token,
      ...(replace ? { replace: true } : {}),
    }),
  connectorStatus: () => json<ConnectorStatus>("GET", "/connectors/status"),
  /** Wakes the connector (or every poller of a Google account) now. `429` within 15 s of the last. */
  syncConnector: (slug: string) =>
    json<{ triggered: boolean }>("POST", `/connectors/${encodeURIComponent(slug)}/sync`),
  /** Tests the mailbox, stores it encrypted and starts syncing at once. */
  addMail: (preset: ImapPreset, username: string, password: string, replace = false, slug?: string) =>
    json<ConnectorAdded>("POST", "/connectors/imap", {
      preset,
      username,
      password,
      ...(replace ? { replace: true } : {}),
      ...(slug ? { slug } : {}),
    }),
  /** Tests the calendar's secret address, stores it encrypted and starts syncing at once. */
  addCalendar: (preset: CaldavPreset, url: string, replace = false) =>
    json<ConnectorAdded>("POST", "/connectors/caldav", {
      preset,
      url,
      ...(replace ? { replace: true } : {}),
    }),
  googleStatus: () => json<{ accounts: GoogleAccount[] }>("GET", "/connectors/google/status"),
  /**
   * Returns Google's consent URL to open. The client is `client_secret_json` if given, else a copy
   * of account `reuse_client_from`'s stored client, else the account's own stored client.
   */
  startGoogle: (
    scopes: GoogleScope[],
    client_secret_json?: string,
    slug?: string,
    reuse_client_from?: string,
  ) =>
    json<{ authorize_url: string; slug: string; expires_at: string }>(
      "POST",
      "/connectors/google/oauth/start",
      {
        scopes,
        ...(client_secret_json ? { client_secret_json } : {}),
        ...(slug ? { slug } : {}),
        ...(reuse_client_from && !client_secret_json ? { reuse_client_from } : {}),
      },
    ),
  /** Revokes the grant at Google (best effort) and wipes the client and tokens. */
  disconnectGoogle: (slug: string) =>
    json<{ deleted: boolean; revoked: boolean }>(
      "DELETE",
      `/connectors/google/${encodeURIComponent(slug)}`,
    ),
  /** Philips Hue (Issue #25a/#25b, loopback only): an 800 ms LAN scan for bridges. */
  hueDiscover: () => json<{ bridges: HueDiscoveredBridge[] }>("GET", "/connectors/hue/discover"),
  /** One link-button pairing attempt; nothing is stored until the button was pressed. */
  huePair: (ip: string, bridge_id?: string, slug?: string) =>
    json<HuePairResult>("POST", "/connectors/hue/pair", {
      ip,
      ...(bridge_id ? { bridge_id } : {}),
      ...(slug ? { slug } : {}),
    }),
  hueStatus: () => json<{ bridges: HueBridgeStatus[] }>("GET", "/connectors/hue/status"),
  /** Stops following the bridge and wipes its key from the vault. */
  hueDisconnect: (slug: string) =>
    json<{ deleted: boolean }>("DELETE", `/connectors/hue/${encodeURIComponent(slug)}`),
  /** Spotify (Issue #26a/#26b, loopback only): accounts and the exact redirect URI. */
  spotifyStatus: () => json<SpotifyStatus>("GET", "/connectors/spotify/status"),
  /** Starts PKCE sign-in with the owner's own Client ID; returns Spotify's consent URL to open. */
  spotifyStart: (client_id: string) =>
    json<{ auth_url: string; redirect_uri: string; slug: string; expires_at: string }>(
      "POST",
      "/connectors/spotify/oauth/start",
      { client_id },
    ),
  /** Wipes the account's client and tokens and stops its history sync. */
  spotifyDisconnect: (slug: string) =>
    json<{ deleted: boolean }>("DELETE", `/connectors/spotify/${encodeURIComponent(slug)}`),
  /** The live player and Connect devices (also for paired devices). */
  spotifyPlayer: () => json<SpotifyPlayer>("GET", "/spotify/player"),
  /** A 1-tap player command; `{ ok: false }` when no account is connected. */
  spotifyPlayerAction: (action: SpotifyPlayerAction, body?: { device_id?: string; play?: boolean }) =>
    json<{ ok: boolean }>("POST", `/spotify/player/${action}`, body ?? {}),
  /** The smart home card's 1-tap room tile (Issue #29b); `{ ok: false }` without a bridge. */
  toggleHueRoom: (room: string, on: boolean, brightness?: number) =>
    json<HueControlResult>("POST", "/hue/room", {
      room,
      on,
      ...(brightness === undefined ? {} : { brightness }),
    }),
  /** The room tile's dimmer and colors (Issue #32): never switches a smart plug. */
  controlHueRoom: (room: string, patch: HueLightPatch) =>
    json<HueControlResult>("POST", "/hue/room", { room, ...patch }),
  /** One light of the tile's drawer (Issue #32); a smart plug is refused with `403`. */
  controlHueLight: (light: string, patch: HueLightPatch) =>
    json<HueControlResult>("POST", "/hue/light", { light, ...patch }),
  /** The speaker `spotify__play` uses when none is named (loopback only). */
  spotifySetPreferredDevice: (device_name: string | null) =>
    json<{ preferred_device_name: string | null }>("PUT", "/spotify/preferred-device", {
      device_name,
    }),
  /** Brave Search (Issue #39b, loopback only): whether a key is saved, never the key itself. */
  braveSearchStatus: () => json<BraveSearchStatus>("GET", "/connectors/brave-search/status"),
  /** Saves the owner's Brave Search API key, encrypted in the vault. It is never echoed back. */
  saveBraveSearchKey: (apiKey: string) =>
    json<BraveSearchStatus>("POST", "/connectors/brave-search", { api_key: apiKey }),
  /** Forgets the key (`204`); image searches use Wikimedia Commons and Openverse again. */
  deleteBraveSearchKey: async () => {
    await send("DELETE", "/connectors/brave-search");
  },
  /** Issue #97b (loopback only): which provider local and API models search with. */
  webSearchStatus: () => json<WebSearchStatus>("GET", "/connectors/web-search/status"),
  /** Issue #106 (loopback only): read-only security self-audit and privacy diagnostics. */
  diagnosticsDoctor: () => json<DoctorReport>("GET", "/diagnostics/doctor"),
  /** Saves a self-hosted SearXNG address (loopback or private LAN IP, port >= 1024). */
  saveSearxngUrl: (url: string) => json<WebSearchStatus>("POST", "/connectors/searxng", { url }),
  /** Forgets the saved SearXNG address (`204`). */
  deleteSearxngUrl: async () => {
    await send("DELETE", "/connectors/searxng");
  },
  disconnect: (kind: ConnectorKind, slug: string) =>
    json<{ deleted: boolean }>(
      "DELETE",
      `/connectors/${encodeURIComponent(kind)}/${encodeURIComponent(slug)}`,
    ),
};

/**
 * A web image of a `web_images` card (Issue #39b) as a `Blob` for `URL.createObjectURL`, from the
 * daemon's same-origin `GET /media/image/:id`: loopback `fetch` (with `X-CP-CSRF`), the E2EE relay
 * or the desktop companion's native transport, whichever is active. `null` for a malformed id or
 * an image the daemon no longer holds (`404`).
 */
export function fetchMediaBlob(id: string, signal?: AbortSignal): Promise<Blob | null> {
  return fetchMediaBlobOver(activeTransport, id, signal);
}

/**
 * An imported vault photo thumbnail of a `vault_photos` card (Issue #114, ADR-067) as a `Blob`
 * for `URL.createObjectURL`, loaded from the daemon's authenticated `GET /media/vault-photo/:id`
 * over loopback `fetch` (with `X-CP-CSRF`), the E2EE relay, or Tauri's native transport.
 */
export function fetchVaultPhotoBlob(id: string, signal?: AbortSignal): Promise<Blob | null> {
  return fetchVaultPhotoBlobOver(activeTransport, id, signal);
}

/** Runs one chat turn. Aborting it stops the model; the daemon keeps what was written so far. */
export async function* streamChat(
  request: ChatRequest,
  signal: AbortSignal,
): AsyncGenerator<ChatEvent> {
  yield* activeTransport.streamChat(request, signal);
}
