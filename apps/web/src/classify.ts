import type { Domain } from "./api";

/**
 * A preview of the daemon's Layer A classifier (`core-types/src/classify.rs`) for the composer's
 * topic chip. Only a hint while typing: the daemon classifies again, adds the domains of the
 * records it retrieves, and decides where the turn goes. Hard PII is mirrored only roughly
 * (dashed SSNs and Luhn-valid card numbers).
 */
export interface TopicPreview {
  domains: Domain[];
  personal: boolean;
}

const words = (list: string) => new Set(list.split(" "));

const EXCLUDED_WORDS = words("healthcheck healthchecks calver heartbleed taskmgr");
const EXCLUDED_BIGRAMS = words(
  "database_transaction database_transactions sql_transaction sql_transactions sqlite_transaction sqlite_transactions db_transaction db_transactions transaction_isolation transaction_log transaction_rollback transaction_commit transaction_deadlock load_balancer load_balances health_check health_checks health_endpoint health_probe bank_conflict bank_conflicts memory_bank memory_banks register_bank tokio_task tokio_tasks async_task async_tasks background_task background_tasks celery_task gradle_task task_manager task_queue task_runner task_scheduler mail_server smtp_server email_validation validate_email email_regex email_template email_templates calendar_versioning screenshot_test screenshot_tests smoke_test docker_volume docker_volumes persistent_volume volume_mount volume_mounts volume_claim ebs_volume speaker_notes speaker_diarization pain_point pain_points sleep_sort thread_sleep std_vector std_string std_map std_cout std_cin std_move std_thread std_io std_fs std_sync std_collections std_env std_mem std_ptr std_fmt std_unique_ptr std_shared_ptr std_optional std_array std_net std_process std_lib light_mode light_theme light_themes light_of of_light does_light light_speed light_year light_years light_novel light_novels light_rain light_source light_sources visible_light traffic_light traffic_lights screen_brightness display_brightness monitor_brightness image_brightness css_brightness brightness_contrast brightness_filter",
);

const LEXICON: [Domain, Set<string>, Set<string>][] = [
  [
    "health",
    words(
      "a1c allergy allergies antibiotic antibiotics anxiety bpm cardiologist cholesterol clinic depression dermatologist diabetes diabetic diagnosed diagnosis doctor doctors dosage dose doses fever glucose hdl headache hospital ibuprofen insomnia insulin lab labs ldl metformin medication medications medicine meds migraine mmhg nurse pain pharmacy physician prescribed prescription prescriptions slept surgery symptom symptoms therapist therapy vaccine mcg abortion adderall biopsy cancer chemo chemotherapy contraception hiv miscarriage mri ozempic pregnancy pregnant ssri ssris std stds sti tumor ultrasound xanax",
    ),
    words(
      "mg_dl blood_pressure blood_sugar blood_test heart_rate resting_heart my_weight my_sleep my_calories my_calorie my_macros my_protein my_carbs my_nutrition my_diet my_meals my_intake calorie_intake protein_intake i_ate i_eaten i_eat i_weigh",
    ),
  ],
  [
    "finance",
    words(
      "401k 1099 bank banking bills brokerage budget budgeting debt dividend dividends expense expenses invoice invoices ira irs loan loans mortgage paycheck payroll paypal refund rent roth salary savings simplefin spend spending spent tax taxes venmo zelle groceries bill income money payment payments transaction transactions",
    ),
    words(
      "401_k w_2 checking_account savings_account credit_card debit_card credit_score net_worth my_balance account_balance current_balance my_balances account_balances current_balances bank_balances card_balances",
    ),
  ],
  ["email", words("email emails inbox unread gmail outlook newsletter"), new Set()],
  [
    "calendar",
    words("agenda appointment appointments calendar meeting meetings rsvp schedule"),
    new Set(),
  ],
  [
    "tasks",
    words("chore chores deadline errand errands remind reminder reminders task tasks todo todos"),
    new Set(),
  ],
  [
    "smart_home",
    words("doorbell heater hvac light lights brightness roomba thermostat dehumidifier"),
    words("smart_home garage_door living_room home_assistant front_door"),
  ],
  [
    "media",
    words(
      "album albums episode episodes music playback playlist playlists podcast podcasts song songs speaker speakers spotify unpause volume",
    ),
    words(
      "now_playing what_playing currently_playing next_track previous_track skip_track this_track next_song skip_song pause_playback pause_music resume_playback resume_music resume_spotify pause_spotify",
    ),
  ],
  [
    "audio",
    words("dictation voicemail recordings"),
    words("voice_memo voice_memos voice_note voice_notes audio_note"),
  ],
  [
    "activity",
    words("activitywatch screentime"),
    words("screen_time app_usage browsing_history focus_time"),
  ],
  [
    "vision",
    words("screenshot screenshots selfie selfies webcam"),
    words(
      "camera_roll photo_library photo_libraries photos_library photo_album photo_albums photo_gallery photos_app google_photos icloud_photos apple_photos amazon_photos",
    ),
  ],
];

/**
 * Issue #52: generic image nouns ("photo", "pics") are not a domain cue, exactly like the daemon.
 * "my vacation pics" and "pictures of mom" are personal through `my` / `mom` (`notes`); only the
 * unambiguous image words and photo-collection phrases above are `vision`. The daemon also drops
 * `smart_home` / `media` on a hub without such a device (`ActiveCapabilities`); this preview does
 * not know the hub's devices and keeps them, so it can only over-warn, never under-warn.
 */

const RELATIONS = words(
  "baby boss boyfriend brother coworker coworkers dad daughter family father fiance fiancee girlfriend grandma grandpa husband kid kids mom mother partner roommate sister son wife",
);
/**
 * Issue #99 (ADR-060): weak first-person words, exactly `WEAK_FIRST_PERSON` in Rust. They are no
 * longer part of the daemon's Stage 1 floor (its local intent router judges them; the deleted
 * ADR-032 epistemic frames and the "how do I" / "tell me" / "my code" exemptions are gone in both
 * places). This preview cannot ask the local intent router, so it shows the daemon's fail-closed
 * fallback: any of them is `notes`. It can only over-warn, never under-warn.
 */
export const WEAK_FIRST_PERSON = words(
  "i i'm i've i'd i'll im me mine myself my we we're we've we'll we'd our ours",
);

/** US SSN written with dashes, or a 13 to 19 digit number with a valid Luhn check digit. */
function hasHardPii(text: string): boolean {
  if (/(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)/.test(text)) return true;
  for (const match of text.matchAll(/\d[\d -]{11,22}\d/g)) {
    const digits = match[0].replace(/[ -]/g, "");
    if (digits.length < 13 || digits.length > 19) continue;
    let sum = 0;
    for (let i = 0; i < digits.length; i++) {
      let d = Number(digits[digits.length - 1 - i]);
      if (i % 2 === 1) d = d * 2 > 9 ? d * 2 - 9 : d * 2;
      sum += d;
    }
    if (sum % 10 === 0) return true;
  }
  return false;
}

function isDosage(token: string, next?: string): boolean {
  const match = /^(\d+)(mg|mcg)?$/.exec(token);
  if (!match) return false;
  return Boolean(match[2]) || next === "mg" || next === "mcg";
}

function apostropheParts(token: string): string[] {
  return token.includes("'") ? token.split("'").filter(Boolean) : [];
}

export function previewTopic(text: string): TopicPreview {
  const tokens = text
    .toLowerCase()
    // Issue #54: curly apostrophes (phone keyboards) read like straight ones, as in Rust.
    .replaceAll("‘", "'")
    .replaceAll("’", "'")
    .split(/[^\p{L}\p{N}']+/u)
    .map((token) => token.replace(/^'+|'+$/g, "").replace(/'s$/, ""))
    .filter(Boolean);
  const excluded = tokens.map((token) => EXCLUDED_WORDS.has(token));
  tokens.forEach((token, i) => {
    if (i + 1 < tokens.length && EXCLUDED_BIGRAMS.has(`${token}_${tokens[i + 1]}`)) {
      excluded[i] = excluded[i + 1] = true;
    }
  });

  const found = new Set<Domain>();
  if (hasHardPii(text)) found.add("finance");
  tokens.forEach((token, i) => {
    if (excluded[i]) return;
    const parts = apostropheParts(token);
    const next = i + 1 < tokens.length && !excluded[i + 1] ? tokens[i + 1] : undefined;
    const nextParts = next ? apostropheParts(next) : [];
    for (const [domain, single, pairs] of LEXICON) {
      const singleHit = single.has(token) || parts.some((p) => single.has(p));
      const pairHit =
        next !== undefined &&
        (pairs.has(`${token}_${next}`) ||
          parts.some((p) => pairs.has(`${p}_${next}`)) ||
          nextParts.some((np) => pairs.has(`${token}_${np}`)) ||
          parts.some((p) => nextParts.some((np) => pairs.has(`${p}_${np}`))));
      if (singleHit || pairHit) {
        found.add(domain);
      }
    }
    if (isDosage(token, next) || parts.some((p) => isDosage(p, next))) found.add("health");
  });
  if (found.size > 0) return { domains: [...found], personal: false };

  const personal = tokens.some((token) => {
    const parts = apostropheParts(token);
    const any = (set: Set<string>) => set.has(token) || parts.some((p) => set.has(p));
    return any(RELATIONS) || any(WEAK_FIRST_PERSON);
  });
  return personal ? { domains: ["notes"], personal } : { domains: ["public"], personal };
}
