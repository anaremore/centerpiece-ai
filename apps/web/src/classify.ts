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
    words("mg_dl blood_pressure blood_sugar blood_test heart_rate resting_heart my_weight my_sleep"),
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
 * Issue #39a: image nouns are `vision` (local only) by default, exactly like the daemon
 * (`is_world_photo_shape` / `has_photo_personal_cue` in Rust). One is `public` only when it is
 * followed by `of <topic>` or ends the prompt ("show me pics"), and the prompt has no personal cue.
 */
const PHOTO_NOUNS = words("photo photos picture pictures pic pics");
const PHOTO_FIRST_PERSON = words("my our i i've i'd im i'm we we've we're mine ours myself");
const PHOTO_PLACE_WORDS = words("from at in on during");
const PHOTO_EVENT_WORDS = words(
  "yesterday today tonight weekend weekends last night christmas wedding birthday party vacation trip beach holiday holidays honeymoon graduation anniversary reunion",
);
const PHOTO_DEFINITES = words("the those these that this");

const RELATIONS = words(
  "baby boss boyfriend brother coworker coworkers dad daughter family father fiance fiancee girlfriend grandma grandpa husband kid kids mom mother partner roommate sister son wife",
);
const WEAK = words("i i'm i've i'd i'll im me mine myself we we're we've ours");
/** Only nouns that never mean anything but software; see `TECH_POSSESSIONS` in Rust. */
const TECH_POSSESSIONS = words(
  "api cli code codebase compiler cpu crate css database dockerfile frontend backend function gpu html javascript json kubernetes makefile module python regex repo repository rust script server sql struct typescript",
);
const GENERIC_ME = words("tell show give help teach let explain walk");
const GENERIC_I = words("do can could should would shall will");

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

function isWorldPhotoShape(tokens: string[], i: number): boolean {
  if (tokens[i + 1] === "of") return i + 2 < tokens.length;
  return i + 1 === tokens.length && !(i > 0 && PHOTO_DEFINITES.has(tokens[i - 1] ?? ""));
}

/** A capitalized word that does not start a sentence ("pictures of Sarah"). */
function hasProperName(text: string): boolean {
  let sentenceStart = true;
  for (const [piece] of text.matchAll(/[\p{L}\p{N}']+|[.?!\n]/gu)) {
    if (/^[.?!\n]$/.test(piece)) {
      sentenceStart = true;
      continue;
    }
    const word = piece.replace(/^'+|'+$/g, "");
    if (!word) continue;
    const firstPerson = PHOTO_FIRST_PERSON.has(word.toLowerCase().replace(/'s$/, ""));
    if (/^\p{Uppercase}/u.test(word) && !sentenceStart && !firstPerson) return true;
    sentenceStart = false;
  }
  return false;
}

function hasPhotoPersonalCue(text: string, tokens: string[], excluded: boolean[]): boolean {
  const wordCue = tokens.some((token, j) => {
    if (excluded[j]) return false;
    if (RELATIONS.has(token) || PHOTO_PLACE_WORDS.has(token) || PHOTO_EVENT_WORDS.has(token)) {
      return true;
    }
    return (
      PHOTO_FIRST_PERSON.has(token) && !(token === "i" && j > 0 && GENERIC_I.has(tokens[j - 1] ?? ""))
    );
  });
  return wordCue || hasProperName(text);
}

function isDosage(token: string, next?: string): boolean {
  const match = /^(\d+)(mg|mcg)?$/.exec(token);
  if (!match) return false;
  return Boolean(match[2]) || next === "mg" || next === "mcg";
}

export function previewTopic(text: string): TopicPreview {
  const tokens = text
    .toLowerCase()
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
  const photoCue = hasPhotoPersonalCue(text, tokens, excluded);
  tokens.forEach((token, i) => {
    if (excluded[i]) return;
    const next = i + 1 < tokens.length && !excluded[i + 1] ? tokens[i + 1] : undefined;
    for (const [domain, single, pairs] of LEXICON) {
      if (single.has(token) || (next !== undefined && pairs.has(`${token}_${next}`))) {
        found.add(domain);
      }
    }
    if (isDosage(token, next)) found.add("health");
    if (PHOTO_NOUNS.has(token) && (!isWorldPhotoShape(tokens, i) || photoCue)) found.add("vision");
  });
  if (found.size > 0) return { domains: [...found], personal: false };

  const personal = tokens.some((token, i) => {
    if (RELATIONS.has(token)) return true;
    if (token === "my" || token === "our") {
      return !(i + 1 < tokens.length && (TECH_POSSESSIONS.has(tokens[i + 1] ?? "") || excluded[i + 1]));
    }
    if (!WEAK.has(token)) return false;
    const prev = tokens[i - 1] ?? "";
    if (token === "i") return !GENERIC_I.has(prev);
    if (token === "me") return !GENERIC_ME.has(prev);
    return true;
  });
  return personal ? { domains: ["notes"], personal } : { domains: ["public"], personal };
}
