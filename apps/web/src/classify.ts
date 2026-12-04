import type { Domain } from "./api";

/**
 * A preview of the daemon's Layer A classifier (`core-types/src/classify.rs`) for the composer's
 * topic chip. Only a hint while typing: the daemon classifies again, adds the domains of the
 * records it retrieves, and decides where the turn goes. Hard-PII detection is not mirrored here.
 */
export interface TopicPreview {
  domains: Domain[];
  personal: boolean;
}

const words = (list: string) => new Set(list.split(" "));

const EXCLUDED_WORDS = words("healthcheck healthchecks calver heartbleed taskmgr");
const EXCLUDED_BIGRAMS = words(
  "health_check health_checks health_endpoint health_probe bank_conflict bank_conflicts memory_bank memory_banks register_bank tokio_task tokio_tasks async_task async_tasks background_task background_tasks celery_task gradle_task task_manager task_queue task_runner task_scheduler mail_server smtp_server email_validation validate_email email_regex email_template email_templates calendar_versioning screenshot_test screenshot_tests smoke_test pain_point pain_points sleep_sort thread_sleep",
);

const LEXICON: [Domain, Set<string>, Set<string>][] = [
  [
    "health",
    words(
      "a1c allergy allergies antibiotic antibiotics anxiety bpm cardiologist cholesterol clinic depression dermatologist diabetes diabetic diagnosed diagnosis doctor doctors dosage dose doses fever glucose hdl headache hospital ibuprofen insomnia insulin lab labs ldl metformin medication medications medicine meds migraine mmhg nurse pain pharmacy physician prescribed prescription prescriptions slept surgery symptom symptoms therapist therapy vaccine mcg",
    ),
    words("mg_dl blood_pressure blood_sugar blood_test heart_rate resting_heart my_weight my_sleep"),
  ],
  [
    "finance",
    words(
      "401k 1099 bank banking bills brokerage budget budgeting debt dividend dividends expense expenses invoice invoices ira irs loan loans mortgage paycheck payroll paypal refund rent roth salary savings simplefin spend spending spent tax taxes venmo zelle groceries",
    ),
    words("401_k w_2 checking_account savings_account credit_card debit_card credit_score net_worth"),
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
    words("doorbell heater hvac lights roomba thermostat dehumidifier"),
    words("smart_home garage_door living_room home_assistant front_door"),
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
  ["vision", words("photo photos picture pictures screenshot screenshots selfie webcam"), new Set()],
];

const RELATIONS = words(
  "baby boss boyfriend brother coworker coworkers dad daughter family father fiance fiancee girlfriend grandma grandpa husband kid kids mom mother partner roommate sister son wife",
);
const WEAK = words("i i'm i've i'd i'll im me mine myself we we're we've ours");
const TECH = words(
  "algorithm api array async bash binary borrow build bug cpu gpu cargo class cli code compile compiler container css database debug docker error function git golang html http java javascript json kotlin kubernetes lambda library linux loop macro npm program python query react regex repo rust script server sql struct swift test tests trait typescript compiles deploy framework variable laptop app project crate module",
);
const GENERIC_ME = words("tell show give help teach let explain walk");
const GENERIC_I = words("do can could should would shall will if");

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
  let tech = false;
  tokens.forEach((token, i) => {
    if (TECH.has(token)) tech = true;
    if (excluded[i]) return;
    const next = i + 1 < tokens.length && !excluded[i + 1] ? tokens[i + 1] : undefined;
    for (const [domain, single, pairs] of LEXICON) {
      if (single.has(token) || (next !== undefined && pairs.has(`${token}_${next}`))) {
        found.add(domain);
      }
    }
    if (isDosage(token, next)) found.add("health");
  });
  if (found.size > 0) return { domains: [...found], personal: false };

  const personal = tokens.some((token, i) => {
    if (RELATIONS.has(token)) return true;
    if (token === "my" || token === "our") return !tech && !TECH.has(tokens[i + 1] ?? "");
    if (tech || !WEAK.has(token)) return false;
    const prev = tokens[i - 1] ?? "";
    if (token === "i") return !GENERIC_I.has(prev);
    if (token === "me") return !GENERIC_ME.has(prev);
    return true;
  });
  return personal ? { domains: ["notes"], personal } : { domains: ["public"], personal };
}
