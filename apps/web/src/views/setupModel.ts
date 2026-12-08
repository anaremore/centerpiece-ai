import type {
  CliProfileSetting,
  CliProvider,
  Discovery,
  SetupSettings,
  SetupStatus,
} from "../api.ts";

/**
 * What the Models & Voice step starts from, shared by the first-run wizard and Settings. Kept free
 * of React so it can be tested on its own (Issue #34).
 */

/** As many CLI profiles as one failover takes (`MAX_CLI_PROFILES`). */
export const MAX_CLI_PROFILES = 8;

export interface LocalChoice {
  backend: NonNullable<SetupSettings["local_llm_backend"]>;
  base_url: string;
  model: string;
}

export type ProfileRow = CliProfileSetting & { key: string; folder: string; enabled: boolean };

/**
 * Issue #96: models offered per CLI in Settings → Models & Voice. The empty choice is the CLI's own
 * default. Claude Code takes its aliases; the Codex ones are the listed slugs of Codex 0.160.1.
 */
export const CLI_MODEL_CHOICES: Record<CliProvider, readonly string[]> = {
  claude: ["sonnet", "opus", "haiku"],
  codex: ["gpt-6.1-sol", "gpt-6-astra", "gpt-6-sol", "gpt-6-luna", "gpt-5.5"],
  gemini: ["gemini-2.5-pro", "gemini-2.5-flash"],
};

/** A profile's model choices: the default (`""`), the offered ones, and a saved one not offered. */
export function modelChoices(provider: CliProvider, current?: string | null): string[] {
  const offered = CLI_MODEL_CHOICES[provider];
  const saved = current?.trim();
  return ["", ...offered, ...(saved && !offered.includes(saved) ? [saved] : [])];
}

/**
 * The local model to show as chosen. Once setup is done (Settings), it is the model in use, so the
 * radio never claims a different one; on first run it is discovery's installed pick, else the
 * model in use if it is installed. Never pins a model that is not there on first run.
 */
export function preselect(found: Discovery, status: SetupStatus): LocalChoice | undefined {
  const effective = status.effective;
  if (status.completed && effective.local_llm_model) {
    return {
      backend: effective.local_llm_backend,
      base_url: effective.local_llm_base_url,
      model: effective.local_llm_model,
    };
  }
  const reachable = found.local_servers.filter((server) => server.reachable);
  const pick = found.recommendation.installed_pick;
  const pickServer = reachable.find((server) => server.kind === found.recommendation.installed_on);
  if (pick && pickServer) {
    return { backend: pickServer.backend, base_url: pickServer.base_url, model: pick };
  }
  // Keeps the model in use if it is installed; never pins one that is not.
  const current = reachable.find(
    (server) =>
      server.base_url === effective.local_llm_base_url &&
      server.models.some((model) => model.name === effective.local_llm_model),
  );
  return current
    ? {
        backend: effective.local_llm_backend,
        base_url: effective.local_llm_base_url,
        model: effective.local_llm_model,
      }
    : undefined;
}

/** The label a discovered profile is saved under: its folder name without the dot. */
function labelOf(folder: string): string {
  return folder.replace(/^\./u, "");
}

/**
 * The CLI profile rows, in failover order. With saved `cloud_cli_profiles` (Settings, or a wizard
 * run again), those come first, enabled and in their saved order, and newly discovered profiles are
 * appended unchecked; a saved profile that discovery no longer finds is kept, so saving never drops
 * it silently. Without saved profiles, every signed-in profile of an installed CLI is enabled, up
 * to `MAX_CLI_PROFILES`.
 */
export function profileRows(found: Discovery, status?: SetupStatus): ProfileRow[] {
  const discovered: ProfileRow[] = found.cli_profiles.map((profile) => ({
    key: `${profile.provider}:${profile.folder}`,
    folder: profile.folder,
    provider: profile.provider,
    // Folder names are unique, so the labels are too (`claude`, `claude-work`, …).
    label: labelOf(profile.folder),
    config_dir: profile.config_dir,
    enabled: false,
  }));

  // The daemon sends `null` for "never saved"; an empty list is a saved choice of no cloud model.
  const saved = status?.settings.cloud_cli_profiles;
  if (saved != null) {
    const rows: ProfileRow[] = [];
    const used = new Set<string>();
    for (const setting of saved.slice(0, MAX_CLI_PROFILES)) {
      const match = discovered.find(
        (row) =>
          !used.has(row.key) &&
          row.provider === setting.provider &&
          ((setting.label != null && row.label === setting.label) ||
            (setting.config_dir != null && row.config_dir === setting.config_dir)),
      );
      if (match) {
        used.add(match.key);
        rows.push({
          ...match,
          label: setting.label ?? match.label,
          model: setting.model ?? null,
          enabled: true,
        });
      } else {
        const folder = setting.label ?? setting.config_dir ?? setting.provider;
        const key = `saved:${setting.provider}:${folder}`;
        if (used.has(key)) continue;
        used.add(key);
        rows.push({
          key,
          folder,
          provider: setting.provider,
          label: setting.label ?? null,
          config_dir: setting.config_dir ?? null,
          model: setting.model ?? null,
          enabled: true,
        });
      }
    }
    return [...rows, ...discovered.filter((row) => !used.has(row.key))];
  }

  const installed = new Set(found.clis.filter((cli) => cli.installed).map((cli) => cli.provider));
  let enabled = 0;
  return discovered.map((row, index) => {
    const profile = found.cli_profiles[index];
    const usable = Boolean(profile?.signed_in) && installed.has(row.provider);
    const on = usable && enabled < MAX_CLI_PROFILES;
    if (on) enabled++;
    return { ...row, enabled: on };
  });
}

/**
 * The enabled rows as the daemon stores them, in failover order. A profile on its CLI's default
 * model is sent without `model` (Issue #96).
 */
export function enabledProfiles(rows: ProfileRow[]): CliProfileSetting[] {
  return rows
    .filter((row) => row.enabled)
    .map(({ provider, label, config_dir, model }) => {
      const chosen = model?.trim();
      return chosen ? { provider, label, config_dir, model: chosen } : { provider, label, config_dir };
    });
}
