/**
 * Entry barrel for the first-run setup wizard and Settings → Connections / Models & Voice sections.
 * Implementation lives in focused submodules under `./setup/`.
 */
export { ConnectionsSection } from "./setup/ConnectionsSection";
export {
  SPOTIFY_STATUS_TEXT,
  spotifyClientIdProblem,
  spotifySyncConnector,
} from "./setup/FinanceMediaHueCards";
export { ModelsVoiceSection } from "./setup/ModelsVoiceSection";
export { SetupWizard } from "./setup/SetupWizard";
