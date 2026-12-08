import { useState } from "react";
import {
  api,
  type PrivacyPreset,
  type QrOffer,
  type SetupSettings,
  type SetupStatus,
} from "../../api";
import { useBrand } from "../../brand";
import { Button, ErrorNote } from "../../components/ui";
import { useAction, useResource } from "../../hooks";
import { QrCard } from "../Privacy";
import { enabledProfiles } from "../setupModel";
import { wizardAudioField } from "../voiceModel";
import { ConnectStep } from "./ConnectionsSection";
import { ModelsStep, useModelChoices } from "./ModelsVoiceSection";
import { ManagedBadge } from "./shared";

const STEPS = ["Models & Voice", "Privacy", "Connect", "Pair phone"] as const;

const PRESETS: { id: PrivacyPreset; title: string; text: string }[] = [
  {
    id: "open_default",
    title: "Open Default",
    text: "Everyday topics may use the cloud model without asking. Health, finance, audio and vision stay on this machine.",
  },
  {
    id: "balanced_ask",
    title: "Balanced (Ask First)",
    text: "Asks you every time before personal data would leave this machine.",
  },
  {
    id: "strict_local",
    title: "Strict Local",
    text: "Nothing personal ever leaves this machine. Public questions go to the cloud only with your consent.",
  },
];

/**
 * The first-run setup: four skippable steps. Settings are saved and applied after step 2, again
 * each time step 2 is left forward, so changes made after going back are never lost.
 */
export function SetupWizard({ status, onDone }: { status: SetupStatus; onDone: () => void }) {
  const brand = useBrand();
  const managed = status.managed_by_config;
  const [step, setStep] = useState(0);
  const [saved, setSaved] = useState(false);
  const discovery = useResource(() => api.discovery());
  const { local, setLocal, profiles, setProfiles, stt, setStt, tts, setTts, touched } =
    useModelChoices(status, discovery.data);
  // Starts from the policy in force; it is only sent once the user picks a preset, so clicking
  // through never loosens a stricter or custom policy.
  const [preset, setPreset] = useState<PrivacyPreset | undefined>(
    status.active_preset === "custom" ? undefined : status.active_preset,
  );
  const [presetChosen, setPresetChosen] = useState(false);
  const finish = useAction();

  const settings = (): SetupSettings => {
    const out: SetupSettings = {};
    if (!managed.local_model && local) {
      out.local_llm_backend = local.backend;
      out.local_llm_base_url = local.base_url;
      out.local_llm_model = local.model;
    }
    if (!managed.cloud && profiles) out.cloud_cli_profiles = enabledProfiles(profiles);
    if (!managed.privacy && presetChosen && preset) out.privacy_preset = preset;
    if (!managed.audio) {
      // Never the built-in voice's ephemeral URL, and never an untouched "Off" that would turn
      // off a built-in voice installed during this wizard.
      const sttUrl = wizardAudioField(stt ?? "", touched.stt);
      const ttsUrl = wizardAudioField(tts ?? "", touched.tts);
      if (sttUrl !== undefined) out.audio_stt_base_url = sttUrl;
      if (ttsUrl !== undefined) out.audio_tts_base_url = ttsUrl;
    }
    return out;
  };

  const next = () =>
    void finish.run(async () => {
      if (step === 1) {
        await api.completeSetup(settings());
        setSaved(true);
      }
      if (step === STEPS.length - 1) onDone();
      else setStep(step + 1);
    });

  const skip = () =>
    void finish.run(async () => {
      if (!saved) await api.completeSetup({});
      onDone();
    });

  return (
    <div className="safe-pt safe-px safe-pb fixed inset-0 z-50 overflow-y-auto bg-bg">
      <div className="mx-auto flex min-h-full max-w-2xl flex-col gap-6 px-4 py-8 md:py-12">
        <header className="flex items-start justify-between gap-4">
          <div className="min-w-0">
            <h1 className="text-xl font-semibold">Welcome to {brand.display_name}</h1>
            <p className="text-muted">Four quick steps. Everything can be changed later.</p>
          </div>
          <Button look="ghost" onClick={skip} disabled={finish.busy}>
            Skip
          </Button>
        </header>
        <ol className="grid grid-cols-2 gap-2 text-xs min-[420px]:grid-cols-4" aria-label="Setup steps">
          {STEPS.map((label, index) => (
            <li
              key={label}
              aria-current={index === step ? "step" : undefined}
              className={`border-t-2 pt-2 ${index <= step ? "border-text text-text" : "border-line text-muted"}`}
            >
              {index + 1}. {label}
            </li>
          ))}
        </ol>

        <section className="flex flex-col gap-5">
          {step === 0 && (
            <ModelsStep
              discovery={discovery}
              managed={managed}
              status={status}
              onVoiceChanged={() => void discovery.reload()}
              local={local}
              setLocal={setLocal}
              profiles={profiles ?? []}
              setProfiles={setProfiles}
              stt={stt ?? ""}
              setStt={setStt}
              tts={tts ?? ""}
              setTts={setTts}
            />
          )}
          {step === 1 && (
            <PrivacyStep
              preset={preset}
              custom={status.active_preset === "custom"}
              setPreset={(next) => {
                setPreset(next);
                setPresetChosen(true);
              }}
              managed={managed.privacy}
            />
          )}
          {step === 2 && <ConnectStep simplefinConnected={Boolean(status.simplefin_connected)} />}
          {step === 3 && <PairStep relay={status.relay_configured} />}
        </section>

        <ErrorNote>{finish.error}</ErrorNote>
        <footer className="mt-auto flex items-center justify-between gap-3 border-t border-line pt-4">
          <Button
            look="ghost"
            disabled={step === 0 || finish.busy}
            onClick={() => setStep(step - 1)}
          >
            Back
          </Button>
          <Button look="primary" onClick={next} disabled={finish.busy}>
            {step === STEPS.length - 1 ? "Start chatting" : step === 1 ? "Save & continue" : "Next"}
          </Button>
        </footer>
      </div>
    </div>
  );
}

function PrivacyStep(props: {
  preset: PrivacyPreset | undefined;
  custom: boolean;
  setPreset: (preset: PrivacyPreset) => void;
  managed: boolean;
}) {
  return (
    <>
      <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h2 className="font-medium">How private should answers be?</h2>
        {props.managed && <ManagedBadge />}
      </div>
      {props.custom && !props.managed && (
        <p className="text-muted">
          Your current policy is customized. It stays as it is unless you choose a preset here.
        </p>
      )}
      <div className="flex flex-col gap-2">
        {PRESETS.map((preset) => (
          <label
            key={preset.id}
            className={`flex cursor-pointer gap-3 rounded-lg border p-3 ${props.preset === preset.id ? "border-text" : "border-line"} ${props.managed ? "opacity-50" : ""}`}
          >
            <input
              type="radio"
              name="preset"
              disabled={props.managed}
              checked={props.preset === preset.id}
              onChange={() => props.setPreset(preset.id)}
            />
            <span>
              <span className="font-medium">{preset.title}</span>
              <span className="block text-muted">{preset.text}</span>
            </span>
          </label>
        ))}
      </div>
    </>
  );
}

function PairStep({ relay }: { relay: boolean }) {
  const [qr, setQr] = useState<QrOffer>();
  const pairing = useAction();
  return (
    <>
      <h2 className="font-medium">Pair your phone (optional)</h2>
      {relay ? (
        <>
          <p className="text-muted">Scan the code with your phone. It works once.</p>
          {qr ? (
            <QrCard key={qr.url} offer={qr} />
          ) : (
            <div>
              <Button
                disabled={pairing.busy}
                onClick={() => void pairing.run(async () => setQr(await api.pairQr()))}
              >
                Show QR code
              </Button>
            </div>
          )}
          <ErrorNote>{pairing.error}</ErrorNote>
        </>
      ) : (
        <p className="text-muted">
          Pairing needs a relay, which is not configured yet. You can add one and pair later under
          Settings → Devices → Remote relay.
        </p>
      )}
    </>
  );
}
