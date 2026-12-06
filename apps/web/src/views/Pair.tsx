import { ScanQrCode } from "lucide-react";
import { type FormEvent, useState } from "react";
import { useBrand } from "../brand";
import { Button, ErrorNote, Input } from "../components/ui";
import { type Paired, PairingError, browserSocketFactory, pairWithPin, pairWithQr } from "../relay/connector";
import { E2eeUnavailableError, e2eeCode, loadE2ee } from "../relay/e2ee";
import { takePairUrl } from "../relay/fragment";
import { scanForPairing } from "../relay/qrPairing";
import { registeredPairingQrScanner } from "../relay/runtime";
import { RelayError } from "../relay/transport";
import { completePairing } from "../relay/remoteSession";
import { RelayUrlError, isValidRelayUrl } from "../relay/relayUrl";

const CODE = /^[0-9]{4}-[0-9]{6}$/;

/** Taken once, when this chunk first loads; the address bar no longer has it. */
let scanned = takePairUrl();

function describe(error: unknown): string {
  if (error instanceof PairingError || error instanceof RelayError) {
    if (error instanceof RelayError && error.code === "rejected") {
      return "The daemon could not be verified, or the code was wrong. Ask for a new code and try again.";
    }
    return error.message;
  }
  if (error instanceof E2eeUnavailableError || error instanceof RelayUrlError) return error.message;
  switch (e2eeCode(error)) {
    case "pairing_expired":
      return "This pairing code has expired. Show a new one and try again.";
    case "invalid_pairing_url":
      return "This is not a valid pairing link.";
    case "invalid_pairing_code":
      return "A pairing code looks like 4821-739204.";
    case "invalid_time":
      return "This device's clock is not usable.";
    default:
      return "Pairing failed. Ask for a new code and try again.";
  }
}

/** Pairs this browser with a daemon through its relay, by scanned QR link or typed code. */
export function Pair({ problem }: { problem: string | null }) {
  const brand = useBrand();
  const [qr, setQr] = useState(scanned);
  const [relay, setRelay] = useState("");
  const [code, setCode] = useState("");
  const [failure, setFailure] = useState<string | null>(problem);
  const [busy, setBusy] = useState(false);
  // Only inside the iOS/Android app, and only with its native camera scanner plugin.
  const [scanner] = useState(registeredPairingQrScanner);

  async function run(pair: () => Promise<Paired>) {
    setBusy(true);
    setFailure(null);
    try {
      await completePairing(await pair());
    } catch (error) {
      setFailure(describe(error));
    } finally {
      setBusy(false);
    }
  }

  function pairScanned() {
    const url = qr;
    // One attempt per scan: a QR offer is single-use anyway. Cleared at module level too, so a
    // remounted view does not offer the spent link again.
    scanned = null;
    setQr(null);
    if (url) void run(async () => pairWithQr(await loadE2ee(), url, browserSocketFactory));
  }

  /** Opens the native scanner and pairs with what it read; cancelling is not an error. */
  async function scanAndPair() {
    if (!scanner || busy) return;
    setBusy(true);
    setFailure(null);
    const outcome = await scanForPairing(scanner);
    setBusy(false);
    if (outcome.kind === "failed") setFailure(outcome.message);
    if (outcome.kind !== "url") return;
    const url = outcome.url;
    await run(async () => pairWithQr(await loadE2ee(), url, browserSocketFactory));
  }

  function pairTyped(event: FormEvent) {
    event.preventDefault();
    const typed = code.trim();
    // A PIN is good for one attempt, so the field is cleared whatever happens.
    setCode("");
    void run(async () => pairWithPin(await loadE2ee(), relay.trim(), typed, browserSocketFactory));
  }

  const relayOk = isValidRelayUrl(relay.trim().replace(/\/+$/, ""));
  return (
    <main className="page-safe flex min-h-dvh items-center justify-center">
      <div className="flex w-full max-w-sm flex-col gap-4">
        <img src="/icon.svg" alt="" className="size-10" />
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Pair with {brand.display_name}</h1>
          <p className="mt-1 text-muted">
            Open Settings → Devices on the computer running {brand.daemon_name} and choose to pair a
            device. Everything between this device and that computer is end-to-end encrypted; the relay
            only passes it on.
          </p>
        </div>
        {failure && <ErrorNote>{failure}</ErrorNote>}
        {qr ? (
          <div className="flex flex-col gap-3">
            <p>This link pairs this browser with the computer that showed the QR code.</p>
            <Button look="primary" disabled={busy} onClick={pairScanned}>
              Pair this device
            </Button>
            <Button
              disabled={busy}
              onClick={() => {
                scanned = null;
                setQr(null);
              }}
            >
              Use a typed code instead
            </Button>
          </div>
        ) : (
          <form onSubmit={pairTyped} className="flex flex-col gap-4">
            {scanner && (
              <>
                <Button type="button" look="primary" disabled={busy} onClick={() => void scanAndPair()}>
                  <ScanQrCode aria-hidden className="size-4" />
                  {busy ? "Pairing…" : "Scan QR code"}
                </Button>
                <p className="text-center text-muted">or type the relay address and code</p>
              </>
            )}
            <label className="flex flex-col gap-1.5">
              Relay address
              <Input
                type="url"
                inputMode="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="wss://relay.example"
                className="font-mono"
                value={relay}
                onChange={(event) => setRelay(event.target.value)}
              />
            </label>
            {relay.trim() !== "" && !relayOk && (
              <ErrorNote>The relay must be a wss:// address (ws:// only to this machine).</ErrorNote>
            )}
            <label className="flex flex-col gap-1.5">
              Pairing code
              <Input
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                spellCheck={false}
                placeholder="4821-739204"
                className="font-mono"
                value={code}
                onChange={(event) => setCode(event.target.value)}
              />
            </label>
            <Button
              type="submit"
              look="primary"
              disabled={busy || !relayOk || !CODE.test(code.trim())}
            >
              {busy ? "Pairing…" : "Pair"}
            </Button>
          </form>
        )}
      </div>
    </main>
  );
}
