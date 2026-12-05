import { KeyRound } from "lucide-react";
import { loginWithPasskey } from "./apiHardening";
import { Button, ErrorNote } from "./components/ui";
import { hardening } from "./hardeningClient";
import { useAction } from "./hooks";
import { markSignedIn } from "./session";

/** "Sign in with passkey" on the lock screen (`localhost` only; see `passkeysAvailable`). */
export function PasskeySignIn() {
  const action = useAction();
  return (
    <div className="flex flex-col gap-2">
      <Button
        look="secondary"
        disabled={action.busy}
        onClick={() =>
          void action.run(async () => {
            // On success the daemon has set the session cookie; the app starts over signed in.
            await loginWithPasskey(hardening);
            markSignedIn();
          })
        }
      >
        <KeyRound aria-hidden className="size-4" />
        Sign in with passkey
      </Button>
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}
