import { type FormEvent, type ReactNode, useState } from "react";
import { useBrand } from "./brand";
import { Button, ErrorNote, Input } from "./components/ui";
import { signInWithToken } from "./session";

/** Shown without a session and after the daemon turned one down. */
export function SignIn({ rejected, extra }: { rejected: boolean; extra?: ReactNode }) {
  const brand = useBrand();
  const [token, setToken] = useState("");
  const [refused, setRefused] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const pasted = token.trim();
    if (!pasted) return;
    setBusy(true);
    setFailure(null);
    setRefused(false);
    try {
      // The token is traded for a session cookie and not kept by this page.
      const accepted = await signInWithToken(pasted);
      setRefused(!accepted);
      if (accepted) setToken("");
    } catch (error) {
      setFailure(error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page-safe flex min-h-dvh items-center justify-center">
      <form onSubmit={submit} className="flex w-full max-w-sm flex-col gap-4">
        <img src="/icon.svg" alt="" className="size-10" />
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Unlock {brand.display_name}</h1>
          <p className="mt-1 text-muted">
            Run <code className="font-mono">{brand.daemon_name} open</code> on this machine to sign in
            with one click. Or paste the access token from the{" "}
            <code className="font-mono">bootstrap.token</code> file that{" "}
            <code className="font-mono">{brand.daemon_name}</code> names when it starts.
          </p>
        </div>
        {(refused || rejected) && (
          <ErrorNote>
            {refused
              ? "The daemon did not accept that token."
              : "This browser's session has ended. Sign in again."}
          </ErrorNote>
        )}
        {failure && <ErrorNote>{failure}</ErrorNote>}
        <label className="flex flex-col gap-1.5">
          Access token
          <Input
            type="password"
            autoFocus
            autoComplete="off"
            spellCheck={false}
            className="font-mono"
            value={token}
            onChange={(event) => setToken(event.target.value)}
          />
        </label>
        <Button type="submit" look="primary" disabled={!token.trim() || busy}>
          Unlock
        </Button>
        {extra}
      </form>
    </main>
  );
}
