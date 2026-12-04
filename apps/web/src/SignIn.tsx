import { type FormEvent, useState } from "react";
import { useBrand } from "./brand";
import { Button, ErrorNote, Input } from "./components/ui";
import { signIn } from "./session";

/** Shown without a token and after the daemon turned one down. */
export function SignIn({ rejected }: { rejected: boolean }) {
  const brand = useBrand();
  const [token, setToken] = useState("");
  const [remember, setRemember] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (token.trim()) signIn(token.trim(), remember);
  }

  return (
    <main className="flex min-h-dvh items-center justify-center p-4">
      <form onSubmit={submit} className="flex w-full max-w-sm flex-col gap-4">
        <img src="/icon.svg" alt="" className="size-10" />
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Unlock {brand.display_name}</h1>
          <p className="mt-1 text-muted">
            Enter the access token of this machine. When <code className="font-mono">{brand.daemon_name}</code>{" "}
            starts, it prints where to find it.
          </p>
        </div>
        {rejected && (
          <ErrorNote>
            The daemon did not accept that token. Unless you configured one, it changes at every start.
          </ErrorNote>
        )}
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
        <label className="flex items-center gap-2 text-muted">
          <input
            type="checkbox"
            className="size-4 accent-local"
            checked={remember}
            onChange={(event) => setRemember(event.target.checked)}
          />
          Remember it in this browser
        </label>
        <Button type="submit" look="primary" disabled={!token.trim()}>
          Unlock
        </Button>
      </form>
    </main>
  );
}
