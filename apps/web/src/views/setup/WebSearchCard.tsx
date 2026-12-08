import { Check, Image } from "lucide-react";
import { useState } from "react";
import { api, type WebSearchStatus } from "../../api";
import { Badge, Button, ErrorNote, Input } from "../../components/ui";
import { useAction, useResource } from "../../hooks";
import { useRemote } from "../../relay/remote";
import { searxngUrlProblem } from "../webSearchModel";

export function BraveSearchCard() {
  // The Brave Search key routes are loopback-only on the local daemon (Issue #39a).
  if (useRemote().mode === "remote") return null;
  return <BraveSearchCardLocal />;
}

/**
 * Optional Brave Search key for web image search (Issue #39b) and, Issue #97b, the web search of
 * local and API models, which can also use a self-hosted SearXNG instead. The key lives only in
 * this component's state until it is sent, then encrypted in the daemon's vault; it is never stored
 * in the browser or shown again.
 */
function BraveSearchCardLocal() {
  const status = useResource(api.braveSearchStatus);
  const webSearch = useResource(api.webSearchStatus);
  const braveConfigured = status.data?.configured === true;
  const anyConfigured = braveConfigured || webSearch.data?.searxng.configured === true;
  const [key, setKey] = useState("");
  const save = useAction();
  const remove = useAction();
  const busy = save.busy || remove.busy;
  return (
    <div className="flex flex-col gap-2 rounded-lg border border-line bg-panel p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-1.5 font-medium">
          <Image aria-hidden className="size-4 text-muted" /> Web & image search (optional)
        </p>
        {status.data !== undefined && (
          <Badge tone={anyConfigured ? "local" : "neutral"}>
            {anyConfigured ? "Connected" : "Not configured"}
          </Badge>
        )}
      </div>
      <p className="text-muted">
        Ask for pictures in chat and they are found on Wikimedia Commons and Openverse for free, with
        no key needed. Adding your own Brave Search API key broadens the results and lets local and
        API models search the web on public questions. The key is stored encrypted on this machine
        and never shown again.
      </p>
      {status.data === undefined && status.error === undefined ? (
        <p className="text-muted">Checking status…</p>
      ) : braveConfigured ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p role="status">
            <Check aria-hidden className="inline size-4" /> Brave Search key saved.
          </p>
          <Button
            look="ghost"
            disabled={busy}
            onClick={() =>
              void remove.run(async () => {
                await api.deleteBraveSearchKey();
                await Promise.all([status.reload(), webSearch.reload()]);
              })
            }
          >
            Remove key
          </Button>
        </div>
      ) : (
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const apiKey = key.trim();
            if (!apiKey) return;
            void save.run(async () => {
              await api.saveBraveSearchKey(apiKey);
              setKey("");
              await Promise.all([status.reload(), webSearch.reload()]);
            });
          }}
        >
          <Input
            type="password"
            className="min-w-0 flex-1 font-mono"
            aria-label="Brave Search API key"
            autoComplete="off"
            spellCheck={false}
            value={key}
            onChange={(event) => setKey(event.target.value)}
            placeholder="Brave Search API key"
          />
          <Button type="submit" disabled={busy || key.trim() === ""}>
            Save
          </Button>
        </form>
      )}
      <ErrorNote>{status.error ?? save.error ?? remove.error}</ErrorNote>
      <SearxngSettings status={webSearch.data} onChange={() => void webSearch.reload()} />
      <ErrorNote>{webSearch.error}</ErrorNote>
    </div>
  );
}

/**
 * Issue #97b: an optional self-hosted SearXNG for the web search of local and API models. Only an
 * address on this computer or a private LAN IP with its port; the daemon checks it again and never
 * echoes it. When set, it is used instead of Brave Search for web search (never both).
 */
function SearxngSettings({ status, onChange }: { status?: WebSearchStatus; onChange: () => void }) {
  const [url, setUrl] = useState("");
  const [problem, setProblem] = useState<string>();
  const save = useAction();
  const remove = useAction();
  const busy = save.busy || remove.busy;
  if (status === undefined) return null;
  const searxng = status.searxng;
  return (
    <div className="flex flex-col gap-2 border-t border-line pt-2">
      <p className="text-muted">
        Or use your own SearXNG for web search: on this computer (http://127.0.0.1:8888) or a private
        LAN address. When set, local and API models search there instead of Brave.
      </p>
      {searxng.from_config ? (
        <p role="status">
          <Check aria-hidden className="inline size-4" /> SearXNG is set in config.toml.
        </p>
      ) : searxng.configured ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p role="status">
            <Check aria-hidden className="inline size-4" /> SearXNG address saved.
          </p>
          <Button
            look="ghost"
            disabled={busy}
            onClick={() =>
              void remove.run(async () => {
                await api.deleteSearxngUrl();
                onChange();
              })
            }
          >
            Remove
          </Button>
        </div>
      ) : (
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const typed = url.trim();
            const why = searxngUrlProblem(typed);
            setProblem(why ?? undefined);
            if (why) return;
            void save.run(async () => {
              await api.saveSearxngUrl(typed);
              setUrl("");
              onChange();
            });
          }}
        >
          <Input
            type="url"
            inputMode="url"
            className="min-w-0 flex-1 font-mono"
            aria-label="SearXNG address"
            autoComplete="off"
            spellCheck={false}
            value={url}
            onChange={(event) => {
              setUrl(event.target.value);
              setProblem(undefined);
            }}
            placeholder="http://127.0.0.1:8888"
          />
          <Button type="submit" disabled={busy || url.trim() === ""}>
            Save
          </Button>
        </form>
      )}
      <ErrorNote>{problem ?? save.error ?? remove.error}</ErrorNote>
    </div>
  );
}
