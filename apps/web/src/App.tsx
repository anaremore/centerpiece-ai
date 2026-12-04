import { Activity, ListTodo, LogOut, MessageSquare, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { api, type SetupStatus } from "./api";
import { BrandContext, useDaemonBrand } from "./brand";
import { OPEN_SETUP_EVENT } from "./hooks";
import { signOut, useSession } from "./session";
import { SignIn } from "./SignIn";
import { Chat } from "./views/Chat";
import { Privacy } from "./views/Privacy";
import { Pulse } from "./views/Pulse";
import { QuickChat } from "./views/QuickChat";
import { SetupWizard } from "./views/Setup";
import { TasksMemory } from "./views/TasksMemory";

const VIEWS = [
  { id: "pulse", label: "Pulse", short: "Pulse", icon: Activity },
  { id: "chat", label: "Chat", short: "Chat", icon: MessageSquare },
  { id: "memory", label: "Tasks & Memory", short: "Memory", icon: ListTodo },
  { id: "privacy", label: "Privacy & Devices", short: "Privacy", icon: ShieldCheck },
] as const;

export type ViewId = (typeof VIEWS)[number]["id"];

function currentView(): ViewId {
  const id = location.pathname.slice(1);
  return VIEWS.find((view) => view.id === id)?.id ?? "pulse";
}

function useView() {
  const [view, setView] = useState(currentView);
  useEffect(() => {
    const onPop = () => setView(currentView());
    addEventListener("popstate", onPop);
    return () => removeEventListener("popstate", onPop);
  }, []);
  const open = (next: ViewId) => {
    if (next !== currentView()) history.pushState(null, "", `/${next}`);
    setView(next);
  };
  return [view, open] as const;
}

function isQuickChatMode(): boolean {
  return (
    location.hash === "#/quick-chat" ||
    new URLSearchParams(location.search).get("mode") === "quick"
  );
}

export function App() {
  const brand = useDaemonBrand();
  const { status, rejected, epoch } = useSession();
  const quick = isQuickChatMode();
  return (
    <BrandContext value={brand}>
      {status === "signed_in" &&
        (quick ? <QuickChat key={epoch} /> : <Shell key={epoch} name={brand.display_name} />)}
      {status === "signed_out" && <SignIn rejected={rejected} />}
    </BrandContext>
  );
}

/**
 * Whether the setup wizard shows: on first run, and again whenever it is asked for. Without an
 * answer (an older daemon) it never shows.
 */
function useSetup() {
  const [status, setStatus] = useState<SetupStatus>();
  useEffect(() => {
    let current = true;
    const load = (reopen: boolean) =>
      api.setupStatus().then(
        (next) => current && setStatus(reopen ? { ...next, completed: false } : next),
        () => {},
      );
    void load(false);
    const reopen = () => void load(true);
    window.addEventListener(OPEN_SETUP_EVENT, reopen);
    return () => {
      current = false;
      window.removeEventListener(OPEN_SETUP_EVENT, reopen);
    };
  }, []);
  return { status, done: () => setStatus((old) => old && { ...old, completed: true }) };
}

function Shell({ name }: { name: string }) {
  const [view, open] = useView();
  // Chat stays mounted once opened, so that an answer keeps streaming while the user looks elsewhere.
  const [chatOpened, setChatOpened] = useState(view === "chat");
  if (view === "chat" && !chatOpened) setChatOpened(true);
  const setup = useSetup();

  return (
    <div className="flex h-dvh flex-col md:flex-row">
      {setup.status && !setup.status.completed && (
        <SetupWizard
          status={setup.status}
          onDone={() => {
            setup.done();
            open("chat");
          }}
        />
      )}
      <nav
        aria-label="Main"
        className="order-last flex shrink-0 border-t border-line bg-panel pb-[env(safe-area-inset-bottom)] md:order-first md:w-56 md:flex-col md:gap-1 md:border-t-0 md:border-r md:p-3"
      >
        <div className="hidden items-center gap-2.5 px-2 pt-1 pb-5 md:flex">
          <img src="/icon.svg" alt="" className="size-7" />
          <span className="truncate font-semibold">{name}</span>
        </div>
        {VIEWS.map(({ id, label, short, icon: Icon }) => (
          <a
            key={id}
            href={`/${id}`}
            aria-current={view === id ? "page" : undefined}
            onClick={(event) => {
              if (event.ctrlKey || event.metaKey || event.shiftKey) return;
              event.preventDefault();
              open(id);
            }}
            className="flex min-h-14 min-w-0 flex-1 flex-col items-center justify-center gap-1 px-1 text-center text-xs text-muted transition-colors hover:text-text aria-[current]:text-text md:min-h-10 md:flex-none md:flex-row md:justify-start md:gap-2.5 md:rounded-lg md:px-2.5 md:text-sm md:aria-[current]:bg-raised"
          >
            <Icon aria-hidden className="size-5 shrink-0 md:size-4" />
            <span className="md:hidden">{short}</span>
            <span className="truncate max-md:hidden">{label}</span>
          </a>
        ))}
        <button
          type="button"
          onClick={() => void signOut()}
          className="mt-auto hidden min-h-10 items-center gap-2.5 rounded-lg px-2.5 text-muted transition-colors hover:bg-raised hover:text-text md:flex"
        >
          <LogOut aria-hidden className="size-4" />
          Lock this browser
        </button>
      </nav>
      <main className="min-h-0 min-w-0 flex-1">
        {chatOpened && (
          <div hidden={view !== "chat"} className="h-full">
            <Chat active={view === "chat"} openApprovals={() => open("pulse")} />
          </div>
        )}
        {view !== "chat" && (
          <div className="h-full overflow-y-auto">
            <div className="mx-auto flex max-w-5xl flex-col gap-8 px-4 py-6 md:px-8 md:py-8">
              {view === "pulse" && <Pulse open={open} />}
              {view === "memory" && <TasksMemory />}
              {view === "privacy" && <Privacy />}
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
