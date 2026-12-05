import {
  Activity,
  ListTodo,
  LogOut,
  MessageSquare,
  PanelLeftClose,
  PanelLeftOpen,
  ShieldCheck,
} from "lucide-react";
import { lazy, Suspense, useEffect, useState } from "react";
import { api, type SetupStatus } from "./api";
import { passkeysAvailable } from "./apiHardening";
import { BrandContext, useDaemonBrand } from "./brand";
import { Button, ErrorNote } from "./components/ui";
import { OPEN_SETUP_EVENT } from "./hooks";
import { startRemote, useRemote } from "./relay/remote";
import { signOut, useSession } from "./session";
import { SignIn } from "./SignIn";
import { Chat } from "./views/Chat";

// Only on the lock screen of `localhost` with WebAuthn; everyone else never downloads it.
const PasskeySignIn = lazy(() =>
  import("./PasskeySignIn").then((module) => ({ default: module.PasskeySignIn })),
);
// Only the remote web app ever shows it; loopback users never download it.
const Pair = lazy(() => import("./views/Pair").then((module) => ({ default: module.Pair })));
// Secondary views load on first use, which keeps the first download small. Chat, the shell and
// sign-in stay in the main bundle.
const Pulse = lazy(() => import("./views/Pulse").then((module) => ({ default: module.Pulse })));
const Privacy = lazy(() =>
  import("./views/Privacy").then((module) => ({ default: module.Privacy })),
);
const TasksMemory = lazy(() =>
  import("./views/TasksMemory").then((module) => ({ default: module.TasksMemory })),
);
const SetupWizard = lazy(() =>
  import("./views/Setup").then((module) => ({ default: module.SetupWizard })),
);
const QuickChat = lazy(() =>
  import("./views/QuickChat").then((module) => ({ default: module.QuickChat })),
);

/** A calm placeholder while a view's code loads: no spinner flash on a fast connection. */
function ViewLoading() {
  return <div aria-busy="true" className="min-h-24" />;
}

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
  const remote = useRemote();
  useEffect(startRemote, []);
  const quick = isQuickChatMode();
  return (
    <BrandContext value={brand}>
      {remote.mode === "local" && (
        <>
          {status === "signed_in" &&
            (quick ? (
              <Suspense fallback={<div aria-busy="true" className="h-dvh bg-bg" />}>
                <QuickChat key={epoch} />
              </Suspense>
            ) : (
              <Shell key={epoch} name={brand.display_name} />
            ))}
          {status === "signed_out" && (
            <SignIn
              rejected={rejected}
              extra={
                passkeysAvailable() && (
                  <Suspense fallback={null}>
                    <PasskeySignIn />
                  </Suspense>
                )
              }
            />
          )}
        </>
      )}
      {/* A paired device is signed in by its E2EE session; the loopback cookie plays no part. */}
      {remote.mode === "remote" && <Shell key={`remote-${remote.epoch}`} name={brand.display_name} />}
      {remote.mode === "pair" && (
        <Suspense fallback={null}>
          <Pair problem={remote.problem} />
        </Suspense>
      )}
      {remote.mode === "rejected" && <RemoteRejected />}
    </BrandContext>
  );
}

/** After a handshake failed authentication: try again, or forget the pairing and pair anew. */
function RemoteRejected() {
  const session = () => import("./relay/remoteSession");
  return (
    <main className="flex min-h-dvh items-center justify-center p-4">
      <div className="flex w-full max-w-sm flex-col gap-4">
        <ErrorNote>
          The daemon did not accept this device. It may have been revoked, or something between them
          is interfering.
        </ErrorNote>
        <Button look="primary" onClick={() => void session().then((s) => s.retry())}>
          Try again
        </Button>
        <Button look="danger" onClick={() => void session().then((s) => s.forget())}>
          Forget this pairing
        </Button>
      </div>
    </main>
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

function readBool(key: string): boolean {
  try {
    return localStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}

function Shell({ name }: { name: string }) {
  const [view, open] = useView();
  // Chat stays mounted once opened, so that an answer keeps streaming while the user looks elsewhere.
  const [chatOpened, setChatOpened] = useState(view === "chat");
  if (view === "chat" && !chatOpened) setChatOpened(true);
  const [navCollapsed, setNavCollapsed] = useState(() => readBool("cp.nav_collapsed"));
  const toggleNav = () =>
    setNavCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem("cp.nav_collapsed", next ? "1" : "0");
      } catch {
        // Private browsing or quota errors are harmless here.
      }
      return next;
    });
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "b") {
        event.preventDefault();
        toggleNav();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const setup = useSetup();

  return (
    <div className="flex h-dvh flex-col md:flex-row">
      {setup.status && !setup.status.completed && (
        <Suspense fallback={null}>
          <SetupWizard
            status={setup.status}
            onDone={() => {
              setup.done();
              open("chat");
            }}
          />
        </Suspense>
      )}
      <nav
        aria-label="Main"
        className={`order-last flex shrink-0 border-t border-line bg-panel pb-[env(safe-area-inset-bottom)] transition-[width] duration-150 md:order-first md:flex-col md:gap-1 md:border-t-0 md:border-r md:p-2 ${navCollapsed ? "md:w-14" : "md:w-56 md:p-3"}`}
      >
        <div
          className={`hidden items-center pt-1 pb-4 md:flex ${navCollapsed ? "justify-center" : "justify-between gap-2 px-2"}`}
        >
          {!navCollapsed && (
            <div className="flex min-w-0 items-center gap-2.5">
              <img src="/icon.svg" alt="" className="size-7 shrink-0" />
              <span className="truncate font-semibold">{name}</span>
            </div>
          )}
          <button
            type="button"
            onClick={toggleNav}
            aria-label={navCollapsed ? "Expand sidebar (Ctrl+B)" : "Collapse sidebar (Ctrl+B)"}
            title={navCollapsed ? "Expand sidebar (Ctrl+B)" : "Collapse sidebar (Ctrl+B)"}
            className="flex size-8 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text"
          >
            {navCollapsed ? (
              <PanelLeftOpen aria-hidden className="size-4" />
            ) : (
              <PanelLeftClose aria-hidden className="size-4" />
            )}
          </button>
        </div>
        {VIEWS.map(({ id, label, short, icon: Icon }) => (
          <a
            key={id}
            href={`/${id}`}
            aria-current={view === id ? "page" : undefined}
            title={navCollapsed ? label : undefined}
            onClick={(event) => {
              if (event.ctrlKey || event.metaKey || event.shiftKey) return;
              event.preventDefault();
              open(id);
            }}
            className={`flex min-h-14 min-w-0 flex-1 flex-col items-center justify-center gap-1 px-1 text-center text-xs text-muted transition-colors hover:text-text aria-[current]:text-text md:min-h-10 md:flex-none md:flex-row md:rounded-lg md:text-sm md:aria-[current]:bg-raised ${navCollapsed ? "md:justify-center md:px-0" : "md:justify-start md:gap-2.5 md:px-2.5"}`}
          >
            <Icon aria-hidden className="size-5 shrink-0 md:size-4" />
            <span className="md:hidden">{short}</span>
            {!navCollapsed && <span className="truncate max-md:hidden">{label}</span>}
          </a>
        ))}
        <button
          type="button"
          onClick={() => void signOut()}
          title={navCollapsed ? "Lock this browser" : undefined}
          aria-label="Lock this browser"
          className={`mt-auto hidden min-h-10 items-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex ${navCollapsed ? "justify-center px-0" : "gap-2.5 px-2.5"}`}
        >
          <LogOut aria-hidden className="size-4 shrink-0" />
          {!navCollapsed && <span className="truncate">Lock this browser</span>}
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
              <Suspense fallback={<ViewLoading />}>
                {view === "pulse" && <Pulse open={open} />}
                {view === "memory" && <TasksMemory />}
                {view === "privacy" && <Privacy />}
              </Suspense>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
