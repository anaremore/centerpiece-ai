import {
  Activity,
  Archive,
  Command as CommandIcon,
  ListTodo,
  LogOut,
  MessageSquare,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  Plug,
  Settings2,
  ShieldCheck,
  Smartphone,
  Sun,
} from "lucide-react";
import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { api, type SetupStatus } from "./api";
import { ATTENTION_POLL_MS, needsAttention } from "./attention";
import { passkeysAvailable } from "./apiHardening";
import { BrandContext, useDaemonBrand } from "./brand";
import { type Command, CommandPalette } from "./components/CommandPalette";
import { ARCHIVE_CHAT_EVENT, NEW_CHAT_EVENT, OPEN_PALETTE_EVENT } from "./components/commandPaletteModel";
import { Button, ErrorNote, Skeleton } from "./components/ui";
import { OPEN_SETTINGS_EVENT, type SettingsTab } from "./hooks";
import { startRemote, useRemote } from "./relay/remote";
import { signOut, useSession } from "./session";
import { chatBackState, type ChatRoute, chatUrl, isChatDetail, routeOf, settingsUrl } from "./settingsRoute";
import { SignIn } from "./SignIn";
import { applyTheme, cycleTheme, readTheme, type ThemeChoice, themeLabel } from "./theme";

// Only on the lock screen of `localhost` with WebAuthn; everyone else never downloads it.
const PasskeySignIn = lazy(() =>
  import("./PasskeySignIn").then((module) => ({ default: module.PasskeySignIn })),
);
// Only the remote web app ever shows it; loopback users never download it.
const Pair = lazy(() => import("./views/Pair").then((module) => ({ default: module.Pair })));
// Secondary views load on first use, which keeps the first download small. The shell and
// sign-in stay in the main bundle.
// Issue #29b: Chat (and the structured cards it draws) is a chunk of its own too, fetched as soon
// as the shell renders it, so the core bundle keeps headroom under its gzip budget.
const Chat = lazy(() => import("./views/Chat").then((module) => ({ default: module.Chat })));
const PaletteChatSearch = lazy(() =>
  import("./components/PaletteChatSearch").then((module) => ({ default: module.PaletteChatSearch })),
);
const Pulse = lazy(() => import("./views/Pulse").then((module) => ({ default: module.Pulse })));
// Issue #34: Connections, Models & Voice, Privacy and Devices in one tabbed view.
const Settings = lazy(() =>
  import("./views/Settings").then((module) => ({ default: module.Settings })),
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

// Before the first paint, so a light-theme choice never flashes dark.
applyTheme(readTheme());

/** "⌘" on Apple platforms, "Ctrl+" elsewhere: for shortcut hints. */
const MOD =
  typeof navigator !== "undefined" && /Mac|iPhone|iPad|iPod/u.test(navigator.userAgent)
    ? "⌘"
    : "Ctrl+";

const themeIcon = { dark: Moon, light: Sun, system: Monitor } as const;

/**
 * A calm placeholder while a view's code loads: blank for 120ms (no flash on a fast loopback),
 * then a warm skeleton in the space the view will take (no jump on a slow relay). Issue #94.
 */
function ViewLoading() {
  return (
    <div className="flex flex-col gap-6">
      <Skeleton className="h-8 w-40" label="Loading view" />
      <Skeleton className="h-24" />
    </div>
  );
}

/**
 * Issue #94: whether Pulse needs the user (a tool call waiting, or an urgent insight), for the
 * nav's quiet dot. Re-checked when the view changes (so leaving Pulse clears it), when the app
 * comes back to the foreground, and every minute while it is on screen. A failed check is silent.
 */
function useAttention(view: string): boolean {
  const [attention, setAttention] = useState(false);
  useEffect(() => {
    let live = true;
    let gen = 0;
    let lastAt = 0;
    const check = () => {
      if (document.visibilityState === "hidden") return;
      const now = Date.now();
      if (gen > 0 && now - lastAt < 150) return;
      lastAt = now;
      const seq = ++gen;
      void Promise.allSettled([api.listApprovals(undefined, 50), api.pulse()]).then(([approvals, pulse]) => {
        if (!live || seq !== gen) return;
        setAttention(
          needsAttention({
            approvals: approvals.status === "fulfilled" ? approvals.value : undefined,
            insights: pulse.status === "fulfilled" ? pulse.value.insights : undefined,
            now: Date.now(),
          }),
        );
      });
    };
    check();
    const timer = window.setInterval(check, ATTENTION_POLL_MS);
    document.addEventListener("visibilitychange", check);
    window.addEventListener("focus", check);
    return () => {
      live = false;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", check);
      window.removeEventListener("focus", check);
    };
  }, [view]);
  return attention;
}

// Issue #64: Chats first, the tab a phone opens on.
const VIEWS = [
  { id: "chat", label: "Chats", short: "Chats", icon: MessageSquare },
  { id: "pulse", label: "Pulse", short: "Pulse", icon: Activity },
  { id: "memory", label: "Tasks & Memory", short: "Memory", icon: ListTodo },
  { id: "settings", label: "Settings", short: "Settings", icon: Settings2 },
] as const;

export type ViewId = (typeof VIEWS)[number]["id"];

interface Route {
  view: ViewId;
  /** The Settings tab asked for; Settings itself falls back when it is out of reach. */
  tab?: string;
  /** Issue #64: `"new"` or a thread id for Chat; absent for the chat list. */
  chat?: ChatRoute;
}

/**
 * The view (and Settings tab or chat) of the address bar. `/` is Chat, and `/privacy` still opens
 * Settings → Privacy.
 */
function currentRoute(): Route {
  const { id, tab, chat } = routeOf(location.pathname, location.search);
  const view = VIEWS.find((item) => item.id === id)?.id ?? "chat";
  if (view === "settings") return { view, tab };
  return view === "chat" && chat !== undefined ? { view, chat } : { view };
}

function useView() {
  const [route, setRoute] = useState(currentRoute);
  useEffect(() => {
    const onPop = () => setRoute(currentRoute());
    addEventListener("popstate", onPop);
    return () => removeEventListener("popstate", onPop);
  }, []);
  /**
   * Issue #64: shows the chat list, the new-chat composer or a thread. `replace` rewrites the
   * address in place (the first send from `/chat/new` becomes `/chat/<id>`, so Back is one step).
   */
  const openChat = useCallback((chat: ChatRoute, replace = false) => {
    const here = currentRoute();
    if (here.view !== "chat" || here.chat !== chat) {
      if (replace) history.replaceState(history.state, "", chatUrl(chat));
      // Opened from the list: the header's Back pops this entry instead of stacking a new one.
      else history.pushState(chatBackState(here.view === "chat" && here.chat === undefined), "", chatUrl(chat));
    }
    setRoute(chat === undefined ? { view: "chat" } : { view: "chat", chat });
  }, []);
  const open = useCallback(
    (next: ViewId, tab?: SettingsTab) => {
      // The Chats tab is the list (`/chat`), also from a thread's `/chat/<id>`.
      if (next === "chat") return openChat(undefined);
      const url = next === "settings" && tab ? settingsUrl(tab) : `/${next}`;
      const here = currentRoute();
      if (here.view !== next || (tab !== undefined && here.tab !== tab)) history.pushState(null, "", url);
      setRoute(next === "settings" ? { view: next, tab } : { view: next });
    },
    [openChat],
  );
  /** Switches the Settings tab in place: the tab is part of the address, not of the history. */
  const selectTab = (tab: SettingsTab) => {
    history.replaceState(history.state, "", settingsUrl(tab));
    setRoute({ view: "settings", tab });
  };
  return [route, open, selectTab, openChat] as const;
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
    <main className="page-safe flex min-h-dvh items-center justify-center">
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
 * Whether the first-run setup wizard shows: on this machine only, until setup is done or skipped.
 * Without an answer (an older daemon) it never shows. Afterwards everything lives in Settings.
 */
function useSetup(isRemote: boolean) {
  const [status, setStatus] = useState<SetupStatus>();
  useEffect(() => {
    if (isRemote) return;
    let current = true;
    api.setupStatus().then(
      (next) => current && setStatus(next),
      () => {},
    );
    return () => {
      current = false;
    };
  }, [isRemote]);
  return {
    status: isRemote ? undefined : status,
    done: () => setStatus((old) => old && { ...old, completed: true }),
  };
}

function readBool(key: string): boolean {
  try {
    return localStorage.getItem(key) === "1";
  } catch {
    return false;
  }
}

function Shell({ name }: { name: string }) {
  const [route, open, selectTab, openChat] = useView();
  const view = route.view;
  const attention = useAttention(view);
  // Issue #64: a phone's thread or new chat is full screen, its composer the bottom edge.
  const chatDetail = view === "chat" && isChatDetail(route.chat);
  const isRemote = useRemote().mode === "remote";
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [theme, setTheme] = useState<ThemeChoice>(readTheme);
  const switchTheme = () => setTheme((current) => cycleTheme(current));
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
    // Both work everywhere, also while typing in the composer, as in Linear and T3 Code.
    const onKey = (event: KeyboardEvent) => {
      if (!(event.ctrlKey || event.metaKey) || event.shiftKey || event.altKey) return;
      const key = event.key.toLowerCase();
      if (key === "b") {
        event.preventDefault();
        toggleNav();
      } else if (key === "k") {
        event.preventDefault();
        setPaletteOpen((value) => !value);
      }
    };
    // Issue #82: the phone's header trigger (no keyboard there) asks for it with an event.
    const onOpenPalette = () => setPaletteOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener(OPEN_PALETTE_EVENT, onOpenPalette);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(OPEN_PALETTE_EVENT, onOpenPalette);
    };
  }, []);
  // Deep links (empty cards, voice hints) ask for a Settings tab with `openSettings(tab)`.
  useEffect(() => {
    const onOpen = (event: Event) =>
      open("settings", (event as CustomEvent<SettingsTab | undefined>).detail);
    window.addEventListener(OPEN_SETTINGS_EVENT, onOpen);
    return () => window.removeEventListener(OPEN_SETTINGS_EVENT, onOpen);
  }, [open]);
  const setup = useSetup(isRemote);
  const ThemeIcon = themeIcon[theme];

  const commands: Command[] = [
    ...VIEWS.map(({ id, label, icon }) => ({
      id: `view-${id}`,
      label: `Go to ${label}`,
      group: "Navigation" as const,
      icon,
      run: () => open(id),
    })),
    {
      id: "new-chat",
      label: "New clean chat",
      keywords: ["start", "fresh", "conversation"],
      icon: Plus,
      run: () => {
        openChat("new");
        window.dispatchEvent(new Event(NEW_CHAT_EVENT));
      },
    },
    // Only while a chat is on screen: elsewhere there is no "current" chat to archive.
    ...(view === "chat"
      ? [
          {
            id: "archive-chat",
            label: "Archive current chat",
            keywords: ["hide", "tidy", "clean up", "conversation"],
            icon: Archive,
            run: () => window.dispatchEvent(new Event(ARCHIVE_CHAT_EVENT)),
          },
        ]
      : []),
    // Connections and models change over loopback only, so a paired device is not offered them.
    ...(isRemote
      ? []
      : [
          {
            id: "settings-connections",
            group: "Navigation" as const,
            label: "Settings: Connections",
            keywords: ["setup", "connect", "connectors", "accounts", "google", "email", "calendar"],
            icon: Plug,
            run: () => open("settings", "connections"),
          },
          {
            id: "settings-models",
            group: "Navigation" as const,
            label: "Settings: Models & Voice",
            keywords: ["setup", "model", "local", "cloud", "voice", "speech", "ollama"],
            icon: Settings2,
            run: () => open("settings", "models"),
          },
        ]),
    {
      id: "settings-usage",
      group: "Navigation" as const,
      label: "Settings: Usage",
      keywords: ["limits", "tokens", "cost", "budget", "quota", "savings"],
      icon: Activity,
      run: () => open("settings", "usage"),
    },
    {
      id: "settings-privacy",
      group: "Navigation" as const,
      label: "Settings: Privacy",
      keywords: ["forget", "strict local", "policy", "passkeys"],
      icon: ShieldCheck,
      run: () => open("settings", "privacy"),
    },
    {
      id: "settings-devices",
      group: "Navigation" as const,
      label: "Settings: Devices",
      keywords: ["pair", "phone", "revoke", "audit"],
      icon: Smartphone,
      run: () => open("settings", "devices"),
    },
    {
      id: "sidebar",
      label: "Toggle sidebar",
      hint: `${MOD}B`,
      keywords: ["collapse", "expand", "navigation"],
      icon: navCollapsed ? PanelLeftOpen : PanelLeftClose,
      run: toggleNav,
    },
    {
      id: "theme",
      label: `Switch theme (now ${themeLabel[theme]})`,
      keywords: ["dark", "light", "system", "appearance", "mode"],
      icon: ThemeIcon,
      run: switchTheme,
    },
    {
      id: "lock",
      label: "Lock this browser",
      keywords: ["sign out", "log out"],
      icon: LogOut,
      run: () => void signOut(),
    },
  ];

  const quiet =
    "hidden min-h-9 items-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:flex";

  return (
    <div className="safe-pt safe-px flex h-dvh flex-col md:flex-row md:safe-pb">
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        commands={commands}
        // Issue #68: chats and messages that match, opened at the message (loaded on demand).
        search={(query, onItems) => (
          <Suspense fallback={null}>
            <PaletteChatSearch query={query} onItems={onItems} onOpen={openChat} />
          </Suspense>
        )}
      />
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
        className={`order-last flex shrink-0 border-t border-line bg-panel safe-pb transition-[width] duration-150 md:order-first md:flex-col md:gap-0.5 md:border-t-0 md:border-r md:p-2 ${navCollapsed ? "md:w-14" : "md:w-56 md:p-3"} ${chatDetail ? "max-md:hidden" : ""}`}
      >
        <div
          className={`hidden items-center pt-1 pb-2 md:flex ${navCollapsed ? "justify-center" : "justify-between gap-2 px-2"}`}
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
            aria-label={`${navCollapsed ? "Expand" : "Collapse"} sidebar (${MOD}B)`}
            title={`${navCollapsed ? "Expand" : "Collapse"} sidebar (${MOD}B)`}
            className="flex size-8 shrink-0 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text"
          >
            {navCollapsed ? (
              <PanelLeftOpen aria-hidden className="size-4" />
            ) : (
              <PanelLeftClose aria-hidden className="size-4" />
            )}
          </button>
        </div>
        <button
          type="button"
          onClick={() => setPaletteOpen(true)}
          aria-label="Quick actions"
          aria-keyshortcuts="Control+K Meta+K"
          title={navCollapsed ? `Quick actions (${MOD}K)` : undefined}
          className={`${quiet} mb-2 border border-line bg-bg/40 ${navCollapsed ? "justify-center px-0" : "gap-2.5 px-2.5"}`}
        >
          <CommandIcon aria-hidden className="size-4 shrink-0" />
          {!navCollapsed && (
            <>
              <span className="grow truncate text-left">Quick actions…</span>
              <kbd className="font-mono text-[11px] text-muted">{MOD}K</kbd>
            </>
          )}
        </button>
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
            className={`group flex min-h-11 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 px-1 py-1 text-center text-[11px] leading-tight text-muted transition-colors hover:text-text aria-[current]:text-text md:min-h-9 md:flex-none md:flex-row md:gap-0 md:rounded-lg md:py-0 md:text-sm md:hover:bg-raised/60 md:aria-[current]:bg-raised md:aria-[current]:font-medium md:aria-[current]:shadow-[inset_0_0_0_1px_var(--line)] ${navCollapsed ? "md:justify-center md:px-0" : "md:justify-start md:gap-2.5 md:px-2.5"}`}
          >
            {/* Issue #93: on a phone the current tab's icon sits in a soft capsule. */}
            <span className="flex h-7 w-14 items-center justify-center rounded-full transition-colors group-aria-[current]:bg-raised md:contents">
              <span className="relative inline-flex shrink-0">
                <Icon aria-hidden className="size-[18px] shrink-0 md:size-4" />
                {/* Issue #94: a quiet dot, only while Pulse needs the user; nothing otherwise. */}
                {id === "pulse" && attention && (
                  <span aria-hidden className="absolute -top-0.5 -right-1 size-1.5 rounded-full bg-ask" />
                )}
              </span>
            </span>
            {id === "pulse" && attention && <span className="sr-only">(needs your attention)</span>}
            <span className="md:hidden">{short}</span>
            {!navCollapsed && <span className="truncate max-md:hidden">{label}</span>}
          </a>
        ))}
        <button
          type="button"
          onClick={switchTheme}
          aria-label={`Theme: ${themeLabel[theme]}. Switch theme`}
          title={`Theme: ${themeLabel[theme]} (click to switch)`}
          className={`${quiet} mt-auto ${navCollapsed ? "justify-center px-0" : "gap-2.5 px-2.5"}`}
        >
          <ThemeIcon aria-hidden className="size-4 shrink-0" />
          {!navCollapsed && <span className="truncate">Theme: {themeLabel[theme]}</span>}
        </button>
        <button
          type="button"
          onClick={() => void signOut()}
          title={navCollapsed ? "Lock this browser" : undefined}
          aria-label="Lock this browser"
          className={`${quiet} ${navCollapsed ? "justify-center px-0" : "gap-2.5 px-2.5"}`}
        >
          <LogOut aria-hidden className="size-4 shrink-0" />
          {!navCollapsed && <span className="truncate">Lock this browser</span>}
        </button>
      </nav>
      <main className="relative min-h-0 min-w-0 flex-1">
        {chatOpened && (
          <div hidden={view !== "chat"} className="h-full">
            <Suspense fallback={<ViewLoading />}>
              <Chat
                active={view === "chat"}
                route={view === "chat" ? route.chat : undefined}
                onRoute={openChat}
                openApprovals={() => open("pulse")}
              />
            </Suspense>
          </div>
        )}
        {view !== "chat" && (
          <div className="relative h-full overflow-y-auto">
            {/* Issue #82: the phone's way into the palette, level with the page title. */}
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Quick actions"
              aria-haspopup="dialog"
              className="absolute top-4.5 right-2 flex size-11 items-center justify-center rounded-lg text-muted transition-colors hover:bg-raised hover:text-text md:hidden"
            >
              <CommandIcon aria-hidden className="size-5" />
            </button>
            <div className="mx-auto flex max-w-5xl flex-col gap-8 px-4 py-6 md:px-8 md:py-8">
              <Suspense fallback={<ViewLoading />}>
                {view === "pulse" && <Pulse open={open} openThread={openChat} />}
                {view === "memory" && <TasksMemory />}
                {view === "settings" && <Settings tab={route.tab} onTab={selectTab} />}
              </Suspense>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
