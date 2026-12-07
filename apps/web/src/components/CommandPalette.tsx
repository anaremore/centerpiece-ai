import { CornerDownLeft, type LucideIcon, Search } from "lucide-react";
import { type KeyboardEvent, type ReactNode, useEffect, useId, useRef, useState } from "react";
import { filterCommands, groupCommands, moveSelection, type PaletteItem } from "./commandPaletteModel";

export interface Command extends PaletteItem {
  icon: LucideIcon;
  /** A shortcut shown on the right, e.g. `⌘B`. */
  hint?: string;
  /** Issue #68: a second line, e.g. a search hit's snippet. */
  detail?: ReactNode;
  run: () => void;
}

/**
 * The `⌘K` launcher, built on the native `<dialog>`: the browser traps focus, makes the rest of
 * the page inert and closes it on Esc, so no dialog library is needed.
 *
 * Issue #68: `search` renders what also looks up what is typed (the chat search, loaded on
 * demand) while the palette is open; the items it hands back are listed after the matching actions.
 *
 * Issue #82: results stand in sections (Actions, Navigation, Recent Chats / Chats), each a labelled
 * `group` of the listbox; the arrow keys walk them top to bottom as shown.
 */
export function CommandPalette({
  open,
  onClose,
  commands,
  search,
}: {
  open: boolean;
  onClose: () => void;
  commands: Command[];
  search?: (query: string, onItems: (items: Command[]) => void) => ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);
  const [found, setFound] = useState<Command[]>([]);
  const listId = useId();
  /** Set by the arrow keys, so that only keyboard moves scroll the list (not the pointer). */
  const keyboardMove = useRef(false);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) {
      setQuery("");
      setSelected(0);
      setFound([]);
      element.showModal();
    } else if (!open && element.open) {
      element.close();
    }
  }, [open]);

  const sections = groupCommands([...filterCommands(commands, query), ...found]);
  const shown = sections.flatMap((section) => section.items);
  const active = shown[Math.min(selected, shown.length - 1)];

  useEffect(() => {
    if (!keyboardMove.current || !active) return;
    keyboardMove.current = false;
    document.getElementById(`${listId}-${active.id}`)?.scrollIntoView({ block: "nearest" });
  }, [active, listId]);

  function run(command: Command | undefined) {
    if (!command) return;
    onClose();
    command.run();
  }

  function onKeyDown(event: KeyboardEvent) {
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      keyboardMove.current = true;
      setSelected((index) =>
        Math.max(0, moveSelection(index, event.key === "ArrowDown" ? 1 : -1, shown.length)),
      );
    } else if (event.key === "Enter" && !event.nativeEvent.isComposing) {
      event.preventDefault();
      run(active);
    }
  }

  return (
    <dialog
      ref={dialog}
      aria-label="Quick actions"
      onClose={onClose}
      // A click on the backdrop lands on the dialog itself, outside its panel.
      onClick={(event) => event.target === event.currentTarget && onClose()}
      className="m-auto mt-[14vh] w-[calc(100%-2rem)] max-w-xl overflow-hidden rounded-2xl border border-line-strong bg-float p-0 text-text shadow-2xl backdrop:bg-black/40 backdrop:backdrop-blur-[2px]"
    >
      <div className="flex items-center gap-2.5 border-b border-line px-4">
        <Search aria-hidden className="size-4 shrink-0 text-muted" />
        <input
          autoFocus
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-activedescendant={active ? `${listId}-${active.id}` : undefined}
          aria-label="Search actions and chats"
          placeholder="Type a command or search chats…"
          value={query}
          onChange={(event) => {
            setQuery(event.target.value);
            setSelected(0);
          }}
          onKeyDown={onKeyDown}
          className="min-h-12 w-full bg-transparent text-[0.9375rem] outline-none placeholder:text-muted"
        />
        <kbd className="shrink-0 rounded border border-line px-1.5 font-mono text-[11px] text-muted">
          Esc
        </kbd>
      </div>
      <div id={listId} role="listbox" aria-label="Actions" className="max-h-80 overflow-y-auto p-1.5">
        {shown.length === 0 && <p className="px-3 py-6 text-center text-muted">No matches</p>}
        {sections.map(({ group, items }, index) => (
          // An index, not the name, in the id: "Recent Chats" has a space, which IDREFs split on.
          <ul key={group} role="group" aria-labelledby={`${listId}-g${index}`} className="pb-1 last:pb-0">
            <li
              role="presentation"
              id={`${listId}-g${index}`}
              className="px-3 pt-2 pb-1 text-[11px] font-medium tracking-wide text-muted"
            >
              {group}
            </li>
            {items.map((command) => {
              const isActive = command === active;
              const Icon = command.icon;
              return (
                <li
                  key={command.id}
                  id={`${listId}-${command.id}`}
                  role="option"
                  aria-selected={isActive}
                  onPointerMove={() => setSelected(shown.indexOf(command))}
                  onClick={() => run(command)}
                  className="flex min-h-10 cursor-pointer items-center gap-3 rounded-lg px-3 text-muted aria-selected:bg-text/[0.07] aria-selected:text-text"
                >
                  <Icon aria-hidden className="size-4 shrink-0" />
                  <span className="flex min-w-0 grow flex-col py-1.5">
                    <span className="truncate">{command.label}</span>
                    {command.detail && <span className="truncate text-xs">{command.detail}</span>}
                  </span>
                  {command.hint && (
                    <kbd className="shrink-0 font-mono text-[11px] text-muted">{command.hint}</kbd>
                  )}
                  {isActive && <CornerDownLeft aria-hidden className="size-3.5 shrink-0 text-muted" />}
                </li>
              );
            })}
          </ul>
        ))}
      </div>
      {open && search?.(query, setFound)}
    </dialog>
  );
}
