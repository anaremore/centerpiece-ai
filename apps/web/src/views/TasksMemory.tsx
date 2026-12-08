import { type FormEvent, useState } from "react";
import {
  api,
  ApiError,
  type ConflictKeep,
  type Domain,
  DOMAINS,
  type Memory,
  type MemoryConflict,
  type Task,
  type TaskStatus,
} from "../api";
import { type Column, DataTable, FilterBar, Section, Timeline } from "../components";
import { dueAtFromInput, dueDateInput } from "../components/cardModel";
import {
  Badge,
  Button,
  DomainBadge,
  DomainSelect,
  ErrorNote,
  Input,
  TrustBadge,
  trustLabel,
} from "../components/ui";
import { message, optimistic, useAction, useDebounced, useResource } from "../hooks";
import { domainLabel, formatDate, statusLabel } from "../labels";
import {
  conflictRefusal,
  keepRefusal,
  lifecycleNote,
  lifecycleQuery,
  MEMORY_STATES,
  memoriesIn,
  memoryPatch,
  memoryProvenance,
  type MemoryState,
  taskPatch,
} from "./memoryModel";

const domainOptions = DOMAINS.map((domain) => ({ value: domain, label: domainLabel[domain] }));
const statusOptions = Object.entries(statusLabel).map(([value, label]) => ({ value, label }));

type Pane = "tasks" | "memory";
const PANES: readonly { id: Pane; label: string }[] = [
  { id: "tasks", label: "Tasks" },
  { id: "memory", label: "Memory" },
];

export function TasksMemory() {
  // Issue #82: a phone shows one list at a time behind a `Tasks | Memory` switch; from `md` up
  // both stand on the page, and the switch is gone.
  const [pane, setPane] = useState<Pane>("tasks");
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Tasks & Memory</h1>
      <div
        role="group"
        aria-label="Show"
        className="-mt-4 grid grid-cols-2 gap-0.5 self-start rounded-xl bg-raised p-0.5 md:hidden"
      >
        {PANES.map((choice) => (
          <button
            key={choice.id}
            type="button"
            aria-pressed={pane === choice.id}
            onClick={() => setPane(choice.id)}
            className="min-h-11 min-w-24 rounded-[10px] px-4 text-sm font-medium text-muted transition-colors hover:text-text aria-pressed:bg-panel aria-pressed:text-text aria-pressed:shadow-xs"
          >
            {choice.label}
          </button>
        ))}
      </div>
      <div className={`contents ${pane === "tasks" ? "" : "max-md:hidden"}`}>
        <Tasks />
      </div>
      <div className={`contents ${pane === "memory" ? "" : "max-md:hidden"}`}>
        <Memories />
      </div>
    </>
  );
}

function Tasks() {
  const [status, setStatus] = useState<TaskStatus | "">("");
  const [title, setTitle] = useState("");
  const [domain, setDomain] = useState<Domain>("tasks");
  // `YYYY-MM-DD` from the date picker, or "" for no due date (Issue #29b).
  const [due, setDue] = useState("");
  const tasks = useResource(
    () => api.tasks({ status: status || undefined, limit: 500 }),
    status,
    "tasks",
  );
  const action = useAction();
  // Only the rows waiting for the daemon are locked; every other row stays usable.
  const [pendingTaskIds, setPendingTaskIds] = useState<ReadonlySet<string>>(() => new Set());
  const [rowError, setRowError] = useState<string>();
  // Issue #65: the task being edited in place, with its draft title and notes.
  const [editing, setEditing] = useState<{ id: string; title: string; notes: string }>();
  // A delete asks once more in place: the first click arms it, the second deletes.
  const [confirming, setConfirming] = useState<string>();

  function add(event: FormEvent) {
    event.preventDefault();
    void action.run(async () => {
      await api.createTask({ title, domain, due_at: dueAtFromInput(due) });
      setTitle("");
      setDue("");
      await tasks.reload();
    });
  }

  function setStatusOf(id: string, next: TaskStatus) {
    return (rows: Task[] | undefined) =>
      rows?.map((row) => (row.id === id ? { ...row, status: next } : row));
  }

  function setDueOf(id: string, dueAt: string | null) {
    return (rows: Task[] | undefined) =>
      rows?.map((row) => (row.id === id ? { ...row, due_at: dueAt } : row));
  }

  function lock(id: string) {
    setPendingTaskIds((ids) => new Set(ids).add(id));
    setRowError(undefined);
  }

  function unlock(id: string) {
    setPendingTaskIds((ids) => {
      const rest = new Set(ids);
      rest.delete(id);
      return rest;
    });
  }

  /** Sets or clears a task's due date in place, taken back if the daemon refuses. */
  function changeDue(task: Task, value: string) {
    if (pendingTaskIds.has(task.id)) return;
    const next = dueAtFromInput(value);
    if (value && next === null) return;
    if (dueDateInput(next) === dueDateInput(task.due_at)) return;
    lock(task.id);
    optimistic(
      tasks.mutate,
      setDueOf(task.id, next),
      setDueOf(task.id, task.due_at ?? null),
      () => api.updateTask(task.id, { due_at: next }),
    )
      .catch((cause) => setRowError(message(cause)))
      .finally(() => unlock(task.id));
  }

  function toggle(task: Task) {
    if (pendingTaskIds.has(task.id)) return;
    const next: TaskStatus = task.status === "done" ? "open" : "done";
    lock(task.id);
    optimistic(
      tasks.mutate,
      setStatusOf(task.id, next),
      setStatusOf(task.id, task.status),
      () => api.setTaskStatus(task.id, next),
    )
      .catch((cause) => setRowError(message(cause)))
      .finally(() => unlock(task.id));
  }

  /** Saves the task edit in place (Issue #65); the row stays open with the error if refused. */
  function saveEdit(task: Task, event: FormEvent) {
    event.preventDefault();
    if (!editing || pendingTaskIds.has(task.id)) return;
    const patch = taskPatch({ title: task.title, notes: task.notes }, editing);
    if (!patch) {
      if (editing.title.trim()) setEditing(undefined);
      return;
    }
    lock(task.id);
    api
      .updateTask(task.id, patch)
      .then((saved) => {
        tasks.mutate((rows) => rows?.map((row) => (row.id === task.id ? saved : row)));
        setEditing((cur) => (cur?.id === task.id ? undefined : cur));
      })
      .catch((cause) => setRowError(message(cause)))
      .finally(() => unlock(task.id));
  }

  /** Deletes a task for good (Issue #65) on the second click. */
  function remove(task: Task) {
    if (pendingTaskIds.has(task.id)) return;
    if (confirming !== task.id) {
      setConfirming(task.id);
      return;
    }
    setConfirming(undefined);
    lock(task.id);
    api
      .deleteTask(task.id)
      .then(() => {
        tasks.mutate((rows) => rows?.filter((row) => row.id !== task.id));
        setEditing((cur) => (cur?.id === task.id ? undefined : cur));
      })
      .catch((cause) => setRowError(message(cause)))
      .finally(() => unlock(task.id));
  }

  const columns: Column<Task>[] = [
    {
      id: "done",
      header: "Done",
      cell: (task) => (
        <input
          type="checkbox"
          className="squircle-check align-middle"
          aria-label={`Done: ${task.title}`}
          checked={task.status === "done"}
          disabled={pendingTaskIds.has(task.id)}
          aria-busy={pendingTaskIds.has(task.id) || undefined}
          onChange={() => toggle(task)}
        />
      ),
    },
    {
      id: "title",
      header: "Task",
      grow: true,
      cell: (task) =>
        editing?.id === task.id ? (
          <form onSubmit={(event) => saveEdit(task, event)} className="flex flex-col gap-1.5">
            <Input
              aria-label={`Title of the task ${task.title}`}
              maxLength={200}
              value={editing.title}
              autoFocus
              onChange={(event) => setEditing({ ...editing, title: event.target.value })}
            />
            <textarea
              aria-label={`Notes of the task ${task.title}`}
              placeholder="Notes (optional)"
              rows={2}
              maxLength={4000}
              className="resize-y rounded-lg border border-line bg-panel px-3 py-2 placeholder:text-muted"
              value={editing.notes}
              onChange={(event) => setEditing({ ...editing, notes: event.target.value })}
            />
            <div className="flex gap-2">
              <Button
                type="submit"
                look="primary"
                disabled={!editing.title.trim() || pendingTaskIds.has(task.id)}
              >
                Save
              </Button>
              <Button onClick={() => setEditing(undefined)}>Cancel</Button>
            </div>
          </form>
        ) : (
          <span className="flex flex-col">
            <span
              className={`wrap-anywhere ${task.status === "done" ? "text-muted line-through" : ""}`}
            >
              {task.title}
            </span>
            {task.notes && (
              <span className="text-xs whitespace-pre-wrap text-muted wrap-anywhere">{task.notes}</span>
            )}
          </span>
        ),
    },
    {
      id: "due",
      header: "Due",
      cell: (task) => <DueEditor task={task} busy={pendingTaskIds.has(task.id)} onChange={changeDue} />,
    },
    { id: "domain", header: "Domain", cell: (task) => <DomainBadge domain={task.domain} /> },
    {
      id: "trust",
      header: "Source",
      secondary: true,
      cell: (task) => <TrustBadge trust={task.trust} />,
      // The badge is silent for the user's own tasks; a copy still says where each came from.
      tsv: (task) => trustLabel[task.trust],
    },
    {
      id: "actions",
      header: "Actions",
      cell: (task) => (
        <span className="inline-flex gap-1">
          <button
            type="button"
            aria-label={`Edit the task ${task.title}`}
            title="Edit"
            disabled={pendingTaskIds.has(task.id) || editing?.id === task.id}
            onClick={() => setEditing({ id: task.id, title: task.title, notes: task.notes ?? "" })}
            className={`${rowAction} hover:text-text`}
          >
            Edit
          </button>
          <button
            type="button"
            aria-label={
              confirming === task.id
                ? `Confirm: delete the task ${task.title} for good`
                : `Delete the task ${task.title}`
            }
            title="Delete"
            disabled={pendingTaskIds.has(task.id)}
            onClick={() => remove(task)}
            onBlur={() => setConfirming((id) => (id === task.id ? undefined : id))}
            className={`${rowAction} hover:text-danger ${confirming === task.id ? "text-danger" : ""}`}
          >
            {confirming === task.id ? "Confirm delete" : "Delete"}
          </button>
        </span>
      ),
    },
  ];

  /** Issue #94: one column's cell, for the phone's stacked row. */
  const cellOf = (id: string, task: Task) => columns.find((column) => column.id === id)?.cell(task);

  return (
    <Section
      title="Tasks"
      actions={
        <FilterBar
          filters={[
            {
              id: "status",
              label: "Status",
              value: status,
              options: statusOptions,
              onChange: (value) => setStatus(value as TaskStatus | ""),
            },
          ]}
        />
      }
    >
      <form onSubmit={add} className="flex flex-wrap gap-2">
        <Input
          aria-label="New task"
          placeholder="Add a task"
          className="grow basis-48"
          maxLength={200}
          value={title}
          onChange={(event) => setTitle(event.target.value)}
        />
        <Input
          type="date"
          aria-label="Due date of the new task (optional)"
          title="Due date (optional)"
          className="w-40"
          value={due}
          onChange={(event) => setDue(event.target.value)}
        />
        <DomainSelect label="Domain of the new task" value={domain} onChange={setDomain} />
        <Button type="submit" look="primary" disabled={!title.trim() || action.busy}>
          Add task
        </Button>
      </form>
      <ErrorNote>{rowError ?? action.error ?? tasks.error}</ErrorNote>
      <DataTable
        label="Tasks"
        columns={columns}
        rows={tasks.data}
        rowKey={(task) => task.id}
        empty={status ? "No tasks with this status." : "No tasks yet. Add the first one above."}
        // Issue #94: Things-style on a phone: the check on the left, the title and notes wrapping
        // beside it, and due date, domain and actions on one compact line underneath.
        mobileRow={(task) => (
          <div className="flex items-start gap-1">
            <label className="-my-2.5 -ml-2.5 grid size-11 shrink-0 cursor-pointer place-items-center">
              {cellOf("done", task)}
            </label>
            <div className="flex min-w-0 flex-1 flex-col gap-1.5">
              {cellOf("title", task)}
              {editing?.id !== task.id && (
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
                  {cellOf("due", task)}
                  {cellOf("domain", task)}
                  {cellOf("trust", task)}
                  <span className="ml-auto">{cellOf("actions", task)}</span>
                </div>
              )}
            </div>
          </div>
        )}
      />
    </Section>
  );
}

/** A quiet text button for a row's Edit and Delete (Issue #65). */
const rowAction =
  "min-h-9 rounded-md px-2 text-xs text-muted hover:bg-raised disabled:opacity-50";

/**
 * A task's due date, edited in place (Issue #29b): a date picker that saves on change, tinted when
 * an open task is past due, and a clear button while one is set.
 */
function DueEditor({
  task,
  busy,
  onChange,
}: {
  task: Task;
  busy: boolean;
  onChange: (task: Task, value: string) => void;
}) {
  const value = dueDateInput(task.due_at);
  const open = task.status === "open" || task.status === "in_progress";
  const overdue = open && !!task.due_at && Date.parse(task.due_at) < Date.now();
  return (
    <span className="inline-flex items-center gap-1">
      <input
        type="date"
        aria-label={`Due date: ${task.title}`}
        value={value}
        disabled={busy}
        aria-busy={busy || undefined}
        onChange={(event) => onChange(task, event.target.value)}
        className={`min-h-9 rounded-md border bg-transparent px-1.5 text-xs tabular-nums disabled:opacity-60 ${
          overdue ? "border-ask/40 text-ask" : value ? "border-line text-text" : "border-line text-muted"
        }`}
      />
      {value && (
        <button
          type="button"
          aria-label={`Clear the due date of ${task.title}`}
          title="Clear due date"
          disabled={busy}
          onClick={() => onChange(task, "")}
          className="grid size-7 place-items-center rounded-md text-muted hover:bg-raised hover:text-text disabled:opacity-60"
        >
          ×
        </button>
      )}
    </span>
  );
}

function Memories() {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState<Domain | "">("");
  // Issue #65: the daemon's own chat digests are hidden unless the user asks to see them.
  const [hideDigests, setHideDigests] = useState(true);
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [domain, setDomain] = useState<Domain>("notes");
  // Issue #79: Active | Outdated | Archived.
  const [lifecycle, setLifecycle] = useState<MemoryState>("active");
  const q = useDebounced(search.trim());
  const memories = useResource(
    () =>
      api.memories({
        q,
        domain: filter || undefined,
        include_digests: !hideDigests,
        ...lifecycleQuery(lifecycle),
      }),
    `${filter} ${q} ${hideDigests} ${lifecycle}`,
    "memories",
  );
  const shown = memoriesIn(memories.data, lifecycle);
  // Issue #79: open possible conflicts; a quiet card only, never a notification.
  const conflicts = useResource(() => api.memoryConflicts(), "", "memory-conflicts");
  const action = useAction();
  const [editing, setEditing] = useState<{
    id: string;
    title: string;
    content: string;
    domain: Domain;
  }>();
  const [confirming, setConfirming] = useState<string>();

  function add(event: FormEvent) {
    event.preventDefault();
    void action.run(async () => {
      await api.createMemory({ title, content, domain });
      setTitle("");
      setContent("");
      await Promise.all([memories.reload(), conflicts.reload()]);
    });
  }

  /** Saves the memory edit (Issue #65); a new domain gives it a new id, so the list reloads. */
  function saveEdit(memory: Memory, event: FormEvent) {
    event.preventDefault();
    if (!editing) return;
    const patch = memoryPatch(memory, editing);
    if (!patch) {
      if (editing.title.trim() && editing.content.trim()) setEditing(undefined);
      return;
    }
    void action.run(async () => {
      const saved = await api.updateMemory(memory.id, patch);
      memories.mutate((rows) => {
        if (!rows) return rows;
        if (filter && saved.domain !== filter) {
          return rows.filter((row) => row.id !== memory.id);
        }
        return rows.map((row) => (row.id === memory.id ? saved : row));
      });
      setEditing((cur) => (cur?.id === memory.id ? undefined : cur));
      await memories.reload();
    });
  }

  /** Forgets a memory for good (Issue #65) on the second click. */
  function remove(memory: Memory) {
    if (confirming !== memory.id) {
      setConfirming(memory.id);
      return;
    }
    setConfirming(undefined);
    void action.run(async () => {
      await api.deleteMemory(memory.id);
      if (editing?.id === memory.id) setEditing(undefined);
      memories.mutate((rows) => rows?.filter((row) => row.id !== memory.id));
      conflicts.mutate((rows) => rows?.filter((c) => c.old_memory_id !== memory.id && c.new_memory_id !== memory.id));
      await conflicts.reload();
    });
  }

  /** Issue #79: archives (active) or restores (outdated or archived) in one click. */
  function moveOut(memory: Memory, change: (id: string) => Promise<Memory>) {
    void action.run(async () => {
      await change(memory.id);
      if (editing?.id === memory.id) setEditing(undefined);
      memories.mutate((rows) => rows?.filter((row) => row.id !== memory.id));
      // A conflict card shows whether each side is still active.
      await Promise.all([memories.reload(), conflicts.reload()]);
    });
  }

  function editor(memory: Memory) {
    if (!editing) return undefined;
    return (
      <form
        onSubmit={(event) => saveEdit(memory, event)}
        className="flex flex-col gap-2 whitespace-normal text-text"
      >
        <Input
          aria-label={`Title of the memory ${memory.title}`}
          maxLength={200}
          value={editing.title}
          autoFocus
          onChange={(event) => setEditing({ ...editing, title: event.target.value })}
        />
        <textarea
          aria-label={`Content of the memory ${memory.title}`}
          rows={4}
          maxLength={16000}
          className="resize-y rounded-lg border border-line bg-panel px-3 py-2"
          value={editing.content}
          onChange={(event) => setEditing({ ...editing, content: event.target.value })}
        />
        <div className="flex flex-wrap justify-end gap-2">
          <DomainSelect
            label={`Domain of the memory ${memory.title}`}
            value={editing.domain}
            onChange={(next) => setEditing({ ...editing, domain: next })}
          />
          <Button onClick={() => setEditing(undefined)}>Cancel</Button>
          <Button
            type="submit"
            look="primary"
            disabled={!editing.title.trim() || !editing.content.trim() || action.busy}
          >
            Save
          </Button>
        </div>
      </form>
    );
  }

  return (
    <Section title="Memory" description="Stored encrypted on this machine.">
      <form
        onSubmit={add}
        className="flex flex-col gap-2 rounded-xl border border-line bg-panel p-3"
      >
        <Input
          aria-label="Title of the new memory"
          placeholder="Title"
          maxLength={200}
          value={title}
          onChange={(event) => setTitle(event.target.value)}
        />
        <textarea
          aria-label="Content of the new memory"
          placeholder="What should be remembered?"
          maxLength={16000}
          rows={3}
          className="resize-y rounded-lg border border-line bg-panel px-3 py-2 placeholder:text-muted"
          value={content}
          onChange={(event) => setContent(event.target.value)}
        />
        <div className="flex flex-wrap justify-end gap-2">
          <DomainSelect label="Domain of the new memory" value={domain} onChange={setDomain} />
          <Button
            type="submit"
            look="primary"
            disabled={!title.trim() || !content.trim() || action.busy}
          >
            Save memory
          </Button>
        </div>
      </form>
      <FilterBar
        search={{ label: "Search memories", value: search, onChange: setSearch }}
        filters={[
          {
            id: "domain",
            label: "Domain",
            value: filter,
            options: domainOptions,
            onChange: (value) => setFilter(value as Domain | ""),
          },
        ]}
      />
      <label className="inline-flex min-h-9 items-center gap-2 self-start text-sm text-muted">
        <input
          type="checkbox"
          className="squircle-check"
          checked={hideDigests}
          onChange={(event) => setHideDigests(event.target.checked)}
        />
        Hide chat digests
      </label>
      <PossibleConflicts
        conflicts={conflicts.data}
        error={conflicts.error}
        onSettled={(id) => conflicts.mutate((rows) => rows?.filter((row) => row.id !== id))}
        reload={() => Promise.all([conflicts.reload(), memories.reload()]).then(() => undefined)}
      />
      <div role="group" aria-label="Memory state" className="flex flex-wrap gap-1.5">
        {MEMORY_STATES.map((state) => (
          <button
            key={state.value}
            type="button"
            aria-pressed={lifecycle === state.value}
            onClick={() => {
              setLifecycle(state.value);
              setEditing(undefined);
            }}
            className={`min-h-9 rounded-full border px-3 text-sm ${
              lifecycle === state.value
                ? "border-text bg-text text-bg"
                : "border-line text-muted hover:bg-raised hover:text-text"
            }`}
          >
            {state.label}
          </button>
        ))}
      </div>
      <ErrorNote>{action.error ?? memories.error}</ErrorNote>
      <Timeline
        label="Memories"
        items={shown?.map((memory) => ({
          id: memory.id,
          title: memory.title,
          body: editing?.id === memory.id ? editor(memory) : memory.content,
          at: memory.created_at,
          badges: (
            <>
              <DomainBadge domain={memory.domain} />
              <Badge>{memoryProvenance(memory.source_refs)}</Badge>
              <TrustBadge trust={memory.trust} />
              <LifecycleBadge memory={memory} />
            </>
          ),
          actions:
            editing?.id === memory.id ? undefined : (
              <>
                {lifecycle === "active" ? (
                  <button
                    type="button"
                    aria-label={`Archive the memory ${memory.title}`}
                    title="Archive: hide it from recall; restore it any time"
                    disabled={action.busy}
                    onClick={() => moveOut(memory, api.archiveMemory)}
                    className={`${rowAction} hover:text-text`}
                  >
                    Archive
                  </button>
                ) : (
                  <button
                    type="button"
                    aria-label={`Restore the memory ${memory.title}`}
                    title="Restore: make it active again"
                    disabled={action.busy}
                    onClick={() => moveOut(memory, api.restoreMemory)}
                    className={`${rowAction} hover:text-text`}
                  >
                    Restore
                  </button>
                )}
                {lifecycle === "active" && (
                  <button
                    type="button"
                    aria-label={`Edit the memory ${memory.title}`}
                    title="Edit"
                    disabled={action.busy}
                    onClick={() =>
                      setEditing({
                        id: memory.id,
                        title: memory.title,
                        content: memory.content,
                        domain: memory.domain,
                      })
                    }
                    className={`${rowAction} hover:text-text`}
                  >
                    Edit
                  </button>
                )}
                <button
                  type="button"
                  aria-label={
                    confirming === memory.id
                      ? `Confirm: delete the memory ${memory.title} for good`
                      : `Delete the memory ${memory.title}`
                  }
                  title="Delete"
                  disabled={action.busy}
                  onClick={() => remove(memory)}
                  onBlur={() => setConfirming((id) => (id === memory.id ? undefined : id))}
                  className={`${rowAction} hover:text-danger ${confirming === memory.id ? "text-danger" : ""}`}
                >
                  {confirming === memory.id ? "Confirm delete" : "Delete"}
                </button>
              </>
            ),
        }))}
        empty={
          q || filter
            ? "No memory matches."
            : lifecycle === "outdated"
              ? "No outdated memories. A memory replaced by a newer copy shows here."
              : lifecycle === "archived"
                ? "No archived memories."
                : hideDigests
              ? "No memories yet. Save the first one above, or show chat digests."
              : "No memories yet. Save the first one above."
        }
      />
    </Section>
  );
}

/** Issue #79: when an outdated or archived memory left the active list. */
function LifecycleBadge({ memory }: { memory: Memory }) {
  const note = lifecycleNote(memory);
  if (!note) return null;
  return (
    <Badge>
      {note.label}
      {note.at && <time dateTime={note.at}>{` · ${formatDate(note.at)}`}</time>}
    </Badge>
  );
}

const keepLabel: Record<ConflictKeep, string> = {
  old: "Keep older",
  new: "Keep newer",
  both: "Keep both",
};

/**
 * Issue #79: a calm review card of open possible conflicts (same subject, other content), each
 * pair side by side. Shown only while there is one; a quiet count, never a notification.
 */
function PossibleConflicts({
  conflicts,
  error,
  onSettled,
  reload,
}: {
  conflicts: MemoryConflict[] | undefined;
  error: string | undefined;
  onSettled: (id: string) => void;
  reload: () => Promise<void>;
}) {
  const [pending, setPending] = useState<string>();
  const [notes, setNotes] = useState<Record<string, string>>({});

  if (!conflicts?.length) return error ? <ErrorNote>{error}</ErrorNote> : null;

  function settle(conflict: MemoryConflict, keep: ConflictKeep) {
    if (pending) return;
    setPending(conflict.id);
    setNotes((cur) => {
      const rest = { ...cur };
      delete rest[conflict.id];
      return rest;
    });
    api
      .resolveMemoryConflict(conflict.id, keep)
      .then(() => {
        onSettled(conflict.id);
        return reload();
      })
      .catch((cause) => {
        const code = cause instanceof ApiError ? cause.code : "http";
        const refusal = conflictRefusal(code, message(cause));
        if (refusal.drop) onSettled(conflict.id);
        if (refusal.note) setNotes((cur) => ({ ...cur, [conflict.id]: refusal.note ?? "" }));
        if (refusal.reload) return reload();
      })
      .finally(() => setPending(undefined));
  }

  return (
    <section
      aria-label="Possible conflicts"
      className="flex flex-col gap-3 rounded-xl border border-line bg-panel p-3"
    >
      <div className="flex items-center gap-2">
        <h3 className="text-sm font-medium">Possible conflicts</h3>
        <Badge>
          <span aria-label={`${conflicts.length} to review`}>{conflicts.length}</span>
        </Badge>
      </div>
      <p className="text-xs text-muted">
        Two memories with the same subject say different things. Both stay in use until you choose.
      </p>
      <ul className="flex flex-col gap-3">
        {conflicts.map((conflict) => (
          <li key={conflict.id} className="flex flex-col gap-2">
            <div className="grid gap-2 sm:grid-cols-2">
              <ConflictSide label="Older" memory={conflict.old} />
              <ConflictSide label="Newer" memory={conflict.new} />
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              {(["old", "new", "both"] as const).map((keep) => {
                const refused = keepRefusal(conflict, keep);
                return (
                  <Button
                    key={keep}
                    look={keep === "both" ? "ghost" : "secondary"}
                    title={refused}
                    aria-label={`${keepLabel[keep]}: ${conflict.new.title}`}
                    disabled={!!refused || pending === conflict.id}
                    aria-busy={pending === conflict.id || undefined}
                    onClick={() => settle(conflict, keep)}
                  >
                    {keepLabel[keep]}
                  </Button>
                );
              })}
            </div>
            <ErrorNote>{notes[conflict.id]}</ErrorNote>
          </li>
        ))}
      </ul>
    </section>
  );
}

function ConflictSide({ label, memory }: { label: string; memory: Memory }) {
  return (
    <div className="flex min-w-0 flex-col gap-1 rounded-lg border border-line p-2.5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-2 text-xs text-muted">
        <span className="font-medium">{label}</span>
        <time dateTime={memory.created_at} className="tabular-nums">
          {formatDate(memory.created_at)}
        </time>
      </div>
      <span className="font-medium wrap-anywhere">{memory.title}</span>
      <span className="whitespace-pre-wrap text-muted wrap-anywhere">{memory.content}</span>
      <div className="flex flex-wrap gap-1.5">
        <TrustBadge trust={memory.trust} />
        <LifecycleBadge memory={memory} />
      </div>
    </div>
  );
}
