import { type FormEvent, useState } from "react";
import { api, type Domain, DOMAINS, type Memory, type Task, type TaskStatus } from "../api";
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
} from "../components/ui";
import { message, optimistic, useAction, useDebounced, useResource } from "../hooks";
import { domainLabel, statusLabel } from "../labels";
import { memoryPatch, memoryProvenance, taskPatch } from "./memoryModel";

const domainOptions = DOMAINS.map((domain) => ({ value: domain, label: domainLabel[domain] }));
const statusOptions = Object.entries(statusLabel).map(([value, label]) => ({ value, label }));

export function TasksMemory() {
  return (
    <>
      <h1 className="text-2xl font-semibold tracking-tight">Tasks & Memory</h1>
      <Tasks />
      <Memories />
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
          className="size-4 align-middle accent-local"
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
  const q = useDebounced(search.trim());
  const memories = useResource(
    () => api.memories({ q, domain: filter || undefined, include_digests: !hideDigests }),
    `${filter} ${q} ${hideDigests}`,
    "memories",
  );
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
      await memories.reload();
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
          className="size-4 accent-local"
          checked={hideDigests}
          onChange={(event) => setHideDigests(event.target.checked)}
        />
        Hide chat digests
      </label>
      <ErrorNote>{action.error ?? memories.error}</ErrorNote>
      <Timeline
        label="Memories"
        items={memories.data?.map((memory) => ({
          id: memory.id,
          title: memory.title,
          body: editing?.id === memory.id ? editor(memory) : memory.content,
          at: memory.created_at,
          badges: (
            <>
              <DomainBadge domain={memory.domain} />
              <Badge>{memoryProvenance(memory.source_refs)}</Badge>
              <TrustBadge trust={memory.trust} />
            </>
          ),
          actions:
            editing?.id === memory.id ? undefined : (
              <>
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
            : hideDigests
              ? "No memories yet. Save the first one above, or show chat digests."
              : "No memories yet. Save the first one above."
        }
      />
    </Section>
  );
}
