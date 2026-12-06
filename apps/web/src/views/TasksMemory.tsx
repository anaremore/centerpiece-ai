import { type FormEvent, useState } from "react";
import { api, type Domain, DOMAINS, type Task, type TaskStatus } from "../api";
import { type Column, DataTable, FilterBar, Section, Timeline } from "../components";
import { dueAtFromInput, dueDateInput } from "../components/cardModel";
import {
  Button,
  DomainBadge,
  DomainSelect,
  ErrorNote,
  Input,
  TrustBadge,
} from "../components/ui";
import { message, optimistic, useAction, useDebounced, useResource } from "../hooks";
import { domainLabel, statusLabel } from "../labels";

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
      cell: (task) => (
        <span
          className={`wrap-anywhere ${task.status === "done" ? "text-muted line-through" : ""}`}
        >
          {task.title}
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
      cell: (task) => <TrustBadge trust={task.trust} />,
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
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [domain, setDomain] = useState<Domain>("notes");
  const q = useDebounced(search.trim());
  const memories = useResource(
    () => api.memories({ q, domain: filter || undefined }),
    `${filter} ${q}`,
    "memories",
  );
  const action = useAction();

  function add(event: FormEvent) {
    event.preventDefault();
    void action.run(async () => {
      await api.createMemory({ title, content, domain });
      setTitle("");
      setContent("");
      await memories.reload();
    });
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
      <ErrorNote>{action.error ?? memories.error}</ErrorNote>
      <Timeline
        label="Memories"
        items={memories.data?.map((memory) => ({
          id: memory.id,
          title: memory.title,
          body: memory.content,
          at: memory.created_at,
          badges: (
            <>
              <DomainBadge domain={memory.domain} />
              <TrustBadge trust={memory.trust} />
            </>
          ),
        }))}
        empty={q || filter ? "No memory matches." : "No memories yet. Save the first one above."}
      />
    </Section>
  );
}
