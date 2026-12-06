import type { Domain, DomainPolicy, TaskStatus } from "./api";

export const domainLabel: Record<Domain, string> = {
  audio: "Audio",
  health: "Health",
  finance: "Finance",
  email: "Email",
  calendar: "Calendar",
  notes: "Notes",
  tasks: "Tasks",
  smart_home: "Smart home",
  activity: "Activity",
  public: "Public",
  vision: "Vision",
  media: "Music",
};

export const policyLabel: Record<DomainPolicy, string> = {
  local_only: "Local only",
  ask_before_cloud: "Ask first",
  cloud_allowed: "Cloud",
};

export const statusLabel: Record<TaskStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  done: "Done",
  cancelled: "Cancelled",
};

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

export function formatDate(iso: string): string {
  return dateTime.format(new Date(iso));
}

/** `router_decision` -> `Router decision` */
export function humanize(identifier: string): string {
  const words = identifier.replaceAll("_", " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}
