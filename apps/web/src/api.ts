import { getToken, signOut } from "./session";

export const DOMAINS = [
  "audio",
  "health",
  "finance",
  "email",
  "calendar",
  "notes",
  "tasks",
  "smart_home",
  "activity",
  "public",
  "vision",
] as const;

export type Domain = (typeof DOMAINS)[number];
export type DomainPolicy = "local_only" | "ask_before_cloud" | "cloud_allowed";
export type Trust = "trusted_user" | "untrusted_external";
export type TaskStatus = "open" | "in_progress" | "done" | "cancelled";
export type RouteTarget = "auto" | "force_local" | "force_cloud";

export interface Brand {
  display_name: string;
  daemon_name: string;
  tagline: string;
}

export interface Insight {
  id: string;
  title: string;
  body: string;
  domain: Domain;
  trust: Trust;
  severity: "info" | "warning" | "urgent";
  acknowledged: boolean;
  created_at: string;
}

export interface Pulse {
  insights: Insight[];
  active_devices: number;
  cloud_model: string | null;
}

export interface Thread {
  id: string;
  title: string;
  taint_domains: Domain[];
  trust: Trust;
  locked_local: boolean;
  updated_at: string;
}

export interface Message {
  id: string;
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  model_used: string | null;
  created_at: string;
}

export interface Task {
  id: string;
  title: string;
  notes: string | null;
  status: TaskStatus;
  domain: Domain;
  trust: Trust;
  created_at: string;
}

export interface Memory {
  id: string;
  title: string;
  content: string;
  domain: Domain;
  trust: Trust;
  created_at: string;
}

export interface PrivacyPolicy {
  domain_policies: Record<Domain, DomainPolicy>;
  background_allow_cloud: boolean;
  monthly_cloud_budget_usd: number;
}

export interface AuditEvent {
  id: string;
  event_type: string;
  actor: string;
  domains: Domain[];
  trust: Trust;
  outcome: string;
  detail_json: string;
  created_at: string;
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  paired_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

export interface Devices {
  devices: Device[];
  pairing: { relay_url: string | null; qr_open: boolean; pin_open: boolean };
}

export interface QrOffer {
  url: string;
  relay_url: string;
  expires_at: string;
}

export interface PinOffer {
  code: string;
  nameplate: string;
  relay_url: string;
  expires_at: string;
}

export interface ChatRequest {
  thread_id: string;
  message: string;
  domains: Domain[];
  target: RouteTarget;
  use_memory: boolean;
  consent_token?: string;
}

export interface TurnStart {
  backend: "local" | "cloud";
  model: string;
  locked_local: boolean;
}

export interface ConsentQuestion {
  consent_token: string;
  expires_at: string;
  domains: Domain[];
  trust: Trust;
  preview_summary: string;
  est_cost_usd: number;
  cloud_model: string | null;
}

export type ChatEvent =
  | { type: "start"; data: TurnStart }
  | { type: "delta"; data: { text: string } }
  | { type: "consent_required"; data: ConsentQuestion }
  | { type: "done"; data: { message_id: string } }
  | { type: "error"; data: { code: string; message: string } };

export class ApiError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

async function send(method: string, path: string, body?: unknown, signal?: AbortSignal) {
  const token = getToken();
  const headers = new Headers();
  if (token) headers.set("authorization", `Bearer ${token}`);
  if (body !== undefined) headers.set("content-type", "application/json");
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (cause) {
    if (signal?.aborted) throw cause;
    throw new ApiError("unreachable", "The daemon is not answering. Check that it is running.");
  }
  if (response.status === 401) signOut(token);
  if (!response.ok) {
    const error = await response.json().then(
      (json) => json?.error,
      () => undefined,
    );
    throw new ApiError(
      error?.code ?? "http",
      error?.message ?? `The daemon answered with status ${response.status}.`,
    );
  }
  return response;
}

async function json<T>(method: string, path: string, body?: unknown): Promise<T> {
  return (await send(method, path, body)).json();
}

function query(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, String(value));
  }
  return search.size > 0 ? `?${search}` : "";
}

export const api = {
  brand: () => json<Brand>("GET", "/brand"),
  pulse: () => json<Pulse>("GET", "/pulse"),
  threads: async () => (await json<{ threads: Thread[] }>("GET", "/threads")).threads,
  createThread: (title: string) => json<Thread>("POST", "/threads", { title }),
  messages: (thread: string) =>
    json<{ thread: Thread; messages: Message[] }>("GET", `/threads/${thread}/messages?limit=500`),
  tasks: async (filter: { status?: TaskStatus; domain?: Domain; limit?: number } = {}) =>
    (await json<{ tasks: Task[] }>("GET", `/tasks${query(filter)}`)).tasks,
  createTask: (task: { title: string; domain: Domain }) => json<Task>("POST", "/tasks", task),
  setTaskStatus: (id: string, status: TaskStatus) =>
    json<Task>("POST", `/tasks/${id}/status`, { status }),
  memories: async (filter: { q?: string; domain?: Domain; limit?: number } = {}) =>
    (await json<{ memories: Memory[] }>("GET", `/memory${query(filter)}`)).memories,
  createMemory: (memory: { title: string; content: string; domain: Domain }) =>
    json<Memory>("POST", "/memory", memory),
  policy: () => json<PrivacyPolicy>("GET", "/privacy/policy"),
  savePolicy: (policy: PrivacyPolicy) => json<PrivacyPolicy>("PUT", "/privacy/policy", policy),
  audit: async (event_type?: string) =>
    (await json<{ events: AuditEvent[] }>("GET", `/audit${query({ event_type })}`)).events,
  devices: () => json<Devices>("GET", "/devices"),
  pairQr: () => json<QrOffer>("POST", "/devices/pair/qr"),
  pairPin: () => json<PinOffer>("POST", "/devices/pair/pin"),
  revoke: (id: string) => json<{ revoked: boolean }>("POST", `/devices/${id}/revoke`),
  revokeAll: () => json<{ revoked: number }>("POST", "/devices/revoke-all"),
};

/** Runs one chat turn. Aborting it stops the model; the daemon keeps what was written so far. */
export async function* streamChat(
  request: ChatRequest,
  signal: AbortSignal,
): AsyncGenerator<ChatEvent> {
  const response = await send("POST", "/chat", request, signal);
  if (!response.body) return;
  let buffer = "";
  for await (const chunk of response.body.pipeThrough(new TextDecoderStream())) {
    buffer += chunk;
    const blocks = buffer.split("\n\n");
    buffer = blocks.pop() ?? "";
    for (const block of blocks) {
      const event = parseEvent(block);
      if (event) yield event;
    }
  }
}

function parseEvent(block: string): ChatEvent | null {
  let type = "";
  let data = "";
  for (const line of block.split("\n")) {
    if (line.startsWith("event: ")) type = line.slice(7);
    if (line.startsWith("data: ")) data += line.slice(6);
  }
  // Keep-alive comments have neither.
  return type && data ? ({ type, data: JSON.parse(data) } as ChatEvent) : null;
}
