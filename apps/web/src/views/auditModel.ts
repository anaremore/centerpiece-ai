/**
 * Issue #117: pure state and pagination model for the Audit Log in Settings -> Devices.
 * No DOM, no React, so `node --test` can exercise every transition directly.
 */

export const AUDIT_PAGE_SIZE = 50;
export const AUDIT_SEARCH_DEBOUNCE_MS = 250;
export const MAX_AUDIT_QUERY_CHARS = 200;

export interface AuditFilterState {
  eventType: string;
  query: string;
}

export interface AuditPagePayload<T> {
  events: readonly T[];
  next_cursor: string | null;
  has_more: boolean;
}

export interface AuditLogState<T> {
  /** `undefined` before the first page settles (so `<DataTable />` shows its loading state). */
  events: T[] | undefined;
  nextCursor: string | null;
  hasMore: boolean;
  loading: boolean;
  loadingMore: boolean;
  error: string | undefined;
  /** Monotonic request token guarding against out-of-order/stale responses. */
  requestId: number;
}

/** Trims and caps the search query to `MAX_AUDIT_QUERY_CHARS` Unicode scalar values. */
export function normalizeAuditQuery(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  const chars = Array.from(trimmed);
  return chars.length <= MAX_AUDIT_QUERY_CHARS
    ? trimmed
    : chars.slice(0, MAX_AUDIT_QUERY_CHARS).join("");
}

/** True when either an event-type filter or a non-empty search query is active. */
export function hasActiveAuditFilter(filter: AuditFilterState): boolean {
  return Boolean(filter.eventType.trim() || normalizeAuditQuery(filter.query));
}

/** Empty-table message: distinguishes a filtered/searched zero-hit view from an empty vault. */
export function auditEmptyMessage(filter: AuditFilterState): string {
  return hasActiveAuditFilter(filter) ? "No matching audit entries." : "Nothing recorded yet.";
}

/** Builds normalized `api.audit(...)` parameters, omitting blank fields. */
export function buildAuditQueryParams(
  filter: AuditFilterState,
  before?: string,
  limit = AUDIT_PAGE_SIZE,
): { eventType?: string; q?: string; before?: string; limit: number } {
  const eventType = filter.eventType.trim() || undefined;
  const q = normalizeAuditQuery(filter.query) || undefined;
  return {
    ...(eventType ? { eventType } : {}),
    ...(q ? { q } : {}),
    ...(before ? { before } : {}),
    limit,
  };
}

/** Appends a subsequent page of events while skipping any ID already present in `existing`. */
export function appendAuditPage<T extends { id: string }>(
  existing: readonly T[],
  incoming: readonly T[],
): T[] {
  if (incoming.length === 0) return [...existing];
  const seen = new Set(existing.map((item) => item.id));
  const out = [...existing];
  for (const item of incoming) {
    if (seen.has(item.id)) continue;
    seen.add(item.id);
    out.push(item);
  }
  return out;
}

export function createInitialAuditState<T>(): AuditLogState<T> {
  return {
    events: undefined,
    nextCursor: null,
    hasMore: false,
    loading: false,
    loadingMore: false,
    error: undefined,
    requestId: 0,
  };
}

/**
 * Starts a fresh page-1 load (initial mount, filter/query change, or explicit reload).
 * Resets pagination cursors and advances `requestId` so any in-flight older load or "Load more"
 * response is discarded when it settles.
 */
export function beginAuditReload<T>(state: AuditLogState<T>): {
  state: AuditLogState<T>;
  requestId: number;
} {
  const requestId = state.requestId + 1;
  return {
    requestId,
    state: {
      ...state,
      nextCursor: null,
      hasMore: false,
      loading: true,
      loadingMore: false,
      error: undefined,
      requestId,
    },
  };
}

/**
 * Starts fetching the next page using `state.nextCursor`, or returns `null` when pagination is
 * unavailable or another request is already in flight.
 */
export function beginAuditLoadMore<T>(state: AuditLogState<T>): {
  state: AuditLogState<T>;
  requestId: number;
  cursor: string;
} | null {
  if (state.loading || state.loadingMore || !state.hasMore || !state.nextCursor) {
    return null;
  }
  const requestId = state.requestId + 1;
  const cursor = state.nextCursor;
  return {
    requestId,
    cursor,
    state: {
      ...state,
      loadingMore: true,
      error: undefined,
      requestId,
    },
  };
}

/** Applies a page-1 response if `requestId` is still the latest; otherwise returns `state` unchanged. */
export function applyAuditReload<T extends { id: string }>(
  state: AuditLogState<T>,
  requestId: number,
  page: AuditPagePayload<T>,
): AuditLogState<T> {
  if (requestId !== state.requestId) return state;
  const nextCursor = page.next_cursor;
  const hasMore = Boolean(page.has_more && nextCursor);
  return {
    ...state,
    events: appendAuditPage([], page.events),
    nextCursor: hasMore ? nextCursor : null,
    hasMore,
    loading: false,
    loadingMore: false,
    error: undefined,
  };
}

/** Applies a "Load more" response if `requestId` is still the latest; otherwise ignores it. */
export function applyAuditLoadMore<T extends { id: string }>(
  state: AuditLogState<T>,
  requestId: number,
  page: AuditPagePayload<T>,
): AuditLogState<T> {
  if (requestId !== state.requestId) return state;
  const nextCursor = page.next_cursor;
  const hasMore = Boolean(page.has_more && nextCursor);
  return {
    ...state,
    events: appendAuditPage(state.events ?? [], page.events),
    nextCursor: hasMore ? nextCursor : null,
    hasMore,
    loading: false,
    loadingMore: false,
    error: undefined,
  };
}

/** Applies a request error if `requestId` is still the latest; otherwise ignores it. */
export function applyAuditError<T>(
  state: AuditLogState<T>,
  requestId: number,
  errorMessage: string,
): AuditLogState<T> {
  if (requestId !== state.requestId) return state;
  return {
    ...state,
    loading: false,
    loadingMore: false,
    error: errorMessage,
  };
}

/** Invalidates all currently in-flight requests (e.g. on unmount or filter switch). */
export function cancelAuditRequests<T>(state: AuditLogState<T>): AuditLogState<T> {
  return {
    ...state,
    loading: false,
    loadingMore: false,
    requestId: state.requestId + 1,
  };
}
