// ---------------------------------------------------------------------------
// Data-access boundary. ALL screen data flows through these async functions.
//
// Today they resolve mock data. In the next increment each body is swapped for a
// fetch() against the FastAPI JSON API — the function signatures and return
// types stay identical, so no screen has to change. Screens MUST consume these
// asynchronously (loading / empty / error states) and never import ./mock.
// ---------------------------------------------------------------------------

import { DEMO_ENDED, afterDemoRefusal, copyGone, demoWrote, noAction } from './demoCopy';
import { noteFailedCall } from './lastError';
import { hadSession, markSignedOut } from './loginReason';
import { wireBound } from './timeRange';
import type { ToursState } from '../tours/types';
import type { WriteCause } from './writeWords';
import type {
  AboutInfo,
  AdminUser,
  ArchivedState,
  AlertEvent,
  AlertGroup,
  AlertSibling,
  AlertsEmptyReason,
  AuditChainVerifyResult,
  Backtest,
  BacktestRunSummary,
  CaseLink,
  ChatMessage,
  Config,
  ConnTestResult,
  DangerSetting,
  Dossier,
  DossierActivityFilter,
  DossierConflicts,
  DossierFieldName,
  DossierHealthFilter,
  DossierLane,
  DossierList,
  DossierRefreshStatus,
  DossierSortKey,
  DossierSummary,
  EntityDetail,
  EntitySearchHit,
  GridGapBenignResult,
  GridGapHits,
  GridGapHold,
  GridGaps,
  HostActivity,
  HostActivityRange,
  HuntBulkDeleteResult,
  HuntDetailData,
  HuntKind,
  HuntOutcome,
  HuntRehuntResult,
  HuntRow,
  HuntStat,
  Investigation,
  InvestigationList,
  InvestigationRow,
  MachineDetail,
  MachineLastEvents,
  MachineList,
  MachineResolve,
  MachineSortKey,
  MachineSummary,
  Me,
  Notification,
  PreflightDetail,
  PreflightSummary,
  RehuntResult,
  RepresentativeOut,
  DashboardLayoutPanel,
  DashboardLayoutWire,
  SavedView,
  SavedViewQuery,
  SavedViewScreen,
  SigmaDraft,
  SortDir,
  SweepHealth,
  StartBacktestOpts,
  TriageState,
  UpdateCheckResult,
  Verdict,
  Workspace,
} from './types';

/** JSON-body POST helper. */
function post<T>(path: string, body?: unknown, opts?: RequestOpts): Promise<T> {
  const answer = request<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    ...opts,
  });
  // A refused write opens the record of refused writes on the server, and a
  // landed write closes it. The header pill kept "connected" beside a red
  // card for up to its 60 s poll (walk 2026-12-13, state 4b). The derived
  // promise settles on both paths, so a failed write raises no second error.
  // A write that got no answer, or a 502, 503 or 504, is suspect as a read is:
  // the first health read can get the good probe from before the fault.
  if (opts?.healthAfter) {
    void answer.then(emitHealthChanged, (e: unknown) => (isOutage(e) ? emitHealthSuspect() : emitHealthChanged()));
  }
  return answer;
}

/** JSON-body PUT helper. */
function put<T>(path: string, body?: unknown, opts?: RequestOpts): Promise<T> {
  return request<T>(path, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    ...opts,
  });
}

/** DELETE helper. */
function del<T>(path: string, opts?: RequestOpts): Promise<T> {
  return request<T>(path, { method: 'DELETE', ...opts });
}

// ---------------------------------------------------------------------------
// Real API plumbing. Endpoints that have been wired to the FastAPI JSON API
// (/api/v1) use request(); the rest still resolve mock data above until their
// increment lands. Same-origin in prod (served under /app), so the session
// cookie flows; a VITE_API_TOKEN bearer is used in cross-origin dev.
// ---------------------------------------------------------------------------
const API_BASE = '/api/v1';

/**
 * The optional trailing argument of a list getter (decision 45 of the bulk
 * plan): the page window and the Archived view. `since` and `until` are ISO
 * times with a zone. `archived: 'only'` asks for the archived records. A
 * getter with no options sends the same request as before.
 */
export interface ListWindowOpts {
  since?: string;
  until?: string;
  /** The hold reasons or groups of the rule section of Needs you. A reason
   *  keeps the rule items only. Each value is one `reason` param. */
  reason?: string[];
  /** The item types of Needs you. Each value is one `type` param. */
  type?: string[];
  /** A page of the list: at most `limit` items from `offset`. */
  limit?: number;
  offset?: number;
  archived?: 'only';
}

/** `path` with the window and archive params of `opts`. A param of `opts`
 *  replaces a param of the same name that the path holds. */
export function withListWindow(path: string, opts?: ListWindowOpts): string {
  if (!opts) return path;
  const at = path.indexOf('?');
  const base = at < 0 ? path : path.slice(0, at);
  const p = new URLSearchParams(at < 0 ? '' : path.slice(at + 1));
  if (opts.since) p.set('since', opts.since);
  if (opts.until) p.set('until', opts.until);
  if (opts.reason?.length) {
    p.delete('reason');
    for (const r of opts.reason) p.append('reason', r);
  }
  if (opts.type?.length) {
    p.delete('type');
    for (const t of opts.type) p.append('type', t);
  }
  if (opts.limit != null) p.set('limit', String(opts.limit));
  if (opts.offset) p.set('offset', String(opts.offset));
  if (opts.archived) p.set('archived', opts.archived);
  const qs = p.toString();
  return qs ? `${base}?${qs}` : base;
}

/** Where the analyst was when their session expired — login reads this to
 *  return them to their deep link instead of always landing on the dashboard.
 *  A ?next= param carries the same value as a fallback when sessionStorage is
 *  unavailable. */
export const POST_LOGIN_REDIRECT_KEY = 'soc-ai:post-login-redirect';

/** The SPA's own path prefix ('/app'), i.e. the router basename main.tsx uses. */
const APP_BASE = import.meta.env.BASE_URL.replace(/\/$/, '');

/**
 * A stored destination, reduced to a router path — or null if it is not one.
 *
 * The value comes back from sessionStorage or a ?next= query param, and both
 * are writable by whoever can hand the analyst a link. So this is an
 * allow-list, not a deny-list: the ONLY thing accepted is a path that already
 * begins with the SPA's own prefix. That single rule refuses every open-redirect
 * shape at once — `https://evil.example/x` and `javascript:…` don't start with
 * a slash at all, and `//evil.example/x` (protocol-relative, the one that looks
 * like a path) is refused by the explicit check below because a bare
 * `startsWith('/')` would wave it through if BASE_URL were ever '/'.
 *
 * `/app/login` is refused too: honouring it would return the analyst to the
 * screen they just left, which reads as a failed sign-in. That check compares
 * the way the ROUTER matches — case-folded and without the query or fragment —
 * because `/app/LOGIN` and `/app/login#x` reach the Login screen just as surely
 * as the lower-case spelling does, and a check that only knew one of them would
 * be a rule the other two walk around.
 *
 * The return value drops the prefix, because react-router's navigate() works
 * inside the basename — passing the browser path would land on /app/app/hosts.
 */
function inAppPath(raw: string | null | undefined): string | null {
  if (!raw) return null;
  // Protocol-relative and backslash-smuggled authorities, before anything else.
  if (raw.startsWith('//') || raw.startsWith('/\\')) return null;
  if (!raw.startsWith(APP_BASE + '/')) return null;
  const path = raw.slice(APP_BASE.length);
  const route = path.toLowerCase().split(/[?#]/)[0];
  if (route === '/login' || route.startsWith('/login/')) return null;
  return path;
}

/**
 * Consume the deep link a 401 stashed, if there is a usable one.
 *
 * Reading it CLEARS it, whether or not it survived {@link inAppPath}: a
 * destination is good for exactly one sign-in, and a rejected one must not sit
 * in storage waiting for the next. Returns a router-relative path, or null for
 * "no destination" — the caller decides the default.
 */
export function takePostLoginRedirect(search?: string): string | null {
  let stored: string | null = null;
  try {
    stored = sessionStorage.getItem(POST_LOGIN_REDIRECT_KEY);
    sessionStorage.removeItem(POST_LOGIN_REDIRECT_KEY);
  } catch {
    /* storage blocked — the ?next= param below is exactly this fallback */
  }
  const fromStorage = inAppPath(stored);
  if (fromStorage) return fromStorage;
  const qs = search ?? (typeof window === 'undefined' ? '' : window.location.search);
  return inAppPath(new URLSearchParams(qs).get('next'));
}

/**
 * A non-OK API response, carrying the HTTP status the screens branch on.
 *
 * "This run doesn't exist" and "the grid is down" are different answers, and
 * with only a message string to go on every detail screen rendered them as the
 * same alarm-red card (dogfood B3, 2026-08-11). Transport failures — network
 * error, client timeout — stay plain `Error`s: they carry no status because
 * there was no response, and "not found" is exactly what they cannot claim.
 */
export class ApiError extends Error {
  readonly status: number;
  /**
   * House error code (e.g. `bad_credentials`), when the body carried one. The
   * wire shape is {reason, hint}: `hint` is the sentence shown to the analyst,
   * `reason` the machine-readable code. Callers key off `reason` — matching the
   * prose instead breaks the moment the wording is edited, and can't separate
   * two rejections that read alike.
   */
  readonly reason?: string;
  /** The whole `detail` object of the refusal, for a caller that needs a fact
   *  beside the reason, such as the present owner of an alert group. */
  readonly facts?: Record<string, unknown>;

  constructor(message: string, status: number, reason?: string, facts?: Record<string, unknown>) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.reason = reason;
    this.facts = facts;
  }
}

/** A request that got no answer from the network. */
class NetworkError extends Error {}

/** True when a request got no answer, or a 502, 503 or 504. */
function isOutage(error: unknown): boolean {
  if (error instanceof ApiError) return error.status >= 502 && error.status <= 504;
  return error instanceof NetworkError || error instanceof RequestTimeoutError;
}

/** True when a request failed because the thing it asked for isn't there. */
export function isNotFound(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

/**
 * Hand a mid-session 401 off to the login page without throwing the analyst's
 * place away. The Topbar polls every 15s, so expiry on a long-lived tab trips
 * this from a background request — capture the current deep link (sessionStorage
 * + a ?next= param) so login can restore it, and don't re-navigate when we're
 * already on the login screen (a stray poll must not clobber a sign-in attempt).
 */
function redirectToLogin(): void {
  if (window.location.pathname.replace(/\/+$/, '') === '/app/login') return;
  const next = window.location.pathname + window.location.search + window.location.hash;
  try {
    sessionStorage.setItem(POST_LOGIN_REDIRECT_KEY, next);
  } catch {
    /* storage blocked — the ?next= param still carries the destination */
  }
  // The login page states why it shows. "expired" only when this browser
  // signed in before: a first visit to a deep link gets the same 401
  // (dogfood 2026-10-19, H1-D18).
  window.location.href =
    '/app/login?next=' + encodeURIComponent(next) + (hadSession() ? '&reason=expired' : '');
}

// Client-side budget for every JSON request. Without it, fetch inherits the
// browser default (effectively indefinite) — and when the backend hangs on a
// down Elasticsearch (~90s worst case), stacked polls exhaust the browser's
// ~6-connections-per-origin pool, so even DB-backed widgets and lazy route
// chunks queue behind hung requests and the whole UI appears frozen (dogfood
// 2026-08-05). 20s sits above the backend's 12s grid bound; callers with a
// known-slow endpoint can pass their own timeoutMs. Streaming (SSE) paths do
// NOT go through this helper — a total-duration signal would kill them.
const REQUEST_TIMEOUT_MS = 20_000;

// Budgets for the calls the 20 s default cut short while the server was still
// working (dogfood 2026-10-01). A client abort on a write is not a failed
// write: the request is already on the server, and on a slow grid the ack or
// the case landed 60 to 75 s later under a red "Could not escalate" toast.
/** Security Onion writes: ack, escalate, assign, release, bulk declare. */
export const SO_WRITE_TIMEOUT_MS = 90_000;
/** POST /hunt, lead promote, and hunt start. Each opens a run on the server. */
export const RUN_START_TIMEOUT_MS = 60_000;
/** The audit chain verify reads the whole audit index: 33 to 77 s measured. */
export const AUDIT_VERIFY_TIMEOUT_MS = 150_000;
/** The model fitness check makes real model calls: 26 to 53 s measured. */
export const MODEL_FITNESS_TIMEOUT_MS = 90_000;

/** What a write's client-side abort says. The write may still land, so the
 *  copy must not call it failed. */
export const WRITE_TIMEOUT_NOTE =
  'The grid is slow. The change can still complete. Check the row in a minute.';
const READ_TIMEOUT_NOTE = 'The soc-ai API or Security Onion is slow or down.';
const INVESTIGATION_START_NOTE =
  'The server is slow. The investigation may still start. Check the investigations list in a minute.';
const HUNT_START_NOTE = 'The server is slow. The hunt may still start. Check the hunts list in a minute.';

/** The shared abort sentence: how long the console waited, then the note. */
export function timeoutMessage(timeoutMs: number, note: string = READ_TIMEOUT_NOTE): string {
  return `The request did not return in ${Math.round(timeoutMs / 1000)} s. ${note}`;
}

/**
 * The console stopped waiting. There was no response, so this carries no
 * status, and it is not proof that the server did nothing: a write may still
 * land after the abort. Callers that issue writes branch on this class to show
 * a pending state where they would otherwise show a failure.
 */
export class RequestTimeoutError extends Error {
  readonly timeoutMs: number;

  constructor(timeoutMs: number, note?: string) {
    super(timeoutMessage(timeoutMs, note));
    this.name = 'RequestTimeoutError';
    this.timeoutMs = timeoutMs;
  }
}

/** True when the console aborted the request before the server answered. */
export function isRequestTimeout(error: unknown): error is RequestTimeoutError {
  return error instanceof RequestTimeoutError;
}

/**
 * Per-call overrides the fetch helpers forward to `request()`.
 *
 * `skipLoginRedirect` is for the handful of endpoints where a 401 is an
 * ANSWER rather than an expiry — see the saved-view calls at the bottom of this
 * file. Everything else keeps the global handoff, so a session that really did
 * expire still lands on login with its deep link intact.
 */
interface RequestOpts {
  timeoutMs?: number;
  /** The sentence after "The request did not return in N s." on an abort. */
  timeoutNote?: string;
  skipLoginRedirect?: boolean;
  /** A write to Security Onion: its answer tells the health readers to read
   *  again (emitHealthChanged). post() tells them, so request() does not. */
  healthAfter?: boolean;
  /** Reads the headers of a successful answer. */
  onHeaders?: (headers: Headers) => void;
  /** False for a read that the help menu makes for itself. Its failure must not
   *  replace the last error that "Copy test report" states (lib/lastError.ts). */
  noteFailure?: boolean;
  /** True for the one repeat of a request that the demo refused for its cookie. */
  repeated?: boolean;
}

/** One call below /api/v1 that request() does not make. It notes a failure for
 *  "Copy test report" and leaves the answer to the caller. */
async function directFetch(path: string, init: RequestInit): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(API_BASE + path, { credentials: 'include', ...init });
  } catch (e) {
    const timedOut = e instanceof DOMException && e.name === 'TimeoutError';
    noteFailedCall(init.method, path, null, timedOut ? 'client_timeout' : 'network_error');
    throw e;
  }
  if (!res.ok) noteFailedCall(init.method, path, res.status);
  return res;
}

async function request<T>(path: string, init?: RequestInit & RequestOpts): Promise<T> {
  // The status read of the banner used up the one refusal of the server, so this
  // refusal takes its place. The chat and the reset need no copy.
  if (init?.method && copyGone() && !/\/(chat|reset)$/.test(path)) throw new ApiError(DEMO_ENDED, 409, 'demo_ended');
  const token = import.meta.env.VITE_API_TOKEN as string | undefined;
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (init?.headers) Object.assign(headers, init.headers as Record<string, string>);
  if (token) headers.Authorization = `Bearer ${token}`;
  // Only in the demo with private copies, and never on a write.
  if (!init?.method && noAction()) headers['X-Demo-No-Action'] = '1';

  const timeoutMs = init?.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const note = (status: number | null, code?: string) => {
    if (init?.noteFailure !== false) noteFailedCall(init?.method, path, status, code);
  };
  // A failed health read asks for no health read: that is a loop.
  const suspect = () => {
    if (!init?.healthAfter && !path.startsWith('/health')) suspectHealth();
  };
  let res: Response;
  try {
    res = await fetch(API_BASE + path, {
      credentials: 'include',
      signal: AbortSignal.timeout(timeoutMs),
      ...init,
      headers,
    });
  } catch (e) {
    suspect();
    if (e instanceof DOMException && e.name === 'TimeoutError') {
      note(null, 'client_timeout');
      throw new RequestTimeoutError(timeoutMs, init?.timeoutNote);
    }
    note(null, 'network_error');
    throw new NetworkError('Network error. Check that the soc-ai API is reachable.');
  }

  if (res.status === 401 && !init?.skipLoginRedirect) {
    note(401);
    // Not authenticated / session expired — hand off to the login page,
    // preserving the analyst's current deep link (see redirectToLogin).
    // Opted-out callers fall through to the ApiError below instead, so they
    // can read the refusal rather than have the page navigated out from under
    // them (RequestOpts.skipLoginRedirect).
    redirectToLogin();
    throw new Error('Unauthorized');
  }
  if (!res.ok) {
    let detail = `${res.status} ${res.statusText}`;
    let reason: string | undefined;
    let facts: Record<string, unknown> | undefined;
    try {
      const body = await res.json();
      const hint =
        body?.detail?.hint ??
        body?.detail?.message ??
        (typeof body?.detail === 'string' ? body.detail : null);
      if (hint) detail = hint;
      // The house error shape is {reason, hint}: `hint` is the sentence shown to
      // the analyst, `reason` the machine-readable code. Dropping `reason` forced
      // callers to regex the prose to work out WHAT failed — which breaks the
      // moment the wording is edited, and can't separate two rejections that read
      // alike. Carry it on the Error instead.
      //
      // `?? body?.detail?.message`: one endpoint (GET /config/audit/verify-chain)
      // uses {reason, message} instead of {reason, hint} — deliberately, per its
      // own pinned test (tests/test_degraded_grid_panels.py) — so its partial-read
      // shard narrative was being flattened to the generic "502 Bad Gateway" one
      // layer from the screen. `??` only falls through when `hint` is absent, so
      // every existing {reason, hint} caller is unaffected.
      if (typeof body?.detail?.reason === 'string') {
        reason = body.detail.reason;
        facts = body.detail;
      }
    } catch {
      /* non-JSON error body — keep the status line */
    }
    const next = init?.repeated ? null : await afterDemoRefusal(reason);
    if (next === 'again') return request<T>(path, { ...init, repeated: true });
    // A question about a record of the ended copy: the server has no such record.
    if (next === 'ended' || (res.status === 404 && init?.method && copyGone())) throw new ApiError(DEMO_ENDED, 409, 'demo_ended');
    // A caller that opts out of the login page takes a 401 as an answer and
    // shows no error (saved views with sign-in off), so the 401 is no error.
    if (res.status !== 401) note(res.status, reason);
    if (res.status >= 502 && res.status <= 504) suspect();
    throw new ApiError(detail, res.status, reason, facts);
  }
  init?.onHeaders?.(res.headers);
  if (init?.method && init.method !== 'GET') demoWrote();
  return (await res.json()) as T;
}

export interface AlertQuery {
  range?: string; // a preset ('24h') or 'custom'
  from?: string; // datetime-local, when range === 'custom'
  to?: string;
  severity?: string; // '' = all, else critical|high|medium|low
  hideAcked?: boolean; // when true, exclude acknowledged/escalated groups
  /** An OQL filter clause, validated server-side (parse + field whitelist).
   *  Carried by deep links — the host page's Alerts KPI narrows this screen to
   *  one host with it. Part of AlertQuery so the event pages and group actions
   *  fetched under an active filter stay scoped to the same set. */
  q?: string;
  /** Ask GET /alerts for the links of each row: the groups that share its
   *  flow and the cases its alerts are on. One more grid search per page.
   *  Only the Alerts screen asks. The event and write routes ignore it. */
  links?: boolean;
  /** Show the groups of the muted rules too, each flagged `muted`. */
  includeMuted?: boolean;
}

function alertQueryParams(query: AlertQuery, base: Record<string, string> = {}): string {
  const p = new URLSearchParams(base);
  if (query.range === 'custom' && query.from && query.to) {
    // The bounds travel with range=custom. Sent alone, they left the alerts
    // route on its default 24 hours for the verdict counts of each group.
    // Each bound carries its zone (wireBound). A bare wall time was read in
    // so_timezone, while the investigation reads read it in the browser zone,
    // so one custom window counted two different spans (R1-D8).
    p.set('range', 'custom');
    p.set('from', wireBound(query.from));
    p.set('to', wireBound(query.to));
  } else if (query.range) {
    p.set('range', query.range);
  }
  if (query.severity) p.set('severity', query.severity);
  if (query.hideAcked) p.set('hide_acked', 'true');
  if (query.q) p.set('q', query.q);
  if (query.links) p.set('links', 'true');
  if (query.includeMuted) p.set('include_muted', 'true');
  return p.toString();
}

/** GET /alerts — the grouped queue, plus whether the rows are the whole queue.
 *
 *  An envelope rather than a bare array because the grid caps every terms
 *  aggregation, and this screen renders "N detections · M events in window"
 *  from the rows it gets. Past the cap both are floors, and a floor rendered
 *  as a total makes the queue look smaller and calmer than it is. A bare array
 *  has nowhere to carry a fact about the array. */
export interface AlertQueue {
  groups: AlertGroup[];
  /** The grid could not return every distinct group, or the merge of its two
   *  source aggregations had to be re-cut. Set by whichever cut fired, never
   *  inferred from `groups.length` against a copied cap: an exactly-full page
   *  is not a cut one, and muting removes rows AFTER the cap is applied. */
  truncated: boolean;
  /** Documents in groups the grid never returned, from the aggregation's own
   *  `sum_other_doc_count`. Zero alongside `truncated` is a real state — the
   *  merge re-cut drops rows that WERE returned, and their documents are
   *  already inside the queue's totals. */
  other_docs: number;
  /** What the read of the grid left out, for example "1 of 2 clusters did not
   *  answer in full (sensor-b skipped)". The rows and the counts are then
   *  minimums. Absent on a whole read and from an older server. */
  incomplete?: string | null;
  /** The rules of the window whose groups the feed hides because an
   *  operator muted them. 0 with `includeMuted`. Absent on an older server. */
  mutedHidden?: number;
  /** The rows of those rules. The page counts the hidden rules through its
   *  facets and its tab, as it counts the rows of the list. Empty with
   *  `includeMuted`. */
  mutedGroups?: AlertGroup[];
  /** The machine of each address that a row can show, null for an address
   *  with no name and no role. Only with `links`. Absent on an older server. */
  hosts?: Record<string, HostName | null> | null;
}

export function getAlerts(query: AlertQuery = {}): Promise<AlertQueue> {
  const qs = alertQueryParams(query);
  return request<AlertQueue>('/alerts' + (qs ? `?${qs}` : ''));
}

/** GET /alerts/siblings: the groups that share the flow of the alert of one
 *  investigation (R2-D9). `siblings` is null when there is no sibling data,
 *  and `reason` says why: the run investigated no alert, or the grid did not
 *  answer. */
export interface InvestigationSiblings {
  siblings: AlertSibling[] | null;
  siblingCount: number | null;
  reason: 'no_alert' | 'grid' | null;
  /** True when the read listed fewer groups than the flow holds, so
   *  `siblingCount` is a floor. Absent on an older server. */
  partial?: boolean | null;
  /** The window the read covered, as ISO UTC. The Show action opens the
   *  Alerts list on it. Absent on an older server. */
  windowFrom?: string | null;
  windowTo?: string | null;
}

export function getInvestigationSiblings(invId: string): Promise<InvestigationSiblings> {
  return request<InvestigationSiblings>(`/alerts/siblings?${new URLSearchParams({ inv_id: invId })}`);
}

/**
 * Why the queue is empty. Call this ONLY when getAlerts came back with
 * nothing. It costs four counts against the grid, and the answer is only
 * meaningful for an empty screen.
 *
 * Deliberately sends the WINDOW alone, not the analyst's severity/OQL/hide-acked
 * narrowing. The backend answers about the configured alerts filter, and its
 * verdicts compose with any narrowing the analyst added: `not_empty` means the
 * filter did match events in this window, so an empty screen is the analyst's
 * own view and the bare sentence is the right thing to say.
 */
export function getAlertsEmptyReason(query: AlertQuery = {}): Promise<AlertsEmptyReason> {
  const qs = alertQueryParams({ range: query.range, from: query.from, to: query.to });
  return request<AlertsEmptyReason>('/alerts/empty-reason' + (qs ? `?${qs}` : ''));
}

// ── Confirmed threats ───────────────────────────────────────────────────────
//
// The true positives of a window, merged by affected host, worst first. The
// Dashboard, the Hunt Console and the host page read this one route, so the
// three surfaces and the True positives tile state one count.

/** The host a group of true positives targets. */
export interface ThreatTarget {
  address: string;
  name: string | null;
  role: string | null;
  machineKey: string | null;
}

/** What the evidence says the attack did on the target. */
export type ThreatImpact = 'succeeded' | 'attempted' | 'unknown' | 'none';

/**
 * The direction of a group. `inbound`: the sources connect to the target.
 * `outbound`: the target, an internal host, connects to the sources.
 */
export type ThreatDirection = 'inbound' | 'outbound';

/** One affected host and its true positive runs in the window. */
export interface ThreatRow {
  /** The affected host: the destination of an inbound run, the source of an outbound run. */
  target: ThreatTarget;
  direction: ThreatDirection;
  headline: string;
  impact: ThreatImpact;
  runs: number;
  alertRuns: number;
  findingRuns: number;
  sources: { address: string; name: string | null }[];
  sourcesMore: number;
  rules: string[];
  rulesMore: number;
  firstSeen: string;
  lastSeen: string;
  waitingActions: number;
  newestInvestigationId: string;
  investigationsHref: string;
  /** The runs of the row that an authorization holds. Absent on an older server. */
  authorizedRuns?: number;
  /** The authorizations of those runs, the most runs first, at most three. */
  authorizations?: ThreatRowAuthorization[];
}

/** One authorization that marks runs of a threat row. */
export interface ThreatRowAuthorization {
  id: number;
  label: string;
  state: string;
  expiresAt: string;
  runs: number;
  runsHref: string;
}

/** A group whose every run is inside one authorized activity record. */
export interface AuthorizedThreatGroup {
  authorization: { id: number; label: string; state: string; expiresAt: string };
  target: ThreatTarget;
  direction: ThreatDirection;
  runs: number;
  lastSeen: string;
  runsHref: string;
}

/** One campaign of the confirmed threats: a row of `GET /campaigns` and three
 *  counts over the true positive investigations of the campaign in the window
 *  of the request. */
export interface ThreatCampaign extends CampaignRow {
  investigations: number;
  /** Those with an action that waits and no authorization mark that holds. */
  waiting: number;
  /** Those with an authorization mark that holds. */
  authorized: number;
}

/** The true positives that the earlier decision of a reopened campaign
 *  covered (round 3 part 2, W2). They wait on nothing. */
export interface TruePositivesEarlier {
  campaigns: number;
  investigations: number;
  decision: string | null;
  decidedAt: string | null;
}

export interface ThreatList {
  window: { since: string; until: string };
  /** The active campaigns with a true positive investigation in the window,
   *  worst stage first, then newest last event. With `host`, only the
   *  campaigns where that machine is a party. Absent on an older server. */
  campaigns?: ThreatCampaign[];
  /** Ordered worst first by the server. With `campaigns`, only the
   *  investigations that are in no campaign. */
  rows: ThreatRow[];
  authorized: AuthorizedThreatGroup[];
  /** Every true positive of the window that stands, the investigations of
   *  the campaigns included. */
  total: number;
  /** The true positives that wait on the analyst: the verdict stands, no
   *  campaign with a decision in force holds it, and no authorization mark
   *  holds it. The True positives tile and the panel header state it. An
   *  older server sends none. */
  waiting?: number;
  /** The affected machines of those, the machines of a campaign included. */
  waitingHosts?: number;
  /** The Investigations list of exactly those, over the window of the answer. */
  waitingHref?: string;
  /** The true positives of `waiting` that a campaign with no decision holds,
   *  and the count of those campaigns. An older server sends none. */
  waitingInCampaigns?: number;
  waitingCampaigns?: number;
  /** The true positives of the window that a campaign with a decision in
   *  force holds, and the count of those campaigns. */
  decided?: { campaigns: number; investigations: number };
  /** The true positives that the earlier decision of a reopened campaign
   *  covered (W2). `decision` and `decidedAt` name that decision when one
   *  campaign holds them all. An older server sends none. */
  earlier?: TruePositivesEarlier;
  /** The true positives of Needs you whose event is before the window, and
   *  the time of the newest such event (SH1). Needs you leaves out a true
   *  positive that a campaign holds, so this count does too. Null with the
   *  host filter. An older server sends none. */
  olderWaiting?: number | null;
  olderNewestEventAt?: string | null;
}

export interface ThreatQuery {
  since: string;
  /** A preset window closes at now. */
  until?: string;
  /** One host: a machine key or an address. */
  host?: string;
}

/** The confirmed threats of one window, or of one host in that window. */
export function getThreats(q: ThreatQuery): Promise<ThreatList> {
  const qs = new URLSearchParams({ since: q.since, until: q.until ?? new Date().toISOString() });
  if (q.host?.trim()) qs.set('host', q.host.trim());
  return request<ThreatList>(`/threats?${qs}`);
}

// ── Campaigns ───────────────────────────────────────────────────────────────
//
// A campaign joins the true positive runs of one attack: the actors, the
// targets, the stages and the member runs. The engine builds it from the
// stored runs. Both routes are read-only. lib/campaignWords.ts holds the
// words for each stored value.
//
// The console counts the EVENTS of the grid: `events`, `edge.alerts`,
// `row.alerts`. The analyst reads alerts and findings, never runs. A server of
// an earlier release sends none of these fields, so each one is optional here
// and the page draws without it.

/** The status the API states. The store holds `active`; the API splits it
 *  into `open` and `ended` by the newest member event. */
export type CampaignStatus = 'open' | 'ended' | 'withdrawn' | 'merged';
/** The one state of a campaign that each page shows: the decision in force,
 *  else the status. The server sends it as `state`. */
export type CampaignState = CampaignStatus | 'closed' | 'authorized' | 'case';
export type CampaignStage = 'reconnaissance' | 'attempt' | 'access' | 'action' | 'movement';
export type CampaignLink =
  | 'seed'
  | 'session'
  | 'actor'
  | 'artifact'
  | 'documents'
  | 'target_source'
  | 'named_pair'
  | 'included';
export type CampaignRole = 'actor' | 'target';
export type CampaignDirection = 'forward' | 'reverse' | 'beyond';
/** How soc-ai knows the machine behind an address. */
export type CampaignJoin = 'agent' | 'dhcp' | 'network';
/** The detection tier that saw a stage first. */
export type CampaignTier = 'alert' | 'analytic' | 'scheduled_hunt' | 'lead_hunt' | 'hunt';
export type CampaignMemberKind = 'alert' | 'finding' | 'lead';

/** One machine in a short list: a row of the list, a wave, a session. */
export interface CampaignPartyBrief {
  machineKey: string;
  name: string | null;
  address: string | null;
}

/** One row of `GET /campaigns`. */
export interface CampaignRow {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  id: number;
  title: string;
  status: CampaignStatus;
  stage: CampaignStage | null;
  actors: CampaignPartyBrief[];
  /** At most three. `targetsMore` counts the rest. */
  targets: CampaignPartyBrief[];
  targetsMore: number;
  firstEvent: string;
  lastEvent: string;
  /** The count of member runs. */
  members: number;
  /** The alert events of the stored events of the campaign. Null when the
   *  campaign holds no stored events. An earlier server sends none. */
  alerts?: number | null;
  /** The part of `alerts` on the pairs whose two ends are parties. The rest
   *  goes to a machine that is no party. An earlier server sends none. */
  partyAlerts?: number | null;
  /** The decision on the campaign, or null when it waits on one. An earlier
   *  server sends none. */
  decision?: CampaignDecisionType | null;
  /** The decision in force with its analyst, its time and the reason of a
   *  close, or null. An earlier server sends none (walk 3, objects-x8). */
  decided?: Pick<CampaignDecision, 'type' | 'reason' | 'by' | 'at'> | null;
  /** Since when the campaign waits on a decision: the time it formed, or
   *  the time it opened again. Null when it holds a decision. */
  waitsSince?: string | null;
  /** The authorization on the campaign, or null. An earlier server sends none. */
  authorization?: Pick<CampaignAuthorizationRecord, 'expiresAt' | 'state'> | null;
  /** The true positive investigations beyond the authorization. An earlier server sends none. */
  beyond?: number;
  /** The one state: the decision in force, else the status. An earlier server sends none. */
  state?: CampaignState;
  /** What is new since the decision that a reopen ended, else null. An
   *  earlier server sends none. */
  sinceDecision?: CampaignSinceDecision | null;
  /** The time of the grid read of `alerts`. `alertsBehind` is true when the
   *  content of the campaign changed after that read: the count can be
   *  behind, and the console states the time of the read. */
  alertsReadAt?: string | null;
  alertsBehind?: boolean;
  /** The last alert event of a confirmed rule of the stored grid read, else
   *  null. `lastActivity` is the later of it and `lastEvent`: the end of the
   *  span of the campaign. An earlier server sends neither. */
  lastAlertAt?: string | null;
  lastActivity?: string | null;
  /** One horizon after `lastActivity`: an open campaign ends after it with no
   *  new activity, and an ended campaign ended at it. A decision does not
   *  change it. An earlier server sends none. */
  endsAt?: string | null;
}

/** One machine of the investigations that are new since the earlier decision. */
export interface CampaignSinceMachine {
  machineKey: string;
  name: string | null;
  address: string | null;
}

/** What is new in a campaign since the decision that a reopen ended (SD2).
 *  The server gives it for a campaign that opened again and holds no
 *  decision now, else null. */
export interface CampaignSinceDecision {
  /** The decision that the reopen ended. `label` is the words of the reason
   *  of a close or the label of an authorization. `noteKnown` is false for a
   *  decision of an earlier release: its note is unknown. */
  earlier: {
    decision: CampaignDecisionType;
    reason: string | null;
    label: string | null;
    note: string | null;
    noteKnown: boolean;
    by: string | null;
    at: string | null;
  };
  cause: CampaignReopenCause;
  reopenedAt: string;
  reopenedBy: string | null;
  /** The note of Open again, or the reason of a revoke. An older server and
   *  an older change send none. */
  reopenedNote?: string | null;
  /** The last event of the basis of the earlier decision, else its time. */
  boundary: string;
  boundarySource: 'basis' | 'decision';
  /** The investigations of the campaign with an event after the boundary,
   *  the oldest first, with any verdict. `investigations` counts them. */
  runIds: string[];
  investigations: number;
  /** The count by verdict, the true positives first. */
  verdicts: { verdict: string; count: number }[];
  /** Those whose authorization mark holds. */
  authorized: number;
  actors: CampaignSinceMachine[];
  targets: CampaignSinceMachine[];
  /** The distinct rules of the new alert investigations. */
  rules: number;
  firstEvent: string | null;
  lastEvent: string | null;
  /** The highest stage among the new investigations. */
  stage: CampaignStage | null;
  /** The stage of the campaign at the decision and now. */
  stageBefore: CampaignStage | null;
  stageNow: CampaignStage | null;
  stageRose: boolean;
  /** Each machine that the earlier decision did not hold, by name. */
  newMachines: string[];
  /** The new true positives that no authorization holds, and their rule
   *  names (W1). An older server sends none. */
  outsideTruePositives?: number;
  outsideNames?: string[];
  /** Each authorization that holds new investigations, the most first. */
  authorizations?: CampaignSinceHolding[];
  /** The hunt that the reopen started, else null. */
  reopenHunt?: CampaignSinceHunt | null;
  /** The alert events of the confirmed rules after the newest investigation
   *  event, or after the boundary when it is later: the count, the count of
   *  the rules and the time of the last. They take the verdict of an
   *  earlier investigation. An earlier server sends none. */
  laterAlerts?: number;
  laterRules?: number;
  laterLastAt?: string | null;
}

/** One authorization that holds new investigations of a reopened campaign. */
export interface CampaignSinceHolding {
  id: number;
  label: string;
  /** `active`, `expired` or `revoked`. */
  state: string;
  expiresAt: string | null;
  investigations: number;
}

/** The hunt that the reopen of a campaign started. `outcome` holds the words
 *  of the hunt page, and it is null while the hunt runs. */
export interface CampaignSinceHunt {
  id: string;
  startedAt: string;
  status: string;
  outcome: string | null;
}

/** The decisions of a campaign. Part A of phase 2 writes only `closed`. */
export type CampaignDecisionType = 'closed' | 'authorized' | 'case';

/** Why the analyst closed a campaign. */
export type CampaignCloseReason = 'handled_outside' | 'accepted_risk' | 'test_over' | 'false_positive';

/** The decision on a campaign, on `GET /campaigns/{id}`. */
export interface CampaignDecision {
  type: CampaignDecisionType;
  /** The reason of a close. */
  reason?: CampaignCloseReason | null;
  note?: string | null;
  /** The analyst who decided. */
  by?: string | null;
  at: string;
}

export type CampaignChangeType =
  | 'formed'
  | 'stage'
  // The stage went down, for example after an override. It starts no work.
  | 'stage_lowered'
  | 'party'
  | 'decided'
  | 'reopened'
  | 'acknowledged'
  | 'beyond'
  | 'excluded'
  | 'included'
  | 'case_intent'
  | 'case'
  | 'case_failed'
  | 'case_comment';

/** The state of the Security Onion case of a campaign. `open`: Security
 *  Onion holds the case. `pending`: soc-ai asked for the case and could not
 *  read the answer, so the request stays open until "Try again". `failed`:
 *  the press opened no case that soc-ai holds, and the campaign holds no
 *  decision. The cause is a refusal of Security Onion, an audit stop or a
 *  press that an analyst cleared. */
export type CampaignCaseState = 'open' | 'pending' | 'failed';

/** The one Security Onion case of a campaign, on `GET /campaigns/{id}`. A
 *  pending or a failed case can hold no id and no address. */
export interface CampaignCase {
  id?: string | null;
  /** The page of the case in the Security Onion console. */
  url?: string | null;
  openedAt?: string | null;
  /** The analyst who opened the case. */
  by?: string | null;
  /** The alerts that soc-ai attached to the case. */
  alerts?: number | null;
  /** The comments that soc-ai added to the case after a change. */
  comments?: number | null;
  state: CampaignCaseState;
  /** Why the press opened no case: the answer that the analyst read on the press. */
  failure?: string | null;
}

/** `GET /campaigns/{id}/case-scope`: what one case of the campaign holds,
 *  read before the press. `alerts` is null when the grid read fails, never 0.
 *  `existing` is the case that the campaign holds already: a press then opens
 *  no second case. */
export interface CampaignCaseScope {
  title: string;
  alerts: number | null;
  /** True when the alerts reached the cap of the server. */
  capped: boolean;
  /** The alerts that the case skips: acknowledged, on a case, and the
   *  records that are no Security Onion alert. */
  skipped: { acknowledged: number; escalated: number; noAlert: number };
  existing: { id: string; url?: string | null } | null;
}

/** Why a campaign opened again: a later event, a higher stage, a machine
 *  that the close did not cover, an analyst, or the revoke of the
 *  authorization. */
/** Why a campaign opened again. `undo`: the Undo of a bulk Dismiss ended the
 *  close of the press, and the campaign reads as before the press. */
export type CampaignReopenCause = 'activity' | 'stage' | 'party' | 'analyst' | 'revoked' | 'undo';

/** Why an investigation is outside the authorization of its campaign. `source`:
 *  its source is not a listed machine. `target`: its target is not a listed
 *  machine. `expired`: its event is after the expiry. `machine`: an address
 *  now resolves to another machine. */
export type CampaignBeyondWhy = 'source' | 'target' | 'expired' | 'machine';

export type CampaignAuthorizationState = 'active' | 'expired' | 'revoked';

/** The authorization on a campaign: the listed machines, the period and the
 *  counts of the true positive investigations inside and outside. */
export interface CampaignAuthorizationRecord {
  id: number;
  label: string;
  note?: string | null;
  /** The admin who recorded it. */
  by?: string | null;
  at: string;
  /** The first event of the campaign. */
  startsAt: string;
  expiresAt: string;
  state: CampaignAuthorizationState;
  /** The listed machines. */
  machineKeys: string[];
  inside: number;
  outside: number;
}

/** The machine behind the reason of an investigation beyond the
 *  authorization. `place` is where soc-ai read `found`: an end of the
 *  investigation, a host of the finding or the text of the report. `found` is
 *  the address or the name as read. `key`, `name` and `address` state the one
 *  machine of the Hosts data that carries it today, and each is null when
 *  soc-ai does not know it. `carriers` counts the machines that carry it. */
export interface CampaignBeyondMachine {
  place: 'source' | 'target' | 'finding' | 'report';
  found: string;
  key: string | null;
  name: string | null;
  address: string | null;
  carriers: number;
}

/** One investigation of an authorized campaign that is outside the
 *  authorization. It keeps normal handling. */
export interface CampaignBeyondRun {
  runId: string;
  label: string;
  eventAt: string | null;
  sourceKey: string | null;
  targetKey: string | null;
  why: CampaignBeyondWhy;
  /** The machine behind the reason, or null when the reason names none. An
   *  earlier server sends none. */
  machine?: CampaignBeyondMachine | null;
  /** True when the investigation waits on the analyst by the rule of Needs
   *  you. `actions` counts its waiting actions. `action` is the action that
   *  its Needs you row states, or null. An earlier server sends none. */
  waits?: boolean;
  actions?: number;
  action?: NeedsYouAction | null;
}

/** One investigation that an analyst excluded from the campaign. */
export interface CampaignExcludedRun {
  runId: string;
  label: string;
  by: string | null;
  at: string;
  reason: string;
}

/** One lead on `GET /campaigns/{id}`. `related` false: a lead of the
 *  campaign, whose every observation is an alert of an investigation that the
 *  campaign holds. `related` true: a lead on a machine of the campaign with
 *  an observation in its period that the campaign does not hold. It keeps
 *  normal handling. */
export interface CampaignLead {
  id: number;
  title: string;
  /** The stored status of the lead: open, hunting, dismissed, promoted. */
  state: string;
  /** True when a hunt of its own ended on the lead. False while its hunt is
   *  in progress. */
  hunted: boolean;
  related: boolean;
}

/** One hunt of a campaign on `GET /campaigns/{id}`, newest first, at most 20. */
export interface CampaignHunt {
  id: string;
  /** The class that started the hunt: campaign, lead, schedule, analyst or catalog. */
  starter: string;
  status: string;
  startedAt: string | null;
  findings: number;
  threatFindings: number;
  /** The answer of a hunt that read the campaign, else null. Absent on an
   *  older server. */
  answer?: HuntAnswerOutcome | null;
  /** The outcome that the hunt page states. Absent on an older server. */
  outcome?: HuntOutcome | null;
  /** The steps of a hunt that stopped, else null. */
  steps?: number | null;
}

/** The most hunts that `GET /campaigns/{id}` lists. */
export const CAMPAIGN_HUNTS_CAP = 20;

/** What a hunt found for a campaign or a lead that it read (migration 0074):
 *  new activity on a machine of the subject, the known activity of the
 *  campaign again, or no new event. */
export type HuntAnswerOutcome = 'new_activity' | 'continues' | 'no_new_event';

/** One answer on `GET /campaigns/{id}`, newest hunt first. */
export interface CampaignHuntAnswer {
  huntId: string;
  /** The time that the hunt started. */
  huntAt: string | null;
  starter: string;
  outcome: HuntAnswerOutcome;
  findingOrdinal: number | null;
  findingTitle: string | null;
  /** For new activity: the investigation of the finding as the hunt page
   *  shows it, its verdict and confidence once it completed, and true for a
   *  true positive that waits on the analyst. The server reads them at
   *  request time. An earlier server sends none. */
  findingRunId?: string | null;
  findingVerdict?: string | null;
  findingConfidence?: number | null;
  findingWaits?: boolean;
}

/** One machine of the draft of an authorization. `listed` is the default of
 *  its check box. */
export interface CampaignAuthorizeParty {
  machineKey: string;
  role: CampaignRole;
  name: string | null;
  address: string | null;
  listed: boolean;
}

/** `GET /campaigns/{id}/authorize-draft`: the defaults of the dialog and the
 *  counts of the scope with every machine listed. `earlier` is a stored
 *  authorization with a rule list that covers investigations of the campaign. */
export interface CampaignAuthorizeDraft {
  label: string;
  expiresAt: string;
  maxExpiresAt: string;
  startsAt: string;
  parties: CampaignAuthorizeParty[];
  /** The true positive investigations that the scope covers. */
  inside: number;
  /** The true positive investigations that the scope does not cover. */
  outside: number;
  /** The investigations inside with an action that waits today. */
  waiting: number;
  earlier: { id: number; label: string; covers: number; of: number } | null;
}

/** The detail of one change. Each type fills its own fields. */
export interface CampaignChangeDetail {
  /** `stage`: the stage before and after. */
  from?: CampaignStage | null;
  to?: CampaignStage | null;
  /** `party`: the names of the new machines. */
  names?: string[];
  /** `decided`: the decision, its reason and the analyst. */
  decision?: CampaignDecisionType;
  // `excluded` and `included`: the reason that the analyst stated. A change of
  // an earlier release holds none.
  /** `decided`: the reason of a close. `case_failed`: why the press
   *  opened no case, in the words that the analyst read on the press. */
  reason?: CampaignCloseReason | (string & {}) | null;
  /** `decided` and `reopened` by an analyst. `case`: the analyst who opened
   *  it. `acknowledged`: the person of the close or of the press. A change of
   *  an earlier release names none there. */
  by?: string | null;
  /** `case` and `case_comment`: the id of the case in Security Onion. */
  caseId?: string | null;
  /** `case`: the address of the case in Security Onion. */
  url?: string | null;
  /** `case_comment`: the change the comment is for, a higher stage or a new machine. */
  for?: 'stage' | 'party';
  /** `decided`: true when the close asked soc-ai to acknowledge the alerts. */
  acknowledge?: boolean;
  /** `reopened`: why. */
  cause?: CampaignReopenCause;
  /** `reopened` with the cause `undo`: the bulk press that the Undo
   *  reversed, and the id of the `decided` change of its close. */
  pressId?: number;
  undoes?: number;
  /** `reopened` by Open again: the note of the analyst. `reason` holds the
   *  reason of a revoke. */
  note?: string | null;
  /** `decided` with `authorized`: the label and the expiry of the
   *  authorization. A change of an earlier release holds no expiry. */
  label?: string | null;
  expiresAt?: string | null;
  /** `acknowledged`: the alerts that soc-ai acknowledged, and the ones it
   *  could not. `case`: the alerts that soc-ai attached to the case. */
  alerts?: number;
  failed?: number;
  /** `acknowledged`: the part of `alerts` that another press acknowledged
   *  while this one was in work. */
  already?: number;
  /** `acknowledged`: true when the grid gave no answer after a close, so
   *  soc-ai does not know the count of the open alerts. */
  unread?: boolean;
  /** `beyond`, `excluded` and `included`: the investigation. */
  runId?: string;
  /** `beyond`: why the investigation is outside the authorization. */
  why?: CampaignBeyondWhy;
  /** `reopened`: the decision that the reopen ended. A change of an earlier
   *  release holds none. */
  was?: {
    decision: CampaignDecisionType | null;
    reason: string | null;
    note: string | null;
    by: string | null;
    decidedAt: string | null;
    label?: string;
  };
}

/** One change of a campaign. */
export interface CampaignChange {
  id: number;
  type: CampaignChangeType;
  at: string;
  detail: CampaignChangeDetail;
  /** True on both changes of an undone pair: the close of a bulk Dismiss and
   *  the reopen of its Undo. No wait time and no reason counts them. An
   *  older server sends no field. */
  undone?: boolean;
}

/** One act of a person on one investigation of a campaign. It is no change:
 *  the wait and the reopen read `changes`. */
export interface CampaignMemberAction {
  runId: string;
  /** The name of the investigation. */
  label: string;
  /** `verdict`, `acknowledged`, `escalated` or `commented`. */
  action: 'verdict' | 'acknowledged' | 'escalated' | 'commented' | (string & {});
  at: string;
  by?: string | null;
  /** `verdict`: the verdict that the person set. */
  verdict?: string | null;
  /** `escalated` and `commented`: the case, when the record names it. On a
   *  verdict it is the case that holds the alert of the investigation. */
  caseId?: string | null;
  /** True for a press that found the alert acknowledged or on a case. Null
   *  when the record cannot tell whether the press wrote the alert. */
  already?: boolean | null;
}

/** `GET /campaigns/{id}/close-scope`: the alert events that a close would
 *  acknowledge. `alerts` is null when the grid did not answer. */
export interface CampaignCloseScope {
  alerts: number | null;
  rules: number | null;
  /** True when the count reached the cap of the server. */
  capped: boolean;
}

/** `GET /campaigns/{id}/exclude-scope?runId=`: what an exclusion of one
 *  investigation does to the campaign (lab round, EX1). `withdraws` is true
 *  when the campaign is then withdrawn. `only` is true when the
 *  investigation is the only one that the campaign holds. `decided` is true
 *  when the campaign holds a decision. A scope with no `decided` reads as a
 *  campaign with no decision. */
export interface CampaignExcludeScope {
  withdraws: boolean;
  only: boolean;
  decided?: boolean;
}

/** The campaign of one investigation: on a row of `GET /investigations`, on
 *  the investigation payload, on an alert group and on the investigation of a
 *  hunt finding. The field is `campaign`, null when the investigation is in no
 *  campaign. A server of an earlier release sends no field, so each holder
 *  types it optional. The contract names it `CampaignLink`; that name holds
 *  the link type of a campaign investigation above. */
export interface InvestigationCampaign {
  id: number;
  title: string;
  /** `open` or `ended`. */
  status: CampaignStatus;
  /** The stage that the campaign reached. */
  stage: CampaignStage | null;
  /** True when the investigation is on a session of the campaign and its
   *  verdict is no true positive: a verdict that differs. */
  differs: boolean;
  /** The decision on the campaign, or null when it waits on one. An earlier
   *  server sends none. */
  decision?: CampaignDecisionType | null;
  /** Since when the campaign waits on a decision. Null when it holds one. */
  waitsSince?: string | null;
  /** The one state: the decision in force, else the status. An earlier server sends none. */
  state?: CampaignState;
  /** When the analyst made the decision in force, ISO-8601 UTC. Null with no
   *  decision. An earlier server sends none. */
  decidedAt?: string | null;
  /** The person of that decision. An earlier server sends none. */
  decidedBy?: string | null;
  /** True when the authorization of the campaign does not cover the
   *  investigation. Each list row sends it for the chip (final review F6).
   *  The investigation payload sends the answer of the campaign page, with
   *  the reason and the machine behind the reason. */
  beyondAuthorization?: boolean;
  /** True while an investigation beyond the authorization waits on the
   *  analyst: the rule of the campaign page. */
  beyondWaits?: boolean;
  /** The stage that the investigation proves, as the campaign page states it.
   *  Null when it proves none. An earlier server sends none. */
  investigationStage?: CampaignStage | null;
  beyondWhy?: CampaignBeyondWhy | null;
  beyondMachine?: CampaignBeyondMachine | null;
}

/** The part a machine plays in a campaign. */
export type HostCampaignRole = 'actor' | 'target' | 'both';

/** One campaign of a machine, on the host page. Newest last event first. */
export interface HostCampaign extends InvestigationCampaign {
  role: HostCampaignRole;
  firstEvent: string;
  lastEvent: string;
  /** The alert events of the campaign, as in a list row. Null when the
   *  campaign holds no stored events. */
  alerts?: number | null;
  /** The time of the grid read of `alerts`, and whether the count can be
   *  behind, as in a list row. */
  alertsReadAt?: string | null;
  alertsBehind?: boolean;
  /** The end of the span of the campaign, as in a list row. */
  lastActivity?: string | null;
  /** The part of `alerts` between the parties, as in a list row. An earlier
   *  server sends none (walk 3, objects-x4). */
  partyAlerts?: number | null;
}

export interface CampaignList {
  /** The active campaigns, newest last event first. */
  rows: CampaignRow[];
  total: number;
  /** True when the rebuild failed and the rows are the rows of the last build. */
  stale: boolean;
}

/** An authorization that member runs of the campaign match. */
export interface CampaignAuthorization {
  id: number;
  label: string;
  /** `active`, `expired` or `revoked`. */
  state: string;
  expiresAt: string | null;
  memberRuns: number;
}

/** One stage of the ladder. */
export interface CampaignLadderStep {
  stage: CampaignStage;
  reached: boolean;
  firstAt: string | null;
  members: number;
  proofRunId: string | null;
  proofDocumentId: string | null;
  /** What happened, in one sentence. An earlier server sends none. */
  headline?: string | null;
  /** The record that proves the stage. An earlier server sends none. */
  evidence?: CampaignStageEvidence | null;
  /** Set when a later stage that needs this stage has earlier proof: the
   *  stage held by `at`, and `stage` is the later stage. A stage with no
   *  proof of its own can hold one. An earlier server sends none. */
  heldBy?: { at: string; stage: CampaignStage } | null;
}

/** The record of the grid that proves a stage. */
export interface CampaignStageEvidence {
  documentId: string;
  label: string;
  at: string | null;
}

export interface CampaignParty {
  machineKey: string;
  name: string | null;
  role: CampaignRole;
  addresses: string[];
  join: CampaignJoin | null;
  hasAgent: boolean;
  firstEvent: string | null;
  lastEvent: string | null;
  memberRuns: number;
  /** A target that only `beyond` members name. */
  beyond: boolean;
}

export interface CampaignWave {
  n: number;
  start: string;
  end: string;
  /** The count of member runs in the wave. */
  events: number;
}

export interface CampaignActorWaves {
  actor: CampaignPartyBrief;
  waves: CampaignWave[];
}

/** The evidence of the link that made the run a member. */
export interface CampaignEvidence {
  memberRunId: string | null;
  machineKey: string | null;
  machineName: string | null;
  artifact: string | null;
  communityId: string | null;
  documentIds: string[];
}

export interface CampaignMember {
  runId: string;
  kind: CampaignMemberKind;
  label: string;
  verdict: Verdict;
  impact: ThreatImpact | null;
  stage: CampaignStage | null;
  link: CampaignLink;
  evidence: CampaignEvidence;
  direction: CampaignDirection;
  eventAt: string | null;
  finishedAt: string | null;
  tier: CampaignTier;
  sourceAddress: string | null;
  targetAddress: string | null;
  /** The machine key of each end, or null for an end that is no machine. */
  sourceKey: string | null;
  targetKey: string | null;
  /** A run on a member session with a verdict other than true positive. */
  verdictDiffers: boolean;
  huntId: string | null;
  /** True when the authorization of the campaign covers the investigation.
   *  An earlier server sends none. */
  authorized?: boolean;
  /** True when an analyst included the investigation. An earlier server sends none. */
  included?: boolean;
  /** Who included the investigation, and when, ISO-8601 UTC. null for an
   *  investigation that no analyst included. An earlier server sends none. */
  includedBy?: string | null;
  includedAt?: string | null;
  /** The note of a finding whose text names a known machine that is no host of
   *  the finding. null for no note. An earlier server sends none. */
  nameNote?: string | null;
}

/** One arrow of the attack graph: the true positive runs from one machine to
 *  another. `stage` is the highest stage that a run of the arrow proves.
 *  `beyond` marks an arrow from a target that an attack worked on.
 *  `fromDocuments` marks an arrow that no run has as its two ends: an alert
 *  document of a finding shows it. */
export interface CampaignEdge {
  source: string;
  target: string;
  runs: number;
  stage: CampaignStage | null;
  firstAt: string;
  lastAt: string;
  beyond: boolean;
  fromDocuments: boolean;
  /** The alert events of the confirmed rules between the two machines:
   *  `events.pairs[].alerts` of the same pair. Null when no pair holds them.
   *  An earlier server sends none. */
  alerts?: number | null;
}

export interface CampaignRelatedRun {
  runId: string;
  label: string;
  finishedAt: string | null;
  sourceAddress: string | null;
  targetAddress: string | null;
}

export interface CampaignRelatedSession {
  source: CampaignPartyBrief;
  target: CampaignPartyBrief;
  port: number | null;
  dataset: string;
  documents: number;
  firstAt: string;
  lastAt: string;
  documentIds: string[];
}

export interface CampaignNamedHost {
  value: string;
  documents: number;
  documentIds: string[];
}

/** Candidates the engine does not include. */
export interface CampaignRelated {
  needsMoreInfo: CampaignRelatedRun[];
  sessions: CampaignRelatedSession[];
  named: CampaignNamedHost[];
  falsePositiveFromTargets: number;
}

/** The tier that saw one stage first, and the time to its verdict. */
export interface CampaignDetection {
  stage: CampaignStage;
  tier: CampaignTier;
  runId: string;
  eventAt: string | null;
  verdictAt: string | null;
  seconds: number | null;
}

/** Where the events of a campaign come from. `grid`: soc-ai read them from
 *  the grid. `stored`: the grid read failed or never ran, and the events are
 *  the events that the investigations hold. `none`: no events. */
export type CampaignEventsSource = 'grid' | 'stored' | 'none';

/** The verdict of a rule between two machines. A confirmed rule is a
 *  `true_positive`. Any other rule takes the verdict of the standing
 *  investigations with that rule name between the two machines. */
export type CampaignRuleVerdict = 'true_positive' | 'false_positive' | 'needs_more_info' | 'not_judged';

/** The alert events of one rule between two machines. */
export interface CampaignRuleEvents {
  name: string;
  /** The grid field that names the rule: a Zeek notice has no `rule.name`. */
  nameField?: 'rule.name' | 'notice.note';
  alerts: number;
  firstAt: string;
  lastAt: string;
  verdict: CampaignRuleVerdict;
}

/** The grid records of one dataset between two machines. */
export interface CampaignDatasetRecords {
  name: string;
  records: number;
}

/** The events between two machines of the campaign. */
export interface CampaignPairEvents {
  source: string;
  target: string;
  /** The alert events of the confirmed rules between the two machines. */
  alerts: number;
  /** The alert events of every other rule between them. */
  otherAlerts: number;
  /** Every grid record between the two machines. Null unless the source is `grid`. */
  records: number | null;
  firstAt: string | null;
  lastAt: string | null;
  rules: CampaignRuleEvents[];
  /** Empty unless the source is `grid`. */
  datasets: CampaignDatasetRecords[];
}

/** The alert events of one machine in one bucket of time. */
export interface CampaignTimelineBucket {
  at: string;
  alerts: number;
}

export interface CampaignTimelineLane {
  machineKey: string;
  buckets: CampaignTimelineBucket[];
}

/** The events of a campaign. The timeline holds the confirmed rules only. */
export interface CampaignEvents {
  source: CampaignEventsSource;
  /** When soc-ai read the grid. */
  readAt: string | null;
  /** The alert events of the confirmed rules, all pairs. */
  alerts: number;
  /** The distinct confirmed rules. */
  rules: number;
  /** The true positive finding investigations of the campaign. */
  findings: number;
  /** Every grid record between the pairs. Null unless the source is `grid`. */
  records: number | null;
  pairs: CampaignPairEvents[];
  timeline: { bucketSeconds: number; lanes: CampaignTimelineLane[] };
  /** True for a grid read that is older than the content of the campaign:
   *  the grid did not answer since. The page states `readAt`. */
  behind?: boolean;
  /** The last alert event of a confirmed rule of a pair, else null. */
  lastAlertAt?: string | null;
  /** The alert events of the confirmed rules after the newest investigation
   *  event, or after the boundary of a decision when it is later: the
   *  count, the count of the rules and the time of the last. 0 when the
   *  stored read holds none. An earlier server sends none. */
  laterAlerts?: number;
  laterRules?: number;
  laterLastAt?: string | null;
}

/** `GET /campaigns/{id}`. A merged or a withdrawn campaign has empty lists. */
export interface CampaignDetail {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  graph: { edges: CampaignEdge[] };
  id: number;
  title: string;
  status: CampaignStatus;
  /** The one state: the decision in force, else the status. An earlier server sends none. */
  state?: CampaignState;
  mergedInto: number | null;
  earlierCampaign: { id: number; title: string } | null;
  bottomLine: string;
  stage: CampaignStage | null;
  firstEvent: string;
  lastEvent: string;
  builtAt: string;
  stale: boolean;
  authorizations: CampaignAuthorization[];
  ladder: CampaignLadderStep[];
  parties: CampaignParty[];
  waves: CampaignActorWaves[];
  members: CampaignMember[];
  related: CampaignRelated;
  detection: CampaignDetection[];
  /** The events of the grid between the machines. An earlier server sends none. */
  events?: CampaignEvents;
  /** The decision on the campaign, or null when it waits on one. An earlier
   *  server sends none, and the page then shows no decision bar. */
  decision?: CampaignDecision | null;
  /** Since when the campaign waits on a decision. Null when it holds one. */
  waitsSince?: string | null;
  /** The changes of the campaign, newest first, at most 50. */
  changes?: CampaignChange[];
  /** What people did on the investigations of the campaign, newest first, at
   *  most 50. An earlier server sends none. */
  memberActions?: CampaignMemberAction[];
  /** The authorization on the campaign, or null. An earlier server sends none. */
  authorization?: CampaignAuthorizationRecord | null;
  /** The true positive investigations outside the authorization. */
  beyond?: CampaignBeyondRun[];
  /** The investigations that an analyst excluded from the campaign. */
  excluded?: CampaignExcludedRun[];
  /** The leads of the campaign and the related leads. An earlier server sends none. */
  leads?: CampaignLead[];
  /** The hunts of the campaign, newest first. An earlier server sends none. */
  hunts?: CampaignHunt[];
  /** The Security Onion case of the campaign, or null. An earlier server
   *  sends none, and the page then offers no case. */
  case?: CampaignCase | null;
  /** What the hunts that read the campaign found, newest first. Absent on an
   *  older server. */
  answers?: CampaignHuntAnswer[];
  /** What is new since the decision that a reopen ended, else null. An
   *  earlier server sends none. */
  sinceDecision?: CampaignSinceDecision | null;
  /** The later of `lastEvent` and `events.lastAlertAt`: the end of the span
   *  of the campaign. An earlier server sends none. */
  lastActivity?: string | null;
  /** One horizon after `lastActivity` for an open or an ended campaign, else
   *  null. An earlier server sends none. */
  endsAt?: string | null;
  /** True when soc-ai starts a hunt on the campaign at the next wake of the
   *  campaign hunt loop (lab round 2026-11-22, EX3b). The answer of a decision
   *  states the hunt that it starts. An earlier server sends none. */
  huntDue?: boolean;
}

/** The active campaigns. */
export function getCampaigns(opts?: ListWindowOpts): Promise<CampaignList> {
  return request<CampaignList>(withListWindow('/campaigns', opts));
}

/** One campaign. An unknown id answers 404 with `campaign_not_found`. */
export function getCampaign(id: number): Promise<CampaignDetail> {
  return request<CampaignDetail>(`/campaigns/${id}`);
}

/** The alert events that a close of the campaign would acknowledge. */
export function getCampaignCloseScope(id: number): Promise<CampaignCloseScope> {
  return request<CampaignCloseScope>(`/campaigns/${id}/close-scope`);
}

/** What an exclusion of one investigation does to the campaign. A dry run
 *  of the server: it writes nothing. */
export function getCampaignExcludeScope(id: number, runId: string): Promise<CampaignExcludeScope> {
  return request<CampaignExcludeScope>(`/campaigns/${id}/exclude-scope?runId=${encodeURIComponent(runId)}`);
}

/** Close a campaign with a reason. The answer is the campaign after the
 *  close. With `acknowledge`, the server acknowledges the alerts of the
 *  scope after it answers. */
export function closeCampaign(
  id: number,
  body: { reason: CampaignCloseReason; note: string; acknowledge: boolean },
): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/close`, body).then((answer) => {
    // A close takes the campaign out of the needs-you count.
    emitNeedsYouChanged();
    return answer;
  });
}

/** Acknowledge the alerts of a closed campaign that are still open. The
 *  answer is the campaign after the write, with one `acknowledged` change. */
export function acknowledgeCampaign(id: number): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/acknowledge`, {});
}

/** Clear the decision on a campaign. It then waits on a decision again. */
export function reopenCampaign(id: number, body: { note: string }): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/reopen`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** The defaults and the counts of the dialog "Record authorized activity". Admin only. */
export function getCampaignAuthorizeDraft(id: number): Promise<CampaignAuthorizeDraft> {
  return request<CampaignAuthorizeDraft>(`/campaigns/${id}/authorize-draft`);
}

/** Record an authorization on a campaign. Admin only. The answer is the
 *  campaign after the write. */
export function authorizeCampaign(
  id: number,
  body: { label: string; note: string; expiresAt: string; machineKeys: string[] },
): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/authorize`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** What one case of the campaign holds, read before the press. */
export function getCampaignCaseScope(id: number): Promise<CampaignCaseScope> {
  return request<CampaignCaseScope>(`/campaigns/${id}/case-scope`);
}

/** Open the one Security Onion case of a campaign. The answer is the
 *  campaign after the write. A campaign that holds a case already gets no
 *  second one. */
export function openCampaignCase(id: number, body: { note: string }): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/case`, body, { healthAfter: true }).then((answer) => {
    // A case takes the campaign out of the needs-you count.
    emitNeedsYouChanged();
    return answer;
  });
}

/** Clear the open request for a case whose answer soc-ai could not read.
 *  The server writes an audit record. */
export function retryCampaignCase(id: number): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/case/retry`, {}).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Revoke the authorization of a campaign with a reason. */
export function revokeCampaignAuthorization(id: number, body: { reason: string }): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/revoke-authorization`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Take one investigation out of the campaign with a reason. */
export function excludeFromCampaign(id: number, body: { runId: string; reason: string }): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/exclude`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Join one investigation of "Related, not proven" to the campaign with a reason. */
export function includeInCampaign(id: number, body: { runId: string; reason: string }): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/include`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Undo the exclude or the include of one investigation. */
export function undoCampaignOverride(id: number, runId: string): Promise<CampaignDetail> {
  return post<CampaignDetail>(`/campaigns/${id}/overrides/${encodeURIComponent(runId)}/undo`, {}).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/**
 * The recorded grid gaps that overlap the page window, oldest first. A gap is
 * a time when soc-ai could not read the grid, or when the documents stopped
 * on most hosts of one plane. A count over that time is incomplete.
 *
 * A preset window sends `since` alone, and the server closes it at now.
 */
export function getGridGaps(window: { since: string; until?: string }): Promise<GridGaps> {
  const qs = new URLSearchParams({ since: window.since });
  if (window.until) qs.set('until', window.until);
  return request<GridGaps>(`/grid/gaps?${qs}`);
}

/** The hits one grid gap wrote, the leads that hold them, and the holds of
 *  the daily hit limit they caused. The store is the only source. */
export function getGridGapHits(gapId: number): Promise<GridGapHits> {
  return request<GridGapHits>(`/grid/gaps/${gapId}/hits`);
}

/** Mark the selected hits of a closed gap benign, with the gap as the note.
 *  `expected` is the count the confirm showed. A selected id that left the gap
 *  list answers 409, and the server writes nothing. No analytic moves, and no
 *  hit leaves its lead. */
export function markGridGapHitsBenign(
  gapId: number,
  ids: number[],
  expected: number = ids.length,
): Promise<GridGapBenignResult> {
  return post<GridGapBenignResult>(`/grid/gaps/${gapId}/hits/benign`, { ids, expected }).then(
    (answer) => {
      emitNeedsYouChanged();
      return answer;
    },
  );
}

/**
 * Lazy-load the events inside one detection group (fetched on row expand).
 * `page` carries `size`/`offset` for "Load more" pagination; omit it for the
 * first page (the backend applies its default page size).
 */
export function getAlertGroupEvents(
  group: Pick<AlertGroup, 'name' | 'kind'>,
  query: AlertQuery = {},
  page?: { size?: number; offset?: number },
): Promise<AlertEvent[]> {
  const base: Record<string, string> = { rule_name: group.name, kind: group.kind };
  if (page?.size != null) base.size = String(page.size);
  if (page?.offset != null) base.offset = String(page.offset);
  const qs = alertQueryParams(query, base);
  return request<AlertEvent[]>(`/alerts/events?${qs}`);
}

/**
 * Pick the most-representative event for a collapsed group.
 * Selects the event whose (src_ip, dst_ip, dst_port) tuple is the most common
 * across the cluster; returns the ES _id to hunt and a reason string.
 */
export function getRepresentative(
  group: Pick<AlertGroup, 'name' | 'kind'>,
  query: AlertQuery = {},
): Promise<RepresentativeOut> {
  const qs = alertQueryParams(query, { rule_name: group.name, kind: group.kind });
  return request<RepresentativeOut>(`/alerts/representative?${qs}`);
}

/** Filters for the investigations list — applied by the SERVER, in SQL.
 * `verdict` accepts the stored verdicts plus the synthetic 'pipeline_error'
 * (fallback-marked runs, and runs that died reaching no verdict); `status`
 * accepts the display statuses. Both are
 * multi-value (joined as comma-separated params). */
export interface InvestigationListQuery {
  since?: string;
  until?: string;
  verdict?: string[];
  status?: string[];
  /** Free text, matched SERVER-side against rule name, source and destination.
   *  Client-side filtering is what made older runs unreachable in the first
   *  place — see the note above. */
  q?: string;
  /** Which half of a pipeline-error set: 'live' (still needs a retry) or
   *  'handled' (dismissed, or superseded by a later run that landed a verdict).
   *  Omitted means the whole set. The Dashboard tile and the list it deep-links
   *  to send the same value, which is what stops the two disagreeing. */
  errorState?: string;
  /** Put the backtest replays into the rows and the figures. The server
   *  leaves them out by default: a replay measures the model on an alert an
   *  analyst already closed, and the list counts live work. */
  includeBacktest?: boolean;
  /** Only the runs with a recommended action that waits for the analyst, by
   *  the rule of the needs-you count. The Needs-you line opens this list. */
  pendingAction?: boolean;
  /** One machine: the runs that name any of its addresses or names. Any
   *  key of the machine works. */
  entity?: string;
  /** Only the runs that matched one authorized activity, by its id. The card
   *  of the authorization links here. */
  authorization?: number;
  /** Only the investigations that one campaign holds, by its id. The
   *  campaign page links here. */
  campaign?: number;
  /** Only the runs that wait on the analyst: a verdict that needs more info,
   *  or a recommended action that waits. The Investigations badge counts
   *  these runs with the same query (GET /needs-you, investigations_waiting). */
  needsYou?: boolean;
  /** The time that `since`/`until` bound and the order reads. The server
   *  default is the time of the event. 'investigated' reads the time when
   *  soc-ai started the investigation: the pipeline errors are a list of
   *  what soc-ai did. */
  clock?: 'event' | 'investigated';
  limit?: number;
  offset?: number;
  /** Only the true positives that wait on the analyst, by the rule of the
   *  True positives tile. The tile links here. */
  waits?: boolean;
  /** Ask for `truePositiveParts`: the parts of the true positives of the
   *  filter set. */
  tpParts?: boolean;
  /** The order of the server, across every page. `impact` puts the true
   *  positives by impact, then the newest first. The default is newest. */
  sort?: 'newest' | 'verdict' | 'impact';
}

/** One filtered, counted, paged slice of the investigations list. */
export function listInvestigations(
  q: InvestigationListQuery = {},
  opts?: ListWindowOpts,
): Promise<InvestigationList> {
  const p = new URLSearchParams();
  if (q.since) p.set('since', q.since);
  if (q.until) p.set('until', q.until);
  if (q.verdict?.length) p.set('verdict', q.verdict.join(','));
  if (q.status?.length) p.set('status', q.status.join(','));
  if (q.q?.trim()) p.set('q', q.q.trim());
  if (q.errorState) p.set('error_state', q.errorState);
  if (q.includeBacktest) p.set('include_backtest', 'true');
  if (q.pendingAction) p.set('pending_action', 'true');
  if (q.entity?.trim()) p.set('entity', q.entity.trim());
  if (q.authorization != null) p.set('authorization', String(q.authorization));
  if (q.campaign != null) p.set('campaign', String(q.campaign));
  if (q.needsYou) p.set('needs_you', 'true');
  if (q.clock === 'investigated') p.set('clock', 'investigated');
  if (q.limit != null) p.set('limit', String(q.limit));
  if (q.offset != null) p.set('offset', String(q.offset));
  if (q.waits) p.set('waits', 'true');
  if (q.tpParts) p.set('tp_parts', 'true');
  if (q.sort) p.set('sort', q.sort);
  const qs = p.toString();
  return request<InvestigationList>(withListWindow(`/investigations${qs ? `?${qs}` : ''}`, opts));
}

/** The newest rows, unfiltered (first page) — for the two consumers that want a
 * recent sample rather than a query: the command palette's jump list and the
 * redaction-preview picker. Anything that reports a FIGURE wants
 * `listInvestigations` and its server-side counts; a sample counted as if it
 * were a query is how the pipeline-error KPI came to read zero. */
export function getInvestigations(): Promise<InvestigationRow[]> {
  return listInvestigations({ limit: 100 }).then((r) => r.rows);
}

/**
 * Resolve an investigation by its INV-id (permalink) or by the alert es-id it
 * was opened from (drawer) — the backend resolves the latter to that alert's
 * latest run.
 */
export function getInvestigation(idOrGroupId: string): Promise<Investigation> {
  return request<Investigation>(`/investigations/${encodeURIComponent(idOrGroupId)}`);
}

/** Download the audit-grade decision record (JSON with a sha256 integrity checksum). */
export async function downloadInvestigationExport(invId: string): Promise<void> {
  const res = await directFetch(`/investigations/${encodeURIComponent(invId)}/export`, {
    signal: AbortSignal.timeout(60_000),
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) throw new Error(`Export failed: ${res.status}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `soc-ai-${invId}.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// ---------------------------------------------------------------------------
// Hunts (Hunt Console). A Hunt correlates across hosts/time or a free-form
// objective and lands findings + a narrative (read-only in this phase). The
// chat-driven hunt runs on the backend hunt agent; the UI starts it, then polls
// the detail live (mirrors the investigation-hunt flow).
// ---------------------------------------------------------------------------

export interface HuntsQuery {
  since?: string; // ISO datetime — inclusive lower bound on created_at
  until?: string; // ISO datetime — inclusive upper bound on created_at
  /** Sent only when set. The Hunts screen filters kind client-side over the
   *  fetched page today; this is the seam for the server to take it over. */
  /** `campaign` names the hunts that soc-ai started on a change of a
   *  campaign. It is a starter: the stored kind of such a hunt can differ. */
  kind?: HuntKind | 'campaign';
}

export function getHunts(query: HuntsQuery = {}, opts?: ListWindowOpts): Promise<HuntRow[]> {
  const p = new URLSearchParams();
  if (query.since) p.set('since', query.since);
  if (query.until) p.set('until', query.until);
  if (query.kind) p.set('kind', query.kind);
  const qs = p.toString();
  return request<HuntRow[]>(withListWindow('/hunts' + (qs ? `?${qs}` : ''), opts));
}

/** The rows GET /hunts answers when the caller names no limit. */
export const HUNTS_PAGE_CAP = 100;

/** The counts of the hunts of one type in a window. */
export interface HuntKindTotals {
  hunts: number;
  findings: number;
  threat_findings: number;
  /** Hunts with the status running: the "In progress" count. */
  running: number;
}

/** The counts of every hunt in a window, with no row cap, and per type.
 *  `by_kind` is keyed by the stored kind. A type with no hunt is absent. */
export interface HuntTotals extends HuntKindTotals {
  by_kind: Partial<Record<HuntKind, HuntKindTotals>>;
}

/** The counts of the whole window GET /hunts pages through. That route caps a
 *  page at HUNTS_PAGE_CAP rows, so a header that counts the page undercounts. */
export function getHuntTotals(query: Pick<HuntsQuery, 'since' | 'until'> = {}): Promise<HuntTotals> {
  const p = new URLSearchParams();
  if (query.since) p.set('since', query.since);
  if (query.until) p.set('until', query.until);
  const qs = p.toString();
  return request<HuntTotals>('/hunts/totals' + (qs ? `?${qs}` : ''));
}

export function getHuntStats(): Promise<HuntStat[]> {
  return request<HuntStat[]>('/hunts/stats');
}

export function getHunt(id: string): Promise<HuntDetailData> {
  return request<HuntDetailData>(`/hunts/${encodeURIComponent(id)}`);
}

/** Promote one hunt finding into a full investigation of its cited evidence.
 * Idempotent server-side: a running/complete promotion returns its id.
 *
 * `rerun: true` is the Re-run of a finding run (2026-10-30). The server starts
 * a new run of the finding over a run that ended, and returns a run of the
 * finding that still runs with `existing: true`. Without the option the
 * request carries no body, so the default request keeps its shape. */
export function promoteFinding(
  huntId: string,
  ordinal: number,
  opts?: { rerun?: boolean },
): Promise<{ investigation_id: string; existing?: boolean }> {
  return post(
    `/hunts/${encodeURIComponent(huntId)}/findings/${ordinal}/investigate`,
    opts?.rerun ? { rerun: true } : undefined,
    {
      timeoutMs: RUN_START_TIMEOUT_MS,
      timeoutNote: INVESTIGATION_START_NOTE,
    },
  );
}

/**
 * Client budget for the two draft-detection calls below. A draft is ONE
 * synchronous heavy-model call — 16–44s measured live — so the default 20s
 * request budget guaranteed "Request timed out" while the server finished
 * (and then discarded) a perfectly good draft. Sits ABOVE the server's own
 * 150s draft budget (`sigma_draft_timeout_s`), so a slow draft gets the
 * server's honest 504 before the client aborts; the review pane's spinner
 * covers the wait. Drafts are deliberately stateless in v1 — no enqueue/poll
 * — so a bounded synchronous call is the whole contract.
 */
const DRAFT_DETECTION_TIMEOUT_MS = 180_000;

/**
 * Draft a Sigma detection rule (+ its would-have-fired dry run) from one hunt
 * finding, by ordinal (1.3 slice 3, export-only — no Security Onion write).
 * 403 `sigma_authoring_disabled` when `sigma_authoring_enabled` is off; the
 * caller gates the button on that same flag (see `AboutInfo`) so this is a
 * backstop, not the primary guard.
 */
export function draftFindingDetection(huntId: string, ordinal: number): Promise<SigmaDraft> {
  return post(`/hunts/${encodeURIComponent(huntId)}/findings/${ordinal}/draft-detection`, undefined, {
    timeoutMs: DRAFT_DETECTION_TIMEOUT_MS,
  });
}

/**
 * Draft a Sigma detection rule from a complete, hunt-kind investigation's
 * promoted finding — same pipeline as `draftFindingDetection`, addressed by
 * investigation id instead of hunt id + ordinal.
 */
export function draftInvestigationDetection(invId: string): Promise<SigmaDraft> {
  return post(`/investigations/${encodeURIComponent(invId)}/draft-detection`, undefined, {
    timeoutMs: DRAFT_DETECTION_TIMEOUT_MS,
  });
}

/**
 * Entity pivot page (E3.5): everything we know about a host/IP — its
 * investigations + hunt findings merged into one newest-first timeline. An
 * unknown entity resolves with an empty timeline (200), not an error.
 * ``value`` may contain dots (IPs) — encoded so the path param captures it whole.
 */
export function getEntity(
  value: string,
  type?: string | null,
  opts?: ListWindowOpts,
): Promise<EntityDetail> {
  const hint = type ? `?type=${encodeURIComponent(type)}` : '';
  return request<EntityDetail>(withListWindow(`/entity/${encodeURIComponent(value)}${hint}`, opts));
}

/** The palette's server half: users, domains, addresses no machine holds,
 *  and hunts. Machines come from `listMachines`. */
export function searchEntityIndex(q: string): Promise<{ q: string; hits: EntitySearchHit[] }> {
  return request<{ q: string; hits: EntitySearchHit[] }>(
    `/search/entities?q=${encodeURIComponent(q)}`,
  );
}

/**
 * The longest objective the hunt endpoints accept (MAX_OBJECTIVE_CHARS in
 * routes_hunts.py). Lives at the API boundary because the two callers are on
 * opposite sides of the app: the Hunt Console's textarea hard-stops here, and
 * the Dashboard chat clamps an agent-written objective here — a proposal card
 * that 422s on click is worse than one that was trimmed.
 */
export const MAX_OBJECTIVE_CHARS = 12000;

/**
 * Start a chat-driven Hunt Console hunt; resolves with the new hunt's id (poll
 * it live). Distinct from ``startHunt``, which starts a single-alert
 * INVESTIGATION — a Hunt Console hunt is broad (findings + narrative).
 */
export function startHuntConsole(
  objective: string,
  priorHuntId?: string,
  templateId?: number,
  rangeDays?: number,
): Promise<{ hunt_id: string }> {
  return post<{ hunt_id: string }>(
    '/hunts/chat',
    {
      objective,
      prior_hunt_id: priorHuntId ?? null,
      // The starter the objective came from. The server reads it for the
      // analytics that starter names, and renders them into the objective.
      template_id: templateId ?? null,
      // The time range the analyst chose, in days. The server states it in
      // the objective. Absent, the objective states its own range.
      ...(rangeDays ? { range_days: rangeDays } : {}),
    },
    { timeoutMs: RUN_START_TIMEOUT_MS, timeoutNote: HUNT_START_NOTE },
  );
}

/** What the New hunt dialog states before a hunt starts: how far back the
 *  grid answers, and how long recent hunts took. The run time is null below
 *  five finished hunts. */
export interface HuntComposer {
  max_range_days: number;
  run_minutes_low: number | null;
  run_minutes_high: number | null;
  run_sample: number;
}

export function getHuntComposer(): Promise<HuntComposer> {
  return request<HuntComposer>('/hunts/composer');
}

/** Cancel an in-flight Hunt Console hunt (marks it cancelled). */
export function cancelHuntConsole(id: string): Promise<{ cancelled: boolean }> {
  return post(`/hunts/${encodeURIComponent(id)}/cancel`);
}

/** Delete a hunt and its events (admin only). 409 if the hunt is still running. */
export function deleteHunt(id: string): Promise<{ deleted: boolean }> {
  return del<{ deleted: boolean }>(`/hunts/${encodeURIComponent(id)}`);
}

/**
 * Re-run a set of hunts as CLEAN fresh hunts of the same objective (no
 * prior-narrative seeding). The batch is throttled server-side: only the first
 * few are STARTED, the rest come back skipped/"queued" — re-hunt those in a
 * smaller follow-up batch. Distinct from ``rehuntInvestigations`` (single-alert).
 */
export function rehuntHunts(huntIds: string[]): Promise<HuntRehuntResult> {
  return post<HuntRehuntResult>('/hunts/rehunt', { hunt_ids: huntIds });
}

/** Delete a set of hunts (admin only). Running hunts are reported not-removed. */
export function bulkDeleteHunts(huntIds: string[]): Promise<HuntBulkDeleteResult> {
  return post<HuntBulkDeleteResult>('/hunts/bulk-delete', { hunt_ids: huntIds });
}

/** One message in a hunt's read-only follow-up chat thread. */
export interface HuntChatMessage {
  role: 'user' | 'assistant';
  text: string;
  tools?: string | null;
  /** The cards of a chat action in the answer. `token` only for the
   *  operator who asked. Absent on an older server. */
  actions?: { id: number; token?: string }[] | null;
  /** The console list of the last list that the answer read. */
  consoleHref?: string | null;
  /** The tool of each read of the answer that the grid did not answer, one name
   *  for each failed call. Null when no read failed. Absent on an older server. */
  failedTools?: string[] | null;
  /** The tool of each query of the answer that the grid rejected and that no
   *  later query repaired. Null for no such query. Absent on an older server. */
  rejectedTools?: string[] | null;
}

export interface HuntChatThread {
  messages: HuntChatMessage[];
  pending: boolean;
  /** Tools the in-flight turn has called so far, oldest first (empty when idle). */
  progress_tools?: string[];
}

/** The hunt's follow-up "Chat about this" thread (poll while pending). */
export function getHuntChat(id: string): Promise<HuntChatThread> {
  return request<HuntChatThread>(`/hunts/${encodeURIComponent(id)}/chat`);
}

/** Ask a read-only follow-up about a completed hunt; returns the updated thread. */
export function postHuntChat(id: string, message: string): Promise<HuntChatThread> {
  return post<HuntChatThread>(`/hunts/${encodeURIComponent(id)}/chat`, { message });
}

// ── Scheduled hunts (E3.1) ──────────────────────────────────────────────────
// A recurring hunt: an objective re-run every ``intervalMinutes`` by the backend
// schedule loop (when the ``hunt_schedules_enabled`` master switch is on), landing
// a normal hunt tagged ``scheduled``. Reads are analyst-readable; mutate is admin.

/** A recurring hunt schedule (interval-minutes, not cron). */
export interface HuntSchedule {
  id: number;
  objective: string;
  intervalMinutes: number;
  enabled: boolean;
  lastRunAt: string | null;
  createdBy: string;
  createdAt: string;
}

/** Create/update payload for a schedule (only provided fields change on update). */
export interface HuntScheduleInput {
  objective: string;
  interval_minutes: number;
  enabled: boolean;
}

/** Schedule rows plus the ``hunt_schedules_enabled`` global master switch — off
 * means no schedule fires no matter what its own per-row `enabled` says. */
export interface HuntScheduleList {
  schedules: HuntSchedule[];
  masterSwitchEnabled: boolean;
}

/** All recurring hunt schedules, most-recently-created first, plus master-switch state. */
export function getHuntSchedules(): Promise<HuntScheduleList> {
  return request<HuntScheduleList>('/hunt-schedules');
}

/** Create a recurring hunt schedule (admin). */
export function createHuntSchedule(body: HuntScheduleInput): Promise<HuntSchedule> {
  return post<HuntSchedule>('/hunt-schedules', body);
}

/** Update a schedule (admin; only the provided fields change). */
export function updateHuntSchedule(
  id: number,
  body: Partial<HuntScheduleInput>,
): Promise<HuntSchedule> {
  return put<HuntSchedule>(`/hunt-schedules/${id}`, body);
}

/** Delete a schedule (admin). */
export function deleteHuntSchedule(id: number): Promise<{ deleted: boolean }> {
  return del<{ deleted: boolean }>(`/hunt-schedules/${id}`);
}

export function getConfig(): Promise<Config> {
  return request<Config>('/config');
}

/** Model ids the LiteLLM gateway serves — feeds the analyst-model dropdown.
 * ok=false (with a human `detail`) when the gateway can't be listed. */
export function getGatewayModels(): Promise<{ ok: boolean; models: string[]; detail?: string | null }> {
  return request<{ ok: boolean; models: string[]; detail?: string | null }>('/config/models');
}

export interface ModelFitnessLeg {
  name: string;
  ok: boolean;
  grade: 'pass' | 'degraded' | 'fail';
  detail: string;
  /** How slow, and on which backend. Null on a leg that never ran far enough to
   * measure, and on verdicts cached before the 2026-08-07 probe rebuild. */
  elapsed_s?: number | null;
  backend?: string | null;
}

export interface ModelFitness {
  /** 'unknown' = no probe ran and there was no cached verdict to carry over. */
  grade: 'pass' | 'degraded' | 'fail' | 'unknown';
  model: string;
  legs: ModelFitnessLeg[];
  detail: string;
  /** true = served from the 24h server-side cache (checked_at = when measured). */
  cached?: boolean;
  checked_at?: string | null;
  /** Which gateway backend actually served the probe. soc-ai asks for an ALIAS
   * and the gateway may route it anywhere, so without this "model X is unfit"
   * names what we asked for rather than what ran. */
  served_backend?: { api_base: string } | null;
  /** false = the self-load guard declined to probe (soc-ai's own eval /
   * auto-triage / battery was saturating the same gateway); `note` says why and
   * any verdict shown alongside is the previous, cached one. */
  measured?: boolean;
  note?: string | null;
  /** THE red-state boolean: two consecutive failed checks. A single fail is a
   * measurement, not a verdict — the chip's colour keys on this, never on
   * `grade === 'fail'`. All the history fields below are null when the audit
   * store could not be read, where `alarm` degrades to the single sample. */
  alarm?: boolean;
  recent_checks?: number | null;
  recent_fails?: number | null;
  consecutive_fails?: number | null;
  last_pass_at?: string | null;
}

/** Grade whether the configured analyst_model can actually do the pipeline's job
 * (structured output, a tool loop, a budgetable reasoning phase). A model that
 * merely LISTS on the gateway (getGatewayModels) can still be unfit — this runs
 * the real fitness probe and returns the grade for the "Check fitness" chip. */
export function getModelFitness(force = false): Promise<ModelFitness> {
  return request<ModelFitness>(`/config/model-fitness${force ? '?force=true' : ''}`, {
    timeoutMs: MODEL_FITNESS_TIMEOUT_MS,
  });
}

// ── Model fitness battery (design spec 2026-08-05) ──────────────────────────

export interface BatteryConfigResult {
  output_mode: 'tool' | 'native' | 'prompted';
  tool_choice_required: boolean;
  ok: number;
  n: number;
  usable_rate: number;
  tally: Record<string, number>;
  failures: string[];
  elapsed_s: number;
}

export interface BatteryRecommendation {
  synthesizer_output_mode: 'tool' | 'native' | 'prompted';
  analyst_tool_choice_required: boolean;
  config: string;
  reason: string;
}

export interface BatteryResult {
  model: string;
  n_per_config: number;
  configs: BatteryConfigResult[];
  recommendation: BatteryRecommendation | null;
  elapsed_s: number;
}

export interface ModelBatteryStatus {
  running: boolean;
  model: string;
  current_config: string | null;
  completed: number;
  total: number;
  error?: string | null;
  result: BatteryResult | null;
  stored_at: string | null;
}

/** Live battery progress while one runs; otherwise the persisted last result
 * (with its timestamp) for the requested model. */
export function getModelBattery(model: string): Promise<ModelBatteryStatus> {
  return request<ModelBatteryStatus>(
    `/config/model-battery?model=${encodeURIComponent(model)}`,
  );
}

/** Start the full fitness battery for a model in the background (409 while one
 * is already running — single-flight so timings stay attributable). */
export function startModelBattery(model: string): Promise<{ started: boolean; model: string }> {
  return post<{ started: boolean; model: string }>('/config/model-battery', { model });
}

// ── Egress policy (E5.3) — one inspectable page of every egress destination ──

/** One egress destination: its enable state, redaction posture, and a
 * best-effort 7-day audit count (null when the count can't be obtained). */
export interface EgressDestination {
  id: string;
  label: string;
  enabled: boolean;
  redaction: string;
  detail: string;
  count_7d: number | null;
  /** Why count_7d is null. */
  count_reason?: string | null;
  /** True for a path with no switch: the investigation model. */
  always_on?: boolean;
  /** True for a path that ends at the model gateway. */
  via_gateway?: boolean;
}

export interface EgressPolicy {
  destinations: EgressDestination[];
  /** True iff EVERY destination is disabled — "zero egress" is inspectable. */
  zero_egress: boolean;
  /** The host of the model gateway. The investigation model gets each
   * investigation there. Absent on an older backend. */
  gateway_host?: string;
  /** True when the gateway host is on this network by its address. */
  gateway_local?: boolean;
}

/** Every possible egress destination, its enable state + redaction posture, and
 * a best-effort 7-day audit counter — so "zero egress" is inspectable, not
 * asserted. Read-only; the counters are best-effort (null when unavailable). */
export function getEgressPolicy(): Promise<EgressPolicy> {
  return request<EgressPolicy>('/config/egress-policy');
}

// ── TLS status — the certificate soc-ai serves, read from GET /config/tls ──

export interface TlsStatus {
  mode: 'direct' | 'off';
  cert_path: string | null;
  key_path: string | null;
  subject: string | null;
  issuer: string | null;
  sans: string[];
  not_before: string | null;
  not_after: string | null;
  days_left: number | null;
  expired: boolean;
  expiry_band: number | null;
  self_signed: boolean;
  chain_length: number;
  chain_ok: boolean;
  key_matches: boolean | null;
  fingerprint_sha256: string | null;
  warnings: string[];
  errors: string[];
  loaded_at: string | null;
  restart_required: boolean;
  proxy_trusted_ips: string[];
}

export function getTlsStatus(): Promise<TlsStatus> {
  return request<TlsStatus>('/config/tls');
}

// ── Quality trend (I4) — the nightly micro-eval history for the Quality card ──

/** One `soc-ai eval-nightly` snapshot. `mode` labels the instrument: `graded`
 * points carry an oracle `agreement_rate`; `local` points are zero-egress and
 * lean on the fallback/error-rate proxies (`agreement_rate` is null there —
 * an honest "not measured", never 0). `alarmed`/`alarm_reasons` are the
 * regression-detector verdict persisted at write time. */
export interface QualityPoint {
  id: number;
  ts: string;
  mode: 'local' | 'graded';
  n_ok: number;
  n_error: number;
  agreement_rate: number | null;
  /** The grade counts behind `agreement_rate` (= `n_yes / n_classified`). All
   * four are null on rows written before migration 0026 and stay that way
   * forever — nothing can recover them — so every reader must treat null as
   * "never recorded", not as 0. A `partial` critique ("right verdict, thin
   * reasoning") lands in `n_classified` but not `n_yes`, which is why the rate
   * alone can't tell 3 agree + 2 partial from 3 agree + 2 wrong. */
  n_yes: number | null;
  n_partial: number | null;
  n_no: number | null;
  n_classified: number | null;
  fallback_rate: number | null;
  error_rate: number;
  latency_p50_ms: number | null;
  verdict_counts: Record<string, number>;
  alarmed: boolean;
  alarm_reasons: string[];
  /** WHICH condition alarmed (migration 0027): `agreement_drop`,
   * `error_ceiling`, `fallback_jump`. `alarm_reasons` above can't answer that —
   * each message bakes in the run's live numbers, so the same condition reads
   * differently every night. Empty on a clean point AND on a pre-0027 row,
   * where the condition was never recorded; readers must render the prose in
   * that case rather than infer a code.
   *
   * All three are OPTIONAL, not merely nullable, because a server older than
   * this release omits them from the JSON entirely — an SPA build outliving its
   * backend (or a cached bundle) must parse that response, not crash on it. */
  alarm_codes?: string[];
  /** The codes sorted and joined with "+" — the identity of one alarm
   * CONDITION, so `agreement_drop+error_ceiling` on two nights is one problem
   * and not two. Null when clean or pre-0027. */
  alarm_key?: string | null;
  /** ISO-8601 (tz-aware) start of the CURRENT condition. Earlier than the
   * point's own `ts` means the alarm is ongoing, not newly raised — the
   * difference between "this keeps firing" and "this is still true". Null when
   * clean or pre-0027. */
  alarm_since?: string | null;
  /** Server-side directory holding this run's eval bundle — the oracle
   * critiques that are the only evidence for or against an alarm. A filesystem
   * path on the soc-ai host, NOT a URL: no endpoint serves it. Null on rows
   * written before migration 0026. */
  batch_dir: string | null;
  /** WHAT WAS RUNNING when the point was measured (migration 0040) — the app
   * version, the build inside it, and the analyst route the batch ran against.
   * Without these a bend in the trend is weather; with them it can be pinned to
   * a change. `code_commit` is stamped into the image at build time and is null
   * on any build nothing stamped; all three are null on pre-0040 rows.
   *
   * OPTIONAL, not merely nullable, for the same reason as `alarm_codes` above:
   * a server older than this release omits them from the JSON entirely. */
  app_version?: string | null;
  code_commit?: string | null;
  analyst_model?: string | null;
  /** The detail of the point (migration 0066). OPTIONAL: an older server
   *  omits them, and a row from before that revision reads as an absence.
   *  The planted true positives of the batch: `caught`, `missed` or
   *  `not_measured`, with the cause of a plant that was not measured. */
  synth?: QualitySynth[];
  synth_note?: string | null;
  /** Runs that completed and whose grade request failed, and their causes. */
  n_not_graded?: number | null;
  not_graded_kinds?: Record<string, number>;
  /** One sentence when the grader lost grades. It opens with "Agreement is
   *  not measured." when no run was graded. */
  not_measured?: string | null;
  /** Verdict agreement on the real alerts: the runs where the model and the
   *  Oracle each stated a verdict, and how many of those agree. */
  verdict_agree?: number | null;
  verdict_compared?: number | null;
  /** `n_error` by cause, and the runs that never ended. */
  error_classes?: Record<string, number>;
  n_unfinished?: number | null;
}

/** What became of one planted true positive. */
export interface QualitySynth {
  scenario_id: string;
  outcome: 'caught' | 'missed' | 'not_measured' | string;
  verdict?: string | null;
  confidence?: number | null;
  cause?: string | null;
}

/** When the trend last moved, and what the last attempt did. A nightly that
 * finds no eligible alerts writes no point, so the points alone cannot say
 * whether it ran. Every field here is durable: the first three come from the
 * trend table and the live settings, the `last_attempt_*` three from
 * `quality_eval_attempts`, which records every finished attempt including the
 * ones that write no point. They used to be the server process's memory of its
 * run-now/scheduler slot and went null on every restart, so a reader could not
 * tell "never attempted" from "attempted, and forgotten". */
export interface QualityFreshness {
  /** The newest point's timestamp, or null with no points. */
  latest_ts: string | null;
  /** The in-app nightly is enabled. */
  scheduled: boolean;
  /** `scheduled`, and the newest point is older than two scheduled runs. */
  stale: boolean;
  /** When the last attempt finished. Null means no attempt has ever been
   *  recorded on this deployment — not merely none since the last restart. */
  last_attempt_at: string | null;
  /** That attempt's exit code: 0 wrote a point, 2 found no eligible alerts,
   *  5 failed. */
  last_exit_code: number | null;
  /** The run's own one-line reason (the exit-2 "no eligible alerts" text). */
  last_detail: string | null;
}

export interface QualityTrend {
  /** Oldest → newest (server-ordered), ready to plot left-to-right. */
  points: QualityPoint[];
  freshness: QualityFreshness;
}

/** The last 30 nightly quality snapshots (admin-gated, like the other posture
 * read-models). Empty points = the nightly has never run on this install. */
export function getQualityTrend(): Promise<QualityTrend> {
  return request<QualityTrend>('/quality/trend');
}

export interface DataSource {
  id: string;
  name: string;
  category: string;
  egress: string;
  enabled: boolean;
  present: boolean;
  last_refreshed: string | null;
  needs_key: boolean;
  key_configured: boolean;
  note: string;
}

export function getDataSources(): Promise<{ sources: DataSource[] }> {
  return request<{ sources: DataSource[] }>('/config/data-sources');
}

// ── Detection tuning (noisy-rule nomination + soft mutes) ──────────────────

/** A nominated noisy rule from the detection-tuning analysis. */
export interface DetectionNomination {
  rule_name: string;
  alert_count: number;
  investigations: number;
  fp: number;
  tp: number;
  nmi: number;
  recommendation: 'mute' | 'monitor' | 'none';
  reason: string;
  already_muted: boolean;
  /** Analyst-feedback signal (E4.3): how the analyst corrected this rule. */
  override_fp: number;
  chat_resolved: number;
  manual_resolved: number;
  /** The rule prior's record on this rule over the last 30 days. Absent on a
   *  backend that predates the rule prior. */
  prior_covered?: number;
  prior_agreements?: number;
  prior_disagreements?: number;
  /** Covered alerts with no real run (live mode, not sampled). */
  prior_unchecked?: number;
  /** A real run disagreed with the prior. It stays off for the rule until an analyst clears it. */
  prior_suspended?: boolean;
  /** Why the prior held back on the newest alert it did not cover. */
  prior_last_reason?: string | null;
  /** The covered alerts and the disagreements split by safeguard 1: two
   *  internal addresses, or a known external address. Absent from an older
   *  backend. */
  prior_covered_internal?: number;
  prior_covered_known_external?: number;
  prior_disagreements_internal?: number;
  prior_disagreements_known_external?: number;
}

/** An active operator override (a soft, reversible mute). */
export interface DetectionOverride {
  id: number;
  rule_name: string;
  action: string;
  reason: string | null;
  created_by: string;
  created_at: string;
  active: boolean;
}

export interface DetectionTuning {
  nominations: DetectionNomination[];
  overrides: DetectionOverride[];
  /** The window of the alert volume, and every alert event of the feed in
   *  it. Absent from an older server, and null when the grid gave no total. */
  window?: string;
  alert_total?: number | null;
}

/** Nominated noisy rules + the active soft-mute overrides. */
export function getDetectionTuning(): Promise<DetectionTuning> {
  return request<DetectionTuning>('/detection-tuning');
}

/** One reason of one Oracle rule in the shadow tally. `overlap` counts the
 * runs of this row that the other rule sends too. */
export interface OracleShadowReason {
  rule: 'uncertainty' | 'classic' | string;
  reason: string;
  count: number;
  overlap: number;
}

/** What the uncertainty rule would send beside what the classic rule sent,
 * from the `oracle_shadow` events of the last `days` days. */
export interface OracleShadowTally {
  mode: string;
  days: number;
  recorded: number;
  would_escalate: number;
  classic: number;
  both: number;
  by_reason: OracleShadowReason[];
}

export function getOracleShadowTally(days = 7): Promise<OracleShadowTally> {
  return request<OracleShadowTally>(`/detection-tuning/oracle-shadow?days=${days}`);
}

/** One redacted span: the opaque label, the real value it replaced, and the
 * sanitizer category (IP, HOST, USER, EMAIL, MAC). Safe here because both
 * preview endpoints are admin-gated and already return the raw original. */
export interface RedactionReplacement {
  label: string;
  value: string;
  category: string;
}

export interface RedactionPreview {
  original: Record<string, unknown>;
  sanitized: Record<string, unknown>;
  summary: Record<string, number>;
  /** Pairs that actually occur in THIS preview — drives the pane highlights. */
  replacements: RedactionReplacement[];
  note: string;
}

/** Show exactly what the Oracle pre-egress sanitizer would send (before → after). */
export function getRedactionPreview(): Promise<RedactionPreview> {
  return request<RedactionPreview>('/oracle/redaction-preview');
}

/** Analyst-path redaction preview for one PAST investigation (E5.2). */
export interface AnalystRedactionPreview {
  /** Literal discriminator — pairs with the non-fatal 200 shapes below. */
  status: 'ok';
  investigation_id: string;
  /** Current analyst_cloud_redaction setting — when false the preview is a
   * simulation of what WOULD be redacted, and a real call today sends raw text. */
  redaction_enabled: boolean;
  fail_closed: boolean;
  /** The rebuilt round-1 analyst prompt, composed from the raw stored events. */
  original: string;
  /** The same prompt after the egress guard redacts it (CURRENT identifier config). */
  sanitized: string;
  summary: Record<string, number>;
  /** Pairs that actually occur in THIS preview — drives the pane highlights. */
  replacements: RedactionReplacement[];
  note: string;
}

/** The two non-fatal preview outcomes — HTTP 200 with a status-discriminated
 * body (NOT a 4xx, which would log a browser console error): the investigation
 * exists but its stored events can't honestly rebuild the analyst prompt. */
export interface AnalystRedactionPreviewUnavailable {
  status: 'events_missing' | 'context_unparseable';
  detail: string;
  missing?: string[];
}

/** Discriminated result: "run can't be previewed" is a first-class outcome the
 * panel renders as a friendly note, not an error state. */
export type AnalystRedactionPreviewResult =
  | { kind: 'ok'; preview: AnalystRedactionPreview }
  | { kind: 'events_missing' | 'context_unparseable'; detail: string };

/**
 * What the analyst model would have received for a past investigation —
 * original vs sanitized, rebuilt from its stored events. The endpoint always
 * answers 200 with a `status`-discriminated body (404 only for unknown ids).
 */
export async function getAnalystRedactionPreview(
  invId: string,
): Promise<AnalystRedactionPreviewResult> {
  const token = import.meta.env.VITE_API_TOKEN as string | undefined;
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await directFetch(`/analyst/redaction-preview/${encodeURIComponent(invId)}`, {
    headers,
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Preview failed: ${res.status} ${res.statusText}`);
  const body = (await res.json()) as AnalystRedactionPreview | AnalystRedactionPreviewUnavailable;
  if (body.status !== 'ok') return { kind: body.status, detail: body.detail };
  return { kind: 'ok', preview: body };
}

/** Mute a noisy rule (soft, reversible suppression — Security Onion is untouched). */
export function muteRule(rule_name: string, reason?: string): Promise<DetectionOverride> {
  return post<DetectionOverride>('/detection-tuning/override', {
    rule_name,
    action: 'mute',
    reason: reason ?? null,
  });
}

/** Un-mute a rule by deactivating its override. */
export function unmuteRule(id: number): Promise<{ removed: boolean }> {
  return post<{ removed: boolean }>(`/detection-tuning/override/${id}/remove`);
}

/** Clear the rule prior's suspension of a rule after an analyst looked. */
export function clearRulePrior(rule_name: string): Promise<{ rule_name: string; cleared: number }> {
  return post<{ rule_name: string; cleared: number }>('/detection-tuning/rule-prior/clear', {
    rule_name,
  });
}

// ── Operator runbooks (the agent's lookup_runbook tool searches these) ─────
export interface Runbook {
  id: number;
  title: string;
  content: string; // markdown / plain text
  tags: string[];
  linked_rules: string[]; // detection rule names / UUIDs this runbook applies to
  /** Unapproved machine-authored promotion draft — excluded from agent retrieval until approved. */
  draft: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
  /** Semantic-tier status — BOTH null when the RAG tier is off (rag_embed_model unset). */
  embedded: boolean | null; // a vector exists for this runbook
  stale: boolean | null; // the vector came from a different model than currently configured
}

/** Create/update payload — tags & linked_rules are plain string lists. */
export interface RunbookInput {
  title: string;
  content: string;
  tags: string[];
  linked_rules: string[];
}

/** All operator runbooks, most-recently-updated first. */
export function getRunbooks(): Promise<Runbook[]> {
  return request<Runbook[]>('/runbooks');
}

/** Author a new runbook. */
export function createRunbook(body: RunbookInput): Promise<Runbook> {
  return post<Runbook>('/runbooks', body);
}

/** Update a runbook (only the provided fields change). */
export function updateRunbook(id: number, body: Partial<RunbookInput>): Promise<Runbook> {
  return put<Runbook>(`/runbooks/${id}`, body);
}

/** Delete a runbook. */
export function deleteRunbook(id: number): Promise<{ deleted: boolean }> {
  return del<{ deleted: boolean }>(`/runbooks/${id}`);
}

/** Counts from installing the shipped starter pack (idempotent by title). */
export interface StarterPackResult {
  created: number; // runbooks added this call
  skipped: number; // pack titles already present
}

/** Load the shipped starter-pack runbooks (admin). Safe to re-run — skips
 * any pack runbook whose title already exists, so operator edits survive. */
export function installStarterPack(): Promise<StarterPackResult> {
  return post<StarterPackResult>('/runbooks/starter-pack');
}

// ── Runbook promotion — draft org-specific runbooks from investigation history ─
// The deployment already knows how each rule's alerts resolved here (verdicts,
// rationales, analyst chat). Promotion distills that into a DRAFT runbook the
// operator reviews in this page. Drafts are invisible to agent retrieval until
// approved — nothing auto-applies.

/** One rule with enough completed investigation history to distill. */
export interface PromotableRule {
  rule_name: string;
  investigations: number; // completed, verdict-bearing, non-fallback
  false_positive: number;
  true_positive: number;
  needs_more_info: number;
  dominant_verdict: string;
  last_activity: string; // ISO-8601 of the newest counted investigation
}

/** Rules promotable into a draft runbook (admin). Cheap local read. */
export function getPromotableRules(): Promise<PromotableRule[]> {
  return request<PromotableRule[]>('/runbooks/promotable');
}

/** Distill one rule's history into a DRAFT runbook (admin). SYNCHRONOUS —
 * one analyst-model call, typically seconds to ~a minute; show progress. */
export function promoteRunbook(rule_name: string): Promise<Runbook> {
  return post<Runbook>('/runbooks/promote', { rule_name });
}

/** Approve a draft (admin): makes it retrievable by the agent and embeds it
 * when the semantic tier is on. */
export function approveRunbook(id: number): Promise<Runbook> {
  return post<Runbook>(`/runbooks/${id}/approve`);
}

// ── Runbook retrieval (RAG) — the opt-in gateway semantic tier (E4.1) ──────
// Default retrieval is local FTS5 (always on, zero egress). When the operator
// configures rag_embed_model, runbook writes embed fail-soft — so vectors can be
// MISSING (gateway was down during a save) or STALE (the model id changed).
// The re-embed endpoint is the catch-up pass; it returns honest counts.

/** Counts from a re-embed pass. `ok` is true iff nothing failed. */
export interface RagReembedResult {
  ok: boolean;
  total: number; // runbooks in the store
  embedded: number; // vectors written this pass
  skipped: number; // already embedded by the current model
  failed: number; // gateway failures (vectors NOT written)
}

/** Embed every runbook whose vector is missing or stale (admin). 400s when
 * rag_embed_model is unset — the semantic tier is off. */
export function reembedRunbooks(): Promise<RagReembedResult> {
  return post<RagReembedResult>('/config/rag/reembed');
}

// ── Hunt templates (curated, telemetry-filtered hunt starters) ─────────────
// A HuntTemplate is a reusable hunt objective the operator picks to seed a new
// hunt — the evolution of the Hunt Console's static "canned pill" strings. The
// list is ANNOTATED with availability against the live grid inventory: a template
// needing telemetry the grid lacks renders FLAGGED (`available=false` +
// `missingDatasets`), never hidden — honesty over hiding.

/** A curated hunt template, annotated with grid availability. */
export interface HuntTemplate {
  id: number;
  name: string;
  objectiveTemplate: string;
  requiredDatasets: string[]; // one requirement per element; "a|b" means either plane satisfies it
  defaultWindowMinutes: number;
  builtin: boolean; // shipped (code-owned) vs operator-saved custom
  createdBy: string;
  createdAt: string;
  available: boolean; // false iff any requiredDataset is absent from the grid
  missingDatasets: string[]; // exactly which telemetry the grid lacks (for the flag)
  // Requirements met only by imported documents — present on the grid, and no
  // sensor here is producing them. The template is still available; the hunt
  // reads history. Optional: an older server does not send it.
  backfillOnlyDatasets?: string[];
  // Was `available` MEASURED? When the grid inventory could not be read the
  // server still reports available=true — fail-open, so an unreadable inventory
  // never hides or falsely flags a hunt — and this says so, because on the wire
  // a fail-open default and a measured yes are otherwise identical. The picker
  // renders a third, neutral state off it rather than the confident chip.
  // Optional so a payload from a server predating the flag reads as "known",
  // which is what it was.
  availabilityKnown?: boolean;
  // Environment fit — a SECOND, independent axis. `available` says the grid can
  // SEE the telemetry; `applicable` says the network HAS the machinery the hunt
  // targets (a Windows host, a domain), from the resolved dossiers. false → the
  // picker DEMOTES the chip into a collapsed cluster, never hides it, and it
  // stays fully runnable. Fail-open server-side: custom templates, profile
  // errors and a never-built dossier table all report true.
  applicable: boolean;
  missingEnvironment: string[]; // human phrases, e.g. "a domain-joined host"
  // The catalog analytics this starter runs BEFORE the investigation, in the
  // order it runs them. The server renders them into the objective. Optional:
  // a server predating the field does not send it.
  analytics?: string[];
}

/** Create payload for a custom template (always saved builtin=false). */
export interface HuntTemplateInput {
  name: string;
  objective_template: string;
  required_datasets: string[];
  analytics?: string[];
  default_window_minutes?: number;
}

/** All hunt templates, builtins first, annotated with grid availability. */
export function getHuntTemplates(): Promise<HuntTemplate[]> {
  return request<HuntTemplate[]>('/hunt-templates');
}

/** Save a custom hunt template (admin). */
export function createHuntTemplate(body: HuntTemplateInput): Promise<HuntTemplate> {
  return post<HuntTemplate>('/hunt-templates', body);
}

/** Delete a custom hunt template (admin; a builtin returns 409). */
export function deleteHuntTemplate(id: number): Promise<{ deleted: boolean }> {
  return del<{ deleted: boolean }>(`/hunt-templates/${id}`);
}

/** One declarative hunt-catalog spec joined to its sweep trail
 *  (GET /hunt-catalog, `HuntCatalogSpecOut`). The `last_*` stamps read the
 *  trail's whole retention and are null only when it has nothing — a
 *  never-swept spec has null timestamps, `blind: false` and zero counts, and
 *  `last_swept_at === null` is the one fact that says its eyesight is
 *  untested. `blind` is the NEWEST sweep's verdict: the precondition matched
 *  nothing, so the telemetry the spec reads is absent, not clean. The `*_24h`
 *  fields are a rate. Timestamps end in `Z`, not `+00:00`. */
export interface PriorCoverage {
  last_run_at: string | null;
  measured: number;
  learning: number;
  blind: number;
  not_applicable: number;
  fired: number;
  shadow: boolean;
  /** The newest baseline the sweep read, its verdict on that, and why a
   *  dimension could not be measured. Absent from an older backend. */
  profiles_built_at?: string | null;
  profiles_stale?: boolean;
  profiles_reason?: string | null;
  /** The recent read returns at most this many entities. `capped` is true
   *  when the run's evaluations reached it, so the totals are the cap and not
   *  the estate. Absent from an older backend. */
  recent_cap?: number;
  capped?: boolean;
  /** Why the blind entities are blind, when the sweep could name one reason
   *  for them. A live analytic that reads a baseline shape the store does not
   *  hold yet says so here. Absent from an older backend. */
  blind_reason?: string | null;
}

export interface HuntCatalogSpec {
  id: string;
  title: string;
  /** informational | low | medium | high | critical — kept as a string so a
   *  level a newer backend adds renders (as info) rather than throws. */
  level: string;
  scope_kind: string;
  attack: string[];
  /** Which loop runs this spec. `match` is swept by the catalog sweep and
   *  every `last_*`/`*_24h` field below describes that sweep. `profile` is
   *  answered from stored behavioural baselines by `soc-ai priors` and is NOT
   *  swept here, so those fields describe a loop that no longer runs it.
   *  `model` runs a tier 3 detector in the same profile sweep and reads the
   *  same trail. `lib/analyticRuns.ts` holds the set of the profile sweep. */
  evaluator: string;
  /** The prior sweep's newest verdict for a `profile` spec: (spec, entity)
   *  evaluations by coverage state. Null for a `match` spec, and for a profile
   *  spec that has never been run. `measured` is the only state a departure
   *  can be scored in -- a spec whose measured is 0 was not scored against a
   *  single entity, and that is not evidence of a clean network. */
  coverage: PriorCoverage | null;
  last_swept_at: string | null;
  last_fired_at: string | null;
  blind: boolean;
  last_error: string | null;
  sweeps_24h: number;
  fired_24h: number;
  fresh_24h: number;
  already_handled_24h: number;
  /** How many of the window's sweeps were `spec-sweep --shadow` runs. A
   *  shadow sweep counts what it would have surfaced toward `fresh_24h` and
   *  never toward `fired_24h`, so this is what lets a row explain "fresh 2,
   *  fired 0" as the shadow reporting rather than a spec withholding. */
  shadow_24h: number;
  /** Documents the NEWEST sweep could not decide, because an exclusion reads
   *  a field they do not carry: neither matched nor ruled out, so the run is
   *  not clean. The newest sweep's fact, not a 24h rate, so it clears when the
   *  condition does. Nothing else on the row can carry it — a run that
   *  discarded everything matched nothing and bucketed nothing, so every
   *  counter reads zero, exactly like a healthy quiet spec. */
  undecided_docs: number;
  /** Documents the NEWEST sweep matched and could not group into any scope
   *  bucket. They are inside the sweep's matched count and inside no
   *  candidate, and the gate then drops the candidates that did surface, so
   *  the row reads fired 0 · fresh 0 over documents the detection hit. */
  unattributed_docs: number;
  /** Documents in scopes the grid never returned to the NEWEST sweep, because
   *  its bucket ceiling was hit — read from the terms aggregation's own
   *  `sum_other_doc_count`, never inferred. The one counter here where the
   *  row is not zeros: `fired`/`fresh` are real numbers that are too small,
   *  and an under-report is indistinguishable from a full count. */
  truncated_docs: number;
  /** Which tier the analytic comes from: `shipped` is a file in the
   *  repository, `local` is a row. Optional so a response from an older
   *  backend still parses. */
  tier?: string;
  /** Whether the analytic runs, and how: candidate, shadow, live or retired.
   *  A retired analytic stays in the list with its ledger and its reason, so
   *  the row has to say that it no longer runs. */
  status?: string;
  /** The reason of a system demotion that holds the analytic in shadow now.
   *  Null for a shadow an analyst chose. Absent from an older backend. */
  held_by_system?: string | null;
  /** The newest failed run of this analytic as one console sentence. Null
   *  when the newest run did not fail. `last_error` keeps the raw text.
   *  Absent from an older backend. */
  last_error_text?: string | null;
  /** The failed runs of the last 24 h. The counters read zero over a failed
   *  run, so this is the number that says the day was not quiet. */
  failed_24h?: number;
  /** The first failed run of the current streak, or null when the newest run
   *  did not fail. */
  failing_since?: string | null;
}

/** What one sweep loop did on its recent runs. `skipped` is a due profile
 *  sweep that the loop did not run because the grid was down. The counts
 *  cover the time since `counted_since`, at most 24 h. The profile sweep
 *  keeps its record in memory, so a restart starts it again. */
export interface LoopHealth {
  last_run_at: string | null;
  last_outcome: string;
  last_error_text?: string | null;
  runs_24h: number;
  failed_24h: number;
  failing_since?: string | null;
  counted_since?: string | null;
}

/** GET /hunt-catalog — every spec in catalog order plus the sweep loop's
 *  live settings, which ride along because four rows of zeros mean one thing
 *  with the loop on and another with it off. `last_sweep_at` is the newest
 *  row across the whole trail, catalog membership aside. */
export interface HuntCatalog {
  specs: HuntCatalogSpec[];
  sweeps_enabled: boolean;
  /** The interval and window a sweep actually runs with, after the backend's
   *  floor (interval, 5m) and clamp (window widened past the interval), not
   *  the settings as typed. The trail rows record the clamped window, so
   *  "looks back 61m" here matches them when Config says 60. */
  sweep_interval_minutes: number;
  sweep_window_minutes: number;
  last_sweep_at: string | null;
  /** The profile sweep is a second loop with its own setting. It runs the
   *  `profile` analytics. Absent from an older backend. */
  prior_sweeps_enabled?: boolean;
  last_prior_run_at?: string | null;
  /** How often the profile sweep runs, after its floor. Absent from an older
   *  backend. */
  prior_sweep_interval_minutes?: number;
  /** The result of each loop. Null for a loop with no run on record. Absent
   *  from an older backend. */
  sweep_health?: LoopHealth | null;
  prior_sweep_health?: LoopHealth | null;
}

/** The hunt catalog with each spec's sweep status (analyst-readable). */
export function getHuntCatalog(): Promise<HuntCatalog> {
  return request<HuntCatalog>('/hunt-catalog');
}

// ── API keys (write-only enrichment provider secrets) ──────────────────────
export interface ApiKeyField {
  key: string;
  label: string;
  help: string;
  isSet: boolean;
  source: string; // "db" | "env" | "unset"
  /** False when the server holds no CONFIG_SECRET_KEY: a save cannot store a
   *  key. Absent on an older server. */
  can_store?: boolean;
  /** Why a save cannot store a key, in one or two sentences. */
  store_hint?: string | null;
}

export function getApiKeys(): Promise<ApiKeyField[]> {
  return request<ApiKeyField[]>('/config/api-keys');
}

export function saveApiKey(key: string, value: string): Promise<{ ok: boolean; isSet: boolean }> {
  return post<{ ok: boolean; isSet: boolean }>('/config/api-keys', { key, value });
}

export function clearApiKey(key: string): Promise<{ ok: boolean; isSet: boolean }> {
  return del<{ ok: boolean; isSet: boolean }>(`/config/api-keys/${encodeURIComponent(key)}`);
}

// ── Notifications (E2.4): the webhook secret + a "Send test" validation ─────
// The master toggle / per-trigger toggles / format / threshold are ordinary
// settings in the "Notifications" config group. The webhook URL is a secret
// (write-only, Fernet-encrypted) on its own endpoints so it renders in the
// Notifications section, not the shared API-keys panel.
export interface NotifyWebhookStatus {
  isSet: boolean;
  source: string; // "db" | "env" | "unset"
}

export function getNotifyWebhook(): Promise<NotifyWebhookStatus> {
  return request<NotifyWebhookStatus>('/config/notify/webhook');
}

export function saveNotifyWebhook(value: string): Promise<{ ok: boolean; isSet: boolean }> {
  return post<{ ok: boolean; isSet: boolean }>('/config/notify/webhook', { value });
}

export function clearNotifyWebhook(): Promise<{ ok: boolean; isSet: boolean }> {
  return del<{ ok: boolean; isSet: boolean }>('/config/notify/webhook');
}

/** Send a canned, synthetic test notification. Requires a configured webhook URL
 * but NOT the master toggle, so the operator can validate the destination before
 * enabling routing. Returns {ok, detail} — detail is scrubbed (never the URL). */
export function testNotifyWebhook(): Promise<ConnTestResult> {
  return post<ConnTestResult>('/config/notify/test');
}

// ── Agent tools (capabilities + dependency availability) ───────────────────
export interface AgentTool {
  name: string;
  category: string;
  read_only: boolean;
  description: string;
  requires: string[];
  missing: string[];
  available: boolean;
}

export function getAgentTools(): Promise<{ tools: AgentTool[] }> {
  return request<{ tools: AgentTool[] }>('/config/agent-tools');
}

export function getWorkspaces(): Promise<Workspace[]> {
  return request<Workspace[]>('/workspaces');
}

/** What to ask GET /notifications for. Every field is optional, and the API
 *  default is 12 rows of every type. */
export interface NotificationQuery {
  /** The most rows to return, 1 to 200. */
  limit?: number;
  /** Leave out the shadow-hit and lead rows. The Needs-you block counts them. */
  eventsOnly?: boolean;
  /** The moment of the last Dismiss all. The API leaves out every dismissible
   *  row at or before it, so hidden rows take no place in the limit. */
  after?: string | null;
}

/** The rows of GET /notifications. `more` is true when the server states
 *  that a cap of one source or the limit cut a row (`X-Notifications-More`).
 *  An older server sends no header. `faults` counts the fault rows of the
 *  window, also the ones that the limit cut (`X-Notifications-Faults`), and
 *  `faultsFloor` marks it as a minimum. An older server sends neither. */
export type NotificationList = Notification[] & { more?: boolean; faults?: number; faultsFloor?: boolean };

export async function getNotifications(
  query: NotificationQuery = {},
  opts?: ListWindowOpts,
): Promise<NotificationList> {
  const params = new URLSearchParams();
  if (query.limit !== undefined) params.set('limit', String(query.limit));
  if (query.eventsOnly) params.set('events_only', 'true');
  if (query.after) params.set('after', query.after);
  const qs = params.toString();
  let more = false;
  let faults: RegExpMatchArray | null | undefined;
  const rows = await request<Notification[]>(withListWindow(qs ? `/notifications?${qs}` : '/notifications', opts), {
    onHeaders: (headers) => {
      // A stand-in answer of a test can carry no headers.
      more = headers?.get('X-Notifications-More') === '1';
      faults = headers?.get('X-Notifications-Faults')?.match(/^(\d+)(\+?)$/);
    },
  });
  return Object.assign(rows, { more }, faults ? { faults: Number(faults[1]), faultsFloor: faults[2] === '+' } : {});
}

export interface HealthComponent {
  ok: boolean;
  detail: string;
  /** Which failure, when `ok` is false: 'partial' | 'overloaded' | 'timeout' |
   *  'refused'. Absent means the probe did not classify it. */
  kind?: string;
  /** The audit leg only: the value of audit_fail_closed. Absent on an older
   *  server and on the other legs. */
  fail_closed?: boolean;
}
export interface Health {
  es: HealthComponent;
  llm: HealthComponent;
  /** The Security Onion web API: the path every acknowledge, escalate and case
   *  write travels. Optional in the TYPE only, so a page served by an older
   *  build degrades to "not reported" instead of throwing on `.ok`. */
  so?: HealthComponent | null;
  pcap?: HealthComponent | null;
  /** The audit writes of the server, from its own record. `kind` is
   *  'failing' when the latest write failed, 'fallback' while the records go
   *  to an older index, 'recovered' after a recent failure, and 'unknown'
   *  before the first write when soc-ai cannot read the facts of the grid.
   *  Under
   *  fail-closed a failing leg stops each acknowledge, escalation and
   *  comment. Absent on an older build. */
  audit?: HealthComponent | null;
}

/** Live upstream status (ES / model gateway / Security Onion API / PCAP) and
 *  the audit writes, for the header indicator. */
export function getHealth(): Promise<Health> {
  return request<Health>('/health');
}

/** Closed setup-health projection (any authenticated caller) — Wave 1's
 *  doctor checks minus the fitness probe, server-cached at a 600s TTL. Feeds
 *  the Dashboard's persistent setup-health card. */
export function getPreflight(): Promise<PreflightSummary> {
  return request<PreflightSummary>('/health/preflight');
}

/** Per-check rows + hints behind the summary above — admin-only
 *  (require_admin_api). Read from cache; use `refreshPreflight` to force a
 *  fresh run. */
export function getPreflightDetail(): Promise<PreflightDetail> {
  return request<PreflightDetail>('/health/preflight/detail');
}

/** Force a fresh doctor run past the server cache and re-cache the result
 *  server-side, so the very next `getPreflight` poll reads correctly.
 *  Admin-only. Returns the same shape as `getPreflightDetail` (the refreshed
 *  detail) — but its only caller (the Dashboard's Re-check) doesn't rely on
 *  that return value; it always refetches both `getPreflight` and
 *  `getPreflightDetail` afterward regardless, since a partial fix can leave
 *  the summary's `degraded` boolean unchanged while the failing check itself
 *  changes, and only an explicit refetch moves the detail rows off a
 *  now-stale one. */
export function refreshPreflight(): Promise<PreflightDetail> {
  return request<PreflightDetail>('/health/preflight/detail?refresh=true');
}

// Resolve-once caches for the two per-mount probes (F19, dogfood 1.3). Every
// detail screen re-fetched /about on mount just to gate a default-off flag,
// and most re-fetched /me for a username — both answers are stable for a whole
// session. Cache the PROMISE (so concurrent mounts share one in-flight fetch),
// and invalidate on the events that can actually change the answer: a config
// apply for /about (its feature flags are hot-appliable), a session or status
// change for /me. A REJECTED probe is never cached — fail-closed callers hide
// the feature for that mount, and the next mount deserves a fresh attempt
// rather than a remembered failure.
let aboutPromise: Promise<AboutInfo> | null = null;
let mePromise: Promise<Me> | null = null;

/** Drop the cached `/about` + `/me` answers so the next call re-fetches.
 *  Called after a config apply (a hot flag flip must be honored) and on
 *  session changes (login/logout/status). Exported for tests. */
export function invalidateSessionProbes(): void {
  aboutPromise = null;
  mePromise = null;
}

/** Build metadata (version, repo, license) plus the feature flags a screen needs
 *  before it renders — see `AboutInfo`, which is the whole contract. Cached for
 *  the session; a config apply invalidates it (see `invalidateSessionProbes`). */
export function getAbout(opts?: Pick<RequestOpts, 'noteFailure'>): Promise<AboutInfo> {
  if (aboutPromise === null) {
    const p: Promise<AboutInfo> = request<AboutInfo>('/about', opts).catch((e: unknown) => {
      // Clear only our own entry — an invalidation while this was in flight
      // may already have installed a fresh probe we must not discard.
      if (aboutPromise === p) aboutPromise = null;
      throw e;
    });
    aboutPromise = p;
  }
  return aboutPromise;
}

/** Manually compare the running version to the latest GitHub release (admin,
 * opt-in). Never rejects on an unreachable GitHub — the result carries the
 * failure in `ok`/`detail`. */
export function checkForUpdates(): Promise<UpdateCheckResult> {
  return post<UpdateCheckResult>('/updates/check');
}

// ---- mutations ------------------------------------------------------------

/** Start a background investigation for an alert; resolves to the new INV id.
 * `deep` forces the full tool-driven loop for this run — the "deep re-run"
 * of a heuristic (zero-tool) verdict. */
export function startHunt(alertId: string, opts?: { deep?: boolean }): Promise<string> {
  return post<{ investigation_id: string }>(
    '/hunt',
    {
      alert_id: alertId,
      ...(opts?.deep ? { deep: true } : {}),
    },
    { timeoutMs: RUN_START_TIMEOUT_MS, timeoutNote: INVESTIGATION_START_NOTE },
  ).then((r) => r.investigation_id);
}

/** Cancel an in-flight hunt (lands the run as `cancelled`). 404 if not running. */
export function cancelHunt(invId: string): Promise<{ cancelled: boolean }> {
  return post<{ cancelled: boolean }>(`/investigations/${invId}/cancel`);
}

/**
 * Launch a FOCUSED re-investigation to close a `needs_more_info` verdict.
 *
 * Re-runs the investigation on the same alert but seeds the fresh run with the
 * prior open questions, so it targets those gaps. Resolves to the new INV id
 * (navigate + poll it like a re-hunt). 409 if the source verdict isn't
 * `needs_more_info`.
 */
export function requestMoreInfo(invId: string): Promise<string> {
  return post<{ investigation_id: string }>(
    `/investigations/${encodeURIComponent(invId)}/request-more-info`,
  ).then((r) => r.investigation_id);
}

/**
 * Acknowledge a pipeline-error run so the Dashboard KPI stops counting it.
 * The run stays a fallback historically (Pipeline-error filter still shows it);
 * only the dashboard nag is silenced. Idempotent; 409 if the run isn't a
 * pipeline fallback. The bell drops the failed row, so the press announces the
 * change and the bell reads again at once.
 */
/** The answer of a Dismiss and of its Undo: the state after the press, with
 *  the time (ISO, UTC) and the actor of the dismissal that stands. A repeat
 *  Dismiss answers the first time and the first actor. An Undo answers
 *  `errorDismissed: false` and two nulls. An older server answers `ok` only. */
export interface ErrorDismissalResult {
  ok: boolean;
  errorDismissed?: boolean;
  errorDismissedAt?: string | null;
  errorDismissedBy?: string | null;
}

export function dismissInvestigationError(invId: string): Promise<ErrorDismissalResult> {
  return post<ErrorDismissalResult>(`/investigations/${encodeURIComponent(invId)}/dismiss-error`, {}).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Take back the Dismiss of a failed investigation. Status, the bell and the
 *  Needs retry view count it again. Idempotent; 409 if the investigation
 *  reached a verdict. A refused request announces nothing. */
export function undoInvestigationErrorDismissal(invId: string): Promise<ErrorDismissalResult> {
  return post<ErrorDismissalResult>(`/investigations/${encodeURIComponent(invId)}/dismiss-error/undo`, {}).then(
    (answer) => {
      emitNeedsYouChanged();
      return answer;
    },
  );
}

/** The answer of a close with no verdict and of a put back (lab round,
 *  EX4): the line of the investigation page, null after a put back. */
export interface CloseNoVerdictResult {
  needsYouCleared: string | null;
}

/** Close one investigation with no settled verdict, with a reason. It
 *  leaves Needs you. soc-ai writes nothing to Security Onion and changes no
 *  verdict. An investigation that does not wait in Needs you by its verdict
 *  answers 409. */
export function closeWithNoVerdict(invId: string, reason: string): Promise<CloseNoVerdictResult> {
  return post<CloseNoVerdictResult>(`/investigations/${encodeURIComponent(invId)}/close-no-verdict`, {
    reason,
  }).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Remove the mark of a close with no verdict: the investigation waits again. */
export function putBackInNeedsYou(invId: string): Promise<CloseNoVerdictResult> {
  return post<CloseNoVerdictResult>(`/investigations/${encodeURIComponent(invId)}/close-no-verdict/undo`, {}).then(
    (answer) => {
      emitNeedsYouChanged();
      return answer;
    },
  );
}

/** The answer of "Mark as handled" and of its put back (owner decision
 *  2026-11-23): the line of the investigation page, null after a put back,
 *  and whether the page then offers "Put back in Needs you". */
export interface HandledResult {
  needsYouHandled: string | null;
  canUndoHandled: boolean;
}

/** Mark one true positive with no action that soc-ai can execute as handled.
 *  It leaves Needs you. soc-ai stores the name and the time, writes nothing
 *  to Security Onion and changes no verdict. Any other investigation answers
 *  409. */
export function markHandled(invId: string): Promise<HandledResult> {
  return post<HandledResult>(`/investigations/${encodeURIComponent(invId)}/handled`, {}).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** End the mark of "Mark as handled": the investigation waits again. */
export function undoHandled(invId: string): Promise<HandledResult> {
  return post<HandledResult>(`/investigations/${encodeURIComponent(invId)}/handled/undo`, {}).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Delete an investigation and its events + chat (admin only). */
export function deleteInvestigation(invId: string): Promise<{ deleted: boolean }> {
  return del<{ deleted: boolean }>(`/investigations/${invId}`);
}

/** Re-launch fresh investigations for a set of existing investigation ids. */
export function rehuntInvestigations(invIds: string[]): Promise<RehuntResult> {
  return post<RehuntResult>('/investigations/rehunt', { inv_ids: invIds });
}

export interface ChatThread {
  messages: ChatMessage[];
  pending: boolean;
  /** Tools the in-flight turn has called so far, oldest first (empty when idle). */
  progress_tools?: string[];
}

export function getChatThread(invId: string): Promise<ChatThread> {
  return request<ChatThread>(`/investigations/${encodeURIComponent(invId)}/chat`);
}

export function postChat(invId: string, message: string): Promise<ChatThread> {
  return post<ChatThread>(`/investigations/${encodeURIComponent(invId)}/chat`, { message });
}

// ── The Dashboard's general chat ────────────────────────────────────────────
// One rolling thread per analyst, keyed server-side on the caller's identity —
// which is why these three take no id. They return the SAME `ChatThread` shape
// as the investigation chat (the backend serializes every chat surface through
// one serializer), so `useChatThread` drives this surface unchanged.

/** This analyst's dashboard thread; also the poll target while a turn runs. */
export function getGeneralChat(): Promise<ChatThread> {
  return request<ChatThread>('/chat');
}

/** Ask the dashboard assistant. 409 while a turn is already in flight. */
export function postGeneralChat(message: string): Promise<ChatThread> {
  return post<ChatThread>('/chat', { message });
}

/** Discard this analyst's thread. Resolves with it empty, so the caller can
 *  reuse the same response handler it uses for a GET. */
export function clearGeneralChat(): Promise<ChatThread> {
  return del<ChatThread>('/chat');
}

// ── The host page chat ──────────────────────────────────────────────────────
// One SHARED thread per host, keyed server-side on the address ("host:<ip>") —
// the investigation-chat precedent for object-scoped chats, so every analyst on
// this host's page reads the same conversation. Same `ChatThread` wire shape as
// every other chat surface (one backend serializer), so `useChatThread` drives
// it unchanged.

/** This host's shared thread; also the poll target while a turn runs. */
export function getHostChat(ip: string): Promise<ChatThread> {
  return request<ChatThread>(`/dossiers/${encodeURIComponent(ip)}/chat`);
}

/** Ask about this host. 409 while a turn is already in flight on its thread. */
export function postHostChat(ip: string, message: string): Promise<ChatThread> {
  return post<ChatThread>(`/dossiers/${encodeURIComponent(ip)}/chat`, { message });
}

/** Discard this host's thread (this host's only). Resolves with it empty. */
export function clearHostChat(ip: string): Promise<ChatThread> {
  return del<ChatThread>(`/dossiers/${encodeURIComponent(ip)}/chat`);
}

// ── The lead page chat ──────────────────────────────────────────────────────
// One SHARED thread per lead ("lead:<id>" server-side), the host chat's shape.

/** This lead's shared thread; also the poll target while a turn runs. */
export function getLeadChat(id: string | number): Promise<ChatThread> {
  return request<ChatThread>(`/hunts/leads/${encodeURIComponent(String(id))}/chat`);
}

/** Ask about this lead. 409 while a turn is already in flight on its thread. */
export function postLeadChat(id: string | number, message: string): Promise<ChatThread> {
  return post<ChatThread>(`/hunts/leads/${encodeURIComponent(String(id))}/chat`, { message });
}

/** Discard this lead's thread (this lead's only). Resolves with it empty. */
export function clearLeadChat(id: string | number): Promise<ChatThread> {
  return del<ChatThread>(`/hunts/leads/${encodeURIComponent(String(id))}/chat`);
}

/** Apply a validated chat verdict proposal. `seen` is the `verdictState` of
 *  the card that the operator read: the server refuses the press with 409
 *  `card_changed` when the investigation changed after that read. */
export function resolveInvestigation(
  invId: string,
  messageId: number,
  token: string,
  seen?: string,
): Promise<unknown> {
  const body = seen ? { message_id: messageId, token, seen } : { message_id: messageId, token };
  return post(`/investigations/${encodeURIComponent(invId)}/resolve`, body).then((answer) => {
    // A new verdict moves the needs-you count.
    emitNeedsYouChanged();
    return answer;
  });
}

/** Undo the apply of a chat verdict card: the earlier verdict comes back.
 *  `token` is the `undoToken` of the card. Only the operator who pressed Apply
 *  and an admin get it. */
export function undoResolveInvestigation(
  invId: string,
  messageId: number,
  token: string,
): Promise<{ ok: boolean; verdict: string | null; undoneBy: string; undoneAt: string }> {
  return post<{ ok: boolean; verdict: string | null; undoneBy: string; undoneAt: string }>(
    `/investigations/${encodeURIComponent(invId)}/resolve/undo`,
    { message_id: messageId, token },
  ).then((answer) => {
    // The earlier verdict moves the needs-you count back.
    emitNeedsYouChanged();
    return answer;
  });
}

// ---------------------------------------------------------------------------
// Authorized activity: the analyst records that some activity is authorized.
// A run inside the scope keeps its verdict and requests no case.
// ---------------------------------------------------------------------------

/** One address of a scope, with the machine that held it at the decision.
 *  `identity` is `agent` when the agent of the machine reports the address,
 *  and `address` for a target that no agent reports. */
export interface AuthorizedMachine {
  address: string;
  name: string | null;
  machine_key: string | null;
  identity: 'agent' | 'address' | string;
}

/** One source address the dialog may offer. `runs` counts its true positive
 *  runs on the target in the last 30 days. */
export interface AuthorizedDraftSource extends AuthorizedMachine {
  runs: number;
  of_this_run: boolean;
}

/** One rule name the dialog may offer, with its run count on the pair. */
export interface AuthorizedDraftRule {
  name: string;
  runs: number;
  of_this_run: boolean;
}

/** What one true positive run allows as authorized activity. `allowed` false
 *  carries the reason, and every other field is then empty. */
export interface AuthorizedDraft {
  investigation_id: string;
  allowed: boolean;
  reason: string | null;
  hint: string | null;
  rule_class: string | null;
  target: AuthorizedMachine | null;
  /** False when no agent reports the target address. The record then
   *  follows the address. */
  target_has_agent: boolean;
  sources: AuthorizedDraftSource[];
  /** The source addresses the draft left out, each with the reason. */
  excluded_sources: { address: string; reason: string; hint: string }[];
  /** The rule names a scope may list. A match needs the exact name. */
  rules: AuthorizedDraftRule[];
  /** The earlier runs the scope matches. The run of the dialog is not counted. */
  earlier_runs: number;
  /** Why the run of the dialog stays outside the chosen scope, or null. */
  this_run_outside: string | null;
  earlier_days_max: number;
  default_days: number;
  max_days: number;
  expiry_choices: number[];
  max_sources: number;
  max_rules: number;
}

/** One listed machine of a campaign record. `role` is `actor` or `target`. */
export interface AuthorizedParty {
  machine_key: string;
  role: 'actor' | 'target' | string;
  name: string | null;
  addresses: string[];
}

/** One authorized activity record, as its card shows it. Times are ISO UTC. */
export interface AuthorizedActivity {
  id: number;
  label: string;
  note: string | null;
  state: 'active' | 'expired' | 'revoked';
  sources: AuthorizedMachine[];
  target: AuthorizedMachine;
  /** The exact rule names of the scope. No other rule matches. */
  rule_names: string[];
  rule_class: string;
  starts_at: string;
  expires_at: string;
  created_at: string;
  created_by: string;
  revoked_at: string | null;
  revoked_by: string | null;
  revoke_reason: string | null;
  source_investigation_id: string | null;
  runs_since_decision: number;
  earlier_runs: number;
  runs_total: number;
  last_match_at: string | null;
  runs_href: string;
  /** Set on the answer of a revoke: the runs that went back to normal handling. */
  runs_returned?: number | null;
  /** A campaign record: the campaign and its listed machines. Its `sources`
   *  and `rule_names` are empty. A record with a rule list has a null
   *  campaign and no party. An earlier server sends neither field. */
  campaign_id?: number | null;
  parties?: AuthorizedParty[];
}

export interface AuthorizedActivityList {
  rows: AuthorizedActivity[];
  active: number;
}

/** The authorized activity records: the active ones, then the ones that ended
 *  in the last 7 days. */
export function getAuthorizedActivity(
  ended = true,
  opts?: ListWindowOpts,
): Promise<AuthorizedActivityList> {
  return request<AuthorizedActivityList>(
    withListWindow(`/authorized-activity${ended ? '' : '?ended=false'}`, opts),
  );
}

/** What the run allows, and the count of earlier runs for a choice of rules
 *  and sources. */
export function getAuthorizedDraft(
  invId: string,
  q: { rules?: string[]; sources?: string[] } = {},
): Promise<AuthorizedDraft> {
  const p = new URLSearchParams();
  for (const rule of q.rules ?? []) p.append('rule', rule);
  for (const source of q.sources ?? []) p.append('source', source);
  const qs = p.toString();
  return request<AuthorizedDraft>(
    `/investigations/${encodeURIComponent(invId)}/authorized-activity/draft${qs ? `?${qs}` : ''}`,
  );
}

export interface AuthorizedActivityInput {
  investigation_id: string;
  label: string;
  note?: string | null;
  sources: string[];
  rule_names: string[];
  expires_in_days: number;
  apply_to_earlier: boolean;
}

/** Record the activity of one true positive run as authorized. Admin only. */
export function createAuthorizedActivity(body: AuthorizedActivityInput): Promise<AuthorizedActivity> {
  return post<AuthorizedActivity>('/authorized-activity', body).then((answer) => {
    // The run of the record requests no case now, so the count moves.
    emitNeedsYouChanged();
    return answer;
  });
}

/** Revoke one record. Its runs get normal handling again. */
export function revokeAuthorizedActivity(id: number, reason: string): Promise<AuthorizedActivity> {
  return post<AuthorizedActivity>(`/authorized-activity/${id}/revoke`, { reason }).then(
    (answer) => {
      emitNeedsYouChanged();
      return answer;
    },
  );
}

/** Manually override a completed investigation's verdict. */
export function overrideVerdict(
  invId: string,
  verdict: string,
  rationale?: string,
  confidence?: number,
): Promise<{ ok: boolean; verdict: string; confidence: number; resolvedBy?: string }> {
  return post<{ ok: boolean; verdict: string; confidence: number; resolvedBy?: string }>(
    `/investigations/${encodeURIComponent(invId)}/override`,
    {
      verdict,
      rationale: rationale ?? null,
      confidence: confidence ?? null,
    },
  ).then((answer) => {
    // A new verdict moves the needs-you count.
    emitNeedsYouChanged();
    return answer;
  });
}

/** End the private copy of this visitor of the demo. */
export const resetDemoCopy = (): Promise<unknown> => post('/demo/reset');

export interface ExecuteActionResult {
  status: 'executed' | 'error';
  title: string;
  detail: string;
  error: string | null;
  /** How many alerts the write reached, when it wrote to alerts. */
  count?: number | null;
  /** What an executed ack covered: 'group' for the alerts of the rule,
   *  'alert' for the one alert. A press of the group scope can fall back to
   *  the one alert. Null for every other result. */
  covered?: 'group' | 'alert' | null;
  /** The cause of the failed writes of a group ack: `audit` or `grid`. Null
   *  for every other result. An older server sends none. */
  failed_cause?: WriteCause | null;
  /** True when the write that stopped a group ack got no answer. An older
   *  server sends none. */
  failed_no_answer?: boolean;
  /** The count of the failed writes of a group ack. A failure of one alert
   *  names no shared cause, so this count is the fact of a failed write. 0
   *  for every other result. An older server sends none. */
  failed?: number;
  /** The cause on the error of one write that each next write meets too:
   *  `audit` or `grid`. Null else. An older server sends none. */
  write_cause?: WriteCause | null;
  /** True when the action was executed before this press, so the press wrote
   *  nothing. An older server sends none. */
  repeated?: boolean;
}

/** Execute one advisory (report-recommended) write action against Security Onion.
 *  `scope: 'alert'` is "Acknowledge this alert only". Only an ack reads it.
 *  A Security Onion write, so it waits SO_WRITE_TIMEOUT_MS like the group
 *  writes. The 20 s read budget called a slow write failed (R2-D14).
 *  SO_WRITE_OPTS is declared further down; the call reads it at run time. */
export function executeAction(
  invId: string,
  index: number,
  scope?: 'group' | 'alert',
  /** "Try again" on the case of a finding whose earlier press has no result. */
  retry = false,
  /** A comment only: the case that the card named. The server binds the case
   *  from its own records, and refuses a press when the two differ. */
  caseId?: string | null,
  /** A group ack only: the count of alerts that the rule button stated. The
   *  server writes nothing when its plan holds another count, and answers
   *  409 `ack_count_changed` (review of the bar 2026-12-19, finding 3). */
  expected?: number | null,
  /** An escalate only: the confirm stated the other alerts of the rule on the
   *  same machines (`ActionScope.pairAlerts`), and this is that count. The press
   *  attaches them too. With another count it writes the one alert and says so. */
  pairAlerts?: number | null,
): Promise<ExecuteActionResult> {
  const counted = expected != null;
  return post<ExecuteActionResult>(
    `/investigations/${encodeURIComponent(invId)}/actions/${index}/execute`,
    scope || retry || caseId || counted || pairAlerts
      ? {
          ...(scope ? { scope } : {}),
          ...(retry ? { retry: true } : {}),
          ...(caseId ? { caseId } : {}),
          ...(counted ? { expected } : {}),
          ...(pairAlerts ? { pairAlerts } : {}),
        }
      : undefined,
    SO_WRITE_OPTS,
  ).then((answer) => {
    // An executed action leaves the pending-action part of the needs-you count.
    // A failed write changed nothing, and an announce opened the bar "Next
    // that waits on you" over the error of the card (review 2026-12-12,
    // round 3, states C and G).
    if (answer.status === 'executed') emitNeedsYouChanged();
    return answer;
  });
}

/** What one recommended action will write, stated before the analyst confirms. */
export interface ActionScope {
  tool: string;
  /** 'group' for a rule-wide ack, 'alert' for this alert, 'finding' for the
   *  case of a promoted finding, 'case' for a comment. For 'finding', `count`
   *  is the alerts the case attaches and `held` is the cited alerts it skips.
   *  For 'group', `count` and `hosts` are null when the grid did not answer. */
  scope: 'group' | 'alert' | 'finding' | 'case';
  count: number | null;
  hosts: number | null;
  held: number;
  rangeLabel: string;
  sentence: string;
  /** An escalate only: the cases the alert is already on. The press then
   *  opens no second case. Absent from an older server. */
  cases?: CaseLink[];
  /** False when the grid did not confirm the case list. */
  casesComplete?: boolean;
  /** An escalate of an alert on no case: the cases of other alerts with the
   *  same rule and machines. Absent from an older server. */
  pairCases?: CaseLink[];
  /** An escalate that opens a case: the other open alerts of the rule on the
   *  same machines. A press with this count puts them on the case too. Absent
   *  from an older server. */
  pairAlerts?: number;
  /** An escalate that opens a case: what is known of an earlier escalate on the
   *  same machines with no confirmed case. Absent from an older server. */
  pairNote?: string | null;
  /** The case of a finding only: an earlier press recorded no result, and a
   *  press opens no case. The card offers "Try again" behind a confirm that
   *  reads `retrySentence`. */
  retry?: boolean;
  retrySentence?: string | null;
  /** A comment only: the text that the press writes to the case. Absent from
   *  an older server. */
  commentText?: string | null;
  /** An ack only: the grid no longer holds the alert. The card offers no
   *  write, and the server refuses a press with no write. An older server
   *  sends none. */
  alertGone?: boolean;
  /** The bar "No automatic action" only: the alerts that Security Onion holds
   *  acknowledged or on a case. */
  already?: number;
  /** The bar "No automatic action" only: an earlier press recorded a decision
   *  on the investigation. */
  recorded?: boolean;
  /** The bar "No automatic action" only: a part of the grid did not answer the
   *  read, so the count can be too low. An older server sends none. */
  read_incomplete?: boolean;
}

export function getActionScope(invId: string, index: number): Promise<ActionScope> {
  return request<ActionScope>(
    `/investigations/${encodeURIComponent(invId)}/actions/${index}/scope`,
  );
}

export interface ActionDismissal {
  dismissed: boolean;
  by: string;
  at: string;
}

/** Dismiss one recommendation. The server stores the actor and the time. A
 *  dismissed action leaves the pending-action part of the needs-you count. */
export function dismissAction(invId: string, index: number): Promise<ActionDismissal> {
  return post<ActionDismissal>(
    `/investigations/${encodeURIComponent(invId)}/actions/${index}/dismiss`,
  ).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Undo a dismissal. The action is pending again, and the count says so. */
export function restoreAction(invId: string, index: number): Promise<ActionDismissal> {
  return post<ActionDismissal>(
    `/investigations/${encodeURIComponent(invId)}/actions/${index}/restore`,
  ).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** One recommended action: the investigation and the position in its report. */
export interface DismissTarget {
  id: string;
  index: number;
}

/** `GET /needs-you/dismiss-scope`: what one Dismiss press does to Needs you
 *  (lab round 2026-11-22, EX3a). `leaves` holds the ids of the investigations
 *  that the press takes out of Needs you. */
export interface DismissScope {
  leaves: string[];
}

/** The most actions that one request of the Dismiss scope names. */
export const DISMISS_SCOPE_MAX = 100;

/** What a Dismiss of `actions` does to Needs you. A dry read of the server:
 *  it writes nothing. The confirm of a Dismiss reads it when it opens, so the
 *  answer is the answer at the press. A long selection goes in more than one
 *  request. The actions of one investigation stay in one request, because
 *  the server decides on all of them together. */
export async function getDismissScope(actions: readonly DismissTarget[]): Promise<DismissScope> {
  const byRun = new Map<string, DismissTarget[]>();
  for (const a of actions) byRun.set(a.id, [...(byRun.get(a.id) ?? []), a]);
  const parts: DismissTarget[][] = [];
  let part: DismissTarget[] = [];
  for (const group of byRun.values()) {
    if (part.length > 0 && part.length + group.length > DISMISS_SCOPE_MAX) {
      parts.push(part);
      part = [];
    }
    part = [...part, ...group];
  }
  if (part.length > 0) parts.push(part);
  const leaves: string[] = [];
  for (const one of parts) {
    const query = one.map((a) => `action=${encodeURIComponent(`${a.id}:${a.index}`)}`).join('&');
    const answer = await request<DismissScope>(`/needs-you/dismiss-scope?${query}`);
    leaves.push(...answer.leaves);
  }
  return { leaves };
}

export function setSetting(
  key: string,
  value: string,
): Promise<{ ok: boolean; restart_required: boolean }> {
  return post<{ ok: boolean; restart_required: boolean }>('/config/setting', { key, value }).then(
    (r) => {
      // A config apply can flip the feature flags the cached /about carries
      // (hot-apply), so the cache must not outlive it.
      invalidateSessionProbes();
      return r;
    },
  );
}

/** Return one setting to its .env value or its code default ("Use the
 *  default"). `restart_required` is true when the running value waits for a
 *  restart. */
export function clearSetting(
  key: string,
): Promise<{ ok: boolean; restart_required: boolean; removed: boolean }> {
  return del<{ ok: boolean; restart_required: boolean; removed: boolean }>(
    `/config/setting/${encodeURIComponent(key)}`,
  ).then((r) => {
    invalidateSessionProbes(); // same config-apply rule as setSetting
    return r;
  });
}

/** Mint an API token — the raw value is returned once. */
export function mintToken(name = 'console'): Promise<string> {
  return post<{ token: string }>('/config/tokens', { name }).then((r) => r.token);
}

export function revokeToken(id: number): Promise<unknown> {
  return post(`/config/tokens/${id}/revoke`);
}

export function listUsers(): Promise<{ users: AdminUser[] }> {
  return request<{ users: AdminUser[] }>('/config/users');
}

export function createUser(username: string, password: string, role: string): Promise<{ ok: boolean }> {
  return post<{ ok: boolean }>('/config/users', { username, password, role });
}

export function toggleUserDisabled(id: number): Promise<{ ok: boolean; disabled: boolean }> {
  return post<{ ok: boolean; disabled: boolean }>(`/config/users/${id}/toggle-disabled`);
}

export function resetUserPassword(id: number): Promise<{ ok: boolean; password: string }> {
  return post<{ ok: boolean; password: string }>(`/config/users/${id}/reset-password`);
}

export function setUserRole(id: number, role: string): Promise<{ ok: boolean }> {
  return post<{ ok: boolean }>(`/config/users/${id}/set-role`, { role }).then((r) => {
    invalidateSessionProbes(); // an admin editing their OWN row changes /me
    return r;
  });
}

/** The names of the settings that differ from their default. Names only: the
 *  answer has no value. Read fresh each time, because a setting can change. Only
 *  the test report reads it, so its failure is no error of the page. */
export function getChangedSettings(): Promise<string[]> {
  return request<{ names: string[] }>('/about/changed-settings', { noteFailure: false }).then((r) => r.names);
}

/** Return the currently-logged-in user's username, role, and status. Cached for
 *  the session (see `invalidateSessionProbes`); login/logout/status changes
 *  invalidate it. */
export function getMe(opts?: Pick<RequestOpts, 'noteFailure'>): Promise<Me> {
  if (mePromise === null) {
    const p: Promise<Me> = request<Me>('/me', opts).catch((e: unknown) => {
      if (mePromise === p) mePromise = null;
      throw e;
    });
    mePromise = p;
  }
  return mePromise;
}

/** Update the current user's status string (trim + cap enforced server-side). */
export function setMyStatus(status: string): Promise<{ ok: boolean; status: string }> {
  return post<{ ok: boolean; status: string }>('/me/status', { status }).then((r) => {
    invalidateSessionProbes(); // the cached /me carries the old status
    return r;
  });
}

/** The window event a successful password change sends. The shell reads
 *  /me again on it, so the generated-password banner hides wherever the
 *  change came from: the account menu, Settings > Users or the banner. */
export const PASSWORD_CHANGED_EVENT = 'soc-ai:password-changed';

/**
 * Change your own password. Rejections (wrong current password, below the
 * server's minimum length) arrive as a thrown Error carrying the backend's
 * hint, which the modal renders inline. On success the caller stays signed in —
 * the backend keeps THIS session and drops the account's others.
 */
export function changePassword(
  currentPassword: string,
  newPassword: string,
): Promise<{ ok: boolean }> {
  return post<{ ok: boolean }>('/me/password', {
    current_password: currentPassword,
    new_password: newPassword,
  }).then((r) => {
    invalidateSessionProbes(); // the cached /me carries password_is_generated
    if (typeof window !== 'undefined') window.dispatchEvent(new CustomEvent(PASSWORD_CHANGED_EVENT));
    return r;
  });
}

// ── Danger-zone API ───────────────────────────────────────────────────────────

export function listDangerSettings(): Promise<DangerSetting[]> {
  return request<DangerSetting[]>('/config/danger');
}

export function saveDangerSetting(
  key: string,
  value: string,
  confirm: string,
): Promise<{ ok: boolean; restart_required: boolean }> {
  return post<{ ok: boolean; restart_required: boolean }>('/config/danger/setting', {
    key,
    value,
    confirm,
  }).then((r) => {
    invalidateSessionProbes(); // same config-apply rule as setSetting
    return r;
  });
}

/** Probe the grid or the model gateway. With `edit`, the probe uses the edited
 *  value of one connection setting and saves nothing. */
export function testConnection(
  target: 'es' | 'llm',
  edit?: { key: string; value: string },
): Promise<ConnTestResult> {
  return post<ConnTestResult>(`/config/danger/test/${target}`, edit);
}

/** Whether this server asks for a sign-in. Open, so the sign-in page can read
 *  it before any session exists. Plain fetch: a 401 here must not redirect. */
export async function getAuthStatus(): Promise<{ auth_required: boolean }> {
  const res = await directFetch('/auth-status', {
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return (await res.json()) as { auth_required: boolean };
}

/** Re-run the tamper-evident audit hash chain check against the live ES audit
 * index (soc_ai.audit.verify.verify_audit_chain) — the Diagnostics panel's
 * "Verify audit chain" control. Admin-only server-side. NOT fail-soft: an
 * unreachable or partially-read index rejects this promise rather than
 * resolving with a result (see AuditChainVerifyResult's doc) — a caller must
 * not fold that rejection into "tampered". */
/** The days of audit records the console's Verify audit chain reads. */
export const AUDIT_VERIFY_DAYS = 7;

export function verifyAuditChain(): Promise<AuditChainVerifyResult> {
  // The window is pinned here so the result line can name it (R5-D27). The
  // server default is the same 7 days.
  return request<AuditChainVerifyResult>(`/config/audit/verify-chain?days=${AUDIT_VERIFY_DAYS}`, {
    timeoutMs: AUDIT_VERIFY_TIMEOUT_MS,
  });
}

export interface AutoTriageStatus {
  active: boolean;
  total: number;
  hunted: number;
  skipped: number;
  failed: number;
  finished_at: string | null;
  /** The batch that the counts and `finished_at` belong to. A batch in planning
   *  keeps the id of the batch before it. Null when no batch started since the
   *  start of soc-ai. An older server sends none. */
  batch_id?: string | null;
  /** The finish of the last finished batch (ISO). It stays during a batch,
   *  when `finished_at` is null (SH3). An older server sends none. */
  last_finished_at?: string | null;
  severities: string[];
  note: string | null;
  current: string | null;
  tool_calls: number;
  // Per-reason breakdown of `skipped` (reason code → count); sums to `skipped`.
  skipped_reasons?: Record<string, number>;
  /** The alerts of the planned rules that the plan did not read: it reads the
   *  newest 20 of each rule (review 3, Q11). An older server sends none. */
  events_not_read?: number;
  /** The alert pairs that the cap of one sweep left out. The next sweep can
   *  take them. An older server sends none. */
  pairs_over_cap?: number;
  /** The most alerts that one sweep investigates (`auto_triage_max_targets`).
   *  0 on a deployment with no cap. An older server sends none. */
  max_targets?: number;
  /** The alerts that got the verdict of earlier investigations of their rule,
   *  with no model. They are in `total`, and not in `hunted`. */
  prior_covered?: number;
  /**
   * True when the sweep could not read part (or all) of the grid. The counters
   * cannot express this on their own: a sweep that read NOTHING and a sweep that
   * FOUND nothing both land total=0, hunted=0, failed=0 — so an outage rendered
   * as a fully-drained queue for the whole blind window. Key off this, never off
   * `total === 0`.
   */
  degraded?: boolean;
  /** Which queries failed ("severity critical", "rule ET SCAN thing"). */
  grid_errors?: string[];
  /** The end of the pause of continuous Auto-Investigate (ISO). Null when not paused. */
  paused_until?: string | null;
  /** The end of the last pause (ISO). It stays after the end passes, until a verdict closes the pause. */
  pause_ends?: string | null;
  /** The failed runs in a row while paused. 0 when not paused. */
  failed_in_a_row?: number;
  /** The error of the open alarm, or the last error while paused. Null when all is well. */
  alarm_error?: string | null;
  /** The failed runs of the open alarm. 0 when no alarm is open. */
  alarm_failures?: number;
  /** Why inherited acknowledges were held back in the last batch (reason code to count).
   *  `ack_paused` counts the alerts that wait while automatic acknowledge is paused. */
  inherited_refused?: Record<string, number>;
  /** The start of the pause of automatic acknowledge (ISO). Null when no pause is open. */
  ack_paused_since?: string | null;
  /** The time of the next test acknowledge (ISO). Null when no pause is open. */
  ack_paused_until?: string | null;
  /** The cause of the pause: `audit` (the audit trail cannot be written) or `grid`. */
  ack_pause_cause?: string | null;
  /** Automatic acknowledge is on. Absent on an older server. */
  auto_ack_enabled?: boolean | null;
  /** The lowest confidence of an automatic acknowledge. */
  auto_ack_threshold?: number | null;
  /** Continuous Auto-Investigate is on. Absent on an older server. */
  schedule_enabled?: boolean | null;
  /** The minutes between two scheduled sweeps. Absent on an older server. */
  schedule_interval_minutes?: number | null;
}

const _SEV_LADDER = ['critical', 'high', 'medium', 'low'] as const;

/** Return every severity at or above `floor`, plus the alerts that carry no
 *  severity label (e.g. "high" → ["critical","high","unknown"]).
 *
 *  'unknown' rides along at every floor for the reason the backend's
 *  config_severity_band does: a floor is a comparison, and an alert whose
 *  document has no `event.severity_label` has nothing to compare. Leaving it
 *  out is how a bulk sweep over a queue of 40 endpoint and honeypot alerts
 *  came back with zero targets. */
export function severitiesAtOrAbove(floor: string): string[] {
  const i = _SEV_LADDER.indexOf(floor as typeof _SEV_LADDER[number]);
  const band = i < 0 ? ['critical', 'high'] : Array.from(_SEV_LADDER.slice(0, i + 1));
  return [...band, 'unknown'];
}

/** Launch a background auto-triage batch.
 *  - `alertIds` — triages exactly that selection (already-verdicted skipped).
 *  - `minSeverity` — sweeps all detections at or above this severity floor;
 *    omit to let the backend use its configured default (auto_triage_min_severity).
 *  - Both omitted — backend uses its configured default.
 *  - `range` is the window of a sweep, in range words ("24h"). It is sent
 *    only with no selection and only when set. The server default is 24 hours. */
export function startAutoTriage(opts?: {
  alertIds?: string[];
  minSeverity?: string;
  range?: string;
}): Promise<AutoTriageStatus> {
  const body: Record<string, unknown> = {};
  if (opts?.alertIds?.length) {
    body.alert_ids = opts.alertIds;
  } else {
    if (opts?.minSeverity) body.severities = severitiesAtOrAbove(opts.minSeverity);
    if (opts?.range) body.range = opts.range;
  }
  return post<AutoTriageStatus>('/auto-triage', body);
}

export function getAutoTriageStatus(): Promise<AutoTriageStatus> {
  return request<AutoTriageStatus>('/auto-triage');
}

/** Request the running auto-triage batch to stop after the current target. */
export function stopAutoTriage(): Promise<AutoTriageStatus> {
  return post<AutoTriageStatus>('/auto-triage/stop');
}

// ── Backtest ("prove it on my last N days") ─────────────────────────────────

/** Launch a background backtest: replay soc-ai's triage over a sample of
 *  already-dispositioned alerts and score its verdicts against the analyst's
 *  real Security Onion disposition. Admin-gated + expensive (each sample is a
 *  full investigation); the backend clamps sampleSize to its hard cap. */
export function startBacktest(opts: StartBacktestOpts): Promise<Backtest> {
  const body: Record<string, unknown> = {
    window_days: opts.windowDays,
    sample_size: opts.sampleSize,
  };
  if (opts.minSeverity) body.min_severity = opts.minSeverity;
  return post<Backtest>('/backtest', body);
}

/** The current/last backtest — live progress while running, results when done. */
export function getBacktest(): Promise<Backtest> {
  return request<Backtest>('/backtest');
}

/** A specific backtest run by id. */
export function getBacktestById(id: string): Promise<Backtest> {
  return request<Backtest>(`/backtest/${encodeURIComponent(id)}`);
}

/** Stop a running backtest after the alert in flight (admin). The run keeps
 *  the results of the alerts it finished. A refusal (409 not_running or
 *  cancel_requested) arrives as an ApiError with the server's hint. */
export function cancelBacktest(id: string): Promise<Backtest> {
  return post<Backtest>(`/backtest/${encodeURIComponent(id)}/cancel`);
}

/** The stored backtest runs, newest first, one summary each. */
export function getBacktestRuns(
  limit = 20,
  opts?: ListWindowOpts,
): Promise<BacktestRunList> {
  return request<BacktestRunList>(withListWindow(`/backtests?limit=${limit}`, opts));
}

/** `GET /backtests`: the newest runs, at most `limit`. `total` counts every
 *  run of the window, and the window bounds are ISO UTC. Each field after
 *  `runs` is absent on an older server. */
export interface BacktestRunList {
  runs: BacktestRunSummary[];
  total?: number;
  window_since?: string | null;
  window_until?: string | null;
}

export interface AckGroupResult {
  acked: number;
  failed: number;
  total: number;
  capped: boolean;
  /** Skipped because Security Onion already records them acknowledged. Non-zero
   *  only on an index that cannot hide an acknowledged alert from a query, where
   *  the group keeps showing events the grid has already been told about. */
  already_acked?: number;
  /** Events in the group this press did not write. `> 0` means another press
   *  has something left to do. */
  remaining?: number;
  /** The cause of the failed writes: `audit` or `grid`. Null when no write
   *  failed, or when each failure belongs to its own alert. An older server
   *  sends none. */
  failed_cause?: WriteCause | null;
  /** True when the write that stopped the acknowledge got no answer of
   *  Security Onion. An older server sends none. */
  failed_no_answer?: boolean;
  /** The alerts that got no write after the acknowledge stopped on a cause
   *  that each next write meets too. An older server sends none. */
  held_back?: number;
  /** The writes that Security Onion did not confirm. An older server sends
   *  none. */
  unconfirmed?: number;
  /** True when the press recorded the decision on the investigation that it
   *  names. An older server sends none. */
  recorded?: boolean;
  /** True when a part of the grid did not answer the read of the alert group,
   *  so some alerts can still be open. An older server sends none. */
  read_incomplete?: boolean;
}

export interface EscalateGroupResult {
  escalated: number;
  failed: number;
  total: number;
  capped: boolean;
  /** True when a part of the grid did not answer the read of the alert group,
   *  so other alerts can wait for a case. An older server sends none. */
  read_incomplete?: boolean;
  /** Alerts a case was withheld from because one already exists. soc-ai's own
   *  escalation ledger, Security Onion's case links, or the alert's
   *  `event.escalated` flag says so. Each one is a duplicate case not opened,
   *  and nothing else belongs in this count. */
  already_escalated?: number;
  /** Alerts skipped because Security Onion already acknowledged them. A
   *  dismissal, not a case. */
  already_acked?: number;
  /** Alerts an earlier escalate claimed and never came back from, whose outcome
   *  the grid could not confirm either way. Not escalated, and not safe to
   *  escalate. */
  unresolved?: number;
  /** Cases Security Onion created and then attached nothing to, which happens
   *  when the alert is no longer on the grid. Each is counted in `failed` and
   *  not in `escalated`, because the alert is on no case, and each is an empty
   *  case now sitting in the queue for the operator to close or reuse. */
  empty_cases?: string[];
  /** Cases Security Onion created where the attach of the alert got no
   *  answer. The attach can still land, so the case is not called empty.
   *  Each alert is counted in `failed`. Absent from an older server. */
  unconfirmed_cases?: string[];
  /** The alerts of those attaches. One case can wait for more than one alert.
   *  Absent from an older server, which opened one case for each alert. */
  unconfirmed_attaches?: number;
  /** Of `escalated`: the alerts that went on a case that was open before the
   *  press, for the same rule and machines. `joined_cases` names each case.
   *  Absent from an older server. */
  joined?: number;
  joined_cases?: Array<{ id: string; url: string | null }>;
  /** Alerts with no new case, because soc-ai could not read if an earlier case
   *  of the same machines is open. A new press can go on. `unread_cases` names
   *  the cases that soc-ai knows. Absent from an older server. */
  case_unread?: number;
  unread_cases?: string[];
  /** Alerts with no new case, because an earlier escalate on the same machines
   *  has no confirmed case. `case_wait_titles` are the titles to look for, and
   *  a press from `case_wait_until` on can go on. No time while that escalate
   *  still works. Absent from an older server. */
  case_waits?: number;
  case_wait_titles?: string[];
  case_wait_until?: string | null;
  /** Alerts with no new case, because an open case has the title of an earlier
   *  escalate on the same machines and names no alert of it. The case can be
   *  for other machines. `unsure_cases` names each such case, also one of
   *  `found_cases`. Absent from an older server. */
  case_unsure?: number;
  unsure_cases?: string[];
  /** Alerts of this press whose case create got no answer. A case can exist
   *  for each, with the title `case_title`. Each alert is counted in
   *  `failed`. Absent from an older server. */
  unconfirmed_creates?: number;
  case_title?: string | null;
  /** Of `unresolved`: alerts that an earlier escalate with no answer holds.
   *  `held_cases` are the cases that can hold the alert, because the attach
   *  got no answer. `found_cases` are the open cases that do not hold it.
   *  `held_titles` are the titles to look for. Absent from an older server. */
  held?: number;
  held_cases?: string[];
  found_cases?: string[];
  held_titles?: string[];
  remaining?: number;
  /** The cases this press opened, one per distinct case id. `url` is the case
   *  in Security Onion's console, null when the settings name no host. */
  cases?: Array<{ id: string; url: string | null }>;
  /** The cases the already-escalated alerts are on, from soc-ai's own ledger.
   *  A case opened outside soc-ai has no entry, except the case of an alert
   *  that a campaign holds. Absent from an older server. */
  existing_cases?: Array<{ id: string; url: string | null }>;
  /** The cause of the failed writes, as AckGroupResult.failed_cause states it. */
  failed_cause?: WriteCause | null;
  /** Alerts whose claim another press held while this press waited, and
   *  whose press freed the claim or ended with no case id. This press opened
   *  no case for them, and a new press can. Absent from an older server. */
  retry_now?: number;
  /** Alerts that a campaign holds, with no case and no open escalate that
   *  soc-ai knows of. The campaign opens the one case, so the press opened
   *  none for them. Absent from an older server. */
  campaign_held?: number;
  /** Each campaign of `campaign_held`. `note` names it and the next step. */
  campaigns?: Array<{ id: number; title: string; note: string }>;
}

/** One escalate the ledger claimed and never got an answer for. The claim is
 *  written before the case is opened, so the row is normal for a moment and a
 *  standing fact only when it outlives the settling window. */
export interface StrandedClaim {
  alert_id: string;
  /** The account that pressed escalate: a username, `token:<name>`, or
   *  "anonymous". */
  escalated_by: string;
  /** When the claim was taken, ISO-8601 with a Z. The AGE is the fact: four
   *  minutes is a request in flight, four days is an alert nobody can
   *  escalate. */
  claimed_at: string;
  /** The rule and the host of the alert, from its newest investigation. Null
   *  when no investigation names the alert. Absent on an older server. */
  rule_name?: string | null;
  host?: string | null;
  /** What soc-ai knows of a create or an attach that got no answer: the number
   *  or the title of the case, and the next step. Null for any other claim.
   *  Absent on an older server. */
  note?: string | null;
}

/** GET /escalations/stranded — what the escalation ledger is holding that
 *  nothing will settle on its own. Reads soc-ai's own table and never the
 *  grid, so it answers on the deployment that accumulates these: one whose
 *  case index cannot be read, and whose claims therefore never reconcile. */
export interface StrandedClaims {
  claims: StrandedClaim[];
  /** A count over the whole set, NOT `claims.length` — the list is capped, and
   *  a panel that showed its rows and called that the total would under-report
   *  in exactly the way this surface exists to stop. */
  total: number;
  /** How old a claim has to be before it counts as stranded. Zero claims mean
   *  different things with different windows, and the ledger is claim-first,
   *  so without this "nothing stranded" could just mean "looked too soon". */
  settling_minutes: number;
}

/** Escalate claims that never came back with a case id (analyst-readable). */
export function getStrandedEscalations(opts?: ListWindowOpts): Promise<StrandedClaims> {
  return request<StrandedClaims>(withListWindow('/escalations/stranded', opts));
}

/** The outcome of one claim check. `case_found` and `no_case` settled the
 *  claim. `waiting` left it open. `message` is the one sentence to show. */
export interface EscalationCheck {
  alert_id: string;
  result: 'case_found' | 'no_case' | 'waiting' | 'already_settled';
  settled: boolean;
  case_id: string | null;
  /** The case in the Security Onion console. Null with no case, and when the
   *  server names no Security Onion host. */
  case_url?: string | null;
  message: string;
}

/** POST /escalations/check: compare one stranded claim with Security Onion
 *  now, and settle it on evidence (R5-I5). A 503 means Security Onion did not
 *  answer; the claim then stays open. */
export function checkEscalationClaim(alertId: string): Promise<EscalationCheck> {
  return post<EscalationCheck>('/escalations/check', { alert_id: alertId });
}

export interface AssignResult {
  rule_name: string;
  owner: string | null;
  state?: TriageState | null;
  /** The person who set the state. Absent from an older server. */
  stateBy?: string | null;
  /** The ISO time when the owner took the group. Absent from an older server. */
  ownedAt?: string | null;
  /** The owner before a take or a release. Absent from an older server. */
  previousOwner?: string | null;
}

/**
 * Assign (or unassign) the logged-in caller as owner of a detection rule, or
 * move an already-owned rule through the triage flow (E2.3).
 *
 * - `assignAlert(rule)` → assign the caller (state resets to "owned").
 * - `assignAlert(rule, true)` → unassign (owner + state cleared).
 * - `assignAlert(rule, false, "in_review")` → set the triage state on an
 *   already-owned rule (owner unchanged). 404s if the rule has no owner.
 *
 * `expectedOwner` is the owner that the page shows, or null for nobody. When
 * another person owns the rule, the server answers 409 and changes nothing
 * (see lib/groupOwner.ts). Give it on each take and on each release.
 *
 * Returns the persisted owner + state (both null after unassign).
 */
export function assignAlert(
  ruleName: string,
  unassign = false,
  state?: TriageState,
  expectedOwner?: string | null,
): Promise<AssignResult> {
  return post<AssignResult>(
    '/alerts/assign',
    {
      rule_name: ruleName,
      unassign,
      ...(state ? { state } : {}),
      ...(expectedOwner !== undefined ? { expected_owner: expectedOwner } : {}),
    },
    SO_WRITE_OPTS,
  );
}

/** Every Security Onion write waits SO_WRITE_TIMEOUT_MS, and its abort says
 *  the change may still land. */
const SO_WRITE_OPTS: RequestOpts = {
  timeoutMs: SO_WRITE_TIMEOUT_MS,
  timeoutNote: WRITE_TIMEOUT_NOTE,
  healthAfter: true,
};

/**
 * The request body both group-scoped writes send. One builder, so the two can
 * never disagree about which events a filter selects. It mirrors
 * alertQueryParams minus hideAcked (the server hard-codes that for writes):
 * in particular the OQL filter `q` MUST travel with the write — the rows and
 * counts on screen are fetched under it, so a body without it would
 * acknowledge (or open cases for) every event of the rule in the window, on
 * hosts the analyst never saw.
 */
function groupActionBody(
  group: { name: string; kind: string },
  query: AlertQuery,
): Record<string, string | undefined> {
  const body: Record<string, string | undefined> = { rule_name: group.name, kind: group.kind };
  if (query.range === 'custom' && query.from && query.to) {
    body.from_ = wireBound(query.from);
    body.to = wireBound(query.to);
  } else if (query.range) {
    body.range = query.range;
  }
  if (query.severity) body.severity = query.severity;
  if (query.q) body.q = query.q;
  return body;
}

/** Acknowledge all events for a detection group via the SO ack_alert write tool.
 *  `investigationId` names the investigation whose card "No automatic
 *  action" made the press: the server records the decision on it. `expected`
 *  is the count that its button stated: the server writes nothing when its
 *  plan holds another count (409 `ack_count_changed`). */
export function ackGroup(
  group: Pick<AlertGroup, 'name' | 'kind'>,
  query: AlertQuery = {},
  investigationId?: string,
  expected?: number,
): Promise<AckGroupResult> {
  const body = { ...groupActionBody(group, query), investigation_id: investigationId, expected };
  return post<AckGroupResult>('/alerts/ack-group', body, SO_WRITE_OPTS).then((answer) => {
    // The server records the decision of the card only when Security Onion
    // holds an alert of the group acknowledged after the press. A press with
    // no such alert changed nothing that Needs you counts.
    if (investigationId && answer.acked + (answer.already_acked ?? 0) > 0) emitNeedsYouChanged();
    return answer;
  });
}

/** What the acknowledge of the bar "No automatic action" writes. The server
 *  builds the answer from the plan that the press then uses. */
export function getAckGroupScope(
  group: Pick<AlertGroup, 'name' | 'kind'>,
  investigationId: string,
): Promise<ActionScope> {
  const query = new URLSearchParams({ rule_name: group.name, kind: group.kind, investigation_id: investigationId });
  return request<ActionScope>(`/alerts/ack-group/scope?${query}`);
}

/** Acknowledge a specific set of events by ES id (per-event selection).
 *  `times` holds the `@timestamp` of each event as its row holds it. The
 *  server then asks Security Onion to search two days around each event. With
 *  no time, a write of an alert that no investigation judged searched 365
 *  days (Fable review of round 2, lane 2). */
export function ackEvents(esIds: string[], times?: Record<string, string>): Promise<AckGroupResult> {
  const body: { es_ids: string[]; times?: Record<string, string> } = { es_ids: esIds };
  if (times && Object.keys(times).length > 0) body.times = times;
  return post<AckGroupResult>('/alerts/ack-events', body, SO_WRITE_OPTS);
}

/**
 * Escalate all events for a detection group to Security Onion cases via the
 * escalate_to_case write tool. Sibling of {@link ackGroup} — same body shape
 * and filters; the backend caps how many cases a single call may open.
 */
export function escalateGroup(
  group: { name: string; kind: string },
  query: AlertQuery = {},
  investigationId?: string,
  /** The count of alerts that the confirm stated. The write has no undo, so
   *  the press takes no more, and the answer counts the others as left. */
  atMost?: number,
): Promise<EscalateGroupResult> {
  const body = {
    ...groupActionBody(group, query),
    investigation_id: investigationId,
    ...(atMost != null ? { at_most: atMost } : {}),
  };
  return post<EscalateGroupResult>('/alerts/escalate-group', body, SO_WRITE_OPTS).then((answer) => {
    // The same rule as ackGroup: the decision is recorded only when an alert
    // of the group is on a case after the press.
    if (investigationId && answer.escalated + (answer.already_escalated ?? 0) > 0) emitNeedsYouChanged();
    return answer;
  });
}

// ── Internal-identifier managed list ────────────────────────────────────────────

/** Discovery scan-now status (reused for the "last scan" caption). */
export interface DiscoveryScanStatus {
  running: boolean;
  last_scan: string | null;
  last_summary: Record<string, unknown> | null;
  note: string | null;
}

/** Provenance for a detected identifier (compactly formatted for display). */
export interface IdentifierEvidence {
  host_count?: number;
  event_count?: number;
  first_seen?: string;
  last_seen?: string;
  sample?: string[];
  [k: string]: unknown;
}

/**
 * One managed-list entry. Mutable DB rows carry an `id` and `mutable: true`;
 * read-only always-on env/reserved entries have `id: null`, `mutable: false`.
 */
export interface IdentifierRow {
  id: number | null;
  value: string;
  source: 'detected' | 'manual' | 'reserved' | 'env';
  state: 'active' | 'muted';
  evidence: IdentifierEvidence | null;
  mutable: boolean;
}

export type IdentifierKind = 'suffix' | 'host' | 'cidr';

export interface IdentifierGroup {
  kind: IdentifierKind;
  rows: IdentifierRow[];
}

export interface InternalIdentifiers {
  groups: IdentifierGroup[];
  last_scan: DiscoveryScanStatus;
}

/** The internal-identifier managed list, grouped by kind, plus last-scan meta. */
export function getInternalIdentifiers(): Promise<InternalIdentifiers> {
  return request<InternalIdentifiers>('/internal-identifiers');
}

/** Add a manual identifier. Throws (400) on a bad kind / invalid value. */
export function addInternalIdentifier(kind: IdentifierKind, value: string): Promise<IdentifierRow> {
  return post<IdentifierRow>('/internal-identifiers', { kind, value });
}

/** Activate (on = used to redact/classify) or deactivate an identifier. */
export function setIdentifierActive(id: number, active: boolean): Promise<IdentifierRow> {
  return post<IdentifierRow>(`/internal-identifiers/${id}/${active ? 'activate' : 'deactivate'}`);
}

/** Remove a manual identifier. Throws (409) for a detected row — deactivate instead. */
export function removeIdentifier(id: number): Promise<{ ok: boolean }> {
  return del<{ ok: boolean }>(`/internal-identifiers/${id}`);
}

/**
 * Dismiss a DETECTED identifier suggestion for good — it vanishes from the list
 * (re-add manually to restore). Distinct from muting (which keeps the row but
 * unused). Throws (409) for a manual row — use removeIdentifier (DELETE) there.
 */
export function dismissIdentifier(id: number): Promise<{ ok: boolean }> {
  return post<{ ok: boolean }>(`/internal-identifiers/${id}/dismiss`, {});
}

export interface BackupArchive {
  name: string;
  size_bytes: number;
  modified: string;
}

export interface Maintenance {
  backups: BackupArchive[];
  backups_dir: string;
  blocklists_dir: string;
  blocklists_refreshed: string | null;
  blocklist_files: number;
}

/** Observed maintenance facts (backup archives, blocklist freshness) — admin. */
export function getMaintenance(): Promise<Maintenance> {
  return request<Maintenance>('/maintenance');
}

export interface QualityEvalStatus {
  running: boolean;
  last_run: string | null;
  last_exit_code: number | null;
  last_detail: string;
  note?: string | null;
}

/** Start the quality micro-eval now (single-flight, background) — admin. */
export function startQualityEval(): Promise<QualityEvalStatus> {
  return post<QualityEvalStatus>('/quality/eval/run');
}

/** Poll the quality-eval run state — admin. */
export function getQualityEvalStatus(): Promise<QualityEvalStatus> {
  return request<QualityEvalStatus>('/quality/eval/status');
}

/**
 * Count of pending detection-tuning mute recommendations (admin-gated).
 * Feeds the Dashboard nudge; callers treat a 403/error as "hide the nudge".
 */
/** The Dashboard tuning nudge. `nominated` and `volume_window` are absent on
 *  an older backend. `volume_window` is the window of the alert counts in
 *  range words ("7d"). The verdict counts read every investigation. */
export interface DetectionTuningSummary {
  pending: number;
  nominated?: number;
  volume_window?: string;
}

export function getDetectionTuningSummary(): Promise<DetectionTuningSummary> {
  return request<DetectionTuningSummary>('/detection-tuning/summary');
}

/** Launch a background discovery scan; returns the (running) status. */
export function startDiscoveryScan(): Promise<DiscoveryScanStatus> {
  return post<DiscoveryScanStatus>('/discovery/scan');
}

/** Poll the discovery scan status. */
export function getDiscoveryScan(): Promise<DiscoveryScanStatus> {
  return request<DiscoveryScanStatus>('/discovery/scan');
}

// ── Host dossier ──────────────────────────────────────────────────────────────
// The dossier keeps two physically separate lanes per field — what the network
// sweep inferred and what an operator declared — and stores no "current value"
// at all; every response here is the resolver's read-time answer.
//
// The four mutating helpers are ADMIN-gated server-side and each answers with
// the WHOLE re-resolved dossier. Callers must re-render from that response
// rather than patching the field they touched: setting `role` can clear a
// conflict, and a partial update would leave a disagreement on screen that no
// longer exists.

export interface DossierQuery {
  /** Substring match over the host key and its resolved identity fields. */
  q?: string;
  /** Coarse prefilter over the stored lanes. The resolver still applies the
   *  confidence floor and staleness window, so a host listed under a role can
   *  resolve to unknown on its own page — the honest answer, not a mismatch. */
  role?: string;
  /** Hosts carrying an operator declaration, or hosts running on pure inference. */
  source?: DossierLane;
  /** `broken`: hosts with no clean build on record — never built, or the last
   *  build errored. The same predicate `DossierSummary.never_built` counts, so
   *  the count and the filtered view describe one set. */
  health?: DossierHealthFilter;
  /** `active`: hosts with observed events (`event_count > 0`) — the Hosts
   *  screen's default. Hides the DNS-only census entries that land with
   *  `event_count=0` and otherwise drown the list. */
  activity?: DossierActivityFilter;
  limit?: number;
  offset?: number;
  sort?: DossierSortKey;
}

/** A page of the network, every field resolved. Paged in SQL: `total` is the
 *  whole match set, not the length of the page. */
export function listDossiers(query: DossierQuery = {}): Promise<DossierList> {
  const p = new URLSearchParams();
  if (query.q) p.set('q', query.q);
  if (query.role) p.set('role', query.role);
  if (query.source) p.set('source', query.source);
  if (query.health) p.set('health', query.health);
  if (query.activity) p.set('activity', query.activity);
  // `!= null` rather than truthiness: offset 0 is a real page (the first one),
  // and dropping it as falsy is how a pager that pages forward can never page
  // back to the top.
  if (query.limit != null) p.set('limit', String(query.limit));
  if (query.offset != null) p.set('offset', String(query.offset));
  if (query.sort) p.set('sort', query.sort);
  const qs = p.toString();
  return request<DossierList>('/dossiers' + (qs ? `?${qs}` : ''));
}

/**
 * Open disagreements the builder has kept seeing, oldest first. A row stays here
 * after it has prodded — the interval throttles the NOTIFICATION, not the
 * disagreement — and snoozed rows are excluded, which is what "keep mine" bought.
 */
export function getDossierConflicts(limit?: number): Promise<DossierConflicts> {
  return request<DossierConflicts>(
    '/dossiers/conflicts' + (limit != null ? `?limit=${limit}` : ''),
  );
}

/**
 * Network-wide dossier counts, for the host list's KPI strip.
 *
 * A separate request from `listDossiers` on purpose. That one is a SQL page of
 * up to 5,000 hosts; these numbers are aggregates over the whole table, and
 * deriving any of them from a page would state a figure about fifty rows as if
 * it described the network. It carries its own freshness (`last_built_at`,
 * `schedule_enabled`) because the sweep schedule is off by default.
 */
export function getDossierSummary(): Promise<DossierSummary> {
  return request<DossierSummary>('/dossiers/summary');
}

/**
 * One host's dossier: every field resolved, both lanes, all evidence.
 * An address the sweep has never seen answers 200 with `found: false` and twelve
 * `no_signal` fields — render that as "no dossier for this host", because it is
 * a real answer and an error state there would read as "nothing notable". Only a
 * path segment that is not an address at all is a 404.
 */
export function getDossier(ip: string): Promise<Dossier> {
  return request<Dossier>(`/dossiers/${encodeURIComponent(ip)}`);
}

export interface DossierOverrideInput {
  field: DossierFieldName;
  /** The scalar declaration. Blank/whitespace is refused server-side (400
   *  `empty_override`) — omit it entirely when declaring a structured field
   *  rather than sending an empty string beside `value_json`. */
  value?: string;
  /** The structured declaration, for services_offered / activity_profile /
   *  management_plane — the three fields a scalar cannot carry. */
  value_json?: unknown;
  note?: string;
}

/**
 * Declare a field's value — admin. Not a hint the next build can outvote: it
 * lands in a separate column family the resolver reads first, so no inference
 * run can clobber it. The builder keeps observing underneath, which is how a
 * persistent disagreement accumulates into one rate-limited "reconsider?" prod.
 */
/** What a bulk declaration did, host by host — a three-way partition. */
export interface DossierBulkOverrideResult {
  /** Took the declaration. */
  updated: string[];
  /** The sweep has never built a row for these. */
  not_found: string[];
  /** Hit an error of their own; the rest of the batch still went through. */
  failed: Array<{ ip: string; reason: string }>;
}

/**
 * Declare one field across a selection of hosts — admin.
 *
 * The server reuses the SAME store path as the single-host declare, host by
 * host, so the operator lane keeps exactly one writer and a bulk tag cannot
 * drift from a single one. Returns a partition rather than a count: a selection
 * can outlive a sweep, and "3 of 5" with no names leaves the operator
 * re-checking all five.
 */
export function bulkSetDossierOverride(
  ips: string[],
  body: DossierOverrideInput,
): Promise<DossierBulkOverrideResult> {
  return post<DossierBulkOverrideResult>('/dossiers/bulk-override', { ips, ...body }, SO_WRITE_OPTS);
}

export function setDossierOverride(ip: string, body: DossierOverrideInput): Promise<Dossier> {
  return post<Dossier>(`/dossiers/${encodeURIComponent(ip)}/override`, body);
}

/**
 * Accept the inference: drop the operator value and close the disagreement —
 * admin. Throws 409 (`no_operator_override`) on a field carrying no override;
 * an inferred value cannot be deleted, the next build writes it straight back.
 */
export function clearDossierOverride(ip: string, field: DossierFieldName): Promise<Dossier> {
  return del<Dossier>(`/dossiers/${encodeURIComponent(ip)}/override/${encodeURIComponent(field)}`);
}

/**
 * "Keep mine": postpone this disagreement, with an interval that doubles per
 * prod already fired and caps at 90 days — admin. Nothing is resolved; the
 * override stands and the builder keeps observing, so the conflict re-surfaces
 * later unless the evidence comes back into agreement. Throws 409
 * (`no_open_conflict`) when nothing currently disagrees with the override.
 */
export function snoozeDossierConflict(ip: string, field: DossierFieldName): Promise<Dossier> {
  return post<Dossier>(
    `/dossiers/${encodeURIComponent(ip)}/conflicts/${encodeURIComponent(field)}/snooze`,
  );
}

/**
 * Rebuild the network dossier now, in the background — admin, single-flight.
 * A second start while a sweep is in flight reports the running one instead of
 * launching a second (a sweep is hundreds of hosts x several grid round trips,
 * and two at once is the connection-pool pressure that has frozen this app
 * before). `note` reads 'dossier disabled' when the master switch is off.
 */
export function startDossierRefresh(): Promise<DossierRefreshStatus> {
  return post<DossierRefreshStatus>('/dossiers/refresh');
}

/** Poll the network sweep — admin. */
export function getDossierRefreshStatus(): Promise<DossierRefreshStatus> {
  return request<DossierRefreshStatus>('/dossiers/refresh');
}

/** The sweep state for each signed-in user: four fields, and no error text. A
 *  401 is a failed read here, because the other calls of the page hand off to
 *  the login page. */
export function getSweepHealth(): Promise<SweepHealth> {
  return request<SweepHealth>('/dossiers/sweep-health', { skipLoginRedirect: true });
}

/**
 * One host's LIVE activity: peers, connection volume, users, alert count.
 *
 * Deliberately a second call rather than more fields on `getDossier`. The
 * dossier is swept and cached and answers while Security Onion is down; this
 * reads the grid on every request and cannot. Fetching them separately is what
 * lets the host page keep its identity half on screen and degrade only this one
 * when the grid is unreachable (503 `grid_unavailable`).
 *
 * `range` is always sent even though the server defaults to 24h: the volume
 * histogram's bucket width is derived from it, so the request and the chart must
 * name the same window.
 */
export function getHostActivity(
  ip: string,
  range: HostActivityRange = '24h',
  opts?: ListWindowOpts,
): Promise<HostActivity> {
  return request<HostActivity>(
    withListWindow(
      `/dossiers/${encodeURIComponent(ip)}/activity?range=${encodeURIComponent(range)}`,
      opts,
    ),
  );
}

// ── Machines ──────────────────────────────────────────────────────────────────
// One row per machine: the addresses soc-ai holds to be one device. The
// per-address dossier routes above stay; these answer for the machine. A
// machine key (`agent:<id>`, `mac:<mac>`, `ip:<address>`) carries a colon, so
// every path segment is percent-encoded.

export interface MachineQuery {
  /** One box over every name, address, MAC, OS, role and agent name. The
   *  server ignores `activity` while `q` is set. */
  q?: string;
  sort?: MachineSortKey;
  dir?: SortDir;
  /** A role slug, or `unknown`, `low_confidence`, `stale`. */
  role?: string;
  agent?: 'yes' | 'no';
  activity?: 'active' | 'all';
  /** `new`: first seen in the last 7 days. */
  seen?: 'new';
  declared?: 'yes' | 'no';
  /** `attention`: no clean build, or a clean build past the staleness window.
   *  `stale`: the second part alone. `broken`: the first part alone. */
  health?: 'attention' | 'stale' | 'broken';
  /** `yes`: an operator declaration and the sweep disagree. */
  conflict?: 'yes';
  limit?: number;
  offset?: number;
}

/** One page of machines. `total` counts every machine that matches. */
export function listMachines(query: MachineQuery = {}, opts?: ListWindowOpts): Promise<MachineList> {
  const p = new URLSearchParams();
  if (query.q) p.set('q', query.q);
  if (query.sort) p.set('sort', query.sort);
  if (query.dir) p.set('dir', query.dir);
  if (query.role) p.set('role', query.role);
  if (query.agent) p.set('agent', query.agent);
  if (query.activity) p.set('activity', query.activity);
  if (query.seen) p.set('seen', query.seen);
  if (query.declared) p.set('declared', query.declared);
  if (query.health) p.set('health', query.health);
  if (query.conflict) p.set('conflict', query.conflict);
  if (query.limit != null) p.set('limit', String(query.limit));
  if (query.offset != null) p.set('offset', String(query.offset));
  const qs = p.toString();
  return request<MachineList>(withListWindow('/hosts' + (qs ? `?${qs}` : ''), opts));
}

/** The counts above the machine list. Each count is a list filter. With no
 *  activity the server counts every machine: the cards read that. The header
 *  menus send the activity of the list, so each count matches its rows. */
export function getMachineSummary(
  activity?: 'active' | 'all',
  opts?: ListWindowOpts,
): Promise<MachineSummary> {
  return request<MachineSummary>(
    withListWindow('/hosts/summary' + (activity ? `?activity=${activity}` : ''), opts),
  );
}

/** The newest grid event of each address, in one request for a page of the
 *  Hosts list. The server answers 503 when the grid is down. */
export function getHostLastEvents(ips: string[]): Promise<MachineLastEvents> {
  const p = new URLSearchParams();
  for (const ip of ips) p.append('ip', ip);
  return request<MachineLastEvents>(`/hosts/last-events?${p.toString()}`);
}

/** An address, a name, a MAC or an agent id to its machine key. A value that
 *  names no machine rejects with a not-found error (`no_host`), as a 404 did.
 *  The request asks with `empty=true`, and the server answers that case with
 *  200 and no key: the entity page of an external address made a request that
 *  answered 404 (dogfood 2026-11-17, N17). */
export function resolveMachine(value: string): Promise<MachineResolve> {
  return request<Partial<MachineResolve> | null>(
    `/hosts/resolve?value=${encodeURIComponent(value)}&empty=true`,
  ).then((r) => {
    if (r && typeof r.key === 'string' && r.key) return r as MachineResolve;
    throw new ApiError('No machine holds this value.', 404, 'no_host');
  });
}

/** The name and the role of the machine that holds one address. `roleGuess`
 *  marks a role the resolver withheld as a guess. */
export interface HostName {
  key: string;
  name: string | null;
  role: string | null;
  roleGuess: boolean;
}

/** The name and the role of each address, in one read for a list page. An
 *  address that no machine with a name or a role holds is absent. */
export function getHostNames(ips: string[]): Promise<{ hosts: Record<string, HostName> }> {
  const p = new URLSearchParams();
  for (const ip of ips) p.append('ip', ip);
  return request<{ hosts: Record<string, HostName> }>(`/hosts/names?${p.toString()}`);
}

/** One machine: every address, the containers and the primary dossier. */
export function getMachine(key: string): Promise<MachineDetail> {
  return request<MachineDetail>(`/hosts/${encodeURIComponent(key)}`);
}

// ── Auth ──────────────────────────────────────────────────────────────────────

export interface LoginResult {
  ok: boolean;
  username: string;
  role: string;
}

/**
 * Authenticate against the JSON API.  On success the server sets the session
 * cookie; subsequent same-origin requests carry it automatically.
 * Throws on network error or bad credentials (401).
 */
export async function login(username: string, password: string): Promise<LoginResult> {
  // Use directFetch — not request() — so a 401 here does NOT redirect to
  // /app/login (we're already on the login page and want to surface the error).
  let res: Response;
  try {
    res = await directFetch('/login', {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({ username, password }),
    });
  } catch {
    throw new Error('Network error. Check that the soc-ai API is reachable.');
  }
  if (res.status === 401) {
    // Keep generic: the message never says whether the username exists. The
    // server hint is generic too, and it adds the lock warning near the limit.
    let message = 'The username or the password is wrong.';
    try {
      const body = await res.json();
      const hint = body?.detail?.hint;
      if (typeof hint === 'string' && hint) message = hint;
    } catch {
      /* non-JSON body: keep the generic sentence */
    }
    throw new Error(message);
  }
  if (!res.ok) {
    // Surface the server's helpful detail/hint (e.g. a 429 rate-limit message)
    // rather than collapsing every non-401 failure into a credentials error.
    let detail = `Login failed: ${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      const hint = body?.detail?.hint ?? (typeof body?.detail === 'string' ? body.detail : null);
      if (hint) detail = hint;
    } catch {
      /* non-JSON error body — keep the status line */
    }
    throw new Error(detail);
  }
  // A different person may now be signed in — the cached /me (and /about,
  // whose flag view is cheap to re-probe) must not carry over.
  invalidateSessionProbes();
  return (await res.json()) as LoginResult;
}

/** Destroy the current session and clear the cookie. */
export async function logout(): Promise<void> {
  try {
    // Same budget as request(): a backend stalled behind a hung upstream would
    // otherwise hold the Sign out click open indefinitely — with the menu
    // already closed and the session cookie still alive.
    await directFetch('/logout', {
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      method: 'POST',
      headers: { Accept: 'application/json' },
    });
  } catch {
    // Best-effort — if the request fails we still navigate to login.
  } finally {
    invalidateSessionProbes();
  }
}

/**
 * Sign out: destroy the server session, then route to /login.
 * Shared by the sidebar and command palette so they can't drift — a bare
 * client-side navigate would leave the session cookie alive (security bug).
 */
export function signOut(navigate: (to: string) => void): Promise<void> {
  return logout().finally(() => {
    markSignedOut();
    // The login page says "You signed out." (dogfood 2026-10-19, H1-D18).
    navigate('/login?reason=signed-out');
  });
}

// ── Saved list views (per user, server-held) ────────────────────────────────
//
// These three opt out of the global 401 handoff, because here a 401 is an
// ANSWER, not an expiry: a saved view belongs to a person, and a deployment
// running with API_AUTH_REQUIRED=false has nobody to own one. That is the
// steady state of the demo and of every hermetic instance, so the redirect sent
// Alerts, Investigations, Hunts and Hosts — the four screens that fetch views on
// mount — to a login page nobody could sign in to, while Notifications (which
// fetches none) stayed usable. Refused now surfaces as an ApiError carrying
// {status, reason}; useSavedViews reads it and simply drops the controls.

/** This user's saved views, oldest first — optionally for one screen. */
export function listSavedViews(screen?: SavedViewScreen): Promise<SavedView[]> {
  const qs = screen ? `?screen=${encodeURIComponent(screen)}` : '';
  return request<{ rows: SavedView[] }>(`/me/views${qs}`, { skipLoginRedirect: true }).then(
    (r) => r.rows,
  );
}

/** Save the current filter set under a name. Re-saving a name replaces it. */
export function saveView(
  screen: SavedViewScreen,
  name: string,
  query: SavedViewQuery,
): Promise<SavedView> {
  return post<SavedView>('/me/views', { screen, name, query }, { skipLoginRedirect: true });
}

export function deleteSavedView(id: number): Promise<{ ok: boolean }> {
  return del<{ ok: boolean }>(`/me/views/${id}`, { skipLoginRedirect: true });
}

// ── Dashboard layout (per user, server-held) ─────────────────────────────────
//
// The same 401 contract as the saved views above: a layout belongs to a user
// row, so a deployment with authentication off answers 401, and the console
// keeps the layout in the browser (lib/useDashboardLayout.ts). The opt-out
// keeps that answer from sending the Dashboard to a login page.

/** This user's Dashboard layout. `panels` is null for the shipped layout. */
export function getDashboardLayout(): Promise<DashboardLayoutWire> {
  return request<DashboardLayoutWire>('/me/dashboard-layout', { skipLoginRedirect: true });
}

/** Keep this user's Dashboard layout, replacing the one before. */
export function putDashboardLayout(panels: DashboardLayoutPanel[]): Promise<DashboardLayoutWire> {
  return put<DashboardLayoutWire>('/me/dashboard-layout', { panels }, { skipLoginRedirect: true });
}

/** Reset this user's Dashboard to the shipped layout. */
export function deleteDashboardLayout(): Promise<{ ok: boolean; removed: boolean }> {
  return del<{ ok: boolean; removed: boolean }>('/me/dashboard-layout', {
    skipLoginRedirect: true,
  });
}

// ── Tour state (per user, server-held) ──────────────────────────────────────
//
// The same 401 contract as the Dashboard layout: the state belongs to a user
// row, so a deployment with authentication off answers 401, and the console
// keeps the state in the browser (tours/TourProvider.tsx). The opt-out keeps
// that answer from sending the page to a login form.

/** This user's tour state: the opt-out and the version of each tour seen. The
 *  help menu can start this read when it opens, so a failure is not noted. */
export function getMyTours(): Promise<ToursState> {
  return request<ToursState>('/me/tours', { skipLoginRedirect: true, noteFailure: false });
}

/** Replace this user's tour state whole. */
export function putMyTours(state: ToursState): Promise<ToursState> {
  return put<ToursState>('/me/tours', state, { skipLoginRedirect: true });
}

// ── Leads (hunting release, phase 2) ─────────────────────────────────────────

export interface LeadObservation {
  kind: string;
  summary: string | null;
  occurrences: number;
  /** The time soc-ai wrote or refreshed the row. */
  born_at: string | null;
  first_seen_at: string | null;
  /** The newest document time the observation cites. The live weight decays
   *  from it. Null when the writer had no document time, and absent on an
   *  older server. */
  observed_at?: string | null;
  /** Which source wrote it: profile, catalog, alert, hunt or candidate. */
  source: string;
  /** True when the analytic that wrote it is not live. */
  shadow: boolean;
  /** The label the server wrote for this kind. The server knows the analytic
   *  that wrote the row, so its label wins over the table in lib/kinds.ts.
   *  Absent on a route that sends none. */
  kind_label?: string | null;
  /** The event window of the observation. The list of leads sends the two keys
   *  `first_seen` and `last_seen` alone. Absent from an older server. */
  evidence?: Record<string, unknown> | null;
  /** The query of the observation, which can state its window. */
  rerun_query?: string | null;
}

export interface Lead {
  /** The archive state. Null for a live record. Absent on an older server. */
  archived?: ArchivedState | null;
  id: number;
  status: string;
  formed_at: string | null;
  updated_at: string | null;
  entities: string[][];
  /** The host name of each machine entity that the Hosts data names, keyed
   *  by the stored value. Absent on an older server (review 2 E3). */
  machine_names?: Record<string, string>;
  kinds: string[];
  /** One label per entry in `kinds`, in the same order. Absent on a route that
   *  sends none, and the table in lib/kinds.ts answers instead. */
  kind_labels?: string[];
  weight_at_formation: number;
  scope_count: number;
  hunt_id: string | null;
  /** Recorded in shadow: never surfaced as an action. Shown WITH the flag,
   *  because the whole point of the shadow week is to read them. */
  shadow: boolean;
  /** True when one kind formed the lead by itself, by repeating until its
   *  weight reached 1.0. */
  single_signal: boolean;
  observations: LeadObservation[];
  dismissed_reason?: string | null;
  dismissed_at?: string | null;
  /** The investigation a promoted lead became. Absent on a route that sends
   *  none, and the strip then names the promotion without a link. */
  investigation_id?: string | null;
  /** Whether that investigation is still in the store. A lead kept the id of a
   *  row that had gone, so the link promised a page and landed on "No such
   *  investigation". Absent on a route that sends none, and the surface then
   *  keeps the link it has always shown. */
  investigation_exists?: boolean;
  /** The status of the hunt attached to this lead. A finished hunt is what
   *  turns the lead from Hunting into Hunted. */
  hunt_status?: 'running' | 'complete' | 'error' | 'interrupted' | 'cancelled' | null;
  /** The outcome label of that hunt, in the backend's own words. One example
   *  is "No threat observed \u00b7 visibility gap". */
  hunt_outcome_label?: string | null;
  /** Auto-hunt is on and the loop has not started this lead's hunt yet. The
   *  lead waits on the loop and not on the analyst, so the pill says so.
   *  Absent on a route that sends none, and the lead then reads as New. */
  hunt_queued?: boolean;
  /** Open leads from the last 7 days that share an analytic, an external
   *  address or a technique with this one. Absent on a route that sends none,
   *  and the row then carries no related chip. */
  related_count?: number;
  /** Every hunt on record for this lead, and how many of them found a threat.
   *  The pill read the newest hunt alone. Absent on an older server. */
  hunt_count?: number;
  hunt_threat_count?: number;
  /** How many alerts of the lead have a true positive verdict. Absent on an
   *  older server. */
  true_positive_alerts?: number;
  /** The outcome code of the attached hunt: threats, clean, gap or failed,
   *  no_answer or suspicious, or a verdict outcome. `hunt_outcome_label` is
   *  the words for it. */
  hunt_outcome?: string | null;
  /** What the attached hunt said: the first sentence of its narrative. Empty
   *  for a hunt that did not finish. Absent on an older server. */
  hunt_answer?: string;
  /** What the attached hunt could not check, one sentence for each visibility
   *  gap. Absent on an older server. */
  hunt_not_checked?: string[];
  /** Why the finished hunt did not settle the lead: the code the settle rule
   *  recorded, and the sentence to print. Null when no hold is in force.
   *  Absent on an older server. */
  hold_reason?: string | null;
  hold_sentence?: string | null;
  /** A closed lead only. How many observations joined the lead after the
   *  close, and when the newest did. Absent on an older server. */
  repeats_after_close?: number;
  last_repeat_at?: string | null;
  /** True when the lead formed from backtest replays only. A replay is a
   *  measurement on an alert an analyst already closed, not live evidence. */
  formed_from_backtest?: boolean;
  /** True when soc-ai closed the lead because every finding of its hunt has a
   *  verdict. Absent from an older server. */
  closed_by_hunt_verdicts?: boolean;
  /** The newest hunt of the lead with its outcome, also after a reopen
   *  cleared `hunt_id`. Null for a lead with no hunt on record. Absent from
   *  an older server. */
  newest_hunt?: LeadHunt | null;
  /** True when the lead is open after a close and no hunt is attached since
   *  the reopen. The pill reads "Reopened". Absent from an older server. */
  reopened?: boolean;
  /** True when an analyst dismissed or reopened the lead before. soc-ai then
   *  closes the lead after no hunt: the lead waits on the analyst. The Hunt
   *  again confirm reads it. Absent from an older server. */
  analyst_decides?: boolean;
  /** The investigation of a hunt finding whose verdict the open lead waits
   *  on. The lead page asks "Close the lead on this investigation?", and the
   *  list row asks the same (review 2026-12-05, hunt-f2). The list route
   *  sends it. The detail route sends the findings and the decisions, and
   *  lib/leadWords.ts verdictToDecide reads them. Absent on an older server. */
  verdict_to_decide?: LeadPromotedFinding | null;
  /** The campaign of a lead whose every observation is an alert of an
   *  investigation that the campaign holds. The analyst decides on the
   *  campaign. Null for any other lead. Absent on an older server. */
  campaign?: InvestigationCampaign | null;
}

/** One hunt on a lead, with its answer. The page labelled a hunt by its id
 *  and gave none of its answer. */
export interface LeadHunt {
  id: string;
  status: string;
  outcome: string;
  outcome_label: string;
  threat_findings: number;
  /** The steps the hunt page lists. */
  steps: number;
  elapsed_sec: number;
  started_at: string | null;
  started_by: string;
  /** The first sentence of the narrative. Empty until the hunt completes. */
  answer: string;
  /** One sentence per visibility gap the hunt recorded. */
  not_checked: string[];
  /** Why the hunt stopped or could not run, in one sentence. Empty for any
   *  other hunt. Absent from an older server. */
  cause?: string;
}

/** One open lead that relates to the lead on screen. Computed on read, so the
 *  row carries the reason it was joined rather than a stored edge. */
export interface RelatedLead {
  lead_id: number;
  entities: [string, string][];
  /** The host name of each machine entity, keyed by the stored value. Absent
   *  on an older server. */
  machine_names?: Record<string, string>;
  /** What the two leads share, in the server's words. */
  reason: string;
  formed_at: string | null;
  /** The lead status, for the pill. The related lead is open by definition,
   *  and the pill reads the word the strip reads. */
  status: string;
  /** The status of the hunt on the related lead. The stored status alone
   *  cannot tell a running hunt from a finished one, so the panel read
   *  "In progress" over a lead every other surface read as Hunted. Absent on
   *  a route that sends none. */
  hunt_status?: 'running' | 'complete' | 'error' | 'interrupted' | 'cancelled' | null;
  /** The outcome label of that hunt, in the backend's own words. */
  hunt_outcome_label?: string | null;
  /** The other facts of the pill, as `Lead` holds them, so the panel names a
   *  lead with the words of its own page. Absent on an older server. */
  hunt_outcome?: string | null;
  hunt_answer?: string;
  hunt_threat_count?: number;
  true_positive_alerts?: number;
  hunt_queued?: boolean;
  reopened?: boolean;
  campaign?: InvestigationCampaign | null;
}

/** One observation on the lead detail page, with its live weight. */
export interface LeadObservationDetail extends LeadObservation {
  id: number;
  spec_id: string;
  /** Whether `spec_id` names an analytic this deployment holds. An alert
   *  verdict writes an observation and an alert has no analytic, so the id was
   *  a link to a drawer that could not be read. Absent on a route that sends
   *  none, and the row then keeps the link it has always shown. */
  analytic_exists?: boolean;
  /** The title of that analytic. Null when `spec_id` names none, and absent
   *  from an older server. */
  analytic_title?: string | null;
  weight_now: number;
  birth_weight: number;
  evidence: Record<string, unknown> | null;
  /** The statistic that departed, its value and the value of the baseline it
   *  departed from. Null on a row that predates them, and absent on an older
   *  server. lib/statistics.ts states them in words. */
  statistic?: string | null;
  statistic_value?: number | null;
  baseline_value?: number | null;
  /** Up to 10 document ids the observation cites. */
  document_ids?: string[];
  /** The OQL query that shows the departure again. */
  rerun_query?: string | null;
  /** When an analyst retired the analytic that wrote the row. The row kept
   *  its shadow chip after a reject, and nothing said the analytic was gone. */
  analytic_retired_at?: string | null;
  /** Somebody marked the observation benign. It counts toward no lead, so
   *  `weight_now` is 0. Absent from an older server. */
  dismissed_reason?: string | null;
  dismissed_note?: string | null;
  dismissed_by?: string | null;
  dismissed_at?: string | null;
}

/** The live weight of one type on a lead. One type saturates at `cap`, so a
 *  lead built from one type repeated reads "1.70 of 1.70, saturated" and never
 *  a bare 25. `kind` is the identifier; `kind_label` is the analyst's word. */
export interface LeadKindWeight {
  kind: string;
  kind_label?: string;
  weight: number;
  cap: number;
  saturated: boolean;
}

/** One lead with its timeline, its live weight and its dismissal. */
export interface LeadDetail extends Lead {
  weight_now: number;
  /** The live weight per type. The sum of these is `weight_now`. Absent on a
   *  route that sends none, and the page then shows the total alone. */
  weight_by_kind?: LeadKindWeight[];
  single_signal: boolean;
  dismissed_reason: string | null;
  dismissed_note: string | null;
  dismissed_by: string | null;
  dismissed_at: string | null;
  investigation_id: string | null;
  dismiss_reasons: string[];
  observations: LeadObservationDetail[];
  /** The related leads, newest first. Absent on a route that sends none, and
   *  the page then shows no Related leads panel at all: an empty panel from a
   *  backend that computes nothing reads as "no related lead", which is an
   *  answer the deployment has not given. */
  related?: RelatedLead[];
  /** Every hunt on the lead, newest first, each with its answer. Absent on an
   *  older server, and the page then names the hunt the lead record holds. */
  hunts?: LeadHunt[];
  /** The findings of those hunts that an analyst promoted, newest first,
   *  each with the verdict its investigation reached. */
  promoted_findings?: LeadPromotedFinding[];
  /** The campaign that the lead is part of, with its decision. Absent on an
   *  older server. */
  campaign_context?: LeadCampaignContext | null;
  /** The observations whose investigation matched an authorization. */
  authorized?: LeadAuthorizedPart[];
  /** What the other hunts that read the lead found, newest first. */
  answers?: LeadHuntAnswer[];
}

/** The campaign of a lead, as the top of the lead page states it. */
export interface LeadCampaignContext {
  id: number;
  title: string;
  decision: string | null;
  decided_at: string | null;
  decided_by: string | null;
  /** True when soc-ai closed the lead with the close or the authorization
   *  of its campaign. */
  closed_with_campaign: boolean;
  /** The time of that close. An older server sends none. */
  closed_at?: string | null;
  /** W4: the decision that closed the lead (`closed` or `authorized`), its
   *  analyst, and the newest reopen of the campaign after the close. An
   *  older server sends none. */
  closed_by_decision?: string | null;
  closed_by?: string | null;
  reopened_at?: string | null;
}

/** The observations of a lead whose investigation matched one authorization. */
export interface LeadAuthorizedPart {
  label: string;
  observations: number;
}

/** What one other hunt found for the lead when it read it. */
export interface LeadHuntAnswer {
  hunt_id: string;
  hunt_at: string | null;
  starter: string;
  outcome: HuntAnswerOutcome;
  finding_ordinal: number | null;
  finding_title: string | null;
}

/** One finding of a hunt on the lead that an analyst promoted. The
 *  investigation reached a verdict, and the lead page said nothing of it. */
export interface LeadPromotedFinding {
  investigation_id: string;
  hunt_id: string;
  /** The index of the finding in the hunt report. The page names it F1, F2. */
  finding_ordinal: number;
  finding_title: string;
  promoted_by: string;
  promoted_at: string | null;
  status: string;
  verdict: string | null;
  confidence: number | null;
  /** The other findings of the same hunt that read this investigation, by
   *  0-based ordinal. Absent from an older server. */
  shared_with?: number[];
}

/** Open leads, newest first, each with the observations that formed it. */
/** The status words the leads strip filters on. `closed` covers a dismissal
 *  and a promotion: both are a lead an analyst has finished with.
 *
 *  The spine adds two words that name what the analyst must do rather than
 *  what the record holds. `needs_decision` is a lead with no hunt, or a lead
 *  whose hunt has finished. `in_progress` is a lead whose hunt still runs.
 *  `open_or_hunting` is the open work: the host page counts these.
 *
 *  `fleet_condition` is a stored status: one departure on more hosts than the
 *  span cap. It has its own tab, because it waits on no decision. */
export type LeadStatusFilter =
  | 'open'
  | 'hunting'
  | 'dismissed'
  | 'promoted'
  | 'fleet_condition'
  | 'closed'
  | 'new'
  | 'all'
  | 'needs_decision'
  | 'in_progress'
  | 'open_or_hunting';

/** The filters GET /leads takes beside the status. */
export interface LeadQuery {
  /** Keep the leads that name this entity, under every key of its machine.
   *  The server filters before its row limit, so a host keeps a lead that is
   *  older than the newest 50 of the estate. */
  entity?: string;
  /** The row limit. The server default is 50 and its ceiling is 200. */
  limit?: number;
  /** The window on the newest observation of each lead. Leave both out for
   *  every age. */
  since?: string;
  until?: string;
}

function leadQueryString(status: LeadStatusFilter, query?: LeadQuery): string {
  const p = new URLSearchParams({ status });
  if (query?.entity) p.set('entity', query.entity);
  if (query?.limit) p.set('limit', String(query.limit));
  if (query?.since) p.set('since', query.since);
  if (query?.until) p.set('until', query.until);
  return p.toString();
}

export function getLeads(
  status: LeadStatusFilter = 'open',
  query?: LeadQuery,
  opts?: ListWindowOpts,
): Promise<Lead[]> {
  return request<Lead[]>(withListWindow(`/leads?${leadQueryString(status, query)}`, opts));
}

/** What GET /leads/count answers: the whole match set of one filter. */
export interface LeadCount {
  status: string;
  entity: string | null;
  total: number;
  /** The open and hunting leads among them that an active campaign holds.
   *  Such a lead waits on its campaign. An older server sends none. */
  in_campaign?: number;
  /** The window of the count. Null for a count at any age. */
  since?: string | null;
  until?: string | null;
}

/** The true total for a filter of GET /leads. The list stops at its row
 *  limit, and a heading that counted the rows could never pass 50. */
export function getLeadCount(
  status: LeadStatusFilter = 'open',
  query?: Pick<LeadQuery, 'entity' | 'since' | 'until'>,
): Promise<LeadCount> {
  return request<LeadCount>(`/leads/count?${leadQueryString(status, query)}`);
}

/** What GET /leads/counts answers: the answer of GET /leads/count for each
 *  status, with the same entity and window, from one read. */
export interface LeadCounts {
  entity: string | null;
  since?: string | null;
  until?: string | null;
  counts: Partial<Record<LeadStatusFilter, LeadCount>>;
}

/** The count of every status in one read. The lead tabs sent one count for
 *  each tab, and the server expanded the entity again for each one. */
export function getLeadCounts(
  query?: Pick<LeadQuery, 'entity' | 'since' | 'until'>,
  opts?: ListWindowOpts,
): Promise<LeadCounts> {
  const p = new URLSearchParams();
  if (query?.entity) p.set('entity', query.entity);
  if (query?.since) p.set('since', query.since);
  if (query?.until) p.set('until', query.until);
  const qs = p.toString();
  return request<LeadCounts>(withListWindow(qs ? `/leads/counts?${qs}` : '/leads/counts', opts));
}

/** One lead with its timeline and its live weight. */
export function getLead(id: number): Promise<LeadDetail> {
  return request<LeadDetail>(`/hunts/leads/${id}`);
}

/** What POST /hunts/leads/{id}/hunt answers. `existing` is "true" when the
 *  lead already held a hunt and the route returned that hunt unchanged. */
export interface LeadHuntStarted {
  hunt_id: string;
  existing?: string;
}

/** Start a hunt from the lead. A second call returns the same hunt. */
export function huntLead(id: number): Promise<LeadHuntStarted> {
  return post<LeadHuntStarted>(`/hunts/leads/${id}/hunt`, {}, {
    timeoutMs: RUN_START_TIMEOUT_MS,
    timeoutNote: HUNT_START_NOTE,
  }).then(leadChanged);
}

/** Reopen a dismissed or promoted lead. The lead returns to `open`. */
export function reopenLead(id: number): Promise<LeadDetail> {
  return post<LeadDetail>(`/hunts/leads/${id}/reopen`, {}).then(leadChanged);
}

/** Close the lead with a reason. The reason is required. */
export function dismissLead(id: number, reason: string, note?: string): Promise<LeadDetail> {
  return post<LeadDetail>(`/hunts/leads/${id}/dismiss`, { reason, note: note ?? null }).then(
    leadChanged,
  );
}

/** Start an investigation of the lead's strongest cited evidence. */
export function promoteLead(id: number): Promise<{ investigation_id: string }> {
  return post<{ investigation_id: string }>(`/hunts/leads/${id}/promote`, {}, {
    timeoutMs: RUN_START_TIMEOUT_MS,
    timeoutNote: INVESTIGATION_START_NOTE,
  }).then(leadChanged);
}

/** Close the lead as promoted on the verdict of a promoted hunt finding. The
 *  lead then names that finding's investigation and leaves Needs you. */
export function closeLeadAsPromoted(id: number, investigationId: string): Promise<LeadDetail> {
  return post<LeadDetail>(`/hunts/leads/${id}/close-promoted`, {
    investigation_id: investigationId,
  }).then(leadChanged);
}

/** Keep the lead open over the verdict of a promoted hunt finding. The answer
 *  is recorded, so the lead page does not ask again. */
export function keepLeadOpen(id: number, investigationId: string): Promise<LeadDetail> {
  return post<LeadDetail>(`/hunts/leads/${id}/keep-open`, {
    investigation_id: investigationId,
  }).then(leadChanged);
}

// ── Bulk decisions on leads ──────────────────────────────────────────────────

/** One lead a bulk press wrote. */
export interface LeadBulkDone {
  id: number;
  /** The lead's change token after the write. Undo sends it back as `seen`. */
  updated_at?: string | null;
  /** The hunt the press started on the lead. */
  hunt_id?: string | null;
  /** The dismissal reason the write cleared or restored. */
  previous_reason?: string | null;
}

/** One lead a bulk press skipped or could not write, with the code and the
 *  sentence for the analyst. */
export interface LeadBulkSkip {
  id: number;
  reason: string;
  hint: string;
}

/** What one bulk press did, lead by lead. */
export interface LeadBulkResult {
  action: 'dismiss' | 'reopen' | 'hunt' | 'dismiss_again';
  done: LeadBulkDone[];
  skipped: LeadBulkSkip[];
  failed: LeadBulkSkip[];
  /** The hunt cap of a Hunt press. */
  cap?: number | null;
}

/** The leads of one press. `expected` is the count the confirm named: the
 *  server answers 409 and writes nothing when the ids name another count.
 *  `seen` holds each lead's `updated_at` as the page read it, and the server
 *  skips a lead that changed after that. */
export interface LeadBulkPress {
  ids: number[];
  expected: number;
  seen?: Record<string, string | null>;
}

/** Dismiss every lead of the press with one reason and one optional note. */
export function bulkDismissLeads(
  press: LeadBulkPress,
  reason: string,
  note?: string,
): Promise<LeadBulkResult> {
  return post<LeadBulkResult>('/hunts/leads/bulk-dismiss', {
    ...press,
    reason,
    note: note ?? null,
  }).then(leadChanged);
}

/** Reopen every dismissed lead of the press. The Undo of a bulk dismiss. */
export function bulkReopenLeads(press: LeadBulkPress): Promise<LeadBulkResult> {
  return post<LeadBulkResult>('/hunts/leads/bulk-reopen', press).then(leadChanged);
}

/** Dismiss each lead again with the reason its last reopen cleared. The Undo
 *  of a bulk reopen. */
export function bulkDismissLeadsAgain(press: LeadBulkPress): Promise<LeadBulkResult> {
  return post<LeadBulkResult>('/hunts/leads/bulk-dismiss-again', press).then(leadChanged);
}

/** Start one hunt per lead, at most the cap per press. */
export function bulkHuntLeads(press: LeadBulkPress): Promise<LeadBulkResult> {
  // One press starts its hunts one after another, so its budget is one
  // start budget for each hunt of the cap.
  return post<LeadBulkResult>('/hunts/leads/bulk-hunt', press, {
    timeoutMs: RUN_START_TIMEOUT_MS * 3,
    timeoutNote: HUNT_START_NOTE,
  }).then(leadChanged);
}

/** What the bulk Hunt confirm states: the cap of one press, and how long
 *  hunts on this grid take. `typical_run` is null while the store holds too
 *  few finished hunts. */
export interface LeadBulkHuntPlan {
  cap: number;
  typical_run: { lowMin: number; highMin: number; medianMin: number; samples: number } | null;
}

export function getLeadBulkHuntPlan(): Promise<LeadBulkHuntPlan> {
  return request<LeadBulkHuntPlan>('/leads/bulk-hunt-plan');
}

// ── Lead quality (the rule is instrumented, not moved) ───────────────────────
//
// The lead rule is a threshold, and a threshold nobody measures is a guess
// that hardened into a constant. This block is the measurement: what the rule
// produced per week, and which observation types produced it.
//
// The noise-floor rule the eval work landed applies here too: a threshold
// moves on a week of data, never on a day. The server sends that sentence in
// `note`, so the screen states the rule it is measured against.

/** One week of lead outcomes. `dismissed` is keyed by the reason the analyst
 *  chose, so a week with no dismissal carries an empty object rather than a
 *  row of zeroes for every reason the deployment knows. */
export interface LeadQualityWeek {
  week: string;
  formed: number;
  hunted: number;
  threat: number;
  promoted: number;
  closed_by_hunt: number;
  dismissed: Record<string, number>;
}

/** One set of observation types, and what the leads they formed came to. */
export interface LeadQualityTypes {
  types: string;
  formed: number;
  dismissed: number;
  closed_by_hunt: number;
  threat: number;
}

/** The lead quality block: the weeks, the type pairs, and the two sentences
 *  that say what the rule is and how it may be moved. */
export interface LeadQuality {
  weeks: LeadQualityWeek[];
  by_types: LeadQualityTypes[];
  /** The lead rule in one sentence, from the code that holds the constants. */
  rule: string;
  /** The noise-floor rule, in one sentence. */
  note: string;
}

/** The lead rule's own report, over the last `weeks` weeks. */
export function getLeadQuality(weeks = 4): Promise<LeadQuality> {
  return request<LeadQuality>(`/leads/quality?weeks=${weeks}`);
}

/** Every write on a lead moves the needs-you count. The emit sits here and not
 *  in the caller, so the strip, the lead page and the sidebar all get it. */
function leadChanged<T>(answer: T): T {
  emitNeedsYouChanged();
  return answer;
}


// ── Draft an analytic from a threat finding (merge 5) ────────────────────────
//
// The drafter writes one catalog analytic from the finding and its evidence.
// The server validates it, dry runs it over the last 30 days, and stores it in
// the local tier as a candidate. A candidate never runs until an analyst moves
// it to shadow.

/** The deterministic "would have fired" evidence attached to a drafted analytic. */
export interface AnalyticDryRun {
  ran: boolean;
  hit_count: number;
  sample_ids: string[];
  window_days: number;
  error: string | null;
  /** How many distinct entities of the scope field matched. null when the
   *  dry run did not run. Absent from an older server. */
  entity_count?: number | null;
  /** True when the grid held more entities than it returned. */
  entity_count_is_lower_bound?: boolean;
  /** The scope type of the analytic: host, user, ip and others. */
  scope_kind?: string | null;
}

/** What the generalization check found on a drafted analytic. `pinned` holds
 *  one sentence per clause that names the entity of the one case. */
export interface AnalyticGeneralization {
  pinned: string[];
  retried: boolean;
}

/** One drafted analytic, already stored as a candidate. */
/** The draft in words, for the confirm box. The server sends it on a preview. */
export interface AnalyticDraftReview {
  title: string;
  /** The detection as one sentence. */
  logic: string;
  false_positives: string[];
  /** "Source finding: 0 of 3 documents match. They are older than the 30-day
   *  dry run." null when the check did not run. */
  source: string | null;
  /** "This analytic repeats 2 Suricata rules. They raise alerts already."
   *  null when a clause tests a behaviour of its own. */
  repeats_alerts: string | null;
}

export interface AnalyticDraftResult {
  analytic_id: string;
  spec_yaml: string;
  rationale: string;
  dry_run: AnalyticDryRun;
  status: string;
  /** null when the first draft described a behaviour. Absent from an older server. */
  generalization?: AnalyticGeneralization | null;
  /** The draft in words. Absent from an older server and on a save. */
  review?: AnalyticDraftReview | null;
}

/** Draft a catalog analytic from one threat hunt finding, by ordinal.
 *
 *  `preview` drafts and dry-runs it and stores nothing. `specYaml` stores a
 *  previewed draft with no second model call. Neither stores in one call.
 *  The model call runs past the 20 s default, and the console aborted while
 *  the server committed, so a retry wrote a second candidate. 90 s covers
 *  the model and the two grid reads. */
export function draftAnalytic(
  huntId: string,
  ordinal: number,
  opts: { preview?: boolean; specYaml?: string; retried?: boolean } = {},
): Promise<AnalyticDraftResult & { notes?: string[] }> {
  const body: Record<string, unknown> = { preview: opts.preview ?? false };
  if (opts.specYaml !== undefined) body.spec_yaml = opts.specYaml;
  if (opts.retried !== undefined) body.retried = opts.retried;
  return post<AnalyticDraftResult & { notes?: string[] }>(
    `/hunts/${encodeURIComponent(huntId)}/findings/${ordinal}/draft-analytic`,
    body,
    { timeoutMs: 90_000 },
  );
}

// ── Analytics, shadow hits and observations (merge 4) ──────────────────────
//
// One analytic is one detection logic. The catalog reads two tiers: a shipped
// analytic is a file in the repository, and a local analytic is a row. An
// observation is one thing one analytic noticed about one entity. A shadow hit
// is an observation an analytic in shadow wrote.
//
// These land at the end of the file on purpose. Merge 5 edits the hunt agent
// and the hunt detail screen at the same time, and a shared tail keeps the two
// branches apart.

/** What a shadow analytic can prove about its own hit. The band renders the
 *  summary of this; the drawer renders the parts. `complete` false means the
 *  hit reads "could not run" and `missing` names the part. */
export interface ShadowHitReceipts {
  matched_ids: string[];
  matched_fields: string[];
  dry_run: { window_days: number; fires: number; entities: string[] } | null;
  overlap: Array<{ analytic: string; documents: number }>;
  baseline: Record<string, unknown> | null;
  complete: boolean;
  missing: string[];
}

/** GET /hunts/shadow-hits — one observation an analytic in shadow wrote.
 *  `state` is `hit` only when the receipts are complete. Anything else is
 *  `could_not_run`, which is never hidden and never shown as a hit. */
export interface ShadowHit {
  id: number;
  analytic_id: string;
  analytic_title: string;
  entity_kind: string;
  entity_key: string;
  born_at: string | null;
  /** When the analytic first wrote this observation. `born_at` moves with the
   *  newest sighting, so it answered "how old is this" with the wrong date. */
  first_seen_at?: string | null;
  /** How many times the analytic has written it. Absent on a route that sends
   *  none, and the card then states the time alone. */
  occurrences?: number;
  summary: string | null;
  state: string;
  missing: string[];
  receipts: ShadowHitReceipts | null;
  read: boolean;
  lead_id: number | null;
}

export interface ShadowHits {
  hits: ShadowHit[];
  unread: number;
}

/** GET /hunts/hits — every hit an analytic wrote in the window, live and
 *  shadow, in one list. A live hit is the real signal: its analytic runs, its
 *  hits count and they form leads. A shadow hit is provisional.
 *
 *  `read` is null on a hit recorded live, because such a hit has no read flag.
 *  `read_at` is optional: a server that does not send it makes the card state
 *  the read without an hour rather than invent one. */
export interface AnalyticHit {
  id: number;
  analytic_id: string;
  analytic_title: string;
  /** The status of the analytic now, from the catalog. A hit the sweep
   *  recorded in shadow reads `live` here once an analyst approves it. */
  analytic_status: 'live' | 'shadow' | 'candidate';
  /** True when the sweep recorded the hit while the analytic was in shadow.
   *  This is the flag that picks the half the hit lists under. */
  recorded_in_shadow: boolean;
  /** `shipped` is a file in the release. `local` is a row in this deployment. */
  tier: string;
  entity_kind: string;
  entity_key: string;
  born_at: string | null;
  first_seen_at: string | null;
  occurrences: number;
  summary: string | null;
  /** `hit` only when the receipts are complete. Anything else is
   *  `could_not_run`, which is never hidden and never shown as a hit. */
  state: string;
  missing: string[];
  receipts: ShadowHitReceipts | null;
  read: boolean | null;
  read_at?: string | null;
  lead_id: number | null;
  lead_status: string | null;
  /** The end state of the lead that holds the hit, in the words of the lead
   *  list: "Closed. The lead hunt found no threat." Null for an open lead.
   *  Absent from an older server. */
  lead_label?: string | null;
  document_count: number;
  /** False when the catalog no longer lists the analytic. The hit stays on
   *  the list, and its title opens no drawer. Absent from an older server,
   *  which reads as true. */
  analytic_exists?: boolean;
  /** The document ids the hit cites, at most ten. A live hit carries no
   *  receipts, and these are the documents it counts. */
  document_ids?: string[];
  /** Why the hit formed no lead, in the numbers of the formation rule. Null
   *  on a hit a lead holds and on a hit an analyst marked benign. */
  no_lead_reason?: string | null;
  /** An analyst marked the hit benign: the reason, the hand and the time. */
  dismissed_reason?: string | null;
  dismissed_by?: string | null;
  dismissed_at?: string | null;
  /** The note of the mark. The grid-gap review writes the gap and its hours
   *  here, beside the reason `grid_gap`. Absent from an older server. */
  dismissed_note?: string | null;
  /** The reason soc-ai moved the analytic from live to shadow, while that hold
   *  lasts. Null on any other analytic. Absent from an older server. */
  analytic_held_by_system?: string | null;
}

/** Mark one observation benign with a reason from the dismissal list. The
 *  observation then counts toward no lead. */
export function markObservationBenign(
  id: number,
  reason: string,
  note?: string,
): Promise<{ id: number; dismissed_reason: string; dismissed_by: string }> {
  return post<{ id: number; dismissed_reason: string; dismissed_by: string }>(
    `/hunts/observations/${id}/benign`,
    { reason, note: note ?? null },
  ).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** One count per filter chip. A chip states the number it would show. */
export interface AnalyticHitsCounts {
  all: number;
  unread: number;
  live: number;
  shadow: number;
}

/** The two parts of the hit list, each with its own window. `in_window` is
 *  the hits an analytic saw in the last `days` days. `older_unread` is the
 *  unread shadow hits that no analytic saw in those days: the list holds an
 *  unread shadow hit at any age. Their sum is `counts.all`. */
export interface AnalyticHitsWindow {
  days: number;
  in_window: number;
  older_unread: number;
  /** The start and the end of the window the counts read. `until` is null
   *  when the window ends now. Absent from an older server. */
  since?: string | null;
  until?: string | null;
  /** The three numbers of every surface (lab round 2026-11-22, WI2): the
   *  hits first seen in the window, the hits first seen before it and seen
   *  again in it, and the unread shadow hits at any age. `unit` is "hit".
   *  Absent from an older server. */
  unit?: string;
  new?: number;
  seen_again?: number;
  unread_any_age?: number;
}

/** The hits of one analytic under the filter, counted over the whole list
 *  and not over the page. The block renders one header for each analytic from
 *  this row. `machines` counts the machines the host hits name: two addresses
 *  of one machine are one machine. `accounts` counts the user accounts. */
export interface AnalyticHitGroup {
  analytic_id: string;
  analytic_title: string;
  /** The status of the analytic now. */
  analytic_status: string;
  tier: string;
  analytic_exists: boolean;
  hits: number;
  /** The hits of the group that are new in the window of the list, and the
   *  ones seen again in it. Absent from an older server. */
  new?: number;
  seen_again?: number;
  unread: number;
  machines: number;
  accounts: number;
  newest_at: string | null;
  /** The reason soc-ai moved the analytic from live to shadow, while that
   *  hold lasts. null on any other analytic. Absent from an older server. */
  held_by_system?: string | null;
}

export interface AnalyticHits {
  hits: AnalyticHit[];
  counts: AnalyticHitsCounts;
  /** Absent from an older server. The label then states both windows in
   *  words over the one total. */
  window?: AnalyticHitsWindow;
  /** One group for each analytic, the groups with unread hits first. Absent
   *  from an older server. The block then counts the hits it has read. */
  groups?: AnalyticHitGroup[];
}

/** The four words the hit filter chips read. */
export type AnalyticHitFilter = 'all' | 'unread' | 'live' | 'shadow';

/** What waits on the analyst: unread shadow hits, and leads with no decision. */
export interface NeedsYou {
  unread_shadow_hits: number;
  leads_needing_decision: number;
  /** The leads that wait on a decision: the count the strip and the badge
   *  state. Absent on an older server. */
  decisions?: number;
  /** The unread shadow hits: review work, shown apart in a neutral color.
   *  Absent on an older server. */
  review?: number;
  /** Deprecated: decisions plus review. */
  total: number;
  /** The live "A lead starts its own hunt" setting. Absent on an older server. */
  lead_auto_hunt?: boolean;
}

/** GET /analytics — one analytic with its tier, its status and a week of
 *  outcomes. `status` is one of candidate, shadow, live, retired. */
export interface AnalyticRow {
  id: string;
  title: string;
  level: string;
  evaluator: string;
  scope_kind: string;
  tier: string;
  status: string;
  no_benign_baseline: boolean;
  observations_7d: number;
  leads_7d: number;
  hunted_7d: number;
  dismissed_7d: number;
  shadow_hits_7d: number;
  unread_shadow_hits: number;
  /** The generalization check's sentences on a drafted analytic that names
   *  the entity of its one case. Empty or absent for every other analytic. */
  pinned?: string[];
  /** The reason soc-ai moved this analytic from live to shadow, while that
   *  demotion holds it there. null or absent for every other analytic. */
  held_by_system?: string | null;
  /** The daily hit limit and its counts. null when the file of the analytic
   *  declares no limit. Absent from an older server. */
  daily_limit?: AnalyticDailyLimit | null;
  /** The newest move from live to shadow by soc-ai, on any status. null when
   *  soc-ai never moved the analytic. Absent from an older server. */
  system_move_at?: string | null;
  system_move_why?: string | null;
  /** The three hit counts with their window and their unit. The list reads
   *  7 days and the detail reads 30 days. Absent from an older server. */
  hit_counts?: HitCounts | null;
}

/** The three hit counts of one analytic, by the one rule of every surface.
 *  `new`: first seen in the window. `seen_again`: first seen before the window
 *  and seen again in it. `unread_any_age`: the shadow hits nobody read. */
export interface HitCounts {
  unit: string;
  since: string;
  until: string | null;
  new: number;
  seen_again: number;
  unread_any_age: number;
}

/** The daily hit limit of one analytic. `limit` is the limit in force and
 *  `file_limit` the limit of the YAML file. `set_by` names the analyst who
 *  raised the limit at an approval, while it is in force. `count_24h` counts
 *  the observations the analytic wrote or refreshed in the last 24 hours, by
 *  the rule of the hold. `largest_day_7d` is the largest such count of one
 *  day in the last 7 days. */
export interface AnalyticDailyLimit {
  limit: number;
  file_limit: number;
  set_by: string | null;
  set_at: string | null;
  count_24h: number;
  largest_day_7d: number;
}

export interface AnalyticsList {
  analytics: AnalyticRow[];
  /** One count per status word. A status with no analytics is absent. */
  counts: Record<string, number>;
}

/** One status transition. The receipts an approval was taken on ride on the
 *  row, so "who approved this and why" stays answerable later. */
export interface AnalyticVersion {
  from_status: string | null;
  to_status: string;
  who: string;
  at: string;
  why: string | null;
  has_receipts: boolean;
  /** soc-ai made this change, and no analyst. Absent from an older server. */
  system?: boolean;
  /** The numbers a system demotion was taken on. null on every other row. */
  evidence?: AnalyticDemotionEvidence | null;
  /** The daily hit limit an approval set. null on every other row. Absent
   *  from an older server. */
  daily_limit?: number | null;
}

/** One budget or floor that a live analytic breached. `rule` names which.
 *  The numbers are the ones the hold read from the store. */
export interface AnalyticBreach {
  rule: string;
  hits?: number;
  budget?: number;
  precision?: number;
  floor?: number;
  reached?: number;
  closed_clean?: number;
  decided?: number;
  /** The hours the fire budget read. Under 24 when the analytic went live
   *  again inside the day. */
  window_hours?: number;
  window_start?: string;
  window_end?: string;
  [key: string]: unknown;
}

export interface AnalyticDemotionEvidence {
  breaches?: AnalyticBreach[];
  [key: string]: unknown;
}

/** The outcome ledger of one analytic over one window. Computed on read and
 *  never stored: a retirement taken on a stale figure retires the wrong
 *  analytic. */
export interface AnalyticLedger {
  analytic_id: string;
  since: string;
  /** The hits first seen in the window. */
  observations: number;
  entities: number;
  /** The hits first seen before the window and seen again in it. Absent
   *  from an older server. */
  seen_again?: number;
  unit?: string;
  shadow_hits: number;
  unread_shadow_hits: number;
  leads: number;
  hunted: number;
  promoted: number;
  dismissed: Record<string, number>;
  docs_scanned: number;
  runtime_ms: number;
  sweeps: number;
  /** Prior sweep runs over the window. The cost of a `profile` analytic. */
  profile_runs?: number;
  coverage: Record<string, number>;
}

/** One entity this analytic observed lately, with the lead it fed. */
export interface AnalyticRecentEntity {
  entity: string;
  count: number;
  lead_id: number | null;
  last: string | null;
}

/** GET /analytics/{id} — the drawer's whole payload. */
export interface AnalyticDetail extends AnalyticRow {
  description: string;
  spec_text: string;
  reason: string | null;
  ledger: AnalyticLedger;
  versions: AnalyticVersion[];
  recent: AnalyticRecentEntity[];
  /** When the loop that runs this analytic last ran it. null: never. Absent
   *  from an older backend. */
  last_run_at?: string | null;
  /** The setting of the loop that runs this analytic. */
  runner_enabled?: boolean;
  /** How often that loop runs, in minutes. Absent from an older backend. */
  sweep_interval_minutes?: number | null;
  /** The shadow record of an analytic in shadow. null on any other status.
   *  Absent from an older backend. */
  shadow_since?: string | null;
  /** When the shadow week ends: seven days after the shadow began. */
  shadow_ends_at?: string | null;
  /** Sweeps and hits since the shadow began. */
  shadow_sweeps?: number | null;
  shadow_hits?: number | null;
  /** A hold of the daily hit limit that hits of a grid gap are part of.
   *  null on every other analytic. Absent from an older server. */
  gap_hold?: GridGapHold | null;
}

/** One observation on one entity, from any source. `weight_now` decays with a
 *  48 h half-life and is computed on read. */
export interface EntityObservation {
  id: number;
  kind: string;
  spec_id: string;
  source: string;
  shadow: boolean;
  summary: string | null;
  weight_now: number;
  lead_id: number | null;
  born_at: string | null;
  /** When the row was first written. Absent on a route that sends none, and
   *  the row then states the sweep count alone. */
  first_seen_at?: string | null;
  occurrences: number;
  read: boolean;
  /** The label the server wrote for this kind. Absent on a route that sends
   *  none, and the table in lib/kinds.ts answers instead. */
  kind_label?: string | null;
  /** The statistic that departed, its value and the baseline value. Null on a
   *  row that predates them, and absent on an older server. */
  statistic?: string | null;
  statistic_value?: number | null;
  baseline_value?: number | null;
  /** The triage verdict an alert observation records. Null for any other
   *  source, and absent from an older server. */
  verdict?: string | null;
  /** The first and the last time of the events that the row describes, in UTC.
   *  Both are the newest event when the row states no window. Null when it
   *  names no time, and absent from an older server. */
  event_start?: string | null;
  event_end?: string | null;
}

export interface EntityObservations {
  entity: string;
  days: number;
  observations: EntityObservation[];
  /** The other keys the server joined: the host's strong hostnames, or the
   *  address a name belongs to. Absent from an older server. */
  aliases?: string[];
}

/** Shadow hits, unread first and then newest first. */
export function getShadowHits(limit = 50, opts?: ListWindowOpts): Promise<ShadowHits> {
  return request<ShadowHits>(withListWindow(`/hunts/shadow-hits?limit=${limit}`, opts));
}

/** Every analytic hit of the window. Under `all` the unread shadow hits come
 *  first, then the live hits, then the read shadow hits. `limit` and `offset`
 *  page through that one order. A parameter the caller leaves out is the
 *  server's default. */
export function getAnalyticHits(
  opts: {
    days?: number;
    /** The window of the page. It replaces `days`. */
    since?: string;
    until?: string;
    filter?: AnalyticHitFilter;
    limit?: number;
    offset?: number;
  } = {},
): Promise<AnalyticHits> {
  const query = new URLSearchParams();
  if (opts.days !== undefined) query.set('days', String(opts.days));
  if (opts.since !== undefined) query.set('since', opts.since);
  if (opts.until !== undefined) query.set('until', opts.until);
  if (opts.filter !== undefined) query.set('filter', opts.filter);
  if (opts.limit !== undefined) query.set('limit', String(opts.limit));
  if (opts.offset !== undefined) query.set('offset', String(opts.offset));
  const tail = query.toString();
  return request<AnalyticHits>(`/hunts/hits${tail ? `?${tail}` : ''}`);
}

/** The count the sidebar badge and the Needs-you strip read. */
export function getNeedsYou(): Promise<NeedsYou> {
  return request<NeedsYou>('/hunts/needs-you');
}

/**
 * What waits on the analyst now, part by part (GET /needs-you).
 *
 * The Dashboard tile, the sidebar badges and the bell read this one answer.
 * A part is null when the server could not read it. `unknown` names those
 * parts, and `total` is then the sum of the parts it could read.
 */
export interface NeedsYouCount {
  leads_needing_decision: number | null;
  unread_shadow_hits: number | null;
  untriaged_groups: number | null;
  needs_more_info: number | null;
  pending_actions: number | null;
  /** The active campaigns with no decision. Absent on an older server. */
  campaigns?: number | null;
  /** The parts that wait on a decision, summed by the server: campaigns,
   *  investigations that wait, leads and alert groups, each decision once.
   *  The count every surface states, and the `total` of the Needs you page.
   *  Absent on an older server. */
  decisions?: number;
  /** The unread shadow hits: review work, shown apart in a neutral color.
   *  Null when the server could not read them. Absent on an older server. */
  review?: number | null;
  /** The runs of the Needs you view of the Investigations list, in
   *  `verdict_window`. The Investigations badge states it. Null when the
   *  server could not count them. Absent on an older server. */
  investigations_waiting?: number | null;
  /** Deprecated: decisions plus review. An older console reads it. */
  total: number;
  unknown: string[];
  /** The window of the alert part, in range words ("7d"). */
  alert_window: string;
  /** The window of the two investigation parts ("30d"). */
  verdict_window: string;
  /** True when the grid capped the group list, so the alert part is a floor. */
  alert_floor: boolean;
  /** True when the grid left a part out of the alert read, so the alert part
   *  can be too low. Absent on an older server. */
  alert_incomplete?: boolean;
  /** True when more true positives can wait than soc-ai read, so
   *  `investigations_waiting` and each count that sums it are minimums. Absent
   *  on an older server. */
  investigations_floor?: boolean;
}

/** The needs-you count: every part and the total. */
export function getNeedsYouCount(opts?: ListWindowOpts): Promise<NeedsYouCount> {
  return request<NeedsYouCount>(withListWindow('/needs-you', opts));
}

/** The type of one item of the Needs you list. `alerts` is one item for
 *  every alert group with no verdict. */
export type NeedsYouItemType = 'campaign' | 'investigation' | 'lead' | 'alerts' | 'rule';

/** One item of the Needs you list: what waits, why, since when and where
 *  the analyst decides it. */
export interface NeedsYouItem {
  type: NeedsYouItemType;
  id: string;
  title: string;
  /** Why it waits, in one sentence. */
  detail: string;
  since: string | null;
  href: string;
  /** The stage of a campaign. Null for the other types. */
  stage?: CampaignStage | null;
  /** The activity status of a campaign: open or ended. A campaign on Needs
   *  you has no decision in force, so its state chip reads "Waits". Absent
   *  on an older server and on the other types. */
  campaignStatus?: CampaignStatus | null;
  // The facts of the prepared row. A value that soc-ai does not hold is
  // null. Absent on an older server.
  verdict?: string | null;
  confidence?: number | null;
  impact?: ThreatImpact | null;
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'info' | null;
  /** The reason of the row, one whole sentence with no length limit
   *  (P-08). The server takes an open question only when it has 160 characters
   *  or less. Empty or absent on an older server. */
  reasonShort?: string;
  /** `open` when the reason is an open question. */
  reasonShortLabel?: 'why' | 'open';
  /** The person who owns the alert group, and since when. */
  owner?: string | null;
  ownerSince?: string | null;
  /** The last change of the verdict by a person. */
  verdictChange?: NeedsYouVerdictChange | null;
  /** At most three machines. `machinesMore` counts the rest. */
  machines?: NeedsYouMachine[] | null;
  machinesMore?: number;
  /** The time of the newest event of the item, ISO-8601 UTC. */
  eventAt?: string | null;
  /** Why the item waits, in one sentence. */
  why?: string;
  /** The action that waits, and what it writes. */
  action?: NeedsYouAction | null;
  /** True when the record holds a source and a target, and `machines` names
   *  the source first and the target second. The row then shows the
   *  direction. An older server sends none. */
  machinesDirected?: boolean;
  /** A campaign that opened again: the new facts since the earlier
   *  decision, one line under `why`. Null for any other item. */
  newFacts?: string | null;
}

/** The change of a verdict by a person. */
export interface NeedsYouVerdictChange {
  by: string;
  at: string | null;
  fromVerdict: string | null;
  toVerdict: string;
  reason: string | null;
}

/** One machine of a Needs you item. Each part is null when soc-ai holds none. */
export interface NeedsYouMachine {
  name: string | null;
  address: string | null;
  /** The key of the machine page. Null when soc-ai holds no such machine.
   *  Absent on an older server. */
  machineKey?: string | null;
}

/** The action that waits on a Needs you item: the words of the button and
 *  what the action writes. */
export interface NeedsYouAction {
  label: string;
  writes: string;
}

/** One recommended action that a Needs you row can execute (QU1). The press
 *  goes to `POST /investigations/{investigationId}/actions/{index}/execute`.
 *  `alertCount` is null when the grid decides the count: `alertCountFromScope`
 *  is then true, and the scope route states the count before the press. */
export interface NeedsYouRowAction {
  investigationId: string;
  index: number;
  actionId: string;
  type: 'ack' | 'escalate' | 'comment' | string;
  label: string;
  writes: string;
  target: string | null;
  targetType: string | null;
  alertCount: number | null;
  alertCountFromScope: boolean;
  executable: boolean;
  reason: string | null;
}

export interface NeedsYouItem {
  /** The bottom line of the verdict of an investigation, as its page states
   *  it. Null for the other types. Absent on an older server. */
  headline?: string | null;
  /** The actions that the row can execute. Absent on an older server. */
  actions?: NeedsYouRowAction[];
  /** The part of the queue (QU2): `threat` for a campaign, an investigation
   *  and a lead, `housekeeping` for a rule and the alert groups. */
  part?: 'threat' | 'housekeeping';
  /** `week` when the newest event is at most 7 days old, else `older`. */
  ageGroup?: 'week' | 'older';
  /** True for an investigation that waits by its verdict, with no settled
   *  verdict. The row then offers "Close with no verdict". Absent on an
   *  older server. */
  canCloseNoVerdict?: boolean;
  /** True for a true positive that waits with no step that the console can
   *  write. The row then offers "Mark as handled". Absent on an older
   *  server. */
  canMarkHandled?: boolean;
  /** The authorization of an investigation item: `beyond` for a row that
   *  goes beyond the authorization of its campaign. `label` names the
   *  authorization. Null with no authorization. Absent on an older server
   *  (review 2 B4). */
  authorization?: { beyond: boolean; label: string } | null;
}

export interface NeedsYouItem {
  /** The alerts that one press of the row button of a rule acknowledges:
   *  the count of the plan of the server. Null or absent for the other
   *  types and on an older server. */
  acknowledges?: number | null;
  /** The false positives of a rule with checked evidence on the machines of
   *  a true positive that stands. The row button leaves them out. Absent on
   *  the other types and on an older server. */
  onTruePositive?: number | null;
  /** A rule: the alerts that inherit a false positive of the rule and that
   *  soc-ai leaves open, because a blocklist lists an indicator of the alert
   *  or soc-ai holds no result for one. `why` names the indicators. */
  heldAlerts?: number | null;
}

export interface NeedsYouCount {
  /** The two parts of `decisions` (QU2). Absent on an older server. */
  threat_decisions?: number;
  housekeeping_decisions?: number;
  /** The same count as `housekeeping_decisions`. Absent on an older server. */
  housekeeping?: number;
}

/** The keys of `counts_by_type`: the item types of the bulk verbs. */
export type NeedsYouCountKey = 'investigation' | 'rule' | 'lead' | 'campaign' | 'alert_group';

/** The open false positives whose automatic acknowledge failed, in the window. */
export interface NeedsYouAutoAckFailed {
  alerts: number;
  rules: number;
  first: string | null;
  last: string | null;
}

/** The facts of the section "Rules with open false positives", under the filter. */
export interface NeedsYouRuleFacts {
  rules: number;
  false_positives: number;
  top_rules: number;
  top_share: number;
  /** The open false positives of each hold reason and of each group, under
   *  the window and before the reason filter. */
  reasons: Record<string, number>;
  auto_ack_failed: NeedsYouAutoAckFailed | null;
  /** False when the last health probe found the grid down: the row button
   *  then counts the false positives of the store. Absent on an older server. */
  alerts_known?: boolean;
  /** The held alerts of the rule items. Absent on an older server. */
  held_alerts?: number;
}

/** The items older than `days` days. Null under a time window. */
export interface NeedsYouOlder {
  days: number;
  until: string;
  investigations: number;
  false_positives: number;
}

/** `GET /needs-you/items`: the most important first, at most 200. `total` is the count
 *  that the top bar states: `decisions` of `GET /needs-you`, with each alert
 *  group counted. Each field after `unknown` is absent on an older server. */
export interface NeedsYouItems {
  items: NeedsYouItem[];
  total: number;
  /** Each type that the server could not read. `total` is then a floor.
   *  Absent on an older server. */
  unknown?: NeedsYouItemType[];
  /** More investigations can wait than soc-ai read, so `total` and
   *  `window_total` are minimums. Absent on an older server. */
  total_floor?: boolean;
  /** The items that match the filter of the read. */
  matching?: number;
  /** The same fact for `matching` and for the investigations of
   *  `counts_by_type`. Absent on an older server. */
  matching_floor?: boolean;
  /** The whole of the header under a time window: `total` with the alert
   *  groups of the window in place of the groups of 7 days. `matching` is a
   *  part of it. Null at all time and when the server read no window groups. */
  window_total?: number | null;
  counts_by_type?: Partial<Record<NeedsYouCountKey, number>>;
  rule_facts?: NeedsYouRuleFacts | null;
  older?: NeedsYouOlder | null;
  /** The investigations under the filter that a sweep finished in the last 24
   *  hours. Absent on an older server. */
  sweep_added?: number;
  /** The list read fewer investigations than the filter matches, so
   *  `sweep_added` is a floor. */
  sweep_added_floor?: boolean;
  /** The counts line: the alert groups of the range, as the Alerts list counts
   *  them. Null when the read failed. Absent on an older server. */
  alerts?: NeedsYouAlertCounts | null;
}

/** The alert groups of the range of Needs you (plan 1.7.0-rc2, P-01, P-02). */
export interface NeedsYouAlertCounts {
  /** The preset of the Alerts list, or `custom`. */
  range: '24h' | '3d' | '7d' | '30d' | 'custom' | string;
  /** "Last 7 days". */
  label: string;
  since: string;
  until: string;
  /** The Alerts list with the same range. `&verdict=<key>` filters it. */
  href: string;
  /** The counts hold only the last 30 days of a longer range. */
  capped: boolean;
  /** The grid stopped at its group limit, so each count is a minimum. */
  floor: boolean;
  /** What the grid left out of the read. Each count is then a minimum. */
  incomplete: string | null;
  groups: number;
  events: number;
  /** The groups by verdict. They add up to `groups`. */
  verdicts: Record<string, number>;
}

/** One type of work that soc-ai did by itself (GET /by-itself). */
export interface ByItselfWork {
  type: string;
  /** The newest time of the work: the start of an investigation or a hunt. */
  at: string;
  count: number;
  /** At most five names, the newest first. */
  subjects: string[];
  subjectsTotal: number;
  /** Hunts only: the count of each outcome. */
  endings: Record<string, number>;
  /** How many of `count` are in the archive now. The page of `href` leaves them
   *  out, unless each one is there: the page is then the Archived view. Absent
   *  on an older server. */
  archived?: number;
  /** The page that lists the work. */
  href: string;
}

/** What soc-ai did in a range with no person (plan 1.7.0-rc2, P-03). */
export interface ByItself {
  investigated: number;
  closed: number;
  campaigns: number;
  hunts: number;
  leadsOpened: number;
  leadsClosed: number;
  rows: ByItselfWork[];
  /** The codes of the work that the answer leaves out. */
  unknown: string[];
}

export function getByItself(opts: { since?: string; until?: string }): Promise<ByItself> {
  return request<ByItself>(withListWindow('/by-itself', opts));
}

export function getNeedsYouItems(opts?: ListWindowOpts): Promise<NeedsYouItems> {
  return request<NeedsYouItems>(withListWindow('/needs-you/items', opts));
}

/** Mark one shadow hit read. Opening its receipts is what reads it. */
export function markShadowHitRead(id: number): Promise<{ ok: boolean }> {
  return post<{ ok: boolean }>(`/hunts/shadow-hits/${id}/read`, {}).then((answer) => {
    publishShadowHitsChanged();
    emitNeedsYouChanged();
    return answer;
  });
}

/** Mark every unread shadow hit born at or before `before` read, in one write.
 *  Dismiss all sends the moment it loaded the count. The server records the
 *  act in the audit trail and answers with the number of hits it read. */
/** `expected` is the count the confirm step showed. The server marks nothing
 *  and answers 409 `shadow_hits_changed` when it would mark more. */
export function markAllShadowHitsRead(before: string, expected?: number): Promise<{ read: number }> {
  const body = expected === undefined ? { before } : { before, expected };
  return post<{ read: number }>('/hunts/shadow-hits/read-all', body).then((answer) => {
    publishShadowHitsChanged();
    emitNeedsYouChanged();
    return answer;
  });
}

/** Mark the unread shadow hits of one analytic read, in one write. `before`
 *  is the moment the block loaded its counts, and `expected` is the count on
 *  the button. The server marks nothing and answers 409 `shadow_hits_changed`
 *  when it would mark more. The analytic keeps its status. */
export function markAnalyticShadowHitsRead(
  analyticId: string,
  before: string,
  expected?: number,
): Promise<{ read: number }> {
  const body =
    expected === undefined
      ? { analytic_id: analyticId, before }
      : { analytic_id: analyticId, before, expected };
  return post<{ read: number }>('/hunts/shadow-hits/read-analytic', body).then((answer) => {
    publishShadowHitsChanged();
    emitNeedsYouChanged();
    return answer;
  });
}

/** Every analytic the app lists, with a week of outcomes on each. */
export function getAnalytics(opts?: ListWindowOpts): Promise<AnalyticsList> {
  return request<AnalyticsList>(withListWindow('/analytics', opts));
}

/** One analytic with its ledger, its versions and its recent observations. */
export function getAnalytic(id: string): Promise<AnalyticDetail> {
  return request<AnalyticDetail>(`/analytics/${encodeURIComponent(id)}`);
}

/** Store one local analytic as a candidate. It runs once it is in shadow. */
export function createAnalytic(specText: string): Promise<AnalyticRow> {
  return post<AnalyticRow>('/analytics', { spec_text: specText });
}

/** Move one analytic to a new status. A retirement needs a reason. An analytic
 *  that leaves shadow takes its unread hits with it, so the count changes.
 *  `dailyLimit` sets a new daily hit limit with an approval to live. The
 *  server refuses a limit under the limit of the file. */
export function setAnalyticStatus(
  id: string,
  to: string,
  why?: string,
  dailyLimit?: number,
): Promise<AnalyticRow> {
  return post<AnalyticRow>(`/analytics/${encodeURIComponent(id)}/status`, {
    to,
    why: why ?? null,
    ...(dailyLimit !== undefined ? { daily_limit: dailyLimit } : {}),
  }).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** Every observation on one entity from every source, newest first. */
export function getObservations(
  entity: string,
  days = 7,
  opts?: ListWindowOpts,
): Promise<EntityObservations> {
  return request<EntityObservations>(
    withListWindow(`/hunts/observations?entity=${encodeURIComponent(entity)}&days=${days}`, opts),
  );
}

/** GET /events/{id} — one document from the grid, as the sensor wrote it.
 *  `source` is the raw document body. A 404 carries reason `event_not_found`. */
export interface EventDocument {
  id: string;
  dataset: string | null;
  timestamp: string | null;
  source: Record<string, unknown>;
}

/** The record that cites a document: the observation or the hunt. The server
 *  reads the span of time that the documents of the record can come from. */
export interface EventScope {
  observation?: number | null;
  hunt?: string | null;
}

/** One document by its id. The evidence ids on a hit, a lead and a finding all
 *  read through this, so one id opens the same document everywhere. `at` is a
 *  time near the time of the document, such as the time of the observation or
 *  of the hunt. The grid then searches a window around it and not every shard.
 *  `scope` names the record that cites the document. The server then searches
 *  the whole span of that record (round 3 of review 2026-12-12). */
export function getEvent(
  id: string,
  at?: string | null,
  scope?: EventScope,
): Promise<EventDocument> {
  const params = new URLSearchParams();
  if (at) params.set('at', at);
  if (scope?.observation != null) params.set('observation', String(scope.observation));
  if (scope?.hunt) params.set('hunt', scope.hunt);
  const query = params.toString() ? `?${params.toString()}` : '';
  return request<EventDocument>(`/events/${encodeURIComponent(id)}${query}`);
}

// ── Shadow-hit read events ──────────────────────────────────────────────────
//
// Four surfaces count one unread flag: the band, the bell, the sidebar badge
// and the Dashboard KPI. Each surface polls on its own timer. A hit read in
// the band stayed unread on the other three for up to 60 s, so the app showed
// two different counts of one number. The band publishes the change and every
// other surface reads the count again at once.

type ShadowHitsListener = () => void;

const shadowHitsListeners = new Set<ShadowHitsListener>();

/** Tell every surface that counts unread shadow hits to read the count again. */
export function publishShadowHitsChanged(): void {
  for (const listener of [...shadowHitsListeners]) listener();
}

/** Listen for a change to the unread shadow-hit count. Call the result to stop. */
export function onShadowHitsChanged(listener: ShadowHitsListener): () => void {
  shadowHitsListeners.add(listener);
  return () => {
    shadowHitsListeners.delete(listener);
  };
}

// ── Needs-you events ────────────────────────────────────────────────────────
//
// The sidebar badge and the Needs-you strip count one number: the unread shadow
// hits plus the leads that wait on a decision. A read hit, a hunt on a lead, a
// dismissal, a promotion, a reopen and an analytic that leaves shadow all move
// it. Each surface polls on its own timer, so without this the badge held the
// old count beside a page that had already changed.

const needsYouListeners = new Set<ShadowHitsListener>();

/** Tell every surface that counts what needs the analyst to read it again. */
export function emitNeedsYouChanged(): void {
  for (const listener of [...needsYouListeners]) listener();
}

/** Listen for a change to the needs-you count. Call the result to stop. */
export function onNeedsYouChanged(listener: ShadowHitsListener): () => void {
  needsYouListeners.add(listener);
  return () => {
    needsYouListeners.delete(listener);
  };
}

// ── Health events ───────────────────────────────────────────────────────────
//
// The header pill and the shared system state read GET /health on their own
// timers. A write to Security Onion changes the Security Onion leg at once:
// a refused write opens the record of the server, and a landed write closes
// it. Each answer of such a write tells the readers to read again.

type HealthListener = (suspect: boolean) => void;
const healthListeners = new Set<HealthListener>();

/** Tell every reader of GET /health to read it again. */
export function emitHealthChanged(): void {
  for (const listener of [...healthListeners]) listener(false);
}

/** Tell every reader that a call failed, so soc-ai or the grid can be down. The
 *  server keeps a probe for 15 s, so a healthy answer can be older than the
 *  fault, and the reader asks once more. */
export function emitHealthSuspect(): void {
  for (const listener of [...healthListeners]) listener(true);
}

/** One request for health in this time, for all failed calls of the page. */
const SUSPECT_WAIT_MS = 15_000;
let suspectedAt = 0;

/** A call got no answer, or a 502, 503 or 504. The pill read "connected" for
 *  up to 65 s beside a page whose reads failed (panel of 1.6.2, M12). */
function suspectHealth(): void {
  // abs: a clock that moved back must not hold the wait for longer.
  if (Math.abs(Date.now() - suspectedAt) < SUSPECT_WAIT_MS) return;
  suspectedAt = Date.now();
  emitHealthSuspect();
}

/** Listen for a write or a failed call that can change GET /health. `suspect`
 *  is true for a failed call. Call the result to stop. */
export function onHealthChanged(listener: HealthListener): () => void {
  healthListeners.add(listener);
  return () => {
    healthListeners.delete(listener);
  };
}

// ── Status page: the unattended jobs ────────────────────────────────────────
//
// The Status page lists each job that runs with no operator. Most of them read
// a route that already existed. The two helpers below fill the gaps: the
// dossier sweep's closed health projection had no helper here (Hosts.tsx reads
// it with its own fetch), and the scheduled audit-chain check had no route.

/** The dossier sweep's health, projected for any signed-in caller. The full
 *  sweep record (`getDossierRefreshStatus`) is admin-only. */
export interface DossierSweepHealth {
  running: boolean;
  /** The last finished sweep recorded at least one error. */
  degraded: boolean;
  /** When the last sweep finished. Null when no sweep is on record in this
   *  process. */
  last_run: string | null;
  error_count: number;
  /** The scheduled dossier sweep is on. Absent on an older server. */
  schedule_enabled?: boolean | null;
  /** The hours between two scheduled sweeps. Absent on an older server. */
  schedule_interval_hours?: number | null;
}

export function getDossierSweepHealth(): Promise<DossierSweepHealth> {
  return request<DossierSweepHealth>('/dossiers/sweep-health');
}

/** The scheduled audit-chain check, as its loop last left it. */
export interface AuditVerifySchedule {
  enabled: boolean;
  interval_hours: number;
  window_days: number;
  /** When the loop last ran the check. The loop stamps a clean check and a
   *  check that could not read the index alike. Null until the first
   *  scheduled check of the process. */
  last_run: string | null;
  /** A break is on record. A clean check clears it. A check that could not
   *  read the index leaves it as it was. So `false` means "no break on
   *  record", never "the last check came back clean". */
  broken: boolean;
  broken_since: string | null;
  /** The census sentence the bell shows for the break. */
  detail: string | null;
  /** What the last run found. 'not_checked' = it could not read the audit
   *  index. 'writes_failing' = the window held no record and the audit
   *  writes failed in it, so the check could not call the trail intact.
   *  Null before the first run. Absent on an older server. */
  last_outcome?: 'intact' | 'broken' | 'not_checked' | 'writes_failing' | 'empty' | null;
}

export function getAuditVerifySchedule(): Promise<AuditVerifySchedule> {
  return request<AuditVerifySchedule>('/audit/verify-schedule');
}

// ── Rule decisions ──────────────────────────────────────────────────────────
//
// soc-ai gives a false positive verdict, and a guard holds the automatic
// acknowledge (the rule is high stakes, the confidence is under the limit).
// The alert then stays open on the grid, and no queue held it. A rule decision
// acknowledges the open false positives of one rule at once. The server
// computes the selection, never the console.
//
// The two interfaces below merge into the needs-you types above. A rule item
// and the rule part of the count are additions of this block, so the block
// keeps them together.

/** The rule part of the needs-you count. */
export interface NeedsYouCount {
  /** The rules with one or more open false positives. `decisions` holds
   *  them. Null when the server could not count them. Absent on an older
   *  server. */
  rules_waiting?: number | null;
}

/** The facts of a rule item of the Needs you list. */
export interface NeedsYouItem {
  /** A rule: its open false positives. Absent on the other types. */
  count?: number;
  /** The item of the alert groups under a page window: true when the read
   *  of the window stopped at the group limit of the grid, so `count` is a
   *  floor. Absent or null on every other item. */
  floor?: boolean | null;
  /** A rule: the open false positives of the group `confident`. */
  confident?: number;
  /** A rule: the open false positives of the group `weak`. */
  weak?: number;
  /** A rule: the oldest open event, the start of the span of its events.
   *  `since` is the start of the wait. Null on the other types. Absent on an
   *  older server. */
  oldestEventAt?: string | null;
}

/** The group of an open false positive: `confident` when the evidence guards
 *  passed, `weak` when soc-ai is not sure of the verdict. */
export type RuleDecisionGroupName = 'confident' | 'weak';

/** The decisions of a rule. `standing` also acknowledges each later false
 *  positive of the rule for a period. `leave_open` writes nothing to Security
 *  Onion and takes the rule out of Needs you for the same period. */
export type RuleDecisionChoice = 'acknowledge' | 'standing' | 'leave_open';

/** One rule decision as the server records it. `mute` and `unmute` are
 *  lines of the record of a mute (lab round 2026-11-22, EX2): the history
 *  of a rule lists them, and no decision in force is one. */
export interface RuleDecisionRecord {
  id: string | number;
  decision: RuleDecisionChoice | 'mute' | 'unmute';
  by: string;
  at: string;
  note: string | null;
  state: 'acknowledging' | 'done' | 'failed';
  /** The alerts that the decision acknowledged. */
  alerts: number | null;
  /** The alerts that the grid did not acknowledge. */
  failed: number | null;
  endedAt: string | null;
  endCause: string | null;
  /** The window of an `acknowledge` from a bulk press: the bounds of the
   *  event time, ISO-8601 UTC, and the hold reasons or groups. Null and
   *  empty for a decision on the whole rule. Absent on an older server. */
  since?: string | null;
  until?: string | null;
  reasons?: string[];
  /** The alerts that the decision left open for a feed hit, and the words of
   *  the fact. Absent on an older server. */
  heldFeed?: number;
  heldFeedNote?: string;
  /** The open alerts that the decision left open because the button did not
   *  count them, and the words of the fact. Absent on an older server. */
  notCounted?: number;
  notCountedNote?: string;
}

/** One entry of `GET /rule-decisions`: a record with its rule. */
export interface RuleDecisionListEntry extends Partial<RuleDecisionRecord> {
  id: string | number;
  ruleKey?: string;
  ruleName?: string;
  /** A standing decision: the end of its period. */
  endsAt?: string | null;
  /** A standing decision: the false positives that it acknowledged. */
  acknowledged?: number | null;
}

/** `GET /rule-decisions`: each standing decision in force, and the newest 20
 *  that ended. `leftOpen` lists the rules that an analyst left open. */
export interface RuleDecisionList {
  standing: RuleDecisionListEntry[];
  ended: RuleDecisionListEntry[];
  leftOpen?: RuleDecisionListEntry[];
}

export function getRuleDecisions(opts?: ListWindowOpts): Promise<RuleDecisionList> {
  return request<RuleDecisionList>(withListWindow('/rule-decisions', opts));
}

/** The key of a rule in a path: the rule name as UTF-8 in base64url with no
 *  padding. The server reads the same key. */
export function ruleKeyOf(name: string): string {
  const bytes = new TextEncoder().encode(name);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** The rule name of a key, or null when the key does not decode. */
export function ruleNameOf(key: string): string | null {
  try {
    const b64 = key.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/** The page of the decision on one rule. */
export function ruleDecisionHref(ruleKey: string): string {
  return `/needs-you/rule/${ruleKey}`;
}

/** One hold reason of a group, with its label in words and its count. */
export interface RuleDecisionReason {
  code: string;
  label: string;
  count: number;
}

/** One group of the open false positives of a rule. `sources` and
 *  `destinations` count the machines at each end. */
export interface RuleDecisionGroup {
  count: number;
  reasons: RuleDecisionReason[];
  sources: number | readonly unknown[] | null;
  destinations: number | readonly unknown[] | null;
  firstEvent: string | null;
  lastEvent: string | null;
}

/** One machine of the rule, with the events of the open false positives. */
export interface RuleDecisionMachine {
  key: string | null;
  name: string | null;
  address: string | null;
  role: 'source' | 'destination';
  count: number;
  /** The machine is an end of a true positive of the rule that stands. */
  truePositive?: boolean;
}

/** The events of one UTC day, for each group. */
export interface RuleDecisionDay {
  day: string;
  confident: number;
  weak: number;
}

/** One sample investigation of a group. */
export interface RuleDecisionSample {
  id: string;
  eventAt: string | null;
  src: string | null;
  dst: string | null;
  confidence: number | null;
  /** The one sentence of soc-ai. */
  summary: string | null;
  group: RuleDecisionGroupName;
  /** The hold reason of the sample, as a code of the group reasons. */
  reason: string | null;
}

/** A standing true positive verdict of the rule. */
export interface RuleDecisionTruePositive {
  id: string;
  eventAt: string | null;
  title: string;
}

/** A true positive of another rule that stands on a machine of the open
 *  false positives. */
export interface RuleMachineThreat {
  /** The address or the host name that the record holds. */
  machine: string;
  name: string | null;
  address: string | null;
  /** The role from the Hosts data, in words. */
  role: string | null;
  ruleName: string;
  investigationId: string;
  eventAt: string | null;
}

/** The standing decision in force on a rule. */
export interface RuleDecisionStanding {
  id: string | number;
  by: string;
  at: string;
  endsAt: string;
  /** The false positives that soc-ai acknowledged under the decision. */
  acknowledged: number;
}

/** `GET /rule-decisions/{ruleKey}`: the facts of one rule for its decision. */
export interface RuleDecisionDetail {
  ruleKey: string;
  ruleName: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | null;
  /** When soc-ai last read the state of the alerts on the grid. Null when
   *  it did not read them yet. */
  readAt: string | null;
  /** False when the grid did not answer the last read. */
  gridAnswered: boolean;
  confident: RuleDecisionGroup;
  weak: RuleDecisionGroup;
  /** The top 10 machines. */
  machines: RuleDecisionMachine[];
  histogram: RuleDecisionDay[];
  /** At most 8, each hold reason at least once. */
  samples: RuleDecisionSample[];
  truePositives: RuleDecisionTruePositive[];
  /** The newest true positive of each other rule on each machine of the open
   *  false positives, at most the bound of the server. Shared servers are left
   *  out. Absent from an older server. */
  machineThreats?: RuleMachineThreat[];
  /** The machines of `machineThreats`, before the bound. */
  machineThreatMachines?: number;
  /** The entries of `machineThreats`, before the bound. */
  machineThreatTotal?: number;
  /** The open alerts of the rule on the grid. Null when the grid did not
   *  count them. */
  openAlerts: number | null;
  standing: RuleDecisionStanding | null;
  history: RuleDecisionRecord[];
  canStanding: boolean;
  canStandingWhy: string | null;
  /** The decision `leave_open` in force: the rule is out of Needs you until
   *  `endsAt`. It writes nothing to Security Onion. */
  leftOpen?: { id: string | number; by: string; at: string; endsAt: string } | null;
  /** False when the server refuses `leave_open`, with the reason. */
  canLeaveOpen?: boolean;
  canLeaveOpenWhy?: string | null;
  /** The active mute of the rule. A mute hides the alerts of the rule in
   *  soc-ai and writes nothing to Security Onion. `id` is the override that
   *  `unmuteRule` takes. */
  mute?: { id: number; by: string; at: string | null; reason: string | null } | null;
  investigationsHref: string;
  /** The term of a standing decision in days: the setting
   *  `rule_decision_days`. */
  standingDays?: number;
  /** soc-ai acknowledges the false positives of the rule by itself, from
   *  stored facts. Null when the guard still holds the rule. */
  selfAcknowledging?: RuleDecisionSelfAck | null;
  /** The window of `openAlerts` and of the scan of a decision, in days. */
  openAlertsDays?: number;
  /** What each choice writes, from the plan of the decision. */
  plans?: RuleDecisionPlan[];
  /** False when the grid did not answer: the count of the alerts is unknown. */
  planKnown?: boolean;
  /** The most events that the scan of the grid reads. */
  scanMax?: number;
  /** The open false positives on the machine pair of a true positive of the
   *  rule, by group. The main choice leaves them out. */
  truePositivePairs?: { confident: number; weak: number };
  /** The alerts that inherit a false positive of the rule and that soc-ai
   *  leaves open, at most 50, with their whole count and the sentence that
   *  names the indicators. Absent on an older server. */
  heldAlerts?: RuleHeldAlert[];
  heldAlertsTotal?: number;
  heldAlertsWhy?: string;
}

/** One alert that inherits a false positive and stays open. */
export interface RuleHeldAlert {
  alertId: string;
  eventAt: string | null;
  src: string | null;
  dst: string | null;
  severity: string | null;
  reason: string;
  indicators: string[];
  /** The feeds that list the indicators, and MISP. Absent on an older server. */
  feeds?: string[];
  /** The fact and the step of the analyst, in words. */
  note: string;
  /** The investigation whose verdict the alert inherits. */
  investigationId: string;
}

/** What the press of one choice writes in Security Onion. */
export interface RuleDecisionPlan {
  includeWeak: boolean;
  investigations: number;
  /** The open alerts of the selected investigations. */
  alerts: number;
  /** The open alerts that inherit their verdict. */
  inherit: number;
  /** The alerts of the rule that a verdict of their own keeps open. */
  held: number;
  /** The scan of the grid stopped at its limit. */
  capped: boolean;
  /** The choice also takes the false positives on the machines of a true positive. */
  includeTruePositivePairs?: boolean;
  /** The alerts of `alerts` whose event is older than the window of
   *  `openAlerts`. The write exceeds the count of the grid by this number. */
  older?: number;
  /** The alerts of the rule that the choice leaves open, because a blocklist
   *  or a MISP event lists an indicator. `held` does not count them. Absent
   *  on an older server. */
  heldFeed?: number;
  /** The fact and the way to acknowledge one of them, in words. */
  heldFeedNote?: string;
  /** The alerts of `alerts` and `inherit` by id. The press sends them back,
   *  so it writes no other alert. Absent on an older server. */
  countedAlerts?: string[];
}

/** soc-ai acknowledges the false positives of a rule by itself since a date. */
export interface RuleDecisionSelfAck {
  since: string | null;
  /** The automatic acknowledges since the date. */
  acknowledged: number;
  /** The open false positives that the guard held before the date. */
  before: number;
  /** The fact for the analyst, from the server. */
  sentence: string;
}

export function getRuleDecision(ruleKey: string): Promise<RuleDecisionDetail> {
  return request<RuleDecisionDetail>(`/rule-decisions/${encodeURIComponent(ruleKey)}`);
}

/** Decide on a rule. The server computes the selection again and starts the
 *  acknowledge in the background: the answer is the record, 202, with the
 *  state `acknowledging`. A decision moves the needs-you count. */
export function postRuleDecision(
  ruleKey: string,
  body: {
    decision: RuleDecisionChoice;
    includeWeak: boolean;
    note: string;
    includeTruePositivePairs?: boolean;
    /** The alerts of the plan of the button. The decision writes no other alert. */
    countedAlerts?: string[];
  },
): Promise<RuleDecisionRecord> {
  return post<RuleDecisionRecord>(`/rule-decisions/${encodeURIComponent(ruleKey)}`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** End the standing decision on a rule. With `leave_open` it ends that
 *  decision and no other: the rule waits in Needs you again. */
export function endRuleDecision(
  ruleKey: string,
  decision: 'standing' | 'leave_open' = 'standing',
): Promise<RuleDecisionRecord> {
  const body = decision === 'leave_open' ? { decision } : {};
  return post<RuleDecisionRecord>(`/rule-decisions/${encodeURIComponent(ruleKey)}/end`, body).then((answer) => {
    emitNeedsYouChanged();
    return answer;
  });
}

/** `ruleDecision` of an investigation: set when the investigation is an open
 *  false positive. The card of its Acknowledge links the rule page. */
export interface InvestigationRuleDecision {
  /** The page of the rule decision. */
  href: string;
  /** The open false positives of the rule. */
  count: number;
  /** The group of this investigation. */
  group: RuleDecisionGroupName;
}

/** The receipt of an acknowledge that a rule decision wrote, on the action of
 *  an investigation. */
export interface RuleDecisionReceipt {
  /** The id of the rule decision. */
  id: string | number;
  /** The time of the rule decision. */
  at: string | null;
  /** The page of the rule decision. */
  href: string | null;
}

/** One object of the activity of an investigation, a lead or a hunt
 *  (lab round 2026-11-22, W1). `relation` is the code of an exact link, and
 *  `sentence` states it. `verdict` and `confidence` belong to an
 *  investigation, `outcome` to a lead or a hunt. `superseded` is true for an
 *  investigation that a newer investigation of the same alert or finding
 *  replaces. */
export interface RelatedObject {
  type: 'investigation' | 'lead' | 'hunt';
  id: string;
  href: string;
  title: string;
  verdict: string | null;
  confidence: number | null;
  outcome: string | null;
  eventAt: string | null;
  relation: string;
  sentence: string;
  superseded: boolean;
}

/** The related objects of one object, the worst verdict first, at most 25.
 *  `more` counts the rest. `verdicts` holds the distinct current verdicts of
 *  the set, the object itself included, worst first. */
export interface RelatedActivity {
  items: RelatedObject[];
  more: number;
  verdicts: string[];
  worstVerdict: string | null;
  verdictsDiffer: boolean;
}

/** The related facts of an investigation item of the Needs you list. Null on
 *  the other items and when the server could not read them. Absent on an
 *  older server. */
export interface NeedsYouItem {
  relatedCount?: number | null;
  verdictsDiffer?: boolean | null;
  /** The related verdicts that differ from the verdict of the item. */
  differingVerdicts?: number | null;
  /** Equal for the items of one related set. */
  relatedGroupId?: string | null;
}

/**
 * The GET and POST helpers of this file, for a client file of its own: the
 * bulk calls (`lib/bulkApi.ts`), the chat cards and the notifications. A
 * new client call goes in the file of its lane, and the error, the timeout
 * and the login handoff stay the same for every call.
 */
export { request as apiRequest, post as apiPost };
