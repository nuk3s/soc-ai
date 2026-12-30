// The client of the bulk verbs: one server path for every bulk press.
//
// `previewBulk` freezes a selection or a filter on the server and returns a
// one-time token with the plan of each verb. `executeBulk` presses one verb
// with that token. The bulk bar of each list, "select all that match the
// filter" and the chat card all use this pair. The wire is snake case, as the
// server writes it.

import { apiPost, apiRequest } from './api';

export type ItemType =
  | 'investigation'
  | 'rule'
  | 'lead'
  | 'campaign'
  | 'alert_group'
  | 'hunt'
  | 'notification';

export type Verb = 'acknowledge' | 'dismiss' | 'archive' | 'restore';

export type BulkScope =
  | 'needs_you'
  | 'investigations'
  | 'alerts'
  | 'campaigns'
  | 'hunts'
  | 'leads'
  | 'notifications';

/** One selected record. `seen` is the state that the page showed. The server
 *  skips a record that changed after the page loaded. */
export interface BulkTarget {
  type: ItemType;
  id: string;
  seen?: string;
}

/** The filter of a page, for "select all that match the filter". The times
 *  are ISO with a zone. `older_than_days` is the preset "older than N days",
 *  and `newer_than_minutes` is a span preset such as "last 24 hours": the
 *  server turns each into an absolute bound at the preview. A page spreads
 *  `usePageWindow(...).bulkWindow` into the filter. */
export interface BulkFilter {
  types?: ItemType[];
  since?: string | null;
  until?: string | null;
  older_than_days?: number | null;
  newer_than_minutes?: number | null;
  reasons?: string[];
  verdicts?: string[];
  rules?: string[];
  q?: string | null;
  severity?: string[];
  archived?: boolean;
}

export interface BulkSkip {
  reason: string;
  count: number;
}

/** What one verb does to the frozen targets. */
export interface BulkPlan {
  verb: Verb;
  applies: number;
  alerts: number | null;
  /** The alerts that matched before the cap of the press. Set when the cap
   *  cut the alerts. Absent on an older server. */
  alerts_total?: number | null;
  /** The alerts of an Acknowledge that are high or critical, or a malware or
   *  exploit alert. Absent when the plan does not know it. */
  high_alerts?: number | null;
  /** False when the plan holds such alerts and cannot state how many the
   *  press writes. Absent on an older server. */
  high_alerts_known?: boolean;
  /** The false positives with checked evidence that an Acknowledge of rules
   *  leaves out: they are on the machines of a true positive that stands. */
  on_true_positive?: number | null;
  /** The alerts that an Acknowledge of rules leaves open for a
   *  blocklist or a MISP hit. Absent on an older server. */
  held_feed?: number | null;
  alerts_known: boolean;
  writes_so: boolean;
  can_undo: boolean;
  skips: BulkSkip[];
  options: Record<string, unknown>;
  /** The targets that the verb changes, for each type. The effect line states
   *  the effect of each type from it. Absent on an older server. */
  by_type?: Partial<Record<ItemType, number>>;
}

export interface BulkSample {
  type: ItemType;
  id: string;
  title: string;
  event_at: string | null;
}

/** The frozen scope. `count` is at most `cap`. `total` counts the records that
 *  matched before the cap. */
export interface BulkPreview {
  proposal_id: number;
  token: string;
  expires_at: string;
  count: number;
  total: number;
  cap: number;
  by_type: Partial<Record<ItemType, number>>;
  digest: string;
  sample: BulkSample[];
  plans: BulkPlan[];
}

export interface BulkItem {
  type: ItemType;
  id: string;
  reason?: string | null;
  hint?: string | null;
}

export type BulkPressState = 'running' | 'done' | 'partial' | 'failed' | 'stopped';

/** One press: its state, its counts and the records that it left. */
export interface BulkPress {
  press_id: number;
  state: BulkPressState;
  verb: string;
  by: string;
  at: string;
  reason: string;
  note: string;
  /** The reason of the leads of a Dismiss that holds leads and other items.
   *  Null for each other press. Absent on an older server. */
  lead_reason?: string | null;
  done: number;
  skipped: BulkItem[];
  failed: BulkItem[];
  held_back: number;
  unconfirmed: number;
  cause: string | null;
  /** With the cause "grid": true when Security Onion answered the write with
   *  an error. Absent from an older server. */
  cause_answered?: boolean;
  remaining: number;
  count: number;
  total: number;
  /** The alerts of an Acknowledge that the grid holds acknowledged. */
  alerts: number;
  /** The alerts of an Acknowledge whose write did not land. The four parts
   *  add up to ``alerts_planned`` when the press ended. Absent on an older
   *  server. Null for a press whose parts the server cannot state: a press
   *  that the release before stored, or a press whose rest of the plan holds
   *  alerts with no write and alerts of a decision that still writes. The
   *  line of the press then states items. */
  alerts_failed?: number | null;
  /** The alerts whose write got no answer that no read could settle, and the
   *  alerts of a rule decision that still writes. */
  alerts_unconfirmed?: number | null;
  /** The alerts that got no write: after a stop, or never reached. */
  alerts_no_write?: number | null;
  alerts_planned: number | null;
  /** The part of `alerts` of each rule, for an Acknowledge of two or more
   *  rules. `id` is the rule name. Absent on an older server. */
  rule_alerts?: { id: string; alerts: number }[];
  /** The alerts of rules that the press left open for a feed hit, and the
   *  words of the fact. Absent on an older server. */
  held_feed?: number;
  held_feed_note?: string;
  /** The open alerts of rules that the press left open because its plan did
   *  not count them, and the words of the fact. Absent on an older server. */
  not_counted?: number;
  not_counted_note?: string;
  /** True when a part of the grid did not answer the read of an alert group,
   *  and the words of the fact. The state is then never `done`. A skipped group
   *  states the fact in its hint. Absent on an older server. */
  read_incomplete?: boolean;
  read_incomplete_note?: string;
  can_undo: boolean;
  undo_of: number | null;
  undone_at: string | null;
  undone_by: string | null;
}

export interface BulkPressList {
  rows: BulkPress[];
}

export interface BulkPreviewRequest {
  scope: BulkScope | string;
  ids?: BulkTarget[];
  filter?: BulkFilter;
}

export interface BulkExecuteRequest {
  token: string;
  verb: Verb;
  expected: number;
  reason?: string;
  note?: string;
  options?: Record<string, unknown>;
}

// A preview of 2,000 records and a press of 500 run in the request.
const BULK_TIMEOUT_MS = 60_000;

/** Freeze a selection or a filter. Send exactly one of `ids` and `filter`. */
export function previewBulk(req: BulkPreviewRequest): Promise<BulkPreview> {
  return apiPost<BulkPreview>('/bulk/preview', req, { timeoutMs: BULK_TIMEOUT_MS });
}

/** Press one verb. The answer is the press: done (200) or running (202). */
export function executeBulk(req: BulkExecuteRequest): Promise<BulkPress> {
  return apiPost<BulkPress>('/bulk/execute', req, {
    timeoutMs: BULK_TIMEOUT_MS,
    healthAfter: req.verb === 'acknowledge',
  });
}

/** One press with its progress. */
export function getBulkPress(id: number): Promise<BulkPress> {
  return apiRequest<BulkPress>(`/bulk/presses/${id}`);
}

/** Reverse a press. An Acknowledge press has no undo: the server answers 409. */
export function undoBulkPress(id: number): Promise<BulkPress> {
  return apiPost<BulkPress>(`/bulk/presses/${id}/undo`, {}, { timeoutMs: BULK_TIMEOUT_MS });
}

/** Stop a press that works in the background. */
export function stopBulkPress(id: number): Promise<BulkPress> {
  return apiPost<BulkPress>(`/bulk/presses/${id}/stop`, {});
}

/** The presses, newest first. */
export function listBulkPresses(
  q: { since?: string; until?: string; limit?: number } = {},
): Promise<BulkPressList> {
  const p = new URLSearchParams();
  if (q.since) p.set('since', q.since);
  if (q.until) p.set('until', q.until);
  if (q.limit != null) p.set('limit', String(q.limit));
  const qs = p.toString();
  return apiRequest<BulkPressList>(`/bulk/presses${qs ? `?${qs}` : ''}`);
}
