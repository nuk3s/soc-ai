// The dismissal of notifications. Notifications are derived fresh from live
// state on every fetch, and each row has a stable id (`inv:<id>`,
// `dep-down:<name>:<time>`). A dismissal is server state for each operator
// (table notification_states, migration 0080): it goes through the bulk press
// (`previewBulk` then `executeBulk`, the verb `dismiss`), so it follows the
// operator to each browser and hides the row from no other operator.
//
// The browser kept the dismissals in local storage before. On the first load
// of a page this module sends those ids to the server once and then drops the
// two keys. The module also hides a dismissed row at once, for the life of
// the page: GET /notifications leaves out the dismissed rows from the next
// read.

import { ApiError, emitNeedsYouChanged, markAllShadowHitsRead, type NeedsYouCount, type NotificationList } from './api';
import { sendUnlessDemo } from './adminRead';
import {
  executeBulk,
  previewBulk,
  undoBulkPress,
  type BulkFilter,
  type BulkPress,
  type BulkPreview,
} from './bulkApi';
import type { PageWindow } from './timeRange';
import { OUTCOME_LABELS, TONE, humanize, outcomeMeta } from './labels';
import { VERDICT } from './verdictTokens';
import type { Notification, Verdict } from './types';

const KEY = 'soc-ai:dismissed-notifications';

/** The moment of the last Dismiss all, as ISO-8601. Every dismissible row at or
 *  before it is hidden, the rows the list never loaded too. */
const CLEARED_AT_KEY = 'soc-ai:notifications-cleared-at';

/** Broadcast when the dismissed set changes so cross-component listeners (the
 * Topbar bell, the Notifications pane) can re-read immediately instead of
 * waiting out their poll interval — otherwise "Clear all" leaves a stale count
 * on the bell for up to 15s. */
export const NOTIFICATIONS_DISMISSED_EVENT = 'soc-ai:notifications-dismissed';

// ── The hide of this page ──────────────────────────────────────────────────
//
// The ids that this page dismissed, the moment of its last Dismiss all and
// the presses that it made. The server holds the dismissals. This memory
// hides a row at once, before the next read of the list leaves it out.
interface HiddenWindow {
  since: number;
  until: number;
}

/** What one press of "Dismiss all in this window" hid on this page: the
 *  window, and the ids on screen that were not hidden before. Its Undo takes
 *  them back. */
interface PressHide {
  window: HiddenWindow | null;
  ids: string[];
}

const memory = {
  hidden: new Set<string>(),
  clearedAt: null as string | null,
  windows: [] as HiddenWindow[],
  presses: [] as number[],
  pressHides: new Map<number, PressHide>(),
  migrated: false,
};

// The mark of the memory above in the local storage of the browser. A clear
// of the site data drops the mark, and the memory then starts again with it.
// The mark holds a random token and no dismissal.
const PAGE_MARK_KEY = 'soc-ai:notifications-page-mark';
let pageMark: string | null = null;

/** The hide of this page, after the check of its mark. */
function pageHide(): typeof memory {
  let mark: string | null = null;
  try {
    mark = localStorage.getItem(PAGE_MARK_KEY);
  } catch {
    return memory;
  }
  if (pageMark !== null && mark === pageMark) return memory;
  if (pageMark !== null) resetNotificationSession();
  pageMark = Math.random().toString(36).slice(2);
  try {
    localStorage.setItem(PAGE_MARK_KEY, pageMark);
  } catch {
    // Storage can be blocked. The memory then lives for the page.
  }
  return memory;
}

/** Forget the hide of this page. Tests call it between cases. */
export function resetNotificationSession(): void {
  memory.hidden.clear();
  memory.clearedAt = null;
  memory.windows = [];
  memory.presses = [];
  memory.pressHides.clear();
  memory.migrated = false;
}

/** The ids that local storage still holds, before the move to the server. */
function legacyIds(): string[] {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) || '[]') as unknown;
    return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

function legacyClearedAt(): string | null {
  try {
    const raw = localStorage.getItem(CLEARED_AT_KEY);
    return raw && !Number.isNaN(Date.parse(raw)) ? raw : null;
  } catch {
    return null;
  }
}

/** `reread` says that the press hid no row itself, so a list has to read the
 *  server again. The bell reads it on each event. */
function announce(reread = false): void {
  if (typeof window === 'undefined') return;
  window.dispatchEvent(new CustomEvent(NOTIFICATIONS_DISMISSED_EVENT, { detail: { reread } }));
}

/** The ids that this page hides: the dismissals of this page, and the ids that
 *  local storage holds until their move to the server. */
export function getDismissed(): Set<string> {
  return new Set([...legacyIds(), ...pageHide().hidden]);
}

/**
 * Dismiss the notifications of `ids` for the operator, on the server.
 *
 * The press is one bulk press: a preview freezes the ids, and the execute
 * dismisses them with the count of the preview. The server skips an id that
 * the operator dismissed before. The rows hide at once on this page.
 * Resolves with the press, or null when no id applies.
 */
export async function dismissNotifications(ids: string[]): Promise<BulkPress | null> {
  const wanted = Array.from(new Set(ids.filter(Boolean)));
  if (wanted.length === 0) return null;
  // The demo refuses the POST. The demo role sends none (cloud review 1, D2).
  const preview = await sendUnlessDemo(() =>
    previewBulk({
      scope: 'notifications',
      ids: wanted.map((id) => ({ type: 'notification' as const, id })),
    }),
  );
  const press = await pressDismiss(preview);
  for (const id of wanted) pageHide().hidden.add(id);
  announce();
  emitNeedsYouChanged();
  return press;
}

/** The preview of "Dismiss all in this window": the frozen rows of the
 *  window on the server, and the bounds that the preview froze. */
export interface WindowDismissPreview {
  preview: BulkPreview;
  since: string;
  until: string | null;
  /** The moment of the preview, as epoch milliseconds. */
  at: number;
}

/** The rows of the window that a press dismisses: `applies` of the plan, or 0. */
export function windowDismissCount(frozen: WindowDismissPreview | null): number {
  // An answer with no plans counts 0: the button then goes, and the page stays up.
  const plans: unknown = frozen?.preview?.plans;
  if (!Array.isArray(plans)) return 0;
  return (plans as BulkPreview['plans']).find((p) => p.verb === 'dismiss')?.applies ?? 0;
}

/**
 * Freeze the notifications of a page window on the server.
 *
 * The control of "Dismiss all N in this window" reads N from this preview,
 * and the press takes its token. The label then states the count of the
 * press: the rows of the window that the list did not load count, and the
 * rows that the operator dismissed before do not. `onLoad` is true for a
 * preview that no press asked for: the demo sends none.
 */
export async function previewWindowDismiss(win: PageWindow, onLoad = false): Promise<WindowDismissPreview> {
  const at = Date.now();
  const bounds = win.bounds();
  const until = bounds.until ?? null;
  const filter: BulkFilter = { types: ['notification'], since: bounds.since, until };
  // The demo refuses the POST. The demo role sends none (cloud review 1, D2).
  const preview = await sendUnlessDemo(() => previewBulk({ scope: 'notifications', filter }), onLoad);
  return { preview, since: bounds.since, until, at };
}

/** A token that lives for less than this is not pressed: the press previews again. */
const TOKEN_MARGIN_MS = 10_000;

function tokenLive(frozen: WindowDismissPreview): boolean {
  const ends = Date.parse(frozen.preview.expires_at);
  return Number.isNaN(ends) || ends - Date.now() > TOKEN_MARGIN_MS;
}

/**
 * Dismiss every notification of a page window for the operator, on the server.
 *
 * `shown` names the dismissible rows on screen: they hide at once by id.
 * `frozen` is the preview whose count the button states. The press takes its
 * token, so it dismisses the rows that the label counted. With no preview, or
 * with a token near its end, the press previews the window again. The rows of
 * the window hide at once on this page, and the Undo of the press
 * (`undoDismissPress`) takes the hide back. Resolves with the press, or null
 * when no row of the window applies.
 *
 * `cut` says that the server left rows of the window out of the preview, and
 * null says that nobody knows yet (`windowCut`). The press then leaves rows of
 * the window, and a row on screen can be one of them. So the page hides no row
 * itself: the read after the press leaves out what the server dismissed.
 */
export async function dismissAllInWindow(
  win: PageWindow,
  shown: ReadonlyArray<string> = [],
  frozen?: WindowDismissPreview | null,
  cut: boolean | null = false,
): Promise<BulkPress | null> {
  const use = frozen && tokenLive(frozen) ? frozen : await previewWindowDismiss(win);
  const press = await pressDismiss(use.preview);
  const whole = cut === false;
  const window: HiddenWindow | null = whole
    ? { since: Date.parse(use.since), until: use.until ? Date.parse(use.until) : use.at }
    : null;
  if (window) pageHide().windows.push(window);
  // A row with no moment states a condition now. The press took the rows of
  // the list on screen, so they hide by id.
  const ids: string[] = [];
  for (const id of whole ? shown : []) {
    if (pageHide().hidden.has(id)) continue;
    pageHide().hidden.add(id);
    ids.push(id);
  }
  if (press) pageHide().pressHides.set(press.press_id, { window, ids });
  announce(!whole);
  emitNeedsYouChanged();
  return press;
}

/**
 * Undo a press of "Dismiss all in this window".
 *
 * The server restores the dismissals of the press. This page then takes back
 * the hide of the press, the window and the ids, so the rows show on the next
 * read. The Undo restored the rows on the server, and the page and the bell
 * kept them hidden until a reload (review of lane D, finding 1). A failed undo
 * keeps the hide and rejects.
 */
export async function undoDismissPress(pressId: number): Promise<BulkPress> {
  const undo = await undoBulkPress(pressId);
  const own = pageHide().pressHides.get(pressId);
  if (own) {
    pageHide().windows = pageHide().windows.filter((w) => w !== own.window);
    for (const id of own.ids) pageHide().hidden.delete(id);
    pageHide().pressHides.delete(pressId);
  }
  pageHide().presses = pageHide().presses.filter((p) => p !== pressId);
  // The list of another view can lack the rows of a press on a cut window: that
  // press hid none here, so the list has to read them again.
  announce(true);
  emitNeedsYouChanged();
  return undo;
}

async function pressDismiss(preview: Awaited<ReturnType<typeof previewBulk>>): Promise<BulkPress | null> {
  const plan = preview.plans.find((p) => p.verb === 'dismiss');
  if (!plan || plan.applies === 0) return null;
  const press = await executeBulk({ token: preview.token, verb: 'dismiss', expected: plan.applies });
  pageHide().presses.push(press.press_id);
  return press;
}

/**
 * Send the dismissals that local storage holds to the server, once, and drop
 * the two keys. The rows stay hidden on this page meanwhile. A refusal of the
 * server drops the keys too: a demo refuses each press, and the keys would
 * ask on each load. A failed call keeps them for the next load.
 */
export async function migrateLocalDismissals(): Promise<void> {
  if (pageHide().migrated) return;
  pageHide().migrated = true;
  const ids = legacyIds();
  const clearedAt = legacyClearedAt();
  if (ids.length === 0 && !clearedAt) return;
  for (const id of ids) pageHide().hidden.add(id);
  if (clearedAt) pageHide().clearedAt = maxMoment(pageHide().clearedAt, clearedAt);
  try {
    if (ids.length > 0) await dismissNotifications(ids);
    if (clearedAt) {
      const preview = await previewBulk({
        scope: 'notifications',
        filter: { types: ['notification'], until: clearedAt },
      });
      await pressDismiss(preview);
    }
  } catch (e) {
    if (!(e instanceof ApiError) || e.status >= 500) {
      pageHide().migrated = false;
      return;
    }
  }
  try {
    localStorage.removeItem(KEY);
    localStorage.removeItem(CLEARED_AT_KEY);
  } catch {
    // Storage can be blocked. The keys then stay, and the next load sends them again.
  }
}

function maxMoment(a: string | null, b: string): string {
  return a && Date.parse(a) >= Date.parse(b) ? a : b;
}

/** Hide one notification now, and dismiss it on the server. */
export function dismissNotification(id: string): void {
  dismissMany([id]);
}

/**
 * Hide several notifications now, and dismiss them on the server.
 *
 * The rows hide at once on every surface of this page. A failed server write
 * leaves the rows hidden on this page only: the next load shows them again.
 */
export function dismissMany(ids: string[]): void {
  if (ids.length === 0) return;
  for (const id of ids) pageHide().hidden.add(id);
  announce();
  void dismissNotifications(ids).catch(() => {
    // The write failed. The rows stay hidden on this page, and the next load
    // shows them again.
  });
}

/** Notification titles arrive from the API with the raw verdict enum baked in
 * (`Verdict false_positive: <rule>`). Swap the enum for its human label so the
 * bell and pane read like the rest of the UI. Non-verdict titles pass through
 * unchanged. */
export function formatNotificationTitle(title: string): string {
  const m = title.match(/^Verdict ([a-z_]+): ([\s\S]*)$/);
  if (!m) return title;
  const meta = VERDICT[m[1] as Verdict];
  if (!meta) return title;
  return `${meta.label}: ${m[2]}`;
}

/** The title of a row with its outcome chip. A hunt title of the server
 *  states the outcome in words, "Hunt finished: suspicious. Lead 23 hunt",
 *  and the chip beside it states the same outcome: the row said it twice
 *  (walk 3 2026-12-06, decide-x12). With a chip, the words of the outcome
 *  go. A title with a count, "Hunt finished, 2 threat findings: X", holds
 *  more than the chip and stays whole. */
export function notificationTitleWords(title: string, outcome: string | null | undefined): string {
  const words = formatNotificationTitle(title);
  if (!huntOutcomeChip(outcome)) return words;
  const m = words.match(/^Hunt finished: [^.:]+\. ([\s\S]+)$/);
  return m ? `Hunt finished. ${m[1]}` : words;
}

/**
 * The row's relative time, as a phrase.
 *
 * The API sends a bare magnitude ('3m', '2h', '5d') — except under a minute,
 * where it sends the WORD "now". Appending " ago" unconditionally therefore
 * printed "now ago" on every fresh notification, which on a screen about what
 * just happened is most of them. The Topbar bell fixed that inline (F61) and
 * the pane kept the wart, so the same row read two ways depending on where you
 * looked at it; both surfaces call this now. An absent timestamp returns null
 * so callers render nothing rather than a lone "ago".
 */
export function formatNotificationWhen(when: string | null | undefined): string | null {
  if (!when) return null;
  return when === 'now' ? 'now' : `${when} ago`;
}

// ── What produced this notification ────────────────────────────────────────

/** Which part of the app raised the item. */
export type NotificationKind = 'system' | 'host' | 'campaign' | 'investigation' | 'hunting';

/**
 * The kinds in the order /notifications itself emits them: standing conditions
 * first (a down dependency, a dossier disagreement), then work. The pane's
 * preset chips and its group headers both read this, so the two can never
 * disagree about what a kind is called or where it sits.
 *
 * "Hunts" holds shadow hits, leads and finished hunts, as the Hunts page does.
 * The label was "Hunting", and each other type has the name of its menu page
 * (dogfood 2026-12-25, SS-36). Shadow hits and leads
 * used to fall to "System" on the chips while their heading said HUNTING, so
 * the chip and the heading named one row two ways (D7, RD7).
 */
export const NOTIFICATION_KINDS: ReadonlyArray<{ id: NotificationKind; label: string }> = [
  { id: 'system', label: 'System' },
  { id: 'host', label: 'Hosts' },
  // One row for each change of a campaign: formed, a new stage, a new
  // machine, a reopen, an investigation beyond the authorization. The
  // campaign is the unit of work, so its rows sit before the investigations.
  // The server sets the tone: a row beyond the authorization is danger, and
  // a new stage between listed machines of an authorization in force is
  // informational.
  { id: 'campaign', label: 'Campaigns' },
  { id: 'investigation', label: 'Investigations' },
  { id: 'hunting', label: 'Hunts' },
];

/** The one empty-state line for the bell and the Notifications screen. They
 *  said "No notifications." and "No active notifications." (D8). */
export const NO_NOTIFICATIONS = 'No active notifications.';
/** The header sentence of an empty Notifications page. */
export const NO_NOTIFICATION_SENTENCE = 'No notification. Finished investigations and hunts cover the last 24 hours.';

/** The rows that are part of the needs-you count: the leads and the unread
 *  shadow hits. Every other row is an event. The bell panel shows the count
 *  in a Needs-you block, and both surfaces ask the API for the events only, so these rows arrive only from an older server. Both
 *  surfaces leave them out, so one unit never shows twice. */
const NEEDS_YOU_ROWS = new Set(['lead', 'lead-more', 'shadow-hit']);

export function isNeedsYouRow(n: { id: string }): boolean {
  return NEEDS_YOU_ROWS.has(n.id.split(':', 1)[0]);
}

/** A red row that reports a fault of soc-ai or of a service that it needs: a
 *  dependency that is down, a broken audit trail, an investigation that
 *  failed. A confirmed threat, a new campaign and a hunt are red rows too, and
 *  they are no fault. The bell marks a fault only (decision D-30). */
export function isFaultRow(n: { id: string; tone: Notification['tone']; group?: unknown }): boolean {
  if (n.tone !== 'danger') return false;
  return notificationKind(n) === 'system' || n.id.split(':', 1)[0] === 'inv-failed';
}

/** A row for one change of a campaign: `campaign:{change id}`. The id is
 *  stable, so it is the dismissal key. The row opens the campaign page. */
export function isCampaignRow(n: { id: string }): boolean {
  return n.id.split(':', 1)[0] === 'campaign';
}

/** The rows GET /notifications returns when the console names no limit
 *  (routes_meta.NOTIF_DEFAULT_LIMIT). The bell and the screen open on it. */
export const NOTIFICATIONS_CAP = 12;

/** The rows of a window at the largest limit of the server (useWholeWindow).
 *  `more` is true when the server left rows out of that answer too. */
export interface WholeWindow {
  rows: Notification[];
  more: boolean;
  /** The faults of the window, as the server counts them in that read. */
  faults?: WindowTotal | null;
}

/**
 * The faults of the window, as the server counts them before its limit cuts the
 * list. Null from an older server. A fault that this page hides already is no
 * fault of the count.
 */
export function serverFaults(list: NotificationList): WindowTotal | null {
  if (list.faults === undefined) return null;
  const hidden = list.filter(isFaultRow).length - visibleNotifications(list).filter(isFaultRow).length;
  return { n: list.faults - hidden, floor: list.faultsFloor === true };
}

/** The number of the notifications of a window. `floor` marks a minimum. */
export interface WindowTotal {
  n: number;
  floor: boolean;
}

/** "1,200", or "200+" for a minimum. */
export function windowTotalText(total: WindowTotal): string {
  return `${total.n.toLocaleString('en-US')}${total.floor ? '+' : ''}`;
}

/**
 * How many notifications the window holds, when the list holds a part of them.
 *
 * The tab "All 12" stood beside "Dismiss all 25" (dogfood 2026-12-25, SS-04).
 * `count` is the number that Dismiss all takes. It is no total alone: the
 * server lists 200 rows at most, 50 failed investigations at most among them.
 * An older server counts them before it leaves out the dismissed ones. The page stated
 * "12 loaded of 200" for a window of 260. So `whole` has to state that nothing
 * is missing, and the larger number counts.
 *
 * Null for a whole list, and while `whole` is not read: the list then says
 * that more notifications exist, and states no total.
 */
export function windowTotal(
  rows: ReadonlyArray<{ dismissible?: boolean }>,
  /** `more`: "Show more" can load rows. `cut`: the server left rows out. */
  list: { more: boolean; cut: boolean },
  whole: WholeWindow | null,
  count: number | null,
): WindowTotal | null {
  if (list.more ? !whole : !list.cut) return null;
  const fixed = (whole?.rows ?? rows).filter((n) => n.dismissible === false).length;
  const n = Math.max(rows.length, whole?.rows.length ?? 0, (count ?? 0) + fixed);
  const floor = whole ? whole.more : true;
  return floor || n > rows.length ? { n, floor } : null;
}

/**
 * Whether the count of Dismiss all misses rows of the window: true, false, or
 * null while nobody knows, before the read of the whole window and after a
 * failed one. A count of 200 is the limit of the server, so it is a minimum
 * without that read too.
 */
export function windowCut(
  more: boolean,
  whole: WholeWindow | null,
  total: WindowTotal | null,
  count: number | null,
): boolean | null {
  if (total?.floor) return true;
  if (!more || whole) return false;
  return (count ?? 0) >= NOTIFICATIONS_MAX ? true : null;
}

/** How many rows of the whole window the list does not hold. */
function unloaded(rows: ReadonlyArray<{ id: string }>, whole: WholeWindow): number {
  const loaded = new Set(rows.map((n) => n.id));
  return whole.rows.filter((n) => !loaded.has(n.id)).length;
}

/**
 * Whether "Show more" can load a row.
 *
 * A cap of the server can cut a source at the largest limit too, and an older
 * server cuts each source before it leaves out the dismissed rows. So a list of
 * 3 rows can state that it left rows out, and no limit loads them.
 * `whole` holds what the largest limit gives. Nine presses of the button gave
 * nothing (review 2 of the lane, finding 1).
 */
export function canLoadMore(
  rows: ReadonlyArray<{ id: string }>,
  more: boolean,
  whole: WholeWindow | null,
  total: WindowTotal | null,
): boolean {
  if (!more || !whole) return more;
  return unloaded(rows, whole) > 0 || (total !== null && !total.floor);
}

/** How many rows "Show more" adds. */
export const NOTIFICATIONS_STEP = 20;

/** The most rows GET /notifications returns (routes_meta.NOTIF_MAX_LIMIT). */
export const NOTIFICATIONS_MAX = 200;

/**
 * The limit after one "Show more".
 *
 * `whole` is the read of the whole window. When it holds 20 rows or fewer that
 * the list does not hold, one press asks for all of them. On an older server
 * the dismissed rows take the places under the limit, and one waiting row
 * needed ten presses (review 2 of the lane, finding 1).
 */
export function nextNotificationLimit(
  limit: number,
  rows: ReadonlyArray<{ id: string }> = [],
  whole: WholeWindow | null = null,
): number {
  const left = whole ? unloaded(rows, whole) : 0;
  if (left > 0 && left <= NOTIFICATIONS_STEP) return NOTIFICATIONS_MAX;
  return Math.min(limit + NOTIFICATIONS_STEP, NOTIFICATIONS_MAX);
}

/** Whether more rows can exist past the ones loaded. The API cuts the list at
 *  the limit, so a full answer can have more behind it. `cut` is the flag of
 *  the server that a cap of one source cut a row (`X-Notifications-More`). A
 *  cap counts records before the fold of a sweep, so a short answer can have
 *  more behind it too: the page read "7 notifications" over a Dismiss of 8
 *  (range 2026-12-21, R2C-01). */
export function hasMoreNotifications(received: number, limit: number, cut = false): boolean {
  return (received >= limit || cut) && limit < NOTIFICATIONS_MAX;
}

// ── Dismiss all ────────────────────────────────────────────────────────────

/** The moment of the last Dismiss all of this page, or null when there was none. */
export function getClearedAt(): string | null {
  const legacy = legacyClearedAt();
  if (!legacy) return pageHide().clearedAt;
  return maxMoment(pageHide().clearedAt, legacy);
}

type Hideable = { id: string; dismissible?: boolean; at?: string | null };

/**
 * Whether the console hides a row.
 *
 * A row dismissed by its id is hidden. A dismissible row whose moment is at or
 * before the last Dismiss all is hidden too, so a row the list never loaded is
 * covered. A row the server marks undismissible is never hidden by the moment:
 * that is the tamper finding, and no local click may hide it.
 */
export function isHiddenNotification(
  n: Hideable,
  dismissed: ReadonlySet<string>,
  clearedAt: string | null,
): boolean {
  if (dismissed.has(n.id)) return true;
  if (n.dismissible === false || !n.at) return false;
  const at = Date.parse(n.at);
  if (Number.isNaN(at)) return false;
  // A window that this page dismissed hides the rows of the window.
  if (pageHide().windows.some((w) => at >= w.since && at <= w.until)) return true;
  return !!clearedAt && at <= Date.parse(clearedAt);
}

/** The rows the console shows: every row the analyst has not hidden. */
export function visibleNotifications<T extends Hideable>(rows: ReadonlyArray<T>): T[] {
  const dismissed = getDismissed();
  const clearedAt = getClearedAt();
  return rows.filter((n) => !isHiddenNotification(n, dismissed, clearedAt));
}

/** The parts of the needs-you count that are decisions. Dismiss all leaves them. */
export type DecisionPart =
  | 'campaigns'
  | 'leads_needing_decision'
  | 'untriaged_groups'
  | 'needs_more_info'
  | 'pending_actions';

const DECISION_PARTS: ReadonlyArray<[DecisionPart, string]> = [
  ['campaigns', 'campaigns that wait on your decision'],
  ['leads_needing_decision', 'leads'],
  ['untriaged_groups', 'alert groups with no verdict'],
  ['needs_more_info', 'verdicts that need more info'],
  ['pending_actions', 'recommended actions'],
];

/** The decisions that stay after a Dismiss all: the parts above zero, or every
 *  part when the count could not be read. */
export function decisionsThatStay(data: NeedsYouCount | null): DecisionPart[] {
  return DECISION_PARTS.map(([key]) => key).filter((key) => {
    // An older server sends no campaign part: nothing of it stays.
    if (!data) return key !== 'campaigns';
    const value = data[key];
    return value === null || (value !== undefined && value > 0);
  });
}

function joinWords(words: string[]): string {
  if (words.length <= 1) return words.join('');
  return `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * The confirm sentence of Dismiss all. It states what is hidden, what is
 * marked read on the server and what stays.
 *
 * `events` is the dismissible event rows on the list, `more` says the list was
 * cut, `shadowHits` is the unread count (null when it could not be read),
 * `stay` the decisions that stay and `fixed` the rows nobody can dismiss.
 */
export function dismissAllPrompt(p: {
  events: number;
  more: boolean;
  shadowHits: number | null;
  stay: ReadonlyArray<DecisionPart>;
  fixed: number;
}): string {
  const acts: string[] = [];
  if (p.events > 0) {
    const noun = p.events === 1 ? 'notification' : 'notifications';
    acts.push(p.more ? `hide ${p.events} ${noun} and every older notification` : `hide ${p.events} ${noun}`);
  }
  if (p.shadowHits === null) acts.push('mark every unread shadow hit read');
  else if (p.shadowHits > 0) {
    acts.push(`mark ${p.shadowHits} shadow hit${p.shadowHits === 1 ? '' : 's'} read`);
  }
  const ask = acts.length > 0 ? `${acts.join(' and ')}?` : 'nothing to dismiss.';
  const sentences = [ask.charAt(0).toUpperCase() + ask.slice(1)];
  const stay = DECISION_PARTS.filter(([key]) => p.stay.includes(key)).map(([, words]) => words);
  if (stay.length > 0) {
    const list = joinWords(stay);
    sentences.push(`${list.charAt(0).toUpperCase()}${list.slice(1)} stay.`);
  }
  if (p.fixed > 0) {
    sentences.push(
      p.fixed === 1 ? '1 notice you cannot dismiss stays.' : `${p.fixed} notices you cannot dismiss stay.`,
    );
  }
  return sentences.join(' ');
}

/** The sentence the confirm adds after the prompt: what an Undo restores and
 *  what it cannot. The server marks the shadow hits read, and no local undo
 *  can take that back (dogfood 2026-10-19, R1-I6). */
export function dismissAllUndoNote(p: { events: number; shadowHits: number | null }): string {
  const parts: string[] = [];
  if (p.events > 0) parts.push('Undo shows the notifications again.');
  if (p.shadowHits === null || p.shadowHits > 0) parts.push('The shadow hits stay read.');
  return parts.join(' ');
}

/** The hide before a Dismiss all, for its Undo. `presses` counts the presses
 *  of this page at the snapshot. */
export interface DismissalSnapshot {
  dismissed: string[];
  clearedAt: string | null;
  presses?: number;
  windows?: number;
}

/** Read the hide: the dismissed ids, the moment and the presses of this page. */
export function snapshotDismissals(): DismissalSnapshot {
  return {
    dismissed: Array.from(getDismissed()),
    clearedAt: getClearedAt(),
    presses: pageHide().presses.length,
    windows: pageHide().windows.length,
  };
}

/** Put the hide back the way a snapshot read it, undo on the server each
 *  press of this page since the snapshot, and tell every surface to read the
 *  list again. The shadow hits the server marked read stay read. */
export function restoreDismissals(snapshot: DismissalSnapshot): void {
  pageHide().hidden = new Set(snapshot.dismissed);
  pageHide().clearedAt = snapshot.clearedAt;
  pageHide().windows = pageHide().windows.slice(0, snapshot.windows ?? pageHide().windows.length);
  const undo = pageHide().presses.slice(snapshot.presses ?? pageHide().presses.length);
  pageHide().presses = pageHide().presses.slice(0, snapshot.presses ?? pageHide().presses.length);
  for (const pressId of undo) {
    void undoBulkPress(pressId).catch(() => {
      // The undo failed. The next read of the list shows what the server holds.
    });
  }
  announce();
  emitNeedsYouChanged();
}

/**
 * Dismiss all: one helper for the bell panel and the Notifications screen.
 *
 * 1. Store `loadedAt` as the moment of the last Dismiss all. Every dismissible
 *    row at or before it is hidden, the rows the list never loaded too. The
 *    moment never moves back.
 * 2. Dismiss the loaded dismissible rows by id as well, so a server clock
 *    ahead of this one cannot keep a row the analyst saw.
 * 3. Mark every unread shadow hit born at or before the moment read on the
 *    server, which writes an audit record. A hit born later was not in the
 *    count the analyst saw, so it stays unread. No call is made when the
 *    count says no hit is unread.
 * 4. Tell every surface that counts what needs the analyst to read it again.
 *
 * Leads, alert groups, runs that need more info and recommended actions are
 * decisions. Nothing here touches them.
 *
 * Resolves with the number of hits the server read, or null when no call was
 * made. Rejects when the server call fails. The rows stay hidden then.
 */
export async function dismissAll(p: {
  rows: ReadonlyArray<Notification>;
  loadedAt: number;
  shadowHits: number | null;
}): Promise<number | null> {
  const before = new Date(p.loadedAt).toISOString();
  const previous = getClearedAt();
  if (!previous || Date.parse(previous) < p.loadedAt) pageHide().clearedAt = before;
  const ids = p.rows.filter((n) => n.dismissible !== false).map((n) => n.id);
  for (const id of ids) pageHide().hidden.add(id);
  announce();
  if (ids.length > 0) {
    try {
      await dismissNotifications(ids);
    } catch {
      // The rows stay hidden on this page. The next load shows them again.
    }
  }
  try {
    if (p.shadowHits === 0) return null;
    const answer = await markAllShadowHitsRead(before, p.shadowHits ?? undefined);
    return answer.read;
  } finally {
    emitNeedsYouChanged();
  }
}

/**
 * The source of a notification, off the id prefix the API mints.
 *
 * The id is already this list's stable identity — the dismissal store above is
 * built on it — so the prefix is the one discriminator that is guaranteed
 * present, unlike `href` (a down dependency has none) or `tone` (which says how
 * loud, not who). Matching the segment BEFORE the first colon rather than a
 * `startsWith` keeps `inv:` and `inv-done:` apart from anything that merely
 * begins with those letters. A row whose wire `group` is "hunting" is hunting
 * whatever its prefix. The wire says "system" for every other row, so only
 * "hunting" on the wire decides anything.
 *
 * Anything unrecognised is `system`, never dropped: the bell lists the
 * same rows this pane shows, so a source a future build adds has to land in a
 * bucket rather than disappear out of one.
 */
export function notificationKind(n: { id: string; group?: unknown }): NotificationKind {
  if (n.group === 'hunting') return 'hunting';
  switch (n.id.split(':', 1)[0]) {
    case 'inv':
    case 'inv-done':
    // A failed triage is an investigation that ended with no verdict. It sat
    // under "System" while the Investigations chip held verdicts only (D7).
    case 'inv-failed':
    // One row for the false positive closures of the window.
    case 'inv-fp':
      return 'investigation';
    case 'hunt':
    case 'hunt-done':
    // One line for the catalog runs of one sweep that share an outcome.
    case 'hunt-sweep':
    case 'lead':
    case 'lead-more':
    case 'shadow-hit':
    case 'analytic-held':
      return 'hunting';
    case 'dossier-conflict':
      return 'host';
    case 'campaign':
      return 'campaign';
    default:
      return 'system';
  }
}

/** The noun for each row source, singular and plural. */
const ROW_NOUN: Record<string, [string, string]> = {
  'shadow-hit': ['shadow hit', 'shadow hits'],
  // The budget moved an analytic to shadow. The row is a hunting row, and
  // the header called it a system notice (dogfood 2026-10-19, R1-D15).
  'analytic-held': ['analytic notice', 'analytic notices'],
  lead: ['lead', 'leads'],
  campaign: ['campaign change', 'campaign changes'],
  inv: ['running investigation', 'running investigations'],
  'inv-failed': ['failed triage', 'failed triages'],
  'inv-done': ['completed investigation', 'completed investigations'],
  // One row counts the false positive closures of the window.
  'inv-fp': ['false positive summary', 'false positive summaries'],
  'hunt-done': ['finished hunt', 'finished hunts'],
  'hunt-sweep': ['catalog sweep', 'catalog sweeps'],
  hunt: ['running hunt', 'running hunts'],
  'lead-more': ['count of more leads', 'counts of more leads'],
  'dossier-conflict': ['host disagreement', 'host disagreements'],
};
const SYSTEM_NOUN: [string, string] = ['system notice', 'system notices'];

/** The server left rows of the window out, and no press loads them. A window
 *  that ends earlier does: the end applies before the server cuts. */
const NOT_LOADABLE =
  'More notifications can exist, but the page cannot load them. Select a custom time window that ends earlier to look for them.';

/**
 * The header line of the Notifications screen.
 *
 * It names only the row types that are present, in list order, with a count
 * each. The header said "shadow hits, leads, hunts and investigations from the
 * last 24 h" whatever the list held, over 10 completed investigations out of
 * 65 (D3).
 *
 * `more` is true when the API answered with a full list, so more rows can
 * exist. The header then says the count is what was loaded, and that "Show
 * more" loads the rest. It said "the 10 newest" over a list cut at 12 rows,
 * and nothing could load the rest (production 2026-10-14).
 *
 * Only finished runs have a window. A lead stays on the list until somebody
 * decides it, whenever it formed, so the window is said once, after the list,
 * and only when the list holds a finished run.
 *
 * With a `total` and no `more`, the server left rows out and no press loads
 * them. The sentence says so, and an empty list is then no empty window.
 */
export function describeNotifications(
  rows: ReadonlyArray<{ id: string }>,
  more: boolean,
  windowWords = 'the last 24 hours',
  /** The total of the window when the list holds a part of it (windowTotal). */
  total: WindowTotal | null = null,
): string {
  // An empty list states its window once. "0 notifications.", the chip "All
  // 0" and the panel line stated zero three times (walk 4 2026-12-07,
  // decide-y8).
  if (rows.length === 0 && more) {
    return total !== null
      ? `0 of ${windowTotalText(total)} notifications are loaded. Select Show more to load ${total.floor ? 'more' : 'the others'}.`
      : 'No notification is loaded. More notifications can exist. Select Show more to load them.';
  }
  if (rows.length === 0 && total?.floor) return `No notification is loaded. ${NOT_LOADABLE}`;
  if (rows.length === 0) {
    return windowWords === 'the last 24 hours'
      ? NO_NOTIFICATION_SENTENCE
      : `No notification. Finished investigations and hunts cover ${windowWords}.`;
  }
  const order: string[] = [];
  const counts = new Map<string, number>();
  for (const r of rows) {
    const prefix = r.id.split(':', 1)[0];
    const key = prefix in ROW_NOUN ? prefix : 'system';
    if (!counts.has(key)) order.push(key);
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  const parts = order.map((key) => {
    const n = counts.get(key)!;
    const [one, many] = ROW_NOUN[key] ?? SYSTEM_NOUN;
    return `${n} ${n === 1 ? one : many}`;
  });
  const list = joinWords(parts);
  const finished = rows.some((r) => FINISHED_RUNS.has(r.id.split(':', 1)[0]));
  const window = finished ? ` Finished investigations and hunts cover ${windowWords}.` : '';
  // One row has one name on every surface: a notification. The header said
  // "items" and the bell said "events" (dogfood 2026-10-19, V1-S7).
  const count = `${rows.length} notification${rows.length === 1 ? '' : 's'}`;
  if (total !== null) {
    const next = !more
      ? ` ${rows.length >= NOTIFICATIONS_MAX ? `The page loads ${NOTIFICATIONS_MAX} notifications at most.` : NOT_LOADABLE}`
      : ` Select Show more to load ${total.floor ? 'more' : 'the others'}.`;
    return `${rows.length} loaded of ${windowTotalText(total)} notifications: ${list}.${next}${window}`;
  }
  if (!more) return `${count}: ${list}.${window}`;
  return `${count} loaded: ${list}. More notifications exist. Select Show more to load them.${window}`;
}

/** The rows that report a finished run. Only these have a 24 h window. */
const FINISHED_RUNS = new Set(['inv-done', 'inv-failed', 'inv-fp', 'hunt-done', 'hunt-sweep']);

/** The label and colour of a hunt outcome, from lib/labels.ts, or null for
 *  a row with none. An outcome this build does not know keeps its own words
 *  in amber, so a newer server cannot make a hunt read as clean. */
export function huntOutcomeChip(outcome: string | null | undefined): { label: string; color: string } | null {
  if (!outcome) return null;
  const m = outcomeMeta(outcome);
  if (m.label === humanize(outcome) && !(outcome in OUTCOME_LABELS)) return { label: m.label, color: TONE.warn.color };
  return { label: m.label, color: m.color };
}
