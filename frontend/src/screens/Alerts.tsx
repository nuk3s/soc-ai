import { pageScrollKey, usePageScroll } from '../lib/pageScroll';
import { firstSentence, plainReason } from '../lib/alertReason';
import { sweepLeftOutSentences } from '../lib/sweepLeftOut';
import { AlertTriangle, ArrowUpRight, Check, ChevronLeft, ChevronRight, Filter, ShieldAlert, Sparkles, X, Zap } from 'lucide-react';
import { KeyHelpOverlay } from '../components/KeyHelpOverlay';
import { chipProps, confidenceText, verdictLabel, verdictMeta } from '../lib/labels';
import { type Dispatch, type RefObject, type SetStateAction, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { PipelineErrorChip, SeverityTag, VerdictPill } from '../components/Badges';
import { StateChip as UiStateChip, stateTone } from '../components/ui/Chip';
import { Button } from '../components/ui/Button';
import { NavArrow } from '../components/ui/NavArrow';
import { Brief, BriefSection, LONG_TITLE_CHARS } from '../components/ui/Brief';
import { PageHeader } from '../components/ui/PageHeader';
import { FlowBadge } from '../components/FlowBadge';
import { GridGapStrip } from '../components/GridGapStrip';
import { RowTags, TagsHeader } from '../components/RowTags';
import { SameFlowChip } from '../components/SameFlowChip';
import { Checkbox } from '../components/Controls';
import { ListToolbar } from '../components/ListToolbar';
import { useListSelection } from '../lib/useListSelection';
import { AUTH_OFF, useSavedViews } from '../lib/useSavedViews';
import { Drawer } from '../components/Drawer';
import { MultiSelect } from '../components/MultiSelect';
import { TimeRangeFilter, type CustomRange } from '../components/TimeRangeFilter';
import { EmptyState, ErrorState, Freshness, LoadingInline, LoadingState, PendingCount, SkeletonBar, SkeletonRows, Spinner, StaleNotice } from '../components/States';
import { groupOutcome, hideOptimisticallyAcked, outcomeOf } from '../lib/alertFilters';
import { ago, bulkWindow, pageWindow, rangeBounds, utcStamp, utcTimesInText } from '../lib/timeRange';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import type { BulkFilter, BulkPreview } from '../lib/bulkApi';
import { AlertOutcomes } from '../components/AlertOutcomes';
import { RelTime } from '../components/RelTime';
import { UtcTime } from '../components/UtcTime';
import { MIN_BUCKET, bucketEvents } from '../lib/alertEventBuckets';
import {
  type AckGroupResult,
  type AlertQuery,
  type AlertQueue,
  type AutoTriageStatus,
  ApiError,
  ackEvents,
  ackGroup,
  assignAlert,
  cancelHunt,
  escalateGroup,
  getAlertGroupEvents,
  getAlerts,
  getAlertsEmptyReason,
  getAutoTriageStatus,
  getInvestigation,
  getMe,
  getRepresentative,
  isRequestTimeout,
  startAutoTriage,
  startHunt,
  stopAutoTriage,
} from '../lib/api';
import { DemoRefusal, DemoWindowNote, actionsClosed, demoRefusal, isDemoSentence, pageIsDemo, useActionsClosed, useDemo } from '../lib/demo';
import { useDemoCopy } from '../lib/demoCopy';
import { withCaseNote } from '../lib/demoWords';
import { RULE_LINK_TP_TITLE, mutedHiddenWords, ruleLinkLabel, tuneRule } from '../lib/ruleDecision';
import { NO_UNDO, STATUS_HREF, firstCause, type WriteCause } from '../lib/writeWords';
import {
  ackMarkState,
  ackMarkWords,
  type AckMarkWrote,
  type EscalateOutcome,
  ackMessage,
  ackTail,
  ackTailParts,
  ackWroteNothing,
  escalateLinks,
  escalateManyToast,
  escalateMessage,
  escalateNamesCase,
  escalateWroteNothing,
  failedNextWords,
} from '../lib/groupWriteMessages';
import { plural } from '../lib/plural';
import { COUNTING } from '../lib/text';
import { type ToastTone, useToast } from '../lib/toast';
import { useAsync } from '../lib/useAsync';
import { ackPauseWords, openAckPause } from '../lib/ackPause';
import { cn } from '../lib/cn';
import { useAwaitableReload } from '../lib/useAwaitableReload';
import { isEditableTarget, nextFocusIndex, resolveTriageKey } from '../lib/triageKeys';
import { type SortDir, useSort } from '../lib/useSort';
import { WIDE_TABLE_QUERY, useMediaQuery } from '../lib/useMediaQuery';
import type {
  AlertEvent,
  AlertGroup,
  AlertSibling,
  AlertsEmptyReason,
  CaseLink,
  Investigation as Inv,
  SavedViewQuery,
  Severity,
  TriageState,
  Verdict,
} from '../lib/types';
import { useShell } from '../shell/ShellContext';
import { Investigation } from './Investigation';
import { useChatActionRefresh } from '../lib/chatActions';
import { TimeText } from '../components/TimeText';

type ViewId = 'mine' | 'inreview' | 'critical' | 'decision' | 'all';
type Density = 'comfortable' | 'compact';
type SortKey = 'count' | 'detection' | 'sev' | 'verdict' | 'conf' | 'latest';

/** The tags column of an alert group. A group row holds the type chip and the
 *  handled counts, never the synthetic mark of the shared column, so the
 *  column is narrower. The widest type chip is 65 px. A second chip wraps
 *  under it in the cell. */
// Each tags column holds 12 px of left padding: the right-aligned "Last
// seen" head nearly touched the "Tags" head with a gap of 8 px (review
// 2026-12-06, triage-w10). The content keeps 100 px and 144 px.
const ALERT_TAGS_COLUMN = '112px';
/** The tags column when a group of the list holds a campaign. The campaign
 *  chip "Campaign 1 · Waits" is about 140 px on one line. In 100 px its state
 *  broke onto a second line (review round 3, T5). The wider column takes 44
 *  px from the detection cell, so it is for a list with a campaign only. */
const ALERT_TAGS_COLUMN_CAMPAIGN = '156px';
const TAGS_EXTRA = Number.parseInt(ALERT_TAGS_COLUMN_CAMPAIGN, 10) - Number.parseInt(ALERT_TAGS_COLUMN, 10);

// checkbox  DETECTION (name + flow, subtle count)  sev  verdict  conf  owner  last-seen  actions
// The GROUP row is intentionally LEAN — the per-alert detail (each event's own
// timestamp + the time of the investigation it ran/inherited from) lives on the
// expanded event rows, where an analyst actually needs it. The old dedicated
// "Fired" column and the copyable short-id chip were removed as noise; the fire
// count is now a subtle inline chip. `actions` fits Done + "Open report" on one
// line and the cell flex-wraps, so an owned row's third button drops BELOW
// instead of overlapping the "Last seen" column.
// The chips of a group sit in the tags column before the actions: the type,
// the handled counts and the "uncounted" mark. The detection cell holds the
// name and the flow line, so every name starts at the same x (owner,
// 2026-10-07). The name wraps whole, so its floor is lower than when it held
// the chips. The table fits a 1280px window and scrolls sideways under the sum
// of the floors.
// The detection column is the one track that takes the free width. At a 1440
// px window it was 344 px, a 60-character rule name wrapped to two lines, the
// flow wrapped to three, and the Tags and actions columns held a blank band
// (polish review 2026-11-13). Each fixed column now fits its content, measured
// in Chromium: Severity 76, Last seen 72 with its sort caret, Tags 100 for the
// type chip (the handled counts wrap under it) and 150 for "Tune rule" with
// "Open report". The detection column is 452 px at 1440 px.
const gridOf = (tags: string) => `28px minmax(160px,1fr) 76px 128px 44px 40px 72px ${tags} 150px`;
const GRID = gridOf(ALERT_TAGS_COLUMN);
/** The sum of the column floors, the gaps and the row padding. */
const GRID_MIN_WIDTH = 902;
// Under 1280 px the row folds the Owner and the Tags columns into the
// detection cell. At 1100 px the row was 998 px wide in an 866 px card, the
// actions sat off the right edge and a rule name wrapped to six lines (prod
// review 2026-11-12, ui-core 12). The narrow row also stacks the severity
// over the verdict in one column. Each fixed column kept its gutter, and the
// detection cell was about 230 px, so one row filled the first screen (review
// 2026-12-05, triage-f9). The narrow row also folds the confidence beside
// the verdict chip, and its actions column is 144 px, the width of "Open
// investigation". The detection cell was about 315 px at 1100 px, a reason
// wrapped to three lines, and one full row showed under the chart at 1100 by
// 800 px (review round 3, T7). The narrow row needs 600 px.
const GRID_NARROW = '28px minmax(160px,1fr) 136px 72px 144px';
const GRID_NARROW_MIN_WIDTH = 600;
// With authentication off nobody owns a group, so the Owner column goes
// (triage-13). The "+" on every row assigned to an anonymous session.
const gridNoOwnerOf = (tags: string) => `28px minmax(160px,1fr) 76px 128px 44px 72px ${tags} 150px`;
const GRID_NO_OWNER = gridNoOwnerOf(ALERT_TAGS_COLUMN);
const GRID_NO_OWNER_MIN_WIDTH = GRID_MIN_WIDTH - 40 - 8;

// Per-alert (expanded) event row: checkbox | alert time (abs+rel) | sev |
// src→dst:port | host (+ its address) | verdict provenance (+ when) |
// investigate. Each row now carries the alert's OWN timestamp AND the
// investigation's timestamp. The sev column fits the widest label ("Critical") —
// narrower and the tag bleeds into the src endpoint with zero gap. The host
// column stacks its second line (the endpoint agent's IP, host detections only)
// rather than taking a column of its own: it is absent on every flow alert, so a
// column would be empty on the common case.
// The time column fits "Oct 19, 14:23:05 EDT" (R2-D17). The last column fits
// the row's own Acknowledge beside Investigate (R2-I1).
// The time column holds "2026-09-04 18:29:34 UTC" on one line: 172 px at
// text-meta mono. At 150 px "UTC" wrapped to a second line (triage-19).
const EVENT_GRID = '16px 172px 76px minmax(150px,1fr) 116px 196px 206px';

// Page size for an expanded group's events ("Load more" pulls one page at a time).
const EVENTS_PAGE_SIZE = 50;

// Auto-triage skip-reason codes (webui/autotriage.py planner) → one sentence
// for a count of skipped alerts. An entry earns its place only if the planner
// emits the code AND the wording beats the humanized fallback in
// triageSkipSentences. "no_ip" fails the first test: it was retired when
// _cluster_events stopped DROPPING alerts that carry no source/destination IP,
// and keeping its label would have gone on advertising a behaviour
// (endpoint-shaped detections discarded every sweep) the product no longer has.
// "not_found" failed the second.
const TRIAGE_SKIP_SENTENCES: Record<string, (n: number) => string> = {
  already_triaged: (n) => `${n.toLocaleString()} ${n === 1 ? 'is' : 'are'} already triaged.`,
  running: (n) => `${n.toLocaleString()} ${n === 1 ? 'is' : 'are'} in progress.`,
  inherited: (n) => `A prior verdict covers ${n.toLocaleString()}.`,
  // A failed alert waits before its next automatic run.
  retry_wait: (n) => `${n.toLocaleString()} ${n === 1 ? 'waits' : 'wait'} to retry.`,
  retry_limit: (n) => `${n.toLocaleString()} ${n === 1 ? 'is' : 'are'} at the retry limit.`,
};
/** The window the header Bulk Investigate sweeps, whatever window the list
 *  shows. The button, the progress line and the summary state it in words,
 *  because the page time filter does not apply to the sweep. */
/** The line under the rows. It states no count: the line under the title
 *  states it. */
export const ALERTS_FOOTER = 'Grouped. Select a row to expand its events.';

const SWEEP_RANGE = '24h';
const SWEEP_WORDS = 'last 24 hours';
const SWEEP_HEAD = 'Last 24 hours';

const FLOOR_WORDS: Record<string, string> = {
  critical: 'critical',
  high: 'high and critical',
  medium: 'medium, high and critical',
  low: 'low, medium, high and critical',
};

/** The scope of the header sweep, in the confirm that starts it. */
export function bulkScopeSentence(floor: string): string {
  return (
    `soc-ai investigates the untriaged ${FLOOR_WORDS[floor] ?? floor} alert groups of the ${SWEEP_WORDS}, in UTC. ` +
    'The filters of the list do not apply.'
  );
}

/** One sentence for each skip reason of a batch, largest count first.
 *
 *  An unmapped code is humanized rather than printed raw: a new backend reason
 *  is surfaced instead of silently dropped, and a RETIRED one (a historical
 *  status row can still hold "no_ip") reads as words, not as wire format. */
function triageSkipSentences(s: AutoTriageStatus): string[] {
  return Object.entries(s.skipped_reasons ?? {})
    .filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1])
    .map(([code, n]) => {
      const sentence = TRIAGE_SKIP_SENTENCES[code];
      if (sentence) return sentence(n);
      return `${n.toLocaleString()} ${n === 1 ? 'has' : 'have'} the reason "${code.replace(/_/g, ' ')}".`;
    });
}

/** The summary of a finished Bulk Investigate batch, in sentences. `sweep` is
 *  true for the header sweep, which names its window, and false for a
 *  selection. The toast read "Last 24 hours: 0 investigated · 6 skipped (3
 *  already triaged, 2 covered by a prior verdict, 1 waiting to retry) · 10
 *  alerts wait for automatic acknowledge", with an aside and no full stop
 *  (review 2026-12-12, round 3). */
export function bulkInvestigateSummary(s: AutoTriageStatus, sweep: boolean): string {
  const subject = sweep ? `The sweep of the ${SWEEP_WORDS}` : 'soc-ai';
  const skipped = s.skipped ? ` and skipped ${s.skipped.toLocaleString()}` : '';
  const sentences = [`${subject} investigated ${plural(s.hunted, 'alert')}${skipped}.`];
  if (s.skipped) sentences.push(...triageSkipSentences(s));
  if (s.failed) sentences.push(`The investigation of ${plural(s.failed, 'alert')} failed.`);
  // What the plan left out: the alerts past the newest 20 of a rule, and the
  // pairs that the cap of one sweep cut (review 3, Q11).
  sentences.push(...sweepLeftOutSentences(s));
  // The alerts whose verdict would acknowledge them while automatic
  // acknowledge is paused (walk 2026-12-12, state D).
  const waiting = openAckPause(s)?.waiting ?? 0;
  if (waiting > 0) {
    sentences.push(`${plural(waiting, 'alert')} ${waiting === 1 ? 'waits' : 'wait'} for automatic acknowledge.`);
  }
  return sentences.join(' ');
}

const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1 };
// 'unknown' is not in SEV_RANK and must not be: it is the absence of a
// severity, so it has no place among the four. The severity sort groups those
// rows at the END in either direction, the same convention the confidence sort
// already uses for a null. Ranking them 0 would have sunk them below Low on a
// descending sort, which is where they were hiding in the first place.
const isRanked = (sev: string): boolean => sev in SEV_RANK;
// The verdict order of the list, most urgent first: a true positive, then the
// verdicts that wait on the analyst (needs more info, then untriaged), then
// inconclusive, then a false positive. The list sorted by rule severity, and a
// High false positive sat above a Medium true positive of 306 events (prod
// review 2026-11-12, ui-core 8).
const VERDICT_RANK: Record<string, number> = { true_positive: 6, needs_more_info: 5, untriaged: 3, inconclusive: 2, false_positive: 1 };
// A row that is actively being investigated has no verdict yet (still "untriaged"
// in the DB) but should not interleave with genuinely-untriaged rows when sorting
// by verdict — rank it just above untriaged so triaging rows cluster together.
const TRIAGING_RANK = 4;
// The verdict sort reads the verdict the group counts under, so a true
// positive that later false positives followed sorts with the true positives.
// Runs inside the page window decide that verdict (owner rule, 2026-10-14).
const verdictRank = (g: AlertGroup): number =>
  g.triaging ? TRIAGING_RANK : VERDICT_RANK[groupOutcome(g) ?? g.verdict] ?? 0;

/** Inside one verdict: the most severe first, then the newest. The order
 *  holds in both directions of the verdict sort. */
function verdictTieBreak(a: AlertGroup, b: AlertGroup): number {
  const sa = isRanked(a.sev) ? SEV_RANK[a.sev] : 0;
  const sb = isRanked(b.sev) ? SEV_RANK[b.sev] : 0;
  if (sa !== sb) return sb - sa;
  return (b.latestTs ?? '').localeCompare(a.latestTs ?? '');
}

// ---- deep-link seeding ------------------------------------------------------
// Allow-lists for the URL-seeded filters. A value outside its set is DROPPED,
// not applied: a filter the on-screen control can't display is one the operator
// can't clear, so a mangled or stale bookmark would silently hide rows with no
// visible way back.
const SEV_LINK_VALUES = new Set(['critical', 'high', 'medium', 'low', 'unknown']);
/** Exactly the Verdict MultiSelect's options below. 'pipeline_error' is
 * deliberately absent even though matchesVerdict() understands it — this
 * screen's MultiSelect offers no such option, so a link carrying it would set a
 * filter with no checkbox to un-tick. */
const VERDICT_LINK_VALUES = new Set([
  'untriaged',
  'true_positive',
  'false_positive',
  'needs_more_info',
  'inconclusive',
]);
/** TimeRangeFilter's presets, themselves pinned to the backend's TIME_RANGES
 * (alerts_query.py). An unknown ?range= would query a window the backend
 * rejects and leave the segmented control with nothing highlighted. */
const RANGE_LINK_VALUES = new Set(['15m', '1h', '4h', '24h', '3d', '7d', '30d']);

/**
 * Filter state carried in on the URL. The Dashboard's severity bars land here
 * on ?sev=, and its Untriaged tile on ?verdict=&range=&hide_acked= — that tile
 * counts alert GROUPS with no standing investigation, the unit only this screen
 * lists. The range/hide_acked params are load-bearing rather than decorative:
 * this screen defaults to 24h with acked groups hidden, while the Dashboard
 * counts the operator's chosen range with them included, so a link without them
 * lands on a list that structurally cannot hold the group just counted.
 *
 * Read off the router's search params rather than window.location so seeding
 * survives a basename (the SPA is served under /app).
 */
// This screen's own defaults, named once so a saved view that omits a facet can
// restore the default rather than an arbitrary empty value. `hideAcked` is ON
// by default (see seedFromLink's `!== 'false'`), which is exactly the default a
// partial apply used to flip off.
const DEFAULT_VIEW: ViewId = 'all';
/** Exactly the preset chips, and so the only views a ?view= (or a saved view)
 * can name. Anything else resolves to the default rather than falling through
 * matchView to "every row": that branch showed the whole list under no
 * highlighted chip, so an analyst who asked for their own queue got the
 * network's detections with no sign the ask had been dropped. */
const VIEW_LINK_VALUES: ReadonlySet<string> = new Set<ViewId>([
  'mine',
  'inreview',
  'critical',
  'decision',
  'all',
]);
const asViewId = (raw: unknown): ViewId =>
  typeof raw === 'string' && VIEW_LINK_VALUES.has(raw) ? (raw as ViewId) : DEFAULT_VIEW;
const DEFAULT_RANGE = '24h';
const DEFAULT_HIDE_ACKED = true;

/** A custom bound as ISO UTC for the API, when it parses. The picker writes a
 *  wall time in the browser zone ("2026-08-25T00:00"), and the chip states it
 *  in that zone. The server reads a bound without an offset in the zone of
 *  Security Onion, so the chip and the query disagreed where the two zones
 *  differ. The URL keeps the value the picker wrote. */
/** The most alerts that one bulk press of groups acknowledges
 *  (soc_ai/webui/bulk_writes.py, ACK_ALERT_CAP). */
export const GROUP_PRESS_ALERT_CAP = 2000;

/** The line under the bulk bar when the selected groups hold more open
 *  alerts than one press takes. The cap of the server counts the open
 *  alerts only, so `open` leaves out the alerts that Security Onion holds
 *  as acknowledged or on a case (review of lane C, 2026-12-15). `upTo` is
 *  true when a group has no handled count: its open count is then at most
 *  its whole count. */
export function groupPressCapLine(open: number, upTo = false): string {
  return `The selected groups hold ${upTo ? 'up to ' : ''}${open.toLocaleString('en-US')} open alerts in the window. One press acknowledges at most ${GROUP_PRESS_ALERT_CAP.toLocaleString('en-US')} alerts. Press again for the rest.`;
}

export function utcBound(value: string): string {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toISOString();
}

function seedFromLink(params: URLSearchParams): {
  sevs: string[];
  verdicts: string[];
  range: string | null;
  custom: CustomRange | null;
  hideAcked: boolean;
  q: string | null;
  sort: { key: SortKey; dir: SortDir } | null;
} {
  const list = (raw: string | null, allowed: Set<string>): string[] =>
    raw
      ? raw
          .split(',')
          .map((v) => v.trim())
          .filter((v) => allowed.has(v))
      : [];
  const range = params.get('range');
  const from = params.get('from');
  const to = params.get('to');
  // 'custom' is only honoured with BOTH endpoints — a bare ?range=custom would
  // ask the backend for a window with no bounds.
  const custom = range === 'custom' && from && to ? { from, to } : null;
  return {
    sevs: list(params.get('sev'), SEV_LINK_VALUES),
    verdicts: list(params.get('verdict'), VERDICT_LINK_VALUES),
    range: custom ? 'custom' : range && RANGE_LINK_VALUES.has(range) ? range : null,
    custom,
    // Only an explicit ?hide_acked=false turns the toggle off; absent or
    // mangled keeps this screen's default ON.
    hideAcked: params.get('hide_acked') !== 'false',
    // An OQL filter clause — the host page's Alerts KPI narrows this screen to
    // one host with it (`(source.ip:x OR destination.ip:x)`). Passed to the
    // backend verbatim, where the OQL trust boundary (parse + field whitelist)
    // validates it; a bad clause is the server's named 400, not a silent list.
    // Honouring the param is the point: a deep link this screen ignored would
    // land a host-scoped count on a network-wide list — the untriaged-tile
    // defect this file's header describes.
    q: (params.get('q') ?? '').trim() || null,
    sort: sortFromLink(params.get('sort')),
  };
}

const SORT_KEYS = new Set<SortKey>(['count', 'detection', 'sev', 'verdict', 'conf', 'latest']);
/** Verdict first, then severity, then the newest (see verdictTieBreak). */
const DEFAULT_SORT: { key: SortKey; dir: SortDir } = { key: 'verdict', dir: 'desc' };
/** The words of the sort menu. The control showed the internal key, "sev". */
const SORT_LABELS: Record<SortKey, string> = {
  verdict: 'Verdict',
  sev: 'Severity',
  latest: 'Last seen',
  count: 'Count',
  conf: 'Confidence',
  detection: 'Detection',
};

/** `?sort=latest:asc`. Anything else is ignored and the default applies. */
function sortFromLink(raw: string | null): { key: SortKey; dir: SortDir } | null {
  if (!raw) return null;
  const [key, dir] = raw.split(':');
  if (!SORT_KEYS.has(key as SortKey) || (dir !== 'asc' && dir !== 'desc')) return null;
  return { key: key as SortKey, dir };
}

/**
 * Write the filters back into the URL, so a reload or a shared link keeps
 * them. The screen read ?range, ?sev, ?verdict and ?hide_acked and never wrote
 * them, so a reload reset every filter the analyst had set (P8, RL15). A value
 * at its default leaves the URL; every other parameter (view, drawer, q) stays.
 */
function writeFiltersToParams(
  params: URLSearchParams,
  f: {
    range: string;
    custom: CustomRange | null;
    sevs: string[];
    verdicts: string[];
    hideAcked: boolean;
    sort: { key: SortKey; dir: SortDir };
  },
): URLSearchParams {
  const next = new URLSearchParams(params);
  const put = (k: string, v: string | null) => (v ? next.set(k, v) : next.delete(k));
  const custom = f.range === 'custom' && f.custom ? f.custom : null;
  put('range', custom ? 'custom' : f.range === DEFAULT_RANGE ? null : f.range);
  put('from', custom ? custom.from : null);
  put('to', custom ? custom.to : null);
  put('sev', f.sevs.length ? f.sevs.join(',') : null);
  put('verdict', f.verdicts.length ? f.verdicts.join(',') : null);
  put('hide_acked', f.hideAcked === DEFAULT_HIDE_ACKED ? null : String(f.hideAcked));
  const sortIsDefault = f.sort.key === DEFAULT_SORT.key && f.sort.dir === DEFAULT_SORT.dir;
  put('sort', sortIsDefault ? null : `${f.sort.key}:${f.sort.dir}`);
  return next;
}

/** Stable per-detection identity for client-side row state (expansion,
 * selection, keyboard focus, refs). The backend sets `g.id` to the NEWEST
 * event's ES `_id`, which changes on every 10s poll as new events land —
 * keying row state on it orphans that state each refresh (an expanded group
 * collapses, a ticked checkbox drops). kind+name is the identity every write
 * path already addresses a group by (ackGroup / assignAlert take `g.name`).
 * `g.id` is kept only as the representative-event payload for a new hunt. */
const groupKey = (g: Pick<AlertGroup, 'kind' | 'name'>): string => `${g.kind}:${g.name}`;

/** What a group write needs to know about its target. The drawer has only the
 *  investigation's name and type, so the counts and owner are optional. */
type GroupRef = Pick<AlertGroup, 'name' | 'kind'> &
  Partial<Pick<AlertGroup, 'owner' | 'ackedCount' | 'escalatedCount' | 'cases' | 'casesComplete'>>;

/** The count chip for a group's already-handled events — or the absence of one.
 *
 * Three states, because there are three: a number the grid stands behind, a
 * zero that needs no chip at all, and `null`, which is the grid saying it
 * cannot count. Elastic Defend's endpoint alert index does not map
 * `event.acknowledged` or `event.escalated` as searchable fields, so the
 * aggregation these come from answers 0 for a group an analyst cleared this
 * morning exactly as it does for one nobody has opened. Drawing a green check
 * from that 0 — or, worse, drawing nothing and letting the row read as
 * untouched — is the console asserting something it does not know.
 *
 * So `null` gets its own faint chip with the question in the tooltip, and it
 * points at the one place the answer does exist: each event carries the flag in
 * its own document, which the expanded group shows. */
function HandledChip({
  count,
  short,
  known,
  cases,
}: {
  count: number | null | undefined;
  /** The count in words on the row: "3 acknowledged" (triage-12). A green
   *  check and an orange arrow with a bare number said nothing until the
   *  pointer rested on them. */
  short: (n: number) => string;
  known: (n: number) => string;
  /** The cases the counted alerts are on. The chip links to the first case
   *  with a page in the Security Onion console (R2-I2). */
  cases?: CaseLink[];
}) {
  // Plain dim words: a count of handled alerts is no condition, so it has no
  // colour and no box.
  const cls = 'inline-flex flex-shrink-0 items-center whitespace-nowrap text-meta text-dim';
  // An unknown count draws no chip of its own. Two "?" chips on every
  // endpoint row explained nothing (dogfood 2026-10-06, first hour C7). The
  // row shows one "uncounted" chip in their place, with the reason.
  if (count === null) return null;
  if (!count || count <= 0) return null;
  const linked = (cases ?? []).find((c) => !!c.url);
  if (linked?.url) {
    const others = (cases ?? []).filter((c) => c.id !== linked.id).map((c) => c.id);
    const label =
      `${known(count)}. Open case ${linked.id} in Security Onion.` +
      (others.length ? ` soc-ai found ${others.length === 1 ? 'case' : 'cases'} ${others.join(', ')} too.` : '');
    return (
      <a
        href={linked.url}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={label}
        title={label}
        onClick={(e) => e.stopPropagation()}
        className={`${cls} gap-0.5 text-accent hover:underline`}
      >
        {short(count)}
        <ArrowUpRight size={11} aria-hidden />
      </a>
    );
  }
  return (
    <span title={known(count)} className={cls}>
      {short(count)}
    </span>
  );
}

/** Why a row shows no handled counts: the index of the detection cannot
 *  search the flags. */
export const COUNTS_UNKNOWN =
  'Security Onion cannot count the acknowledged and escalated alerts of this detection. The index of this detection cannot search the flags. Expand the group to see what each event says.';

/** Derive 1-2 char avatar initials from a username or token:<name> string. */
function toInitials(owner: string): string {
  const name = owner.startsWith('token:') ? owner.slice(6) : owner;
  // Split on dot, underscore, hyphen, or space
  const parts = name.split(/[._\-\s]+/).filter(Boolean);
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase();
  return name.slice(0, 2).toUpperCase();
}

// Triage-state chip styling (E2.3). "unassigned" is the ABSENCE of an owner
// (state null) — rendered faint; the three real states carry their own colour:
// owned=accent, in_review=amber, done=green.
const STATE_LABEL: Record<TriageState, string> = {
  owned: 'Owned',
  in_review: 'In review',
  done: 'Done',
};
// The tone of each triage state on the StateChip (design system, 2026-12-05,
// finding system-3). In review waits on the analyst. Done is done. Owned is a
// state with no condition, so it is neutral.
const STATE_TONE: Record<TriageState, 'waits' | 'ok' | 'neutral'> = {
  owned: 'neutral',
  in_review: 'waits',
  done: 'ok',
};

/** A compact triage-state chip. `null` is the one dim word "Unassigned": a
 * missing value is no chip. flex-none + nowrap: these short labels must never
 * be truncated or broken mid-word. In a tight cell the whole chip wraps below. */
function StateChip({ state }: { state?: TriageState | null }) {
  if (!state) {
    return <span className="flex-none whitespace-nowrap text-meta text-faint">Unassigned</span>;
  }
  return (
    <UiStateChip tone={STATE_TONE[state]} data-triage-state={state} className="whitespace-nowrap">
      {STATE_LABEL[state]}
    </UiStateChip>
  );
}

/** The time of an event row in the one absolute format of the console: UTC
 *  with the date, the 24 h clock time and, unless `zone` is false, the zone
 *  ("2026-10-19 18:23:05 UTC"). A clock time alone was ambiguous in a 30 day
 *  window, and a run of events read "08:27:23 PM to 06:20:57 AM" across two
 *  days (dogfood 2026-10-19, R2-D17). The row showed the local time, beside
 *  the UTC times of the investigation page (round 3, T3). The title states
 *  the local time. */
function eventStamp(iso?: string, zone = true): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  const stamp = utcStamp(d.toISOString(), { seconds: true });
  return zone ? stamp : stamp.replace(/ UTC$/, '');
}

/** The entity an event-table cell may pivot to, or null when there is nothing
 * to pivot to.
 *
 * The backend does not send null for a missing endpoint or host — it sends the
 * EM-DASH placeholder it wants displayed. That string is truthy, so the obvious
 * `ev.host ? <link> : <text>` guard made every absent value a live link to
 * `/entity/%E2%80%94`, an entity page for a punctuation mark. Emptiness here is
 * a matter of VALUE, not truthiness, and host-shaped detections (no source.ip,
 * no destination.ip) hit it on two cells out of three. */
const PLACEHOLDER = '—';
function pivotTarget(value?: string | null): string | null {
  const v = value?.trim();
  return v && v !== PLACEHOLDER ? v : null;
}

/** The verdict-provenance chip for a single event row: whether this exact event
 * was investigated (green) or inherited a verdict (grey), AND WHEN that
 * investigation ran. Clickable when it has an investigation to open. Renders a
 * faint dash when the event has no verdict yet. `investigated` takes strict
 * priority over `inheritedReason` so a re-run's fresh direct verdict never shows
 * the stale "inherited" chip (dogfood #3). */
function ProvenanceBadge({ ev, onOpen }: { ev: AlertEvent; onOpen: (id: string) => void }) {
  const when = ev.investigatedAt
    ? `${ev.investigatedAt} ago`
    : inheritedWhen(ev.inheritedReason) ?? null;
  const kind = ev.investigated ? 'investigated' : ev.inheritedReason ? 'inherited' : null;
  if (!kind) return <span className="text-faint">—</span>;
  const direct = kind === 'investigated';
  // The verdict leads, as the one StateChip of a verdict, and the confidence
  // and the age follow as plain faint text: "True positive · 0.62 · 4d ago".
  // The chip said "inherited 4d ago" with no verdict, so a true positive
  // inside a group read like every other event (dogfood 2026-10-06). It was a
  // square mono chip of its own look, so one verdict had five looks (design
  // system, 2026-12-05, finding triage-10).
  const verdict = ev.verdict ? verdictMeta(ev.verdict) : null;
  const tail = verdict
    ? [ev.conf != null ? confidenceText(ev.conf) : null, when].filter(Boolean).join(' · ')
    : when
      ? `${kind} ${when}`
      : kind;
  const how = direct ? 'The investigation covers this exact event. Open the investigation.' : null;
  const title = verdict
    ? `${ev.inheritedReason ?? how ?? ''} ${direct ? 'Investigated directly.' : 'Inherited.'}`.trim()
    : ev.inheritedReason ?? how ?? '';
  // The accessible words keep the one sentence: "True positive 0.62, 4d ago".
  const words = verdict
    ? `${verdict.label}${ev.conf != null ? ` ${confidenceText(ev.conf)}` : ''}${when ? `, ${when}` : ''}`
    : tail;
  // The button takes its name from `words`, so its visible tail is hidden
  // from assistive technology. A plain span has no name: a screen reader
  // reads its text, so the tail stays readable there (review 2026-12-05, F5).
  const body = (named: boolean) => (
    <>
      {verdict && (
        <UiStateChip tone={stateTone(verdict.tone)} className="whitespace-nowrap">
          {verdict.label}
        </UiStateChip>
      )}
      {tail && (
        <span aria-hidden={named && verdict ? true : undefined} className="break-words text-meta text-faint">
          {verdict ? (
            <>
              <span aria-hidden>· </span>
              {tail}
            </>
          ) : (
            tail
          )}
        </span>
      )}
    </>
  );
  const cls = 'inline-flex min-w-0 max-w-full flex-wrap items-center gap-x-1.5 gap-y-0.5';
  if (ev.invId) {
    // The chip opens the investigation in the drawer of this page, so it has
    // no external-link arrow (triage-6). The tail underlines on hover.
    return (
      <button
        type="button"
        onClick={(e) => { e.stopPropagation(); onOpen(ev.invId!); }}
        title={title}
        aria-label={words}
        className={`${cls} group text-left [&>span:last-child]:group-hover:underline`}
      >
        {body(true)}
      </button>
    );
  }
  return (
    <span title={title} className={`${cls} cursor-help`}>
      {body(false)}
    </span>
  );
}

/** "1 true positive, 8 false positives": the verdict counts of a group, worst
 *  first, in the words lib/labels.ts gives each verdict. */
export function verdictCountsLine(counts: Record<string, number> | undefined): string {
  const order = ['true_positive', 'needs_more_info', 'inconclusive', 'false_positive'];
  const keys = Object.keys(counts ?? {}).sort(
    (a, b) => (order.indexOf(a) + 1 || 99) - (order.indexOf(b) + 1 || 99),
  );
  return keys
    .filter((k) => (counts?.[k] ?? 0) > 0)
    .map((k) => {
      const n = counts![k];
      const word = verdictLabel(k).toLowerCase();
      // "needs more info" reads "need more info" for more than one.
      const noun = n === 1 ? word : word === 'needs more info' ? 'need more info' : `${word}s`;
      return `${n} ${noun}`;
    })
    .join(', ');
}

/** What the row pill of a group shows. A group counts under the worst verdict
 *  among its runs in the page window (owner rule, 2026-10-14), and the pill
 *  shows that verdict. A group with no run in the window shows its standing
 *  verdict, inherited, with the age of the run behind it.
 *
 *  An older server sends no window verdict. The pill then keeps the standing
 *  verdict, and "inherited" means that the run investigated another alert of
 *  the group. */
interface RowPill {
  verdict: Verdict;
  conf: number | null;
  /** The run the pill opens. */
  invId: string | null;
  inherited: boolean;
  /** "3d ago", the age of an inherited verdict. */
  when: string | null;
  /** The ISO time behind `when`, for the UTC time in its hover. Null when
   *  an older server states the age in words only. */
  at: string | null;
  title: string | undefined;
}

function rowPill(g: AlertGroup): RowPill {
  const o = outcomeOf(g);
  if (g.windowVerdict === undefined || o.verdict === null) {
    return {
      verdict: g.verdict,
      conf: g.conf,
      invId: g.invId ?? null,
      inherited: g.inherited,
      when: inheritedWhen(g.inheritedReason),
      at: null,
      title: g.inherited
        ? g.inheritedReason ?? 'This verdict comes from an earlier investigation of this detection.'
        : undefined,
    };
  }
  if (o.inherited) {
    const when = o.at ? ago(o.at) : null;
    return {
      verdict: o.verdict,
      conf: o.conf,
      invId: o.invId,
      inherited: true,
      when,
      at: o.at ?? null,
      title:
        'No investigation of this detection ran in this window. The verdict comes from the newest ' +
        `earlier investigation${when ? `, ${when}` : ''}. Open the investigation.`,
    };
  }
  return {
    verdict: o.verdict,
    conf: o.conf,
    invId: o.invId,
    inherited: false,
    when: null,
    at: null,
    title: 'The worst verdict among the investigations in this window. Open the investigation.',
  };
}

/** The confidence column of a row: the confidence of the verdict on the pill. */
function rowConf(g: AlertGroup): number | null {
  return g.fallback ? g.conf : rowPill(g).conf;
}

/** The acknowledge scope of the header line, in each state of the toggle. */
export const ALERTS_ACKED_HIDDEN = ' · acknowledged and escalated alerts hidden';
export const ALERTS_ACKED_SHOWN = ' · acknowledged alerts included';
/** The hover of the toggle. The filter drops alert events, so a group can
 *  lose a part of its count, and a group with each event hidden leaves. */
export const HIDE_ACKED_TITLE =
  'Hide the acknowledged and escalated alert events. A group loses those events from its count, and a group with no other event leaves the list.';

/** The reason line of a row: the headline of the run behind the verdict the
 *  group counts under. The row showed a verdict chip and no reason, and the
 *  analyst opened each report to learn why (prod review 2026-11-12, ui-core
 *  8). null for a running, untriaged or pipeline-error row, and on an older
 *  server that sends no headline. */
export function rowReason(g: AlertGroup): string | null {
  if (g.triaging) return null;
  const o = outcomeOf(g);
  if (!o.verdict || o.verdict === 'untriaged' || !o.invId) return null;
  const text =
    o.invId === g.windowInvId ? g.windowHeadline : o.invId === g.invId ? g.headline : null;
  // In plain words: no field path, no tool id (triage-15).
  return plainReason(text) || null;
}

/** The hosts of a row: the source and the target of the run behind the pill
 *  (dogfood 2026-11-17, AA4). The row named the flow of the newest alert of
 *  the group beside the true positive pill of an older run. A row with no run
 *  ends, and an older server, keep the flow of the newest alert. */
export function rowFlow(
  g: AlertGroup,
  opts: { filtered?: boolean } = {},
): { src: string | null; dst: string | null } {
  // A query filter narrows the events of the group, and the server picks the
  // run behind the pill by rule name only. The run can be on another host,
  // so the row shows the ends of the newest event of the filtered group (lab
  // round 2026-11-22, WI5).
  if (opts.filtered && (g.src || g.dst)) return { src: g.src ?? null, dst: g.dst ?? null };
  const invId = rowPill(g).invId;
  const ends =
    invId && invId === g.windowInvId
      ? [g.windowSrc, g.windowDst]
      : invId && invId === g.invId
        ? [g.verdictSrc, g.verdictDst]
        : [null, null];
  if (ends[0] || ends[1]) return { src: ends[0] ?? null, dst: ends[1] ?? null };
  return { src: g.src ?? null, dst: g.dst ?? null };
}

/** The line of a row whose verdict comes from an event that the list hides.
 *  The row names the flow and the reason of that run, and the open group
 *  showed only another event (verify of 2026-12-22, v-first9-6). */
export function hiddenVerdictLine(g: AlertGroup): string | null {
  if (g.triaging) return null;
  const invId = rowPill(g).invId;
  if (!invId) return null;
  const closed =
    invId === g.windowInvId ? g.windowClosed : invId === g.invId ? g.verdictClosed : null;
  return closed ? `The verdict comes from an ${closed} event. The list hides that event.` : null;
}

/** The run that "Open report" opens: the run behind the pill (AA4). The
 *  button opened the newest run, a false positive under a true positive pill. */
export function reportRunId(g: AlertGroup): string | null {
  return rowPill(g).invId ?? g.invId ?? null;
}

/** The newest investigation of the group when its verdict differs from the
 *  verdict on the pill. The pill keeps the worst verdict of the window, and
 *  the row states the later verdict in one line with a link (AA4). */
export function laterRun(g: AlertGroup): { invId: string; text: string } | null {
  if (g.triaging || g.fallback || !g.invId) return null;
  const pill = rowPill(g);
  if (!pill.invId || pill.invId === g.invId) return null;
  if (!g.verdict || g.verdict === 'untriaged' || g.verdict === pill.verdict) return null;
  return {
    invId: g.invId,
    text: `A later investigation reached ${verdictLabel(g.verdict).toLowerCase()}.`,
  };
}

/** True when the group counts under a true positive. The row then carries a
 *  shape mark, so the row does not depend on the red of the pill alone. */
export function isThreatRow(g: AlertGroup): boolean {
  return !g.triaging && groupOutcome(g) === 'true_positive';
}

/** The window verdict of a group as a chip that opens its run, when the pill
 *  shows something else, and the count of each verdict. Both describe the
 *  runs inside the page window only. Nothing when the group holds one verdict
 *  and the pill already shows it. */
function VerdictMix({
  g,
  shown,
  onOpen,
}: {
  g: AlertGroup;
  /** The verdict on the pill, or null for the pipeline-error chip. */
  shown: Verdict | null;
  onOpen: (id: string) => void;
}) {
  const counts = g.verdictCounts ?? {};
  const kinds = Object.values(counts).filter((n) => n > 0).length;
  const o = outcomeOf(g);
  const chipVerdict = o.verdict && o.verdict !== 'untriaged' && !o.inherited && o.verdict !== shown ? o.verdict : null;
  if (!chipVerdict && kinds < 2) return null;
  const line = verdictCountsLine(counts);
  const chip = chipVerdict ? verdictMeta(chipVerdict) : null;
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-1" data-testid="verdict-mix">
      {chip && chipVerdict && (
        <button
          type="button"
          disabled={!o.invId}
          onClick={(e) => {
            e.stopPropagation();
            if (o.invId) onOpen(o.invId);
          }}
          title={`${counts[chipVerdict] ?? 1} ${chip.label.toLowerCase()} in this window. Open the investigation.`}
          {...chipProps(chip, { className: 'enabled:hover:brightness-125 disabled:cursor-default' })}
        >
          {chip.label}
          {o.conf != null ? ` ${confidenceText(o.conf)}` : ''}
        </button>
      )}
      {line && (
        <span
          data-testid="verdict-mix-line"
          className="min-w-0 break-words font-mono text-micro text-faint"
          title="The verdict of each alert of this group with an investigation in this window."
        >
          {line}
        </span>
      )}
    </span>
  );
}

/** Secondary, subtle red hint next to a group's standing verdict chip (E2.1):
 * the last RE-RUN of this rule crashed (error/cancelled/interrupted) or fell
 * back, while the real verdict still stands. Answers the "stayed at Needs Info"
 * mystery — the verdict chip stays primary; this is a quiet warning. */
/** The analyst verdict on the alert behind the row, when the pill shows
 *  another run. A newer model run hid it: the row read "False positive"
 *  while the analyst true positive stood (V1-A3). */
export function analystHint(
  g: Pick<AlertGroup, 'analystVerdict' | 'analystBy' | 'analystInvId'>,
  shownInvId: string | null,
): { text: string; title: string; invId: string } | null {
  if (!g.analystVerdict || !g.analystInvId || g.analystInvId === shownInvId) return null;
  const word = verdictLabel(g.analystVerdict).toLowerCase();
  return {
    text: `· analyst: ${word}`,
    title: `${g.analystBy || 'An analyst'} set the verdict of this alert to ${word} on another investigation. Open that investigation.`,
    invId: g.analystInvId,
  };
}

function LastRetryHint({ attempt }: { attempt: NonNullable<AlertGroup['lastAttempt']> }) {
  // "fallback" reads as "failed" for the operator; the other statuses name the
  // terminal state directly ("error"/"cancelled"/"interrupted").
  const label = attempt.status === 'fallback' ? 'failed' : attempt.status;
  const outcome = attempt.status === 'fallback' ? 'failed with a pipeline fallback' : `ended in ${attempt.status}`;
  return (
    <span
      title={`The newest investigation of this detection ${outcome} ${attempt.ago} ago. The standing verdict comes from an earlier investigation.`}
      className="flex min-w-0 items-center flex-wrap text-meta text-dim"
    >
      <span className="break-words">· last retry {label} {attempt.ago} ago</span>
    </span>
  );
}

/** Pull a compact "12m ago" fragment out of the enriched inheritedReason
 * ("Inherited — investigated 12m ago on X→Y (investigation …)") for the inline
 * hint. Returns null when no relative-time fragment is present. */
function inheritedWhen(reason?: string | null): string | null {
  if (!reason) return null;
  const m = reason.match(/(\d+\s*[smhdw](?:in|ec|our|ay)?s?)\s+ago/i);
  return m ? `${m[1]} ago` : null;
}

function cmpGroups(a: AlertGroup, b: AlertGroup, key: SortKey, dir: SortDir): number {
  let result = 0;
  switch (key) {
    case 'count':
      result = a.count - b.count;
      break;
    case 'detection':
      result = a.name.localeCompare(b.name);
      break;
    case 'sev':
      // Unranked (no severity on the document) sorts last in either direction.
      if (!isRanked(a.sev) || !isRanked(b.sev)) {
        if (isRanked(a.sev) === isRanked(b.sev)) return 0;
        return isRanked(a.sev) ? -1 : 1;
      }
      result = SEV_RANK[a.sev] - SEV_RANK[b.sev];
      break;
    case 'verdict':
      result = verdictRank(a) - verdictRank(b);
      if (result === 0) return verdictTieBreak(a, b);
      break;
    case 'conf': {
      // The confidence on screen, the one of the verdict on the pill. null
      // sorts last in either direction.
      const ac = rowConf(a);
      const bc = rowConf(b);
      if (ac == null && bc == null) result = 0;
      else if (ac == null) result = 1;
      else if (bc == null) result = -1;
      else result = ac - bc;
      break;
    }
    case 'latest':
      // ISO strings sort chronologically; empty string sorts last
      result = (a.latestTs ?? '').localeCompare(b.latestTs ?? '');
      break;
  }
  return dir === 'asc' ? result : -result;
}

function matchView(g: AlertGroup, view: ViewId, me: string): boolean {
  switch (view) {
    case 'mine':
      // "Mine" = owned by the current user (E2.3). Falls back to "any owner"
      // when the current user is unknown (getMe failed) so the tab still filters.
      return me ? g.owner === me : !!g.owner && g.owner !== '';
    case 'inreview':
      return g.state === 'in_review';
    case 'critical':
      return g.sev === 'critical';
    case 'decision': {
      // Non-committed verdicts: NMI + inconclusive (terminal hedges) + untriaged,
      // by the verdict the group counts under in this window. A pipeline error
      // counts under no verdict, and it still waits on the analyst. A group
      // with a recommended action that waits for a person is a decision too:
      // the view left out nine true positives with a waiting Escalate (prod
      // review 2026-11-12, ui-core 8).
      if ((g.waitingActions ?? 0) > 0) return true;
      const v = groupOutcome(g);
      return v === null || v === 'needs_more_info' || v === 'inconclusive' || v === 'untriaged';
    }
    default:
      return true;
  }
}

/** The line of a held alert under the columns of its row. The event table can
 *  be wider than its card, so the line wraps in the room of the card: the
 *  viewport less the page gutters, and from 768 px less the sidebar too. */
function EventHold({ note }: { note: string }) {
  return (
    <div
      data-testid="event-hold"
      className="flex min-w-0 max-w-[calc(100vw-8rem)] items-start gap-1.5 text-text-2 md:max-w-[calc(100vw-22rem)]"
      style={{ gridColumn: '2 / -1' }}
    >
      <AlertTriangle size={12} className="mt-0.5 flex-none text-warn" aria-hidden />
      <span className="min-w-0 break-words">{note}</span>
    </div>
  );
}

function EventRow({ ev, g, selEvents, setSelEvents, navigate, openDrawer, huntEvent, ackState, onAck }: {
  ev: AlertEvent;
  g: AlertGroup;
  selEvents: Record<string, boolean>;
  setSelEvents: Dispatch<SetStateAction<Record<string, boolean>>>;
  navigate: ReturnType<typeof useNavigate>;
  openDrawer: (id: string) => void;
  huntEvent: (g: AlertGroup, ev: AlertEvent) => void;
  /** This session's acknowledge of the event: in flight, or written. */
  ackState?: 'pending' | 'done';
  onAck: (ev: AlertEvent) => void;
}) {
  // Resolved once per row: which of these are real values and
  // which are the backend's "—" placeholder (see pivotTarget).
  const srcPivot = pivotTarget(ev.src);
  const dstPivot = pivotTarget(ev.dst);
  const hostPivot = pivotTarget(ev.host);
  const hostIpPivot = pivotTarget(ev.hostIp);
  // The name of the row in its controls: the time of the alert, else its id.
  // The visible label of the Acknowledge button is the same for every row.
  const stamp = eventStamp(ev.ts);
  const which = stamp ? `at ${stamp}` : (ev.id ?? '');
  return (
    <div
      className="grid items-center gap-2.5 py-2 pl-[36px] pr-3.5 text-meta hover:bg-surface-2"
      style={{ gridTemplateColumns: EVENT_GRID }}
    >
      {/* per-event checkbox. It had no accessible name (R2-D18). */}
      <div onClick={(e) => e.stopPropagation()}>
        <Checkbox
          checked={!!(ev.id && selEvents[ev.id])}
          onChange={(checked) => {
            if (!ev.id) return;
            setSelEvents((prev) => ({ ...prev, [ev.id!]: checked }));
          }}
          onClick={(e) => e.stopPropagation()}
          aria-label={`Select the event ${which}`.trim()}
        />
      </div>
      {/* this alert's OWN timestamp: date, clock time, zone + relative age */}
      <div className="flex min-w-0 flex-col leading-tight">
        <UtcTime testId="event-time" className="whitespace-nowrap font-mono text-text-2" iso={ev.ts} />
        {ev.ago && <RelTime className="text-micro text-faint" iso={ev.ts} text={`${ev.ago} ago`} />}
      </div>
      {/* severity */}
      <div><SeverityTag sev={(ev.sev ?? 'unknown') as Severity} /></div>
      {/* src → dst:port — each endpoint pivots to its entity page.
          The backend sends BARE endpoints (the pivot value); the
          destination port renders exactly once here, hugging the
          dst (inside the same span group, outside the flex gap). */}
      {/* The same component as the group row, so the two rows give the
          source and the destination the same colour (ui-core 11). */}
      <div className="flex min-w-0 items-center">
        <FlowBadge
          src={ev.src}
          dst={ev.dst}
          port={ev.port}
          className="text-meta"
          onPivotSrc={srcPivot ? () => navigate(`/entity/${encodeURIComponent(srcPivot)}`) : undefined}
          onPivotDst={dstPivot ? () => navigate(`/entity/${encodeURIComponent(dstPivot)}`) : undefined}
        />
      </div>
      {/* The machine the detection fired ON: name, and beneath it
          the endpoint agent's own address when the backend could
          resolve one. It lives HERE and not in the flow cell on
          purpose — a host-shaped detection observed no
          connection, and rendering the address as an endpoint
          would invent one. On a flow alert hostIp is absent and
          this collapses back to the single name line. Both lines
          pivot independently; for a host detection the address is
          the only pivot the row has. */}
      <div className="flex min-w-0 flex-col leading-tight">
        {hostPivot ? (
          <span
            className="cursor-pointer break-words font-mono text-dim hover:text-text hover:underline"
            title={`Pivot to ${hostPivot}`}
            onClick={() => navigate(`/entity/${encodeURIComponent(hostPivot)}`)}
          >
            {ev.host}
          </span>
        ) : (
          <span className="break-words font-mono text-faint">{ev.host}</span>
        )}
        {hostIpPivot && (
          <span
            className="cursor-pointer break-words font-mono text-micro text-faint hover:text-dim hover:underline"
            title={`Pivot to ${hostIpPivot}`}
            onClick={() => navigate(`/entity/${encodeURIComponent(hostIpPivot)}`)}
          >
            {hostIpPivot}
          </span>
        )}
      </div>
      {/* verdict provenance + WHEN the investigation ran/inherited */}
      <div className="flex min-w-0 items-center">
        <ProvenanceBadge ev={ev} onOpen={openDrawer} />
      </div>
      {/* acknowledge or investigate this exact event. The Ack took four
          steps through the selection and the bulk bar (R2-I1). */}
      <div className="flex items-center justify-end gap-1.5">
        {ev.id && (
          <Button
            variant="quiet"
            onClick={(e) => {
              e.stopPropagation();
              onAck(ev);
            }}
            disabled={!!ackState}
            icon={ackState === 'done' ? <Check size={12} className="text-success" /> : undefined}
            aria-label={`${ackState === 'done' ? 'Acknowledged' : 'Acknowledge'} the event ${which}`.trim()}
            title={
              ackState === 'done'
                ? 'Security Onion acknowledged this event.'
                : 'Acknowledge this event in Security Onion.'
            }
            aria-busy={ackState === 'pending' || undefined}
          >
            {ackState === 'done' ? 'Acknowledged' : 'Acknowledge'}
          </Button>
        )}
        {/* Open goes to the investigation in the drawer, Investigate starts
            one. Neither is a primary: the row of the group holds it. */}
        {/* Open has the form of Open investigation on the row of the group:
            a quiet button with a chevron. It was a bordered button, a third
            form of one action (review 2026-12-06, triage-x9). */}
        {ev.invId ? (
          <Button variant="quiet" onClick={() => huntEvent(g, ev)}>
            Open
            <ChevronRight size={12} aria-hidden />
          </Button>
        ) : (
          <Button onClick={() => huntEvent(g, ev)} icon={<Sparkles size={12} />}>
            Investigate
          </Button>
        )}
      </div>
      {/* Why this alert stays open under a false positive that it inherits. */}
      {ev.holdNote && ackState !== 'done' && <EventHold note={ev.holdNote} />}
    </div>
  );
}

const WIDEST_RANGE = '30d';

/** The widest window that one alerts read answers on the range grid. */
const WIDE_WINDOW_MS = 30 * 86_400_000;

/**
 * The sentence of a failed read of a wide window (triage-14). A custom window
 * from Aug 15 to Dec 6 ended in a 503 and a card with no reason. A grid that
 * did not answer a window wider than 30 days names the way out. A failure on
 * a shorter window states nothing more: its cause is not the width.
 */
export function wideWindowReason(error: unknown, range: string, custom: CustomRange | null): string | null {
  const status = error instanceof ApiError ? error.status : null;
  const noAnswer = isRequestTimeout(error) || status === 503 || status === 504;
  if (!noAnswer) return null;
  const { from, to } = rangeBounds(range, custom);
  if (!(to - from > WIDE_WINDOW_MS)) return null;
  return 'The grid did not answer for this window. The window is wider than 30 days. Choose a shorter window.';
}

/** The windows the screen may widen to on landing, narrowest first. */
const LANDING_WINDOWS = ['7d', '30d'] as const;

/** True when the landing window `wider` is wider than `range`. Every preset
 *  under 7 days is narrower than both. An empty custom range is offered both
 *  too, and the probe picks the narrowest that holds a detection. */
function widerThan(wider: (typeof LANDING_WINDOWS)[number], range: string): boolean {
  if (range === WIDEST_RANGE) return false;
  if (range === '7d') return wider === '30d';
  return true;
}

/** "7d" as "7 days", "24h" as "24 hours", for a sentence. */
function windowWords(range: string): string {
  const m = range.match(/^(\d+)([mhd])$/);
  if (!m) return 'the window you chose';
  const n = Number(m[1]);
  const unit = m[2] === 'm' ? 'minute' : m[2] === 'h' ? 'hour' : 'day';
  return `${n} ${unit}${n === 1 ? '' : 's'}`;
}

/** "2026-10-19 18:05 UTC", the time of a read in the one absolute format of
 *  the console (R2-D17; round 3, T3). */
function readTime(ms: number): string {
  return utcStamp(new Date(ms).toISOString());
}

/**
 * Why the list is empty, named after the narrowest filter in force. "Widen the
 * time range" was the only answer, also where the cause was the Mine view, the
 * verdict filter or the query, and also at the widest window (D16, P9, RL13).
 */
function emptySentence(f: {
  view: ViewId;
  sevs: string[];
  verdicts: string[];
  q: string | null;
  hideAcked: boolean;
}): string {
  switch (f.view) {
    case 'mine':
      return 'No detection is assigned to you in this window.';
    case 'inreview':
      return 'No detection is in review in this window.';
    case 'critical':
      return 'No critical detection fired in this window.';
    case 'decision':
      return 'No detection needs a decision in this window.';
    default:
      break;
  }
  if (f.q) return 'No detection matches the query filter in this window.';
  if (f.verdicts.length) return 'No detection matches the verdict filter in this window.';
  if (f.sevs.length) return 'No detection matches the severity filter in this window.';
  // No "Widen the time range." tail: the probe of the wider windows offers a
  // button when one holds a detection, and the tail stood with no control
  // when none did (review 2026-12-06, triage-x14).
  if (f.hideAcked) {
    return 'No open detection in this window. The list hides acknowledged and escalated groups.';
  }
  return 'No detection fired in this window.';
}

/** A group write the console stopped waiting for, with the group's state at
 *  the press. The poll compares the rows against it to see the write land. */
interface PendingWrite {
  kind: 'ack' | 'escalate' | 'assign' | 'release';
  name: string;
  toastId: number;
  /** True for the toast of a press on more than one group. */
  shared: boolean;
  /** The filter the press ran under. A row that leaves the list under a
   *  different filter says nothing about the write. */
  queryKey: string;
  owner: string;
  acked: number | null;
  escalated: number | null;
}

const WRITE_NOUN: Record<PendingWrite['kind'], string> = {
  ack: 'acknowledgement',
  escalate: 'escalation',
  assign: 'assignment',
  release: 'release',
};

/** True when the polled row shows the timed-out write took effect. A row that
 *  left the list counts only for ack and escalate, and only under the filter
 *  of the press: hide-acknowledged drops a handled group from the list. */
function writeLanded(
  p: PendingWrite,
  g: AlertGroup | undefined,
  queryKey: string,
  me: string,
): boolean {
  if (p.queryKey !== queryKey) return false;
  switch (p.kind) {
    case 'ack':
      return !g || (g.ackedCount != null && g.ackedCount > (p.acked ?? 0));
    case 'escalate':
      return !g || (g.escalatedCount != null && g.escalatedCount > (p.escalated ?? 0));
    case 'assign':
      return !!g && !!g.owner && g.owner !== p.owner && (!me || g.owner === me);
    case 'release':
      return !!g && !g.owner;
  }
}

/** An acknowledge of a group that this session sent: on its way, or answered
 *  and not yet read back from the grid (walk 2026-11-23, Q3). */
export interface GroupAckMark {
  /** `partial`: Security Onion acknowledged some alerts of the press, and the
   *  acknowledge of the others failed (walk 2026-12-12, state C). */
  state: 'pending' | 'done' | 'partial';
  /** The filter of the press. */
  queryKey: string;
  /** The acknowledged count of the row at the press. */
  acked: number | null;
  /** What the press wrote, for a partial mark: the alerts that Security Onion
   *  acknowledged, the alerts that the press tried and the alerts left. */
  wrote?: AckMarkWrote;
}

/** True while the row of an acknowledged group keeps its mark: the list reads
 *  under the filter of the press, still lists the group, and shows no new
 *  acknowledged alert. */
export function ackMarkHolds(mark: GroupAckMark, g: AlertGroup | undefined, queryKey: string): boolean {
  if (mark.queryKey !== queryKey || !g) return false;
  return !(g.ackedCount != null && g.ackedCount > (mark.acked ?? 0));
}

/** What a press wrote, with the count left of the row now. The count stood at
 *  its value of the press, and the mark said "806 left" on a row with 797 open
 *  alerts. New alerts can raise the count of the row, and the press did not
 *  leave those, so the count left only falls. */
export function wroteNow(wrote: AckMarkWrote | undefined, g: AlertGroup): AckMarkWrote | undefined {
  if (!wrote) return undefined;
  return { ...wrote, left: Math.min(wrote.left, Math.max(0, g.count - (g.ackedCount ?? 0))) };
}

/** The mark of a row whose group this session acknowledged. The mark shows
 *  only what Security Onion acknowledged. A partial press is amber: the
 *  alerts whose acknowledge failed wait on the analyst. A press that
 *  acknowledged no alert gets no mark (walk 2026-12-12, state C). */
function GroupAckChip({ mark }: { mark: Pick<GroupAckMark, 'state' | 'wrote'> }) {
  const { state, wrote } = mark;
  const words = ackMarkWords(state, wrote);
  const warn = words.tone === 'warn';
  return (
    <span
      data-testid="group-ack-mark"
      data-state={state}
      role="status"
      title={words.title}
      // The words of a partial mark are wider than the verdict column, so they
      // wrap. They ran under the confidence of the row.
      className={cn(
        'inline-flex max-w-full items-start gap-1 text-meta',
        warn ? 'text-warn' : 'whitespace-nowrap text-success',
      )}
    >
      <span aria-hidden="true" className="mt-1 flex flex-none">
        {state === 'pending' ? <Spinner size={10} /> : warn ? <AlertTriangle size={11} /> : <Check size={11} />}
      </span>
      <span className="min-w-0">{words.text}</span>
    </span>
  );
}

/** The tone of an ack answer. A press that wrote nothing is not a success,
 *  and the green check said it was (R2-D15). */
function ackTone(r: AckGroupResult): ToastTone {
  if (r.failed > 0) return 'danger';
  return ackWroteNothing(r) ? 'info' : 'success';
}

/** The message and the tone after a bulk ack of more than one group.
 *
 *  Groups that wrote nothing are said apart from the groups that wrote. The
 *  already-acknowledged tail counts only the groups that wrote: a group that
 *  wrote nothing read its handled alerts again without the hide filter, so
 *  the "cannot hide them" sentence of the tail is not true of it.
 *
 *  A group where every write failed did not write. It read "Acknowledged 0
 *  alerts across 1 group · 5 events failed" with no reason (walk
 *  2026-12-12, state C). A press with a failed write now states the count of
 *  the alerts that Security Onion acknowledged, the reason and the next step. */
export function bulkAckMessage(
  answered: Array<{ g: AlertGroup; r: AckGroupResult }>,
  failedGroups: number,
  timedOut: number,
): [string, ToastTone] {
  const wrote = answered.filter(({ r }) => r.acked > 0);
  const tried = answered.filter(({ r }) => r.acked + r.failed > 0);
  const idle = answered.filter(({ r }) => ackWroteNothing(r));
  const acked = tried.reduce((n, { r }) => n + r.acked, 0);
  const failed = tried.reduce((n, { r }) => n + r.failed, 0);
  const idleAlready = idle.reduce((n, { r }) => n + (r.already_acked ?? 0), 0);
  const tailFacts = {
    capped: answered.some(({ r }) => r.capped),
    remaining: answered.reduce((n, { r }) => n + (r.remaining ?? 0), 0),
    already_acked: wrote.reduce((n, { r }) => n + (r.already_acked ?? 0), 0),
  };
  if (!tried.length && !failedGroups && !timedOut) {
    const remaining = idle.reduce((n, { r }) => n + (r.remaining ?? 0), 0);
    const sentences = [
      idleAlready > 0
        ? `${plural(idleAlready, 'alert')} of the ${plural(idle.length, 'group')} ${idleAlready === 1 ? 'is' : 'are'} already acknowledged.`
        : `No alert of the ${plural(idle.length, 'group')} waits for an acknowledge.`,
      'soc-ai wrote nothing.',
    ];
    if (remaining > 0) sentences.push(`${plural(remaining, 'alert')} left. Press again to continue.`);
    return [sentences.join(' '), 'info'];
  }
  if (failed > 0) {
    const groups = plural(tried.length, 'group');
    const sentences = [
      acked === 0
        ? `soc-ai acknowledged no alert of the ${groups}.`
        : `soc-ai acknowledged ${acked.toLocaleString()} of ${plural(acked + failed, 'alert')} across ${groups}.`,
      `The acknowledge of ${plural(failed, 'alert')} failed.`,
      // "did not answer" only when each group that Security Onion stopped got no answer.
      failedNextWords(
        firstCause(tried.map(({ r }) => r.failed_cause)),
        'acknowledge',
        'Acknowledge',
        tried.some(({ r }) => r.failed_cause === 'grid') &&
          tried.every(({ r }) => r.failed_cause !== 'grid' || r.failed_no_answer === true),
      ),
    ];
    if (idle.length) sentences.push(`${plural(idle.length, 'group')} ${idle.length === 1 ? 'is' : 'are'} already acknowledged.`);
    if (failedGroups) sentences.push(`The request of ${plural(failedGroups, 'group')} failed.`);
    sentences.push('The groups with a failed acknowledge stay selected.');
    if (timedOut) sentences.push(`${plural(timedOut, 'group')} did not answer yet.`);
    // The tail in whole sentences, as the message of one group states it. The
    // toast joined the fragment tail " · 4 alerts left" to the sentences
    // (review 2026-12-12, round 3).
    sentences.push(...ackTailParts(tailFacts).map((p) => `${p}.`));
    return [sentences.join(' '), 'danger'];
  }
  const parts: string[] = [];
  if (wrote.length) parts.push(`Acknowledged ${plural(acked, 'alert')} across ${plural(wrote.length, 'group')}`);
  if (idle.length) parts.push(`${plural(idle.length, 'group')} already acknowledged`);
  if (failedGroups) parts.push(`${plural(failedGroups, 'group')} failed. The failed groups stay selected. Select Acknowledge to try again.`);
  if (timedOut) parts.push(`${plural(timedOut, 'group')} did not answer yet`);
  const tone: ToastTone = failedGroups ? 'danger' : wrote.length ? 'success' : 'info';
  return [parts.join(' · ') + ackTail(tailFacts), tone];
}

/** A control of the page: Enter and the letter keys on it belong to the
 *  control, as on Needs you (NeedsYou.tsx CONTROL). */
const ROW_KEY_CONTROL = 'a[href], button, summary, select, textarea, [role="button"]';

export function Alerts() {
  const { paletteOpen, modalOpen } = useShell();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const [reloadKey, setReloadKey] = useState(0);
  // A chat card changed records: read the groups again (lib/chatActions.ts).
  useChatActionRefresh(() => setReloadKey((k) => k + 1));
  // Deep-link seed (see seedFromLink). Recomputed each render, but only the
  // first render's value reaches the useState calls below — after that the
  // controls own the filters.
  const seed = seedFromLink(searchParams);
  // The demo opens at 30 days: some of its seeded events are older than one day. The
  // server marks the page of the demo, so the first render knows it and the
  // screen sends no read of 24 hours first (outside review 2, A5). An explicit
  // ?range= stays the choice of the operator.
  const demo = useDemo();
  const copies = useDemoCopy().mode !== 'closed';
  const [filterTime, setFilterTime] = useState(seed.range ?? (pageIsDemo() ? '30d' : DEFAULT_RANGE));
  // Frozen at mount: an explicit ?range= IS an operator choice (made on the
  // Dashboard). The demo window note leaves such a window alone.
  const rangeFromLink = useRef(seed.range != null);
  // True once a link, a saved view, the demo or the analyst picked the window.
  // The landing widening below leaves a chosen window alone.
  const windowChosen = useRef(seed.range != null || pageIsDemo());
  // The window the screen widened from on landing, for the note that says so.
  const [widenedFrom, setWidenedFrom] = useState<string | null>(null);
  /** The analyst picked a window. The landing note no longer applies. */
  const chooseWindow = (range: string) => {
    windowChosen.current = true;
    setWidenedFrom(null);
    setFilterTime(range);
  };
  const [customRange, setCustomRange] = useState<CustomRange | null>(seed.custom);
  const [filterSevs, setFilterSevs] = useState<string[]>(seed.sevs); // [] = all
  const [filterVerdicts, setFilterVerdicts] = useState<string[]>(seed.verdicts); // [] = all
  const [hideAcked, setHideAcked] = useState(seed.hideAcked);
  // The feed hides the groups of a muted rule. The header states their count,
  // and its button shows them, each with the chip Muted (w9).
  const [showMuted, setShowMuted] = useState(false);
  // The deep-linked OQL filter. Seeded once like the rest; cleared from its
  // own chip in the filter bar (which also drops ?q= from the URL, so a reload
  // does not resurrect a filter the analyst just dismissed).
  const [filterQ, setFilterQ] = useState<string | null>(seed.q);
  // Current username — the "Mine" filter matches g.owner against it, and the
  // row actions use it to decide whose assignment they are toggling. Empty until
  // getMe resolves (falls back to "any owner" for the filter until then).
  const [me, setMe] = useState('');
  // A deployment with authentication off: no session owns a group, so the
  // owner controls, the Mine view and Save view do not show (triage-13).
  const [authOff, setAuthOff] = useState(false);
  useEffect(() => {
    getMe()
      .then((m) => {
        setMe(m.username);
        setAuthOff(m.signed_in === false);
      })
      .catch(() => {
        /* keep empty — the "Mine" filter degrades to "any owner" */
      });
  }, []);

  const alertQuery: AlertQuery = {
    ...(filterTime === 'custom' && customRange
      ? { range: 'custom', from: utcBound(customRange.from), to: utcBound(customRange.to) }
      : { range: filterTime }),
    hideAcked: hideAcked || undefined,
    // In alertQuery (not a one-off param) so the lazy event pages and the
    // representative pick fetched under this filter stay scoped to the same
    // set the rows on screen came from.
    q: filterQ || undefined,
  };
  const view = asViewId(searchParams.get('view'));
  const drawerId = searchParams.get('drawer');
  // useAsync captures pauseWhen at setup and can't see `drawerId` there (it's
  // not in the deps below), so track it in a ref and let pauseWhen consult
  // that instead — same gotcha/pattern as Investigations.tsx, Hunts.tsx, etc.
  const drawerOpenRef = useRef(false);
  drawerOpenRef.current = !!drawerId;
  // A filter the server refused. Polling it re-sent the same 400 every few
  // seconds (P7), so the poll stops until the filter changes.
  const badFilterRef = useRef(false);
  const { data: queue, loading, error, lastUpdated, failCount, refetch } = useAsync(
    // links: the same-flow siblings and the case ids of each row (R2-I9,
    // R2-I2). Only this screen asks for them.
    () => getAlerts({ ...alertQuery, links: true, includeMuted: showMuted || undefined }),
    [filterTime, customRange?.from, customRange?.to, hideAcked, filterQ, reloadKey, showMuted],
    {
      refetchInterval: 10000, // keep the grid + verdict/status badges live without a reload
      // Pause the 10s ES aggregation while an investigation drawer is open, so
      // the grid doesn't churn under the analyst; resumes on close.
      pauseWhen: () => drawerOpenRef.current || badFilterRef.current,
    }
  );
  // A filter that the parser refused, or one that the grid answered and
  // rejected for the type of a field. Both are the analyst's to correct, and
  // the same request gets the same 400 until the filter changes.
  const badFilter =
    error instanceof ApiError &&
    error.status === 400 &&
    (error.reason === 'bad_oql' || error.reason === 'query_rejected');
  badFilterRef.current = badFilter;

  // Which window the rows on screen came from. A range change keeps the old
  // rows while the new window loads, and the header went on showing the 24h
  // figures under a pressed 30d chip for about 6 s (P5). A response that lands
  // after a filter change always belongs to the new filter: useAsync drops the
  // older ones.
  const windowKey = [filterTime, customRange?.from, customRange?.to, hideAcked, filterQ].join('|');
  const [dataWindow, setDataWindow] = useState(windowKey);
  useEffect(() => {
    if (lastUpdated != null) setDataWindow(windowKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lastUpdated]);
  const switchingWindow = loading && !!queue && dataWindow !== windowKey;

  // The landing window. A real grid's open alerts are often days old, and the
  // screen opened on an empty 24 h list with a 30 d window of 4 groups behind
  // it (dogfood 2026-10-06). When the default window comes back empty on a
  // plain landing, the screen reads 7 d and then 30 d, once, and lands on the
  // narrowest window that holds a group, the way Investigations does. A link,
  // a saved view or a pick by the analyst names the window, and nothing is
  // probed then.
  const plainLanding = useRef(
    !seed.verdicts.length && !seed.sevs.length && !seed.q && !searchParams.get('view'),
  );
  const probed = useRef(false);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  // The first read of the default window decides the landing once. A list
  // that has rows on landing is not widened later, when it empties.
  useEffect(() => {
    if (!plainLanding.current || windowChosen.current || probed.current) return;
    if (loading || error || !queue || filterTime !== DEFAULT_RANGE) return;
    if (queue.groups.length > 0) probed.current = true;
  }, [queue, loading, error, filterTime]);

  // The rows, and separately whether they are all the rows. The grid caps every
  // terms aggregation, so past the cap these are a floor — see `truncated`.
  const groups = queue?.groups;

  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  // Events live behind a lazy fetch — pulled the first time a group is expanded.
  const [groupEvents, setGroupEvents] = useState<Record<string, AlertEvent[]>>({});
  const [eventsLoading, setEventsLoading] = useState<Record<string, boolean>>({});
  // Per-group "Load more" state: whether another page likely exists, and whether
  // a follow-up page is currently fetching.
  const [eventsMore, setEventsMore] = useState<Record<string, boolean>>({});
  const [eventsLoadingMore, setEventsLoadingMore] = useState<Record<string, boolean>>({});
  // Why a group's first page could not be fetched, keyed like the maps above.
  // A failed page is NOT cached as an empty one: "No events in window." is a
  // claim about the grid, and a 503 supports no such claim — it read as a
  // group with nothing in it, with no way to ask again short of a filter change.
  const [eventsError, setEventsError] = useState<Record<string, string>>({});
  // Bumped by the filter-reset effect. A page already in flight when the
  // filter changes cannot be cancelled, but it can be ignored when it lands:
  // written into the freshly cleared map it sat under the NEW filter, and the
  // cached-key guard in fetchFirstPage then kept it there.
  const eventsEpoch = useRef(0);
  // Which event buckets (keyed "<groupKey>:<bucketIndex>") an analyst has
  // unfolded into individual rows via "Show each".
  const [openBuckets, setOpenBuckets] = useState<Record<string, boolean>>({});
  const [starting, setStarting] = useState<AlertGroup | null>(null);
  const [selEvents, setSelEvents] = useState<Record<string, boolean>>({});
  // How much is selected right now, readable from the filter-change effect
  // without making that effect depend on (and re-run for) every tick.
  const selectedRef = useRef(0);
  const [ackingEvents, setAckingEvents] = useState(false);
  const [density, setDensity] = useState<Density>('comfortable');
  // Under 1280 px the row folds Owner and Tags into the detection cell.
  const wideTable = useMediaQuery(WIDE_TABLE_QUERY);
  // A list with a campaign chip gives the tags column the width of the chip
  // on one line (review round 3, T5).
  const campaignTags = wideTable && !!groups?.some((g) => !!g.campaign);
  const grid = !wideTable
    ? GRID_NARROW
    : campaignTags
      ? (authOff ? gridNoOwnerOf : gridOf)(ALERT_TAGS_COLUMN_CAMPAIGN)
      : authOff
        ? GRID_NO_OWNER
        : GRID;
  const gridMinWidth =
    (wideTable ? (authOff ? GRID_NO_OWNER_MIN_WIDTH : GRID_MIN_WIDTH) : GRID_NARROW_MIN_WIDTH) +
    (campaignTags ? TAGS_EXTRA : 0);

  // ---- keyboard-first triage (E2.5) --------------------------------------
  // Index of the keyboard-focused group row within the visible list; -1 = none.
  // Vim-style j/k (+ arrows) move it, o/Enter open, a/e/i act, x selects.
  // Keyboard focus is tracked by STABLE group key, not list index: the 10s poll
  // re-sorts `visible` and can insert new groups above the focused row, so an
  // index would silently re-point at a DIFFERENT detection between polls (`a`/`e`
  // would then ack/escalate the wrong group). The index is derived from the key
  // each render below; focus drops when the focused row leaves the list.
  const [focusedKey, setFocusedKey] = useState<string | null>(null);
  const [keyHelpOpen, setKeyHelpOpen] = useState(false);
  // Per-row element refs so the focused row can be scrolled into view as focus
  // moves. Keyed by group id; stale keys are harmless (a WeakMap-ish plain map).
  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  // The row whose drawer is open, read on close. A getter so it resolves the
  // row element at close time: a reload can replace the element.
  const drawerRowKeyRef = useRef<string | null>(null);
  const drawerReturnRef = useMemo<RefObject<HTMLElement | null>>(
    () => ({
      get current() {
        const key = drawerRowKeyRef.current;
        return key ? (rowRefs.current[key] ?? null) : null;
      },
    }),
    [],
  );
  // Shared sort mechanics; clicking a new column here starts it descending.
  const { sort, setSort, toggleSort, caret, headerCls: hdrCls } = useSort<SortKey>(
    seed.sort ?? DEFAULT_SORT,
    'desc',
  );
  // The filters go back into the URL on every change (see writeFiltersToParams).
  // `replace`, so a filter change is not a Back step.
  useEffect(() => {
    setSearchParams(
      (prev) => {
        const next = writeFiltersToParams(prev, {
          range: filterTime,
          custom: customRange,
          sevs: filterSevs,
          verdicts: filterVerdicts,
          hideAcked,
          sort,
        });
        return next.toString() === prev.toString() ? prev : next;
      },
      { replace: true },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterTime, customRange?.from, customRange?.to, filterSevs, filterVerdicts, hideAcked, sort]);

  // Results (ack / triage batch summaries) go to the app-wide toaster instead of
  // stacking dismissible strips in this header.
  const { toast, dismiss: dismissToast } = useToast();

  // ---- group-ack strip ---------------------------------------------------
  const [acking, setAcking] = useState(false);
  const [ackingCount, setAckingCount] = useState(0);
  const [ackingAlertTotal, setAckingAlertTotal] = useState(0);
  // A rejected write goes out as 'danger': the toaster keeps that tone until
  // it is dismissed, where a 'success' wears the green check and is gone at 6s,
  // which read as the write having landed to anyone who glanced and looked away.
  const showAckMsg = (m: string, tone: ToastTone = 'success', cause: WriteCause | null = null) =>
    toast({
      message: m,
      tone: isDemoSentence(m) ? 'info' : tone,
      // A write that the audit trail or Security Onion stopped names Status
      // as its next step, and the toast opens it (walk 2026-12-12).
      ...(cause ? { action: { label: 'Open Status', onClick: () => navigate(STATUS_HREF) } } : {}),
    });

  // ---- group-hunt reason strip -------------------------------------------
  const [huntReason, setHuntReason] = useState<string | null>(null);
  const huntReasonTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const showHuntReason = (m: string) => {
    setHuntReason(m);
    if (huntReasonTimer.current) clearTimeout(huntReasonTimer.current);
    huntReasonTimer.current = setTimeout(() => setHuntReason(null), 12000);
  };
  // Track which group rows are currently resolving their representative event.
  const [huntGroupPending, setHuntGroupPending] = useState<Record<string, boolean>>({});

  // ---- auto-triage strip -------------------------------------------------
  const [triaging, setTriaging] = useState(false);
  const [pct, setPct] = useState(0);
  const [triageStatus, setTriageStatus] = useState<AutoTriageStatus | null>(null);
  // True while the batch on screen is the header sweep over SWEEP_RANGE. A
  // selection names no window, so its lines say none.
  const [triageSweep, setTriageSweep] = useState(false);
  const triageTimer = useRef<ReturnType<typeof setInterval> | null>(null);
  // Whether this screen is still on the page. The start POST can outlive it
  // (api.ts gives the request 20s; the analyst may navigate away sooner), and
  // the unmount cleanup can only clear an interval that already exists — one
  // installed by a `.then` landing after it would poll the status route every
  // 2s for the rest of the sweep from a screen nobody is looking at.
  const mountedRef = useRef(true);
  // Severity floor for the global sweep button ("High and up" by default).
  const [triageFloor, setTriageFloor] = useState<string>('high');
  // The confirm of the header Bulk Investigate is open (triage-13).
  const [bulkAsk, setBulkAsk] = useState(false);
  // A row with no investigation that the drawer walk shows (triage-5).
  const [peekKey, setPeekKey] = useState<string | null>(null);

  const showTriageMsg = (m: string) => toast({ message: m, tone: 'info' });

  // Why a start that never landed is reported the way it is.
  //
  // "Bulk Investigate failed to start" is a claim about the SERVER, and only a
  // server that answered can support it. An ApiError means the API responded
  // and refused: its message is the wire's `detail.hint`, the sentence written
  // for the analyst ("…retry shortly"), which the old toast dropped — leaving a
  // failure that named no cause and no next step. Anything else is a transport
  // failure with NO response at all: api.ts's 20s client budget fired, or the
  // network dropped. On a stalled grid that is exactly what happens — the
  // browser aborts the POST at 20s while the backend goes on running the sweep
  // it already accepted — so "failed to start" is not merely vague there, it is
  // false, and it invites a second click and a duplicate sweep over the same
  // alerts. Unknown is not failure: report that we got no answer, and point at
  // the surface that does know.
  // Close a sentence somebody else wrote. Both halves of this report end by
  // quoting one: the wire's `detail.hint`, or api.ts's transport message. How
  // they are punctuated is not ours to decide — api.ts's network failure is a
  // QUESTION ("…is the soc-ai API reachable?") — so add the full stop only when
  // the author left the sentence open, and never restyle one they closed.
  const endSentence = (s: string): string => {
    const text = s.trim();
    return /[.!?…]$/.test(text) ? text : `${text}.`;
  };
  const triageStartFailure = (err: unknown): string => {
    // The server's sentence, or the transport's.
    const detail = err instanceof Error ? err.message.trim() : '';
    if (err instanceof ApiError) {
      return `The API refused Bulk Investigate. ${endSentence(
        detail || `The API answered ${err.status}`,
      )}`;
    }
    // The next step leads here, because it is the part that stops a duplicate
    // sweep; the transport's own words follow it.
    return (
      'Bulk Investigate gave no answer. The sweep may have started. Check the ' +
      `Auto-Investigate panel on Status before you start another sweep. ${endSentence(
        detail || 'The request did not complete',
      )}`
    );
  };

  // The durable half of that report. The toast is the notice; this strip is the
  // record, and it stays until the next attempt — a click that failed used to
  // leave no trace at all once the 6s toast expired. It cannot collide with the
  // in-progress activity slot below: a failed start means `triaging` is false,
  // and any new attempt clears this first.
  const [triageError, setTriageError] = useState<string | null>(null);
  // The refusal of the demo, once and in the neutral tone, with no toast.
  const [triageDemo, setTriageDemo] = useState<string | null>(null);

  // A summary of how a batch landed — never let it finish silently. When the
  // backend carries a per-reason skip breakdown (E2.2), each reason is its own
  // sentence, so an operator can see WHY work was skipped
  // (bulkInvestigateSummary).

  // The pause of automatic acknowledge. The jobs row of Status stated it, and
  // this page said nothing while alerts waited (walk 2026-12-12, state D). An
  // older server, or a test double, can answer with no body.
  const ackPauseRead = useAsync(async () => (await getAutoTriageStatus()) ?? null, [], {
    refetchInterval: 60_000,
  });
  const ackPause = openAckPause(ackPauseRead.data);

  // Pass alertIds to triage exactly that selection; omit for the global sweep.
  // minSeverity only applies to the global sweep (ignored when alertIds given).
  const startTriage = (alertIds?: string[], minSeverity?: string) => {
    const sweep = !alertIds?.length;
    // The summary of a sweep names its window, because the list on screen can
    // show another one. The summary of a finished batch names it in its first
    // sentence, so only a note of the server takes the head.
    const scoped = (msg: string): string => (sweep ? `${SWEEP_HEAD}: ${msg}` : msg);
    setTriaging(true);
    setTriageSweep(sweep);
    setTriageError(null);
    setTriageDemo(null);
    setPct(0);
    if (triageTimer.current) clearInterval(triageTimer.current);
    const finish = (msg: string | null) => {
      if (triageTimer.current) clearInterval(triageTimer.current);
      if (!mountedRef.current) return;
      setPct(100);
      setTimeout(() => {
        if (mountedRef.current) setTriaging(false);
      }, 900);
      setReloadKey((k) => k + 1); // pull in the verdicts the batch produced
      ackPauseRead.refetch(); // a batch can open or close the pause
      if (msg) showTriageMsg(msg);
    };
    const poll = () => {
      getAutoTriageStatus()
        .then((s) => {
          if (!mountedRef.current) return;
          // skipped never enters the worker, so progress is processed/total.
          const done = s.hunted + s.failed;
          setPct(s.total ? Math.round((100 * done) / s.total) : 0);
          setTriageStatus(s);
          if (!s.active) finish(bulkInvestigateSummary(s, sweep));
        })
        .catch(() => finish('The status check for Bulk Investigate failed'));
    };
    // The sweep names its window to the server. The server default is the
    // same 24 hours, and the words on the button come from the same constant.
    startAutoTriage(sweep ? { minSeverity, range: SWEEP_RANGE } : { alertIds })
      .then((s) => {
        // Landed after the analyst left: nothing to show, and no poll to start.
        if (!mountedRef.current) return;
        if (!s.active) {
          // nothing to hunt, or the batch already wrapped up — show why
          if (s.note) finish(scoped(s.note));
          else finish(s.total ? bulkInvestigateSummary(s, sweep) : scoped('Nothing to investigate'));
          return;
        }
        // Surface the backend's start note up-front (e.g. "triaging 6 selected
        // (2 already triaged)") so a partial selection isn't a mystery.
        if (s.note) showTriageMsg(s.note);
        // Refresh the list ~1.5 s after start so rows flip to "Triaging…"
        // before investigations have completed (the finish() bump handles verdicts).
        setTimeout(() => {
          if (mountedRef.current) setReloadKey((k) => k + 1);
        }, 1500);
        triageTimer.current = setInterval(poll, 2000);
      })
      .catch((err: unknown) => {
        if (!mountedRef.current) return;
        setTriaging(false);
        const refused = demoRefusal(err);
        if (refused) {
          setTriageDemo(refused);
          return;
        }
        const msg = triageStartFailure(err);
        setTriageError(msg);
        // 'danger', so the toaster's own rule applies and it persists until
        // dismissed. As an 'info' it inherited the 6s auto-dismiss and was gone
        // from the screen before an analyst who looked away had read it.
        toast({ message: msg, tone: 'danger' });
      });
  };

  // Kick off triage when the command palette requests it. The palette carries
  // the intent in the navigation STATE (not a shell nonce): Alerts is code-split
  // and the palette navigates here before this screen mounts, so a nonce bumped
  // pre-mount is seeded away and never observed. A location.state flag arrives on
  // the mount navigation (and on a repeat request while already here, which gets
  // a fresh location.key), and is cleared immediately so a refresh or Back can't
  // re-fire it.
  useEffect(() => {
    if ((location.state as { autoTriage?: boolean } | null)?.autoTriage) {
      startTriage(undefined, triageFloor);
      navigate(location.pathname + location.search, { replace: true, state: {} });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.key]);

  useEffect(() => {
    // Set on mount as well as at declaration: a dev-mode double-invoke runs
    // this cleanup once before the mount that counts, and the flag must come
    // back up with it.
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (triageTimer.current) clearInterval(triageTimer.current);
      if (huntReasonTimer.current) clearTimeout(huntReasonTimer.current);
    };
  }, []);

  // Reset row expansion + cached events when the query that produced them
  // changes. hideAcked is part of alertQuery, so a per-group event page fetched
  // with the old value is stale under the new filter — clear it too, else an
  // expanded group shows acknowledged events after "Hide acknowledged" is on.
  useEffect(() => {
    eventsEpoch.current += 1;
    setExpanded({});
    setGroupEvents({});
    setEventsLoading({});
    setEventsMore({});
    setEventsLoadingMore({});
    setEventsError({});
    // Bucket-unfold state is keyed on "<groupKey>:<bucketIndex>", and the
    // index is only stable within one fetched event page — the group key
    // alone collides across a filter change, so a stale unfold would show
    // the new flood pre-expanded instead of summarized.
    setOpenBuckets({});
    // The cached event pages these ids came from were just discarded, so any
    // per-event selection now points at rows that are off-screen and may fall
    // outside the new window — clear it too, else the bulk bar keeps offering
    // "Ack N events" against ES ids the analyst can no longer see (F59).
    setSelEvents({});
    // The same argument applies to GROUPS, and more sharply. A group selection
    // is a `kind:name` KEY, but every bulk action resolves it against the
    // CURRENT `groups` array to get the representative event id — so a group
    // that falls outside the new filter keeps inflating the strip's count while
    // contributing nothing to the action it appears to be part of. That is the
    // count lying about the work, which is the whole disease this screen keeps
    // catching. Unlike the paged lists, this screen refetches its entire result
    // set on a filter change, so there is no legitimate off-page selection to
    // preserve here.
    //
    // This is ALSO what lets the filter row stay on screen during a selection.
    // The row used to be hidden while selecting, which prevented a stranded
    // selection structurally — by removing the controls. That cure cost Hunts
    // its only filter and blanked a live search term, so the guarantee is made
    // here instead: change a filter and the selection is dropped, out loud.
    if (selectedRef.current > 0) {
      showAckMsg('The filter changed. The screen cleared the selection.');
    }
    sel.clear();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filterTime, customRange?.from, customRange?.to, hideAcked, filterQ]);

  const setView = (v: ViewId) => {
    searchParams.set('view', v);
    setSearchParams(searchParams, { replace: true });
  };
  const openDrawer = (id: string) => {
    // Remember the row the drawer belongs to, so Escape hands focus back to
    // it. A row opened by a key or a click on the row body has no focused
    // control, and focus used to land on BODY (fleet P13).
    const active = document.activeElement as HTMLElement | null;
    const fromRow = active?.closest?.('[data-group-key]')?.getAttribute('data-group-key');
    // A re-run from inside the open drawer swaps the run and keeps the row.
    if (!drawerId || fromRow) {
      const byInv = groups?.find((g) => g.invId === id);
      drawerRowKeyRef.current = fromRow ?? focusedKey ?? (byInv ? groupKey(byInv) : null);
    }
    setStarting(null);
    setPeekKey(null);
    searchParams.set('drawer', id);
    setSearchParams(searchParams);
  };
  // Stable so AlertDrawer's poll-timer effect (dep: onComplete) doesn't reset
  // every parent re-render.
  const onDrawerComplete = useCallback(() => setReloadKey((k) => k + 1), []);

  // Session-local record of drawer-initiated group acks (rule → epoch ms).
  // The ES agg lags a fresh ack by seconds-to-minutes, so hide the group
  // optimistically; a group whose latest event postdates the ack re-surfaces.
  const [optimisticAcked, setOptimisticAcked] = useState<Record<string, number>>({});
  const onDrawerAcked = useCallback((ruleName: string) => {
    setOptimisticAcked((m) => ({ ...m, [ruleName]: Date.now() }));
    setReloadKey((k) => k + 1);
  }, []);
  const closeDrawer = () => {
    setStarting(null);
    setPeekKey(null);
    searchParams.delete('drawer');
    setSearchParams(searchParams);
    setReloadKey((k) => k + 1); // refresh verdict badges after a look
  };

  // Open the existing report behind a group, or start a new investigation.
  // For a new hunt the drawer opens IMMEDIATELY in a "starting" state (no list
  // flash), then swaps to the real investigation once it's created.
  // A start that failed leaves a line on its row until the next attempt
  // (triage-2). The drawer closed, the row still read "Untriaged", and the
  // one notice was an info toast that closed by itself after 6 s. A 409 is
  // no failure: an investigation of the alert is in progress, and an info
  // toast says so.
  const [startFailed, setStartFailed] = useState<Record<string, { lead: string; detail: string; retry: () => void }>>(
    {},
  );
  const clearStartFailed = (g: AlertGroup) =>
    setStartFailed((m) => {
      const gk = groupKey(g);
      if (!(gk in m)) return m;
      const next = { ...m };
      delete next[gk];
      return next;
    });
  const reportStartFailure = (g: AlertGroup, err: unknown, retry: () => void) => {
    const detail = err instanceof Error ? err.message.trim() : '';
    const refused = demoRefusal(err);
    if (refused) {
      showTriageMsg(refused);
      return;
    }
    if (err instanceof ApiError && err.status === 409) {
      showTriageMsg(detail || 'An investigation of this alert is in progress.');
      return;
    }
    const lead =
      err instanceof ApiError
        ? `soc-ai could not start the investigation. The server refused the request with HTTP ${err.status}.`
        : 'soc-ai got no answer from the server. The investigation may have started. Check the Investigations list before you try again.';
    setStartFailed((m) => ({ ...m, [groupKey(g)]: { lead, detail, retry } }));
  };
  const hunt = (g: AlertGroup) => {
    const report = reportRunId(g);
    if (report) {
      openDrawer(report);
      return;
    }
    clearStartFailed(g);
    setStarting(g);
    startHunt(g.id)
      .then((invId) => openDrawer(invId))
      .catch((err: unknown) => {
        setStarting(null);
        reportStartFailure(g, err, () => hunt(g));
      });
  };

  // Investigate ONE exact event from an expanded group row (not the group's
  // representative). Opens the existing investigation when this event already
  // has one; otherwise starts a hunt on this event's own es_id. Falls back to
  // the group only when the event carries no id.
  const huntEvent = (g: AlertGroup, ev: AlertEvent) => {
    if (ev.invId) {
      openDrawer(ev.invId);
      return;
    }
    if (!ev.id) {
      hunt(g);
      return;
    }
    clearStartFailed(g);
    setStarting(g);
    startHunt(ev.id)
      .then((invId) => openDrawer(invId))
      .catch((err: unknown) => {
        setStarting(null);
        reportStartFailure(g, err, () => huntEvent(g, ev));
      });
  };

  // Hunt the most-representative event in a collapsed group (most-common-flow
  // selection). Calls /alerts/representative, then /hunt, then opens the drawer.
  // Shows the selection rationale in a dismissible strip so the operator knows
  // which event was chosen and why.
  const huntGroup = (g: AlertGroup) => {
    const gk = groupKey(g);
    clearStartFailed(g);
    setHuntGroupPending((s) => ({ ...s, [gk]: true }));
    getRepresentative(g, alertQuery)
      .then((rep) => {
        showHuntReason(`The investigation uses the representative event: ${utcTimesInText(rep.reason)}`);
        setStarting(g);
        return startHunt(rep.alert_id);
      })
      .then((invId) => openDrawer(invId))
      .catch((err: unknown) => {
        setStarting(null);
        // The strip above named the event this hunt would use; with no hunt
        // it describes nothing, and beside the refusal it would contradict it.
        setHuntReason(null);
        // e.g. 409 hunt_in_progress — same report as hunt()/huntEvent(), so the
        // drawer does not just flash and close with nothing to say why.
        reportStartFailure(g, err, () => huntGroup(g));
      })
      .finally(() => setHuntGroupPending((s) => ({ ...s, [gk]: false })));
  };

  // ---- writes the console stopped waiting for -------------------------------
  // A client abort is not a failed write. On a slow grid the ack or the case
  // landed 60 to 75 s after the abort, under a red "Could not escalate" toast
  // that stayed after the row was gone (dogfood 2026-10-01, RL2). So a timed-out
  // write is recorded here with the group's state at the press, and the poll
  // below dismisses its notice once the rows show the change landed.
  const pendingWrites = useRef<Record<string, PendingWrite>>({});
  const queryKey = JSON.stringify(alertQuery);
  const noteTimedOut = (g: GroupRef, kind: PendingWrite['kind'], err: Error) => {
    const toastId = toast({
      message: `No answer yet for the ${WRITE_NOUN[kind]} of ${g.name}. ${err.message}`,
      tone: 'info',
      duration: 0,
    });
    watchWrite(g, kind, toastId);
  };
  /** Keep a write with no answer until the poll shows that it landed. A
   *  `shared` toast names more groups than this one, so it stays on screen. */
  const watchWrite = (g: GroupRef, kind: PendingWrite['kind'], toastId: number, shared = false) => {
    const gk = groupKey(g);
    const prior = pendingWrites.current[gk];
    if (prior && !prior.shared) dismissToast(prior.toastId);
    pendingWrites.current[gk] = {
      kind,
      name: g.name,
      toastId,
      shared,
      queryKey,
      owner: g.owner ?? '',
      acked: g.ackedCount ?? null,
      escalated: g.escalatedCount ?? null,
    };
  };
  useEffect(() => {
    if (!groups) return;
    const byKey = new Map(groups.map((g) => [groupKey(g), g]));
    for (const [gk, p] of Object.entries(pendingWrites.current)) {
      if (!writeLanded(p, byKey.get(gk), queryKey, me)) continue;
      if (!p.shared) dismissToast(p.toastId);
      delete pendingWrites.current[gk];
      toast({ message: `The ${WRITE_NOUN[p.kind]} of ${p.name} is complete.`, tone: 'success' });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groups]);

  // This session's acknowledges of groups, by group key (walk 2026-11-23,
  // Q3). The grid took a minute to answer and to hide the group, and for that
  // minute the row stayed checked under the same press. The row now reads
  // "Acknowledging" while the write is on its way and "Acknowledged" after
  // the answer, until a list read shows the change.
  const [groupAck, setGroupAck] = useState<Record<string, GroupAckMark>>({});
  const markAck = (entries: Array<[AlertGroup, GroupAckMark['state'] | null, AckGroupResult?]>) =>
    setGroupAck((m) => {
      const next = { ...m };
      for (const [g, state, r] of entries) {
        const gk = groupKey(g);
        if (state) {
          next[gk] = {
            state,
            queryKey: m[gk]?.queryKey ?? queryKey,
            acked: m[gk]?.acked ?? g.ackedCount ?? null,
            ...(r ? { wrote: { acked: r.acked, tried: r.acked + r.failed, left: r.remaining ?? 0 } } : {}),
          };
        } else {
          delete next[gk];
        }
      }
      return next;
    });
  useEffect(() => {
    if (!groups) return;
    const byKey = new Map(groups.map((g) => [groupKey(g), g]));
    setGroupAck((m) => {
      const kept = Object.entries(m).filter(([gk, mark]) => ackMarkHolds(mark, byKey.get(gk), queryKey));
      return kept.length === Object.keys(m).length ? m : Object.fromEntries(kept);
    });
  }, [groups, queryKey]);

  // This session's acknowledges of single events, keyed by event id. An
  // expanded group does not read its events again after a write, so the row
  // reads its Ack state from here.
  const [eventAck, setEventAck] = useState<Record<string, 'pending' | 'done'>>({});

  /** Acknowledge events by id: the Ack of one row, or the loose events of the
   *  bulk bar. The answer is always said. The client dropped it, so a 200
   *  with failures said nothing (R2-D7). The server takes at most ACK_CAP ids,
   *  so a larger selection goes in more than one press. */
  const ackSomeEvents = async (ids: string[]): Promise<void> => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
    const batch = ids.slice(0, ACK_CAP);
    // The time of each event as its row holds it. The server then asks
    // Security Onion to search two days around each event. A row of an alert
    // that no investigation judged gave no time, and its write searched 365
    // days (Fable review of round 2, lane 2).
    const wanted = new Set(batch);
    const times: Record<string, string> = {};
    Object.values(groupEvents).forEach((events) =>
      events.forEach((ev) => {
        if (ev.id && ev.ts && wanted.has(ev.id)) times[ev.id] = ev.ts;
      }),
    );
    const left = ids.length - batch.length;
    const selected = batch.some((id) => selEvents[id]);
    const mark = (state: 'pending' | 'done' | null) =>
      setEventAck((m) => {
        const next = { ...m };
        batch.forEach((id) => {
          if (state) next[id] = state;
          else delete next[id];
        });
        return next;
      });
    const unselect = () =>
      setSelEvents((prev) => {
        const next = { ...prev };
        batch.forEach((id) => delete next[id]);
        return next;
      });
    mark('pending');
    try {
      const r = await ackEvents(batch, times);
      if (r.failed > 0) {
        // The answer does not say which events failed, so the selection stays
        // whole and the same press tries again.
        mark(null);
        const head =
          r.acked === 0
            ? 'soc-ai acknowledged no event.'
            : `soc-ai acknowledged ${r.acked.toLocaleString()} of ${plural(r.acked + r.failed, 'event')}.`;
        showAckMsg(
          `${head} The acknowledge of ${plural(r.failed, 'event')} failed. ` +
            failedNextWords(r.failed_cause, 'acknowledge', 'Acknowledge', r.failed_no_answer ?? false) +
            (selected ? ' The events stay selected.' : ''),
          'danger',
          r.failed_cause ?? null,
        );
      } else {
        mark('done');
        unselect();
        // The server reads the state of each event first. An event that
        // Security Onion holds acknowledged gets no second write (real grid,
        // 2026-12-21).
        const already = r.already_acked ?? 0;
        const parts: string[] = [];
        if (r.acked > 0) parts.push(`Acknowledged ${plural(r.acked, 'event')}.`);
        if (already > 0) {
          parts.push(
            `${plural(already, 'event')} ${already === 1 ? 'was' : 'were'} already acknowledged in Security Onion.`,
          );
        }
        if (r.acked === 0) parts.push('soc-ai wrote nothing.');
        if (left > 0) parts.push(`${plural(left, 'event')} left. Press again to continue.`);
        showAckMsg(parts.join(' '), r.acked > 0 ? 'success' : 'info');
      }
      setReloadKey((k) => k + 1);
    } catch (err: unknown) {
      mark(null);
      if (isRequestTimeout(err)) {
        // Not a failure: the write can still land. The notice says so, the
        // list reads again, and the selection goes. A red toast over a
        // standing selection invited a second write of the same events.
        toast({
          message: `No answer yet for the acknowledgement of ${plural(batch.length, 'event')}. ${err.message}`,
          tone: 'info',
          duration: 0,
        });
        unselect();
        setReloadKey((k) => k + 1);
        return;
      }
      // The selection is deliberately left standing so the same click
      // retries it, as the group path does.
      showAckMsg(
        err instanceof Error ? err.message : 'Could not acknowledge the selected events',
        'danger',
      );
    }
  };

  // Groups with an escalate in flight. The ack has its strip in the activity
  // slot; an escalate had nothing, so a slow one read as a dead key press.
  const [escalating, setEscalating] = useState<Record<string, string>>({});
  // Rows whose owner change is in flight: the avatar shows a spinner and
  // takes no second click.
  const [ownerPending, setOwnerPending] = useState<Record<string, boolean>>({});

  // Acknowledge a single group (keyboard `a`) — reuses the same ackGroup write
  // path + ack strip as the bulk bar, scoped to one detection.
  const ackOneGroup = (g: AlertGroup) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
    setAckingCount(1);
    setAckingAlertTotal(pressPlan([g], [g], ACK_CAP)?.press ?? g.count ?? 0);
    setAcking(true);
    markAck([[g, 'pending']]);
    ackGroup(g, alertQuery)
      .then((r) => {
        markAck([[g, ackMarkState(r), r]]);
        showAckMsg(ackMessage(r, g.name, { unhidable: g.ackedCount === null }), ackTone(r), r.failed_cause ?? null);
        setReloadKey((k) => k + 1);
      })
      .catch((err: unknown) => {
        // A write the console stopped waiting for keeps its mark until the
        // poll shows it landed. A refusal leaves no mark.
        if (isRequestTimeout(err)) noteTimedOut(g, 'ack', err);
        else {
          markAck([[g, null]]);
          showAckMsg(demoRefusal(err) ?? `Could not acknowledge ${g.name}`, 'danger');
        }
      })
      .finally(() => setAcking(false));
  };

  // Escalate groups to Security Onion cases: keyboard `e`, the bulk bar and
  // the drawer. The toast names each case and links it when the server can
  // build the console URL.
  const escalateGroups = (targets: GroupRef[], query: AlertQuery = alertQuery) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
    const fresh = targets.filter((g) => !escalating[groupKey(g)]);
    if (!fresh.length) return;
    setEscalating((m) => {
      const next = { ...m };
      fresh.forEach((g) => { next[groupKey(g)] = g.name; });
      return next;
    });
    const settle = (g: GroupRef) =>
      setEscalating((m) => {
        const next = { ...m };
        delete next[groupKey(g)];
        return next;
      });
    // A write that the audit trail or Security Onion stopped names Status as
    // its next step (walk 2026-12-12).
    const statusAction = { action: { label: 'Open Status', onClick: () => navigate(STATUS_HREF) } };
    if (fresh.length > 1) {
      // One toast for the press: the console shows one toast at a time, so a
      // toast for each group left the last one only (walk 2026-12-22).
      void Promise.allSettled(
        fresh.map((g) => escalateGroup(g, query).finally(() => settle(g))),
      ).then((answers) => {
        const outcomes = answers.map((a, i): EscalateOutcome => {
          const { name } = fresh[i];
          if (a.status === 'fulfilled') return { name, result: a.value };
          const text = a.reason instanceof Error ? a.reason.message : '';
          return isRequestTimeout(a.reason) ? { name, pending: text } : { name, error: text };
        });
        const t = escalateManyToast(outcomes);
        const toastId = toast({
          message: t.message,
          tone: t.tone,
          links: t.links,
          ...(t.failedCause ? statusAction : {}),
          duration: t.stays ? 0 : undefined,
        });
        answers.forEach((a, i) => {
          // The poll can still show that a write with no answer landed.
          if (a.status === 'rejected' && isRequestTimeout(a.reason)) watchWrite(fresh[i], 'escalate', toastId, true);
        });
        if (answers.some((a) => a.status === 'fulfilled')) setReloadKey((k) => k + 1);
      });
      return;
    }
    fresh.forEach((g) => {
      escalateGroup(g, query)
        .then((r) => {
          toast({
            message: withCaseNote(escalateMessage(r, g.name), r.failed === 0 && !escalateWroteNothing(r)),
            // A press that opened no case wears no success check (R2-D15).
            tone: r.failed > 0 ? 'danger' : escalateWroteNothing(r) ? 'info' : 'success',
            links: escalateLinks(r),
            ...(r.failed > 0 && r.failed_cause ? statusAction : {}),
            // A case id is something to copy; do not take it away at 6 s.
            duration: escalateNamesCase(r) ? 0 : undefined,
          });
          setReloadKey((k) => k + 1);
        })
        .catch((err: unknown) => {
          if (isRequestTimeout(err)) noteTimedOut(g, 'escalate', err);
          else
            showAckMsg(
              demoRefusal(err) ?? `Could not escalate ${g.name}. ${err instanceof Error ? err.message : ''}`.trim(),
              'danger',
            );
        })
        .finally(() => settle(g));
    });
  };
  // Every escalate asks first, with the count of cases it opens (dogfood
  // 2026-10-06, investigation S2). The server opens one case for each alert,
  // so a 16-alert group is 16 cases. The key `e`, the bulk bar and the drawer
  // all come through here.
  const [escalateAsk, setEscalateAsk] = useState<{
    targets: GroupRef[];
    query: AlertQuery;
    onConfirm?: () => void;
    writeWindow?: WriteWindow;
  } | null>(null);
  const askEscalate = (
    targets: GroupRef[],
    query: AlertQuery = alertQuery,
    onConfirm?: () => void,
    writeWindow?: WriteWindow,
  ) => {
    const fresh = targets.filter((g) => !escalating[groupKey(g)]);
    if (!fresh.length) return;
    setEscalateAsk({ targets: fresh, query, onConfirm, writeWindow });
  };
  // A write under another window than the list (the drawer's) cannot be
  // planned from these rows. One read of the window of the write gives its
  // count (walk 2026-11-23, Q4). The read changes nothing of the write.
  const [writeWindowRead, setWriteWindowRead] = useState<{
    ask: NonNullable<typeof escalateAsk>;
    plan: PressPlan | null;
  } | null>(null);
  useEffect(() => {
    const ask = escalateAsk;
    if (!ask?.writeWindow || ask.targets.length !== 1 || JSON.stringify(ask.query) === queryKey) return;
    let alive = true;
    getAlerts({ range: DEFAULT_WRITE_RANGE, includeMuted: true })
      .then((queue) => {
        if (alive) setWriteWindowRead({ ask, plan: writeWindowPlan(ask.targets[0], queue) });
      })
      .catch(() => {
        if (alive) setWriteWindowRead({ ask, plan: null });
      });
    return () => {
      alive = false;
    };
    // queryKey is read once: the ask holds the query of its press.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [escalateAsk]);
  // The plan of the press on confirm.
  const escalateAskPlan =
    escalateAsk && JSON.stringify(escalateAsk.query) === queryKey
      ? pressPlan(escalateAsk.targets, groups ?? [], ESCALATE_CAP)
      : writeWindowRead && writeWindowRead.ask === escalateAsk
        ? writeWindowRead.plan
        : null;
  const escalateOneGroup = (g: AlertGroup) => askEscalate([g]);
  const escalatingNames = Object.values(escalating);

  // Toggle a single group's selection (keyboard `x`) into the same `selected`
  // map the checkboxes + bulk bar use.
  const toggleSelectGroup = (g: AlertGroup) => sel.toggle(groupKey(g));

  // A group's first page of events: fetched on its first expand, and again
  // from the inline Retry after a failure. Results from before the last filter
  // change are dropped rather than merged (see eventsEpoch).
  const fetchFirstPage = (g: AlertGroup) => {
    const gk = groupKey(g);
    const epoch = eventsEpoch.current;
    setEventsLoading((s) => ({ ...s, [gk]: true }));
    setEventsError((s) => {
      if (!(gk in s)) return s;
      const next = { ...s };
      delete next[gk];
      return next;
    });
    getAlertGroupEvents(g, alertQuery, { size: EVENTS_PAGE_SIZE, offset: 0 })
      .then((evs) => {
        if (epoch !== eventsEpoch.current) return;
        setGroupEvents((s) => ({ ...s, [gk]: evs }));
        // A full page implies there may be more — show "Load more".
        setEventsMore((s) => ({ ...s, [gk]: evs.length >= EVENTS_PAGE_SIZE }));
      })
      .catch((err: unknown) => {
        if (epoch !== eventsEpoch.current) return;
        setEventsError((s) => ({
          ...s,
          [gk]: err instanceof Error ? err.message : 'The request did not complete',
        }));
      })
      .finally(() => {
        // A stale finally must not flip loading off under a newer fetch; the
        // reset effect already cleared the map for this epoch.
        if (epoch !== eventsEpoch.current) return;
        setEventsLoading((s) => ({ ...s, [gk]: false }));
      });
  };

  const toggleExpand = (g: AlertGroup) => {
    const gk = groupKey(g);
    const opening = !expanded[gk];
    setExpanded((s) => ({ ...s, [gk]: !s[gk] }));
    // Fetch this group's first page of events the first time it's opened.
    if (opening && groupEvents[gk] === undefined && !eventsLoading[gk]) {
      fetchFirstPage(g);
    } else if (!opening) {
      // Collapsing: forget which buckets were unfolded, so re-expanding
      // starts summarized again rather than reopening a stale flood.
      setOpenBuckets((s) => {
        const prefix = `${gk}:`;
        const next: Record<string, boolean> = {};
        let changed = false;
        for (const [k, v] of Object.entries(s)) {
          if (k.startsWith(prefix)) { changed = true; continue; }
          next[k] = v;
        }
        return changed ? next : s;
      });
    }
  };

  // Fetch the next page of a group's events and append it. Hides "Load more"
  // once a returned page is short (no further pages).
  const loadMoreEvents = (g: AlertGroup) => {
    const gk = groupKey(g);
    if (eventsLoadingMore[gk]) return;
    const offset = groupEvents[gk]?.length ?? 0;
    const epoch = eventsEpoch.current;
    setEventsLoadingMore((s) => ({ ...s, [gk]: true }));
    getAlertGroupEvents(g, alertQuery, { size: EVENTS_PAGE_SIZE, offset })
      .then((evs) => {
        if (epoch !== eventsEpoch.current) return;
        setGroupEvents((s) => ({ ...s, [gk]: [...(s[gk] ?? []), ...evs] }));
        setEventsMore((s) => ({ ...s, [gk]: evs.length >= EVENTS_PAGE_SIZE }));
      })
      .catch(() => {
        if (epoch !== eventsEpoch.current) return;
        setEventsMore((s) => ({ ...s, [gk]: false }));
      })
      .finally(() => {
        if (epoch !== eventsEpoch.current) return;
        setEventsLoadingMore((s) => ({ ...s, [gk]: false }));
      });
  };

  const ownerOf = (g: AlertGroup) => g.owner ?? '';

  // ── E2.3 triage-state actions ──────────────────────────────────────────
  // Each reuses the one /alerts/assign endpoint (assignAlert), then refreshes
  // the list so the chip/owner update. Assign-to-me and release both change
  // ownership; mark-in-review / mark-done only move the state on an owned rule.
  // Demo blocks every /alerts/assign write; the note lands on the shared ack strip.
  // The owner avatar: one click assigns or releases. Each press reports its
  // outcome in a toast and holds the avatar until the write answers, so a
  // slow grid does not read as a click that did nothing (RL9).
  const changeOwner = (g: AlertGroup, kind: 'assign' | 'release') => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; }
    const gk = groupKey(g);
    if (ownerPending[gk]) return;
    setOwnerPending((m) => ({ ...m, [gk]: true }));
    assignAlert(g.name, kind === 'release')
      .then(() => {
        showAckMsg(kind === 'release' ? `Released ${g.name}.` : `Assigned ${g.name} to you.`);
        setReloadKey((k) => k + 1);
      })
      .catch((err: unknown) => {
        if (isRequestTimeout(err)) noteTimedOut(g, kind, err);
        else showAckMsg(demoRefusal(err) ?? `Could not ${kind} ${g.name}`, 'danger');
      })
      .finally(() =>
        setOwnerPending((m) => {
          const next = { ...m };
          delete next[gk];
          return next;
        }),
      );
  };
  const assignToMe = (g: AlertGroup) => changeOwner(g, 'assign');
  const release = (g: AlertGroup) => changeOwner(g, 'release');
  const setTriage = (g: AlertGroup, state: TriageState) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; }
    assignAlert(g.name, false, state)
      .then(() => setReloadKey((k) => k + 1))
      .catch((err: unknown) => showAckMsg(demoRefusal(err) ?? `Could not update ${g.name}`, 'danger'));
  };

  // The Verdict filter carries a synthetic 'pipeline_error' value (E1.2): a
  // fallback group matches it regardless of its (needs_more_info) verdict, and —
  // since the chip REPLACES the NMI pill — a fallback group is NOT matched by
  // selecting 'needs_more_info' alone.
  // A group matches the verdict it counts under on the Dashboard breakdown,
  // so the tile that opens this list and the list hold the same groups.
  const matchesVerdict = (g: AlertGroup): boolean => {
    if (!filterVerdicts.length) return true;
    if (filterVerdicts.includes('pipeline_error') && g.fallback) return true;
    const outcome = groupOutcome(g);
    return outcome !== null && filterVerdicts.includes(outcome);
  };
  // Every facet the analyst set EXCEPT the preset itself. Split out so the
  // preset chips can be counted against it: a chip badge answers "how many rows
  // would I get if I clicked this", which is only true when it is measured under
  // the same facets the list is already under. Counted off the raw fetch, the
  // chips described a list nobody was looking at, and the All chip disagreed
  // with the footer directly below it.
  const facet = (rows: AlertGroup[]): AlertGroup[] =>
    hideOptimisticallyAcked(rows, optimisticAcked, hideAcked)
      .filter((g) => !filterSevs.length || filterSevs.includes(g.sev))
      .filter(matchesVerdict);
  const faceted = useMemo(
    () => facet(groups ?? []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [groups, filterSevs, filterVerdicts, optimisticAcked, hideAcked],
  );
  const visible = useMemo(
    () =>
      faceted
        .filter((g) => matchView(g, view, me))
        .sort((a, b) => cmpGroups(a, b, sort.key, sort.dir)),
    [faceted, view, me, sort],
  );
  // The muted rules that the list hides, counted through the same facets and
  // the same tab as the rows. The server counts the muted rules of the whole
  // window. A count from there named a rule that this view shows with no mute
  // either, and "Show the muted rules" then showed no row.
  const mutedHidden = useMemo(
    () =>
      new Set(
        facet(queue?.mutedGroups ?? [])
          .filter((g) => matchView(g, view, me))
          .map((g) => g.name),
      ).size,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [queue, filterSevs, filterVerdicts, optimisticAcked, hideAcked, view, me],
  );

  // A sibling the analyst asked to see from the same-flow list (R2-I9). The
  // row expands and takes the keyboard focus. The server read the whole
  // window, so a sibling the list hides is in the window: Hide acknowledged
  // and the facets are the usual cause, and the press clears them. `after`
  // is the read the filter change waits past. null when no filter changed.
  const [pendingShow, setPendingShow] = useState<{ key: string; name: string; after: number | null } | null>(null);
  const showSibling = (s: AlertSibling) => {
    const key = groupKey({ kind: s.kind, name: s.name });
    let changed = false;
    if (!visible.some((g) => groupKey(g) === key)) {
      if (hideAcked && !(groups ?? []).some((g) => groupKey(g) === key)) {
        setHideAcked(false);
        changed = true;
      }
      if (filterSevs.length) {
        setFilterSevs([]);
        changed = true;
      }
      if (filterVerdicts.length) {
        setFilterVerdicts([]);
        changed = true;
      }
      if (view !== 'all') {
        setView('all');
        changed = true;
      }
    }
    setPendingShow({ key, name: s.name, after: changed ? lastUpdated ?? 0 : null });
  };
  // A Show link from a report names the row with ?show=<type>:<name> (V3).
  // The link also names the window, and the screen seeds the window and the
  // filters from the URL at mount. The row opens after the first read. The
  // parameter then leaves the URL, so a reload does not open the row again.
  const showParam = searchParams.get('show');
  useEffect(() => {
    if (!showParam) return;
    const at = showParam.indexOf(':');
    setPendingShow({ key: showParam, name: at >= 0 ? showParam.slice(at + 1) : showParam, after: lastUpdated ?? 0 });
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete('show');
        return next;
      },
      { replace: true },
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [showParam]);
  useEffect(() => {
    if (!pendingShow) return;
    const g = visible.find((x) => groupKey(x) === pendingShow.key);
    if (g) {
      setPendingShow(null);
      setFocusedKey(pendingShow.key);
      if (!expanded[pendingShow.key]) toggleExpand(g);
      return;
    }
    // Wait for the read after a filter change. Then say why the row is not
    // there: the filter of the list or the row limit hides it.
    if (pendingShow.after !== null && (lastUpdated ?? 0) <= pendingShow.after) return;
    setPendingShow(null);
    showAckMsg(
      `The list does not show ${pendingShow.name}. The alert filter or the row limit hides it.`,
      'info',
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingShow, visible, lastUpdated]);

  // The walk of the drawer over every row of the list (triage-5). Each alert
  // took two clicks: close the drawer, then open the next row (dogfood
  // 2026-10-06, first hour W1). Next and Previous walked the rows with an
  // investigation only. They now walk every row: a row with no investigation
  // shows as a group in the drawer, with Investigate. The list stays as it is.
  const peekGroup = peekKey ? visible.find((g) => groupKey(g) === peekKey) ?? null : null;
  const walkIndex = peekGroup
    ? visible.indexOf(peekGroup)
    : drawerId
      ? drawerRowIndex(visible, drawerId, drawerRowKeyRef.current)
      : -1;
  const walk = rowWalk(visible, walkIndex);
  const openRow = (g: AlertGroup | null) => {
    if (!g) return;
    const key = groupKey(g);
    drawerRowKeyRef.current = key;
    setFocusedKey(key);
    const invId = g.invId ? reportRunId(g) ?? g.invId : null;
    if (invId) {
      setPeekKey(null);
      openDrawer(invId);
    } else {
      // The group shows in the drawer. Nothing starts until Investigate.
      setStarting(null);
      setPeekKey(key);
      if (searchParams.has('drawer')) {
        searchParams.delete('drawer');
        setSearchParams(searchParams);
      }
    }
  };
  // j and ArrowDown open the next row while the drawer is open, k and
  // ArrowUp the previous one. The row keys stay off behind the drawer; these
  // are the drawer's own.
  useEffect(() => {
    if (!drawerId && !peekGroup) return;
    const onKey = (e: KeyboardEvent) => {
      if (escalateAsk || e.metaKey || e.ctrlKey || e.altKey) return;
      const forward = e.key === 'j' || e.key === 'ArrowDown';
      const back = e.key === 'k' || e.key === 'ArrowUp';
      if (!forward && !back) return;
      if (isEditableTarget(e.target as HTMLElement | null)) return;
      const target = forward ? walk.next : walk.prev;
      if (!target) return;
      e.preventDefault();
      openRow(target);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawerId, peekGroup, walk.next, walk.prev, escalateAsk]);

  // Which empty this is. An alerts filter that matches nothing looks exactly
  // like a quiet network, and on a measured grid it hid 22 unreviewed endpoint
  // alerts behind a screen that read as a calm night. Fetched only when the
  // list came back empty. It costs four counts against the grid, and the
  // answer means nothing for a screen that has rows on it. Failures are
  // swallowed: this is an explanation of silence, and it must never replace
  // the silence with an error.
  const isEmpty = !loading && !error && visible.length === 0;
  const [emptyReason, setEmptyReason] = useState<AlertsEmptyReason | null>(null);
  useEffect(() => {
    if (!isEmpty) {
      setEmptyReason(null);
      return;
    }
    let cancelled = false;
    getAlertsEmptyReason(alertQuery)
      .then((r) => !cancelled && setEmptyReason(r))
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
    // alertQuery is rebuilt every render; depend on the window it is built from.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isEmpty, filterTime, customRange?.from, customRange?.to, reloadKey]);

  // The wider window an empty list offers, found by a read (R2-D20, R2-I8).
  // The list offered "Show the last 7 days" where the last 7 days were empty
  // too. The probe reads the wider windows narrowest first, under the same
  // filters, and the button names the window and its count of detections.
  // On a plain landing the same probe widens the list instead.
  const [widerOffer, setWiderOffer] = useState<{
    key: string;
    range: (typeof LANDING_WINDOWS)[number] | null;
    count: number | null;
  } | null>(null);
  const offerKey = JSON.stringify([
    queryKey,
    view,
    view === 'mine' ? me : '',
    filterSevs,
    filterVerdicts,
    reloadKey,
  ]);
  useEffect(() => {
    if (!isEmpty) return;
    const landing =
      plainLanding.current && !windowChosen.current && !probed.current && filterTime === DEFAULT_RANGE;
    if (landing) probed.current = true;
    const candidates = LANDING_WINDOWS.filter((w) => widerThan(w, filterTime));
    if (!candidates.length) return;
    const key = offerKey;
    let cancelled = false;
    void (async () => {
      for (const wider of candidates) {
        const found = await getAlerts({ ...alertQuery, range: wider }).catch(() => null);
        if (cancelled || !mounted.current) return;
        if (!found) {
          // A failed read says nothing about the wider window. The list
          // reports its own read, so the button offers the next window and
          // claims no count.
          if (!landing) setWiderOffer({ key, range: candidates[0], count: null });
          return;
        }
        const count = facet(found.groups).filter((g) => matchView(g, view, me)).length;
        if (count > 0) {
          if (landing && !windowChosen.current) {
            setWidenedFrom(DEFAULT_RANGE);
            setFilterTime(wider);
          } else {
            setWiderOffer({ key, range: wider, count });
          }
          return;
        }
      }
      setWiderOffer({ key, range: null, count: 0 });
    })();
    return () => {
      cancelled = true;
    };
    // alertQuery and facet are rebuilt every render; offerKey names what they read.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [isEmpty, offerKey]);
  const offer = widerOffer && widerOffer.key === offerKey ? widerOffer : null;

  const visIds = visible.map(groupKey);
  // The shared selection hook. Keyed by the STABLE group key, not the list
  // index, for the same reason keyboard focus is: the 10s poll reorders rows
  // under the analyst's cursor.
  const sel = useListSelection(visIds);
  const allSelected = sel.allVisibleSelected;
  // Resolve the focused row from its stable key (see focusedKey). -1 when the
  // key is null or the row is no longer visible — the keyboard layer then no-ops
  // its row actions gracefully.
  const focusedIndex = focusedKey ? visible.findIndex((g) => groupKey(g) === focusedKey) : -1;

  // ---- keyboard-first triage (E2.5): global handler -----------------------
  // (No clamp effect needed: focusedIndex is derived from focusedKey each render,
  // so a vanished or re-sorted focused row is reconciled automatically.)

  // A list that opens with a drawer in its address takes the row of the
  // drawer as its keyboard position: Back from the investigation page, or a
  // shared link. The position stays after the drawer closes, so j goes to
  // the next row. After a Back, j marked row 1 (review 2026-12-06,
  // triage-y1). The ref is read here, outside a state updater.
  useEffect(() => {
    if (!drawerId || focusedKey) return;
    const i = drawerRowIndex(visible, drawerId, drawerRowKeyRef.current);
    if (i < 0) return;
    const key = groupKey(visible[i]);
    drawerRowKeyRef.current = key;
    setFocusedKey(key);
  }, [drawerId, visible, focusedKey]);

  // Scroll the keyboard-focused row into view as focus moves.
  useEffect(() => {
    if (focusedIndex < 0) return;
    const g = visible[focusedIndex];
    if (!g) return;
    rowRefs.current[groupKey(g)]?.scrollIntoView({ block: 'nearest' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedIndex]);

  // Global keydown for row navigation + actions. Active ONLY when: the command
  // palette is CLOSED (paletteOpen from the shell — the single shared signal, no
  // DOM sniffing), focus is not in an input/textarea/[contenteditable], and no
  // Cmd/Ctrl/Alt modifier is held. The palette owns `/` and Cmd+K; this owns
  // j/k/o/a/e/i/x/?/Enter/Arrows — they can never both fire because a closed
  // palette is a hard precondition here and an open one short-circuits.
  //
  // The guard order + key table live in the PURE `resolveTriageKey` (see
  // lib/triageKeys.ts, unit-tested); this effect is only the adapter: build
  // the context from component state, preventDefault on anything ours, and
  // dispatch to the local handlers.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // An open investigation drawer is a modal surface — its own Esc handler
      // closes it. Row shortcuts (a/e/x/o/i/j/k) must not act on the list behind
      // it, so short-circuit the whole layer while the drawer is open (the same
      // precondition the palette establishes for these keys).
      if (drawerId) return;
      // The escalate confirm is a modal surface too. Its own handler owns Esc.
      if (escalateAsk) return;
      const g = focusedIndex >= 0 ? visible[focusedIndex] : undefined;
      const action = resolveTriageKey(e, {
        paletteOpen,
        modalOpen,
        keyHelpOpen,
        targetIsEditable: isEditableTarget(e.target as HTMLElement | null),
        rowCount: visible.length,
        hasFocusedRow: g !== undefined,
      });
      if (!action) return; // not ours — leave the key to the browser/palette
      // A key on a control belongs to the control. With a highlighted row,
      // Enter on Clear of the bulk bar opened the drawer of the row and did
      // not press Clear (review of the bar 2026-12-19, finding 8). Enter
      // opens the row from no control. A letter key acts on a control inside
      // the highlighted row only. j and k move from anywhere.
      if (action.kind !== 'move' && action.kind !== 'open-help' && action.kind !== 'close-help') {
        const target = e.target instanceof Element ? e.target : null;
        const control = target?.closest(ROW_KEY_CONTROL);
        if (control) {
          const rowEl = g ? rowRefs.current[groupKey(g)] : null;
          if (action.kind === 'open' || !rowEl?.contains(control)) return;
        }
      }
      e.preventDefault();
      switch (action.kind) {
        case 'close-help':
          setKeyHelpOpen(false);
          return;
        case 'open-help':
          setKeyHelpOpen(true);
          return;
        case 'move': {
          const nextIdx = nextFocusIndex(focusedIndex, action.delta, visible.length);
          setFocusedKey(visible[nextIdx] ? groupKey(visible[nextIdx]) : null);
          return;
        }
      }
      // Row actions: resolveTriageKey only emits these with hasFocusedRow, so
      // `g` is defined here — the check is for TypeScript narrowing.
      if (!g) return;
      switch (action.kind) {
        case 'open':
          // o and Enter open the row: the report of an investigation, or the
          // group in the drawer with its Investigate button. Nothing starts.
          // Enter started an investigation behind a key that the help calls
          // Open (review 2026-12-06, triage-x1).
          openRow(g);
          return;
        case 'investigate': {
          // i: open an existing report, or investigate the representative
          // event. This key is the only one that starts an investigation.
          const report = reportRunId(g);
          if (report) openDrawer(report);
          else huntGroup(g);
          return;
        }
        case 'ack':
          ackOneGroup(g);
          return;
        case 'escalate':
          escalateOneGroup(g);
          return;
        case 'toggle-select':
          toggleSelectGroup(g);
          return;
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paletteOpen, modalOpen, keyHelpOpen, visible, focusedIndex, drawerId, escalateAsk]);
  const selCount = sel.count;
  const selectedEventIds = Object.entries(selEvents).filter(([, v]) => v).map(([k]) => k);
  const rowPad = density === 'compact' ? '7px 14px' : '11px 14px';

  // The selection is a PARTITION, computed once and used by every surface that
  // speaks about it — the strip, the Acknowledge label, and both bulk actions.
  //
  // Ticking a group's checkbox also ticks every LOADED event under it, so the
  // expanded rows agree with the header box. Those event ids are already
  // covered by the group, so counting them a second time is double counting:
  // two expanded groups plus three loose events used to print "2 groups · 10
  // events" and submit twelve ids for five things' worth of work. `looseEvents`
  // is the events NOT already covered by a selected group, and it is what the
  // count, the button label and the request all use.
  //
  // `alertsInWindow` is the groups' whole-window fire count — hundreds, often —
  // so it is labelled as such rather than sat next to a loaded-event count as
  // if the two were the same kind of number.
  const selectedGroups = (groups ?? []).filter((g) => sel.isSelected(groupKey(g)));
  const coveredEventIds = new Set(
    selectedGroups.flatMap(
      (g) => ((groupEvents[groupKey(g)] ?? []).map((ev) => ev.id).filter(Boolean) as string[]),
    ),
  );
  const looseEventIds = selectedEventIds.filter((id) => !coveredEventIds.has(id));
  // A group leaves the selection after a write, and the expanded event boxes
  // the group ticked must leave with it. They stayed ticked, and the bar then
  // offered group actions on "2 events" that did nothing (RL1). `keep` names
  // the groups still selected (the failed ones), whose events stay.
  const dropEventsOutside = (left: AlertGroup[], keep: string[]) => {
    const keepSet = new Set(keep);
    const ids = left
      .filter((g) => !keepSet.has(groupKey(g)))
      .flatMap((g) => (groupEvents[groupKey(g)] ?? []).map((ev) => ev.id).filter(Boolean) as string[]);
    if (!ids.length) return;
    setSelEvents((prev) => {
      const next = { ...prev };
      ids.forEach((id) => delete next[id]);
      return next;
    });
  };
  selectedRef.current = selCount + selectedEventIds.length;
  const alertsInWindow = selectedGroups.reduce((n, g) => n + (g.count || 0), 0);
  // The open alerts of the selected groups, as the press counts them: the
  // count of a group less the alerts Security Onion already handled. The
  // line of the cap compares this count with the cap of one press.
  const openPlan = pressPlan(selectedGroups, selectedGroups, Number.POSITIVE_INFINITY);
  // The plan of the server, when the bar has one: its count of the open
  // alerts before the cap is the fact. The rows of the page count until the
  // plan comes (lane C, edit 13, integration 2026-12-15).
  const [barPreview, setBarPreview] = useState<BulkPreview | null>(null);
  const ackPlan = barPreview?.plans.find((p) => p.verb === 'acknowledge') ?? null;
  const planKnows = !!ackPlan && ackPlan.alerts_known;
  const openInWindow = planKnows
    ? (ackPlan?.alerts_total ?? ackPlan?.alerts ?? 0)
    : openPlan
      ? openPlan.press
      : alertsInWindow;
  const openUpTo = planKnows ? false : openPlan ? openPlan.upTo : true;

  const toggleSelectAll = () => sel.toggleAll();

  // The filter of the bulk acknowledge of the selected groups: the group
  // ids `type|rule_name`, the window of the page and its text. Null with no
  // group selected.
  const groupAckFilter: BulkFilter | null = selectedGroups.length
    ? {
        types: ['alert_group'],
        rules: selectedGroups.map((g) => `${g.kind}|${g.name}`),
        ...(filterTime === 'custom' && customRange
          ? { since: utcBound(customRange.from), until: utcBound(customRange.to) }
          : bulkWindow(filterTime, null)),
        q: filterQ || null,
      }
    : null;

  // A chip badge is a promise about the list clicking it produces, so each one
  // is the preset's own predicate run over the FACETED rows — the same
  // `matchView` the list itself uses, not a second copy of it that can drift.
  const counts = useMemo(
    () => ({
      mine: faceted.filter((g) => matchView(g, 'mine', me)).length,
      inreview: faceted.filter((g) => matchView(g, 'inreview', me)).length,
      critical: faceted.filter((g) => matchView(g, 'critical', me)).length,
      decision: faceted.filter((g) => matchView(g, 'decision', me)).length,
      all: faceted.length,
    }),
    [faceted, me],
  );
  // The header and footer caption the rows on screen, which means the preset
  // counts too. Measured off the raw fetch, a list showing one row was captioned
  // "59 detections": a claim about a list the analyst had already narrowed away.
  const { shown, untriaged, totalEvents } = useMemo(
    () => ({
      shown: visible.length,
      // The verdict each group counts under, as on the Dashboard breakdown.
      untriaged: visible.filter((g) => groupOutcome(g) === 'untriaged').length,
      totalEvents: visible.reduce((a, g) => a + g.count, 0),
    }),
    [visible],
  );

  // Unknown is not zero. Every number on this screen is derived from `groups`,
  // which is an empty array both before the first load lands and after a failed
  // one — so the header, the view chips and the footer each printed a literal 0
  // for a count the screen never obtained. On a down grid that put
  // "0 untriaged · 0 detections · 0 events in window" directly above this
  // screen's own "Could not load this view" card: a false all-clear, which is the
  // one thing worse than a loud error, sitting on the top line a tired analyst
  // scans first. Same convention (and the same shape) as the Dashboard's stat
  // cards: the real number once we have data — INCLUDING a genuine 0, because a
  // quiet shift is a real and common answer — an em-dash for a number we asked
  // for and did not get, an ellipsis while we are still asking. Keyed off
  // `groups`, not off `error`, so stale rows left on screen by a failed
  // background poll keep counts that describe the rows actually rendered.
  // While a new window loads, the rows on screen are the OLD window's, so a
  // count of them is a count of the wrong window: it reads as still asking.
  const counted = !!groups && !switchingWindow;
  const num = (n: number): string => (counted ? n.toLocaleString() : error ? '—' : COUNTING);
  const countOf = (n: number, one: string, many = `${one}s`): string =>
    counted ? plural(n, one, many) : `${num(n)} ${many}`;
  // A chip badge is one glyph wide with no room for that distinction, so an
  // uncounted view carries NO badge rather than a confident "0" one.
  const chipCount = (n: number): number | undefined => (counted ? n : undefined);

  // The OTHER way every number on this line can be wrong, and the harder one to
  // notice. The grid caps each terms aggregation at a fixed number of distinct
  // groups; past that it returns the biggest ones and a lump sum for the rest.
  // So "212 detections · 41,908 events in window" was a true count of what came
  // back and a false count of what is there, and it reads as a total because
  // nothing about it looks uncertain. The em-dash convention above covers "I
  // could not tell"; this covers "I could tell, partly", which needs its own
  // mark rather than borrowing that one.
  //
  // The flag is the server's, from whichever cut fired. Inferring it here by
  // comparing `groups.length` against a copied cap would read an exactly-full
  // page as a cut one, and would go quietly false the day the cap moves or a
  // muted rule is dropped after the cap is applied — both of which are true of
  // this route.
  const truncated = queue?.truncated ?? false;
  const floorOf = (n: number, one: string, many = `${one}s`): string =>
    counted && truncated ? `${n.toLocaleString()}+ ${many}` : countOf(n, one, many);
  const FLOOR_TITLE =
    'The grid returned the largest detections and stopped at its group limit. These numbers ' +
    'are minimums. This window holds more detections than the queue can show. Narrow the ' +
    'window, the severity or the query until the queue shows every detection.';

  const TABS: Array<{ id: ViewId; label: string; count: number | undefined }> = [
    { id: 'mine', label: 'Mine', count: chipCount(counts.mine) },
    { id: 'inreview', label: 'In review', count: chipCount(counts.inreview) },
    { id: 'critical', label: 'Critical', count: chipCount(counts.critical) },
    { id: 'decision', label: 'Needs decision', count: chipCount(counts.decision) },
    { id: 'all', label: 'All', count: chipCount(counts.all) },
  ];

  // Saved views sit beside the preset tabs in the same chip row: a preset is a
  // view this screen ships with, a saved view is one the analyst named, and
  // there is no reason for them to look like different mechanisms.
  const savedQuery: SavedViewQuery = {
    view,
    sevs: filterSevs,
    verdicts: filterVerdicts,
    hideAcked,
    range: filterTime,
    custom: customRange,
  };
  const views = useSavedViews('alerts', savedQuery, (saved) => {
    // A TOTAL apply: every facet the view names is set, and every facet it does
    // NOT name goes back to this screen's own default — not to an arbitrary
    // empty value. The half-and-half version set view/range only when present
    // while hard-resetting sevs/verdicts/custom, and `!!saved.hideAcked` forced
    // the ON-by-default hide-acked OFF for any view saved before that key
    // existed. A saved view that silently unhides acknowledged alerts is worse
    // than no saved views.
    setView(asViewId(saved.view));
    setFilterSevs(Array.isArray(saved.sevs) ? (saved.sevs as string[]) : []);
    setFilterVerdicts(Array.isArray(saved.verdicts) ? (saved.verdicts as string[]) : []);
    setHideAcked(typeof saved.hideAcked === 'boolean' ? saved.hideAcked : DEFAULT_HIDE_ACKED);
    windowChosen.current = true;
    setWidenedFrom(null);
    setFilterTime(typeof saved.range === 'string' ? saved.range : DEFAULT_RANGE);
    setCustomRange((saved.custom as CustomRange | null) ?? null);
  });

  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(
    !!queue,
    pageScrollKey(location.pathname, location.search, ['drawer']),
  );
  return (
    <div ref={pageScrollRef} className="px-6 pb-12 pt-5">
      {/* header: the one title, one sentence with the counts of the window,
          and the one write of the page at the right (design system). */}
      <PageHeader
        tour="alerts-header"
        testId="alerts-header"
        className="mb-4"
        title="Alerts"
        note={<Freshness at={lastUpdated} />}
        actions={
          // The scope of the sweep sits in a confirm that opens from the
          // button (triage-13). The select beside the button read as a list
          // filter, and the press started the sweep with no word of scope.
          // The window stays the fixed 24 h (walk of 2026-11-23, Q4).
          <div className="relative">
            <Button
              size="md"
              onClick={() => setBulkAsk((v) => !v)}
              disabled={triaging}
              aria-expanded={bulkAsk}
              icon={<Zap size={14} />}
            >
              Bulk Investigate
              {/* The sweep reads its own window. The list filter above does
                  not apply to it, so the button says which window it reads. */}
              <span className="font-normal text-dim">· {SWEEP_WORDS}</span>
            </Button>
            {bulkAsk && !triaging && (
              <span aria-hidden className="fixed inset-0 z-[39]" onClick={() => setBulkAsk(false)} />
            )}
            {bulkAsk && !triaging && (
              <div
                role="dialog"
                aria-label="Bulk Investigate"
                data-testid="bulk-ask"
                onKeyDown={(e) => {
                  if (e.key === 'Escape') {
                    e.stopPropagation();
                    setBulkAsk(false);
                  }
                }}
                className="absolute right-0 top-[calc(100%+6px)] z-40 flex w-[340px] max-w-[calc(100vw-48px)] animate-fadeUp flex-col gap-3 rounded-panel border border-border-2 bg-surface-1 p-4 text-body shadow-palette"
              >
                <p data-testid="bulk-ask-scope" className="text-text-2">
                  {bulkScopeSentence(triageFloor)}
                </p>
                <label className="flex flex-col gap-1 text-meta text-dim">
                  Lowest severity
                  <select
                    value={triageFloor}
                    onChange={(e) => setTriageFloor(e.target.value)}
                    className="h-8 rounded-control border border-border-strong bg-surface-3 px-2.5 text-body text-text-2 focus:outline-none focus:ring-1 focus:ring-accent"
                    title="The severity floor for Bulk Investigate. Select the lowest severity to investigate."
                  >
                    <option value="critical">Critical only</option>
                    <option value="high">High and up</option>
                    <option value="medium">Medium and up</option>
                    <option value="low">Low and up</option>
                  </select>
                </label>
                <div className="flex justify-end gap-2">
                  <Button variant="quiet" onClick={() => setBulkAsk(false)}>
                    Cancel
                  </Button>
                  <Button
                    variant="primary"
                    autoFocus
                    onClick={() => {
                      setBulkAsk(false);
                      startTriage(undefined, triageFloor);
                    }}
                  >
                    Start the sweep
                  </Button>
                </div>
              </div>
            )}
          </div>
        }
        sentence={
          // No count while the first read is in flight: a dim bar of fixed
          // width holds the place of the line (review 2026-12-06,
          // triage-w5). A change of the window keeps the words "counting",
          // because the line then names the window that loads.
          !groups && loading && !error ? (
            <PendingCount />
          ) : !counted && !switchingWindow && error ? (
            // A failed read states one sentence with no number and no dash.
            // The line printed three long dashes, and each other list page
            // states this sentence (review 2026-12-06, shell-y5).
            <span data-testid="alerts-count-failed">soc-ai could not read the count.</span>
          ) : switchingWindow ? (
            // A change of the window states the window that loads, on one
            // short line. The "counting" words and the loading line together
            // wrapped to a second line at 1440 px, and the panel and the
            // toolbar moved down by 20 px under the pointer (review
            // 2026-12-06, triage-w4).
            <span data-testid="alerts-switching" role="status" className="inline-flex h-5 items-center gap-1.5 align-top">
              <Spinner size={11} />
              {`Counting the ${filterTime === 'custom' ? 'custom' : filterTime} window`}
              {!hideAcked && (
                <span data-testid="alerts-acked-scope" className="text-dim">
                  · acknowledged alerts included
                </span>
              )}
            </span>
          ) : (
          <span title={truncated ? FLOOR_TITLE : undefined}>
            {num(untriaged)} untriaged · {floorOf(shown, 'detection')} ·{' '}
            {floorOf(totalEvents, 'event')} in window
            {/* What the counts hold: the Dashboard tile counts acknowledged
                alerts, and this list hides them by default. One window read
                9,598 on the tile and 1,877 here (dogfood 2026-11-17, AA6). */}
            {/* The line states the acknowledge scope in both states. With the
                toggle on it stated nothing, and the strip of Needs you read
                18 groups beside 16 here with the scope in a hover only
                (review N1, review 2 E4). shell-y6 had left the lit toggle
                to state it. */}
            <span data-testid="alerts-acked-scope">{hideAcked ? ALERTS_ACKED_HIDDEN : ALERTS_ACKED_SHOWN}</span>
            {/* A muted rule leaves the list. The line states the count and
                shows the rules on request (range walk 2026-11-22, w9). */}
            {(showMuted || mutedHidden > 0) && (
              <span data-testid="alerts-muted-scope">
                {showMuted ? ' · muted rules included ' : ` · ${mutedHiddenWords(mutedHidden)} `}
                <button
                  type="button"
                  onClick={() => setShowMuted((v) => !v)}
                  className="text-accent hover:underline"
                >
                  {showMuted ? 'Hide the muted rules' : 'Show the muted rules'}
                </button>
              </span>
            )}
            {/* The "+" alone is a mark somebody has to already know how to
                read. This says what it means, once, on the line it modifies. */}
            {truncated && counted && <span className="ml-1.5 text-dim">· more than the queue can show</span>}
          </span>
          )
        }
      />

      {/* The picture leads the page (owner rule): the volume of the window on
          a time axis and the groups by verdict and by severity. The chart was
          a panel of the Dashboard until the design refresh of 2026-11-22. It
          counts the groups that this page read, so the time filter scopes
          it. A press sets the filter of the list. */}
      {/* The panel stays while the page reads another window, dimmed, so
          the list under it does not move (triage-w4). */}
      {groups && (
        <AlertOutcomes
          pending={switchingWindow}
          groups={groups}
          {...rangeBounds(filterTime, customRange)}
          windowLabel={pageWindow(filterTime, customRange).label}
          truncated={truncated}
          showCount={false}
          onVerdict={(v) => setFilterVerdicts([v])}
          onSeverity={(sv) => setFilterSevs([sv])}
        />
      )}

      {/* The last Bulk Investigate that never started, kept beside the control
          that started it until the next attempt. Mutually exclusive with the
          activity slot below by construction, so the header height stays
          bounded. */}
      {triageDemo && <DemoRefusal text={triageDemo} className="mb-3.5" onDismiss={() => setTriageDemo(null)} />}
      {triageError && (
        <div
          role="alert"
          className="mb-3.5 flex items-start gap-2.5 rounded-panel border border-danger/35 bg-danger/[0.08] px-4 py-2.5 text-body"
        >
          <span className="mt-px flex flex-shrink-0 text-danger"><Zap size={15} /></span>
          <div className="min-w-0 flex-1 break-words leading-[1.5] text-text-2">{triageError}</div>
          <Button variant="quiet" onClick={() => setTriageError(null)} aria-label="Dismiss" icon={<X size={14} />} />
        </div>
      )}

      {/* An open pause of automatic acknowledge: one line in the words of the
          jobs row of Status, in the frame of a fault on this page. The cause
          is a fault of the audit trail or of Security Onion. */}
      {ackPause && (
        <div
          role="status"
          data-testid="alerts-ack-paused"
          className="mb-3.5 flex items-start gap-2.5 rounded-panel border border-danger/35 bg-danger/[0.08] px-4 py-2.5 text-body"
        >
          <span className="mt-px flex flex-shrink-0 text-danger"><Zap size={15} /></span>
          <div className="min-w-0 flex-1 break-words leading-[1.5] text-text-2"><TimeText text={ackPauseWords(ackPause)} /></div>
          <NavArrow to={STATUS_HREF} className="flex-none">Open Status</NavArrow>
        </div>
      )}

      {/* Activity slot — capacity 1. Only IN-PROGRESS screen work renders here;
          results go to the toaster. Both jobs at once show as two lines in ONE
          bordered strip, never two stacked strips (the header height is bounded
          by construction). */}
      {(triaging || acking || escalatingNames.length > 0) && (
        <div
          className="relative mb-3.5 flex flex-col gap-2 overflow-hidden rounded-panel border px-3.5 py-3"
          style={{ borderColor: 'rgba(75,139,245,.35)', background: 'linear-gradient(90deg,rgba(75,139,245,.10),rgba(75,139,245,.02))' }}
        >
          {triaging && (
            <div className="absolute left-0 top-0 h-0.5 w-[40%] animate-scanline" style={{ background: 'linear-gradient(90deg,transparent,rgb(var(--accent)),transparent)' }} />
          )}
          {triaging && (
            <div className="flex items-center gap-3">
              <Spinner size={15} />
              <div data-testid="bulk-investigate-progress" className="text-body font-semibold">
                Bulk Investigate runs
                {triageStatus?.severities?.length ? ` on ${triageStatus.severities.join(', ')}` : ''}
                {triageSweep && <span className="font-normal text-dim"> · {SWEEP_WORDS}</span>}
              </div>
              <div className="font-mono text-meta text-dim">
                {(() => {
                  const s = triageStatus;
                  const done = s ? s.hunted + s.skipped + s.failed : 0;
                  const total = s ? s.total : 0;
                  const parts: string[] = [`${done}/${total} investigated`];
                  if (s && s.skipped) parts.push(`${s.skipped} skipped`);
                  if (s && s.failed) parts.push(`${s.failed} failed`);
                  if (s && s.tool_calls) parts.push(`${s.tool_calls} tool calls`);
                  if (s && s.current) parts.push(s.current);
                  return parts.join(' · ');
                })()}
              </div>
              <div className="flex-1" />
              <button
                onClick={() => {
                  void stopAutoTriage().catch(() => {});
                }}
                title="Stop after the current investigation finishes"
                className="flex items-center gap-1 rounded-control border border-border-strong px-2 py-1 text-meta font-semibold text-dim hover:border-danger hover:text-danger"
              >
                <X size={12} /> Stop
              </button>
              <div className="font-mono text-meta font-semibold text-accent">{pct}%</div>
            </div>
          )}
          {acking && (
            <div className="flex items-center gap-2.5 text-body">
              <Spinner size={14} />
              <span className="font-semibold text-text-2">
                Security Onion acknowledges up to {plural(ackingAlertTotal, 'alert')} in {plural(ackingCount, 'group')}.
              </span>
            </div>
          )}
          {escalatingNames.length > 0 && (
            <div className="flex items-center gap-2.5 text-body" role="status">
              <Spinner size={14} />
              <span className="min-w-0 break-words font-semibold text-text-2">
                Security Onion opens cases for {escalatingNames.length === 1 ? escalatingNames[0] : plural(escalatingNames.length, 'group')}.
              </span>
            </div>
          )}
        </div>
      )}

      {/* The shared list toolbar. The preset tabs became chips in its view row
          so they read as the same mechanism as a saved view — one is a view
          this screen ships with, the other one the analyst named. The selection
          strip takes the facet row's slot, which is where that behaviour came
          from in the first place.
          The selection strip sticks to the top of the page, so the bulk
          actions stay in view for a selection low on the page (R2-D16). The
          holder and the toolbar box take no box of their own, so the strip
          sticks for the height of the page and the toolbar keeps its layout. */}
      <div data-testid="alerts-toolbar">
      <ListToolbar
        presets={TABS.filter((t) => !(authOff && t.id === 'mine')).map((t) => ({
          id: t.id,
          label: t.label,
          count: t.count,
          active: view === t.id,
        }))}
        onPreset={(id) => {
          setView(id as ViewId);
          views.clearActive();
        }}
        views={views.views}
        activeViewId={views.activeViewId}
        onApplyView={views.onApplyView}
        onDeleteView={views.onDeleteView}
        onSaveView={views.onSaveView}
        viewError={views.error}
        // With authentication off the control and its sentence do not show.
        // Nobody on such a deployment can save a view (triage-13).
        saveViewUnavailable={views.unavailable === AUTH_OFF ? null : views.unavailable}
        viewsTrailing={
          // The density toggle and the sort wrap as one group, on the row of
          // the views. With a custom window the sort alone dropped to a line
          // of its own, and then the group did (review 2026-12-05, triage-f9).
          <div data-testid="alerts-view-controls" className="flex flex-none items-center gap-3 max-sm:min-w-0 max-sm:flex-auto max-sm:flex-wrap max-sm:gap-y-2">
            {/* A filter that is on shows the accent selection state, the look
                of the shared Toggle. Green said "healthy" (B2). The toggle
                sits on the row of the views, 28 px tall as the chips there.
                On the facet row it wrapped to a line of its own at 1100 px
                with a custom window, and the first row of the list moved
                down by 42 px (review round 3, T7). */}
            <Button
              size="md"
              data-on={hideAcked || undefined}
              // One toggle form in the lists: a secondary Button with
              // aria-pressed, the accent border when on. A checkbox icon was
              // a second form (review 2026-12-06, triage-x15).
              aria-pressed={hideAcked}
              onClick={() => {
                setHideAcked((v) => !v);
                views.clearActive();
              }}
              title={HIDE_ACKED_TITLE}
            >
              Hide acknowledged
            </Button>
            {/* density toggle. The density, the sort and its direction are
                32 px tall at weight 500, the height of the filter controls.
                They were 27, 29 and 26 px (review 2026-12-06, shell-y4). */}
            <div data-testid="alerts-density" className="flex h-8 overflow-hidden rounded-control border border-border-2">
              <button
                onClick={() => setDensity('comfortable')}
                title="Comfortable"
                aria-label="Comfortable density"
                aria-pressed={density !== 'compact'}
                className={cn('flex items-center px-2', density !== 'compact' ? 'bg-surface-3 text-text' : 'text-faint')}
              >
                <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round"><path d="M4 7h16M4 12h16M4 17h16" /></svg>
              </button>
              <button
                onClick={() => setDensity('compact')}
                title="Compact"
                aria-label="Compact density"
                aria-pressed={density === 'compact'}
                className={cn('flex items-center border-l border-border-2 px-2', density === 'compact' ? 'bg-surface-3 text-text' : 'text-faint')}
              >
                <svg width={15} height={15} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round"><path d="M4 5h16M4 9h16M4 13h16M4 17h16M4 21h16" /></svg>
              </button>
            </div>
            {/* A real control. The line read "Sort sev ↓", the internal key
                with no way to change it (prod review 2026-11-12, ui-core 11). */}
            <div className="flex items-center gap-1.5 text-body text-dim">
              <label htmlFor="alerts-sort" className="flex-none">Sort</label>
              <select
                id="alerts-sort"
                data-testid="alerts-sort"
                value={sort.key}
                onChange={(e) => setSort({ key: e.target.value as SortKey, dir: 'desc' })}
                className="h-8 rounded-control border border-border-2 bg-surface-1 px-1.5 text-body font-medium text-text"
              >
                {(Object.keys(SORT_LABELS) as SortKey[]).map((k) => (
                  <option key={k} value={k}>
                    {SORT_LABELS[k]}
                  </option>
                ))}
              </select>
              <button
                type="button"
                data-testid="alerts-sort-dir"
                onClick={() => setSort({ key: sort.key, dir: sort.dir === 'asc' ? 'desc' : 'asc' })}
                aria-label={sort.dir === 'asc' ? 'Sort ascending. Select to sort descending.' : 'Sort descending. Select to sort ascending.'}
                title={sort.dir === 'asc' ? 'Ascending' : 'Descending'}
                className="flex h-8 w-8 items-center justify-center rounded-control border border-border-2 font-mono text-text hover:border-accent"
              >
                {sort.dir === 'asc' ? '↑' : '↓'}
              </button>
            </div>
          </div>
        }
      >
        <TimeRangeFilter
          utc
          value={filterTime}
          custom={customRange}
          onChange={(v, r) => {
            chooseWindow(v);
            if (r) setCustomRange(r);
            views.clearActive();
          }}
        />
        <MultiSelect
          label="Severity"
          icon={<Filter size={13} />}
          options={[
            { value: 'critical', label: 'Critical' },
            { value: 'high', label: 'High' },
            { value: 'medium', label: 'Medium' },
            { value: 'low', label: 'Low' },
            // Alerts whose document carries no severity label. Offered as its
            // own option because the badge names it: a filter the screen can
            // display a value for but not select by is the same disagreement.
            { value: 'unknown', label: 'Unknown' },
          ]}
          value={filterSevs}
          onChange={(v) => {
            setFilterSevs(v);
            views.clearActive();
          }}
        />
        <MultiSelect
          label="Verdict"
          icon={<Filter size={13} />}
          options={[
            { value: 'untriaged', label: 'Untriaged' },
            { value: 'true_positive', label: 'True positive' },
            { value: 'false_positive', label: 'False positive' },
            { value: 'needs_more_info', label: 'Needs more info' },
            { value: 'inconclusive', label: 'Inconclusive' },
          ]}
          value={filterVerdicts}
          onChange={(v) => {
            setFilterVerdicts(v);
            views.clearActive();
          }}
        />
        {/* The deep-linked OQL filter, VISIBLE and dismissable. A list narrowed
            by an invisible filter reads as the whole network having only these
            detections — the chip is what keeps the narrowing honest. */}
        {filterQ && (
          <span
            data-testid="alerts-q-chip"
            title="The list shows only the detections that match this filter. Clear the filter to see every detection."
            className="flex max-w-[420px] items-center gap-1.5 rounded-control border border-accent/40 bg-accent/10 px-2.5 py-2 text-meta text-accent"
          >
            <Filter size={12} className="flex-none" />
            <span className="min-w-0 break-all font-mono text-meta">{filterQ}</span>
            <button
              onClick={() => {
                setFilterQ(null);
                views.clearActive();
                // Drop ?q= from the URL too: a reload must not resurrect a
                // filter the analyst just dismissed.
                const next = new URLSearchParams(searchParams);
                next.delete('q');
                setSearchParams(next, { replace: true });
              }}
              aria-label="Clear the alert filter"
              className="flex flex-none items-center hover:text-text"
            >
              <X size={12} />
            </button>
          </span>
        )}
      </ListToolbar>
      </div>

      {/* The one bar at the bottom of the window: the count of the groups
          and the events, the acknowledge of the selected groups, the other
          writes of the selection and Clear. The acknowledge goes through the
          bulk path with the counts of the server plan, for example
          "Acknowledge 12 groups · 1,531 alerts". The filter holds the window
          and the text of the page, so the press writes the alerts on screen.
          The bar stays mounted after the selection clears: the press works
          in the background and shows its progress and Stop there. The
          button of one group keeps its label and its step of 199. The tick
          moves no row (bulk-chat round 2). */}
      <BulkBar
        testId="alerts-bulk"
        scope="alerts"
        targets={[]}
        allMatching={groupAckFilter}
        matchingTotal={selectedGroups.length}
        verbs={['acknowledge']}
        onDone={(press) => {
          if (pressClearsSelection(press)) {
            sel.clear();
            setSelEvents({});
          }
          setReloadKey((k) => k + 1);
        }}
        onPreview={setBarPreview}
        selection={{
          count: selCount + looseEventIds.length,
          offPageCount: sel.offPageCount,
          onClearOffPage: sel.clearOffPage,
          onClear: () => {
            sel.clear();
            setSelEvents({});
          },
          // The count takes the form of each other bar: a blue number and
          // grey regular text. It stood in bold white text (recheck of
          // round 2, RC-CON-10).
          summary: (
            <span>
              {selCount > 0 && (
                <>
                  {/* One form of the count on each page: "1 selected". The
                      alerts of the groups follow it, with no parenthesis
                      (dogfood round 2, R2-BAR-08). */}
                  <span className="font-mono text-accent">{selCount}</span> selected
                  <span
                    className="text-meta font-normal text-faint"
                    title="The selected detections fired this many times in the current window. Acknowledge a group to cover every alert in it."
                  >
                    {` · ${alertsInWindow.toLocaleString()} alert${alertsInWindow !== 1 ? 's' : ''} in window`}
                  </span>
                </>
              )}
              {selCount > 0 && looseEventIds.length > 0 && <span className="mx-1 text-faint">·</span>}
              {looseEventIds.length > 0 && (
                <>
                  <span className="font-mono text-accent">{looseEventIds.length}</span>{' '}
                  {selCount > 0 ? 'more ' : ''}event{looseEventIds.length !== 1 ? 's' : ''}
                </>
              )}
            </span>
          ),
        }}
        extra={
          <>
            <Button
              onClick={() => {
                // Map the selected STABLE group keys back to each group's CURRENT
                // representative event id (fresh from the latest poll) — that id is
                // what the triage backend resolves, not the kind:name key.
                const groupIds = selectedGroups.map((g) => g.id);
                // looseEventIds, NOT selectedEventIds: an event under a
                // selected group is already covered by that group's id,
                // and sending both investigates the same thing twice.
                const allIds = [...groupIds, ...looseEventIds];
                if (!allIds.length) return;
                startTriage(allIds);
                sel.clear();
                setSelEvents({});
              }}
                icon={<Zap size={13} />}
            >
              Bulk Investigate
            </Button>
            {/* The group actions render only with a group selected. With
                events alone they returned early and did nothing, under a
                bar that still offered them (RL1). */}
            {/* With authentication off no session owns a group, and
                the owner controls do not show (triage-13). An assign
                here made a group that only the row Release can free
                (review 2026-12-06, parity-r2). */}
            {selectedGroups.length > 0 && !authOff && (
            <Button
                onClick={() => {
                if (!selectedGroups.length) return;
                const blocked = actionsClosed(demo);
                if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
                const targets = selectedGroups;
                const n = targets.length;
                // allSettled: a single assign failing must not silently drop the rest.
                // Keep failed groups selected so the analyst can retry them.
                Promise.allSettled(targets.map((g) => assignAlert(g.name)))
                  .then((outcomes) => {
                    const failedIds: string[] = [];
                    let timedOut = 0;
                    outcomes.forEach((o, i) => {
                      if (o.status === 'fulfilled') return;
                      if (isRequestTimeout(o.reason)) {
                        timedOut += 1;
                        noteTimedOut(targets[i], 'assign', o.reason);
                      } else {
                        failedIds.push(groupKey(targets[i]));
                      }
                    });
                    const ok = n - failedIds.length - timedOut;
                    sel.select(failedIds);
                    dropEventsOutside(targets, failedIds);
                    if (failedIds.length) {
                      showAckMsg(`Assigned ${ok} of ${n} group${n !== 1 ? 's' : ''} · ${failedIds.length} failed. The failed groups stay selected. Select Assign to me to try again.`, 'danger');
                    } else if (ok > 0) {
                      showAckMsg(`Assigned ${ok} group${ok !== 1 ? 's' : ''} to you`);
                    }
                    setReloadKey((k) => k + 1);
                  });
              }}
            >
              Assign to me
            </Button>
            )}
            {selectedGroups.length > 0 && (
              <Button
                    variant="danger"
                onClick={() => {
                  const targets = selectedGroups;
                  askEscalate(targets, alertQuery, () => {
                    sel.clear();
                    dropEventsOutside(targets, []);
                  });
                }}
                disabled={selectedGroups.every((g) => !!escalating[groupKey(g)])}
                title="Open a Security Onion case for each alert in the selected groups"
              >
                Escalate to cases
              </Button>
            )}
            {looseEventIds.length > 0 && (
              <Button
                    disabled={ackingEvents}
                onClick={async () => {
                  setAckingEvents(true);
                  try {
                    await ackSomeEvents(looseEventIds);
                  } finally {
                    setAckingEvents(false);
                  }
                }}
                title={
                  looseEventIds.length > ACK_CAP
                    ? `One press acknowledges at most ${ACK_CAP} events. Press again for the other ${plural(looseEventIds.length - ACK_CAP, 'event')}.`
                    : undefined
                }
              >
                {ackingEvents
                  ? 'Acknowledging'
                  : looseEventIds.length > ACK_CAP
                    ? `Acknowledge ${ACK_CAP} of ${plural(looseEventIds.length, 'event')}`
                    : `Acknowledge ${plural(looseEventIds.length, 'event')}`}
              </Button>
            )}
          </>
        }
        foot={
          selectedGroups.length > 0 && openInWindow > GROUP_PRESS_ALERT_CAP ? (
            <p data-testid="alerts-bulk-cap" className="text-meta text-dim">
              {groupPressCapLine(openInWindow, openUpTo)}
            </p>
          ) : null
        }
      />

      {/* Group-hunt (pivot) representative reason — a subtle 12px annotation
          attached beneath the context row, not a standalone strip (DESIGN Q4). */}
      {huntReason && (
        <div className="-mt-2 mb-3.5 flex items-center gap-1.5 text-meta text-dim">
          <span className="flex flex-shrink-0 text-faint"><Sparkles size={12} /></span>
          <span className="min-w-0 break-words">{huntReason}</span>
          <Button variant="quiet" onClick={() => setHuntReason(null)}>
            Clear
          </Button>
        </div>
      )}

      {/* table */}
      {/* While the page reads another window, the rows of the earlier
          window dim as the chart does. They stood at full strength under
          the title of the new window (review 2026-12-06, triage-x14). */}
      <div
        data-testid="alerts-table"
        aria-busy={switchingWindow || undefined}
        className={cn(
          'overflow-x-auto overflow-y-hidden rounded-panel border border-border bg-surface-1 transition-opacity duration-150',
          switchingWindow && 'opacity-50',
        )}
      >
        {/* header */}
        <div
          className="grid items-center gap-2 border-b border-border bg-surface-2 px-3.5 py-2 text-micro font-semibold uppercase tracking-caps text-faint"
          style={{ gridTemplateColumns: grid, minWidth: gridMinWidth }}
        >
          <div className="flex items-center">
            <Checkbox checked={allSelected} onClick={toggleSelectAll} title="Select all" aria-label="Select all detections" />
          </div>
          <div className={hdrCls('detection')} onClick={() => toggleSort('detection')}>
            Detection{caret('detection')}
          </div>
          {wideTable ? (
            <>
              <div className={hdrCls('sev')} onClick={() => toggleSort('sev')}>
                Severity{caret('sev')}
              </div>
              <div className={hdrCls('verdict')} onClick={() => toggleSort('verdict')}>
                soc-ai verdict{caret('verdict')}
              </div>
            </>
          ) : (
            // The narrow row stacks the severity over the verdict. The head
            // keeps the two sorts.
            <div data-testid="alerts-head-sev-verdict" className="flex flex-col">
              <span className={hdrCls('sev')} onClick={() => toggleSort('sev')}>
                Severity{caret('sev')}
              </span>
              <span className={hdrCls('verdict')} onClick={() => toggleSort('verdict')}>
                soc-ai verdict{caret('verdict')}
              </span>
            </div>
          )}
          {wideTable && (
            <div className={`text-right ${hdrCls('conf')}`} onClick={() => toggleSort('conf')}>
              Conf{caret('conf')}
            </div>
          )}
          {wideTable && !authOff && <div>Owner</div>}
          <div className={`text-right ${hdrCls('latest')}`} onClick={() => toggleSort('latest')}>
            Last seen{caret('latest')}
          </div>
          {wideTable && <TagsHeader className="pl-3" />}
          <div />
        </div>

        {loading && !groups && <SkeletonRows label="Loading detections" />}
        {/* A filter the server refused is the analyst's to fix, not an outage.
            The generic card hid the reason under Details and offered a Retry
            that sent the same 400 again (P7, RL8). */}
        {badFilter && error && (
          <div
            role="alert"
            className="m-3 flex flex-col items-center gap-2 rounded-panel bg-warn/[0.06] px-4 py-6 text-center"
          >
            <div className="text-body font-semibold text-text">
              {error instanceof ApiError && error.reason === 'query_rejected'
                ? 'The grid rejected the filter'
                : 'The filter is not valid'}
            </div>
            <div className="max-w-[560px] break-words text-body leading-[1.6] text-text-2">{error.message}</div>
            <div className="text-meta text-faint">Correct the filter or clear its chip. The list does not refresh until then.</div>
          </div>
        )}
        {/* The card's own remedy is "retry shortly" — so give it something to
            click. Without onRetry, acting on that advice meant reloading the
            whole page, while the Dashboard's card for the same outage has had a
            Retry button all along. */}
        {error && !badFilter && (
          <div className="p-3">
            <ErrorState error={error} onRetry={refetch} label="the alerts" reason={wideWindowReason(error, filterTime, customRange)} />
          </div>
        )}
        {/* Rows from the last good read stay on screen while the grid does not
            answer. "updated 1m ago" alone did not say that the rows are old
            (RL12), so name the time of the read. */}
        {groups && lastUpdated != null && !badFilter && (failCount > 0 || (error && !loading)) && (
          <div
            role="status"
            className="mx-3 mt-2 flex items-center gap-2 px-1 py-1.5 text-meta text-text-2"
          >
            Showing the last good read from <TimeText text={readTime(lastUpdated)} />. {copies ? 'The demo did not answer the last read.' : 'The grid did not answer.'}
          </div>
        )}
        {widenedFrom && groups && groups.length > 0 && (
          <div
            role="status"
            data-testid="alerts-widened"
            className="mx-3 mt-2 px-1 py-1.5 text-meta text-text-2"
          >
            The last {windowWords(widenedFrom)} held no open detection. The list shows the last{' '}
            {windowWords(filterTime)}.
          </div>
        )}
        {demo && !rangeFromLink.current && filterTime === '30d' && (
          <div className="mx-3 mt-2 px-1">
            <DemoWindowNote show />
          </div>
        )}
        <GridGapStrip range={filterTime} custom={customRange} className="mx-3 mt-2" />
        {/* The one empty state of every list (review 2026-12-05, shell-f11). */}
        {isEmpty && (
          <div data-empty-reason={emptyReason?.reason ?? 'unchecked'}>
            <EmptyState
              action={
                // The way out, as a control. "Widen the time range" pointed at
                // a filter bar and offered nothing to press (dogfood 2026-10-06).
                offer?.range ? (
                  // The one way forward, as a framed control (triage-y8).
                  <Button data-testid="alerts-widen" variant="secondary" onClick={() => chooseWindow(offer.range!)}>
                    Show the last {windowWords(offer.range)}
                    {offer.count != null ? ` · ${plural(offer.count, 'detection')}` : ''}
                  </Button>
                ) : undefined
              }
            >
              <div>
                {emptySentence({
                  view,
                  sevs: filterSevs,
                  verdicts: filterVerdicts,
                  q: filterQ,
                  hideAcked,
                })}
              </div>
              {/* Only when the backend has something to add. `not_empty` means
                  the feed did match events in this window, so the screen is
                  empty because of the filters above it, which the sentence
                  already says. */}
              {/* A quiet grid adds no fact: the sentence above states the
                  empty window, and the hint stated it a fourth time
                  (review 2026-12-06, shell-y6). */}
              {emptyReason && emptyReason.reason !== 'not_empty' && emptyReason.reason !== 'quiet' && emptyReason.hint ? (
                <div className="mt-1">{emptyReason.hint}</div>
              ) : null}
            </EmptyState>
          </div>
        )}

        {visible.map((g, rowIdx) => {
          const gk = groupKey(g);
          const pill = rowPill(g);
          const isExp = !!expanded[gk];
          const owner = ownerOf(g);
          const seld = sel.isSelected(gk);
          const kbFocused = rowIdx === focusedIndex;
          const threat = isThreatRow(g);
          const reason = rowReason(g);
          // The row states the first whole sentence of the reason. The
          // expanded row states the whole text (review 2, finding 3). A
          // row with no rationale printed a summary of 1,072 characters.
          const reasonLine = reason ? firstSentence(reason) : null;
          const compact = density === 'compact';
          const flow = rowFlow(g, { filtered: !!filterQ });
          const later = laterRun(g);
          const hiddenVerdict = hiddenVerdictLine(g);
          const countChip =
            g.count > 1 ? (
              <span
                className="ml-0.5 whitespace-nowrap font-mono text-micro font-normal text-faint"
                title={`This detection fired ${g.count.toLocaleString()} times in the window. Expand the row to see each event.`}
              >
                ×{g.count.toLocaleString()}
              </span>
            ) : null;
          const ownerCell = (
            <div className="flex items-center">
              {ownerPending[gk] ? (
                <span
                  role="status"
                  aria-label={owner ? `Releasing ${g.name}` : `Assigning ${g.name}`}
                  className="flex h-[25px] w-[25px] items-center justify-center"
                >
                  <Spinner size={13} />
                </span>
              ) : owner ? (
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    release(g);
                  }}
                  title={`Assigned to ${owner}. Select to release it.`}
                  aria-label={`Release ${g.name}`}
                  className="flex h-[25px] w-[25px] items-center justify-center rounded-full border border-border-strong bg-surface-3 text-micro font-semibold text-text-2 hover:border-accent hover:text-text"
                >
                  {toInitials(owner)}
                </button>
              ) : (
                <button
                  onClick={(e) => {
                    e.stopPropagation();
                    assignToMe(g);
                  }}
                  title="Assign to me"
                  aria-label={`Assign ${g.name} to me`}
                  className="flex h-[25px] w-[25px] items-center justify-center rounded-full border-[1.5px] border-dashed border-border-strong text-body leading-none text-faint hover:border-accent hover:text-accent"
                >
                  +
                </button>
              )}
            </div>
          );
          // The tags, in the one order of every list: the type, then the
          // handled counts. An unknown count draws one "uncounted" chip with
          // the reason in its tooltip. A narrow row folds the owner and the
          // tags into the detection cell (ui-core 12).
          const tagsCell = (
            <RowTags
              testId={`alert-tags-${g.id}`}
              kind={g.kind}
              campaign={g.campaign}
              campaignTestId={`alert-campaign-${g.id}`}
              counts={
                <>
                  <HandledChip
                    count={g.ackedCount}
                    short={(n) => `${n} acknowledged`}
                    known={(n) => `${n} acknowledged`}
                  />
                  <HandledChip
                    count={g.escalatedCount}
                    short={(n) => `${n} on a case`}
                    // "1 escalated." read as a sentence with no noun (V3).
                    known={(n) => `${alertsAre(n)} on a case`}
                    cases={g.cases}
                  />
                  {(g.ackedCount === null || g.escalatedCount === null) && (
                    <span
                      data-testid="counts-unknown"
                      title={COUNTS_UNKNOWN}
                      className="inline-flex flex-shrink-0 cursor-help items-center text-meta text-faint"
                    >
                      uncounted
                    </span>
                  )}
                </>
              }
            />
          );
          const hasWho = !!(flow.src || flow.dst || g.host || (g.siblingCount ?? 0) > 0);
          // A narrow row folds the count, the owner and the tags into the
          // detection cell, at the end of the line of the flow. On a line of
          // their own they made each row 24 px taller, and at 1100 by 800 px
          // one full row showed under the chart (review round 3, T7).
          const folded = wideTable ? null : (
            <span data-testid="alert-folded" className="contents">
              {!authOff && ownerCell}
              {tagsCell}
            </span>
          );
          return (
            <div
              key={gk}
              ref={(el) => { rowRefs.current[gk] = el; }}
              data-group-key={gk}
              tabIndex={-1}
              className="outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-accent"
            >
              <div
                onClick={() => toggleExpand(g)}
                // The tour anchors of a row sit on the first row only.
                data-tour={rowIdx === 0 ? 'alerts-row' : undefined}
                data-testid={`alert-row-${g.id}`}
                data-threat={threat ? 'true' : undefined}
                className={`relative grid cursor-pointer items-center gap-2 border-b border-border-faint hover:bg-surface-hover${
                  kbFocused ? ' bg-surface-hover ring-1 ring-inset ring-accent' : ''
                }`}
                style={{ gridTemplateColumns: grid, minWidth: gridMinWidth, padding: rowPad }}
              >
                {/* A true positive row has one red mark: the verdict chip. The
                    red bar at the left edge and the red shield made three
                    (triage-11). The shield stays as the mark in a shape, in a
                    neutral colour. */}
                {/* keyboard-focus accent bar (E2.5) */}
                {kbFocused && (
                  <span className="pointer-events-none absolute inset-y-0 left-0 w-[3px] bg-accent" aria-hidden="true" />
                )}
                {(() => {
                  const loadedEvs = groupEvents[gk] ?? [];
                  const loadedIds = loadedEvs.map((ev) => ev.id).filter(Boolean) as string[];
                  const evSelCount = loadedIds.filter((id) => selEvents[id]).length;
                  const evIndeterminate = evSelCount > 0 && evSelCount < loadedIds.length;
                  return (
                    <div data-tour={rowIdx === 0 ? 'alerts-select' : undefined} className="flex items-center">
                      <Checkbox
                        checked={seld}
                        indeterminate={evIndeterminate}
                        aria-label={`Select ${g.name}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          const turning = !seld;
                          sel.toggle(gk);
                          setSelEvents((prev) => {
                            const next = { ...prev };
                            if (turning) {
                              (groupEvents[gk] ?? []).forEach((ev) => { if (ev.id) next[ev.id] = true; });
                            } else {
                              (groupEvents[gk] ?? []).forEach((ev) => { if (ev.id) delete next[ev.id]; });
                            }
                            return next;
                          });
                        }}
                      />
                    </div>
                  );
                })()}
                {/* The name and the flow line, and no chip: the chips sit in
                    the tags column, so every name starts at the same x. The
                    whole name shows and wraps. A middle cut hid the words
                    that tell two rules apart (owner, 2026-10-07). */}
                <div data-testid="alert-title-cell" className="flex min-w-0 items-start gap-2">
                  <span className="mt-1 flex flex-none text-faint transition-transform" style={{ transform: isExp ? 'rotate(90deg)' : 'rotate(0deg)' }}>
                    <ChevronRight size={13} />
                  </span>
                  {/* The compact row is one line: the name, then the flow.
                      The reason moves to the expanded row (review 2,
                      finding 3). Density changed only the padding. */}
                  <div
                    data-testid="alert-title-stack"
                    className={
                      compact
                        ? 'flex min-w-0 flex-1 flex-row flex-wrap items-baseline gap-x-3'
                        : 'flex min-w-0 flex-1 flex-col gap-px'
                    }
                  >
                    {/* The whole name shows and wraps. A two-line clip cut a
                        name mid-word at 1100 px (owner, 2026-10-07: a cut
                        text shows whole and wraps). A narrow row moves the
                        count to the folded line. */}
                    <div
                      data-testid="alert-name-box"
                      className={`min-w-0 whitespace-normal break-words text-body leading-[1.4] ${
                        threat ? 'font-semibold' : 'font-medium'
                      }`}
                    >
                      {threat && (
                        <ShieldAlert
                          size={13}
                          strokeWidth={2.4}
                          data-testid="threat-mark"
                          role="img"
                          aria-label="True positive"
                          className="mr-1 inline-block align-[-2px] text-text-2"
                        />
                      )}
                      <span data-testid="alert-name">{g.name}</span>
                      {g.muted && (
                        <>
                          {' '}
                          <span
                            data-testid="alert-muted"
                            title="An operator muted this rule. soc-ai hides its alerts and writes nothing to Security Onion."
                            className="inline-flex items-center rounded-chip bg-surface-3 px-1.5 align-[1px] text-meta font-normal text-text-2"
                          >
                            Muted
                          </span>
                        </>
                      )}
                      {/* A space before the count: the line may break there.
                          With no space the count held on to the last word,
                          and a name that fit its line wrapped one word. */}
                      {/* The count stays beside the name at both widths. The
                          narrow row put it after the Same flow chip, away from
                          the name it counts (review 2026-12-06, triage-x8). */}
                      {countChip && <> {countChip}</>}
                    </div>
                    {/* The reason: the first sentence of the headline of the
                        run behind the verdict. The sentence shows whole and
                        wraps. A two-line clip ended it mid-sentence on
                        production. The compact row leaves it out. */}
                    {reasonLine && !compact && (
                      <div
                        data-testid="alert-reason"
                        className={`min-w-0 break-words text-meta leading-[1.45] ${
                          threat ? 'text-text-2' : 'text-faint'
                        }`}
                      >
                        {reasonLine.line}
                      </div>
                    )}
                    {/* A start that failed, until the next attempt (triage-2). */}
                    {startFailed[gk] && (
                      <div
                        role="alert"
                        data-testid={`start-failed-${g.id}`}
                        className="flex min-w-0 items-start gap-1.5 text-meta text-text-2"
                      >
                        {/* A failed write is red (review N7). Amber is for a
                            wait. The icon sits on the first line of the text. */}
                        <AlertTriangle
                          size={12}
                          data-testid="start-failed-icon"
                          className="mt-0.5 flex-none text-danger"
                          aria-hidden
                        />
                        <span className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
                          <span className="min-w-0 break-words">{startFailed[gk].lead}</span>
                          {startFailed[gk].detail && (
                            <span className="min-w-0 break-words text-dim">{startFailed[gk].detail}</span>
                          )}
                          <Button
                            variant="quiet"
                            onClick={(e) => {
                              e.stopPropagation();
                              startFailed[gk].retry();
                            }}
                          >
                            Try again
                          </Button>
                        </span>
                      </div>
                    )}
                    {/* The alerts that the verdict of the pill does not close: a
                        blocklist lists an indicator of the alert itself. */}
                    {g.heldNote && (
                      <div
                        data-testid={`alert-held-${g.id}`}
                        className="flex min-w-0 items-start gap-1.5 text-meta leading-[1.45] text-text-2"
                      >
                        <AlertTriangle size={12} className="mt-0.5 flex-none text-warn" aria-hidden />
                        <span className="min-w-0 break-words">{g.heldNote}</span>
                      </div>
                    )}
                    {/* The event behind the pill is not in the open group. */}
                    {hiddenVerdict && (
                      <div
                        data-testid="alert-hidden-verdict"
                        className="min-w-0 break-words text-meta leading-[1.45] text-dim"
                      >
                        {hiddenVerdict}
                      </div>
                    )}
                    {/* A later investigation that disagrees with the pill. */}
                    {later && (
                      <div
                        data-testid="alert-later"
                        className="min-w-0 break-words text-meta leading-[1.45] text-dim"
                      >
                        {later.text}{' '}
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            openDrawer(later.invId);
                          }}
                          className="font-medium text-accent hover:underline"
                        >
                          Open it
                        </button>
                      </div>
                    )}
                    {/* Who is involved: the flow of the run behind the pill, how many
                        other sources the group holds, and the machine. The row
                        showed none of it until it was expanded (dogfood
                        2026-10-06, W3). A host log has no flow, and says so. */}
                    {hasWho && (
                      <div
                        data-testid="group-who"
                        className={cn(
                          'flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta text-faint',
                          compact && 'flex-nowrap',
                        )}
                      >
                        {/* A flow with no source shows its destination alone.
                            A dash for the source read as debug output (triage-12). */}
                        {/* The compact row prints the addresses alone. The
                            hover keeps the names and the roles. */}
                        {flow.src ? (
                          <FlowBadge src={flow.src} dst={flow.dst ?? undefined} labels={!compact} />
                        ) : flow.dst ? (
                          <span data-testid="flow-dst-only" className="min-w-0 break-all font-mono text-text-2">
                            {flow.dst}
                          </span>
                        ) : null}
                        {(g.srcCount ?? 0) > 1 && (
                          <span
                            className="flex-none"
                            title={`The group holds ${g.srcCount} source addresses. Expand the row to see each event.`}
                          >
                            +{(g.srcCount ?? 1) - 1}
                          </span>
                        )}
                        {/* The sensor, when it is not the destination already
                            named. */}
                        {g.host && !compact && (!flow.src && flow.dst ? flow.dst !== g.host : true) && (
                          <span className="min-w-0 break-all">
                            {flow.src || flow.dst ? (
                              <>
                                · on <span className="font-mono">{g.host}</span>
                              </>
                            ) : (
                              <>
                                on <span className="font-mono">{g.host}</span> · host log
                              </>
                            )}
                          </span>
                        )}
                        {/* The other detections on this flow (R2-I9, R2-D9). */}
                        {g.siblings && (g.siblingCount ?? 0) > 0 && (
                          <SameFlowChip
                            verdict={g.fallback ? null : pill.verdict}
                            siblings={g.siblings}
                            count={g.siblingCount ?? g.siblings.length}
                            partial={!!g.siblingsPartial}
                            onShow={showSibling}
                            onOpen={openDrawer}
                          />
                        )}
                        {folded}
                      </div>
                    )}
                    {/* A row with no flow and no host holds the folded
                        chips on a line of their own. */}
                    {folded && !hasWho && (
                      <div className="mt-1 flex min-w-0 flex-wrap items-center gap-1.5">{folded}</div>
                    )}
                  </div>
                </div>
                {wideTable && <div><SeverityTag sev={g.sev} /></div>}
                {/* flex-wrap (not overflow-hidden): the E2.3 StateChip drops to
                    a second line in this fixed-width cell rather than clipping
                    at the column edge ("OWN…", "IN REV…"). */}
                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                  {!wideTable && (
                    <div data-testid={`alert-sev-${g.id}`} className="w-full">
                      <SeverityTag sev={g.sev} />
                    </div>
                  )}
                  {g.triaging ? (
                    // Clickable so the analyst can open the LIVE investigation
                    // straight from the grid (invId now points at the running run).
                    <button
                      type="button"
                      disabled={!g.invId}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (g.invId) openDrawer(g.invId);
                      }}
                      title={g.invId ? 'Open the in-progress investigation' : undefined}
                      className="inline-flex rounded-chip enabled:hover:opacity-90 disabled:cursor-default"
                    >
                      {/* A job in progress is info, with the dot that pulses.
                          Amber is for a step that waits on the analyst. */}
                      <UiStateChip tone="info" pulse className="whitespace-nowrap">
                        Investigating
                      </UiStateChip>
                    </button>
                  ) : g.fallback ? (
                    // Pipeline fallback (E1.2): the standing verdict came from a
                    // run that FAILED before reaching a verdict (model truncation,
                    // gateway 5xx). Show the distinct pipeline-error chip (not the
                    // amber NMI pill) and open the run so the analyst can re-run it.
                    <button
                      type="button"
                      disabled={!g.invId}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (g.invId) openDrawer(g.invId);
                      }}
                      title="The investigation of the standing verdict failed. Open the investigation and run it again."
                      className="flex min-w-0 items-center rounded-chip text-left enabled:hover:opacity-90 disabled:cursor-default"
                    >
                      <PipelineErrorChip />
                    </button>
                  ) : pill.inherited ? (
                    // Inherited verdict: make the whole thing a link to the source
                    // investigation, so the analyst can see WHERE this verdict came
                    // from and jump to it. With a window verdict from the server,
                    // inherited means that no run of the group is in the window.
                    <button
                      type="button"
                      disabled={!pill.invId}
                      onClick={(e) => {
                        e.stopPropagation();
                        if (pill.invId) openDrawer(pill.invId);
                      }}
                      title={pill.title}
                      // The text stacks under the chip. Beside the chip it
                      // printed over the confidence (ui-core 11).
                      data-testid="inherited-pill"
                      className="group/inh flex min-w-0 max-w-full flex-col items-start gap-0.5 rounded-chip text-left enabled:hover:opacity-90 disabled:cursor-default"
                    >
                      <VerdictPill verdict={pill.verdict} conf={pill.conf} inherited showConf={false} showInherited={false} />
                      <span className="flex min-w-0 max-w-full items-center gap-0.5 flex-wrap text-meta text-faint group-enabled/inh:group-hover/inh:text-accent">
                        <span className="min-w-0 break-words">
                          · inherited
                          {/* The age holds the UTC time in its hover, as
                              every relative age does (review round 3, T4). */}
                          {pill.when && (
                            <>
                              {' '}
                              {pill.at ? (
                                <RelTime testId={`inherited-age-${g.id}`} iso={pill.at} text={pill.when} />
                              ) : (
                                pill.when
                              )}
                            </>
                          )}
                        </span>
                      </span>
                    </button>
                  ) : pill.invId && pill.invId !== g.invId ? (
                    // The window verdict comes from another run than the standing
                    // verdict. The pill opens that run.
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        if (pill.invId) openDrawer(pill.invId);
                      }}
                      title={pill.title}
                      className="flex min-w-0 items-center rounded-chip text-left hover:opacity-90"
                    >
                      <VerdictPill verdict={pill.verdict} conf={pill.conf} inherited={false} showConf={false} showInherited={false} />
                    </button>
                  ) : (
                    <VerdictPill verdict={pill.verdict} conf={pill.conf} inherited={false} showConf={false} showInherited={false} />
                  )}
                  {/* The counts of each verdict among the runs in the window, and
                      the window verdict as a chip when the pill shows something
                      else. The row said "False positive" over a group that held
                      a true positive (dogfood 2026-10-06, S5). */}
                  {/* A narrow row has no Conf column. The confidence sits
                      beside the verdict chip, and wraps under it when the
                      chip is wide (review round 3, T7). */}
                  {!wideTable && !g.triaging && (() => {
                    const conf = rowConf(g);
                    return conf == null ? null : (
                      <span
                        data-testid={`alert-conf-${g.id}`}
                        title="The confidence of the verdict"
                        className="font-mono text-meta tabular-nums text-dim"
                      >
                        {conf.toFixed(2)}
                      </span>
                    );
                  })()}
                  {!g.triaging && <VerdictMix g={g} shown={g.fallback ? null : pill.verdict} onOpen={openDrawer} />}
                  {!g.triaging &&
                    (() => {
                      const hint = analystHint(g, g.fallback ? g.invId ?? null : pill.invId);
                      return hint ? (
                        <button
                          type="button"
                          data-testid={`analyst-verdict-${g.id}`}
                          onClick={(e) => {
                            e.stopPropagation();
                            openDrawer(hint.invId);
                          }}
                          title={hint.title}
                          className="text-meta text-dim hover:text-accent hover:underline"
                        >
                          {hint.text}
                        </button>
                      ) : null;
                    })()}
                  {/* E2.1: a later re-run failed on top of the standing verdict —
                      a secondary red hint; the verdict chip above stays primary.
                      Backend nulls this for triaging + fallback-standing rows. */}
                  {g.lastAttempt && <LastRetryHint attempt={g.lastAttempt} />}
                  {/* E2.3: the human triage state (owned / in review / done). Only
                      shown once a rule has an owner — an unassigned rule renders no
                      chip here (the dashed "+" in the Owner cell is the affordance). */}
                  {g.owner && <StateChip state={g.state} />}
                  {groupAck[gk] && <GroupAckChip mark={{ ...groupAck[gk], wrote: wroteNow(groupAck[gk].wrote, g) }} />}
                </div>
                {wideTable && (
                  <div className="text-right font-mono text-meta text-dim">
                    {(() => {
                      const conf = rowConf(g);
                      return conf != null ? conf.toFixed(2) : '—';
                    })()}
                  </div>
                )}
                {wideTable && !authOff && ownerCell}
                <div className="text-right font-mono text-body font-medium text-text-2">
                  {/* One age form in both lists: ago() of the newest alert, as
                      the Investigations row prints. The label of the server
                      read "93d" beside "3mo ago" there. The hover keeps the
                      UTC time (review 2026-12-06, triage-x11). */}
                  <RelTime testId="alert-last-seen" iso={g.latestTs} text={g.latestTs ? undefined : g.latest || '—'} />
                </div>
                {wideTable && <div className="min-w-0 pl-3">{tagsCell}</div>}
                {/* flex-wrap keeps the action pills INSIDE this cell: when an
                    owned row shows all three (Review/Done/Open report) the
                    overflow wraps to a second line below, never left into the
                    "Last seen" column; each button is nowrap so its own label
                    can't break mid-word. */}
                <div
                  data-tour={rowIdx === 0 ? 'alerts-row-actions' : undefined}
                  data-testid="alert-actions-cell"
                  className={
                    compact
                      ? 'flex flex-row flex-wrap items-center justify-end gap-x-2 gap-y-1'
                      : 'flex flex-col items-end gap-1'
                  }
                >
                  {/* The main control of the row comes first, at the same x on
                      every row: Open investigation, or Investigate. The other
                      controls sit under it, quiet (triage-12). */}
                  {g.invId || g.triaging ? (
                    // An investigation exists, or one is in flight. One control
                    // opens it in the drawer, named "Open investigation":
                    // "report" named an investigation (usability study
                    // 2026-11-22, B22). It opens no new page, so it has no
                    // external-link icon (triage-6).
                    // Quiet: the verdict chip is the strongest mark of a row.
                    // A bordered button on each of 45 rows ran down the
                    // right edge (review round 3, T8).
                    <Button
                      variant="quiet"
                      onClick={(e) => {
                        e.stopPropagation();
                        openDrawer(reportRunId(g) ?? g.id);
                      }}
                      title="Open the investigation of this alert group in a drawer."
                    >
                      Open investigation
                      <ChevronRight size={12} aria-hidden />
                    </Button>
                  ) : (
                    // No report yet: investigate the group's representative event.
                    <Button
                      variant="secondary"
                      onClick={(e) => {
                        e.stopPropagation();
                        huntGroup(g);
                      }}
                      loading={!!huntGroupPending[gk]}
                      title="Investigate the most-representative event in this group"
                      aria-label="Investigate"
                      icon={<Sparkles size={12} />}
                    >
                      Investigate
                    </Button>
                  )}
                  {/* E2.1: the last re-run failed. An explicit Retry
                      re-investigates the group's representative event (the
                      existing hunt path), so the analyst can act without
                      opening the stale report first. Only when there IS a
                      failed retry and no live run in flight. */}
                  {g.lastAttempt && !g.triaging && (
                    <Button
                      variant="quiet"
                      onClick={(e) => {
                        e.stopPropagation();
                        huntGroup(g);
                      }}
                      loading={!!huntGroupPending[gk]}
                      aria-label="Retry investigation"
                      title="The newest investigation failed. Investigate the representative event again."
                      icon={<Zap size={11} />}
                    >
                      Retry
                    </Button>
                  )}
                  {/* E2.3 triage-state actions: only on an OWNED row. "Review"
                      moves owned → in_review; "Done" marks it done (from owned or
                      in_review); the owner avatar in the Owner cell releases it.
                      Hidden entirely on an unassigned row (assign first). */}
                  {g.owner && g.state !== 'done' && (
                    <div className="flex items-center gap-1">
                      {g.state !== 'in_review' && (
                        <Button
                          variant="quiet"
                          onClick={(e) => {
                            e.stopPropagation();
                            setTriage(g, 'in_review');
                          }}
                          aria-label="Mark in review"
                          title="Mark this detection as in review"
                        >
                          Review
                        </Button>
                      )}
                      <Button
                        variant="quiet"
                        onClick={(e) => {
                          e.stopPropagation();
                          setTriage(g, 'done');
                        }}
                        aria-label="Mark done"
                        title="Mark this detection's triage as done"
                      >
                        Done
                      </Button>
                    </div>
                  )}
                  {/* With authentication off the owner cell does not show,
                      and it held the only release. A group that an earlier
                      assign owns keeps a way back here (review 2026-12-06,
                      parity-r2). */}
                  {authOff && g.owner && (
                    <Button
                      variant="quiet"
                      onClick={(e) => {
                        e.stopPropagation();
                        release(g);
                      }}
                      loading={!!ownerPending[gk]}
                      aria-label={`Release ${g.name}`}
                      title={`Assigned to ${g.owner}. Select to release it.`}
                    >
                      Release
                    </Button>
                  )}
                  {/* Wave 2 Task 7: Detection tuning now lives in the Operate
                      hub, but noise NOMINATIONS still start here. Quiet, so it
                      does not compete with the row's triage actions, and on
                      its own line under them on every row (triage-12). RU2: the
                      link opens the decision page of the rule, which holds the
                      decision and the mute. */}
                  {/* The compact row moves the link to its expanded row, so
                      the row keeps one line. */}
                  {!compact && (
                    <NavArrow
                      to={tuneRule(g.name, g.kind).href}
                      tone="quiet"
                      onClick={(e) => e.stopPropagation()}
                      title={pill.verdict === 'true_positive' ? RULE_LINK_TP_TITLE : tuneRule(g.name, g.kind).title}
                    >
                      {ruleLinkLabel(pill.verdict)}
                    </NavArrow>
                  )}
                </div>
              </div>

              {/* expanded events (lazy-loaded on first open) */}
              {isExp && (
                <div className="animate-fadeUp-slow border-b border-border-faint bg-bg pb-1.5 pt-1">
                  {/* The whole reason, when the row states its first
                      sentence alone or the compact row leaves it out. */}
                  {reason && reasonLine && (reasonLine.rest || compact) && (
                    <p
                      data-testid="alert-reason-full"
                      className="max-w-[80ch] break-words py-1.5 pl-12 pr-3.5 text-meta leading-[1.5] text-text-2"
                    >
                      {reason}
                    </p>
                  )}
                  {/* The sensor and the rule link of a compact row. */}
                  {compact && (
                    <div data-testid="alert-compact-more" className="flex flex-wrap items-center gap-x-3 py-1 pl-12 pr-3.5 text-meta text-faint">
                      {g.host && (
                        <span>
                          on <span className="font-mono">{g.host}</span>
                        </span>
                      )}
                      <NavArrow
                        to={tuneRule(g.name, g.kind).href}
                        tone="quiet"
                        onClick={(e) => e.stopPropagation()}
                        title={pill.verdict === 'true_positive' ? RULE_LINK_TP_TITLE : tuneRule(g.name, g.kind).title}
                      >
                        {ruleLinkLabel(pill.verdict)}
                      </NavArrow>
                    </div>
                  )}
                  {eventsLoading[gk] && (
                    <div className="py-2.5 pl-12 text-meta text-faint"><LoadingInline size={11}>Loading events</LoadingInline></div>
                  )}
                  {!eventsLoading[gk] && eventsError[gk] && (
                    <div
                      role="alert"
                      className="flex items-center gap-2.5 py-2.5 pl-12 pr-3.5 text-meta text-text-2"
                    >
                      <AlertTriangle size={12} className="flex-none text-dim" aria-hidden />
                      <span className="min-w-0 break-words">Could not load the events for this group. {eventsError[gk]}</span>
                      <Button onClick={() => fetchFirstPage(g)}>Retry</Button>
                    </div>
                  )}
                  {!eventsLoading[gk] && !eventsError[gk] && (groupEvents[gk]?.length ?? 0) === 0 && (
                    <div className="py-2.5 pl-12 text-meta text-faint">No events in window.</div>
                  )}
                  {/* The heads of the event columns, once above the events
                      (triage-19). Each event row showed a time, a dash and a
                      verdict with no word of what each column holds. */}
                  {(groupEvents[gk]?.length ?? 0) > 0 && (
                    <div
                      data-testid="event-head"
                      aria-hidden
                      // The caps label of a column head, as the head row
                      // above (review 2026-12-06, triage-x15).
                      className="label-caps grid items-center gap-2.5 pb-1 pl-9 pr-3.5 pt-1"
                      style={{ gridTemplateColumns: EVENT_GRID }}
                    >
                      <span />
                      <span>Time, UTC</span>
                      <span>Severity</span>
                      <span>Flow</span>
                      <span>Host</span>
                      <span>Verdict</span>
                      <span />
                    </div>
                  )}
                  {bucketEvents(groupEvents[gk] ?? []).map((b, bi) => {
                    const bk = `${gk}:${bi}`;
                    // Runs under the threshold — and buckets an analyst has
                    // explicitly unfolded — render as plain per-event rows,
                    // byte-identical to the pre-bucketing behavior.
                    if (b.events.length < MIN_BUCKET || openBuckets[bk]) {
                      return b.events.map((ev, i) => (
                        <EventRow
                          key={ev.id ?? `${bk}-${i}`}
                          ev={ev}
                          g={g}
                          selEvents={selEvents}
                          setSelEvents={setSelEvents}
                          navigate={navigate}
                          openDrawer={openDrawer}
                          huntEvent={huntEvent}
                          // The ack of this tab, else the flag that Security
                          // Onion stored on the alert. The row counted "4
                          // acknowledged" while each event offered an open
                          // Acknowledge (review 2026-12-06, triage-w11).
                          ackState={ev.id ? eventAck[ev.id] ?? (ev.acknowledged ? 'done' : undefined) : undefined}
                          onAck={(e) => {
                            if (e.id) void ackSomeEvents([e.id]);
                          }}
                        />
                      ));
                    }
                    const ids = b.events.map((e) => e.id).filter(Boolean) as string[];
                    const allSel = ids.length > 0 && ids.every((id) => selEvents[id]);
                    return (
                      <div
                        key={bk}
                        data-testid="event-bucket-row"
                        className="grid items-center gap-2.5 py-2 pl-[36px] pr-3.5 text-meta hover:bg-surface-2"
                        style={{ gridTemplateColumns: EVENT_GRID }}
                      >
                        {/* selects every event this bucket covers */}
                        <div onClick={(e) => e.stopPropagation()}>
                          <Checkbox
                            checked={allSel}
                            onChange={(checked) => setSelEvents((prev) => {
                              const next = { ...prev };
                              for (const id of ids) next[id] = checked;
                              return next;
                            })}
                            onClick={(e) => e.stopPropagation()}
                            aria-label={`Select ${b.events.length} identical events`}
                          />
                        </div>
                        {/* span of the collapsed run: both ends dated, one zone.
                            A clock time alone hid a run that crossed midnight
                            (R2-D17). */}
                        <div className="flex min-w-0 flex-col leading-tight">
                          <UtcTime testId="event-time" className="break-words font-mono text-text-2" iso={b.first} to={b.last} />
                          {b.head.ago && <RelTime className="text-micro text-faint" iso={b.last} text={`newest ${b.head.ago} ago`} />}
                        </div>
                        {/* severity */}
                        <div><SeverityTag sev={(b.head.sev ?? 'unknown') as Severity} /></div>
                        {/* src → dst:port, plus the collapsed count */}
                        <div className="flex min-w-0 items-center gap-1.5 flex-wrap">
                          <FlowBadge src={b.head.src} dst={b.head.dst} port={b.head.port} className="text-meta" />
                          <span className="flex-shrink-0 font-mono text-faint" title={`This row holds ${b.events.length} identical events.`}>
                            ×{b.events.length}
                          </span>
                        </div>
                        {/* host the detection fired on */}
                        <div className="flex min-w-0 flex-col leading-tight">
                          <span className="break-words font-mono text-dim">{b.head.host}</span>
                        </div>
                        {/* verdict provenance, shared by every event in the run */}
                        <div className="flex min-w-0 items-center">
                          <ProvenanceBadge ev={b.head} onOpen={openDrawer} />
                        </div>
                        {/* unfold into individual rows */}
                        <div className="flex justify-end">
                          <Button
                            variant="quiet"
                            onClick={(e) => {
                              e.stopPropagation();
                              setOpenBuckets((s) => ({ ...s, [bk]: true }));
                            }}
                          >
                            Show each ({b.events.length})
                          </Button>
                        </div>
                        {b.head.holdNote && <EventHold note={b.head.holdNote} />}
                      </div>
                    );
                  })}
                  {!eventsLoading[gk] && eventsMore[gk] && (
                    <div className="py-1.5 pl-[36px] pr-3.5">
                      <Button
                        variant="quiet"
                        onClick={(e) => {
                          e.stopPropagation();
                          loadMoreEvents(g);
                        }}
                        disabled={eventsLoadingMore[gk]}
                        icon={eventsLoadingMore[gk] ? <Spinner size={11} /> : <ChevronRight size={12} className="rotate-90" />}
                      >
                        {eventsLoadingMore[gk] ? 'Loading' : 'Load more'}
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* The count is in the line under the title and on the All view. A
          third count here repeated it (review 2026-12-06, triage-w7). */}
      {visible.length > 0 && (
        <div data-testid="alerts-footer" className="mt-2.5 text-meta text-faint">
          {ALERTS_FOOTER}
        </div>
      )}

      {/* keyboard cheatsheet (E2.5) — `?` opens; Esc / backdrop closes */}
      {keyHelpOpen && <KeyHelpOverlay onClose={() => setKeyHelpOpen(false)} rowKeys />}

      {/* investigation drawer */}
      <AlertDrawer
        drawerId={drawerId}
        loadingRow={walkIndex >= 0 ? visible[walkIndex] ?? null : null}
        starting={starting}
        onClose={closeDrawer}
        returnFocusRef={drawerReturnRef}
        navigateToPermalink={(id) => navigate(`/investigation/${id}`, { state: { from: '/alerts' } })}
        onReHunt={openDrawer}
        onComplete={onDrawerComplete}
        onAcked={onDrawerAcked}
        onEscalate={(inv) => {
          // The drawer's investigation may sit outside the screen's filter, so
          // its escalate takes the server's default window, as the settled bar
          // in the report does. When the page shows that window with no
          // filter, its query names the same write, and the confirm then
          // states the count of the rows (RU3d). The confirm always names the
          // window of the write, and says when the page shows another one
          // (walk 2026-11-23, Q4).
          const counts = pageCountsDrawerEscalate(alertQuery);
          askEscalate([drawerGroup(inv)], counts ? alertQuery : {}, undefined, {
            words: DRAWER_WRITE_WINDOW,
            pageNote: counts ? null : drawerPageNote(alertQuery),
          });
        }}
        escalatePlan={(inv) => {
          // The row of the drawer fired last before the window of the write,
          // so the press opens no case. The drawer offered "Open cases · last
          // 24 hours" on a lead whose detection last fired 95 days ago
          // (review 2026-12-06, R3-T11). The time is on the row: no read.
          const row = walkIndex >= 0 ? visible[walkIndex] : null;
          if (outsideWriteWindow(row)) return NO_CASE_PLAN;
          return pageCountsDrawerEscalate(alertQuery) ? pressPlan([drawerGroup(inv)], groups ?? [], ESCALATE_CAP) : null;
        }}
        escalatingNames={escalatingNames}
        nextName={walk.next?.name ?? null}
        onNext={() => openRow(walk.next)}
        prevName={walk.prev?.name ?? null}
        onPrev={() => openRow(walk.prev)}
        place={walk.place}
        peek={peekGroup}
        peekPending={peekGroup ? !!huntGroupPending[groupKey(peekGroup)] : false}
        onInvestigatePeek={(g) => {
          setPeekKey(null);
          huntGroup(g);
        }}
        onOpenPeek={(g) => openRow(g)}
        tuneHref={(g) => tuneRule(g.name, g.kind).href}
        onShowSibling={(s) => {
          // The drawer closes and hands the focus to the row of the sibling.
          drawerRowKeyRef.current = groupKey({ kind: s.kind, name: s.name });
          closeDrawer();
          showSibling(s);
        }}
      />

      {escalateAsk && (
        <EscalateConfirm
          targets={escalateAsk.targets}
          plan={escalateAskPlan}
          writeWindow={escalateAsk.writeWindow}
          onCancel={() => setEscalateAsk(null)}
          onConfirm={() => {
            const ask = escalateAsk;
            setEscalateAsk(null);
            escalateGroups(ask.targets, ask.query);
            ask.onConfirm?.();
          }}
        />
      )}
    </div>
  );
}

/** The index of the drawer's row in the list, or -1. */
function drawerRowIndex(list: AlertGroup[], drawerId: string, rowKey: string | null): number {
  let i = list.findIndex((g) => g.invId === drawerId);
  if (i < 0 && rowKey) i = list.findIndex((g) => groupKey(g) === rowKey);
  return i;
}

/** The row before the drawer's row that has a report to open. */
export function previousReportBefore(
  list: AlertGroup[],
  drawerId: string,
  rowKey: string | null,
): AlertGroup | null {
  const i = drawerRowIndex(list, drawerId, rowKey);
  if (i < 0) return null;
  for (let j = i - 1; j >= 0; j -= 1) if (list[j].invId) return list[j];
  return null;
}

/** The place of the drawer's report among the rows that have a report:
 *  "3 of 14". Null when the drawer's row is not in the list. */
export function reportPosition(
  list: AlertGroup[],
  drawerId: string,
  rowKey: string | null,
): { at: number; of: number } | null {
  const i = drawerRowIndex(list, drawerId, rowKey);
  if (i < 0) return null;
  const withReport = list.filter((g) => !!g.invId);
  const at = withReport.indexOf(list[i]);
  return at < 0 ? null : { at: at + 1, of: withReport.length };
}

/** The next row after the drawer's row that has a report to open. */
export function nextReportAfter(
  list: AlertGroup[],
  drawerId: string,
  rowKey: string | null,
): AlertGroup | null {
  let i = list.findIndex((g) => g.invId === drawerId);
  if (i < 0 && rowKey) i = list.findIndex((g) => groupKey(g) === rowKey);
  if (i < 0) return null;
  return list.slice(i + 1).find((g) => !!g.invId) ?? null;
}

/** The place of the drawer in the walk over every row of the list, with
 *  the rows before and after it (triage-5). The walk went over the rows
 *  with an investigation only, and stopped where 33 untriaged groups
 *  waited. A row with no investigation opens as a group in the drawer. */
export function rowWalk(
  list: AlertGroup[],
  index: number,
): { prev: AlertGroup | null; next: AlertGroup | null; place: { at: number; of: number } | null } {
  if (index < 0 || index >= list.length) return { prev: null, next: null, place: null };
  return {
    prev: index > 0 ? list[index - 1] : null,
    next: index + 1 < list.length ? list[index + 1] : null,
    place: { at: index + 1, of: list.length },
  };
}

/** The per-press caps of the group writes, as the server enforces them
 *  (routes_alert_actions.py: _ACK_CAP, _ESCALATE_CAP). ack-events takes at
 *  most ACK_CAP ids too. */
export const ACK_CAP = 199;
export const ESCALATE_CAP = 25;

/** What one press of a group write does, from the rows on screen. */
export interface PressPlan {
  /** The alerts of the targets in the window. */
  total: number;
  /** The alerts this press writes: the open alerts, at most the cap for each
   *  group. */
  press: number;
  /** The open alerts past the cap. A further press writes them. */
  rest: number;
  /** True when the grid cannot count the handled alerts of a target. The
   *  press then writes at most `press` alerts. */
  upTo: boolean;
  /** The alerts already on a case, and the alerts only acknowledged. */
  escalated: number;
  acked: number;
  /** The cases the targets are on, one entry per case, from the rows
   *  (R2-I2). Empty when the rows name no case. */
  cases: CaseLink[];
  /** True when `cases` covers every alert already on a case. */
  casesComplete: boolean;
}

/** The plan of one press over the targets, each capped at `cap`, or null when
 *  a target is not on the page and its count is unknown.
 *
 *  The confirm said "Open 1 Security Onion case" for a group already on a
 *  case, "Open 51 cases" where one press opens 25, and "1,531 alerts" on an
 *  ack that writes 199 (dogfood 2026-10-19, R2-D8). Both writes skip an alert
 *  Security Onion already acknowledged or escalated, and an escalate also
 *  acknowledges, so the handled alerts are the larger of the two counts. A
 *  null count is a grid that cannot answer: the press writes at most the
 *  count, and the plan says "at most". */
export function pressPlan(targets: GroupRef[], groups: AlertGroup[], cap: number): PressPlan | null {
  const plan: PressPlan = {
    total: 0,
    press: 0,
    rest: 0,
    upTo: false,
    escalated: 0,
    acked: 0,
    cases: [],
    casesComplete: true,
  };
  for (const t of targets) {
    const g = groups.find((x) => groupKey(x) === groupKey(t));
    if (!g || g.count == null) return null;
    const known = g.ackedCount !== null && g.escalatedCount !== null;
    const onCase = known ? Math.min(g.count, g.escalatedCount ?? 0) : 0;
    const handled = known ? Math.min(g.count, Math.max(onCase, g.ackedCount ?? 0)) : 0;
    const open = g.count - handled;
    plan.total += g.count;
    plan.press += Math.min(open, cap);
    plan.rest += Math.max(0, open - cap);
    plan.upTo = plan.upTo || !known;
    plan.escalated += onCase;
    plan.acked += handled - onCase;
    for (const c of g.cases ?? []) {
      if (!plan.cases.some((x) => x.id === c.id)) plan.cases.push(c);
    }
    if (onCase > 0 && !g.casesComplete) plan.casesComplete = false;
  }
  return plan;
}

/** "on a case", "on case X", "on cases X, Y": where the handled alerts are.
 *  A case list that does not cover every alert names no case here. */
function onCaseWords(plan: PressPlan): string {
  const ids = plan.cases.map((c) => c.id);
  if (!ids.length || !plan.casesComplete) return 'on a case';
  return `on ${ids.length === 1 ? 'case' : 'cases'} ${ids.join(', ')}`;
}

/** The cases a partial list names, as a finding: "soc-ai found case X." */
function foundCases(plan: PressPlan): string | null {
  const ids = plan.cases.map((c) => c.id);
  if (!ids.length || plan.casesComplete) return null;
  return `soc-ai found ${ids.length === 1 ? 'case' : 'cases'} ${ids.join(', ')}.`;
}

/** "1 alert is", "3 alerts are". */
function alertsAre(n: number): string {
  return `${plural(n, 'alert')} ${n === 1 ? 'is' : 'are'}`;
}

/** The label of the bulk Acknowledge button: what one press writes. */
export function ackButtonLabel(groupCount: number, plan: PressPlan | null): string {
  const head = `Acknowledge ${plural(groupCount, 'group')}`;
  if (!plan) return head;
  const upTo = plan.upTo ? 'up to ' : '';
  if (plan.rest > 0) {
    return `${head} · ${upTo}${plan.press.toLocaleString()} of ${plural(plan.press + plan.rest, 'alert')}`;
  }
  return `${head} · ${upTo}${plural(plan.press, 'alert')}`;
}

/** Why the bulk Acknowledge button is off: Security Onion already handled
 *  every alert of the selection, so a press writes nothing (V1-A6). Null
 *  when a press writes, and when the grid cannot count the handled alerts. */
export function ackButtonOffReason(plan: PressPlan | null): string | null {
  if (!plan || plan.upTo || plan.press > 0) return null;
  return 'Every alert of the selected groups is already acknowledged or on a case. A press writes nothing.';
}

/** The title of the bulk Acknowledge button, when one press is not enough. */
export function ackButtonTitle(plan: PressPlan | null): string | undefined {
  if (!plan || plan.rest === 0) return undefined;
  const others = plan.upTo ? 'the other alerts' : `the other ${plural(plan.rest, 'alert')}`;
  return `One press acknowledges at most ${ACK_CAP} alerts of each group. Press Acknowledge again for ${others}.`;
}

/** The sentences an escalate confirm shows: what one press opens.
 *  `writeWindow` names the window of a write that is not the window of the
 *  page, as "the last 24 hours" (walk 2026-11-23, Q4). */
export function escalateConfirmText(targets: GroupRef[], plan: PressPlan | null, writeWindow?: string): string {
  const many = targets.length > 1;
  const name = many ? `${targets.length} detections` : targets[0].name;
  const what = writeWindow ? `${name} in ${writeWindow}` : name;
  const capSentence = `One press opens at most ${ESCALATE_CAP} cases${many ? ' for each detection' : ''}.`;
  if (plan == null) {
    return `Open one Security Onion case for each alert of ${what}. ${capSentence}`;
  }
  const s: string[] = [];
  const handled = plan.escalated + plan.acked;
  if (plan.total === 0) {
    // A read of the window of the write found no alert of the rule.
    return `No alert of ${name} fired in ${writeWindow ?? 'this window'}. soc-ai opens no case.`;
  }
  if (plan.press === 0) {
    // Every alert is already handled (R2-I2). The press opens nothing, and
    // the confirm must not promise a case.
    if (plan.escalated === plan.total) {
      s.push(
        plan.total === 1
          ? `The alert of ${what} is already ${onCaseWords(plan)}.`
          : `The ${plan.total.toLocaleString()} alerts of ${what} are already ${onCaseWords(plan)}.`,
      );
      const found = foundCases(plan);
      if (found) s.push(found);
    } else if (plan.acked === plan.total) {
      s.push(
        plan.total === 1
          ? `The alert of ${what} is already acknowledged.`
          : `The ${plan.total.toLocaleString()} alerts of ${what} are already acknowledged.`,
      );
    } else {
      if (plan.escalated > 0) s.push(`${alertsAre(plan.escalated)} already ${onCaseWords(plan)}.`);
      const found = foundCases(plan);
      if (found) s.push(found);
      if (plan.acked > 0) s.push(`${alertsAre(plan.acked)} already acknowledged.`);
    }
    s.push('soc-ai opens no case.');
    return s.join(' ');
  }
  const cases = plan.press === 1 ? 'case' : 'cases';
  if (plan.upTo) {
    s.push(
      `Open at most ${plan.press.toLocaleString()} Security Onion ${cases} for the ${plural(plan.total, 'alert')} of ${what}.`,
      'soc-ai skips an alert that is already acknowledged or on a case.',
    );
  } else if (handled === 0 && plan.rest === 0) {
    s.push(
      plan.press === 1
        ? `Open 1 Security Onion case for the alert of ${what}.`
        : `Open ${plan.press.toLocaleString()} Security Onion cases, one for each alert of ${what}.`,
    );
  } else {
    s.push(
      `Open ${plan.press.toLocaleString()} Security Onion ${cases} for ${plan.press.toLocaleString()} of the ${plural(plan.total, 'alert')} of ${what}.`,
    );
    if (plan.escalated > 0) s.push(`${alertsAre(plan.escalated)} already ${onCaseWords(plan)}.`);
    const found = foundCases(plan);
    if (found) s.push(found);
    if (plan.acked > 0) s.push(`${alertsAre(plan.acked)} already acknowledged.`);
  }
  if (plan.rest > 0) {
    const others = plan.upTo ? 'the other alerts' : `the other ${plural(plan.rest, 'alert')}`;
    s.push(capSentence, `Press Escalate again for ${others}.`);
  }
  return s.join(' ');
}

function EscalateConfirm({
  targets,
  plan,
  writeWindow,
  onCancel,
  onConfirm,
}: {
  targets: GroupRef[];
  plan: PressPlan | null;
  /** The window of a drawer escalate, and the sentence that says the page
   *  shows another window. */
  writeWindow?: WriteWindow;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  // Esc cancels. Capture phase, so the drawer behind does not also close.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return;
      e.stopPropagation();
      onCancel();
    };
    window.addEventListener('keydown', onKey, true);
    return () => window.removeEventListener('keydown', onKey, true);
  }, [onCancel]);
  // A plan that opens no case offers no write. Its one button closes.
  const writes = plan == null || plan.press > 0;
  const cases = plan?.press === 1 ? 'case' : 'cases';
  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center"
      style={{ background: 'rgba(0,0,0,.65)' }}
      onClick={(e) => {
        if (e.target === e.currentTarget) onCancel();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Confirm escalate"
        data-testid="escalate-confirm"
        className="relative w-[460px] max-w-[calc(100vw-32px)] rounded-panel border p-6"
        style={{ background: 'rgb(var(--surface-card))', borderColor: 'rgb(var(--border-2))' }}
      >
        <div className="mb-4 text-body font-semibold">Escalate to Security Onion</div>
        <div
          className="mb-5 flex items-start gap-2 rounded-control border px-3 py-2.5 text-body leading-[1.5]"
          style={
            writes
              ? { borderColor: 'rgba(240,68,56,.35)', background: 'rgba(240,68,56,.07)', color: '#fca5a5' }
              : { borderColor: 'rgba(148,163,184,.32)', background: 'rgba(148,163,184,.08)', color: '#cbd5e1' }
          }
        >
          <AlertTriangle size={13} className="mt-px flex-none" />
          <span>
            {writes ? 'This writes to Security Onion. ' : ''}
            {escalateConfirmText(targets, plan, writeWindow?.words)}
            {writeWindow?.pageNote ? ` ${writeWindow.pageNote}` : ''}
            {writes ? ` ${NO_UNDO}` : ''}
          </span>
        </div>
        {/* The cases the alerts are already on, each a link to its page in
            the Security Onion console (R2-I2). */}
        {(plan?.cases ?? []).some((c) => !!c.url) && (
          <div data-testid="escalate-confirm-cases" className="-mt-2 mb-5 flex flex-wrap gap-x-3 gap-y-1 text-body">
            {(plan?.cases ?? [])
              .filter((c): c is { id: string; url: string } => !!c.url)
              .map((c) => (
                <a
                  key={c.id}
                  href={c.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  aria-label={`Open case ${c.id} in Security Onion`}
                  className="inline-flex items-center gap-1 font-semibold text-accent hover:underline"
                >
                  Open case {c.id}
                  <ArrowUpRight size={12} />
                </a>
              ))}
          </div>
        )}
        <div className="flex justify-end gap-2.5">
          <button
            onClick={onCancel}
            className="rounded-control border border-border-strong bg-surface-3 px-4 py-2 text-body font-semibold text-text-2 hover:text-text"
          >
            {writes ? 'Cancel' : 'Close'}
          </button>
          {writes && (
            <button
              onClick={onConfirm}
              className="rounded-control border border-danger bg-[rgba(240,68,56,.1)] px-4 py-2 text-body font-semibold text-[#fca5a5] hover:bg-[rgba(240,68,56,.18)]"
            >
              {plan == null
                ? 'Open the cases'
                : `Open ${plan.upTo ? 'at most ' : ''}${plan.press.toLocaleString()} ${cases}`}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

/** The group the drawer's investigation belongs to, shaped for the group write. */
function drawerGroup(inv: Inv): GroupRef {
  return { name: inv.name, kind: inv.kind };
}

/** The window of a group write that names no range: the default of the server
 *  (alerts_query.DEFAULT_RANGE). */
const DEFAULT_WRITE_RANGE = '24h';

/** True when the rows on screen count the escalate of the drawer (RU3d). That
 *  escalate sends no range and no filter, so the server takes its default
 *  window. The rows count the same alerts only when the page shows that
 *  window with no filter. */
export function pageCountsDrawerEscalate(query: AlertQuery): boolean {
  return query.range === DEFAULT_WRITE_RANGE && !query.q && !query.hideAcked;
}

/** The label of the drawer button that opens one case for each alert of the
 *  detection (RU3d): "Open N cases" with the count of one press, at most
 *  ESCALATE_CAP. The label read "Escalate", which names one case on the
 *  investigation page. Null when the press opens no case. With no plan the
 *  count is unknown, and the label states no number. */
export function drawerEscalateLabel(plan: PressPlan | null): string | null {
  // The label names the window of the write. It showed only in the tooltip,
  // over a page of 95 days (walk 2026-11-23, Q4).
  const when = ' · last 24 hours';
  if (!plan) return `Open cases${when}`;
  if (plan.press === 0) return null;
  const n = `${plan.press.toLocaleString()} ${plan.press === 1 ? 'case' : 'cases'}`;
  return plan.upTo ? `Open at most ${n}${when}` : `Open ${n}${when}`;
}

/** The window of a drawer escalate in words: the default of the server. */
export const DRAWER_WRITE_WINDOW = 'the last 24 hours';

/** The window of a group write that is not the window of the page. */
interface WriteWindow {
  words: string;
  /** The sentence that says the page shows another window, or null. */
  pageNote: string | null;
}

/** The sentence of the confirm when the page shows other alerts than the
 *  drawer escalate writes, or null when it shows the same window. */
export function drawerPageNote(query: AlertQuery): string | null {
  if (query.range !== DEFAULT_WRITE_RANGE) return 'The page shows another window.';
  if (query.q) return 'The page shows a filter that this write does not use.';
  return null;
}

/** The plan of a press that opens no case. */
const NO_CASE_PLAN: PressPlan = { total: 0, press: 0, rest: 0, upTo: false, escalated: 0, acked: 0, cases: [], casesComplete: true };

/** True when the newest alert of the row is older than the window of the
 *  drawer escalate, so the press opens no case. A row with no time gives no
 *  answer, and the drawer keeps its button. */
export function outsideWriteWindow(row: Pick<AlertGroup, 'latestTs'> | null, now = Date.now()): boolean {
  const at = row?.latestTs ? Date.parse(row.latestTs) : Number.NaN;
  return Number.isFinite(at) && now - at > 24 * 3600_000;
}

/** The plan of a drawer escalate from a read of the window of the write. A
 *  rule the read does not list has no alert in the window, unless the grid
 *  cut the list. A cut list gives no count. */
export function writeWindowPlan(target: GroupRef, queue: AlertQueue): PressPlan | null {
  const rows = [...queue.groups, ...(queue.mutedGroups ?? [])];
  if (rows.some((g) => groupKey(g) === groupKey(target))) return pressPlan([target], rows, ESCALATE_CAP);
  if (queue.truncated) return null;
  return NO_CASE_PLAN;
}

/** What the drawer button does, with the window of the write and the cap. */
export const DRAWER_ESCALATE_TITLE =
  `Open one Security Onion case for each alert of this detection from the last 24 hours. ` +
  `One press opens at most ${ESCALATE_CAP} cases.`;

/** Whether the drawer header offers Escalate. A hunt has no alert in Security
 *  Onion. A settled run with no actions shows its own Escalate in the report,
 *  and a second button for the same write would only confuse. A false
 *  positive verdict gets no case for each alert of its rule (RU3d). */
export function drawerCanEscalate(inv: Pick<Inv, 'kind' | 'verdict' | 'status' | 'actions' | 'fallback'>): boolean {
  if (inv.kind === 'hunt') return false;
  if (inv.verdict === 'false_positive') return false;
  const settledBar = inv.status === 'complete' && inv.actions.length === 0 && !inv.fallback;
  return !settledBar;
}

/**
 * An alert group with no investigation, in the drawer (triage-5). The walk
 * of Next and Previous goes over every row of the list, so the drawer shows
 * a group that soc-ai has not investigated. Nothing starts until the analyst
 * presses Investigate, the one primary.
 */
export function GroupPeek({
  g,
  pending,
  onInvestigate,
  onOpen,
  tuneHref,
}: {
  g: AlertGroup;
  pending: boolean;
  onInvestigate: () => void;
  /** Open the investigation of the group in the drawer. */
  onOpen?: () => void;
  tuneHref?: string;
}) {
  const flow = rowFlow(g);
  // A poll can give the group an investigation while the peek is open: a
  // sweep or another analyst started one. The peek then said "soc-ai has not
  // investigated this alert group" beside Investigate, whose press started a
  // duplicate investigation (review 2026-12-06, triage-r4).
  const investigated = !!(g.invId || g.triaging);
  return (
    <div className="p-4" data-testid="group-peek">
      <Brief
        tone="neutral"
        stack
        title={g.name}
        titleTestId="group-peek-title"
        meta={
          <span>
            Alert group · <span className="font-mono">{g.count.toLocaleString()}</span>{' '}
            {g.count === 1 ? 'event' : 'events'} in the window
            {g.latest ? (
              <>
                {' '}
                {/* The UTC time is in the hover, as on the row (triage-r7). */}
                · newest <RelTime testId="group-peek-newest" className="font-mono" iso={g.latestTs} text={g.latest} />
              </>
            ) : null}
          </span>
        }
        below={
          <div className="flex flex-col gap-2">
            <div className="label-caps">What waits on you</div>
            {g.invId && onOpen ? (
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <Button variant="primary" size="md" data-testid="group-peek-open" onClick={onOpen}>
                  Open investigation
                </Button>
              </div>
            ) : (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
              <Button
                variant="primary"
                size="md"
                data-testid="group-peek-investigate"
                onClick={onInvestigate}
                loading={pending}
                disabled={investigated}
                icon={<Sparkles size={13} />}
              >
                Investigate
              </Button>
              <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] text-meta text-dim">
                {investigated
                  ? 'An investigation of this alert group is in progress.'
                  : 'soc-ai investigates the most representative event of the group.'}
              </span>
            </div>
            )}
            {tuneHref && (
              <NavArrow to={tuneHref} tone="quiet" className="self-start">
                {ruleLinkLabel(rowPill(g).verdict)}
              </NavArrow>
            )}
          </div>
        }
      >
        <BriefSection label="The alert group">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-meta text-dim">
            <SeverityTag sev={g.sev} />
            {flow.src || flow.dst ? <FlowBadge src={flow.src ?? undefined} dst={flow.dst ?? undefined} /> : null}
            {g.host && (
              <span>
                on <span className="font-mono">{g.host}</span>
              </span>
            )}
          </div>
        </BriefSection>
        <BriefSection label="The answer">
          <p data-testid="group-peek-answer" className="text-body text-text-2">
            {g.invId
              ? 'soc-ai has an investigation of this alert group.'
              : g.triaging
                ? 'soc-ai investigates this alert group now.'
                : 'soc-ai has not investigated this alert group.'}
          </p>
        </BriefSection>
      </Brief>
    </div>
  );
}

/** The head of the drawer while its read runs, from the row of the walk:
 *  the name, the verdict and the reason, then dim bars for the remainder.
 *  The drawer was an empty panel with a spinner while the row behind it
 *  held these facts (review 2026-12-06, triage-x12). The read replaces it. */
export function DrawerLoadingHead({ g }: { g: AlertGroup }) {
  const pill = rowPill(g);
  const reason = rowReason(g);
  return (
    <div data-testid="drawer-loading-head" aria-busy="true" className="flex flex-col gap-3 p-4">
      {/* The title of the brief that the read draws: text-title, or the
          lead size for a long name (components/ui/Brief.tsx). */}
      <div className={cn('break-words font-semibold text-text', g.name.length > LONG_TITLE_CHARS ? 'text-lead' : 'text-title')}>
        {g.name}
      </div>
      {pill.verdict && pill.verdict !== 'untriaged' && (
        <div className="flex items-center gap-2">
          <VerdictPill verdict={pill.verdict} conf={pill.conf} inherited={false} showInherited={false} />
        </div>
      )}
      {reason && <p className="max-w-[80ch] break-words text-body text-text-2">{reason}</p>}
      <div className="flex flex-col gap-2 pt-2">
        <SkeletonBar width={420} />
        <SkeletonBar width={360} />
        <SkeletonBar width={280} />
      </div>
      <span className="text-meta text-dim">
        <LoadingInline>Loading investigation</LoadingInline>
      </span>
    </div>
  );
}

function AlertDrawer({
  drawerId,
  starting,
  onClose,
  returnFocusRef,
  navigateToPermalink,
  onReHunt,
  onComplete,
  onAcked,
  onEscalate,
  escalatePlan,
  escalatingNames = [],
  nextName = null,
  onNext,
  prevName = null,
  onPrev,
  place = null,
  onShowSibling,
  peek = null,
  peekPending = false,
  onInvestigatePeek,
  onOpenPeek,
  tuneHref,
  loadingRow = null,
}: {
  /** The row of the walk, which the drawer shows while its read runs. */
  loadingRow?: AlertGroup | null;
  drawerId: string | null;
  starting: AlertGroup | null;
  onClose: () => void;
  returnFocusRef?: RefObject<HTMLElement | null>;
  navigateToPermalink: (id: string) => void;
  onReHunt: (id: string) => void;
  onComplete: () => void;
  onAcked?: (ruleName: string) => void;
  onEscalate?: (inv: Inv) => void;
  /** What one press of the escalate writes, or null when the count is unknown. */
  escalatePlan?: (inv: Inv) => PressPlan | null;
  escalatingNames?: string[];
  /** The rule of the next alert with a report, or null at the end of the list. */
  nextName?: string | null;
  onNext?: () => void;
  /** The rule of the previous alert with a report, or null at the start. */
  prevName?: string | null;
  onPrev?: () => void;
  /** The place of the report among the rows that have a report. */
  place?: { at: number; of: number } | null;
  /** Show a same-flow sibling of the report on the list. */
  onShowSibling?: (sibling: AlertSibling) => void;
  /** A row with no investigation that the walk shows (triage-5). */
  peek?: AlertGroup | null;
  /** The Investigate of the peek is on its way. */
  peekPending?: boolean;
  onInvestigatePeek?: (g: AlertGroup) => void;
  /** Open the investigation that a poll gave to the group of the peek. */
  onOpenPeek?: (g: AlertGroup) => void;
  /** The rule page of a group, for the Tune rule link of the peek. */
  tuneHref?: (g: AlertGroup) => string;
}) {
  const [tick, setTick] = useState(0);
  // A cancel on its way, by the investigation of the press. After Next, the
  // Cancel of B read "Cancelling" and took no press until the cancel of A
  // answered (review of the design refresh, X5).
  const [cancellingOn, setCancellingOn] = useState<Record<string, true>>({});
  const noCancel = useActionsClosed();
  // Each read carries its address, as the investigation page does. useAsync
  // keeps the last data through the read of a new address and through its
  // failure, so after Next the drawer showed A on its way to B, with the
  // name, the report and the Escalate of A. A failed read of B showed the
  // error card next to the report of A (review of the design refresh, Y1).
  // The drawer shows only the investigation that the read of its address
  // returned. A failed read of the same address keeps the investigation.
  // A write in the drawer waits for the read that shows its result, so the
  // receipt of an override and the new verdict show in one render (N6).
  const { key: writeKey, reload: readAfterWrite, landed } = useAwaitableReload();
  const { data: read, loading, error, lastUpdated, refetch } = useAsync<{ address: string; inv: Inv; key: number } | null>(
    () =>
      drawerId
        ? getInvestigation(drawerId).then((found) => ({ address: drawerId, inv: found, key: writeKey }))
        : Promise.resolve(null),
    [drawerId, tick, writeKey]
  );
  const inv = read && read.address === drawerId ? read.inv : null;
  useEffect(() => {
    if (read) landed(read.key);
  }, [read, landed]);
  useEffect(() => {
    if (error) landed(writeKey);
  }, [error, writeKey, landed]);
  const cancelling = !!inv && !!cancellingOn[inv.id];

  // Poll a running investigation until it lands a verdict; refresh the alert
  // list once it completes so the verdict badge updates without a manual reload.
  const wasRunning = useRef(false);
  useEffect(() => {
    // The wait starts after the answer of the last read. A tick with no answer
    // yet sent one more read each 2.5 s and dropped the answer of the read
    // before it, so a slow server got a pile of reads, and the drawer never
    // showed the verdict.
    if (inv?.status === 'investigating') {
      wasRunning.current = true;
      if (loading) return;
      const t = setTimeout(() => setTick((x) => x + 1), 2500);
      return () => clearTimeout(t);
    }
    // Terminal: a verdict landed ('complete') OR the run was reaped/interrupted
    // ('error'). Either way, stop polling and refresh the list so the row badge
    // reflects the final state instead of a stale "investigating".
    if (
      (inv?.status === 'complete' || inv?.status === 'error' || inv?.status === 'cancelled') &&
      wasRunning.current
    ) {
      wasRunning.current = false;
      onComplete();
    }
  }, [inv, loading, error, onComplete]);

  const isStarting = !!starting && !drawerId;
  const isPeek = !!peek && !drawerId && !isStarting;
  const escalateLabel =
    inv && onEscalate && drawerCanEscalate(inv) ? drawerEscalateLabel(escalatePlan?.(inv) ?? null) : null;

  return (
    <Drawer
      open={!!drawerId || isStarting || isPeek}
      onClose={onClose}
      returnFocusRef={returnFocusRef}
      ariaLabel={inv?.name ?? starting?.name ?? (isPeek ? peek?.name : undefined) ?? 'Investigation'}
      header={
        // The strip moves through the list and holds no write (triage-1).
        // The title is the title of the brief in the report. The escalate of
        // the rule is in what waits on the analyst, and the cancel of a run
        // in progress is in the running block.
        <>
          {onPrev && (
            <Button
              variant="quiet"
              data-testid="drawer-prev"
              onClick={onPrev}
              disabled={!prevName}
              icon={<ChevronLeft size={13} />}
              title={
                prevName
                  ? `Open the previous alert: ${prevName}. Keys: k or the up arrow.`
                  : 'This is the first alert group of the list.'
              }
            >
              Previous
            </Button>
          )}
          {place && (
            <span data-testid="drawer-position" className="whitespace-nowrap text-meta text-dim">
              <span className="font-mono tabular-nums">{place.at}</span> of{' '}
              <span className="font-mono tabular-nums">{place.of}</span>
            </span>
          )}
          {onNext && (
            <Button
              variant="quiet"
              data-testid="drawer-next"
              onClick={onNext}
              disabled={!nextName}
              title={
                nextName
                  ? `Open the next alert: ${nextName}. Keys: j or the down arrow.`
                  : 'This is the last alert group of the list.'
              }
            >
              Next <ChevronRight size={13} />
            </Button>
          )}
          <div className="min-w-0 flex-1" />
          {inv && (
            <NavArrow
              to={`/investigation/${inv.id}`}
              state={{ from: '/alerts' }}
              data-testid="drawer-full-page"
              title="Open this investigation on its own page."
              onClick={(e) => {
                e.preventDefault();
                navigateToPermalink(inv.id);
              }}
            >
              Full page
            </NavArrow>
          )}
          <Button variant="quiet" onClick={onClose} aria-label="Close" icon={<X size={16} />} />
        </>
      }
    >
      {isStarting && <LoadingState label={`Starting the investigation of ${starting?.name}`} />}
      {isPeek && peek && (
        <GroupPeek
          g={peek}
          pending={peekPending}
          onInvestigate={() => onInvestigatePeek?.(peek)}
          onOpen={onOpenPeek ? () => onOpenPeek(peek) : undefined}
          tuneHref={tuneHref?.(peek)}
        />
      )}
      {drawerId && loading && !inv &&
        (loadingRow ? <DrawerLoadingHead g={loadingRow} /> : <LoadingState label="Loading investigation" />)}
      {error && !inv && <div className="p-4"><ErrorState error={error} onRetry={refetch} /></div>}
      {inv && error && (
        <div className="px-4 pt-4">
          <StaleNotice since={lastUpdated} onRefresh={refetch} reason="refresh-failed" retrying={inv.status === 'investigating'} />
        </div>
      )}
      {inv && (
        <Investigation
          inv={inv}
          layout="drawer"
          onReHunt={onReHunt}
          onVerdictApplied={readAfterWrite}
          onAcked={onAcked}
          onShowSibling={onShowSibling}
          onCancelRun={
            inv.status === 'investigating' && !noCancel
              ? () => {
                  const id = inv.id;
                  setCancellingOn((m) => ({ ...m, [id]: true }));
                  void cancelHunt(id)
                    .then(() => setTick((x) => x + 1))
                    .catch(() => {})
                    .finally(() =>
                      setCancellingOn((m) => {
                        const next = { ...m };
                        delete next[id];
                        return next;
                      }),
                    );
                }
              : undefined
          }
          cancelling={cancelling}
          waitsExtra={
            onEscalate && escalateLabel ? (
              // The escalate of every alert of the rule, with its window in
              // the label and a confirm that counts the cases (Q4, RU3d). It
              // sat in the strip of the drawer, 10 px from Next (triage-1).
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
                <Button
                  variant="secondary"
                  data-testid="drawer-escalate"
                  onClick={() => onEscalate(inv)}
                  loading={escalatingNames.includes(inv.name)}
                  title={DRAWER_ESCALATE_TITLE}
                >
                  {escalatingNames.includes(inv.name) ? 'Opening cases' : escalateLabel}
                </Button>
                <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] text-meta text-dim">{DRAWER_ESCALATE_TITLE}</span>
              </div>
            ) : undefined
          }
        />
      )}
    </Drawer>
  );
}
