import { pageScrollKey, usePageScroll } from '../lib/pageScroll';
import { firstSentence, plainReason } from '../lib/alertReason';
import { BATCH_PLANS, apartCounts, batchPlans, lastFinishOf, priorCoveredSentences, processedOf, sameBatch, sweepLeftOutSentences, withPlanOf } from '../lib/sweepLeftOut';
import { AlertTriangle, ArrowUpRight, Check, ChevronDown, ChevronLeft, ChevronRight, Filter, Info, ShieldAlert, Sparkles, X, Zap } from 'lucide-react';
import { KeyHelpOverlay } from '../components/KeyHelpOverlay';
import { chipProps, confidenceText, verdictLabel, verdictMeta } from '../lib/labels';
import { Fragment, type Dispatch, type ReactNode, type RefObject, type SetStateAction, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { KindBadge, PipelineErrorChip, SeverityTag, VerdictPill } from '../components/Badges';
import { StateChip as UiStateChip, stateTone } from '../components/ui/Chip';
import { Button } from '../components/ui/Button';
import { NavArrow } from '../components/ui/NavArrow';
import { Brief, BriefSection, LONG_TITLE_CHARS } from '../components/ui/Brief';
import { PageHeader } from '../components/ui/PageHeader';
import { FlowBadge, HostLabel } from '../components/FlowBadge';
import { GridGapStrip, useGridGaps } from '../components/GridGapStrip';
import { LateNotice } from '../components/LateNotice';
import { RowTags, TagsHeader } from '../components/RowTags';
import { SameFlowChip } from '../components/SameFlowChip';
import { AckConfirm, bulkAckAsk, ownedSentence, type AckAsk } from '../components/AckConfirm';
import { EventHold, LostEscalate } from '../components/EventNotes';
import { campaignHolds } from '../lib/campaignDecision';
import { PeekEvents, type PeekFeed } from '../components/PeekEvents';
import { Checkbox } from '../components/Controls';
import { ListToolbar } from '../components/ListToolbar';
import { useListSelection } from '../lib/useListSelection';
import { AUTH_OFF, useSavedViews } from '../lib/useSavedViews';
import { Drawer } from '../components/Drawer';
import { MultiSelect } from '../components/MultiSelect';
import { TimeRangeFilter, type CustomRange } from '../components/TimeRangeFilter';
import { EmptyState, ErrorState, Freshness, LoadingInline, LoadingState, PendingCount, SkeletonBar, SkeletonRows, Spinner, StaleNotice } from '../components/States';
import { groupOutcome, hideOptimisticallyAcked, outcomeOf } from '../lib/alertFilters';
import { ago, agoFromLabel, bulkWindow, pageWindow, rangeBounds, utcStamp, utcTimesInText } from '../lib/timeRange';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import { useSelectionBarHeight } from '../components/SelectionBar';
import type { BulkFilter, BulkPress, BulkPreview } from '../lib/bulkApi';
import { AlertOutcomes } from '../components/AlertOutcomes';
import { RelTime } from '../components/RelTime';
import { SidewaysScroll } from '../components/ui/SidewaysScroll';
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
import { hostLabelText, hostNamesRead, hostOf, keepHostNames, useHostNames } from '../lib/hostNames';
import { GroupWho, groupActs } from '../components/GroupWho';
import { bulkOwnerAsk, ownerAsk, ownerDiffers, ownsSince, stateAsk, takeGroup, type OwnerPress } from '../lib/groupOwner';
import { missingCitationsLine } from '../lib/citations';
import { personWords } from '../lib/personWords';
import { SET_BY_ANALYST, SET_BY_ANALYST_TITLE, personOfEvent, setByLead, verdictPerson } from '../lib/verdictPerson';
import { plural } from '../lib/plural';
import { rowName } from '../lib/rowName';
import { COUNTING } from '../lib/text';
import { type ToastTone, useToast, useToastBandHeight } from '../lib/toast';
import { useAsync } from '../lib/useAsync';
import { needsAdmin, useSettingsLinks } from '../shell/settingsLinks';
import { ackPauseWords, openAckPause } from '../lib/ackPause';
import { cn } from '../lib/cn';
import { useAwaitableReload } from '../lib/useAwaitableReload';
import { useDialogOverDrawer } from '../lib/useInlineConfirmFocus';
import { DRAWER_ESCALATE_TITLE, ESCALATE_CAP, JOIN_SENTENCE, PAIR_CASES } from '../lib/escalateScope';
import { useOverflowsX } from '../lib/useOverflowsX';
import { useModalSurface } from '../lib/useModalSurface';
import { resumeIndex } from '../lib/rowResume';
import { isEditableTarget, nextFocusIndex, resolveTriageKey } from '../lib/triageKeys';
import { type SortDir, useSort } from '../lib/useSort';
import { WIDE_TABLE_QUERY, useMediaQuery } from '../lib/useMediaQuery';
import type {
  AlertEvent,
  AlertGroup,
  AlertSibling,
  AlertsEmptyReason,
  CaseLink,
  CitationCount,
  Investigation as Inv,
  RowLead,
  SavedViewQuery,
  Severity,
  TriageState,
  Verdict,
} from '../lib/types';
import { useShell } from '../shell/ShellContext';
import { Investigation, standingAnalystOf } from './Investigation';
import { useChatActionRefresh } from '../lib/chatActions';
import { TimeText } from '../components/TimeText';

type ViewId = 'mine' | 'inreview' | 'critical' | 'decision' | 'all';
type Density = 'comfortable' | 'compact';
const DENSITY_LABELS: Record<Density, string> = { comfortable: 'Comfortable', compact: 'Compact' };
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
/** The width of the column with its gap of 8 px. */
const TAGS_WIDTH = Number.parseInt(ALERT_TAGS_COLUMN, 10) + 8;
const TAGS_EXTRA = Number.parseInt(ALERT_TAGS_COLUMN_CAMPAIGN, 10) - Number.parseInt(ALERT_TAGS_COLUMN, 10);

// checkbox  DETECTION (name + flow, subtle count)  sev  verdict  conf  last-seen  actions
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
// type chip (the handled counts wrap under it) and 150 for "Open
// investigation". The Owner column had 40 px, room for two initials: analyst1
// and analyst2 both read "AN", and a group with no owner showed an empty circle
// (panel 1.6.2, U1). The name now stands at the end of the flow line, and the
// detection column has the width.
// The confidence column fits its title, "Confidence", with the sort caret. The
// title was "Conf", a cut label (CI2-17).
// `tags` is empty for a list with no tag. The name column then takes the width.
const gridOf = (tags: string) => `28px minmax(160px,1fr) 76px 128px 92px 72px ${tags} 150px`;
const GRID = gridOf(ALERT_TAGS_COLUMN);
/** The sum of the column floors, the gaps and the row padding. */
const GRID_MIN_WIDTH = 902;
// Under 1280 px the row folds the Tags column into the detection cell. At 1100 px the row was 998 px wide in an 866 px card, the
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
// Under 820 px the row has one column. At 768 px the text column was 214 px
// wide, and the first three rows were 260, 273 and 255 px high (WK2-10). At 390 px
// the row was 600 px in a card of 340 px, the confidence was cut and "Open
// investigation" was off the screen (AL-13). The row of a phone has one column
// with no floor: the name, the severity with the verdict, the reason, the flow
// and the action.
const GRID_PHONE = '28px minmax(0,1fr)';
const COLUMNS_QUERY = '(min-width: 820px)';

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
/** The most events that the server gives in one page. */
const EVENTS_READ_MAX = 200;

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

/** The severities of the alerts that a sweep reads, in the order of the band. */
const SWEEP_SEVERITIES = ['critical', 'high', 'medium', 'low', 'unknown'];

/** The first line of the band. The status does not say who started the sweep,
 *  and "sweep" is true of a press and of the schedule (visual dogfood, AL-11).
 *  `own` is true for the sweep of the header button of this page. Only that
 *  sweep names its window, because the status holds no window. Each sweep names
 *  its severities when it reads a part of them. The status of a selection holds
 *  no severity, because the server reads none for it. */
function sweepHead(severities: readonly string[] | undefined, own: boolean): string {
  const read = SWEEP_SEVERITIES.filter((sev) => severities?.includes(sev));
  const part = read.length > 0 && read.length < SWEEP_SEVERITIES.length;
  const named = read.filter((sev) => sev !== 'unknown');
  const comma = named.length > 2 ? ',' : '';
  const list = named.length > 1 ? `${named.slice(0, -1).join(', ')}${comma} and ${named[named.length - 1]}` : named[0];
  const kinds = [list && `${list} alerts`, read.includes('unknown') && 'alerts with no severity'].filter(Boolean);
  return `A sweep of Alerts${own ? ` for the ${SWEEP_WORDS}` : ''} is in progress${part ? ` on ${kinds.join(' and on ')}` : ''}.`;
}

/** The first line of the band for a selection of this page. The page names no
 *  sweep there, because the analyst picked the alerts (AL2-04). */
const SELECTION_HEAD = 'soc-ai investigates the selected alerts.';

/** The most alerts that one press of the selection bar sends (_ALERT_IDS_CAP in
 *  soc_ai/api/webui/routes_autotriage.py). Change both together. */
const SELECTION_CAP = 50;
/** The note of a start that did not happen (ALREADY_RUNNING_NOTE there). */
const ALREADY_RUNNING = 'already running';
const OTHER_BATCH = 'Another sweep is in progress. soc-ai did not start this one.';
const OTHER_BATCH_ENDED = 'The other sweep ended. Press Bulk Investigate again to start this one.';
/** A second start while the page watches a batch. The line goes with the batch. */
const BATCH_ACTIVE = 'A sweep is already in progress. soc-ai did not start a second one.';
/** The end of a batch of this page whose counts are gone: the next batch
 *  replaced them, or soc-ai restarted. */
const RESULT_GONE =
  'The sweep ended, but this page did not get its result. The Investigations page shows the investigations of the sweep.';
/** The failed status polls in a row after which the band says so. */
const POLL_MISSES = 3;

/** The cap of one sweep. Empty with no cap and on an older server. */
function sweepCapSentence(cap: number | undefined): string {
  return cap ? `One sweep investigates at most ${plural(cap, 'alert')}.` : '';
}

/** The scope of the header sweep, in the confirm that starts it. */
export function bulkScopeSentence(floor: string, cap?: number): string {
  return [
    `soc-ai investigates the untriaged ${FLOOR_WORDS[floor] ?? floor} alert groups of the ${SWEEP_WORDS}.`,
    'The filters of the list do not apply.',
    sweepCapSentence(cap),
  ]
    .filter(Boolean)
    .join(' ');
}

/** A sweep that could not read a part of the grid. The mark stays on the status
 *  from the last sweep, so it says nothing of a selection. The status does not
 *  say which type a batch is that the page `found`: the sentence then names the
 *  last sweep, which is true for both. */
function sweepGapSentence(s: AutoTriageStatus, found: boolean): string {
  if (!s.degraded) return '';
  const queries = s.grid_errors?.length ?? 0;
  return `The ${found ? 'last sweep' : 'sweep'} could not read the grid${queries ? ` for ${queries.toLocaleString()} of its queries` : ''}.`;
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
 *  selection. Null is a batch that was in progress when the page opened: the
 *  status does not say who started it. The toast read "Last 24 hours: 0 investigated · 6 skipped (3
 *  already triaged, 2 covered by a prior verdict, 1 waiting to retry) · 10
 *  alerts wait for automatic acknowledge", with an aside and no full stop
 *  (review 2026-12-12, round 3). */
export function bulkInvestigateSummary(s: AutoTriageStatus, sweep: boolean | null): string {
  const subject = sweep === null ? 'The sweep' : sweep ? `The sweep of the ${SWEEP_WORDS}` : 'soc-ai';
  // The total shows only when the batch did not investigate all of it.
  const investigated =
    s.hunted < s.total ? `${s.hunted.toLocaleString()} of ${plural(s.total, 'alert')}` : plural(s.hunted, 'alert');
  const skipped = s.skipped ? ` and skipped ${s.skipped.toLocaleString()}` : '';
  const sentences = [`${subject} investigated ${investigated}${skipped}.`];
  if (s.skipped) sentences.push(...triageSkipSentences(s));
  if (s.failed) sentences.push(`The investigation of ${plural(s.failed, 'alert')} failed.`);
  sentences.push(...priorCoveredSentences(s));
  const gap = sweep === false ? '' : sweepGapSentence(s, sweep === null);
  if (gap) sentences.push(gap, 'More alerts can wait.');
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
  return `The selected alert groups hold ${upTo ? 'up to ' : ''}${open.toLocaleString('en-US')} open alerts in the window. One press acknowledges at most ${GROUP_PRESS_ALERT_CAP.toLocaleString('en-US')} alerts. Press again for the rest.`;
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
  // The key stays, because links and saved views hold it.
  detection: 'Alert group',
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
  by,
  cases,
}: {
  count: number | null | undefined;
  /** The count in words on the row: "3 acknowledged" (triage-12). A green
   *  check and an orange arrow with a bare number said nothing until the
   *  pointer rested on them. */
  short: (n: number) => string;
  known: (n: number) => string;
  /** Who did it, after the count: "opened by admin" (panel 1.6.2, F6). */
  by?: string | null;
  /** The cases the counted alerts are on. The chip links to the first case
   *  with a page in the Security Onion console (R2-I2). */
  cases?: CaseLink[];
}) {
  // Plain dim words: a count of handled alerts is no condition, so it has no
  // colour and no box.
  // With a name the words are wider than the column, so they wrap.
  const cls = cn(
    'inline-flex items-center text-meta text-dim',
    by ? 'min-w-0 [overflow-wrap:anywhere]' : 'flex-shrink-0 whitespace-nowrap',
  );
  // An unknown count draws no chip of its own. Two "?" chips on every
  // endpoint row explained nothing (dogfood 2026-10-06, first hour C7). The
  // row shows one "uncounted" chip in their place, with the reason.
  if (count === null) return null;
  if (!count || count <= 0) return null;
  const text = by ? `${short(count)}, ${by}` : short(count);
  const openers = caseOpeners(cases);
  const linked = (cases ?? []).find((c) => !!c.url);
  if (linked?.url) {
    const others = (cases ?? []).filter((c) => c.id !== linked.id).map((c) => c.id);
    const label =
      `${known(count)}. Open case ${linked.id} in Security Onion.` +
      (others.length ? ` soc-ai found ${others.length === 1 ? 'case' : 'cases'} ${others.join(', ')} too.` : '') +
      (openers ? ` ${openers}` : '');
    return (
      <a
        href={linked.url}
        target="_blank"
        rel="noopener noreferrer"
        aria-label={label}
        title={label}
        onClick={(e) => e.stopPropagation()}
        className={`${cls} gap-0.5 text-accent hover:underline max-sm:min-h-7`}
      >
        {/* One text, so the words wrap and the arrow stays beside them. */}
        <span className="min-w-0">{text}</span>
        <ArrowUpRight size={11} className="flex-none" aria-hidden />
      </a>
    );
  }
  return (
    <span title={openers ? `${known(count)}. ${openers}` : known(count)} className={cls}>
      {text}
    </span>
  );
}

/** The hover of the acknowledged count. With a name, it says what the count
 *  holds beside the presses in soc-ai. With no name, it says why (AL-38). An
 *  older acknowledge of soc-ai can also have no name, so the row itself does
 *  not say "in Security Onion". */
function ackedWords(n: number, by?: string | null): string {
  if (!by) {
    return (
      `${n} acknowledged. soc-ai has no record of a person for ${n === 1 ? 'it' : 'them'}. ` +
      'An automatic acknowledge and an acknowledge in Security Onion give no name.'
    );
  }
  return (
    `${n} acknowledged. ${personWords(by)} made the last acknowledge press in soc-ai. ` +
    'The count also holds the automatic acknowledges and the acknowledges in Security Onion.'
  );
}

/** The people of the cases, each with the cases on record: "admin opened case
 *  X." Empty when soc-ai has no record. */
function caseOpeners(cases?: CaseLink[]): string {
  const by = new Map<string, string[]>();
  for (const c of cases ?? []) if (c.escalatedBy) by.set(c.escalatedBy, [...(by.get(c.escalatedBy) ?? []), c.id]);
  return Array.from(by, ([who, ids]) => `${personWords(who)} opened ${ids.length === 1 ? 'case' : 'cases'} ${ids.join(', ')}.`).join(' ');
}

/** "opened by admin" for the row, or null when a case of the group has no
 *  person on record: the words then claim the work of another person. */
function openedBy(g: AlertGroup): string | null {
  const cases = g.cases ?? [];
  if (!cases.length || !g.casesComplete || cases.some((c) => !c.escalatedBy)) return null;
  return `opened by ${Array.from(new Set(cases.map((c) => personWords(c.escalatedBy!)))).join(', ')}`;
}

/** The person who deleted the investigation of the group, or null. A new
 *  investigation takes the place of the mark. */
function deletedBy(g: AlertGroup): string | null {
  return g.deletedBy && !g.invId && !g.triaging ? personWords(g.deletedBy) : null;
}

/** Why a row shows no handled counts: the index of the detection cannot
 *  search the flags. */
export const COUNTS_UNKNOWN =
  'Security Onion cannot count the acknowledged and escalated alerts of this alert group. The index of these alerts cannot search the flags. Expand the row to see what each event says.';

// The triage states with a chip (E2.3). In review is neutral: a person already
// works on the alert group, and amber made it a second "Needs more info"
// (AL2-07, decision E-03). Done is done. Owned has none: "Owner: analyst1" on the row says it.
const STATE_CHIP: Partial<Record<TriageState, { label: string; tone: 'neutral' | 'ok' }>> = {
  in_review: { label: 'In review', tone: 'neutral' },
  done: { label: 'Done', tone: 'ok' },
};

/** A compact triage-state chip. flex-none + nowrap: these short labels must
 * never be truncated or broken mid-word. In a tight cell the whole chip wraps
 * below. */
function StateChip({ state, by }: { state?: TriageState | null; by: string | null }) {
  const chip = state && STATE_CHIP[state];
  if (!chip) return null;
  return (
    <span
      data-testid="alert-state"
      className="inline-flex min-w-0 flex-wrap items-center gap-x-1.5 text-meta text-dim [overflow-wrap:anywhere]"
    >
      <UiStateChip tone={chip.tone} data-triage-state={state} className="whitespace-nowrap">
        {chip.label}
      </UiStateChip>
      {/* The border of the chip stands for the comma on the screen. */}
      {by && (
        <span className="min-w-0">
          <span className="sr-only">, </span>set by {by}
        </span>
      )}
    </span>
  );
}

/** The owner of the group when it is not the person of the session, or null. */
function otherOwner(g: AlertGroup, me: string): string | null {
  return g.owner && g.owner !== me ? personWords(g.owner) : null;
}

/** The person who set the triage state, when it is not the owner. The row
 *  read "In review" under "Owner: analyst2" after a press of another person
 *  (AL-16). */
function stateSetBy(g: AlertGroup): string | null {
  return g.stateBy && g.stateBy !== g.owner ? personWords(g.stateBy) : null;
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
 * faint "Untriaged" when the event has no verdict yet. `investigated` takes strict
 * priority over `inheritedReason` so a re-run's fresh direct verdict never shows
 * the stale "inherited" chip (dogfood #3). */
function ProvenanceBadge({ ev, g, name, onOpen }: {
  ev: AlertEvent;
  /** The group of the event. It names the person who set a verdict. */
  g: AlertGroup;
  /** The name of the row (lib/rowName.ts): the rule and the time. */
  name: string;
  onOpen: (id: string) => void;
}) {
  const when = ev.investigatedAt
    ? agoFromLabel(ev.investigatedAt)
    : inheritedWhen(ev.inheritedReason) ?? null;
  const kind = ev.investigated ? 'investigated' : ev.inheritedReason ? 'inherited' : null;
  if (!kind) return <span className="text-faint">Untriaged</span>;
  const direct = kind === 'investigated';
  // The verdict leads, as the one StateChip of a verdict, and the confidence
  // and the age follow as faint text: "True positive 0.62 · verdict 4d ago".
  // The chip said "inherited 4d ago" with no verdict, so a true positive
  // inside a group read like every other event (dogfood 2026-10-06). It was a
  // square mono chip of its own look, so one verdict had five looks (design
  // system, 2026-12-05, finding triage-10).
  const verdict = ev.verdict ? verdictMeta(ev.verdict) : null;
  // A verdict that a person set has no confidence of a model, on the event as on
  // the row of the group (AL-01).
  // The name takes the place of the confidence.
  const person = verdict ? personOfEvent(g, ev) : null;
  const conf = person ?? (ev.conf != null ? confidenceText(ev.conf) : null);
  // The age has the word "verdict": the time of the event stands on the same
  // row, and an age with no label read as a second time of it (AL-24). The age
  // is the age of the investigation, and a person can set the verdict hours
  // later. The server gives the time of that act. An older server gives none,
  // and such an event says "investigated".
  const setAt = person ? (ev.verdictSetAt ?? null) : null;
  const age = setAt ? `verdict ${ago(setAt)}` : when && `${person ? 'investigated' : 'verdict'} ${when}`;
  const tail = verdict
    ? [conf, age].filter(Boolean).join(' · ')
    : when
      ? `${kind} ${when}`
      : kind;
  const how = direct ? 'The investigation covers this exact event. Open the investigation.' : null;
  const title = verdict
    ? `${ev.inheritedReason ?? how ?? ''} ${direct ? 'Investigated directly.' : 'Inherited.'}`.trim()
    : ev.inheritedReason ?? how ?? '';
  // The accessible words keep the one sentence: "True positive 0.62, verdict
  // 4d ago".
  const words = verdict
    ? `${verdict.label}${conf ? ` ${conf}` : ''}${age ? `, ${age}` : ''}`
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
          {/* No dot in front: the tail wraps under a wide chip, and the line
              then started with the separator (AL-22, AL-24). */}
          {person ? (
            <>
              <span title={`${person} set this verdict${setAt ? ` at ${utcStamp(setAt)}` : ''}. It has no model confidence.`}>
                {person}
              </span>
              {tail.slice(person.length)}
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
        aria-label={`${words}: ${name}`}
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
        ? g.inheritedReason ?? 'This verdict comes from an earlier investigation of this alert group.'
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
        'No investigation of this alert group ran in this window. The verdict comes from the newest ' +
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

/** The confidence column of a row: the confidence of the verdict on the pill.
 *  A verdict that a person set has none (AL-01). */
function rowConf(g: AlertGroup): number | null {
  if (g.fallback) return g.conf;
  return verdictPerson(g) ? null : rowPill(g).conf;
}

/** The word in the place of the confidence, on a verdict that a person set. */
function SetByAnalyst({ testId }: { testId?: string }) {
  return (
    <span data-testid={testId} title={SET_BY_ANALYST_TITLE} className="font-sans text-meta text-dim">
      {SET_BY_ANALYST}
    </span>
  );
}

/** The acknowledge scope of the header line, in each state of the toggle. */
export const ALERTS_ACKED_HIDDEN = ' · acknowledged and escalated alerts hidden';
export const ALERTS_ACKED_SHOWN = ' · acknowledged alerts included';
/** The hover of the toggle. The filter drops alert events, so a group can
 *  lose a part of its count, and a group with each event hidden leaves. */
export const HIDE_ACKED_TITLE =
  'Hide the acknowledged and escalated alert events. An alert group loses those events from its count, and an alert group with no other event leaves the list.';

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

/** A text with no stop at its end. The server closes a sentence that has none. */
const noStop = (text: string): string => text.replace(/\.$/, '');

/** The one line that a closed row states (P-08): the words in front of it, the
 *  text, and whether the whole reason says more. The server sends one whole
 *  sentence, and a long one wraps. An older server sends none, and the row
 *  then states the first sentence of the whole reason. */
export function rowReasonLine(g: AlertGroup): { lead: string; text: string; more: boolean } | null {
  const person = verdictPerson(g);
  const reason = rowReason(g);
  const { verdict, invId } = outcomeOf(g);
  const settled = !g.triaging && !!verdict && verdict !== 'untriaged' && !!invId;
  const short = settled ? plainReason(g.reasonShort) : '';
  if (!short) {
    // Null, and not absent: the server says that no verdict has a reason, as
    // for an investigation that failed.
    if (g.reasonShort === null && !person) return null;
    // A verdict of a person with no sentence names the person alone.
    if (!reason) return person ? { lead: '', text: `${person} set the verdict.`, more: false } : null;
    const { line, rest } = firstSentence(reason);
    return { lead: setByLead(person, reason), text: line, more: !!rest };
  }
  const more = !!reason && noStop(reason) !== noStop(short);
  if (!person) return { lead: g.reasonShortLabel === 'open' ? 'Open: ' : 'Why: ', text: short, more };
  // The note of a person that is too long gives way to the name. A sentence
  // from the facts of the report is not the reason of that person.
  if (!reason?.startsWith(noStop(short))) return { lead: '', text: `${person} set the verdict.`, more };
  return { lead: setByLead(person, short), text: short, more };
}

/** The citation counts and the lead of the run behind the pill. The
 *  verdict of the window and the standing verdict can come from two runs. */
function rowMarks(g: AlertGroup): { citations: CitationCount | null; lead: RowLead | null } {
  const none = { citations: null, lead: null };
  if (g.triaging) return none;
  const o = outcomeOf(g);
  if (!o.verdict || o.verdict === 'untriaged' || !o.invId) return none;
  if (o.invId === g.windowInvId) return { citations: g.windowCitations ?? null, lead: g.windowLead ?? null };
  if (o.invId === g.invId) return { citations: g.citations ?? null, lead: g.lead ?? null };
  return none;
}

/** The campaign of the investigation behind the pill (P-08). The row showed the
 *  campaign of the newest investigation, and the true positive of the window
 *  had none. An older server names the campaign of the newest one only. */
function rowCampaign(g: AlertGroup): AlertGroup['campaign'] {
  const invId = rowPill(g).invId;
  return g.windowCampaign !== undefined && invId && invId === g.windowInvId ? g.windowCampaign : g.campaign;
}

/** A page of the events of a group. The names of its machines come with it, so
 *  no later read moves the rows. */
async function readGroupEvents(...ask: Parameters<typeof getAlertGroupEvents>): Promise<AlertEvent[]> {
  const events = await getAlertGroupEvents(...ask);
  keepHostNames(Object.fromEntries(events.flatMap((ev) => [[ev.src, ev.srcMachine], [ev.dst, ev.dstMachine]])));
  return events;
}

/** True when the tags cell of a row shows something. `repeated` says that the rule
 *  name stands on two types of detection, so the row names its type. */
function rowHasTags(g: AlertGroup, repeated: boolean): boolean {
  const counts = [g.ackedCount, g.escalatedCount];
  return (
    (repeated && !!g.kind) ||
    !!rowCampaign(g) ||
    !!rowMarks(g).lead ||
    counts.some((n) => n === null || (n ?? 0) > 0) ||
    (g.unconfirmedEscalations ?? 0) > 0
  );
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

/** The sources of the group besides the one of the flow: "2 more sources". The
 *  count was "+2" with no noun (WK2-13). */
function moreSources(g: AlertGroup): string {
  const n = (g.srcCount ?? 1) - 1;
  return `${n.toLocaleString()} more ${n === 1 ? 'source' : 'sources'}`;
}

/** The flow of a group. One end alone prints with no arrow and no dash (AL-23,
 *  triage-12): a dash in the place of an address read as a fault. The server
 *  leaves out the DNS server of a lookup on purpose, so a source can stand
 *  alone. The compact row prints the addresses alone. */
function GroupFlow({ flow, labels = true }: { flow: { src: string | null; dst: string | null }; labels?: boolean }) {
  const end = flow.src ?? flow.dst;
  useHostNames([end]);
  if (flow.src && flow.dst) return <FlowBadge src={flow.src} dst={flow.dst} labels={labels} />;
  if (!end) return null;
  const machine = hostLabelText(hostOf(end));
  return (
    // The hover keeps the name of the machine, as FlowBadge does.
    <span className="min-w-0 text-meta" title={machine ? `${machine} ${end}` : undefined}>
      {labels && <HostLabel value={end} />}
      <span
        data-testid={flow.src ? 'flow-src-only' : 'flow-dst-only'}
        className="min-w-0 break-all font-mono text-text-2"
      >
        {end}
      </span>
    </span>
  );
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
  return !g.triaging && isTruePositive(g);
}

/** True when the group counts under a true positive, also while a new
 *  investigation of it runs. */
function isTruePositive(g: AlertGroup): boolean {
  return groupOutcome(g) === 'true_positive';
}

/** True when a person set true positive and a newer investigation of soc-ai
 *  gives another verdict. The row names that person beside the newer verdict,
 *  and the key a wrote with no question (P-11). */
function analystSaysThreat(g: AlertGroup): boolean {
  return g.analystVerdict === 'true_positive' && !isTruePositive(g);
}

/** True when an acknowledge of the group asks first. An untriaged group of any
 *  severity asks nothing. */
export function ackAsksFirst(g: AlertGroup): boolean {
  return isTruePositive(g) || analystSaysThreat(g);
}

/** Why the acknowledge of one group asks, in words. */
function ackReason(g: AlertGroup): string {
  if (!analystSaysThreat(g)) return 'The alert group has a true positive verdict.';
  const who = g.analystBy ? personWords(g.analystBy) : 'An analyst';
  const now = groupOutcome(g);
  const other = now && now !== 'untriaged' ? ` Another investigation of the alert group gives ${verdictLabel(now).toLowerCase()}.` : '';
  return `${who} set the verdict to true positive.${other}`;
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
    <span className="flex min-w-0 flex-wrap items-center gap-1 max-sm:gap-2" data-testid="verdict-mix">
      {chip && chipVerdict && (
        <button
          type="button"
          disabled={!o.invId}
          onClick={(e) => {
            e.stopPropagation();
            if (o.invId) onOpen(o.invId);
          }}
          title={`${counts[chipVerdict] ?? 1} ${chip.label.toLowerCase()} in this window. Open the investigation.`}
          {...chipProps(chip, { className: 'enabled:hover:brightness-125 disabled:cursor-default max-sm:min-h-7' })}
        >
          {chip.label}
          {o.conf != null && !verdictPerson(g) ? ` ${confidenceText(o.conf)}` : ''}
        </button>
      )}
      {line && (
        <span
          data-testid="verdict-mix-line"
          className="min-w-0 break-words text-micro text-faint"
          title="The verdict of the newest investigation of each alert in this window. One investigation can cover more alerts of this alert group."
        >
          {/* One investigation covers the alerts of its flow. "Investigated
              alerts: 1 true positive" stood over 4 alerts with that verdict
              (AL-25). */}
          Investigations:{' '}
          {/* A line break parts two counts, and no count from its words
              (AL2-14). */}
          {line.split(', ').map((part, i, parts) => (
            <Fragment key={part}>
              <span className="whitespace-nowrap">
                {part}
                {i < parts.length - 1 ? ',' : ''}
              </span>
              {i < parts.length - 1 ? ' ' : ''}
            </Fragment>
          ))}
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
  g: Pick<AlertGroup, 'analystVerdict' | 'analystBy' | 'analystSetAt' | 'analystInvId'>,
  shownInvId: string | null,
): { text: string; title: string; invId: string } | null {
  if (!g.analystVerdict || !g.analystInvId || g.analystInvId === shownInvId) return null;
  const word = verdictLabel(g.analystVerdict).toLowerCase();
  return {
    text: `${g.analystBy ? personWords(g.analystBy) : 'analyst'}: ${word}`,
    title: `${g.analystBy ? personWords(g.analystBy) : 'An analyst'} set the verdict of this alert to ${word} on another investigation${
      g.analystSetAt ? ` at ${utcStamp(g.analystSetAt)}` : ''
    }. Open that investigation.`,
    invId: g.analystInvId,
  };
}

/** A note of a row that opens an investigation. It reads as text and wraps
 *  in its column. The lines of a note have a like width, so no line holds one
 *  word alone (AL2-14). The press does not open the row under it. */
function NoteLink({
  onPress,
  title,
  testId,
  children,
}: {
  onPress: () => void;
  title: string;
  testId?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      data-testid={testId}
      onClick={(e) => {
        e.stopPropagation();
        onPress();
      }}
      title={title}
      className="min-w-0 text-balance break-words text-left text-meta text-dim hover:text-accent hover:underline max-sm:min-h-7"
    >
      {children}
    </button>
  );
}

/** The note of a failed newest investigation. Over a standing verdict it names
 *  the last retry. On a row with no verdict it is the one trace of the failure,
 *  and it opens that investigation (panel 1.6.2, M24). */
function LastRetryHint({
  attempt,
  onOpen,
}: {
  attempt: NonNullable<AlertGroup['lastAttempt']>;
  onOpen: ((id: string) => void) | null;
}) {
  const failedId = attempt.id;
  // The label of the server is "now" in the first minute (AL-17, CI-18).
  const when = agoFromLabel(attempt.ago);
  const state = attempt.status === 'interrupted' || attempt.status === 'cancelled' ? attempt.status : 'failed';
  const outcome = attempt.status === 'fallback' ? 'failed with a pipeline fallback' : state === 'failed' ? 'failed' : `was ${state}`;
  if (onOpen && failedId) {
    return (
      <NoteLink
        onPress={() => onOpen(failedId)}
        title={`The newest investigation of this alert group ${outcome} ${when}. Open it.`}
      >
        investigation {state} {when}
      </NoteLink>
    );
  }
  return (
    <span
      title={`The newest investigation of this alert group ${outcome} ${when}. The standing verdict comes from an earlier investigation.`}
      className="flex min-w-0 items-center flex-wrap text-meta text-dim"
    >
      <span className="text-balance break-words">last retry {state} {when}</span>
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

/** The width of the line of a held alert. The event table can be wider than its
 *  card, so the line wraps in the room of the card: the viewport less the page
 *  gutters, and from 768 px less the sidebar too. */
const HOLD_ROOM = 'max-w-[calc(100vw-8rem)] md:max-w-[calc(100vw-22rem)]';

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
        {ev.ago && <RelTime className="text-micro text-faint" iso={ev.ts} text={agoFromLabel(ev.ago)} />}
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
        <ProvenanceBadge ev={ev} g={g} name={`${g.name}, the event ${which}`.trim()} onOpen={openDrawer} />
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
          <Button variant="quiet" onClick={() => huntEvent(g, ev)} aria-label={`Open: ${g.name}, the event ${which}`.trim()}>
            Open
            <ChevronRight size={12} aria-hidden />
          </Button>
        ) : (
          <Button
            onClick={() => huntEvent(g, ev)}
            icon={<Sparkles size={12} />}
            aria-label={`Investigate: ${g.name}, the event ${which}`.trim()}
          >
            Investigate
          </Button>
        )}
      </div>
      {/* Why this alert stays open under a false positive that it inherits. */}
      {ev.holdNote && ackState !== 'done' && <EventHold note={ev.holdNote} className={HOLD_ROOM} />}
      {ev.escalationNote && <LostEscalate note={ev.escalationNote} />}
    </div>
  );
}

/** The box of the events of an open row. In the columns of a wide window the
 *  table itself scrolls, so the events need no second box. */
function EventsBox({ phone, name, children }: { phone: boolean; name: string; children: ReactNode }) {
  if (!phone) return children;
  return (
    <SidewaysScroll label={`Events of ${name}`} testId="events-scroll" sizeContainer={false}>
      {children}
    </SidewaysScroll>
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

/** What did not answer a failed read of the list (panel 1.6.2, M12). This
 *  route sends no 502 and no 504, so a proxy sent them for soc-ai. An error
 *  with no status had no answer at all. */
function whoDidNotAnswer(error: unknown): string {
  const answered = error instanceof ApiError && error.status !== 502 && error.status !== 504;
  return answered ? 'The grid did not answer.' : 'soc-ai did not answer.';
}

/** The cause of a failed read of the list, under the title of its card (AL-29).
 *  Another status is an answer, and `whoDidNotAnswer` would blame the grid for
 *  it, so it has no sentence. */
function noAnswerReason(error: unknown): string | null {
  const status = error instanceof ApiError ? error.status : null;
  return status === null || status === 502 || status === 503 || status === 504 ? whoDidNotAnswer(error) : null;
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
 *
 * After a read that left out a cluster, the sentence claims no absence. It
 * states what soc-ai found in the part that answered (panel 1.6.2, F4).
 */
function emptySentence(f: {
  view: ViewId;
  sevs: string[];
  verdicts: string[];
  q: string | null;
  hideAcked: boolean;
  incomplete: boolean;
}): string {
  const [whole, found] = emptyClaim(f);
  const claim = f.incomplete ? `soc-ai found ${found} in the part of the grid that answered.` : whole;
  return f.hideAcked ? `${claim} The list hides acknowledged and escalated alert groups.` : claim;
}

/** What an empty list claims, and the same thing as the object of "found".
 *  While the list hides the acknowledged alerts, the claim is about the open
 *  alert groups only. The view Mine said that no group was assigned to the
 *  analyst while a hidden one was (visual dogfood, AL-14). */
function emptyClaim(f: Pick<Parameters<typeof emptySentence>[0], 'view' | 'sevs' | 'verdicts' | 'q' | 'hideAcked'>): [string, string] {
  const group = f.hideAcked ? 'open alert group' : 'alert group';
  switch (f.view) {
    case 'mine':
      return [`No ${group} is assigned to you in this window.`, `no ${group} assigned to you`];
    case 'inreview':
      return [`No ${group} is in review in this window.`, `no ${group} in review`];
    case 'critical':
      return f.hideAcked
        ? ['No open critical alert group in this window.', 'no open critical alert group']
        : ['No critical alert group fired in this window.', 'no critical alert group'];
    case 'decision':
      return [`No ${group} needs a decision in this window.`, `no ${group} that needs a decision`];
    default:
      break;
  }
  const filter = f.q ? 'query' : f.verdicts.length ? 'verdict' : f.sevs.length ? 'severity' : null;
  if (filter) {
    return [`No ${group} matches the ${filter} filter in this window.`, `no ${group} that matches the ${filter} filter`];
  }
  // No "Widen the time range." tail: the probe of the wider windows offers a
  // button when one holds an alert group, and the tail stood with no control
  // when none did (review 2026-12-06, triage-x14).
  return f.hideAcked
    ? ['No open alert group in this window.', 'no open alert group']
    : ['No alert group fired in this window.', 'no alert group'];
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

/** True when Security Onion did not answer the read before a write. */
const gridDown = (err: unknown) => err instanceof ApiError && err.reason === 'grid_unavailable';

/** What an acknowledge with an error for an answer did, and why. A refusal
 *  with a reason, and each 4xx, comes before the first write. After any other
 *  error the write can stand, so the sentence claims no result. */
export function ackRefusal(err: unknown, what: string): string {
  const before = err instanceof ApiError && (!!err.reason || err.status < 500);
  const lead = before
    ? `soc-ai did not acknowledge ${what}.`
    : `The result of the acknowledge of ${what} is not known.`;
  const detail = err instanceof Error ? err.message.trim() : '';
  return detail ? `${lead} ${/[.!?]$/.test(detail) ? detail : `${detail}.`}` : lead;
}

/** True when a press of the bar acknowledged every alert of its `groups` groups.
 *  Any other answer does not name the result of each group, so no row gets a
 *  mark (AL-07). */
export function bulkAckWhole(press: BulkPress, groups: number): boolean {
  return (
    press.undo_of == null &&
    press.state === 'done' &&
    press.done === groups &&
    !press.skipped.length &&
    !press.failed.length &&
    !press.unconfirmed &&
    !press.held_back &&
    !press.remaining &&
    !press.held_feed &&
    !press.not_counted
  );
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
        warn ? 'text-warn' : words.tone === 'pending' ? 'whitespace-nowrap text-dim' : 'whitespace-nowrap text-success',
      )}
    >
      <span aria-hidden="true" className="mt-1 flex flex-none">
        {state === 'pending' ? <Spinner size={10} /> : warn ? <AlertTriangle size={11} /> : <Check size={11} />}
      </span>
      <span className="min-w-0 text-balance">{words.text}</span>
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
        ? `${plural(idleAlready, 'alert')} of the ${plural(idle.length, 'alert group')} ${idleAlready === 1 ? 'is' : 'are'} already acknowledged.`
        : `No alert of the ${plural(idle.length, 'alert group')} waits for an acknowledge.`,
      'soc-ai wrote nothing.',
    ];
    if (remaining > 0) sentences.push(`${plural(remaining, 'alert')} left. Press again to continue.`);
    return [sentences.join(' '), 'info'];
  }
  if (failed > 0) {
    const groups = plural(tried.length, 'alert group');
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
    if (idle.length) sentences.push(`${plural(idle.length, 'alert group')} ${idle.length === 1 ? 'is' : 'are'} already acknowledged.`);
    if (failedGroups) sentences.push(`The request of ${plural(failedGroups, 'alert group')} failed.`);
    sentences.push('The alert groups with a failed acknowledge stay selected.');
    if (timedOut) sentences.push(`${plural(timedOut, 'alert group')} did not answer yet.`);
    // The tail in whole sentences, as the message of one group states it. The
    // toast joined the fragment tail " · 4 alerts left" to the sentences
    // (review 2026-12-12, round 3).
    sentences.push(...ackTailParts(tailFacts).map((p) => `${p}.`));
    return [sentences.join(' '), 'danger'];
  }
  const parts: string[] = [];
  if (wrote.length) parts.push(`Acknowledged ${plural(acked, 'alert')} across ${plural(wrote.length, 'alert group')}`);
  if (idle.length) parts.push(`${plural(idle.length, 'alert group')} already acknowledged`);
  if (failedGroups) parts.push(`${plural(failedGroups, 'alert group')} failed. The failed alert groups stay selected. Select Acknowledge to try again.`);
  if (timedOut) parts.push(`${plural(timedOut, 'alert group')} did not answer yet`);
  const tone: ToastTone = failedGroups ? 'danger' : wrote.length ? 'success' : 'info';
  return [parts.join(' · ') + ackTail(tailFacts), tone];
}

/** A control of the page: Enter on it belongs to the control, and "a" and "e"
 *  on it write nothing, as on Needs you (NeedsYou.tsx CONTROL). */
const ROW_KEY_CONTROL = 'a[href], button, summary, select, textarea, [role="button"]';
/** An open menu, dialog or list has its own keys. */
const ROW_KEY_POPUP = '[role="menu"], [role="dialog"], [role="listbox"]';
/** The modal dialogs on the page: the drawer, and what is open over it. */
const openDialogs = (): number => document.querySelectorAll('[role="dialog"][aria-modal="true"]').length;
/** The wait before the drawer reads the events of a group. */
const PEEK_READ_WAIT_MS = 300;
/** Why the Acknowledge of the drawer writes nothing. */
const PEEK_ACK_OFF = 'Every alert of this alert group is already acknowledged or on a case. A press writes nothing.';

export function Alerts() {
  const { paletteOpen, modalOpen } = useShell();
  const settingsLinks = useSettingsLinks();
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const [reloadKey, setReloadKey] = useState(0);
  // The escalates that got an answer. The record of the open drawer names the
  // cases of its alert, so the drawer reads it again.
  const [escalatesDone, setEscalatesDone] = useState(0);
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
  // `incomplete` says that the read of that window left out a cluster.
  const [widenedFrom, setWidenedFrom] = useState<{ range: string; incomplete: boolean } | null>(null);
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
  // The error of the newest read. useAsync drops the error of a failed poll,
  // and the line over the old rows then blamed the grid while soc-ai was down.
  const readError = useRef<unknown>(null);
  const gaps = useGridGaps(filterTime, customRange);
  const { data: queue, loading, error, lastUpdated, failCount, refetch } = useAsync(
    // links: the same-flow siblings and the case ids of each row (R2-I9,
    // R2-I2). Only this screen asks for them.
    async () => {
      try {
        const answer = await getAlerts({ ...alertQuery, links: true, includeMuted: showMuted || undefined });
        // The names of the machines are part of the rows (lib/hostNames). The
        // answer carries them. The read asks only for an address that it lacks.
        keepHostNames(answer.hosts);
        await hostNamesRead(
          answer.groups.flatMap((g) => {
            const flow = rowFlow(g, { filtered: !!filterQ });
            return [flow.src, flow.dst];
          }),
        );
        // The strip of the gaps stands above the rows (lib/noticeWait).
        await gaps.landed();
        return answer;
      } catch (e) {
        readError.current = e;
        throw e;
      }
    },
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
  // Under 1280 px the row folds the tags into the detection cell.
  const wideTable = useMediaQuery(WIDE_TABLE_QUERY);
  // Under 820 px the row is one column.
  const phone = !useMediaQuery(COLUMNS_QUERY);
  const tableRef = useRef<HTMLDivElement>(null);
  const tableOver = useOverflowsX(tableRef);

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
  const closeKeyHelp = useCallback(() => setKeyHelpOpen(false), []);
  // Per-row element refs so the focused row can be scrolled into view as focus
  // moves. Keyed by group id; stale keys are harmless (a WeakMap-ish plain map).
  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  // The row whose drawer is open, read on close. A getter so it resolves the
  // row element at close time: a reload can replace the element.
  const drawerRowKeyRef = useRef<string | null>(null);
  // The investigation of that row. Back and a link change the drawer with no
  // press on a row, and the key above then names the row of another drawer.
  const drawerRowIdRef = useRef<string | null>(null);
  // The row of the investigation that the drawer read, by its type and rule. A
  // link can name an older investigation, and no row holds its id (CI2-14).
  const [readRow, setReadRow] = useState<{ id: string; key: string } | null>(null);
  const onDrawerRead = useCallback((id: string, inv: Inv) => {
    const key = groupKey(drawerGroup(inv));
    setReadRow((was) => (was?.id === id && was.key === key ? was : { id, key }));
  }, []);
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
  // The acknowledges that have no answer yet, by group key, with the alerts of
  // each press. Two presses can be out at one time, and the band and the button
  // of the drawer follow each of them to its own answer.
  const [acksOut, setAcksOut] = useState<Record<string, number>>({});
  const acksOutTotals = Object.values(acksOut);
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
  /** The message of an acknowledge with an error for an answer. The answer of
   *  the server holds the cause, and the page dropped it (AL-08). */
  const showAckRefusal = (err: unknown, what: string) => {
    const refused = demoRefusal(err);
    if (refused) showAckMsg(refused, 'danger');
    else showAckMsg(ackRefusal(err, what), 'danger', gridDown(err) ? 'grid' : null);
  };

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
  const [triageStatus, setTriageStatus] = useState<AutoTriageStatus | null>(null);
  // True while the batch on screen is the header sweep over SWEEP_RANGE. A
  // selection names no window, so its lines say none.
  const [triageSweep, setTriageSweep] = useState(false);
  // True while the batch on screen started somewhere else: the page found it.
  const [triageFound, setTriageFound] = useState(false);
  // The status polls failed several times in a row.
  const [triageUnread, setTriageUnread] = useState(false);
  // The result of the last batch. It stays until Dismiss or the next start: it
  // was a toast of 6 s (panel 1.6.2, M3).
  const [triageResult, setTriageResult] = useState<string | null>(null);
  // The batch that the page watches. An answer of an earlier watch is stale.
  const watchRef = useRef(0);
  // True from a start, or from the batch that the page found, to its end.
  const batchRef = useRef(false);
  // The page looks for a batch in progress one time, at its first read.
  const lookedRef = useRef(false);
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

  const sweepCap = ackPauseRead.data?.max_targets ?? 0;

  // End the watch of a batch. `result` is the durable line, or null for none.
  const endBatch = (result: string | null) => {
    watchRef.current += 1;
    batchRef.current = false;
    if (triageTimer.current) clearInterval(triageTimer.current);
    if (!mountedRef.current) return;
    setTriageError((shown) => (shown === BATCH_ACTIVE ? null : shown));
    setTimeout(() => {
      // A new batch can start in this time, and the band is then its band.
      if (mountedRef.current && !batchRef.current) setTriaging(false);
    }, 900);
    setReloadKey((k) => k + 1); // pull in the verdicts the batch produced
    ackPauseRead.refetch(); // a batch can open or close the pause
    if (result) setTriageResult(result);
  };

  // Poll the status until the batch of `first` ends. `resultOf` gives the
  // durable line, or null for none. It gets no status when the counts are not
  // those of this batch: a plan that failed leaves the counts and the finish of
  // the batch before it, and a later batch can finish before the poll. One failed
  // poll ended the band while the server still worked, so the watch goes on.
  const watchBatch = (first: AutoTriageStatus, resultOf: (end: AutoTriageStatus | null) => string | null) => {
    const before = lastFinishOf(first);
    // The first status with the counts of this batch. A batch that still plans
    // has none, and the first status after its plan gives it.
    let own = batchPlans(first) ? null : first;
    watchRef.current += 1;
    const watch = watchRef.current;
    let misses = 0;
    if (triageTimer.current) clearInterval(triageTimer.current);
    triageTimer.current = setInterval(() => {
      getAutoTriageStatus()
        .then((s) => {
          if (!mountedRef.current || watchRef.current !== watch) return;
          misses = 0;
          setTriageUnread(false);
          const last = lastFinishOf(s);
          const finished = last !== null && last !== before;
          const same = !!own && sameBatch(own, s);
          if (!s.active || finished || (own && !same)) {
            // A new finish on an active status: the next batch has the slot.
            const end = own && same && finished && s.finished_at ? withPlanOf(s, own) : null;
            if (end && !s.active) setTriageStatus(end);
            endBatch(resultOf(end));
            return;
          }
          if (!own && !batchPlans(s)) own = s;
          setTriageStatus(s);
        })
        .catch(() => {
          if (!mountedRef.current || watchRef.current !== watch) return;
          misses += 1;
          if (misses >= POLL_MISSES) setTriageUnread(true);
        });
    }, 2000);
  };

  // Show the band of a batch. The band shows no count while the batch plans.
  const openBand = (kind: { sweep: boolean; found: boolean }, status: AutoTriageStatus | null) => {
    lookedRef.current = true;
    batchRef.current = true;
    setTriaging(true);
    setTriageSweep(kind.sweep);
    setTriageFound(kind.found);
    setTriageStatus(status);
    setTriageUnread(false);
  };

  // Pass alertIds to triage exactly that selection; omit for the global sweep.
  // minSeverity only applies to the global sweep (ignored when alertIds given).
  // onAccepted runs when the server took the batch, and on no refusal.
  const startTriage = (alertIds?: string[], minSeverity?: string, onAccepted?: () => void) => {
    const sweep = !alertIds?.length;
    if (batchRef.current) {
      // The buttons are off during a batch, and the palette is not. A second
      // start took the watch of the first batch, and its result was lost.
      setTriageDemo(null);
      setTriageError(BATCH_ACTIVE);
      return;
    }
    setTriageError(null);
    setTriageDemo(null);
    if (alertIds && alertIds.length > SELECTION_CAP) {
      // The server refuses the whole list, and its words name a field.
      const msg =
        `Bulk Investigate takes at most ${SELECTION_CAP} alerts. ` +
        `The selection holds ${alertIds.length.toLocaleString()}. Select fewer rows. Then press again.`;
      setTriageError(msg);
      toast({ message: msg, tone: 'danger' });
      return;
    }
    // The summary of a sweep names its window, because the list on screen can
    // show another one. The summary of a finished batch names it in its first
    // sentence, so only a note of the server takes the head.
    const scoped = (msg: string): string => (sweep ? `${SWEEP_HEAD}: ${msg}` : msg);
    openBand({ sweep, found: false }, null);
    setTriageResult(null);
    // The sweep names its window to the server. The server default is the
    // same 24 hours, and the words on the button come from the same constant.
    startAutoTriage(sweep ? { minSeverity, range: SWEEP_RANGE } : { alertIds })
      .then((s) => {
        // Landed after the analyst left: nothing to show, and no poll to start.
        if (!mountedRef.current) return;
        if (s.active && s.note === ALREADY_RUNNING) {
          // The scheduler or another analyst holds the one place. This press
          // started nothing, so it has no result, and the selection stays.
          setTriageError(OTHER_BATCH);
          openBand({ sweep: false, found: true }, s);
          watchBatch(s, () => {
            setTriageError((shown) => (shown === OTHER_BATCH ? OTHER_BATCH_ENDED : shown));
            return null;
          });
          return;
        }
        onAccepted?.();
        setTriageStatus(s);
        if (!s.active) {
          // nothing to hunt, or the batch already wrapped up — show why
          if (s.note) endBatch(scoped(s.note));
          else endBatch(s.total ? bulkInvestigateSummary(s, sweep) : scoped('Nothing to investigate'));
          return;
        }
        // Show the start note of the server at once: "soc-ai investigates 4
        // selected alerts. soc-ai skipped 2 alerts. They are already triaged or
        // in progress."
        if (s.note) showTriageMsg(s.note);
        // Refresh the list ~1.5 s after start so rows flip to "Triaging…"
        // before investigations have completed (the endBatch() bump handles verdicts).
        setTimeout(() => {
          if (mountedRef.current) setReloadKey((k) => k + 1);
        }, 1500);
        watchBatch(s, (end) => (end ? bulkInvestigateSummary(end, sweep) : RESULT_GONE));
      })
      .catch((err: unknown) => {
        if (!mountedRef.current) return;
        batchRef.current = false;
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

  // A batch that was in progress when the page opened: an analyst who left the
  // page and came back saw no band and no result. The page looks one time only,
  // so a scheduled sweep that starts later opens no band over the list.
  const firstTriageRead = ackPauseRead.data;
  useEffect(() => {
    if (lookedRef.current || !firstTriageRead) return;
    lookedRef.current = true;
    if (!firstTriageRead.active) return;
    openBand({ sweep: false, found: true }, firstTriageRead);
    watchBatch(firstTriageRead, (end) => end && bulkInvestigateSummary(end, null));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [firstTriageRead]);

  // A batch that still plans holds the severities and the counts of the batch
  // before it.
  const bandPlans = !!triageStatus && batchPlans(triageStatus);
  const bandStatus = bandPlans ? null : triageStatus;
  const bandNotes = [
    bandPlans ? BATCH_PLANS : '',
    // The reasons of the count "2 skipped" (AL-11).
    ...(bandStatus?.skipped ? triageSkipSentences(bandStatus) : []),
    triageSweep ? sweepCapSentence(sweepCap) : '',
    (triageSweep || triageFound) && triageStatus ? sweepGapSentence(triageStatus, triageFound) : '',
    triageUnread
      ? 'soc-ai did not answer the last status checks. The sweep can still be in progress. Status shows its state.'
      : '',
  ].filter(Boolean);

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
  // `rowKey` names the row of an Investigate. That press turns its button off,
  // so the focus is on no row when the answer comes, and no row holds the new
  // investigation before the next read (CI-32).
  const openDrawer = (id: string, rowKey?: string) => {
    // Remember the row the drawer belongs to, so Escape hands focus back to
    // it. A row opened by a key or a click on the row body has no focused
    // control, and focus used to land on BODY (fleet P13).
    const active = document.activeElement as HTMLElement | null;
    const fromRow = rowKey ?? active?.closest?.('[data-group-key]')?.getAttribute('data-group-key');
    // A re-run from inside the open drawer swaps the run and keeps the row.
    if (!drawerId || fromRow) {
      const byInv = groups?.find((g) => g.invId === id || g.lastAttempt?.id === id);
      drawerRowKeyRef.current = fromRow ?? focusedKey ?? (byInv ? groupKey(byInv) : null);
    } else {
      drawerRowKeyRef.current = drawerRowKey;
    }
    drawerRowIdRef.current = id;
    // The highlight goes with the press. It stayed on the row of the last key,
    // and the next j went on from there (AL-06).
    if (fromRow) setFocusedKey(fromRow);
    setStarting(null);
    setPeekKey(null);
    searchParams.set('drawer', id);
    setSearchParams(searchParams);
  };
  // Stable so AlertDrawer's poll-timer effect (dep: onComplete) doesn't reset
  // every parent re-render.
  // Read here, set below: the reads of the rows after a write in the drawer.
  const rereadRef = useRef<() => void>(() => {});
  const onDrawerComplete = useCallback(() => rereadRef.current(), []);

  // Session-local record of drawer-initiated group acks (group key → epoch
  // ms). The ES agg lags a fresh ack by seconds-to-minutes, so hide the group
  // optimistically; a group whose latest event postdates the ack re-surfaces.
  // The answer of the ack does not say that a cluster was left out. A read of
  // the list near the press says it, and then the ack hides no row.
  const [optimisticAcked, setOptimisticAcked] = useState<Record<string, number>>({});
  const listIncomplete = useRef(false);
  listIncomplete.current = !!queue?.incomplete;
  useEffect(() => {
    if (queue?.incomplete) setOptimisticAcked((m) => (Object.keys(m).length ? {} : m));
  }, [queue]);
  const onDrawerAcked = useCallback((name: string, kind: AlertGroup['kind']) => {
    if (!listIncomplete.current) setOptimisticAcked((m) => ({ ...m, [groupKey({ kind, name })]: Date.now() }));
    rereadRef.current();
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
      openDrawer(report, groupKey(g));
      return;
    }
    clearStartFailed(g);
    setStarting(g);
    startHunt(g.id)
      .then((invId) => openDrawer(invId, groupKey(g)))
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
      openDrawer(ev.invId, groupKey(g));
      return;
    }
    if (!ev.id) {
      hunt(g);
      return;
    }
    clearStartFailed(g);
    setStarting(g);
    startHunt(ev.id)
      .then((invId) => openDrawer(invId, groupKey(g)))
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
      .then((invId) => openDrawer(invId, groupKey(g)))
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
  // The groups of the last Acknowledge of the bar, as the page held them at the
  // press. The analyst can select other rows while a long press works (AL-07).
  const barAck = useRef<{ groups: AlertGroup[]; queryKey: string } | null>(null);
  const queryKeyNow = useRef(queryKey);
  queryKeyNow.current = queryKey;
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

  // The question before an acknowledge of a true positive, or of more than
  // 20 groups. An acknowledge has no undo, and testers acknowledged a true
  // positive that nobody chose (panel 1.6.2, F1). Each other acknowledge
  // writes on one press.
  const [ackAsk, setAckAsk] = useState<AckAsk | null>(null);
  /** The Acknowledge of events: one row, or the loose events of the bar. */
  const askSomeEvents = (ids: string[], write: () => void) => {
    const picked = new Set(ids);
    const threats = Object.values(groupEvents)
      .flat()
      .filter((ev) => ev.id && picked.has(ev.id) && ev.verdict === 'true_positive').length;
    if (threats === 0 || actionsClosed(demo)) return write();
    const what = plural(ids.length, 'event');
    setAckAsk({
      title: 'Acknowledge a true positive',
      text:
        ids.length === 1
          ? 'The press acknowledges 1 event. The event has a true positive verdict.'
          : `The press acknowledges ${what}. ${plural(threats, 'event')} ${threats === 1 ? 'has' : 'have'} a true positive verdict.`,
      go: write,
    });
  };

  /** Acknowledge events by id: the Ack of one row, or the loose events of the
   *  bulk bar. The answer is always said. The client dropped it, so a 200
   *  with failures said nothing (R2-D7). The server takes at most ACK_CAP ids,
   *  so a larger selection goes in more than one press. `what` names the
   *  events in the message of a refusal. */
  const ackSomeEvents = async (ids: string[], what = 'the selected events'): Promise<void> => {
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
            (selected ? ` The ${batch.length === 1 ? 'event stays' : 'events stay'} selected.` : ''),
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
      showAckRefusal(err, what);
    }
  };

  // Groups with an escalate in flight. The ack has its strip in the activity
  // slot; an escalate had nothing, so a slow one read as a dead key press.
  const [escalating, setEscalating] = useState<Record<string, string>>({});
  // Rows whose owner change is in flight: the button shows a spinner and
  // takes no second press.
  const [ownerPending, setOwnerPending] = useState<Record<string, boolean>>({});

  // Acknowledge a single group (keyboard `a`) — reuses the same ackGroup write
  // path + ack strip as the bulk bar, scoped to one detection.
  //
  // One press writes a group one time. The row stays in the list until a read
  // of the grid shows the change, and a second press wrote it again. A write
  // that failed, left alerts open or got no answer opens the key again, and so
  // does a new alert of the group. `shown` marks a write that a read showed: a
  // later read with open alerts means that somebody opened them again.
  const keyAcks = useRef(new Map<string, { out: boolean; row: string; shown?: boolean }>());
  const ackRowOf = (g: AlertGroup) => `${g.id}|${g.count}`;
  useEffect(() => {
    if (!groups) return;
    const listed = new Map(groups.map((g) => [groupKey(g), g]));
    for (const [gk, a] of keyAcks.current) {
      if (a.out) continue;
      const g = listed.get(gk);
      const acked = g?.ackedCount ?? null; // null: this read cannot state it
      if (!g || (a.shown && acked !== null && acked < g.count)) keyAcks.current.delete(gk);
      else if (acked !== null && acked >= g.count) a.shown = true;
    }
  }, [groups]);
  // Set below, and read when a write answers: the events on screen then count.
  const unselectRef = useRef<(g: AlertGroup) => void>(() => {});
  const ackOneGroup = (g: AlertGroup, sure = false) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
    const gk = groupKey(g);
    const prior = keyAcks.current.get(gk);
    if (prior?.out) return; // the activity strip shows the write
    if (prior?.row === ackRowOf(g)) { showAckMsg(`soc-ai already acknowledged ${g.name}.`, 'info'); return; }
    const plan = pressPlan([g], [g], ACK_CAP);
    if (!sure && ackAsksFirst(g)) {
      // A read that left out a cluster gives no count of the write.
      const n = queue?.incomplete || !plan?.press ? 'the alerts' : `${plan.upTo ? 'at most ' : ''}${plural(plan.press, 'alert')}`;
      const owner = otherOwner(g, me);
      setAckAsk({
        title: 'Acknowledge a true positive',
        text: `The press acknowledges ${n} of ${g.name}. ${ackReason(g)}${ownedSentence(1, owner ? [owner] : [])}`,
        go: () => ackOneGroup(g, true),
      });
      return;
    }
    keyAcks.current.set(gk, { out: true, row: ackRowOf(g) });
    setAcksOut((m) => ({ ...m, [gk]: plan?.press ?? g.count ?? 0 }));
    markAck([[g, 'pending']]);
    ackGroup(g, alertQuery)
      .then((r) => {
        const state = ackMarkState(r);
        if (state === 'done') {
          keyAcks.current.set(gk, { out: false, row: ackRowOf(g) });
          unselectRef.current(g);
        } else keyAcks.current.delete(gk);
        markAck([[g, state, r]]);
        showAckMsg(ackMessage(r, g.name, { unhidable: g.ackedCount === null }), ackTone(r), r.failed_cause ?? null);
        setReloadKey((k) => k + 1);
        // The drawer of the group states which of its events are acknowledged.
        if (peekRef.current === gk) rereadEventsRef.current();
      })
      .catch((err: unknown) => {
        keyAcks.current.delete(gk);
        // A write the console stopped waiting for keeps its mark until the
        // poll shows it landed. A refusal leaves no mark.
        if (isRequestTimeout(err)) noteTimedOut(g, 'ack', err);
        else {
          markAck([[g, null]]);
          showAckRefusal(err, `the alerts of ${g.name}`);
        }
      })
      .finally(() => setAcksOut((m) => Object.fromEntries(Object.entries(m).filter(([k]) => k !== gk))));
  };

  // Escalate groups to Security Onion cases: keyboard `e`, the bulk bar and
  // the drawer. The toast names each case and links it when the server can
  // build the console URL.
  // The confirm stated the count of alerts of each group. The write has no
  // undo, so the press takes no more than that count. `stated` gives no
  // count for a group whose count the confirm did not know.
  const escalateGroups = (
    targets: GroupRef[],
    query: AlertQuery,
    stated: (g: GroupRef) => number | undefined,
  ) => {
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
        fresh.map((g) => escalateGroup(g, query, undefined, stated(g)).finally(() => settle(g))),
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
        if (answers.some((a) => a.status === 'fulfilled')) {
          setReloadKey((k) => k + 1);
          setEscalatesDone((k) => k + 1);
        }
      });
      return;
    }
    fresh.forEach((g) => {
      escalateGroup(g, query, undefined, stated(g))
        .then((r) => {
          toast({
            message: withCaseNote(escalateMessage(r, g.name, { links: true }), r.failed === 0 && !escalateWroteNothing(r)),
            // A press that opened no case wears no success check (R2-D15).
            tone: r.failed > 0 ? 'danger' : escalateWroteNothing(r) ? 'info' : 'success',
            links: escalateLinks(r),
            ...(r.failed > 0 && r.failed_cause ? statusAction : {}),
            // A case id is something to copy; do not take it away at 6 s.
            duration: escalateNamesCase(r) ? 0 : undefined,
          });
          setReloadKey((k) => k + 1);
          setEscalatesDone((k) => k + 1);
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
  // Every escalate asks first, with the count of alerts it takes (dogfood
  // 2026-10-06, investigation S2). The server opens one case for each rule
  // and machine pair (panel 1.6.2, M8). The key `e`, the bulk bar and the drawer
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
  // The plan of an escalate from the rows of the page. The rows of a read that
  // left out a cluster are a minimum, and the write reaches the whole grid, so
  // they give no plan (panel 1.6.2, F4).
  const escalatePlanOf = (targets: GroupRef[]): PressPlan | null =>
    queue?.incomplete ? null : pressPlan(targets, groups ?? [], ESCALATE_CAP);
  // The plan of the press on confirm.
  const escalateAskPlan =
    escalateAsk && JSON.stringify(escalateAsk.query) === queryKey
      ? escalatePlanOf(escalateAsk.targets)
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
    readGroupEvents(g, alertQuery, { size: EVENTS_PAGE_SIZE, offset: 0 })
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
    readGroupEvents(g, alertQuery, { size: EVENTS_PAGE_SIZE, offset })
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

  // A write in the drawer changes the row behind it. The poll stops while the
  // drawer is open, and the events of a group were read one time only, so both
  // kept the old verdict (panel 1.6.2, F9). The old rows stay until the answer
  // lands. A group that is closed and holds no ticked event reads its events
  // again when it opens.
  //
  // A case write with no answer calls this each 2.5 s. The list and the events
  // each have one read out at a time, and one more after it. On a slow grid,
  // stacked reads take all the connections of the browser (lib/useAsync.ts).
  const listAgain = useRef(false);
  const rereadAfterWrite = () => {
    if (loading) listAgain.current = true;
    else setReloadKey((k) => k + 1);
    rereadEvents();
  };
  useEffect(() => {
    if (loading || !listAgain.current) return;
    listAgain.current = false;
    setReloadKey((k) => k + 1);
  }, [loading]);
  // The group that the drawer shows with its events.
  const peekRef = useRef<string | null>(null);
  const reread = useRef({ out: false, again: false });
  // A page that was on its way during the write can hold the old verdict.
  const pagesOut = [eventsLoading, eventsLoadingMore].some((m) => Object.values(m).some(Boolean));
  const pagesAgain = useRef(false);
  const rereadEvents = () => {
    if (pagesOut) pagesAgain.current = true;
    if (reread.current.out) {
      reread.current.again = true;
      return;
    }
    const epoch = eventsEpoch.current;
    const stale: string[] = [];
    const reads: Promise<void>[] = [];
    for (const [gk, old] of Object.entries(groupEvents)) {
      const g = groups?.find((x) => groupKey(x) === gk);
      if (!g || (!expanded[gk] && peekRef.current !== gk && !old.some((ev) => ev.id && selEvents[ev.id]))) {
        stale.push(gk);
        continue;
      }
      // Whole pages, so a full answer means that more events can exist.
      const want = Math.max(1, Math.ceil(old.length / EVENTS_PAGE_SIZE)) * EVENTS_PAGE_SIZE;
      const parts: Promise<AlertEvent[]>[] = [];
      for (let offset = 0; offset < want; offset += EVENTS_READ_MAX) {
        parts.push(readGroupEvents(g, alertQuery, { size: Math.min(EVENTS_READ_MAX, want - offset), offset }));
      }
      reads.push(
        Promise.all(parts).then((answers) => {
          if (epoch !== eventsEpoch.current) return;
          const evs = answers.flat();
          setGroupEvents((s) => {
            // A "Load more" that landed in between keeps its page.
            const now = s[gk] ?? [];
            return { ...s, [gk]: now.length > old.length ? [...evs, ...now.slice(old.length)] : evs };
          });
          setEventsMore((s) => ({ ...s, [gk]: evs.length >= want }));
          // An event that left the list takes its tick with it.
          const left = new Set(evs.map((ev) => ev.id));
          const gone = old.flatMap((ev) => (ev.id && !left.has(ev.id) ? [ev.id] : []));
          if (gone.length) setSelEvents((s) => Object.fromEntries(Object.entries(s).filter(([id]) => !gone.includes(id))));
        }),
      );
    }
    if (stale.length) {
      setGroupEvents((s) => Object.fromEntries(Object.entries(s).filter(([gk]) => !stale.includes(gk))));
    }
    if (!reads.length) return;
    reread.current.out = true;
    void Promise.allSettled(reads).then(() => {
      const again = reread.current.again;
      reread.current = { out: false, again: false };
      if (again && mountedRef.current) rereadEventsRef.current();
    });
  };
  rereadRef.current = rereadAfterWrite;
  // The read after a read needs the events of the last render.
  const rereadEventsRef = useRef(rereadEvents);
  rereadEventsRef.current = rereadEvents;
  useEffect(() => {
    if (pagesOut || !pagesAgain.current) return;
    pagesAgain.current = false;
    rereadEventsRef.current();
  }, [pagesOut]);

  const ownerOf = (g: AlertGroup) => g.owner ?? '';

  // ── E2.3 triage-state actions ──────────────────────────────────────────
  // Each reuses the one /alerts/assign endpoint (assignAlert), then refreshes
  // the list so the chip/owner update. Assign-to-me and release both change
  // ownership; mark-in-review / mark-done only move the state on an owned rule.
  // Demo blocks every /alerts/assign write; the note lands on the shared ack strip.
  // One press assigns or releases. Each press reports its outcome in a toast
  // and holds its button until the write answers, so a
  // slow grid does not read as a click that did nothing (RL9).
  // A press on the mark of another person asks first, with the name and the
  // time of the owner (P-09). `sure` is the owner that the analyst said yes
  // to. The server refuses the press when the owner is another person by now,
  // and the question then comes again with the present owner.
  const showOwnerNow = (g: AlertGroup, owner: string | null) =>
    showAckMsg(owner ? `You own ${g.name} now. The press changed nothing.` : `Nobody owns ${g.name} now.`, 'info');
  const changeOwner = (g: AlertGroup, kind: OwnerPress, sure?: string) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; }
    const gk = groupKey(g);
    if (ownerPending[gk]) return;
    const ask = (owner: string, at: string | null | undefined) =>
      setAckAsk({ ...ownerAsk(kind, g.name, owner, at), go: () => changeOwner(g, kind, owner) });
    if (sure === undefined && g.owner && g.owner !== me) {
      ask(g.owner, g.ownedAt);
      return;
    }
    const expected = sure ?? g.owner ?? null;
    setOwnerPending((m) => ({ ...m, [gk]: true }));
    (kind === 'release' ? assignAlert(g.name, true, undefined, expected) : takeGroup(g.name, expected))
      .then(() => {
        showAckMsg(kind === 'release' ? `Released ${g.name}.` : `Assigned ${g.name} to you.`);
        setReloadKey((k) => k + 1);
      })
      .catch((err: unknown) => {
        const now = ownerDiffers(err);
        if (now) {
          setReloadKey((k) => k + 1);
          if (now.owner && now.owner !== me) ask(now.owner, now.ownedAt);
          else showOwnerNow(g, now.owner);
        } else if (isRequestTimeout(err)) noteTimedOut(g, kind, err);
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
  // The bulk take. It states how many groups belong to a colleague and asks
  // one time (P-09). A group whose owner changed after the read of the page
  // keeps its owner and stays selected, and the message names that owner.
  const takeGroups = (targets: AlertGroup[]) => {
    const n = targets.length;
    // allSettled: a single assign failing must not silently drop the rest.
    // Keep failed groups selected so the analyst can retry them.
    void Promise.allSettled(targets.map((g) => takeGroup(g.name, g.owner ?? null))).then((outcomes) => {
      const failedIds: string[] = [];
      const changed: string[] = [];
      let timedOut = 0;
      outcomes.forEach((o, i) => {
        if (o.status === 'fulfilled') return;
        if (isRequestTimeout(o.reason)) {
          timedOut += 1;
          noteTimedOut(targets[i], 'assign', o.reason);
          return;
        }
        const now = ownerDiffers(o.reason);
        // The press of another window gave the group to this person.
        if (now?.owner && now.owner === me) return;
        failedIds.push(groupKey(targets[i]));
        if (now?.owner) changed.push(ownsSince(now.owner, targets[i].name, now.ownedAt));
      });
      const ok = n - failedIds.length - timedOut;
      sel.select(failedIds);
      dropEventsOutside(targets, failedIds);
      if (failedIds.length) {
        const owned = changed.length ? ` ${changed.join('. ')}.` : '';
        showAckMsg(`Assigned ${ok} of ${plural(n, 'alert group')} · ${failedIds.length} failed.${owned} The failed alert groups stay selected. Select Assign to me to try again.`, 'danger');
      } else if (ok > 0) {
        showAckMsg(`Assigned ${plural(ok, 'alert group')} to you`);
      }
      setReloadKey((k) => k + 1);
    });
  };
  const assignSelected = () => {
    if (!selectedGroups.length) return;
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; } // demo: no doomed write
    const targets = selectedGroups;
    const ask = bulkOwnerAsk(targets, me);
    if (ask) setAckAsk({ ...ask, go: () => takeGroups(targets) });
    else takeGroups(targets);
  };
  // Review and Done name the owner that the page shows, as a take and a release
  // do. `sure` is the owner that the analyst said yes to.
  const setTriage = (g: AlertGroup, state: TriageState, sure?: string) => {
    const blocked = actionsClosed(demo);
    if (blocked) { showAckMsg(blocked); return; }
    assignAlert(g.name, false, state, sure ?? g.owner ?? null)
      .then(() => setReloadKey((k) => k + 1))
      .catch((err: unknown) => {
        const now = ownerDiffers(err);
        if (!now) {
          showAckMsg(demoRefusal(err) ?? `Could not update ${g.name}`, 'danger');
          return;
        }
        setReloadKey((k) => k + 1);
        const { owner } = now;
        if (owner && owner !== me) {
          setAckAsk({ ...stateAsk(state, g.name, owner, now.ownedAt), go: () => setTriage(g, state, owner) });
        } else showOwnerNow(g, owner);
      });
  };

  // The Verdict filter carries a synthetic 'pipeline_error' value (E1.2): a
  // fallback group matches it regardless of its (needs_more_info) verdict, and —
  // since the chip REPLACES the NMI pill — a fallback group is NOT matched by
  // selecting 'needs_more_info' alone. It matches 'untriaged'.
  // A group matches the verdict it counts under on the Dashboard breakdown,
  // so the tile that opens this list and the list hold the same groups.
  const matchesVerdict = (g: AlertGroup): boolean => {
    if (!filterVerdicts.length) return true;
    if (filterVerdicts.includes('pipeline_error') && g.fallback) return true;
    // A pipeline error reached no verdict, so it is untriaged work: the chart
    // over the list and the count of Needs you hold it there too (M24).
    return filterVerdicts.includes(groupOutcome(g) ?? 'untriaged');
  };
  // Every facet the analyst set EXCEPT the preset itself. The count of the
  // muted rules and the read of a wider window use the same facets. `read` is
  // the read that gave the rows.
  const facet = (rows: AlertGroup[], read: Pick<AlertQueue, 'incomplete'> | null | undefined, range = filterTime): AlertGroup[] =>
    hideOptimisticallyAcked(rows, optimisticAcked, hideAcked, {
      from: rangeBounds(range, customRange).from,
      incomplete: !!read?.incomplete,
    })
      .filter((g) => !filterSevs.length || filterSevs.includes(g.sev))
      .filter(matchesVerdict);
  const faceted = useMemo(
    () => facet(groups ?? [], queue),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [queue, filterSevs, filterVerdicts, optimisticAcked, hideAcked, filterTime, customRange],
  );
  const visible = useMemo(
    () =>
      faceted
        .filter((g) => matchView(g, view, me))
        .sort((a, b) => cmpGroups(a, b, sort.key, sort.dir)),
    [faceted, view, me, sort],
  );
  // The rule names that stand on two rows, one for each type of detection.
  const repeatedNames = useMemo(() => {
    const names = visible.map((g) => g.name);
    return new Set(names.filter((n, i) => names.indexOf(n) !== i));
  }, [visible]);
  // A list with a campaign chip gives the tags column the width of the chip
  // on one line (review round 3, T5).
  const campaignTags = wideTable && visible.some((g) => !!rowCampaign(g));
  // A list with no tag gives the width of the column to the name. The detector is
  // in the open row (P-14), so the column was often empty.
  const tagsColumn = wideTable && visible.some((g) => rowHasTags(g, repeatedNames.has(g.name)));
  const grid = phone
    ? GRID_PHONE
    : !wideTable
      ? GRID_NARROW
      : !tagsColumn
        ? gridOf('')
        : campaignTags
          ? gridOf(ALERT_TAGS_COLUMN_CAMPAIGN)
          : GRID;
  const gridMinWidth = phone
    ? undefined
    : !wideTable
      ? GRID_NARROW_MIN_WIDTH
      : !tagsColumn
        ? GRID_MIN_WIDTH - TAGS_WIDTH
        : GRID_MIN_WIDTH + (campaignTags ? TAGS_EXTRA : 0);
  // The muted rules that the list hides, counted through the same facets and
  // the same tab as the rows. The server counts the muted rules of the whole
  // window. A count from there named a rule that this view shows with no mute
  // either, and "Show the muted rules" then showed no row.
  const mutedHidden = useMemo(
    () =>
      new Set(
        facet(queue?.mutedGroups ?? [], queue)
          .filter((g) => matchView(g, view, me))
          .map((g) => g.name),
      ).size,
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [queue, filterSevs, filterVerdicts, optimisticAcked, hideAcked, filterTime, customRange, view, me],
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
  const peekGk = peekGroup ? groupKey(peekGroup) : null;
  peekRef.current = peekGk;
  // The drawer closed when its row left the list, and the key stayed. The
  // group then opened the drawer again on a later poll, with no press.
  useEffect(() => {
    if (groups && peekKey && !peekGk) setPeekKey(null);
  }, [groups, peekKey, peekGk]);
  // The drawer reads the events of its group. A fast walk with j passes groups
  // that nobody reads, so the read waits. A filter change drops the pages of
  // the earlier filter, and the read follows it.
  const readPeek = useRef(() => {});
  readPeek.current = () => {
    if (peekGroup) fetchFirstPage(peekGroup);
  };
  const peekUnread =
    !!peekGk && !peekGroup?.invId && !groupEvents[peekGk] && !eventsLoading[peekGk] && !eventsError[peekGk];
  useEffect(() => {
    if (!peekUnread) return;
    const t = setTimeout(() => readPeek.current(), PEEK_READ_WAIT_MS);
    return () => clearTimeout(t);
  }, [peekUnread, peekGk, queryKey]);
  // The list shows a write on the group: a count of handled alerts changed, or
  // handled alerts left the list. The lines then read their state again. The
  // read after the answer can be older than the index of the grid.
  const peekCounts = useRef<{ gk: string; acked: number; onCase: number; count: number } | null>(null);
  useEffect(() => {
    const was = peekCounts.current;
    const now = peekGroup && {
      gk: groupKey(peekGroup),
      acked: peekGroup.ackedCount ?? 0,
      onCase: peekGroup.escalatedCount ?? 0,
      count: peekGroup.count,
    };
    peekCounts.current = now;
    if (!was || !now || was.gk !== now.gk) return;
    if (was.acked !== now.acked || was.onCase !== now.onCase || now.count < was.count) rereadEventsRef.current();
  }, [peekGroup]);
  // The Acknowledge of the drawer, and its key a.
  const peekAck: PeekAck | undefined = peekGroup
    ? {
        // The rows of an incomplete read are a minimum, and the write reaches
        // the whole grid, so they give no count (panel 1.6.2, F4).
        plan: queue?.incomplete ? null : pressPlan([peekGroup], [peekGroup], ACK_CAP),
        mark: groupAck[groupKey(peekGroup)] && {
          ...groupAck[groupKey(peekGroup)],
          wrote: wroteNow(groupAck[groupKey(peekGroup)].wrote, peekGroup),
        },
        out: groupKey(peekGroup) in acksOut,
        onAck: () => ackOneGroup(peekGroup),
      }
    : undefined;
  const drawerRowKey =
    (drawerRowIdRef.current === drawerId ? drawerRowKeyRef.current : null) ??
    (readRow?.id === drawerId ? readRow.key : null);
  const walkIndex = peekGroup
    ? visible.indexOf(peekGroup)
    : drawerId
      ? drawerRowIndex(visible, drawerId, drawerRowKey)
      : -1;
  // The alert group of the drawer, for the lines about who acted on it. A filter,
  // a view or a mute can hide its row, and the list read holds it all the same.
  const readGroups = queue ? [...queue.groups, ...(queue.mutedGroups ?? [])] : [];
  const whoRow =
    walkIndex >= 0
      ? visible[walkIndex]
      : drawerId
        ? (readGroups[drawerRowIndex(readGroups, drawerId, drawerRowKey)] ?? null)
        : null;
  // The order of the list while it held the row of the drawer. An acknowledge
  // takes the row out, and Previous and Next go on from its place (AL2-10).
  const walkOrder = useRef<{ key: string; keys: string[] } | null>(null);
  useEffect(() => {
    if (!drawerId || walkIndex < 0) return;
    const keys = visible.map(groupKey);
    drawerRowKeyRef.current = keys[walkIndex];
    drawerRowIdRef.current = drawerId;
    walkOrder.current = { key: keys[walkIndex], keys };
  }, [drawerId, visible, walkIndex]);
  const leftOrder =
    drawerId && groups && walkIndex < 0 && drawerRowKey && walkOrder.current?.key === drawerRowKey
      ? walkOrder.current.keys
      : null;
  const walk = leftOrder && drawerRowKey ? rowWalkFrom(visible, leftOrder, drawerRowKey) : rowWalk(visible, walkIndex);
  // Before the read of the investigation, its row is not known.
  const walkNote = leftOrder ? ROW_LEFT : groups && walkIndex < 0 && readRow?.id === drawerId ? ROW_ABSENT : null;
  const openRow = (g: AlertGroup | null) => {
    if (!g) return;
    const key = groupKey(g);
    drawerRowKeyRef.current = key;
    setFocusedKey(key);
    const invId = g.invId ? reportRunId(g) ?? g.invId : null;
    if (invId) {
      setPeekKey(null);
      // The row by its key: the focus is in the drawer, and the highlight of
      // this render is on the row before. Next then opened that row again.
      openDrawer(invId, key);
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
  // are the drawer's own. The key a acknowledges a group with no investigation,
  // as it does on its row (panel 1.6.2, M21).
  //
  // The page chords are off in a drawer (shell/pageKeys.ts), so the a of
  // "g a" comes here. It must not write, after any pause.
  const goHeld = useRef(false);
  useEffect(() => {
    if (!drawerId && !peekGroup) return;
    goHeld.current = false;
    const endGo = () => {
      goHeld.current = false;
    };
    window.addEventListener('pointerdown', endGo, true);
    return () => window.removeEventListener('pointerdown', endGo, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawerId, peekGk]);
  useEffect(() => {
    if (!drawerId && !peekGroup) return;
    const onKey = (e: KeyboardEvent) => {
      const afterGo = goHeld.current;
      goHeld.current = false;
      if (escalateAsk || ackAsk || paletteOpen || e.metaKey || e.ctrlKey || e.altKey) return;
      if (isEditableTarget(e.target as HTMLElement | null)) return;
      // A document or a confirm over the drawer has its own keys. j changed the
      // group behind an open document.
      if (openDialogs() > 1) return;
      goHeld.current = e.key === 'g' && !e.shiftKey;
      if (e.key === 'a') {
        if (!peekAck || peekGroup?.invId || afterGo || e.repeat || e.defaultPrevented) return;
        e.preventDefault();
        if (peekAck.out) return; // the button and the band show the write
        if (ackButtonOffReason(peekAck.plan)) showAckMsg(PEEK_ACK_OFF, 'info');
        else peekAck.onAck();
        return;
      }
      const forward = e.key === 'j' || e.key === 'ArrowDown';
      const back = e.key === 'k' || e.key === 'ArrowUp';
      if (!forward && !back) return;
      const target = forward ? walk.next : walk.prev;
      if (!target) return;
      e.preventDefault();
      openRow(target);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // No list of dependencies: the key writes under the filter, the plan and
    // the mark of this render.
  });
  // Escape over a document in the drawer closes the document. Both drawers
  // listen on the window, so the one key closed the two. The count of open
  // dialogs is read before each of them acts on the key.
  const keyOverDialog = useRef(false);
  useEffect(() => {
    const before = () => {
      keyOverDialog.current = openDialogs() > 1;
      if (keyOverDialog.current) setTimeout(() => (keyOverDialog.current = false), 0);
    };
    window.addEventListener('keydown', before, true);
    return () => window.removeEventListener('keydown', before, true);
  }, []);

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
    /** The read left out a cluster, so the count is a minimum. */
    atLeast?: boolean;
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
        const count = facet(found.groups, found, wider).filter((g) => matchView(g, view, me)).length;
        if (count > 0) {
          if (landing && !windowChosen.current) {
            setWidenedFrom({ range: DEFAULT_RANGE, incomplete: !!queue?.incomplete });
            setFilterTime(wider);
          } else {
            setWiderOffer({ key, range: wider, count, atLeast: !!found.incomplete });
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
  // The listener of the keys keeps an older render, so it reads the selection here.
  const selNow = useRef(sel);
  selNow.current = sel;
  const allSelected = sel.allVisibleSelected;
  // Resolve the focused row from its stable key (see focusedKey). -1 when the
  // key is null or the row is no longer visible — the keyboard layer then no-ops
  // its row actions gracefully.
  const focusedIndex = focusedKey ? visible.findIndex((g) => groupKey(g) === focusedKey) : -1;
  // The order of the rows while the highlighted row was in the list. j and k
  // go on from its place after it left (lib/rowResume.ts).
  const focusOrder = useRef<string[]>([]);
  useEffect(() => {
    if (focusedIndex >= 0) focusOrder.current = visible.map(groupKey);
  }, [visible, focusedIndex]);

  // ---- keyboard-first triage (E2.5): global handler -----------------------
  // (No clamp effect needed: focusedIndex is derived from focusedKey each render,
  // so a vanished or re-sorted focused row is reconciled automatically.)

  // A list that opens with a drawer in its address takes the row of the
  // drawer as its keyboard position: Back from the investigation page, or a
  // shared link. The position stays after the drawer closes, so j goes to
  // the next row. After a Back, j marked row 1 (review 2026-12-06,
  // triage-y1).
  useEffect(() => {
    if (!drawerId || focusedKey || walkIndex < 0) return;
    setFocusedKey(groupKey(visible[walkIndex]));
  }, [drawerId, visible, focusedKey, walkIndex]);

  // Scroll the keyboard-focused row into view as focus moves.
  useEffect(() => {
    if (focusedIndex < 0) return;
    const g = visible[focusedIndex];
    if (!g) return;
    rowRefs.current[groupKey(g)]?.scrollIntoView({ block: 'nearest' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedIndex]);

  /** The line of the highlighted row, without its open events. */
  const highlightedLine = () => (focusedKey ? rowRefs.current[focusedKey]?.firstElementChild ?? null : null);
  // The key x opens the bar, and the page then ends above it. At 390 px the
  // verdict of the selected row went under the bar (WK-03). The row stays in
  // view while the bar changes its height, until the analyst scrolls or
  // presses the pointer. j and k hold the new row in the same way: the bar gets
  // its last height when the server answers, after the next key. A tick of the
  // pointer holds no row: a row that moves under the pointer takes the second
  // click on another control.
  const barHeight = useSelectionBarHeight();
  const rowHeld = useRef(false);
  const [holds, setHolds] = useState(0);
  const holdRow = () => {
    rowHeld.current = true;
    setHolds((n) => n + 1);
  };
  useEffect(() => {
    if (rowHeld.current) highlightedLine()?.scrollIntoView({ block: 'nearest' });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [barHeight, holds]);
  // A message that stays takes a band from the end of the page, and the row of
  // the failed write went out of view under it (AL-09, decision D-04). The row
  // comes back when it was in view before the band opened.
  const bandHeight = useToastBandHeight();
  const lastBand = useRef(0);
  /** Bring the highlighted row back when it was in view before the page lost,
   *  or the rows gained, `grew` px. True when the row was in view. */
  const bringBack = (grew: number): boolean => {
    const line = highlightedLine();
    const page = line?.closest('main');
    if (grew <= 0 || !line || !page) return false;
    const row = line.getBoundingClientRect();
    const view = page.getBoundingClientRect();
    if (row.top >= view.bottom + grew || row.bottom <= view.top) return false;
    line.scrollIntoView({ block: 'nearest' });
    return true;
  };
  useEffect(() => {
    const grew = bandHeight - lastBand.current;
    lastBand.current = bandHeight;
    // The bar can still get higher after the message.
    if (bringBack(grew)) rowHeld.current = true;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [bandHeight]);
  // The names of the hosts land after the rows and add a line to each row. The
  // end of the highlighted row then went 18 px under the end of the page. A row
  // that is held stays in view while the content of the page grows.
  const lastContent = useRef(0);
  useEffect(() => {
    const content = pageScrollRef.current;
    if (!content || !focusedKey || typeof ResizeObserver === 'undefined') return;
    lastContent.current = content.offsetHeight;
    const observer = new ResizeObserver(() => {
      const grew = content.offsetHeight - lastContent.current;
      lastContent.current = content.offsetHeight;
      if (rowHeld.current) bringBack(grew);
    });
    observer.observe(content);
    return () => observer.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusedKey]);
  useEffect(() => {
    // A key that scrolls the page or moves the focus ends the hold. The other
    // keys leave the page where it is.
    const free = (e: Event) => {
      if (e instanceof KeyboardEvent && !['PageUp', 'PageDown', 'Home', 'End', ' ', 'Tab'].includes(e.key)) return;
      rowHeld.current = false;
    };
    const events = ['wheel', 'touchmove', 'pointerdown', 'keydown'] as const;
    events.forEach((name) => window.addEventListener(name, free, { capture: true, passive: true }));
    return () => events.forEach((name) => window.removeEventListener(name, free, { capture: true }));
  }, []);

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
      // The two confirms are modal surfaces too. Their own handler owns Esc.
      if (escalateAsk || ackAsk) return;
      // A key that a menu or another layer handled is theirs.
      if (e.defaultPrevented && !keyHelpOpen) return;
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
      const target = e.target instanceof Element ? e.target : null;
      const sheetKey = action.kind === 'open-help' || action.kind === 'close-help';
      // ArrowDown in an open menu moves in the menu.
      if (!sheetKey && target?.closest(ROW_KEY_POPUP)) return;
      // A key inside another row than the highlighted row acts on no row. j
      // and k still move the highlight. The highlighted row can be out of
      // view: i on the arrow of row 2 started an investigation of row 1.
      const targetRow = target?.closest('[data-group-key]');
      if (!sheetKey && action.kind !== 'move' && targetRow && g && targetRow !== rowRefs.current[groupKey(g)]) return;
      // Enter on a control belongs to the control. With a highlighted row,
      // Enter on Clear of the bulk bar opened the drawer of the row and did
      // not press Clear (review of the bar 2026-12-19, finding 8). "a" and
      // "e" write to Security Onion, so they act on no control outside the
      // highlighted row. x, o and i write nothing to Security Onion, and a
      // button does nothing with a letter, so they act from any control
      // (panel 1.6.2, M5).
      // o and Enter share one action, so the key tells them apart.
      if (e.key === 'Enter' || action.kind === 'ack' || action.kind === 'escalate') {
        const control = target?.closest(ROW_KEY_CONTROL);
        if (control) {
          const rowEl = g ? rowRefs.current[groupKey(g)] : null;
          if (e.key === 'Enter' || !rowEl?.contains(control)) return;
        }
      }
      e.preventDefault();
      // A held key moves the highlight and does nothing else.
      if (e.repeat && action.kind !== 'move') return;
      switch (action.kind) {
        case 'close-help':
          setKeyHelpOpen(false);
          return;
        case 'open-help':
          setKeyHelpOpen(true);
          return;
        case 'move': {
          const keys = visible.map(groupKey);
          const from =
            focusedIndex < 0 && focusedKey ? resumeIndex(focusOrder.current, focusedKey, keys, action.delta) : -1;
          const next = keys[from >= 0 ? from : nextFocusIndex(focusedIndex, action.delta, keys.length)];
          setFocusedKey(next ?? null);
          rowHeld.current = !!next;
          // The focus goes with the highlight. It stayed on a button of the
          // page, and the next key then belonged to that button.
          if (next) rowRefs.current[next]?.focus({ preventScroll: true });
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
          if (!selNow.current.isSelected(groupKey(g))) holdRow();
          toggleSelectGroup(g);
          return;
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paletteOpen, modalOpen, keyHelpOpen, visible, focusedIndex, focusedKey, drawerId, escalateAsk, ackAsk]);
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
  // A finished group stayed in the selection, and the bar offered a press that
  // did nothing (WK-06).
  unselectRef.current = (g) => {
    sel.remove([groupKey(g)]);
    dropEventsOutside([g], []);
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

  // The one count of the page: the detections on screen. The header stated the
  // untriaged groups and the events too, each view chip stated its own count,
  // and the menu states a fourth (panel 1.6.2, O6). Measured off the raw
  // fetch, a list showing one row was captioned "59 detections": a claim about
  // a list the analyst had already narrowed away.
  const shown = visible.length;
  // "in window" is true of the whole list only. A narrowed list would read as
  // a quiet window, so its count names the filters.
  const narrowed = view !== 'all' || filterSevs.length > 0 || filterVerdicts.length > 0 || !!filterQ;

  // Unknown is not zero. Every number on this screen is derived from `groups`,
  // which is an empty array both before the first load lands and after a failed
  // one — so the header printed a literal 0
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
  const countOf = (n: number, one: string, many: string): string =>
    counted ? plural(n, one, many) : `${error ? '—' : COUNTING} ${many}`;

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
  // The other cause of a floor: a cluster of the grid did not answer (panel
  // 1.6.2, F4). The words of the group limit are false for it, because no
  // narrower filter gives the rest. The line over the list states it.
  const incomplete = queue?.incomplete ?? null;
  const floored = truncated || !!incomplete;
  const floorOf = (n: number, one: string, many: string): string =>
    counted && floored ? `${n.toLocaleString()}+ ${many}` : countOf(n, one, many);
  const FLOOR_TITLE =
    'The grid returned the largest alert groups and stopped at its limit. This number ' +
    'is a minimum. This window holds more alert groups than the queue can show. Narrow the ' +
    'window, the severity or the query until the queue shows every alert group.';

  const TABS: Array<{ id: ViewId; label: string }> = [
    { id: 'mine', label: 'Mine' },
    { id: 'inreview', label: 'In review' },
    { id: 'critical', label: 'Critical' },
    { id: 'decision', label: 'Needs decision' },
    { id: 'all', label: 'All' },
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
                  {bulkScopeSentence(triageFloor, sweepCap)}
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
          <span data-testid="alerts-scope" title={truncated ? FLOOR_TITLE : incomplete ? 'This number is a minimum.' : undefined}>
            {narrowed
              ? floorOf(shown, 'alert group matches the filters', 'alert groups match the filters')
              : floorOf(shown, 'alert group in window', 'alert groups in window')}
            {/* What the count holds: the Dashboard tile counts acknowledged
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

      {/* The picture of the window, folded to one line on a first visit
          (panel of 1.6.2, O1): the volume on a time axis and the groups by
          verdict and by severity. The chart was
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
          truncated={floored}
          wholeWindow={view !== 'all' || filterSevs.length > 0 || filterVerdicts.length > 0}
          showCount={false}
          onVerdict={(v) => setFilterVerdicts([v])}
          onSeverity={(sv) => setFilterSevs([sv])}
        />
      )}

      {/* The last Bulk Investigate that never started, kept beside the control
          that started it until the next attempt. The activity slot below shows
          with it in one case only: the batch of another person is in progress. */}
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

      {/* The result of the last batch, neutral, until Dismiss or the next start. */}
      {triageResult && (
        <div
          role="status"
          data-testid="bulk-investigate-result"
          className="mb-3.5 flex items-start gap-2.5 rounded-panel border border-border-2 bg-surface-1 px-4 py-2.5 text-body"
        >
          <span className="mt-px flex flex-shrink-0 text-dim"><Zap size={15} /></span>
          <div className="min-w-0 flex-1 break-words leading-[1.5] text-text-2">{triageResult}</div>
          <Button variant="quiet" onClick={() => setTriageResult(null)} aria-label="Dismiss" icon={<X size={14} />} />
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
          the result of a batch has its own line above. Both jobs at once show as two lines in ONE
          bordered strip, never two stacked strips (the header height is bounded
          by construction). */}
      {(triaging || acksOutTotals.length > 0 || escalatingNames.length > 0) && (
        <div
          className="relative mb-3.5 flex flex-col gap-2 overflow-hidden rounded-panel border px-3.5 py-3"
          style={{ borderColor: 'rgba(75,139,245,.35)', background: 'linear-gradient(90deg,rgba(75,139,245,.10),rgba(75,139,245,.02))' }}
        >
          {triaging && (
            <div className="absolute left-0 top-0 h-0.5 w-[40%] animate-scanline" style={{ background: 'linear-gradient(90deg,transparent,rgb(var(--accent)),transparent)' }} />
          )}
          {triaging && (
            <div data-testid="bulk-investigate-band">
              {/* Stop is outside the text that wraps, and the percentage has a
                  fixed width. A long rule name moved Stop to the left of a
                  second line, and a new digit moved it by one character. */}
              <div className="flex items-start gap-3">
                <span className="mt-1 flex flex-none"><Spinner size={15} /></span>
                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 pt-0.5">
                  <div data-testid="bulk-investigate-progress" className="min-w-0 text-body font-semibold">
                    {triageSweep || triageFound ? sweepHead(bandStatus?.severities, triageSweep) : SELECTION_HEAD}
                  </div>
                  <div className="min-w-0 break-words font-mono text-meta text-dim">
                    {(() => {
                      const s = bandStatus;
                      // No count before the server gave one: the band read "0/0".
                      if (!s) return '';
                      const parts: string[] = s.total ? [`${s.hunted} of ${plural(s.total, 'alert')} investigated`] : [];
                      parts.push(...apartCounts(s));
                      if (s.failed) parts.push(`${s.failed} failed`);
                      if (s.current) parts.push(`now: ${s.current}`);
                      return parts.join(' · ');
                    })()}
                  </div>
                  {/* The palette starts the sweep with no confirm of this page, so
                      the band names the cap too. */}
                  {bandNotes.length > 0 && <div className="w-full text-meta text-text-2">{bandNotes.join(' ')}</div>}
                </div>
                <div className="flex flex-none items-center gap-3">
                  <button
                    onClick={() => {
                      void stopAutoTriage().catch(() => {});
                    }}
                    title="Stop after the current investigation finishes"
                    className="flex items-center gap-1 rounded-control border border-border-strong px-2 py-1 text-meta font-semibold text-dim hover:border-danger hover:text-danger"
                  >
                    <X size={12} /> Stop
                  </button>
                  <div className="min-w-[4ch] text-right font-mono text-meta font-semibold text-accent">
                    {!!bandStatus?.total && `${Math.min(100, Math.round((100 * processedOf(bandStatus)) / bandStatus.total))}%`}
                  </div>
                </div>
              </div>
            </div>
          )}
          {acksOutTotals.length > 0 && (
            <div className="flex items-center gap-2.5 text-body">
              <Spinner size={14} />
              <span className="font-semibold text-text-2">
                Security Onion acknowledges up to {plural(acksOutTotals.reduce((a, n) => a + n, 0), 'alert')} in{' '}
                {plural(acksOutTotals.length, 'alert group')}.
              </span>
            </div>
          )}
          {escalatingNames.length > 0 && (
            <div className="flex items-center gap-2.5 text-body" role="status">
              <Spinner size={14} />
              <span className="min-w-0 break-words font-semibold text-text-2">
                Security Onion opens cases for {escalatingNames.length === 1 ? escalatingNames[0] : plural(escalatingNames.length, 'alert group')}.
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
          </div>
        }
        viewMenu={
          // The density, the sort and Save view stood on the row of the views.
          // 13 testers of the candidate asked for fewer controls there (P-14).
          <>
            <div className="flex items-center justify-between gap-3 text-body text-dim">
              <span id="alerts-density-label">Density</span>
              <div
                data-testid="alerts-density"
                role="group"
                aria-labelledby="alerts-density-label"
                className="flex h-8 overflow-hidden rounded-control border border-border-2"
              >
                {(['comfortable', 'compact'] as const).map((d, i) => (
                  <button
                    key={d}
                    type="button"
                    onClick={() => setDensity(d)}
                    aria-label={`${DENSITY_LABELS[d]} density`}
                    aria-pressed={density === d}
                    className={cn(
                      'flex items-center px-2 font-medium focus-visible:-outline-offset-2',
                      i > 0 && 'border-l border-border-2',
                      density === d ? 'bg-surface-3 text-text' : 'text-dim hover:text-text',
                    )}
                  >
                    {DENSITY_LABELS[d]}
                  </button>
                ))}
              </div>
            </div>
            {/* A real control. The line read "Sort sev ↓", the internal key
                with no way to change it (prod review 2026-11-12, ui-core 11). */}
            <div className="flex items-center justify-between gap-3 text-body text-dim">
              <label htmlFor="alerts-sort" className="flex-none">Sort</label>
              <span className="flex items-center gap-1.5">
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
                  className="flex h-8 w-8 flex-none items-center justify-center rounded-control border border-border-2 font-mono text-text hover:border-accent"
                >
                  {sort.dir === 'asc' ? '↑' : '↓'}
                </button>
              </span>
            </div>
          </>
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
            title="The list shows only the alert groups that match this filter. Clear the filter to see every alert group."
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
        // An acknowledge has no undo, so the bar does not recommend it for a
        // true positive or for a group with no verdict (visual dogfood,
        // decision D-01).
        noFilledVerb={selectedGroups.some((g) => ackAsksFirst(g) || hasNoVerdict(g))}
        askFirst={(_verb, alerts, go) => {
          const threats = selectedGroups.filter(ackAsksFirst).map((g) => g.name);
          const owners = selectedGroups.map((g) => otherOwner(g, me)).filter((o) => o !== null);
          const ask = bulkAckAsk(selectedGroups.length, threats, alerts, owners);
          const sent = { groups: selectedGroups, queryKey };
          if (!ask) {
            barAck.current = sent;
            return false;
          }
          setAckAsk({
            ...ask,
            go: () => {
              barAck.current = sent;
              go();
            },
          });
          return true;
        }}
        onDone={(press) => {
          // Each row reads "Acknowledged" until a read of the list shows the
          // change. The rows read "Untriaged" beside the message (AL-07).
          const sent = barAck.current;
          if (press.undo_of == null) barAck.current = null;
          if (sent && sent.queryKey === queryKeyNow.current && bulkAckWhole(press, sent.groups.length)) {
            markAck(sent.groups.map((g) => [g, 'done']));
            // The key a then sends no second request for these rows.
            for (const g of sent.groups) keyAcks.current.set(groupKey(g), { out: false, row: ackRowOf(g) });
          }
          // An undo opens the alerts again, so the key a writes again.
          if (press.undo_of != null) {
            for (const [gk, a] of keyAcks.current) if (!a.out) keyAcks.current.delete(gk);
          }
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
                    title="The selected alert groups hold this number of alerts in the window. Acknowledge an alert group to cover every alert in it."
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
                // A refused press keeps the selection for the next one.
                startTriage(allIds, undefined, () => {
                  sel.clear();
                  setSelEvents({});
                });
              }}
                disabled={triaging}
                title={triaging ? 'A sweep is in progress. Wait for its end.' : undefined}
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
            <Button onClick={assignSelected}>Assign to me</Button>
            )}
            {selectedGroups.length > 0 && (
              // Plain, although a case has no undo here: the question that
              // follows has the red button (D-01, and ui/Button.tsx).
              <Button
                onClick={() => {
                  const targets = selectedGroups;
                  askEscalate(targets, alertQuery, () => {
                    sel.clear();
                    dropEventsOutside(targets, []);
                  });
                }}
                disabled={selectedGroups.every((g) => !!escalating[groupKey(g)])}
                title="Open one Security Onion case for each rule and pair of machines of the selected alert groups"
              >
                Escalate to cases
              </Button>
            )}
            {looseEventIds.length > 0 && (
              <Button
                    disabled={ackingEvents}
                onClick={() =>
                  // One press writes ACK_CAP events, so the question counts them.
                  askSomeEvents(looseEventIds.slice(0, ACK_CAP), () => {
                    setAckingEvents(true);
                    void ackSomeEvents(looseEventIds).finally(() => setAckingEvents(false));
                  })
                }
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
        ref={tableRef}
        data-testid="alerts-table"
        // A keyboard scrolls the box with the arrow keys when it has the focus.
        tabIndex={tableOver ? 0 : undefined}
        role={tableOver ? 'region' : undefined}
        aria-label={tableOver ? 'Alert groups. Scroll the table sideways.' : undefined}
        aria-busy={switchingWindow || undefined}
        className={cn(
          'overflow-x-auto overflow-y-hidden rounded-panel border border-border bg-surface-1 transition-opacity duration-150',
          switchingWindow && 'opacity-50',
        )}
      >
        {/* header. A failed read with no rows has nothing to title or to
            select, and the head stood over the error (AL-29). */}
        {!(error && visible.length === 0) && phone && (
          // No column title: the Sort control above the list keeps the sorts.
          <div className="flex items-center gap-2 border-b border-border bg-surface-2 px-3.5 py-2 text-meta text-dim">
            <Checkbox checked={allSelected} onClick={toggleSelectAll} title="Select all" aria-label="Select all alert groups" />
            <span aria-hidden className="cursor-pointer" onClick={toggleSelectAll}>
              Select all
            </span>
          </div>
        )}
        {!(error && visible.length === 0) && !phone && (
          <div
            className="grid items-center gap-2 border-b border-border bg-surface-2 px-3.5 py-2 text-micro font-semibold uppercase tracking-caps text-faint"
            style={{ gridTemplateColumns: grid, minWidth: gridMinWidth }}
          >
            <div className="flex items-center">
              <Checkbox checked={allSelected} onClick={toggleSelectAll} title="Select all" aria-label="Select all alert groups" />
            </div>
            <div className={hdrCls('detection')} onClick={() => toggleSort('detection')}>
              Alert group{caret('detection')}
            </div>
            {wideTable ? (
              <>
                <div className={hdrCls('sev')} onClick={() => toggleSort('sev')}>
                  Severity{caret('sev')}
                </div>
                <div className={hdrCls('verdict')} onClick={() => toggleSort('verdict')}>
                  Verdict{caret('verdict')}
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
                  Verdict{caret('verdict')}
                </span>
              </div>
            )}
            {wideTable && (
              <div className={`text-right ${hdrCls('conf')}`} onClick={() => toggleSort('conf')}>
                Confidence{caret('conf')}
              </div>
            )}
            <div className={`text-right ${hdrCls('latest')}`} onClick={() => toggleSort('latest')}>
              Last seen{caret('latest')}
            </div>
            {tagsColumn && <TagsHeader className="pl-3" />}
            <div />
          </div>
        )}

        {loading && !groups && <SkeletonRows label="Loading alert groups" />}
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
            <ErrorState
              error={error}
              onRetry={refetch}
              label="the alerts"
              reason={
                wideWindowReason(error, filterTime, customRange) ??
                (copies && noAnswerReason(error) ? 'The demo did not answer.' : noAnswerReason(error))
              }
            />
          </div>
        )}
        {/* Rows from the last read stay on screen while the grid does not
            answer. "updated 1m ago" alone did not say that the rows are old
            (RL12), so name the time of the read. */}
        {groups && lastUpdated != null && !badFilter && (failCount > 0 || (error && !loading)) ? (
          <div
            role="status"
            className="mx-3 mt-2 flex items-center gap-2 px-1 py-1.5 text-meta text-text-2"
          >
            <span>
              Showing the last read from <TimeText text={readTime(lastUpdated)} />.{' '}
              {copies ? 'The demo did not answer the last read.' : whoDidNotAnswer(readError.current)}
              {incomplete && ' That read was incomplete.'}
            </span>
          </div>
        ) : (
          groups && incomplete && (
            <div
              role="status"
              data-testid="alerts-incomplete"
              className="mx-3 mt-2 flex items-center gap-2 px-1 py-1.5 text-meta text-warn"
            >
              <AlertTriangle size={13} className="flex-none" aria-hidden />
              <span>This read is incomplete: {incomplete}. The counts are minimums.</span>
            </div>
          )
        )}
        {widenedFrom && groups && groups.length > 0 && (
          <div
            role="status"
            data-testid="alerts-widened"
            className="mx-3 mt-2 px-1 py-1.5 text-meta text-text-2"
          >
            {widenedFrom.incomplete
              ? `In the last ${windowWords(widenedFrom.range)}, soc-ai found no open alert group in the part of the grid that answered.`
              : `The last ${windowWords(widenedFrom.range)} held no open alert group.`}{' '}
            The list shows the last {windowWords(filterTime)}.
          </div>
        )}
        {demo && !rangeFromLink.current && filterTime === '30d' && (
          <div className="mx-3 mt-2 px-1">
            <DemoWindowNote show />
          </div>
        )}
        {/* The rows wait for the strip. A strip past the limit of that wait
            moves no row of the window. */}
        <LateNotice rowsShown={visible.length > 0 && !switchingWindow}>
          <GridGapStrip range={filterTime} custom={customRange} read={gaps.read} className="mx-3 mt-2" />
        </LateNotice>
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
                    {offer.count == null
                      ? ''
                      : offer.atLeast
                        ? ` · ${offer.count.toLocaleString()}+ alert groups`
                        : ` · ${plural(offer.count, 'alert group')}`}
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
                  incomplete: !!incomplete,
                })}
              </div>
              {/* Only when the backend has something to add. `not_empty` means
                  the feed did match events in this window, so the screen is
                  empty because of the filters above it, which the sentence
                  already says. */}
              {/* A quiet grid adds no fact: the sentence above states the
                  empty window, and the hint stated it a fourth time
                  (review 2026-12-06, shell-y6). */}
              {/* The gap hint says that no alert is in the window. After an
                  incomplete read that is unknown, and the strip above names
                  the gap. */}
              {emptyReason &&
              emptyReason.reason !== 'not_empty' &&
              emptyReason.reason !== 'quiet' &&
              !(incomplete && emptyReason.reason === 'gap') &&
              emptyReason.hint ? (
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
          const person = verdictPerson(g);
          // A verdict of a person with no sentence names the person alone.
          const reason = rowReason(g) ?? (person ? `${person} set the verdict.` : null);
          const lead = reason ? setByLead(person, reason) : '';
          // The row states one short whole sentence. The expanded row states
          // the whole reason (review 2, finding 3; P-08).
          const reasonLine = rowReasonLine(g);
          const compact = density === 'compact';
          // One rule name can stand on two types of detection.
          const name = rowName(g.name, repeatedNames.has(g.name) && g.kind);
          const flow = rowFlow(g, { filtered: !!filterQ });
          const later = laterRun(g);
          const marks = rowMarks(g);
          const citationNote = missingCitationsLine(marks.citations);
          const hiddenVerdict = hiddenVerdictLine(g);
          const countChip =
            g.count > 1 ? (
              <span
                className="ml-0.5 whitespace-nowrap font-mono text-micro font-normal text-faint"
                title={`This alert group holds ${plural(g.count, 'alert')} in the window. Expand the row to see each event.`}
              >
                ×{g.count.toLocaleString()}
              </span>
            ) : null;
          const shieldInName = threat && !countChip && !g.muted;
          const threatMark = threat && (
            <ShieldAlert
              size={13}
              strokeWidth={2.4}
              data-testid="threat-mark"
              role="img"
              aria-label="True positive"
              className={cn('inline-block align-[-2px] text-text-2', countChip && 'ml-1', shieldInName && '-ml-4 max-w-none')}
            />
          );
          // Plain text: a name that released the group on a press was a trap.
          // Release and Assign to me are in the open row.
          const ownerText = owner ? (
            <span data-testid="alert-owner" className="min-w-0 text-text-2 [overflow-wrap:anywhere]">
              Owner:{' '}
              <span title={g.ownedAt ? `${ownsSince(owner, 'this alert group', g.ownedAt)}.` : undefined}>{personWords(owner)}</span>
            </span>
          ) : null;
          // The controls of a group of another person name the owner: a press
          // changes the mark of that person (AL-16).
          const other = otherOwner(g, me);
          const ownedBy = other ? ` ${other} owns it.` : '';
          const releaseWords = other ? `Release from ${other}` : 'Release';
          const releaseName = other ? `${releaseWords}: ${name}` : `Release ${name}`;
          // The tags, in the one order of every list: the type, then the
          // handled counts. An unknown count draws one "uncounted" chip with
          // the reason in its tooltip. A narrow row folds the
          // tags into the detection cell (ui-core 12).
          const tagsCell = (
            <RowTags
              testId={`alert-tags-${g.id}`}
              // The detector is in the open row (P-14). It stays here only
              // where one rule name stands on two types of detection.
              kind={repeatedNames.has(g.name) ? g.kind : undefined}
              campaign={rowCampaign(g)}
              campaignTestId={`alert-campaign-${g.id}`}
              lead={marks.lead}
              leadTestId={`alert-lead-${g.id}`}
              counts={
                <>
                  <HandledChip
                    count={g.ackedCount}
                    short={(n) => `${n} acknowledged`}
                    known={(n) => ackedWords(n, g.ackedBy)}
                    // The count holds the automatic acknowledges and the ones of
                    // Security Onion too, so the name belongs to the press only.
                    by={g.ackedBy ? `last press in soc-ai by ${personWords(g.ackedBy)}` : null}
                  />
                  <HandledChip
                    count={g.escalatedCount}
                    short={(n) => `${n} on a case`}
                    // "1 escalated." read as a sentence with no noun (V3).
                    known={(n) => `${alertsAre(n)} on a case`}
                    by={openedBy(g)}
                    cases={g.cases}
                  />
                  {(g.unconfirmedEscalations ?? 0) > 0 && (
                    <span className="flex-none text-meta text-warn">
                      {plural(g.unconfirmedEscalations ?? 0, 'escalation')} not confirmed
                    </span>
                  )}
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
          const siblingsOf = g.fallback ? null : pill.verdict;
          const hasFlowChip = !!g.siblings && (g.siblingCount ?? 0) > 0;
          const hasWho = !!(flow.src || flow.dst || (g.host && !compact) || (g.siblingCount ?? 0) > 0);
          // A narrow row folds the tags into the
          // detection cell, at the end of the line of the flow. On a line of
          // their own they made each row 24 px taller, and at 1100 by 800 px
          // one full row showed under the chart (review round 3, T7).
          const folded = wideTable ? null : (
            <span data-testid="alert-folded" className="contents">
              {tagsCell}
            </span>
          );
          // flex-wrap (not overflow-hidden): the E2.3 StateChip drops to a second line
          // in this fixed-width cell rather than clipping at the column edge ("OWN…",
          // "IN REV…").
          const verdictCell = (
            <div className="flex min-w-0 flex-wrap items-center gap-1.5 max-sm:gap-2">
              {!wideTable && (
                <div data-testid={`alert-sev-${g.id}`} className={phone ? undefined : 'w-full'}>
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
                  className="inline-flex items-center rounded-chip enabled:hover:opacity-90 disabled:cursor-default max-sm:min-h-7"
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
                  className="flex min-w-0 items-center rounded-chip text-left enabled:hover:opacity-90 disabled:cursor-default max-sm:min-h-7"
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
                  className="flex min-w-0 items-center rounded-chip text-left hover:opacity-90 max-sm:min-h-7"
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
              {/* A narrow row has no Confidence column. The confidence sits
                  beside the verdict chip, and wraps under it when the
                  chip is wide (review round 3, T7). */}
              {!wideTable && !g.triaging && (() => {
                const conf = rowConf(g);
                if (person && !g.fallback) return <SetByAnalyst testId={`alert-conf-${g.id}`} />;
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
                    <NoteLink
                      testId={`analyst-verdict-${g.id}`}
                      onPress={() => openDrawer(hint.invId)}
                      title={hint.title}
                    >
                      {hint.text}
                    </NoteLink>
                  ) : null;
                })()}
              {/* E2.1: a later re-run failed on top of the standing verdict —
                  a secondary red hint; the verdict chip above stays primary.
                  Backend nulls this for triaging + fallback-standing rows. */}
              {g.lastAttempt && (
                <LastRetryHint attempt={g.lastAttempt} onOpen={g.verdict === 'untriaged' ? openDrawer : null} />
              )}
              {/* The delete left no trace on the row: it read "Untriaged",
                  as an alert that nobody looked at (panel 1.6.2, F6). */}
              {deletedBy(g) && (
                <span data-testid={`alert-deleted-${g.id}`} className="min-w-0 text-meta text-dim [overflow-wrap:anywhere]">
                  {deletedBy(g)} deleted the investigation
                  {/* A server from before the field states no time. */}
                  {g.deletedAt && <> <RelTime iso={g.deletedAt} /></>}
                </span>
              )}
              {/* E2.3: the human triage state, once it is past owned. */}
              {g.owner && <StateChip state={g.state} by={stateSetBy(g)} />}
              {/* The line of an escalate in progress stands at the top of the
                  page, out of view for a row low in the list (AL2-03). */}
              {escalating[gk] && (
                <UiStateChip tone="info" pulse testId="group-escalate-mark" role="status" className="whitespace-nowrap">
                  Opening cases
                </UiStateChip>
              )}
              {groupAck[gk] && <GroupAckChip mark={{ ...groupAck[gk], wrote: wroteNow(groupAck[gk].wrote, g) }} />}
            </div>
          );
          // One age form in both lists: ago() of the newest alert, as the
          // Investigations row prints. The label of the server read "93d" beside "3mo
          // ago" there. The hover keeps the UTC time (review 2026-12-06, triage-x11).
          const lastSeen = (
            <RelTime testId="alert-last-seen" iso={g.latestTs} text={g.latestTs ? undefined : g.latest || '—'} />
          );
          // flex-wrap keeps the action pills INSIDE this cell: when an owned row shows
          // all three (Review/Done/Open report) the overflow wraps to a second line
          // below, never left into the "Last seen" column; each button is nowrap so
          // its own label can't break mid-word.
          const actionsCell = (
            <div
              data-tour={rowIdx === 0 ? 'alerts-row-actions' : undefined}
              data-testid="alert-actions-cell"
              className={
                phone
                  ? 'ml-auto flex flex-row flex-wrap items-center justify-end gap-2'
                  : compact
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
                  aria-label={`Open investigation: ${name}`}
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
                  title="Investigate the most representative event of this alert group"
                  aria-label={`Investigate: ${name}`}
                  icon={<Sparkles size={12} />}
                >
                  Investigate
                </Button>
              )}
              {/* E2.1: the last re-run failed. An explicit Retry
                  re-investigates the group's representative event (the
                  existing hunt path), so the analyst can act without
                  opening the stale report first. Only when there IS a
                  failed retry and no live run in flight. A row with no
                  verdict has Investigate already. */}
              {g.lastAttempt && !g.triaging && g.invId && (
                <Button
                  variant="quiet"
                  onClick={(e) => {
                    e.stopPropagation();
                    huntGroup(g);
                  }}
                  loading={!!huntGroupPending[gk]}
                  aria-label={`Retry: ${name}`}
                  title="The newest investigation failed. Investigate the representative event again."
                  icon={<Zap size={11} />}
                >
                  Retry
                </Button>
              )}
              {/* E2.3 triage-state actions: only on an OWNED row. "Review"
                  moves owned → in_review; "Done" marks it done (from owned or
                  in_review). The open row holds Release.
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
                      aria-label={`Review: ${name}`}
                      title={`Mark this alert group as in review.${ownedBy}`}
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
                    aria-label={`Done: ${name}`}
                    title={`Mark the triage of this alert group as done.${ownedBy}`}
                  >
                    Done
                  </Button>
                </div>
              )}
              {/* With authentication off the open row holds no owner
                  control. A group that an earlier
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
                  aria-label={releaseName}
                  title={`Assigned to ${personWords(g.owner)}. Select to release it.`}
                >
                  {releaseWords}
                </Button>
              )}
            </div>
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
                className={`relative grid cursor-pointer gap-2 ${phone ? 'items-start' : 'items-center'} border-b border-border-faint hover:bg-surface-hover${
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
                        aria-label={`Select ${name}`}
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
                  {/* A press anywhere on the row opens it. The button gives the
                      keyboard and a screen reader the same action. */}
                  <Button
                    type="button"
                    variant="quiet"
                    aria-expanded={!!isExp}
                    aria-label={`Show the events of ${name}`}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleExpand(g);
                    }}
                    className="-m-1.5 -mt-0.5 !h-auto !border-0 !p-1.5 !text-faint hover:!text-text max-sm:-mt-1 max-sm:mr-0 max-sm:!px-1 max-sm:!py-2"
                  >
                    <ChevronRight
                      size={13}
                      aria-hidden
                      className="transition-transform"
                      style={{ transform: isExp ? 'rotate(90deg)' : 'rotate(0deg)' }}
                    />
                  </Button>
                  {/* The compact row is one line: the name, then the flow.
                      The reason moves to the expanded row (review 2,
                      finding 3). Density changed only the padding. */}
                  <div
                    data-testid="alert-title-stack"
                    className={
                      compact
                        ? 'flex min-w-0 flex-1 flex-row flex-wrap items-baseline gap-x-3'
                        : cn('flex min-w-0 flex-1 flex-col', phone ? 'gap-1 max-sm:gap-2' : 'gap-px')
                    }
                  >
                    {/* The whole name shows and wraps. A two-line clip cut a
                        name mid-word at 1100 px (owner, 2026-10-07: a cut
                        text shows whole and wraps). A narrow row moves the
                        count to the folded line. */}
                    <div
                      data-testid="alert-name-box"
                      className={cn(
                        'min-w-0 whitespace-normal break-words',
                        // A long name prints one size smaller, as the drawer
                        // title does. No name is cut (panel 1.6.2, L6).
                        g.name.length > LONG_TITLE_CHARS ? 'text-meta leading-[1.35]' : 'text-body leading-[1.4]',
                        threat ? 'font-semibold' : 'font-medium',
                      )}
                    >
                      <span data-testid="alert-name" className={shieldInName ? 'pr-5' : undefined}>{g.name}</span>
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
                      {/* The mark of a true positive comes after the name, so
                          each name starts at one left edge (AL-22). In front
                          of it, the mark moved the name 17 px to the right.
                          It stays with the count when the line breaks. With
                          no count it stands in the space after the last word,
                          so it is never alone on a line (AL2-09). The box of
                          the mark has no width, so it adds none to the name. */}
                      {shieldInName && <span className="inline-block w-0 whitespace-nowrap">{threatMark}</span>}
                      {(countChip || threat) && !shieldInName && (
                        <>
                          {' '}
                          <span className="whitespace-nowrap">
                            {countChip}
                            {threatMark}
                          </span>
                        </>
                      )}
                    </div>
                    {phone && <div className="w-full min-w-0">{verdictCell}</div>}
                    {/* The reason of the verdict in one short sentence. No text
                        is cut, and a narrow row wraps it. The compact row
                        leaves it out. */}
                    {reasonLine && !compact && (
                      <div
                        data-testid="alert-reason"
                        className={`min-w-0 break-words text-meta leading-[1.45] ${
                          threat ? 'text-text-2' : 'text-faint'
                        }`}
                      >
                        {reasonLine.lead}
                        {reasonLine.text}
                      </div>
                    )}
                    {/* A limit of the verdict, so it stands under the reason.
                        The compact row keeps it: people acknowledge there. */}
                    {citationNote && (
                      <div
                        data-testid={`alert-citations-${g.id}`}
                        className="flex min-w-0 items-start gap-1.5 text-meta leading-[1.45] text-text-2"
                      >
                        <AlertTriangle size={12} className="mt-0.5 flex-none text-warn" aria-hidden />
                        <span className="min-w-0 break-words">{citationNote}</span>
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
                    {/* A later investigation that disagrees with the pill. It
                        changes the reading of the verdict, so it has the tone
                        of the notes above and comes before the line of the
                        hidden event (AL-35). */}
                    {later && (
                      <div
                        data-testid="alert-later"
                        className="flex min-w-0 items-start gap-1.5 text-meta leading-[1.45] text-text-2"
                      >
                        <AlertTriangle size={12} className="mt-0.5 flex-none text-warn" aria-hidden />
                        <span className="min-w-0 break-words">
                          {later.text}{' '}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              openDrawer(later.invId);
                            }}
                            className="font-medium text-accent hover:underline max-sm:min-h-7"
                          >
                            Open it
                          </button>
                        </span>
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
                    {/* Who is involved: the flow of the run behind the pill, how many
                        other sources the group holds, and the machine. The row
                        showed none of it until it was expanded (dogfood
                        2026-10-06, W3). A host log has no flow, and says so. */}
                    {hasWho && (
                      <div
                        data-testid="group-who"
                        className={cn(
                          'flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-meta text-faint max-sm:gap-2',
                          // The name of an owner wraps to the next line. Only
                          // the wide table has room for one line. The chip of the
                          // same two machines is a sentence in both tones, and it
                          // broke the flow after its arrow (AL2-05, AL-20). The
                          // count of the other sources has a noun, so it needs
                          // the room too.
                          compact && wideTable && !owner && (g.srcCount ?? 0) <= 1 && !hasFlowChip && 'flex-nowrap',
                        )}
                      >
                        {/* The compact row prints the addresses alone. The
                            hover keeps the names and the roles. */}
                        <GroupFlow flow={flow} labels={!compact} />
                        {(g.srcCount ?? 0) > 1 && (
                          <span
                            className="flex-none whitespace-nowrap"
                            title={`The alert group holds ${g.srcCount} source addresses. Expand the row to see each event.`}
                          >
                            {moreSources(g)}
                          </span>
                        )}
                        {/* A host log has no flow, so its machine is who the
                            row is about. With a flow the name is the sensor,
                            and the open row states it (P-14). */}
                        {g.host && !compact && !flow.src && !flow.dst && (
                          <span className="min-w-0 break-all">
                            on <span className="font-mono">{g.host}</span> · host log
                          </span>
                        )}
                        {/* The other detections on this flow (R2-I9, R2-D9). */}
                        {g.siblings && hasFlowChip && (
                          <SameFlowChip
                            verdict={siblingsOf}
                            siblings={g.siblings}
                            count={g.siblingCount ?? g.siblings.length}
                            partial={!!g.siblingsPartial}
                            onShow={showSibling}
                            onOpen={openDrawer}
                          />
                        )}
                        {ownerText}
                        {folded}
                      </div>
                    )}
                    {/* A row with no flow and no host holds the owner and the
                        folded chips on a line of their own. */}
                    {(ownerText || folded) && !hasWho && (
                      <div className="mt-1 flex min-w-0 flex-wrap items-center gap-1.5 text-meta max-sm:gap-2">
                        {ownerText}
                        {folded}
                      </div>
                    )}
                  </div>
                </div>
                {wideTable && <div><SeverityTag sev={g.sev} /></div>}
                {!phone && verdictCell}
                {wideTable && (
                  <div className="text-right font-mono text-meta text-dim">
                    {(() => {
                      const conf = rowConf(g);
                      if (person && !g.fallback) return <SetByAnalyst />;
                      return conf != null ? conf.toFixed(2) : '—';
                    })()}
                  </div>
                )}
                {!phone && <div className="text-right font-mono text-body font-medium text-text-2">{lastSeen}</div>}
                {tagsColumn && <div className="min-w-0 pl-3">{tagsCell}</div>}
                {/* On a phone the action stands under the text, with the age. No
                    column title stands over the age there, so it has words. */}
                {phone ? (
                  <div
                    data-testid="alert-actions-row"
                    className="col-start-2 flex min-w-0 flex-wrap items-center justify-between gap-2 pl-5 max-sm:pl-6"
                  >
                    <span className="text-meta text-dim">Last seen {lastSeen}</span>
                    {actionsCell}
                  </div>
                ) : (
                  actionsCell
                )}
              </div>

              {/* expanded events (lazy-loaded on first open) */}
              {isExp && (
                <div className="animate-fadeUp-slow border-b border-border-faint bg-bg pb-1.5 pt-1">
                  {/* The whole reason, when the row states a part of it or
                      the compact row leaves it out. */}
                  {reason && (!reasonLine || reasonLine.more || compact) && (
                    <p
                      data-testid="alert-reason-full"
                      className="max-w-[80ch] break-words py-1.5 pl-12 pr-3.5 text-meta leading-[1.5] text-text-2"
                    >
                      {lead}
                      {reason}
                    </p>
                  )}
                  {/* The rule link: the page of the rule holds the decision and
                      the mute (RU2). It stood on every closed row, where few
                      people use it (panel 1.6.2, O7). The detector and the
                      sensor stand here too (P-14). */}
                  <div data-testid="alert-row-more" className="flex flex-wrap items-center gap-x-3 py-1 pl-12 pr-3.5 text-meta text-faint">
                    <KindBadge kind={g.kind} />
                    {g.host && (
                      <span data-testid="alert-row-sensor" className="min-w-0 break-all">
                        on <span className="font-mono">{g.host}</span>
                      </span>
                    )}
                    {/* A group with no rule name links to Settings, which an
                        analyst cannot open. */}
                    {(settingsLinks || !needsAdmin(tuneRule(g.name, g.kind).href)) && (
                      <NavArrow
                        to={tuneRule(g.name, g.kind).href}
                        tone="quiet"
                        onClick={(e) => e.stopPropagation()}
                        title={pill.verdict === 'true_positive' ? RULE_LINK_TP_TITLE : tuneRule(g.name, g.kind).title}
                        aria-label={`${ruleLinkLabel(pill.verdict)}: ${name}`}
                      >
                        {ruleLinkLabel(pill.verdict)}
                      </NavArrow>
                    )}
                    {!authOff && (
                      <Button
                        variant="quiet"
                        onClick={(e) => {
                          e.stopPropagation();
                          if (owner) release(g);
                          else assignToMe(g);
                        }}
                        loading={!!ownerPending[gk]}
                        aria-label={owner ? releaseName : `Assign ${name} to me`}
                        title={owner ? `Assigned to ${personWords(owner)}. Select to release it.` : 'Assign to me'}
                      >
                        {owner ? releaseWords : 'Assign to me'}
                      </Button>
                    )}
                  </div>
                  {eventsLoading[gk] && (
                    <div className="py-2.5 pl-12 text-meta text-faint"><LoadingInline size={11}>Loading events</LoadingInline></div>
                  )}
                  {!eventsLoading[gk] && eventsError[gk] && (
                    <div
                      role="alert"
                      className="flex items-center gap-2.5 py-2.5 pl-12 pr-3.5 text-meta text-text-2"
                    >
                      <AlertTriangle size={12} className="flex-none text-dim" aria-hidden />
                      <span className="min-w-0 break-words">Could not load the events for this alert group. {eventsError[gk]}</span>
                      <Button onClick={() => fetchFirstPage(g)}>Retry</Button>
                    </div>
                  )}
                  {!eventsLoading[gk] && !eventsError[gk] && (groupEvents[gk]?.length ?? 0) === 0 && (
                    <div className="py-2.5 pl-12 text-meta text-faint">No events in window.</div>
                  )}
                  {/* On a phone the events are wider than the card, and they
                      scroll in a box of their own. */}
                  <EventsBox phone={phone} name={name}>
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
                        {/* A network alert names the sensor that saw it. A host
                            log alert names the machine (AL-24). */}
                        <span>{g.kind === 'suricata' || g.kind === 'notice' ? 'Sensor' : 'Host'}</span>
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
                              const id = e.id;
                              if (id) askSomeEvents([id], () => void ackSomeEvents([id], 'the event'));
                            }}
                          />
                        ));
                      }
                      const ids = b.events.map((e) => e.id).filter(Boolean) as string[];
                      // Two rows of one rule can each hold three identical events.
                      const identical = `${b.events.length} identical events`;
                      const span = rowName(eventStamp(b.first) && `${eventStamp(b.first)} to ${eventStamp(b.last)}`);
                      const bucketName = rowName(g.name, identical, span);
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
                              aria-label={`Select ${rowName(identical, span)}`}
                            />
                          </div>
                          {/* span of the collapsed run: both ends dated, one zone.
                              A clock time alone hid a run that crossed midnight
                              (R2-D17). */}
                          <div className="flex min-w-0 flex-col leading-tight">
                            <UtcTime testId="event-time" className="break-words font-mono text-text-2" iso={b.first} to={b.last} />
                            {b.head.ago && <RelTime className="text-micro text-faint" iso={b.last} text={`newest ${agoFromLabel(b.head.ago)}`} />}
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
                            <ProvenanceBadge ev={b.head} g={g} name={bucketName} onOpen={openDrawer} />
                          </div>
                          {/* unfold into individual rows */}
                          <div className="flex justify-end">
                            <Button
                              variant="quiet"
                              onClick={(e) => {
                                e.stopPropagation();
                                setOpenBuckets((s) => ({ ...s, [bk]: true }));
                              }}
                              aria-label={`Show each (${b.events.length}): ${bucketName}`}
                            >
                              Show each ({b.events.length})
                            </Button>
                          </div>
                          {b.head.holdNote && <EventHold note={b.head.holdNote} className={HOLD_ROOM} />}
                          {b.head.escalationNote && <LostEscalate note={b.head.escalationNote} />}
                        </div>
                      );
                    })}
                  </EventsBox>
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

      {/* The count is in the line under the title. A second count here
          repeated it (review 2026-12-06, triage-w7). */}
      {visible.length > 0 && (
        <div data-testid="alerts-footer" className="mt-2.5 text-meta text-faint">
          {ALERTS_FOOTER}
        </div>
      )}

      {/* keyboard cheatsheet (E2.5) — `?` opens; Esc / backdrop closes */}
      {keyHelpOpen && <AlertsKeyHelp onClose={closeKeyHelp} />}

      {/* investigation drawer */}
      <AlertDrawer
        drawerId={drawerId}
        loadingRow={walkIndex >= 0 ? visible[walkIndex] ?? null : null}
        whoRow={whoRow}
        whoAbsent={!!queue && !switchingWindow && !whoRow && readRow?.id === drawerId}
        starting={starting}
        onClose={() => {
          if (!keyOverDialog.current) closeDrawer();
        }}
        returnFocusRef={drawerReturnRef}
        navigateToPermalink={(id) => navigate(`/investigation/${id}`, { state: { from: '/alerts' } })}
        onReHunt={openDrawer}
        onComplete={onDrawerComplete}
        onWrite={rereadAfterWrite}
        escalatesDone={escalatesDone}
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
          // The card of the investigation names the campaign and its link.
          if (row && campaignHolds(inv.campaign) && campaignHoldsRow(row) && !alertQuery.q && COVERS_WRITE_WINDOW.has(filterTime)) {
            return NO_CASE_PLAN;
          }
          // A cluster that did not answer can hold a newer alert of the rule.
          if (!incomplete && outsideWriteWindow(row)) return NO_CASE_PLAN;
          return pageCountsDrawerEscalate(alertQuery) ? escalatePlanOf([drawerGroup(inv)]) : null;
        }}
        escalatingNames={escalatingNames}
        nextName={walk.next?.name ?? null}
        onNext={() => openRow(walk.next)}
        prevName={walk.prev?.name ?? null}
        onPrev={() => openRow(walk.prev)}
        place={walk.place}
        walkNote={walkNote}
        onRead={onDrawerRead}
        peek={peekGroup}
        peekPending={peekGroup ? !!huntGroupPending[groupKey(peekGroup)] : false}
        peekFeed={
          peekGroup && peekGk && !peekGroup.invId
            ? {
                events: groupEvents[peekGk],
                loading: !!eventsLoading[peekGk],
                error: eventsError[peekGk],
                more: !!eventsMore[peekGk],
                loadingMore: !!eventsLoadingMore[peekGk],
                acks: eventAck,
                onRetry: () => fetchFirstPage(peekGroup),
                onMore: () => loadMoreEvents(peekGroup),
              }
            : undefined
        }
        peekAck={peekAck}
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

      {ackAsk && <AckConfirm ask={ackAsk} onClose={() => setAckAsk(null)} />}

      {escalateAsk && (
        <EscalateConfirm
          targets={escalateAsk.targets}
          plan={escalateAskPlan}
          writeWindow={escalateAsk.writeWindow}
          onCancel={() => setEscalateAsk(null)}
          onConfirm={() => {
            const ask = escalateAsk;
            setEscalateAsk(null);
            escalateGroups(ask.targets, ask.query, (g) =>
              ask.targets.length === 1 || !escalateAskPlan
                ? escalateAskPlan?.press
                : escalatePlanOf([g])?.press,
            );
            ask.onConfirm?.();
          }}
        />
      )}
    </div>
  );
}

/** The index of the drawer's row in the list, or -1. The row of the key comes
 *  first when it shows the investigation: two rows can share one, and Next then
 *  opened the second row again and again. */
function drawerRowIndex(list: AlertGroup[], drawerId: string, rowKey: string | null): number {
  const own = rowKey ? list.findIndex((g) => groupKey(g) === rowKey) : -1;
  if (own >= 0 && (list[own].invId === drawerId || reportRunId(list[own]) === drawerId)) return own;
  const i = list.findIndex((g) => g.invId === drawerId);
  return i >= 0 ? i : own;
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

/** Why the drawer has no place in the list, in the bar and in the hover of
 *  Previous and Next. */
const ROW_LEFT = 'This alert group left the list.';
/** The place of the acts of persons, for a group that the list read lacks. */
export const WHO_ABSENT =
  'The list does not hold this alert group now, so the drawer cannot state who acted on it. To see it, select a longer time range, or turn off "Hide acknowledged".';
const ROW_ABSENT = 'This alert group is not in the list of this page.';

/** The rows beside `key` after its row left the list: the nearest rows of the
 *  old `order` on each side that the list still holds. An end of the list has
 *  no row, because the walk does not turn to the other side. */
export function rowWalkFrom(list: AlertGroup[], order: readonly string[], key: string): ReturnType<typeof rowWalk> {
  const at = order.indexOf(key);
  if (at < 0) return { prev: null, next: null, place: null };
  const byKey = new Map(list.map((g) => [groupKey(g), g]));
  const nearest = (keys: string[]) => byKey.get(keys.find((k) => byKey.has(k)) ?? '') ?? null;
  return { prev: nearest(order.slice(0, at).reverse()), next: nearest(order.slice(at + 1)), place: null };
}

/** The per-press caps of the group writes, as the server enforces them
 *  (routes_alert_actions.py: _ACK_CAP, _ESCALATE_CAP). ack-events takes at
 *  most ACK_CAP ids too. */
export const ACK_CAP = 199;
export { ESCALATE_CAP };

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
  /** The campaigns that hold an investigation of the targets. An escalate opens
   *  no case for an alert that a campaign holds. */
  campaigns: { id: number; title: string }[];
  /** The alerts that an escalate leaves to a campaign. */
  held: number;
  /** True when a campaign holds alerts of a target and the row cannot count
   *  them. The escalate then writes at most `press` alerts. */
  heldSome: boolean;
  /** The targets with a false positive verdict, and the targets with no
   *  verdict. The escalate question names them (visual dogfood, AL-04). */
  falsePositives: number;
  noVerdict: number;
}

/** True when no investigation gave the group a verdict: nobody investigated it,
 *  or its investigation failed. */
function hasNoVerdict(g: AlertGroup): boolean {
  const verdict = groupOutcome(g);
  return verdict === null || verdict === 'untriaged';
}

/** True when the one alert of the row is the alert of its investigation, and a
 *  campaign holds that investigation. An escalate of the row then opens no case.
 *  The window verdict can come from another alert, so `windowCampaign` says
 *  nothing of the one alert of the row. */
export function campaignHoldsRow(g: AlertGroup): boolean {
  return g.count === 1 && !g.inherited && campaignHolds(g.campaign);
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
 *  count, and the plan says "at most". An escalate also leaves out the alerts
 *  that a campaign holds. An acknowledge writes them. */
export function pressPlan(targets: GroupRef[], groups: AlertGroup[], cap: number): PressPlan | null {
  const escalate = cap === ESCALATE_CAP;
  const plan: PressPlan = {
    total: 0,
    press: 0,
    rest: 0,
    upTo: false,
    escalated: 0,
    acked: 0,
    cases: [],
    casesComplete: true,
    campaigns: [],
    held: 0,
    heldSome: false,
    falsePositives: 0,
    noVerdict: 0,
  };
  for (const t of targets) {
    const g = groups.find((x) => groupKey(x) === groupKey(t));
    if (!g || g.count == null) return null;
    const known = g.ackedCount !== null && g.escalatedCount !== null;
    const onCase = known ? Math.min(g.count, g.escalatedCount ?? 0) : 0;
    const handled = known ? Math.min(g.count, Math.max(onCase, g.ackedCount ?? 0)) : 0;
    const holding = escalate ? [g.campaign, g.windowCampaign].filter((c) => campaignHolds(c)) : [];
    const held = escalate && campaignHoldsRow(g) ? g.count - handled : 0;
    const open = g.count - handled - held;
    plan.total += g.count;
    if (groupOutcome(g) === 'false_positive') plan.falsePositives += 1;
    if (hasNoVerdict(g)) plan.noVerdict += 1;
    plan.press += Math.min(open, cap);
    plan.rest += Math.max(0, open - cap);
    plan.upTo = plan.upTo || !known;
    plan.escalated += onCase;
    plan.acked += handled - onCase;
    for (const c of g.cases ?? []) {
      if (!plan.cases.some((x) => x.id === c.id)) plan.cases.push(c);
    }
    plan.held += held;
    plan.heldSome = plan.heldSome || (holding.length > 0 && open > 0);
    for (const c of holding) {
      // A campaign whose alerts are all handled takes nothing from the press.
      if (c && held + open > 0 && !plan.campaigns.some((x) => x.id === c.id)) {
        plan.campaigns.push({ id: c.id, title: c.title });
      }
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
  return 'Every alert of the selected alert groups is already acknowledged or on a case. A press writes nothing.';
}

/** The title of the bulk Acknowledge button, when one press is not enough. */
export function ackButtonTitle(plan: PressPlan | null): string | undefined {
  if (!plan || plan.rest === 0) return undefined;
  const others = plan.upTo ? 'the other alerts' : `the other ${plural(plan.rest, 'alert')}`;
  return `One press acknowledges at most ${ACK_CAP} alerts of each alert group. Press Acknowledge again for ${others}.`;
}

/** The text of an escalate question: one fact on each line, and the details
 *  that a fold holds. */
export interface EscalateText {
  lines: string[];
  details: string[];
}

/** The line that names the groups of the press that ask for a second look: a
 *  false positive verdict, or no verdict. */
function verdictLine(targets: number, plan: PressPlan): string | null {
  const { falsePositives: wrong, noVerdict: none } = plan;
  if (!wrong && !none) return null;
  if (targets === 1) return `This alert group has ${wrong ? 'a false positive verdict' : 'no verdict'}.`;
  if (!wrong) return `${none.toLocaleString()} of the alert groups ${none === 1 ? 'has' : 'have'} no verdict.`;
  const head = `${wrong.toLocaleString()} of the alert groups ${wrong === 1 ? 'has' : 'have'} a false positive verdict.`;
  return none ? `${head} ${none.toLocaleString()} ${none === 1 ? 'has' : 'have'} no verdict.` : head;
}

/** What an escalate confirm shows. It was one paragraph of eleven sentences
 *  (visual dogfood, AL-04). The rows count the alerts and not the pairs, so the
 *  text states the alerts. `writeWindow` names the window of a write that is
 *  not the window of the page, as "the last 24 hours" (walk 2026-11-23, Q4). */
export function escalateConfirmText(targets: GroupRef[], plan: PressPlan | null, writeWindow?: string): EscalateText {
  const many = targets.length > 1;
  const name = many ? plural(targets.length, 'alert group') : targets[0].name;
  const what = writeWindow ? `${name} in ${writeWindow}` : name;
  const capSentence = `One press takes at most ${ESCALATE_CAP} alerts${many ? ' of each alert group' : ''}.`;
  if (plan == null) {
    // The cap is the one number that is known, so it stays in view.
    return { lines: [`${PAIR_CASES} the alerts of ${what}.`, capSentence], details: [JOIN_SENTENCE] };
  }
  const s: string[] = [];
  const details: string[] = [];
  const handled = plan.escalated + plan.acked;
  if (plan.total === 0) {
    // A read of the window of the write found no alert of the rule.
    return { lines: [`No alert of ${name} fired in ${writeWindow ?? 'this window'}.`, 'soc-ai opens no case.'], details };
  }
  if (plan.press === 0 && plan.held > 0) {
    // The analyst decides on the campaign, so the press opens no case.
    const titles = plan.campaigns.map((c) => c.title).join(', ');
    const alerts = plan.held === 1 ? 'the open alert' : `the ${plan.held.toLocaleString()} open alerts`;
    return {
      lines: [
        `${plan.campaigns.length === 1 ? `The campaign ${titles} holds` : `The campaigns ${titles} hold`} ${alerts} of ${what}.`,
        `soc-ai opens no case for ${plan.held === 1 ? 'it' : 'them'}.`,
      ],
      details,
    };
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
    return { lines: s, details };
  }
  const one = plan.press === 1;
  // The rows do not count the alerts that a campaign holds.
  const most = plan.heldSome ? 'at most ' : '';
  if (plan.upTo) {
    s.push(
      one
        ? `Open at most 1 Security Onion case for the ${plural(plan.total, 'alert')} of ${what}.`
        : `${PAIR_CASES} at most ${plan.press.toLocaleString()} of the ${plural(plan.total, 'alert')} of ${what}.`,
    );
    details.push('soc-ai skips an alert that is already acknowledged or on a case.');
  } else if (handled === 0 && plan.rest === 0 && plan.held === 0 && !plan.heldSome) {
    s.push(
      one
        ? `Open 1 Security Onion case for the alert of ${what}.`
        : `${PAIR_CASES} the ${plan.press.toLocaleString()} alerts of ${what}.`,
    );
  } else {
    s.push(
      one
        ? `Open ${most}1 Security Onion case for ${plan.total === 1 ? 'the alert' : `1 of the ${plural(plan.total, 'alert')}`} of ${what}.`
        : `${PAIR_CASES} ${most}${plan.press.toLocaleString()} of the ${plural(plan.total, 'alert')} of ${what}.`,
    );
    if (plan.escalated > 0) s.push(`${alertsAre(plan.escalated)} already ${onCaseWords(plan)}.`);
    const found = foundCases(plan);
    if (found) s.push(found);
    if (plan.acked > 0) s.push(`${alertsAre(plan.acked)} already acknowledged.`);
  }
  if (plan.rest > 0) {
    // Some of the others can be handled or in a campaign, and then their count
    // is a limit too.
    const limit = plan.upTo || plan.heldSome ? 'At most ' : '';
    s.push(`${limit}${plural(plan.rest, 'alert')} ${plan.rest === 1 ? 'stays' : 'stay'} for another press.`);
    details.push(`${capSentence} Press Escalate again for the other alerts.`);
  }
  // The question of the drawer stands beside the verdict of its investigation.
  const verdicts = writeWindow ? null : verdictLine(targets.length, plan);
  if (verdicts) s.push(verdicts);
  // The list can hide the alerts that are on a case, so the rows cannot say
  // that a pair has none.
  details.push(JOIN_SENTENCE);
  if (plan.campaigns.length > 0) {
    // The line had no count, so the counts of the question did not add up
    // (AL2-01). A row that cannot count its held alerts makes the count a minimum.
    const some = plan.heldSome || plan.held === 0;
    const count = plan.held === 0 ? 'alerts' : `${some ? 'at least ' : ''}${plural(plan.held, 'alert')}`;
    s.push(
      many
        ? `${plural(plan.campaigns.length, 'campaign')} ${plan.campaigns.length === 1 ? 'holds' : 'hold'} ${count} of these alert groups. soc-ai opens no case for ${some ? 'those alerts' : plan.held === 1 ? 'it' : 'them'}.`
        : `${plan.campaigns.length === 1 ? 'The campaign' : 'The campaigns'} ${plan.campaigns.map((c) => c.title).join(', ')} ${plan.campaigns.length === 1 ? 'holds' : 'hold'} alerts of this alert group. soc-ai opens no case for them.`,
    );
  }
  return { lines: s, details };
}

/** The key sheet of the page. It takes the focus and gives it back to the
 *  element that had it: the highlighted row, or none. */
function AlertsKeyHelp({ onClose }: { onClose: () => void }) {
  const panelRef = useRef<HTMLDivElement>(null);
  useModalSurface({ open: true, onClose, containerRef: panelRef });
  return <KeyHelpOverlay onClose={onClose} panelRef={panelRef} rowKeys />;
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
  // The focus goes to Cancel, which writes nothing. Tab and Escape stay in the
  // box and do not reach the drawer under it.
  const boxRef = useRef<HTMLDivElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  useDialogOverDrawer(true, onCancel, boxRef, cancelRef);
  // A plan that opens no case offers no write. Its one button closes.
  const writes = plan == null || plan.press > 0;
  const { lines, details } = escalateConfirmText(targets, plan, writeWindow?.words);
  const campaigns = plan?.campaigns ?? [];
  const [open, setOpen] = useState(false);
  // The layout of AckConfirm: plain text and one amber icon. The box was red,
  // and the acknowledge question was not (visual dogfood, AL-30).
  const Icon = writes ? AlertTriangle : Info;
  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-black/65"
      onClick={(e) => {
        if (e.target === e.currentTarget) onCancel();
      }}
    >
      <div
        ref={boxRef}
        role="dialog"
        aria-modal="true"
        aria-label="Confirm escalate"
        data-testid="escalate-confirm"
        className="relative max-h-[calc(100vh-32px)] w-[460px] max-w-[calc(100vw-32px)] overflow-y-auto rounded-panel border border-border-strong bg-surface-card p-6"
      >
        <div className="mb-4 text-body font-semibold">Escalate to cases</div>
        <div className="mb-5 flex items-start gap-2 text-body leading-[1.5] text-text-2">
          <Icon size={13} className={cn('mt-1 flex-none', writes ? 'text-warn' : 'text-dim')} />
          <div className="flex min-w-0 flex-1 flex-col gap-1.5 break-words">
            {[...lines, writeWindow?.pageNote, writes ? `This writes to Security Onion. ${NO_UNDO}` : null]
              .filter((line) => !!line)
              .map((line) => (
                <p key={line} data-testid="escalate-confirm-line">
                  {line}
                </p>
              ))}
          </div>
        </div>
        {/* The cases the alerts are already on, each a link to its page in
            the Security Onion console (R2-I2). */}
        {(plan?.cases ?? []).some((c) => !!c.url) && (
          <div data-testid="escalate-confirm-cases" className="-mt-2 mb-5 flex flex-wrap gap-x-3 gap-y-1 pl-5 text-body">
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
        {/* The campaign opens the one case of its alerts. Its link is the next
            step when the press opens no case. */}
        {!writes && campaigns.length > 0 && (
          <div data-testid="escalate-confirm-campaigns" className="-mt-2 mb-5 flex flex-wrap gap-x-3 gap-y-1 pl-5 text-body">
            {campaigns.map((c) => (
              <NavArrow key={c.id} to={`/campaigns/${c.id}`}>
                Open campaign {c.id}
              </NavArrow>
            ))}
          </div>
        )}
        {/* A button and no <details>: the focus trap of the box counts the
            buttons and the links, and a summary is neither. */}
        {writes && (
          <div className="-mt-2 mb-5 pl-3">
            <Button
              variant="quiet"
              aria-expanded={open}
              onClick={() => setOpen((v) => !v)}
              icon={open ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
            >
              Details
            </Button>
            {open && (
              <div data-testid="escalate-confirm-details" className="mt-1.5 flex flex-col gap-1.5 pl-2 text-meta text-dim">
                {details.map((d) => (
                  <p key={d}>{d}</p>
                ))}
                {campaigns.map((c) => (
                  <div key={c.id} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                    <span className="min-w-0 break-words">{c.title}</span>
                    <NavArrow to={`/campaigns/${c.id}`}>Open campaign {c.id}</NavArrow>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
        <div className="flex justify-end gap-2.5">
          <Button ref={cancelRef} size="md" onClick={onCancel}>
            {writes ? 'Cancel' : 'Close'}
          </Button>
          {writes && (
            <Button variant="primary" size="md" onClick={onConfirm}>
              {casesLabel(plan) ?? 'Open the cases'}
            </Button>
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

/** The windows of the page that hold each alert of the drawer escalate. */
const COVERS_WRITE_WINDOW = new Set([DEFAULT_WRITE_RANGE, '3d', '7d', '30d']);

/** True when the rows on screen count the escalate of the drawer (RU3d). That
 *  escalate sends no range and no filter, so the server takes its default
 *  window. The rows count the same alerts only when the page shows that
 *  window with no filter. */
export function pageCountsDrawerEscalate(query: AlertQuery): boolean {
  return query.range === DEFAULT_WRITE_RANGE && !query.q && !query.hideAcked;
}

/** The label of the drawer button that puts the alerts of the detection on
 *  cases, one case for each pair of machines (RU3d): "Open cases for N alerts"
 *  with the count of one press, at most ESCALATE_CAP. The label read "Escalate", which names one case on the
 *  investigation page. Null when the press opens no case. With no plan the
 *  count is unknown, and the label states no number. */
export function drawerEscalateLabel(plan: PressPlan | null): string | null {
  // The label names the window of the write. It showed only in the tooltip,
  // over a page of 95 days (walk 2026-11-23, Q4).
  const when = ' · last 24 hours';
  // With no count, "Open cases" read as a list of open cases (CI-27).
  if (!plan) return `Open one case for each pair of machines${when}`;
  if (plan.press === 0) return null;
  return `${casesLabel(plan)}${when}`;
}

/** The words of a button that escalates: "Open 1 case", "Open cases for 18
 *  alerts". Null with no count. */
function casesLabel(plan: PressPlan | null): string | null {
  if (!plan) return null;
  const most = plan.upTo || plan.heldSome ? 'at most ' : '';
  return plan.press === 1 ? `Open ${most}1 case` : `Open cases for ${most}${plan.press.toLocaleString()} alerts`;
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
const NO_CASE_PLAN: PressPlan = { total: 0, press: 0, rest: 0, upTo: false, escalated: 0, acked: 0, cases: [], casesComplete: true, campaigns: [], held: 0, heldSome: false, falsePositives: 0, noVerdict: 0 };

/** True when the newest alert of the row is older than the window of the
 *  drawer escalate, so the press opens no case. A row with no time gives no
 *  answer, and the drawer keeps its button. */
export function outsideWriteWindow(row: Pick<AlertGroup, 'latestTs'> | null, now = Date.now()): boolean {
  const at = row?.latestTs ? Date.parse(row.latestTs) : Number.NaN;
  return Number.isFinite(at) && now - at > 24 * 3600_000;
}

/** The plan of a drawer escalate from a read of the window of the write. A
 *  rule the read does not list has no alert in the window, unless the grid
 *  cut the list. A cut list gives no count. A read that left out a cluster
 *  gives none either: the rule can fire there (panel 1.6.2, F4). */
export function writeWindowPlan(target: GroupRef, queue: AlertQueue): PressPlan | null {
  if (queue.incomplete) return null;
  const rows = [...queue.groups, ...(queue.mutedGroups ?? [])];
  if (rows.some((g) => groupKey(g) === groupKey(target))) return pressPlan([target], rows, ESCALATE_CAP);
  if (queue.truncated) return null;
  return NO_CASE_PLAN;
}

/** What the drawer button does, with the window of the write and the cap. */
export { DRAWER_ESCALATE_TITLE };

/** Whether the drawer header offers Escalate. A hunt has no alert in Security
 *  Onion. A settled run with no actions shows its own Escalate in the report,
 *  and a second button for the same write would only confuse. A false
 *  positive verdict gets no case for the alerts of its rule (RU3d). */
export function drawerCanEscalate(inv: Pick<Inv, 'kind' | 'verdict' | 'status' | 'actions' | 'fallback'>): boolean {
  if (inv.kind === 'hunt') return false;
  if (inv.verdict === 'false_positive') return false;
  const settledBar = inv.status === 'complete' && inv.actions.length === 0 && !inv.fallback;
  return !settledBar;
}

/** The Acknowledge of an alert group in the drawer. */
export interface PeekAck {
  /** What one press writes, or null when the page cannot count it. */
  plan: PressPlan | null;
  /** The acknowledge of this group that this session sent. */
  mark?: Pick<GroupAckMark, 'state' | 'wrote'>;
  /** The request has no answer yet. The mark cannot say so: it stays pending
   *  after the console stopped waiting, and the analyst can press again. */
  out?: boolean;
  onAck: () => void;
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
  feed,
  ack,
}: {
  /** The events of the group. */
  feed?: PeekFeed;
  /** The Acknowledge of the group. */
  ack?: PeekAck;
  g: AlertGroup;
  pending: boolean;
  onInvestigate: () => void;
  /** Open the investigation of the group in the drawer. */
  onOpen?: () => void;
  tuneHref?: string;
}) {
  const flow = rowFlow(g);
  const settingsLinks = useSettingsLinks();
  const acts = groupActs(g);
  // A poll can give the group an investigation while the peek is open: a
  // sweep or another analyst started one. The peek then said "soc-ai has not
  // investigated this alert group" beside Investigate, whose press started a
  // duplicate investigation (review 2026-12-06, triage-r4).
  const investigated = !!(g.invId || g.triaging);
  const ackOff = ack ? ackButtonOffReason(ack.plan) : null;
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
            {g.count === 1 ? 'alert' : 'alerts'} in the window
            {g.latest ? (
              <>
                {' '}
                {/* The UTC time is in the hover, as on the row (triage-r7). */}
                · newest <RelTime testId="group-peek-newest" className="font-mono" iso={g.latestTs} text={agoFromLabel(g.latest)} />
              </>
            ) : null}
          </span>
        }
        below={
          <div className="flex flex-col gap-2">
            <h2 className="label-caps">What waits on you</h2>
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
              {ack && (
                <Button
                  variant="secondary"
                  size="md"
                  data-testid="group-peek-ack"
                  onClick={ack.onAck}
                  loading={ack.out}
                  disabled={!!ackOff}
                  title={
                    ackOff
                      ? PEEK_ACK_OFF
                      : `${ackButtonTitle(ack.plan) ?? 'Acknowledge the alerts of this alert group in Security Onion.'} Key: a.`
                  }
                >
                  {ackButtonLabel(1, ack.plan)}
                </Button>
              )}
              {ack?.mark && <GroupAckChip mark={ack.mark} />}
              <span className="min-w-0 max-w-[80ch] flex-[1_1_16rem] text-meta text-dim">
                {investigated
                  ? 'An investigation of this alert group is in progress.'
                  : 'soc-ai investigates the most representative event of the alert group.'}
              </span>
            </div>
            )}
            {tuneHref && (settingsLinks || !needsAdmin(tuneHref)) && (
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
            <GroupFlow flow={flow} />
            {(g.srcCount ?? 0) > 1 && (
              <span
                data-testid="group-peek-more-sources"
                className="whitespace-nowrap"
                title={`The alert group holds ${g.srcCount} source addresses. The events show each address.`}
              >
                {moreSources(g)}
              </span>
            )}
            {g.host && (
              <span>
                on <span className="font-mono">{g.host}</span>
              </span>
            )}
          </div>
        </BriefSection>
        {feed && (
          <BriefSection label="The alerts">
            <PeekEvents key={groupKey(g)} feed={feed} />
          </BriefSection>
        )}
        {acts.length > 0 && (
          <BriefSection label="Who acted">
            <GroupWho acts={acts} />
          </BriefSection>
        )}
        <BriefSection label="soc-ai verdict">
          <p data-testid="group-peek-answer" className="text-body text-text-2">
            {g.invId
              ? 'soc-ai has an investigation of this alert group.'
              : g.triaging
                ? 'soc-ai investigates this alert group now.'
                : deletedBy(g)
                  ? `${deletedBy(g)} deleted the investigation of this alert group.`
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
  const person = verdictPerson(g);
  return (
    <div data-testid="drawer-loading-head" aria-busy="true" className="flex flex-col gap-3 p-4">
      {/* The title of the brief that the read draws: text-title, or the
          lead size for a long name (components/ui/Brief.tsx). */}
      <div className={cn('break-words font-semibold text-text', g.name.length > LONG_TITLE_CHARS ? 'text-lead' : 'text-title')}>
        {g.name}
      </div>
      {pill.verdict && pill.verdict !== 'untriaged' && (
        <div className="flex items-center gap-2">
          <VerdictPill verdict={pill.verdict} conf={person ? null : pill.conf} inherited={false} showInherited={false} />
        </div>
      )}
      {reason && <p className="max-w-[80ch] break-words text-body text-text-2">{setByLead(person, reason)}{reason}</p>}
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
  onWrite,
  onAcked,
  onEscalate,
  escalatePlan,
  escalatingNames = [],
  nextName = null,
  onNext,
  prevName = null,
  onPrev,
  place = null,
  walkNote = null,
  onRead,
  onShowSibling,
  peek = null,
  peekPending = false,
  peekFeed,
  peekAck,
  onInvestigatePeek,
  onOpenPeek,
  tuneHref,
  loadingRow = null,
  whoRow = null,
  whoAbsent = false,
  escalatesDone = 0,
}: {
  /** Goes up with each escalate of the page that got an answer. */
  escalatesDone?: number;
  /** The row of the walk. The drawer shows it while its read runs. */
  loadingRow?: AlertGroup | null;
  /** The alert group of the report. The drawer states who acted on it. */
  whoRow?: AlertGroup | null;
  /** The list read holds no such alert group. */
  whoAbsent?: boolean;
  drawerId: string | null;
  starting: AlertGroup | null;
  onClose: () => void;
  returnFocusRef?: RefObject<HTMLElement | null>;
  navigateToPermalink: (id: string) => void;
  onReHunt: (id: string) => void;
  onComplete: () => void;
  /** A write of the report is stored: the rows behind the drawer read again. */
  onWrite: () => void;
  onAcked?: (name: string, kind: AlertGroup['kind']) => void;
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
  /** Why the list has no row for the drawer. Null when it has one. */
  walkNote?: string | null;
  /** The investigation of an address arrived. */
  onRead?: (id: string, inv: Inv) => void;
  /** Show a same-flow sibling of the report on the list. */
  onShowSibling?: (sibling: AlertSibling) => void;
  /** A row with no investigation that the walk shows (triage-5). */
  peek?: AlertGroup | null;
  /** The Investigate of the peek is on its way. */
  peekPending?: boolean;
  /** The events and the Acknowledge of the peek (panel 1.6.2, M21). */
  peekFeed?: PeekFeed;
  peekAck?: PeekAck;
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
    [drawerId, tick, writeKey, escalatesDone]
  );
  const inv = read && read.address === drawerId ? read.inv : null;
  useEffect(() => {
    if (read) landed(read.key);
  }, [read, landed]);
  useEffect(() => {
    if (error) landed(writeKey);
  }, [error, writeKey, landed]);
  useEffect(() => {
    if (drawerId && inv) onRead?.(drawerId, inv);
  }, [drawerId, inv, onRead]);
  const cancelling = !!inv && !!cancellingOn[inv.id];
  const noRow = (end: string) => (place ? end : (walkNote ?? undefined));
  // The report states the person and the time of the verdict that stands, on this
  // investigation or on another one, so the lines above it leave that act out.
  // The link to a newer investigation names no person, so the act stays then.
  const stands = inv ? standingAnalystOf(inv)?.investigationId : undefined;
  const inReport = stands === inv?.supersededBy ? undefined : stands;
  const acts = whoRow ? groupActs(whoRow).filter((a) => !a.invId || a.invId !== inReport) : [];
  // A hunt has no alert group.
  const noActs = whoAbsent && inv?.kind !== 'hunt';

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
      // The first control is Previous, Next or Close, by the place of the row,
      // so Enter after o left the row (WK-17).
      focusDialog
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
                  : noRow('This is the first alert group of the list.')
              }
            >
              {/* A phone has no room for the words: 5 px of Close was
                  outside the window at 360 px (WK-13). */}
              <span className="max-[439px]:sr-only">Previous</span>
            </Button>
          )}
          {place && (
            <span data-testid="drawer-position" className="whitespace-nowrap text-meta text-dim">
              <span className="font-mono tabular-nums">{place.at}</span> of{' '}
              <span className="font-mono tabular-nums">{place.of}</span>
            </span>
          )}
          {walkNote === ROW_LEFT && (
            <span data-testid="drawer-left-list" className="min-w-0 text-meta text-dim">
              {walkNote}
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
                  : noRow('This is the last alert group of the list.')
              }
            >
              <span className="max-[439px]:sr-only">Next</span> <ChevronRight size={13} aria-hidden />
            </Button>
          )}
          <div className="min-w-0 flex-1" />
          {inv && (
            <NavArrow
              to={`/investigation/${inv.id}`}
              state={{ from: '/alerts' }}
              data-testid="drawer-full-page"
              className="flex-none whitespace-nowrap"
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
          feed={peekFeed}
          ack={peek.invId ? undefined : peekAck}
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
      {/* Who acted on the alert group of the report, and when (P-09). The report
          states its own verdict, and it knows nothing of the group. */}
      {inv && (acts.length > 0 || noActs) && (
        <section data-testid="drawer-who" aria-label="Who acted on the alert group" className="border-b border-border-faint px-4 py-2.5">
          {noActs ? <p className="max-w-[80ch] text-meta text-dim">{WHO_ABSENT}</p> : <GroupWho acts={acts} />}
        </section>
      )}
      {inv && (
        <Investigation
          inv={inv}
          layout="drawer"
          onReHunt={onReHunt}
          onVerdictApplied={() => {
            // The receipt waits for the read of the drawer and not for the grid.
            onWrite();
            return readAfterWrite();
          }}
          onAcked={onAcked}
          onAckedPart={onWrite}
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
                  className="!h-auto min-h-7 max-w-full !whitespace-normal py-1 text-left"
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
