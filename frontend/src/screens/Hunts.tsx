import { pageScrollKey, usePageScroll } from '../lib/pageScroll';
import {
  AlertTriangle,
  CalendarClock,
  Check,
  ChevronDown,
  ChevronRight,
  Crosshair,
  Loader2,
  Pencil,
  Plus,
  RefreshCw,
  RotateCw,
  Trash2,
  X,
  Info,
} from 'lucide-react';
import { Button } from '../components/ui/Button';
import { CountBadge, StateChip, stateTone } from '../components/ui/Chip';
import { PageHeader } from '../components/ui/PageHeader';
import { SidewaysScroll } from '../components/ui/SidewaysScroll';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Checkbox } from '../components/Controls';
import { Definition } from '../components/Definition';
import { GridGapStrip, useGridGaps } from '../components/GridGapStrip';
import { LateNotice } from '../components/LateNotice';
import { FLOW_PARAM, FlowLink, HowThisFlowsDrawer } from '../components/HowThisFlows';
import { GlossaryButton } from '../components/Term';
import { HuntDegradedChip } from '../components/HuntDegradedChip';
import { ListToolbar } from '../components/ListToolbar';
import { cn } from '../lib/cn';
import { rowName } from '../lib/rowName';
import { scrollIntoViewSettled } from '../lib/scrollSettled';
import { utcStamp } from '../lib/timeRange';
import { useTabTitle } from '../lib/useTabTitle';
import { useListSelection } from '../lib/useListSelection';
import { useMediaQuery } from '../lib/useMediaQuery';
import { useSavedViews } from '../lib/useSavedViews';
import { CollapseChevron, Panel } from '../components/Panel';
import { RowTags, TagsHeader } from '../components/RowTags';
import { EmptyState, ErrorState, Freshness, LoadingState, PendingCount, SkeletonRows, StaleNotice } from '../components/States';
import { TimeRangeFilter, type CustomRange } from '../components/TimeRangeFilter';
import { STARTED_HUNT, demoBlocked, demoRefusal, useDemo } from '../lib/demo';
import { usePageWindow } from '../lib/usePageWindow';
import { BulkBar, pressClearsSelection } from '../components/BulkBar';
import { seesAdminControls } from '../lib/adminRead';
import { useSession } from '../shell/Session';
import { RelTime } from '../components/RelTime';
import { UtcTime } from '../components/UtcTime';
import {
  ApiError,
  bulkDeleteHunts,
  createHuntSchedule,
  deleteHunt,
  deleteHuntSchedule,
  getHunts,
  getHuntSchedules,
  getHuntStats,
  getHuntTotals,
  HUNTS_PAGE_CAP,
  huntLead,
  rehuntHunts,
  startHuntConsole,
  updateHuntSchedule,
} from '../lib/api';
import type { HuntKindTotals, HuntSchedule, HuntScheduleList } from '../lib/api';
import { huntOutcome, huntOutcomeText, huntStopLabel, outcomeLabel, outcomeMeta, statusDetail, statusMeta } from '../lib/labels';
import { HUNT_KIND } from '../lib/tokens';
import {
  STATUS_COMPLETE,
  STATUS_COULD_NOT_RUN,
  STATUS_RUNNING,
  TYPE_ALL,
  TYPE_CATALOG,
  TYPE_CAMPAIGN,
  TYPE_LEAD,
  TYPE_MANUAL,
  TYPE_SCHEDULE,
} from '../lib/tooltips';
import { useAsync } from '../lib/useAsync';
import { ASSESSMENT_LABEL, briefTitle, outcomeChipLabel, stripHuntVerb } from '../lib/huntBrief';
import { opposesVerdicts } from '../lib/leadWords';
import { actorWords } from '../lib/personWords';
import { useSectionCollapse } from '../lib/useSectionCollapse';
import type { HuntKind, HuntRehuntResult, HuntRow, HuntStatus, SavedViewQuery } from '../lib/types';
import { LEAD_ENTITY_PARAM, LEAD_TABS, LeadsStrip, WINDOWED_LEAD_TABS } from '../components/LeadsStrip';
import { ANALYTIC_FILTER_PARAMS, AnalyticsPanel } from '../components/AnalyticsPanel';
import { AnalyticHits } from '../components/AnalyticHits';
import { needsYouPart, useNeedsYouCount } from '../lib/needsYou';
import { NewHuntDrawer } from '../components/NewHuntDrawer';
import { getAnalytics, getHuntCatalog, type AnalyticsList, type HuntCatalog } from '../lib/api';
import { liveCoverage, liveCoverageWords } from '../lib/analyticRuns';
import { useChatActionRefresh } from '../lib/chatActions';
import { PressError } from '../components/PressError';
import { leadReason } from '../lib/leadReason';
import { hasFocus, useDeleteFocus } from '../lib/useInlineConfirmFocus';

// The three tabs of this screen, one for each job (design refresh
// 2026-11-22). Leads: decide on what the analytics put together. Hunts: start
// a hunt and read what a hunt found. Analytics: review what each analytic
// wrote, and approve, reject or change the analytic. The page was one column
// of six blocks, and the leads started two screens down (usability study
// 2026-11-22, D5).
export type HuntsTab = 'leads' | 'hunts' | 'analytics';

/** The parameters that describe one tab. A change of tab takes the
 *  parameters of the other tabs out of the address. */
const TAB_PARAMS: Record<HuntsTab, readonly string[]> = {
  leads: ['leads', 'lead_entity', 'lead_entity_label'],
  hunts: ['kind', 'new', 'objective'],
  analytics: ['hits', 'open'],
};

/**
 * The tab an address names. `?tab=` names it. An address with no `tab` is
 * the Leads tab, with two exceptions for the links that older surfaces and
 * bookmarks hold: a hunt list filter or the composer opens the Hunts tab,
 * and a hit filter or a hit anchor opens the Analytics tab.
 */
export function huntsTabOf(params: URLSearchParams, hash = ''): HuntsTab {
  const named = params.get('tab');
  if (named === 'leads' || named === 'hunts' || named === 'analytics') return named;
  if (params.has('hits') || hash === '#analytic-hits' || hash === '#shadow-hits') return 'analytics';
  if (params.has('kind') || params.get('new') === '1') return 'hunts';
  return 'leads';
}

function tabClass(active: boolean): string {
  return [
    'relative -mb-px inline-flex items-center whitespace-nowrap border-b-2 px-3 py-1.5 text-left text-body font-medium',
    active ? 'border-accent text-text' : 'border-transparent text-dim hover:text-text-2',
  ].join(' ');
}

// The four status words, in the order an analyst reads them: what runs, what
// records, what has never run, what stopped. The tab counted live and shadow
// and stopped, so "18 · 16 live · 1 shadow" left two analytics unaccounted
// for. A status with no analytics is left out: a standing zero says nothing.
const ANALYTIC_STATUS_WORDS = ['live', 'shadow', 'candidate', 'retired'] as const;

export function analyticsCountLine(
  list: AnalyticsList | null,
  catalog?: HuntCatalog | null,
): string | null {
  if (!list) return null;
  // L5: the live count states how the live analytics ran, from the run state
  // each row shows: "15 live (4 measuring, 11 blind)".
  const parts = ANALYTIC_STATUS_WORDS.filter((w) => (list.counts[w] ?? 0) > 0).map((w) =>
    w === 'live'
      ? liveCoverageWords(liveCoverage(list.analytics, catalog), !!catalog)
      : `${list.counts[w]} ${w}`,
  );
  return [String(list.analytics.length), ...parts].join(' · ');
}

/** What the time filter scopes on each tab, in words beside the filter. The
 *  Leads tab states the tab of the strip on screen (leadsWindowNote). */
const WINDOW_NOTE: Record<HuntsTab, string> = {
  leads:
    'The leads that need a decision or are in progress show at any age. ' +
    'The filter sets the window of the tabs Closed, Fleet condition and All.',
  hunts: 'The filter sets the window of the hunt list and of the counts above.',
  analytics:
    'The filter sets the window of the hits and of the table of the analytics. An unread shadow hit shows at any age.',
};

/**
 * What the time filter scopes on the Leads tab. The note read "The filter
 * sets the window of the closed leads." on each tab of the strip (review
 * R19). The tab Fleet condition reads the window too, and a host filter
 * reads no window. The All tab reads the window too (decision 45). The rule is the rule of LeadsStrip: a host filter
 * sets no window, and WINDOWED_LEAD_TABS read the window.
 */
export function leadsWindowNote(params: URLSearchParams): string {
  if ((params.get(LEAD_ENTITY_PARAM) ?? '').trim()) {
    return 'The filter does not change the leads of one host. Each tab shows the leads of the host at any age.';
  }
  const wanted = LEAD_TABS.find((t) => t.id === params.get('leads'))?.id ?? 'needs_decision';
  if (!WINDOWED_LEAD_TABS.has(wanted)) return WINDOW_NOTE.leads;
  return (
    'The filter sets the window of this tab. A lead shows when its newest observation or its dismissal is in the window. ' +
    'The tabs Needs decision and In progress show each lead at any age.'
  );
}

/** The count of the leads that wait on a decision, with its window. */
export function leadsWaitingWords(n: number): string {
  return `${n === 1 ? '1 lead needs' : `${n} leads need`} a decision, at any age.`;
}

/** The block the Scheduled hunts chevron folds. */
const SCHEDULES_BODY_ID = 'scheduled-hunts-body';

// The backend floors a schedule's interval at 60 minutes (MIN_INTERVAL_MINUTES);
// mirror that here so the picker can't offer an interval the API would clamp.
const MIN_INTERVAL_MINUTES = 60;

// ---------------------------------------------------------------------------
// Hunt Console — describe a hunt in plain language; the agent correlates across
// hosts/time and lands findings + a narrative (a HuntReport). Read-only. The
// list + stats are real (/api/v1/hunts*), starting a hunt spawns a background
// run and navigates to its live detail.
// ---------------------------------------------------------------------------

// 28px checkbox · objective · started by · findings · hosts · status ·
// started · actions (re-hunt + delete). The actions gutter grew from 44px to
// fit two icon buttons.
//
// Started by sits beside the objective, as the mockup draws it: the first
// question about a row is whose question it answers.
//
// The objective was the only `1fr` track, so below 1100px it took the whole
// shortfall and the row read "Hunt for hosts b…" while Findings and Hosts each
// held their full width for one digit. The objective now has a floor, and
// the two counters carry floors well under their preferred width, so the
// browser takes the shortfall from them first.
// K7: the status column fits the longest outcome, "No threat found, visibility
// gap", on one line. At 100 px an outcome wrapped onto two lines in every row
// that held it. In a narrow window the words wrap under the dot.
// Review 2026-12-05, hunt-13: the fixed 220 px stood mostly empty. The track
// now has a floor and a share of the free width.
// Review 2026-12-06, hunt-w12: the floor is 120 px, so the objective takes
// the width. The long outcome wraps under the dot at 1100 px.
// Walk 5, 2026-12-06, hunt-objects-z2: at 100 px "No threat found" wrapped
// to two lines at 1100 and 1280 px. It needs 112 px with its dot and its
// padding, so the floor is 120 px.
export const STATUS_COLUMN = 'minmax(120px,1fr)';
// The chips of a hunt sit in the tags column before the actions: the hunt
// kind, the synthetic mark and the chat count. The objective cell holds the
// objective and nothing else, so every objective starts at the same x
// (owner, 2026-10-07). The objective wraps whole, so its floor is lower than
// when it held the chips. The table fits a 1280px window and scrolls
// sideways under the sum of the floors.
// The objective is the widest track: it held about 250 px and wrapped to
// seven lines while the status and tags columns stood empty (review
// 2026-12-05, hunt-13). The status and tags tracks share the rest in the
// ratio 1 to 0.6 above their floors. The status words wrap under the dot.
// Review 2026-12-06, hunt-13: at 1100 px the table scrolled sideways and cut
// the tags column. The floors now sum to 830 px with the gaps and the padding,
// which the card holds at 1100 px. The objective shows its first sentence, so
// it needs less floor, and the starter and the age are short words.
// Review 2026-12-06, hunt-w12: at 1100 px the objective held about 150 px,
// and one manual objective wrapped to 12 lines. Its floor is now 224 px. The
// status, age and tags floors give the width, and the starter floor holds
// its head "Started by" on one line. The sum of the floors stays
// at 830 px and the card holds the table at 1100 px with no sideways scroll.
// Review 2026-12-06, hunt-x14: at 1100 px the Findings track held 55 px for
// a wider head, and the heads Findings and Hosts touched. The Findings floor
// is now 64 px, and the 12 px come from the tags floor, so the sum stays.
// The tags track grows to its content when the width allows, so a campaign
// chip does not reach under the row actions at 1440 px.
// Review 2026-12-06, hunt-x7 and hunt-x14: at 1100 px the tags track held
// 54 px, and a campaign chip of 133 px reached under the row actions. The
// chip now puts its state on a second line, and its name needs 89 px. The
// tags floor is 96 px, so a campaign number of two digits fits. The 44 px
// come from the objective floor and the status floor, so the sum stays.
// Review 2026-12-07, hunt-y2: each row is its own grid, so a track of
// max-content took the width of the chips of that row. A tagged row was 61 px
// off its heads at 1440 px. The tags track has no content size now. It grows
// with the viewport from the 96 px floor to 10.5vw, 134 px at 1280 px, and it
// is the same for the head and every row.
// Walk 5, 2026-12-06, hunt-objects-z2: Findings and Hosts grew to 100 and
// 90 px for one digit before the status track had its share. Each now holds
// 64 px at most, which holds the numbers and the heads. The status floor
// grows by 20 px, and the objective floor gives the 18 px, so the sum of the
// floors stays at 830 px.
const GRID = `28px minmax(182px,3fr) minmax(72px,88px) 64px minmax(48px,64px) ${STATUS_COLUMN} 52px minmax(96px,10.5vw) 56px`;
const GRID_MIN_WIDTH = 830;
/** The width where the table shows the Status column. In a narrower window the
 *  column that holds the answer of each hunt was off the screen, so its cell
 *  moves under the objective, as Work does on Hosts (HHC2-15). */
const STATUS_COLUMN_QUERY = '(min-width: 768px)';
// The same tracks with no status, and the floor with no status and no gap.
const GRID_NARROW = GRID.replace(` ${STATUS_COLUMN}`, '');
const GRID_NARROW_MIN_WIDTH = 700;

// The window this screen lands on, and the one a saved view that names no
// window restores. Named so the two cannot drift apart.
//
// Seven days, not one. The hits block reads 7 days and the leads block reads
// all time, so a 24 h hunt list put three windows on one spine: the page read
// "0 hunts" directly under three leads that each offered Read hunt, over a
// database holding 17 hunts. `?range=` still overrides it.
const DEFAULT_RANGE = '7d';

// The presets of the filter, as before the hook (bulk plan, decision 45:
// Hunts "as now"). The hook offers 24h, 7d and 30d by default, and it reads
// a preset that the page does not offer as the default. A link or a saved
// view with range=3d then read 7 days (review of lane D, finding 3).
const HUNTS_PRESETS = ['15m', '1h', '4h', '24h', '3d', '7d', '30d'];

/** The chip of the Archived view of the hunt list, and its hover. The list
 *  had no path to an archived hunt after the Undo toast closed (review of
 *  lane D, finding 10). */
export const HUNTS_ARCHIVED_CHIP = 'Archived';
export const HUNTS_ARCHIVED_TITLE =
  'Show the archived hunts of this window. Select a hunt and press Restore to put it back on the list.';
/** The line over the Archived view. */
export const HUNTS_ARCHIVED_NOTE =
  'The list shows the archived hunts of this window. Restore puts a hunt back on the list.';

/** The window in words, for a sentence. A custom window has no short name, so
 *  it stays "this window". */
function windowWords(range: string): string {
  if (!/^\d+[mhd]$/.test(range)) return 'this window';
  const n = Number(range.slice(0, -1));
  const unit = range.endsWith('m') ? 'minute' : range.endsWith('h') ? 'hour' : 'day';
  // "the last hour": "the last 1 hour" is not English (HHC-52).
  return n === 1 ? `the last ${unit}` : `the last ${n} ${unit}s`;
}

// The type chips: how a hunt came to exist. The list holds agent runs only, so
// the chips read Manual, Schedule and Lead. 'chat' is the storage kind for a
// hunt an analyst typed and reads as "Manual". The storage keeps `kind`; the
// label says type.
//
// `empty` is the noun the empty state uses when the chip, not the window,
// left the table bare. It says "hunts from a schedule" for Schedule: the
// table lists the hunts a schedule started, and the panel titled "Scheduled
// hunts" further down lists the schedules themselves, so "No scheduled hunts"
// directly above three of them read as a contradiction.
//
// Catalog lists the runs the analytic sweep recorded. The list with no type
// holds them too, and the bell links a folded sweep line to this chip. The
// storage kind of a catalog run is `triggered`.
// Campaign lists the hunts that soc-ai started on a change of a campaign. It
// is a starter and no stored kind, so the screen also keeps only the rows with
// that starter: a server that does not know the type sends every hunt.
type HuntKindFilter = HuntKind | 'all' | 'campaign';
const DEFAULT_KIND: HuntKindFilter = 'all';
type KindChip = { id: HuntKindFilter; label: string; empty: string; title: string };
/** The runs the analytic sweep recorded. */
const CATALOG_KIND: KindChip = {
  id: 'triggered',
  label: 'Catalog',
  empty: 'catalog hunts',
  title: TYPE_CATALOG,
};
const KIND_CHIPS: KindChip[] = [
  { id: 'all', label: 'All', empty: 'hunts', title: TYPE_ALL },
  { id: 'chat', label: 'Manual', empty: 'manual hunts', title: TYPE_MANUAL },
  { id: 'scheduled', label: 'Schedule', empty: 'hunts from a schedule', title: TYPE_SCHEDULE },
  { id: 'lead', label: 'Lead', empty: 'lead hunts', title: TYPE_LEAD },
  { id: 'campaign', label: 'Campaign', empty: 'campaign hunts', title: TYPE_CAMPAIGN },
  CATALOG_KIND,
];
const isKindFilter = (v: unknown): v is HuntKindFilter => KIND_CHIPS.some((c) => c.id === v);

// Who started the hunt, then the reason. The starter is the CLASS, and
// startedBy is the actor name. The cell read "catalog", "schedule" and
// "lead 1" for soc-ai (HHC-17). An analyst can start the hunt of a lead, and
// the server stores that hunt with the starter "lead" too, so the cell reads
// the actor and does not assume soc-ai.
const starterText = (h: HuntRow): ReactNode => {
  const who = h.startedBy && h.startedBy !== '\u2014' ? actorWords(h.startedBy) : null;
  switch (h.starter) {
    case 'lead':
      return (
        <>
          {who ?? 'soc-ai'}, from{' '}
          {h.leadId != null ? (
            <Link to={`/leads/${h.leadId}`} className="whitespace-nowrap text-accent hover:underline">
              lead {h.leadId}
            </Link>
          ) : (
            'a lead'
          )}
        </>
      );
    case 'schedule':
      return 'soc-ai, on schedule';
    case 'catalog':
      return 'soc-ai, from the catalog';
    case 'campaign':
      return 'soc-ai, for a campaign';
    default:
      return who ?? 'an analyst';
  }
};

/** The plain title of a hunt. The server writes it once for the list, the
 *  hunt page and the bell: a catalog run reads "<analytic>, last 24 h" and a
 *  lead hunt "Lead 6 hunt: domainadmin on SR-DC01". An older server sends no
 *  title, and the row then reads the objective. */
const rowTitle = (h: Pick<HuntRow, 'objective' | 'title'>): string =>
  // The first sentence of the objective, as the hunt page heading reads it.
  // A manual objective of three sentences read as a bold headline of five
  // lines, and the list and the page named one hunt two ways (review
  // 2026-12-06, hunt-12). The cell shows the rest below the name (rowRest).
  briefTitle(stripHuntVerb(h.title || h.objective));

/** The name of a hunt for the controls of its row (lib/rowName.ts). "Hunt
 *  again" and a catalog hunt repeat the title, so the start time stands in it. */
const huntRowName = (h: Pick<HuntRow, 'objective' | 'title' | 'ts'>): string =>
  rowName(rowTitle(h), h.ts && `started ${utcStamp(h.ts, { seconds: true })}`);

/** The name of a schedule for the controls of its row. */
const scheduleRowName = (s: Pick<HuntSchedule, 'objective' | 'intervalMinutes'>): string =>
  rowName(s.objective, `every ${intervalLabel(s.intervalMinutes)}`);

/** The state word of a schedule, on its switch. */
const scheduleStateWord = (enabled: boolean, masterOn: boolean): string =>
  !enabled ? 'paused' : masterOn ? 'on' : 'on (paused)';

/** The sentences of the objective after the name of the row. The cell shows
 *  them whole in the dim tone: the owner rule keeps the whole objective in
 *  the cell (2026-10-07), so the name does not hide the rest. */
const rowRest = (h: Pick<HuntRow, 'objective' | 'title'>): string => {
  const whole = stripHuntVerb(h.title || h.objective).trim();
  const name = rowTitle(h);
  return whole.startsWith(name) ? whole.slice(name.length).replace(/^[.!?]+\s*/, '').trim() : '';
};

/** True when the Started by cell already names the type of the hunt, so the
 *  tags column shows no type chip: "lead 2" beside a LEAD chip said one fact
 *  twice (review 2026-12-05, hunt-13). */
const starterNamesKind = (h: Pick<HuntRow, 'starter'>): boolean =>
  h.starter === 'lead' || h.starter === 'catalog' || h.starter === 'schedule' || h.starter === 'campaign';

// Raw rehunt skip-reason codes (routes_hunts.py::bulk_rehunt) → friendly text.
// Unknown codes fall through to the raw code so a new backend reason is never
// silently swallowed (mirrors Investigations' rehuntSkipReason).
const REHUNT_SKIP_REASONS: Record<string, string> = {
  not_found: 'not found',
  running: 'still running',
  queued: 'queued. Select fewer hunts and hunt again.',
  could_not_start: 'could not start',
};
/** The hover of "Hunt again" in the bar of the list. */
export const HUNT_AGAIN_TITLE =
  'Hunt again with each selected objective. A few hunts start at once, and the others wait.';
const rehuntSkipReason = (code: string): string => REHUNT_SKIP_REASONS[code] ?? code;

// The header's count line reads "7 hunts · 10 findings · 1 in progress",
// lowercased and de-pluralised at 1 ("1 hunt", never "1 hunts"). The `ss`
// guard keeps "In progress" whole; an English noun ending in `ss` is not a
// plural, and that label is a phrase, not a count noun. `value` is compared
// as a string so it works whether the source is the server's HuntStat
// (string value) or the window-derived stats below (numeric value).
const statNoun = (s: { label: string; value: string | number }): string => {
  const plural = s.label.endsWith('s') && !s.label.endsWith('ss');
  const label = String(s.value) === '1' && plural ? s.label.slice(0, -1) : s.label;
  return label.toLowerCase();
};

/** The outcome of a hunt that could not run or stopped. Its findings are
 *  failed-query records, so the cell states no count. A hunt with no answer
 *  ran: the cell states its findings, as its page does. The cell read a dash
 *  beside a page that read "5 findings: 3 visibility gaps, 2 observations"
 *  (review 2026-12-05, hunt-f6). */
const NO_COUNT_OUTCOMES = new Set(['could_not_run']);

/** The outcomes that did not test the objective. The hover of the cell names
 *  the outcome and its reason. */
const UNTESTED_OUTCOMES = new Set(['could_not_run', 'no_answer', 'no_threat_gap']);

/** F4: the cell and the header counted threat findings under the word
 *  Findings, so a hunt with one finding read 0 and one with six read 1. The
 *  cell states every finding. The threat count has one format, and the status
 *  cell states it: "3 confirmed, 1 needs more info, of 4 threat findings". The
 *  cell read "7 · 4 threat" beside "3 of 7 findings are threats" before
 *  (review 2026-11-12). The outcome comes from lib/labels.ts. */
/** Whether the findings cell of a row states a count. The header counts the
 *  findings of these rows only, so the two agree. */
function findingsCellCounts(h: HuntRow): boolean {
  const outcome = huntOutcome(h);
  return !(outcome && NO_COUNT_OUTCOMES.has(outcome));
}

function findingsCellText(h: HuntRow): string {
  // Dim words, no dash: the hover states the reason (review 2026-12-06,
  // hunt-x7).
  if (!findingsCellCounts(h)) return 'not counted';
  return String(h.findingCount ?? 0);
}

/** The hunt a schedule last started. The server sends it beside the schedule
 *  row, and an older server sends nothing. */
function lastHuntOf(s: HuntSchedule): string | null {
  return (s as HuntSchedule & { lastHuntId?: string | null }).lastHuntId ?? null;
}

function findingsCellTitle(h: HuntRow): string | undefined {
  const outcome = huntOutcome(h);
  if (outcome && UNTESTED_OUTCOMES.has(outcome)) {
    // The outcome in the words of lib/labels.ts, then the reason the server
    // wrote, then where the findings are.
    const reason = h.outcome_headline ? ` ${h.outcome_headline}` : '';
    const n = h.findingCount ?? 0;
    const where = n > 0 ? ` The hunt page lists its ${n} finding${n === 1 ? '' : 's'}.` : '';
    return `${huntStopLabel(h) ?? outcomeLabel(outcome)}.${reason}${where}`;
  }
  const threats = h.threatFindingCount ?? h.findingCount;
  const other = h.findingCount - threats;
  return other > 0 ? `${threats} threat finding${threats === 1 ? '' : 's'} · ${other} other finding${other === 1 ? '' : 's'}: visibility gaps and observations` : undefined;
}

function StatusDot({
  status,
  outcome,
  outcomeLabel: serverLabel,
  row,
}: {
  status: HuntStatus;
  outcome?: HuntRow['outcome'];
  outcomeLabel?: string;
  /** The counts of the row. An older server sends no label, and the row
   *  writes the count sentence from them. */
  row?: HuntRow;
}) {
  // One outcome per hunt, in the words and the colour of lib/labels.ts. A hunt
  // that could not run is grey and a hunt that found a threat is red. The list
  // compared the legacy codes, so a could-not-run row wore the green dot of a
  // clean hunt. A complete row from an older server with no outcome reads its
  // status.
  const key = huntOutcome({ status, outcome });
  const m = key ? outcomeMeta(key) : statusMeta(status);
  // One sentence per status, the words of Frame 7. A stopped hunt names its
  // stop.
  const title =
    status === 'running'
      ? STATUS_RUNNING
      : key === 'could_not_run'
        ? status === 'complete'
          ? STATUS_COULD_NOT_RUN
          : statusDetail(status, 'hunt')
        : status === 'complete'
          ? STATUS_COMPLETE
          : undefined;
  // The backend names the outcome of a complete hunt. Its word wins, because
  // the client word disagreed with the hunt page beside it.
  // An investigating hunt also carries its count, "Investigating 2 of 3
  // findings", which the client word cannot state.
  // A hunt that stopped reads the words of the hunt page, the lead page and
  // the campaign fold: "Stopped with an error after 14 steps" (F5).
  const label =
    status === 'complete' || status === 'investigating'
      ? serverLabel || (row ? huntOutcomeText({ ...row, outcome_label: null }) : null) || m.label
      : (huntStopLabel({ status, steps: row?.steps }) ?? m.label);
  // The answer split of the hunt page (lib/huntBrief.ts answerSplit): the
  // verdicts claim one assessment and the hunt states the opposite. The
  // verdicts set the chip, and the hover names the answer of the hunt.
  const stated = row?.stated_assessment ?? row?.assessment ?? null;
  const split = status === 'complete' && stated !== null && opposesVerdicts(key, stated);
  // Verdicts that oppose the answer of the hunt keep the chip, and the hover
  // states the answer. The rule before decision D-39 left the chip to the
  // answer, and the row read "Malicious" (HHC-01).
  const hover = [title, split ? `Hunt answer: ${ASSESSMENT_LABEL[stated]}.` : null].filter(Boolean).join(' ');
  // A confirmed threat reads as the hunt page chip reads it, in the threat
  // tone: "1 threat finding confirmed". The whole count sentence took three
  // lines in the chip. It is the dim second line, and only when the hunt has
  // another threat finding to count (HHC-28). The sentence states its total,
  // so no separator is read here.
  const confirmed =
    status === 'complete' && key === 'threats_confirmed'
      ? (row?.findingsConfirmed ?? Number(/^(\d+) confirmed/.exec(label)?.[1] ?? 0))
      : 0;
  // The label of a hunt that did not confirm a threat holds the outcome and
  // its counts: "Did not confirm a threat · 1 finding needs more info". The
  // chip holds the outcome, and the counts are the second line.
  const cut = key === 'not_confirmed' || key === 'no_threat_confirmed' ? label.indexOf(' · ') : -1;
  const chip = confirmed > 0 ? outcomeChipLabel('threats_confirmed', label, null, confirmed) : cut > 0 ? label.slice(0, cut) : label;
  const threats = Number(/\bof (\d+) threat findings?$/.exec(label)?.[1] ?? 0);
  const counts = confirmed > 0 ? (threats > 1 ? label : null) : cut > 0 ? label.slice(cut + 3) : null;
  const dataSplit = confirmed > 0 && split ? 'verdicts' : undefined;
  // The chip leaves words out, so the hover opens with the whole label.
  const whole = chip === label ? hover : [`${label}.`, hover].filter(Boolean).join(' ');
  if (counts) {
    return (
      <span
        className="flex flex-col items-start gap-0.5 text-meta"
        title={whole}
        data-testid="hunt-status"
        data-tone={stateTone(m.tone)}
        data-split={dataSplit}
      >
        <StateChip tone={stateTone(m.tone)} testId="hunt-status-outcome">
          {chip}
        </StateChip>
        <span data-testid="hunt-status-counts" className="text-dim">
          {counts}
        </span>
      </span>
    );
  }
  // The state chip of the console, as on the Leads tab: the status was
  // coloured text with no wash, a second style for one fact (review
  // 2026-12-06, hunt-x7).
  return (
    <StateChip
      tone={stateTone(m.tone)}
      title={whole || undefined}
      testId="hunt-status"
      pulse={status === 'running'}
      data-split={dataSplit}
    >
      {chip}
    </StateChip>
  );
}

/** The status of one row. It stands in its column, or under the objective in a
 *  narrow window. */
function StatusCell({ row, className }: { row: HuntRow; className?: string }) {
  return (
    <div className={cn('flex flex-wrap items-center gap-x-2 gap-y-1', className)}>
      <StatusDot status={row.status} outcome={row.outcome} outcomeLabel={row.outcome_label} row={row} />
      {/* A hunt that completed in a degraded state: its model returned no
          reasoning trace. The row read "Complete" and nothing more (prod,
          2026-11-03). */}
      {row.degraded && <HuntDegradedChip note={row.degradedNote} testId={`hunt-degraded-${row.id}`} />}
    </div>
  );
}

// Human-friendly interval label: 60 → "1h", 90 → "1h 30m", 1440 → "24h".
function intervalLabel(minutes: number): string {
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  if (h === 0) return `${m}m`;
  return m === 0 ? `${h}h` : `${h}h ${m}m`;
}

/** The interval that Save writes for the number in the field. */
function savedInterval(minutes: number): number {
  return Math.max(MIN_INTERVAL_MINUTES, Math.round(minutes) || MIN_INTERVAL_MINUTES);
}

// ---------------------------------------------------------------------------
// Scheduled hunts — recurring hunts fired on an interval by the backend loop
// (gated behind the ``hunt_schedules_enabled`` master switch in Config). Each
// schedule is an objective + interval-minutes + enable toggle; add / edit /
// delete inline. Landing hunts are tagged ``scheduled`` and appear in the list
// above like any other hunt.
// ---------------------------------------------------------------------------
function ScheduledHunts() {
  const navigate = useNavigate();
  // The fold of this section. Nothing links to it, so it holds its own.
  const fold = useSectionCollapse('schedules');
  const demo = useDemo(); // read-only demo: schedule writes show a note, never POST/PATCH/DELETE
  const [reloadKey, setReloadKey] = useState(0);
  const { data, loading, error } = useAsync<HuntScheduleList>(getHuntSchedules, [reloadKey]);
  const schedules = data?.schedules;
  // Defaults to true (no false "paused" flash) until the first response lands —
  // loading/error states already gate the row list below.
  const masterSwitchOn = data?.masterSwitchEnabled ?? true;

  // The add/edit form state. ``editing`` holds the id being edited (null = the
  // add form). Kept flat (not a modal) — modest inline editor, like ManagedList.
  const [editing, setEditing] = useState<number | null>(null);
  const [objective, setObjective] = useState('');
  const [interval, setIntervalMin] = useState(MIN_INTERVAL_MINUTES);
  const objectiveRef = useRef<HTMLInputElement>(null);
  const formRef = useRef<HTMLDivElement>(null);
  const [busy, setBusy] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = useState<number | null>(null);
  const deleteFocus = useDeleteFocus(pendingDelete, () => setPendingDelete(null));
  // Only an admin can add, change or delete a schedule. An analyst filled the
  // form, and the server refused only after Save (HHC-21). The demo shows each
  // control, and the press shows the demo note.
  const { me } = useSession();
  const canChange = !me || seesAdminControls(me.role);

  const reload = () => setReloadKey((k) => k + 1);
  /** Give the focus back to the pencil of the row that was in edit. */
  const focusPencil = (id: number | null) =>
    document.querySelector<HTMLElement>(`[data-schedule-edit="${id}"]`)?.focus();
  const resetForm = () => {
    setEditing(null);
    setObjective('');
    setIntervalMin(MIN_INTERVAL_MINUTES);
    setFormErr(null);
  };

  const startEdit = (s: HuntSchedule) => {
    setEditing(s.id);
    setObjective(s.objective);
    setIntervalMin(s.intervalMinutes);
    setFormErr(null);
    objectiveRef.current?.focus();
  };

  const save = async () => {
    const obj = objective.trim();
    if (!obj || busy) return;
    const blocked = demoBlocked(demo);
    if (blocked) { setFormErr(blocked); return; } // demo: no doomed write
    const mins = savedInterval(interval);
    setBusy(true);
    setFormErr(null);
    try {
      if (editing !== null) {
        await updateHuntSchedule(editing, { objective: obj, interval_minutes: mins });
      } else {
        await createHuntSchedule({ objective: obj, interval_minutes: mins, enabled: true });
      }
      // A browser drops the focus of a button that goes off. After Add the
      // focus goes to the objective, and after Save to the row of the schedule
      // (obs-10). It leaves a control outside the form alone.
      if (hasFocus(formRef.current)) {
        if (editing !== null) focusPencil(editing);
        else objectiveRef.current?.focus();
      }
      resetForm();
      reload();
    } catch (e: unknown) {
      if (hasFocus(formRef.current)) objectiveRef.current?.focus();
      setFormErr(e instanceof Error ? e.message : 'Could not save the schedule.');
    } finally {
      setBusy(false);
    }
  };

  // A refused toggle or delete must say so. Both routes are admin-only, and the
  // role can change after the page opened, so a click can still be answered
  // with a 403 — and this list is not polled, so nothing would ever correct a
  // pill that silently stayed put while the schedule kept firing. The message
  // lands in the same slot the add/edit form uses.
  const writeFailure = (e: unknown, fallback: string): string => {
    if (e instanceof ApiError && e.status === 403) return 'Only an admin can change schedules.';
    return e instanceof Error ? e.message : fallback;
  };

  const toggleEnabled = async (s: HuntSchedule) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setFormErr(blocked); return; } // demo: no doomed write
    setFormErr(null);
    try {
      await updateHuntSchedule(s.id, { enabled: !s.enabled });
    } catch (e: unknown) {
      setFormErr(writeFailure(e, 'Could not update the schedule.'));
    }
    reload();
  };

  const removeOne = async (id: number) => {
    const blocked = demoBlocked(demo);
    if (blocked) { setFormErr(blocked); deleteFocus.refused(id); return; } // demo: no doomed write
    setFormErr(null);
    try {
      await deleteHuntSchedule(id);
      if (editing === id) resetForm();
      deleteFocus.deleted(id);
      setPendingDelete(null);
    } catch (e: unknown) {
      setFormErr(writeFailure(e, 'Could not delete the schedule.'));
      deleteFocus.refused(id);
    }
    reload();
  };

  return (
    <Panel className="mt-5">
      <div className="flex items-center gap-1.5 border-b border-border px-4 py-3 text-body font-semibold">
        <CollapseChevron
          collapsed={fold.collapsed}
          onToggle={fold.toggle}
          section="Scheduled hunts"
          controls={SCHEDULES_BODY_ID}
        />
        <CalendarClock size={15} className="text-accent" /> Scheduled hunts
        {schedules && (
          <span className="font-mono text-meta font-normal text-faint">
            · {schedules.length}
          </span>
        )}
      </div>

      {/* What a schedule is, before the schedules. The definition stays while
          the section is folded: a folded block still says what it holds. */}
      {/* The header of the page holds the link to the chart. The line held a
          third one in the first screen (review 2026-12-06, hunt-x7). */}
      <Definition of="schedule" className="px-4 pt-2.5" link={false} />

      {/* The banner's CTA deep-links to a Config toggle that is itself demo-
          guarded — a dead-end in the read-only demo — so suppress it in demo mode
          ONLY. The "on (paused)" pills below still render (that IS the 1.2.4
          feature); only this banner is hidden. Live behavior is unchanged. */}
      {data && !masterSwitchOn && !demo && (
        <div className="flex items-center gap-2 border-b border-warn/25 bg-warn/5 px-4 py-2.5 text-meta text-warn">
          <AlertTriangle size={14} className="flex-none" />
          <span>
            Scheduled hunts are paused globally.{' '}
            {canChange ? (
              <>
                <button
                  type="button"
                  onClick={() => navigate('/config#triage-automation')}
                  className="font-semibold underline decoration-warn/50 underline-offset-2 hover:decoration-warn"
                >
                  Turn them on in Settings
                </button>
                .
              </>
            ) : (
              'An admin can turn them on in Settings.'
            )}{' '}
            Each row below shows its own state. No schedule fires until the global
            switch is on.
          </span>
        </div>
      )}

      {fold.collapsed ? (
        <div id={SCHEDULES_BODY_ID} className="pb-2" />
      ) : (
        <div id={SCHEDULES_BODY_ID} tabIndex={-1} className="focus-visible:-outline-offset-2">
      {loading && !data ? (
        <LoadingState label="Loading schedules" />
      ) : error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <>
          {!schedules || schedules.length === 0 ? (
            <EmptyState>{canChange ? 'No scheduled hunts. Add one below.' : 'No scheduled hunts.'}</EmptyState>
          ) : (
            schedules.map((s) => (
              <div
                key={s.id}
                data-testid={`schedule-row-${s.id}`}
                data-delete-row={s.id}
                tabIndex={-1}
                data-editing={editing === s.id || undefined}
                className={cn(
                  'flex flex-wrap items-center gap-3 border-b border-border px-4 py-3 last:border-0 focus-visible:-outline-offset-2 lg:flex-nowrap',
                  editing === s.id && 'bg-accent/[0.08]',
                )}
              >
                {canChange ? (
                  <button
                    type="button"
                    role="switch"
                    aria-checked={s.enabled}
                    onClick={() => { void toggleEnabled(s); }}
                    // One name in each state: aria-checked says the state.
                    aria-label={`Schedule: ${scheduleRowName(s)}`}
                    title={
                      !s.enabled
                        ? 'The schedule is paused. Select to turn it on.'
                        : masterSwitchOn
                          ? 'The schedule is on. Select to pause it.'
                          : 'The schedule is on. The global switch in Settings is off. This schedule does not fire.'
                    }
                    className={`inline-flex flex-none items-center gap-1.5 rounded-chip border px-2 py-0.5 text-micro font-semibold uppercase tracking-caps ${
                      s.enabled && masterSwitchOn
                        ? 'border-accent/40 bg-accent/10 text-accent'
                        : 'border-border-strong bg-surface-2 text-faint'
                    }`}
                  >
                    {/* The track of a switch: the word alone read as a label. */}
                    <span
                      aria-hidden
                      className={`flex h-2.5 w-[18px] flex-none items-center rounded-full border border-current px-px ${
                        s.enabled ? 'justify-end' : 'justify-start'
                      }`}
                    >
                      <span className="h-1.5 w-1.5 rounded-full bg-current" />
                    </span>
                    <span>{scheduleStateWord(s.enabled, masterSwitchOn)}</span>
                  </button>
                ) : (
                  <span className="flex-none text-meta text-dim">{scheduleStateWord(s.enabled, masterSwitchOn)}</span>
                )}
                <div className="min-w-0 flex-1">
                  <div
                    data-testid={`schedule-objective-${s.id}`}
                    className="break-words text-body leading-[1.4] text-text"
                    title={s.objective}
                  >
                    {s.objective}
                  </div>
                  <div className="mt-0.5 text-meta text-faint">
                    {/* The form is under all rows, so the row says that it is
                        the one in the form (HHC-35). */}
                    {editing === s.id && <span className="mr-2 font-semibold text-accent">In edit</span>}
                    every {intervalLabel(s.intervalMinutes)}
                    {/* F17: "last ran" was plain text. It links the hunt the
                        schedule started when the store still holds it. */}
                    {s.lastRunAt ? (
                      <>
                        {' · last ran '}
                        {lastHuntOf(s) ? (
                          <Link
                            data-testid={`schedule-last-hunt-${s.id}`}
                            to={`/hunts/${encodeURIComponent(lastHuntOf(s) ?? '')}`}
                            className="underline hover:text-accent"
                          >
                            <UtcTime iso={s.lastRunAt} />
                          </Link>
                        ) : (
                          <UtcTime iso={s.lastRunAt} />
                        )}
                      </>
                    ) : (
                      ' · never run'
                    )}
                  </div>
                </div>
                {canChange && (
                  <div className="flex flex-none items-center gap-2">
                    <Button
                      variant="quiet"
                      data-schedule-edit={s.id}
                      onClick={() => startEdit(s)}
                      title="Edit schedule"
                      aria-label={`Edit schedule: ${scheduleRowName(s)}`}
                      icon={<Pencil size={14} />}
                      className="px-1.5"
                    />
                    {pendingDelete !== s.id && (
                      <Button
                        variant="quiet"
                        data-delete-opener={s.id}
                        onClick={() => setPendingDelete(s.id)}
                        title="Delete schedule"
                        aria-label={`Delete schedule: ${scheduleRowName(s)}`}
                        icon={<Trash2 size={13} />}
                        className="px-1.5"
                      />
                    )}
                  </div>
                )}
                {/* The question and two words. A red check mark and a cross asked
                    nothing, and a check mark reads as "accept" (HHC-22). In a
                    narrow window the confirm takes its own line. */}
                {canChange && pendingDelete === s.id && (
                  <div
                    data-testid={`schedule-delete-confirm-${s.id}`}
                    className="flex basis-full flex-wrap items-center justify-end gap-2 lg:basis-auto"
                    onKeyDown={deleteFocus.onKeyDown}
                  >
                    <span className="text-meta text-text-2">Delete this schedule?</span>
                    <Button
                      variant="danger"
                      onClick={() => { void removeOne(s.id); }}
                      title="Confirm delete"
                      aria-label={`Confirm delete: ${scheduleRowName(s)}`}
                    >
                      Delete
                    </Button>
                    <Button
                      variant="quiet"
                      onClick={deleteFocus.cancel}
                      data-delete-cancel={s.id}
                      aria-label={`Cancel delete: ${scheduleRowName(s)}`}
                    >
                      Cancel
                    </Button>
                  </div>
                )}
              </div>
            ))
          )}

          {/* add / edit form */}
          {canChange ? (
            <div ref={formRef} className="flex flex-wrap items-center gap-2 px-4 py-3">
              <input
                ref={objectiveRef}
                aria-label="Hunt objective of the schedule"
                value={objective}
                onChange={(e) => setObjective(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void save();
                }}
                placeholder={
                  editing !== null ? 'Edit the hunt objective' : 'New recurring hunt objective'
                }
                className="min-w-[240px] flex-1 rounded-control border border-border-input bg-bg px-3 py-2 text-body text-text outline-none focus:border-accent"
              />
              <span className="flex flex-wrap items-center text-meta text-dim">
                <label className="flex items-center gap-1.5">
                  every
                  <input
                    type="number"
                    min={MIN_INTERVAL_MINUTES}
                    step={30}
                    value={interval}
                    onChange={(e) => setIntervalMin(Number(e.target.value))}
                    className="w-[80px] rounded-control border border-border-input bg-bg px-2 py-2 text-body tabular-nums text-text outline-none focus:border-accent"
                  />
                  min
                </label>
                {/* The row reads "every 1h" and the field counts minutes. The
                    words follow the field, and they state the interval that Save
                    writes for an empty or a low number (HHC-35). */}
                <span data-testid="schedule-interval-words">
                  , the same as every {intervalLabel(savedInterval(interval))}
                </span>
              </span>
              <Button
                variant="primary"
                size="md"
                onClick={() => { void save(); }}
                disabled={!objective.trim() || busy}
              >
                {busy ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
                {editing !== null ? 'Save' : 'Add'}
              </Button>
              {editing !== null && (
                <Button variant="quiet" size="md" onClick={() => { focusPencil(editing); resetForm(); }}>
                  Cancel
                </Button>
              )}
            </div>
          ) : (
            <p className="px-4 py-3 text-meta text-dim">Only an admin can add or change a schedule.</p>
          )}
          {formErr && <PressError text={formErr} className="px-4 pb-3 text-meta text-danger" />}
        </>
      )}
        </div>
      )}
    </Panel>
  );
}

export function Hunts() {
  const statusColumn = useMediaQuery(STATUS_COLUMN_QUERY);
  const gridStyle = statusColumn
    ? { gridTemplateColumns: GRID, minWidth: GRID_MIN_WIDTH }
    : { gridTemplateColumns: GRID_NARROW, minWidth: GRID_NARROW_MIN_WIDTH };
  const navigate = useNavigate();
  const location = useLocation();
  const [reloadKey, setReloadKey] = useState(0);
  // A chat card changed records: read the hunts again (lib/chatActions.ts).
  useChatActionRefresh(() => setReloadKey((k) => k + 1));
  // Per-row delete: a trash icon arms an inline confirm in the row, then deletes
  // just that hunt. A running hunt returns 409 (cancel it first).
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const deleteFocus = useDeleteFocus(pendingDelete, () => setPendingDelete(null));
  const [deleteMsg, setDeleteMsg] = useState<string | null>(null);
  // Per-row re-hunt: an in-flight guard keyed by the source hunt id so a
  // double-click doesn't fire two fresh hunts for the same objective.
  const [rehuntingId, setRehuntingId] = useState<string | null>(null);

  const [rehunting, setRehunting] = useState(false);
  const [bulkDeleting, setBulkDeleting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  // Only an admin can delete, so only an admin sees Delete in the bar and on
  // the rows, as on
  // Investigations. An analyst saw an enabled "Delete selected (1)" whose
  // hover said that it needs the admin role (dogfood round 2, R2-BAR-08).
  const { me } = useSession();
  // The demo shows it, and the press shows the demo note.
  const canDelete = !me || seesAdminControls(me.role);
  const [bulkMsg, setBulkMsg] = useState<string | null>(null);
  // Structured bulk-rehunt outcome: the collapsed "Started N · M skipped" header
  // auto-dismisses, but once expanded it PERSISTS until collapsed/dismissed so a
  // mixed batch's which/why isn't yanked away mid-read (mirrors Investigations).
  const [rehuntResult, setRehuntResult] = useState<HuntRehuntResult | null>(null);
  const [rehuntExpanded, setRehuntExpanded] = useState(false);

  const [searchParams, setSearchParams] = useSearchParams();
  // The tab names the page. Every tab read the one title of index.html.
  useTabTitle('Hunts');

  // Time filter: one hook keeps the window in the address (decision 45 of
  // the bulk plan). A preset, `range=30d` from a link of Operate, and a
  // custom window with `from` and `to` all survive a reload, Back and a
  // shared link. The custom window was component state and a reload lost it.
  // The range feeds the FETCH (GET /hunts?since=&until=, filtered
  // server-side), and each read calls `page.query()`, so every 8s poll
  // re-anchors "now".
  const page = usePageWindow(DEFAULT_RANGE, { presets: HUNTS_PRESETS });
  const range = page.range;
  const custom: CustomRange | null = page.custom ?? null;
  // Kind filter — the list's second facet, and like the window it is applied
  // SERVER-SIDE. It used to slice the page the window fetched, but the backend
  // caps that page at 100 rows, so any kind the newest hundred crowded out
  // vanished: 101 manual hunts newer than the one catalog hunt and the Catalog
  // chip read 0 over an empty state saying none existed. One hourly schedule
  // over the 30d preset is 720 rows, so that is the normal case, not an edge.
  //
  // The chip lives in the URL (`?kind=`), the way Hosts keeps `?health=broken`
  // there: a reload keeps it, a bookmark holds it, and the Operate panel can
  // link straight to the catalog rows. A value the chips do not know reads as
  // All; All itself is the absence of the param, so the plain address stays
  // the plain list. A saved view that names a kind writes it here too, so the
  // address bar always describes the table on screen.
  const kindParam = searchParams.get('kind');
  const kind: HuntKindFilter = isKindFilter(kindParam) ? kindParam : DEFAULT_KIND;
  // The Archived view of the list (`?archived=only`). It lives in the address
  // as the type does, so a reload keeps it.
  const archivedOnly = searchParams.get('archived') === 'only';
  const setArchivedOnly = (on: boolean) => {
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        if (on) params.set('archived', 'only');
        else params.delete('archived');
        return params;
      },
      { replace: true },
    );
  };
  // The functional form reads the newest address, so a saved view that sets
  // the window and the type in one handler keeps both.
  const setKind = (next: HuntKindFilter) => {
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        if (next === DEFAULT_KIND) params.delete('kind');
        else params.set('kind', next);
        return params;
      },
      { replace: true },
    );
  };

  // The tab lives in the address bar for the reason the kind chip does: a
  // reload keeps it, a bookmark holds it, and the Operate panel links straight
  // to the Analytics tab. Hunts is the absence of the parameter, so the plain
  // address stays the plain console.
  const tab: HuntsTab = huntsTabOf(searchParams, location.hash);
  const setTab = (next: HuntsTab) => {
    const params = new URLSearchParams(searchParams);
    // Leads is the absence of the parameter, so the plain address is the
    // plain console.
    if (next === 'leads') params.delete('tab');
    else params.set('tab', next);
    // The parameters of a tab leave with it. A parameter that describes a
    // block the analyst cannot see is a filter that waits to surprise them on
    // the way back. The flow drawer goes too: a tab change is a move, and a
    // drawer does not follow a move.
    for (const [owner, keys] of Object.entries(TAB_PARAMS)) {
      if (owner !== next) for (const key of keys) params.delete(key);
    }
    if (next !== 'analytics') for (const key of ANALYTIC_FILTER_PARAMS) params.delete(key);
    params.delete(FLOW_PARAM);
    // A fragment names a block of one tab. It leaves with the tab.
    navigate({ search: params.toString() ? `?${params.toString()}` : '', hash: '' }, { replace: true });
  };
  // An older link names no tab, and huntsTabOf reads the tab from a hit
  // filter, a type, the composer or a hit anchor. The page writes that tab
  // into the address, so the press that clears the parameter (the All chip of
  // the hits, the All type chip, the close of the composer, any write that
  // drops the fragment) keeps the analyst on the tab. Without it the address
  // fell back to the plain console and the Leads tab replaced the list. The
  // fragment stays, so the jump to the block still holds. This effect sits
  // after the range effect and before the #shadow-hits effect: in one commit
  // the last navigate wins, and it re-runs on the address the other one wrote.
  const tabNamed = searchParams.has('tab');
  useEffect(() => {
    if (tabNamed || tab === 'leads') return;
    const params = new URLSearchParams(searchParams);
    params.set('tab', tab);
    navigate({ search: `?${params.toString()}`, hash: location.hash }, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tabNamed, tab, searchParams, location.hash]);

  // `?flow=1` opens the chart of the pipeline. Every definition line and the
  // header link write it, so a reload keeps the drawer open and closing it
  // takes the parameter out again. It is not tied to a tab: the Analytics tab
  // states what an analytic is and carries the same link.
  const flow = searchParams.get(FLOW_PARAM) === '1';
  const setFlow = (open: boolean) => {
    const params = new URLSearchParams(searchParams);
    if (open) params.set(FLOW_PARAM, '1');
    else params.delete(FLOW_PARAM);
    setSearchParams(params, { replace: true });
  };

  // `?new=1` opens the composer. The New hunt button writes it, so a reload
  // keeps the drawer open and closing it takes the parameter out again.
  const newHunt = searchParams.get('new') === '1';
  // `?objective=` fills the composer. The "Hunt with this query" link of an
  // observation writes it beside `new=1`. Closing the drawer takes both out.
  const newObjective = searchParams.get('objective') ?? '';
  const setNewHunt = (open: boolean) => {
    const params = new URLSearchParams(searchParams);
    if (open) {
      params.set('new', '1');
      // An address with no tab and `new=1` names the Hunts tab (an older
      // link). On the Leads tab the page names its tab, so the analyst stays
      // on Leads under the composer and after its close (review 2026-12-06,
      // hunt-x12).
      if (tab === 'leads') params.set('tab', 'leads');
    } else {
      params.delete('new');
      params.delete('objective');
      // Leads is the absence of the parameter.
      if (params.get('tab') === 'leads') params.delete('tab');
    }
    setSearchParams(params, { replace: true });
  };

  // `?open=<analytic id>` opens that analytic's drawer. The evidence of a
  // shadow hit names every analytic that observed the same documents, and each
  // one is a link to here. The Analytics panel owns that parameter now, so the
  // drawer a title opens and the drawer a link opens are the same drawer.
  // One read of the catalog feeds both the tab count and the panel. The screen
  // and the panel each held their own, so the same list arrived twice and the
  // two could disagree for a poll. The count is refreshed on the slow cadence:
  // the catalog moves when an analyst changes a status.
  const [analyticsReload, setAnalyticsReload] = useState(0);
  // The table of the analytics counts the hits of the page window
  // (decision 45), so it reads with the window.
  const analytics = useAsync(() => getAnalytics(page.query()), [analyticsReload, page.window.key], {
    refetchInterval: 300_000,
  });
  // The run state of each analytic, for the live coverage of the tab label.
  // The panel reads the same catalog, so the label and the rows agree.
  const huntCatalog = useAsync(getHuntCatalog, [analyticsReload], { refetchInterval: 300_000 });
  const analyticsChanged = () => setAnalyticsReload((n) => n + 1);
  const analyticsCount = analyticsCountLine(analytics.data, huntCatalog.data);

  // The fold of each section of this tab. The page holds the three folds that
  // a link can jump to, so a Needs-you link opens the block before it scrolls
  // there. A jump to a folded block lands on a header and reads as a dead link.
  const hitsFold = useSectionCollapse('hits');

  // A fragment brings its block into view. The Needs-you links carry one, and
  // the bell and the Dashboard card still name #shadow-hits, which is now a
  // filter on the hits block rather than a band of its own.
  const hash = location.hash;
  const expandHits = hitsFold.expand;
  useEffect(() => {
    const target =
      hash === '#shadow-hits' || hash === '#analytic-hits'
        ? 'analytic-hits'
        : hash === '#leads'
          ? 'leads'
          : null;
    if (!target) return;
    // Open it, then scroll to it. The scroll follows the block while the page
    // settles (R1-D12).
    if (target === 'analytic-hits') expandHits();
    return scrollIntoViewSettled(target);
  }, [tab, hash, expandHits]);

  // `#shadow-hits` is the bell's anchor, and a shadow-hit notice is about one
  // unread hit. The anchor scrolled the block into view with the filter on All,
  // so the card the notice named sat somewhere in a list of every hit. The
  // Dashboard card link already sets the filter; this makes the two agree. A
  // filter the address already names wins: it is the more specific request.
  useEffect(() => {
    if (hash !== '#shadow-hits' || tab !== 'analytics') return;
    if (searchParams.get('hits')) return;
    const params = new URLSearchParams(searchParams);
    params.set('hits', 'unread');
    setSearchParams(params, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [hash, tab]);

  // useAsync captures pauseWhen at setup and can't see `data` there, so track
  // whether any hunt is still running in a ref and let pauseWhen (on both polls)
  // consult it: stop polling once every hunt has reached a terminal state.
  const activeRef = useRef(false);
  // `kind` is sent only when a chip other than All is active, so the default
  // request keeps its shape (api.hunts.test.ts pins it).
  const gaps = useGridGaps(range, custom);
  const { data, loading, error, lastUpdated, failCount } = useAsync<HuntRow[]>(
    async () => {
      const query = { ...page.query(), ...(kind === 'all' ? {} : { kind }) };
      // The live list keeps the shape of its call: one argument.
      const rows = await (archivedOnly ? getHunts(query, { archived: 'only' }) : getHunts(query));
      // The strip of the gaps stands above the rows (lib/noticeWait).
      await gaps.landed();
      return rows;
    },
    [reloadKey, page.window.key, kind, archivedOnly],
    {
      refetchInterval: 8000, // live status (running → complete) without a reload
      pauseWhen: () => !activeRef.current,
    },
  );
  // The counts of the whole window. The list route caps a page at 100 rows,
  // and the header, the section badge and the type chip counted that page: a
  // window of 140 hunts read "100 hunts". The key tags each answer with its
  // window, so a count of the old window never sits over the new one.
  const huntWindowKey = [range, custom?.from ?? '', custom?.to ?? ''].join('|');
  // The time filter scopes each block of each tab: the leads that hold
  // history, the hunt list and the analytic hits. Each block states the
  // window in its heading (lab round 2026-11-22, WI1).
  const blockWindow = page.window;
  const totalsRead = useAsync(
    async () => ({
      totals: await getHuntTotals(page.query()),
      key: huntWindowKey,
    }),
    [reloadKey, page.window.key],
    {
      refetchInterval: 8000,
      pauseWhen: () => !activeRef.current,
    },
  );
  const stats = useAsync(getHuntStats, [reloadKey], {
    refetchInterval: 8000,
    pauseWhen: () => !activeRef.current,
  });
  activeRef.current = (data ?? []).some((h) => h.status === 'running');

  // The list is server-filtered, so an empty page can't tell "no hunts at all"
  // from "none in this window" on its own — the UNFILTERED stats total (already
  // polled for the cards) is the signal. Stats not loaded yet → onboarding text.
  const huntsExist = (stats.data?.find((s) => s.label === 'Hunts')?.value ?? '0') !== '0';

  // The counts of the tab labels: the leads that wait on a decision and the
  // unread shadow hits. The sidebar states the same two numbers from the
  // same read, so the label and the badge agree.
  const needsYou = useNeedsYouCount();
  const leadsWaiting = needsYouPart(needsYou.data, 'leads_needing_decision');
  // The note beside the time filter states what the filter scopes. On the
  // Leads tab the head of the list states the window of its count, so the
  // note shows only for a host filter and a tab that reads the window.
  const windowNote =
    tab === 'leads'
      ? (searchParams.get(LEAD_ENTITY_PARAM) ?? '').trim() ||
        WINDOWED_LEAD_TABS.has((LEAD_TABS.find((t) => t.id === searchParams.get('leads'))?.id ?? 'needs_decision'))
        ? leadsWindowNote(searchParams)
        : null
      : WINDOW_NOTE[tab];
  const unreadHits = needsYouPart(needsYou.data, 'unread_shadow_hits');

  // `visible` is the server's answer to the window AND the kind chip together;
  // the header, the selection, the active chip's count and the table all read
  // it, so none of them can disagree.
  const visible = useMemo(
    () => (kind === 'campaign' ? (data ?? []).filter((h) => h.starter === 'campaign') : (data ?? [])),
    [data, kind],
  );
  // The catalog hunts that could not run, such as an analytic whose data
  // source the grid lacks. They fold under one line at the end of the table
  // while other hunts are on screen (review 2026-12-06, hunt-13).
  const [showIdle, setShowIdle] = useState(false);
  const idleCatalog = useMemo(
    () =>
      visible.filter(
        (h) =>
          (h.starter === 'catalog' || h.kind === 'triggered') &&
          h.status === 'complete' &&
          huntOutcome(h) === 'could_not_run',
      ),
    [visible],
  );
  const idleFolded = idleCatalog.length > 0 && idleCatalog.length < visible.length;
  const tableRows = useMemo(
    () => (idleFolded && !showIdle ? visible.filter((h) => !idleCatalog.includes(h)) : visible),
    [visible, idleCatalog, idleFolded, showIdle],
  );

  // The header describes the window and the kind chip, as the server
  // answered them. The unwindowed `stats` poll stays: `huntsExist` needs "any
  // hunts EVER" (a quiet window must not flip the screen to onboarding).
  //
  // The counts come from GET /hunts/totals, which counts the whole window.
  // They counted the fetched page, and the backend caps the page at 100 rows,
  // so a window of 140 read "100 hunts". When the totals are not available
  // the counts fall back to the page, and a full page marks each count with
  // "+": the window can hold more rows than the page.
  //
  // Under All the hunt count is broken down by kind, manual included: "12
  // hunts (9 manual, 2 scheduled, 1 catalog)". A manual hunt wears no badge
  // (it is the default, and on most grids the majority; a chip on nine rows
  // in ten is noise), so this line is where the plain rows are accounted
  // for. Under a kind chip the chip names the kind and the breakdown would
  // only repeat it. Kinds come in chip order, spelled as the badges and the
  // detail page spell them, and a kind with no rows is not listed.
  // The totals count the live hunts. The Archived view counts its own rows.
  const windowTotals =
    !archivedOnly && totalsRead.data?.key === huntWindowKey ? totalsRead.data.totals : null;
  // The totals of the type on screen. A type with no hunt in the window is
  // absent from `by_kind`, and it counts zero.
  // A campaign hunt is counted under its stored kind, so the Campaign type
  // has a total only when the server keys one by that name. With none, the
  // counts are of the rows on screen.
  const byKind = windowTotals?.by_kind as Partial<Record<string, HuntKindTotals>> | undefined;
  const scopedTotals: HuntKindTotals | null = windowTotals
    ? kind === 'all'
      ? windowTotals
      : kind === 'campaign'
        ? (byKind?.campaign ?? null)
        : (windowTotals.by_kind[kind] ?? { hunts: 0, findings: 0, threat_findings: 0, running: 0 })
    : null;
  // With no totals, a full page means the counts are a floor.
  const pageFloor = !scopedTotals && visible.length >= HUNTS_PAGE_CAP;
  const huntCount = scopedTotals
    ? String(scopedTotals.hunts)
    : `${visible.length}${pageFloor ? '+' : ''}`;
  const windowStats = useMemo(() => {
    const rows = visible;
    const mark = (n: number): string => `${n}${pageFloor ? '+' : ''}`;
    const kindCount = (k: string): number =>
      byKind ? (byKind[k]?.hunts ?? 0) : rows.filter((h) => h.kind === k).length;
    // Each stored kind once. A campaign hunt counts under its stored kind, and
    // under "campaign" only when the server stores that kind.
    const kinds =
      kind === 'all' && (windowTotals ? windowTotals.hunts > 0 : rows.length > 0)
        ? KIND_CHIPS.filter((c) => c.id !== 'all')
            .map((c) => ({
              n: kindCount(c.id),
              label: HUNT_KIND[c.id as HuntKind]?.label ?? c.label.toLowerCase(),
            }))
            .filter((c) => c.n > 0)
            .map((c) => `${mark(c.n)} ${c.label}`)
            .join(', ')
        : '';
    // The header counts what the cells state. A row that could not run
    // states no count, so its findings are not counted.
    const findings = scopedTotals
      ? scopedTotals.findings
      : rows.reduce((n, h) => n + (findingsCellCounts(h) ? (h.findingCount ?? 0) : 0), 0);
    const threats = scopedTotals
      ? scopedTotals.threat_findings
      : rows.reduce((n, h) => n + (h.threatFindingCount ?? h.findingCount ?? 0), 0);
    // A hunt that investigates its findings has not ended either.
    const running = scopedTotals
      ? scopedTotals.running
      : rows.filter((h) => h.status === 'running' || h.status === 'investigating').length;
    return [
      {
        label: 'Hunts',
        value: scopedTotals ? String(scopedTotals.hunts) : mark(rows.length),
        sub: 'in window',
        // The count follows the window chips far below it, so the header
        // states the window (dogfood 2026-11-17, N15).
        detail: `in ${windowWords(range)}`,
        // The count by type reads in the hover of the count and for a
        // screen reader. On the line it made the sentence longer than 80
        // characters at 30 days, so the line wrapped and the time filter and
        // the tabs moved down under the pointer (review 2026-12-06, hunt-w8).
        byType: kinds,
      },
      { label: 'Findings', value: mark(findings), sub: `${mark(threats)} threat`, detail: '', byType: '' },
      { label: 'In progress', value: mark(running), sub: 'running or investigating', detail: '', byType: '' },
    ];
  }, [visible, kind, windowTotals, byKind, scopedTotals, pageFloor, range]);

  // A hunt started elsewhere won't appear while this list is idle — force one
  // refetch when the tab regains focus.
  useEffect(() => {
    const onFocus = () => setReloadKey((k) => k + 1);
    const onVisible = () => {
      if (document.visibilityState === 'visible') setReloadKey((k) => k + 1);
    };
    window.addEventListener('focus', onFocus);
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      window.removeEventListener('focus', onFocus);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, []);

  // The bulk status line is a transient toast; auto-dismiss it (errors linger a
  // little longer to be read).
  useEffect(() => {
    if (!bulkMsg) return;
    const isError = /fail/i.test(bulkMsg);
    const t = setTimeout(() => setBulkMsg(null), isError ? 8000 : 4500);
    return () => clearTimeout(t);
  }, [bulkMsg]);
  // The collapsed rehunt-result header auto-dismisses; once expanded it stays.
  useEffect(() => {
    if (!rehuntResult || rehuntExpanded) return;
    const t = setTimeout(() => setRehuntResult(null), 6000);
    return () => clearTimeout(t);
  }, [rehuntResult, rehuntExpanded]);

  const deleteOne = async (id: string) => {
    setDeleteMsg(null);
    try {
      await deleteHunt(id);
    } catch (e: unknown) {
      // 409 = the hunt is still running; the API hint surfaces as the message.
      setDeleteMsg(
        e instanceof Error ? e.message : 'The delete failed. Cancel the running hunt first.',
      );
    }
    setPendingDelete(null);
    setReloadKey((k) => k + 1);
  };

  // Per-row re-hunt: a CLEAN re-run of the row's objective as a fresh hunt (no
  // prior-narrative seeding), then navigate to the new hunt's live view — same
  // optimistic navigation the "Start hunt" box does. objective_hash matches, so
  // the fresh run automatically gets the "vs last run" diff.
  // A row of a lead hunt starts the hunt of the lead, so the new answer
  // reaches the lead. A console hunt of the objective had no link to the
  // lead, and the lead stayed in Needs you with its old outcome (skeptic
  // round 4, the defect class of hunt-r2). The server refuses a closed lead,
  // and the row then starts the console hunt of the objective.
  const rehuntOne = (h: HuntRow) => {
    if (rehuntingId) return;
    setRehuntingId(h.id);
    setBulkMsg(null);
    const console_ = () => startHuntConsole(h.objective);
    const start =
      h.leadId != null
        ? huntLead(h.leadId).catch((e: unknown) => {
            if (e instanceof ApiError && e.reason === 'lead_is_closed') return console_();
            throw e;
          })
        : console_();
    start
      .then((r) => navigate(`/hunts/${r.hunt_id}`, STARTED_HUNT))
      .catch((e: unknown) => {
        setBulkMsg(demoRefusal(e) ?? `Hunt again failed: ${e instanceof Error ? e.message : String(e)}`);
        setRehuntingId(null);
      });
  };

  // Selection: the shared hook over the rows on screen. A selection that
  // outlives a chip change is kept and surfaced as off-page, the same way the
  // other lists handle a filter change under a selection. The rows on screen
  // are `tableRows`: the folded catalog hunts that could not run are not on
  // screen, so select-all must not take them, and a folded hunt that stays
  // selected counts as off page (review hunt-r3).
  const sel = useListSelection(tableRows.map((h) => h.id));
  const selCount = sel.count;
  // The selected hunts for the bulk bar. `seen` is the status that the page
  // showed: the server skips a hunt whose status changed since.
  const huntTargets = useMemo(() => {
    const status = new Map((data ?? []).map((h) => [h.id, h.status]));
    return sel.ids.map((id) => ({ type: 'hunt' as const, id, seen: status.get(id) }));
  }, [sel.ids, data]);

  // Saved views for the hunt list: the window and the kind chip — "the window
  // I keep coming back to", and for a catalog-heavy grid, "just the hunts a
  // person asked for".
  const savedQuery: SavedViewQuery = { range, custom, kind };
  // A TOTAL apply: a view that names no window (or no kind) restores THIS
  // screen's default one. That is also what makes the chip a real toggle —
  // clicking an active chip applies the empty query, which is this screen
  // unfiltered.
  const views = useSavedViews('hunts', savedQuery, (saved) => {
    // One write of the address for the window and the type: two writes in one
    // handler read the same address, and the second dropped the first. The
    // window takes the params of usePageWindow: `range`, `from` and `to`.
    const savedRange = typeof saved.range === 'string' ? saved.range : DEFAULT_RANGE;
    const savedCustom = (saved.custom as CustomRange | null) ?? null;
    const savedKind = isKindFilter(saved.kind) ? saved.kind : DEFAULT_KIND;
    setSearchParams(
      (prev) => {
        const params = new URLSearchParams(prev);
        params.delete('from');
        params.delete('to');
        if (savedRange === DEFAULT_RANGE) params.delete('range');
        else if (savedRange === 'custom' && savedCustom) {
          params.set('range', 'custom');
          params.set('from', savedCustom.from);
          params.set('to', savedCustom.to);
        } else params.set('range', savedRange);
        if (savedKind === DEFAULT_KIND) params.delete('kind');
        else params.set('kind', savedKind);
        return params;
      },
      { replace: true },
    );
  });

  const handleBulkRehunt = async () => {
    const ids = sel.ids;
    if (!ids.length) return;
    setRehunting(true);
    setBulkMsg(null);
    setRehuntResult(null);
    setRehuntExpanded(false);
    try {
      // Surface the per-id started/skipped detail (the batch is throttled — only
      // the first few start, the rest come back "queued").
      setRehuntResult(await rehuntHunts(ids));
      sel.clear();
      setReloadKey((k) => k + 1);
    } catch (err) {
      setBulkMsg(demoRefusal(err) ?? `Hunt again failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setRehunting(false);
    }
  };

  const handleBulkDelete = async () => {
    const ids = sel.ids;
    if (!ids.length) return;
    setBulkDeleting(true);
    setBulkMsg(null);
    try {
      const res = await bulkDeleteHunts(ids);
      const nf = res.not_found.length;
      setBulkMsg(
        `Deleted ${res.deleted.length} hunt${res.deleted.length !== 1 ? 's' : ''}` +
          (nf
            ? ` · ${nf} skipped. Each skipped hunt is missing or still running. Cancel a running hunt first.`
            : ''),
      );
    } catch (err) {
      setBulkMsg(`Delete failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    sel.clear();
    setConfirmDelete(false);
    setBulkDeleting(false);
    setReloadKey((k) => k + 1);
  };

  // The place of the page on Back (lib/pageScroll.ts). Each tab keeps a
  // place, and a drawer over the tab keeps it. The leads tab reads its rows
  // in its strip: the restore tries again as the tab grows.
  const pageScrollRef = usePageScroll(
    tab === 'hunts' ? !!data : tab === 'analytics' ? !!analytics.data : true,
    pageScrollKey(location.pathname, location.search, ['open', 'new']),
  );
  return (
    <div ref={pageScrollRef} className="px-6 pb-12 pt-5">
      {/* The page header (components/ui/PageHeader): the title with the one
          primary at the right, New hunt on every tab (review 2026-12-05,
          hunt-6), then ONE line of counts with the freshness note. The time
          filter and the three tabs sit under it, inside the header band:
          Hunts.anatomy pins the count of page bands above the list. */}
      <PageHeader
        tour="hunts-header"
        className="mb-4"
        title="Hunts"
        actions={
          <Button
            variant="primary"
            size="md"
            icon={<Plus size={14} />}
            onClick={() => setNewHunt(true)}
            title="Write a hunt of your own. The composer opens on the right."
          >
            New hunt
          </Button>
        }
        note={<Freshness at={lastUpdated} />}
        sentence={
          <span data-testid="hunt-stats-line">
            {/* No count while the first read is in flight: a dim bar of
                fixed width holds its place (review 2026-12-06, triage-w5). */}
            {loading && !data && !scopedTotals && <PendingCount />}
            {/* A failed first read states no zero as a fact (review
                2026-12-06, shell-x4). The totals of the window still count
                when their own read answered. */}
            {!loading && !data && !scopedTotals && error && (
              <span data-testid="hunt-stats-unknown">soc-ai could not read the count.</span>
            )}
            {(data || scopedTotals) && windowStats.map((s, i) => (
              <span
                key={s.label}
                data-testid={s.byType ? 'hunt-stats-by-type' : undefined}
                title={s.byType ? `By type: ${s.byType}.` : s.sub}
              >
                {i > 0 && ' · '}
                <span className="tabular-nums">{s.value}</span> {statNoun(s)}
                {s.detail && ` ${s.detail}`}
                {s.byType && <span className="sr-only">{` (${s.byType})`}</span>}
              </span>
            ))}
            {/* The chart of the pipeline, beside the line that counts it. */}
            <span className="ml-2 whitespace-nowrap">
              <FlowLink />
            </span>
            <span className="ml-3 whitespace-nowrap">
              <GlossaryButton />
            </span>
          </span>
        }
      >
        {/* The time filter sits in the header. It scoped the hunt list alone
            from the fifth block down, and the blocks above it read 7 days and
            every age (study 2026-11-22, D5). Each tab reads it. */}
        <div data-testid="hunts-window" className="flex flex-wrap items-center gap-x-3 gap-y-2">
          {/* The custom fields are in UTC, as on Alerts and Investigations.
              The page showed the 12-hour clock of the browser zone (review
              2026-12-06, hunt-x9). */}
          <TimeRangeFilter
            {...page.filterProps}
            onChange={(v, r) => {
              page.set(v, r);
              views.clearActive();
            }}
          />
          {/* What the filter scopes on this tab, in the hover of a dim mark.
              A sentence beside the filter came before the first row and moved
              the tabs down on some tabs and not others (review 2026-12-06,
              N8). A screen reader reads the sentence. */}
          {windowNote && (
            <>
              <span data-testid="hunts-window-note" className="sr-only">
                {windowNote}
              </span>
              <span
                aria-hidden
                data-testid="hunts-window-mark"
                title={windowNote}
                className="inline-flex h-7 items-center text-faint hover:text-dim"
              >
                <Info size={14} />
              </span>
            </>
          )}
        </div>
        {/* Three tabs, one for each job. Each label is the name and one
            count in sans. The hover states the window of the count, and the
            body states each count with its window once (review 2026-12-05,
            hunt-7). */}
        <div
          role="tablist"
          aria-label="Parts of the Hunts page"
          className="mt-3 flex flex-wrap gap-1 border-b border-border-2"
          data-tour="hunts-tabs"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'leads'}
            data-testid="hunts-tab-leads"
            onClick={() => setTab('leads')}
            className={tabClass(tab === 'leads')}
            title={
              'A lead is a set of observations on one entity. Open this tab to hunt a lead or to dismiss it.' +
              (leadsWaiting !== null ? ` ${leadsWaitingWords(leadsWaiting)}` : '')
            }
          >
            Leads
            {/* The count of the needs-you read takes no window. Its hover
                states the window (review R43). */}
            {leadsWaiting !== null && (
              <CountBadge
                testId="hunts-tab-leads-count"
                className="ml-1.5"
                count={leadsWaiting}
                tone={leadsWaiting > 0 ? 'waits' : 'neutral'}
                title={leadsWaitingWords(leadsWaiting)}
              />
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'hunts'}
            data-testid="hunts-tab-hunts"
            onClick={() => setTab('hunts')}
            className={tabClass(tab === 'hunts')}
            title="A hunt answers one question about the network. Open this tab to start a hunt and to read what each hunt found."
          >
            Hunts
            {/* The count can read "50+", so it is no CountBadge. It shows
                only once a read answered: the tab read "Hunts 0" before the
                read ended and after it failed (review 2026-12-06, shell-x4,
                hunt-x15). */}
            {(data || scopedTotals) && (
              <span
                data-testid="hunts-tab-hunts-count"
                className="ml-1.5 font-mono text-micro tabular-nums text-faint"
                title={`The hunts in ${windowWords(range)}, of the type on screen.`}
              >
                {huntCount}
              </span>
            )}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'analytics'}
            data-testid="hunts-tab-analytics"
            onClick={() => setTab('analytics')}
            className={tabClass(tab === 'analytics')}
            title="An analytic is one written detection. Open this tab to read what each analytic found, and to approve, reject or change it."
          >
            Analytics
            {analyticsCount && (
              <CountBadge
                testId="hunts-tab-analytics-count"
                className="ml-1.5"
                count={analytics.data?.analytics.length ?? null}
                title={analyticsCount}
              />
            )}
            {unreadHits !== null && unreadHits > 0 && (
              <span data-testid="hunts-tab-unread" className="ml-1.5 text-meta font-normal text-warn">
                {`${unreadHits} unread`}
              </span>
            )}
          </button>
        </div>
      </PageHeader>

      {tab === 'analytics' ? (
        <div role="tabpanel" aria-label="Analytics" data-testid="hunts-panel-analytics">
          {/* What the analytics wrote comes first: the hits to review, each
              under the analytic that wrote it, with the buttons that approve
              or reject that analytic. A shadow hit sat among the leads and
              the hunts, two tabs from its analytic (study 2026-11-22, D5).
              The catalog of the analytics follows. */}
          <div data-tour="hunts-hits">
            <AnalyticHits
              window={blockWindow}
              onAnalyticChanged={analyticsChanged}
              collapsed={hitsFold.collapsed}
              onToggleCollapsed={hitsFold.toggle}
              sharedCatalog={huntCatalog}
            />
          </div>
          {/* The panel owns `?open=` and mounts the drawer itself, so one
              parameter opens one drawer whichever surface asked for it. */}
          <AnalyticsPanel
            shared={analytics}
            sharedCatalog={huntCatalog}
            onChanged={analyticsChanged}
            window={blockWindow}
          />
        </div>
      ) : tab === 'leads' ? (
        <div role="tabpanel" aria-label="Leads" data-testid="hunts-panel-leads" data-tour="hunts-leads">
          {/* The leads are the first rows of the console. The threats that
              wait, the queue strip and the authorized activity cards left
              this page: the Needs you page holds the first two, and the
              Investigations page holds the cards. */}
          <LeadsStrip paramBound rowKeys window={blockWindow} />
        </div>
      ) : (
        <div role="tabpanel" aria-label="Hunts" data-testid="hunts-panel-hunts">
      {/* The tab names the hunts and counts them, so the section has no head
          and no fold of its own (review 2026-12-06, N7: "Hunts 2" read three
          times). The catalog sweep writes an observation, and its hit is on
          the Analytics tab. */}
      <div id="hunts-body">
      {deleteMsg && <PressError text={deleteMsg} className="mb-2 text-meta text-danger" />}

      {/* The shared list toolbar — same placement as the other lists: directly
          above the table. The kind chips are its presets; the header line
          above follows whatever they leave in the table. Only the ACTIVE chip
          carries a count. The count is the window total of that type, the
          number the header states. */}
      <ListToolbar
        presetsLabel="Type"
        presets={KIND_CHIPS.map((c) => ({
          id: c.id,
          label: c.label,
          title: c.title,
          // No number until a read answered, as on the tab: a failed first
          // read put "All 0" beside "soc-ai could not read the count"
          // (review 2026-12-07, hunt-y11).
          count: kind === c.id && (data || scopedTotals) ? huntCount : undefined,
          active: kind === c.id,
        }))}
        onPreset={(id) => {
          if (!isKindFilter(id)) return;
          setKind(id);
          views.clearActive();
        }}
        views={views.views}
        activeViewId={views.activeViewId}
        onApplyView={views.onApplyView}
        onDeleteView={views.onDeleteView}
        onSaveView={views.onSaveView}
        viewError={views.error}
        saveViewUnavailable={views.unavailable}
        // The reason is in the hover of the disabled control. A sentence
        // before the table pushed it down (review 2026-12-06, N7, system-10).
        saveViewNoteInHover
        // The Hunts tab has no search and no facet: an empty row of 37 px
        // stood between the type chips and the table (review 2026-12-06, N7).
        collapseEmptyFacets
        // The chip of the Archived view sits on the row of the views, so the
        // facet row stays collapsed.
        viewsTrailing={
          <Button
            size="sm"
            variant={archivedOnly ? 'secondary' : 'quiet'}
            data-testid="hunts-archived-chip"
            aria-pressed={archivedOnly}
            title={HUNTS_ARCHIVED_TITLE}
            onClick={() => {
              sel.clear();
              setArchivedOnly(!archivedOnly);
            }}
          >
            {HUNTS_ARCHIVED_CHIP}
          </Button>
        }
        note={archivedOnly ? (bulkMsg ? `${HUNTS_ARCHIVED_NOTE} ${bulkMsg}` : HUNTS_ARCHIVED_NOTE) : bulkMsg}
      />

      {/* The one bar at the bottom of the window: the count, Archive or
          Restore with the count of the server, Hunt again, Delete and Clear.
          Archive is the bulk verb of a hunt (decision 19 of the bulk plan).
          The bar skips a hunt that still runs. The press opens no dialog,
          and the result toast holds Undo. The strip lay over the head row
          and, under 1024 px, over the first hunt row (recheck 2026-12-16,
          finding 15). The bar moves no row and covers no row (bulk-chat
          round 2). */}
      <BulkBar
        testId="hunts-bulk"
        scope="hunts"
        targets={huntTargets}
        allMatching={null}
        matchingTotal={selCount}
        verbs={archivedOnly ? ['restore'] : ['archive']}
        armed={confirmDelete ? { onCancel: () => setConfirmDelete(false) } : null}
        onDone={(press) => {
          if (pressClearsSelection(press)) sel.clear();
          setReloadKey((k) => k + 1);
        }}
        selection={{
          count: selCount,
          offPageCount: sel.offPageCount,
          onClearOffPage: sel.clearOffPage,
          onClear: sel.clear,
        }}
        extra={
          <>
            {/* The bulk buttons of the two lists share one recipe: a
                secondary Button with the count (review 2026-12-06,
                hunt-x12). The bar states the selected count. */}
            <Button
              variant="secondary"
              loading={rehunting}
              onClick={() => { void handleBulkRehunt(); }}
              title={HUNT_AGAIN_TITLE}
              icon={<RefreshCw size={12} />}
            >
              {rehunting ? 'Starting' : `Hunt again (${selCount})`}
            </Button>
            {canDelete && (confirmDelete ? (
              <>
                <Button
                  variant="danger"
                  loading={bulkDeleting}
                  onClick={() => { void handleBulkDelete(); }}
                  icon={<Trash2 size={12} />}
                >
                  {bulkDeleting ? 'Deleting' : `Confirm delete (${selCount})`}
                </Button>
                <Button variant="quiet" onClick={() => setConfirmDelete(false)}>
                  Cancel
                </Button>
              </>
            ) : (
              // One word for the same control on each page: "Delete", as on
              // Investigations. The bar states the count.
              <Button
                variant="quiet"
                onClick={() => setConfirmDelete(true)}
                title="Delete the selected hunts. Only an admin can delete. A delete has no undo."
                icon={<Trash2 size={12} />}
              >
                Delete
              </Button>
            ))}
          </>
        }
      />
      {/* Bulk re-hunt result: a collapsed "Started N · M skipped" header expands
          to the per-id detail the API returns — WHICH objectives re-ran and WHY
          each skip happened (throttle "queued", running, not found) — so a mixed
          batch is never an opaque count (mirrors Investigations E2.2). */}
      {rehuntResult && (() => {
        const started = rehuntResult.started;
        const skipped = rehuntResult.skipped;
        const total = started.length + skipped.length;
        return (
          <div
            className="mb-3.5 overflow-hidden rounded-panel border"
            style={{ borderColor: 'rgba(75,139,245,.30)', background: 'rgba(75,139,245,.06)' }}
          >
            <div className="flex items-center gap-2.5 px-3.5 py-2.5 text-body">
              <RefreshCw size={13} className="flex-none text-accent" />
              <button
                onClick={() => total > 0 && setRehuntExpanded((v) => !v)}
                disabled={total === 0}
                className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
              >
                <span className="min-w-0 break-words font-semibold text-text-2">
                  Started {started.length} new hunt{started.length !== 1 ? 's' : ''}
                  {skipped.length > 0 ? ` · ${skipped.length} skipped` : ''}
                </span>
                {total > 0 && (
                  <span className="flex flex-none items-center gap-1 text-meta text-dim">
                    {rehuntExpanded ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                    {rehuntExpanded ? 'Hide detail' : 'Show detail'}
                  </span>
                )}
              </button>
              <button
                onClick={() => { setRehuntResult(null); setRehuntExpanded(false); }}
                className="flex flex-none text-dim hover:text-text"
                aria-label="Dismiss"
              >
                <X size={14} />
              </button>
            </div>
            {rehuntExpanded && total > 0 && (
              <div className="border-t border-border-faint px-3.5 py-2 text-body">
                {started.map((s) => (
                  <div key={s.old_id} className="flex items-center gap-2 py-1">
                    <Check size={12} className="flex-none text-success" />
                    <span
                      data-testid={`rehunt-objective-${s.new_id}`}
                      className="min-w-0 break-words text-text-2"
                      title={s.objective}
                    >
                      {s.objective}
                    </span>
                    <span className="flex-none text-faint">→ new hunt</span>
                  </div>
                ))}
                {skipped.map((s) => (
                  <div key={s.id} className="flex items-center gap-2 py-1">
                    <X size={12} className="flex-none text-faint" />
                    <span className="min-w-0 break-words text-dim">{s.id}</span>
                    <span className="flex-none text-faint">{rehuntSkipReason(s.reason)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        );
      })()}

      {/* hunts list */}
      {failCount >= 2 && (
        <StaleNotice
          since={lastUpdated}
          onRefresh={() => setReloadKey((k) => k + 1)}
          className="mb-3"
        />
      )}
      <LateNotice rowsShown={visible.length > 0 && !loading}>
        <GridGapStrip range={range} custom={custom} read={gaps.read} className="mb-3" />
      </LateNotice>
      <Panel>
        <div data-tour="hunts-list">
        <SidewaysScroll label="Hunts" testId="hunts-list-scroll">
        <div
          className="grid items-center gap-2.5 border-b border-border px-4 py-2.5 text-micro font-semibold uppercase tracking-caps text-dim"
          data-testid="hunts-table-head"
          style={gridStyle}
        >
          <div className="flex items-center" onClick={(e) => e.stopPropagation()}>
            <Checkbox
              checked={sel.allVisibleSelected}
              indeterminate={!sel.allVisibleSelected && sel.someVisibleSelected}
              onChange={sel.toggleAll}
              title="Select all"
            />
          </div>
          <div>Objective</div>
          <div>Started by</div>
          <div>Findings</div>
          {/* The list and the hunt page state one number (decision D-20). An
              older server sends the affected hosts only. */}
          <div title="The hosts that the hunt page lists under Hosts named.">Hosts</div>
          {statusColumn && <div>Status</div>}
          <div>Started</div>
          <TagsHeader />
          <div />
        </div>

        {loading && !data ? (
          <SkeletonRows label="Loading hunts" />
        ) : error ? (
          <ErrorState error={error} onRetry={() => setReloadKey((k) => k + 1)} label="the hunts" />
        ) : !data || visible.length === 0 ? (
          kind !== 'all' ? (
            // The server answered the kind chip with nothing, so this is true
            // of the whole window, not of a capped page. Name the kind, then
            // point at the window: the chip is the question the analyst just
            // asked, and "pick another kind" tells them to drop it, while the
            // hunts they want may sit a week outside the 24h default (five
            // manual hunts four weeks back, in the dogfood that found this).
            // The unwindowed stats cannot say whether widening will find any,
            // so the copy names the control that could, not a promise.
            <EmptyState>
              No {KIND_CHIPS.find((c) => c.id === kind)?.empty} in this window. Widen the time
              range above.
            </EmptyState>
          ) : huntsExist ? (
            // A lead that holds a hunt is the route to a hunt this window does
            // not reach. The page read "0 hunts" under three leads that each
            // offered Read hunt, and the empty state named neither of them.
            <EmptyState>
              No hunts in {windowWords(range)}. Widen the time range above. A lead on the Leads tab
              links to its hunt at any age.
            </EmptyState>
          ) : (
            <EmptyState
              title="No hunts yet"
              action={
                <Button onClick={() => setNewHunt(true)} icon={<Plus size={12} />}>
                  Describe a hunt
                </Button>
              }
            >
              A hunt answers a question about the whole network. Select New hunt and describe it.
              Example: &ldquo;look for hosts beaconing to rare external IPs&rdquo;.
            </EmptyState>
          )
        ) : (
          tableRows.map((h) => (
            <div
              key={h.id}
              // Each cell reads from the first line of the row. The
              // objective read from the top while the box and the data
              // cells sat in the middle of a tall row (review 2026-12-06,
              // hunt-w12). The box and the actions center on the first line.
              data-testid="hunt-row"
              className="group grid w-full items-start gap-2.5 border-b border-border px-4 py-3 text-left last:border-0 hover:bg-surface-2"
              style={gridStyle}
            >
              <div className="flex h-5 items-center" onClick={() => sel.toggle(h.id)}>
                {/* The objective of the row is the name of the box. Each box
                    was "Select" (review F4). */}
                <Checkbox checked={sel.isSelected(h.id)} title="Select" aria-label={`Select ${huntRowName(h)}`} />
              </div>
              {/* The objective is the link, and it is the only link to the
                  hunt in the row. No row is clickable as a whole: the whole
                  row navigated, so the word that names the hunt was the one
                  word an analyst could not copy or open in a tab. The lead a
                  hunt came from is reached from the Started by cell.
                  The whole objective shows and wraps in its cell: the
                  first sentence is the link, and the rest follows in the
                  dim tone. One truncated line read "Hunt for hosts b" and
                  hid the hunt, and a two-line clamp hid the rest (owner,
                  2026-10-07). The
                  chips sit in the tags column, so every objective starts at
                  the same x. */}
              <div data-testid="hunt-title-cell" className="flex min-w-0 items-start gap-2">
                <Crosshair size={14} className="mt-0.5 flex-none text-faint" />
                <div className="min-w-0">
                  <Link
                    to={`/hunts/${h.id}`}
                    data-testid="hunt-row-objective"
                    className="min-w-0 whitespace-normal break-words text-body font-medium leading-[1.4] text-text hover:text-accent hover:underline"
                    title={h.objective}
                  >
                    {rowTitle(h)}
                  </Link>
                  {rowRest(h) && (
                    <p data-testid="hunt-row-objective-rest" className="mt-0.5 whitespace-normal break-words text-meta text-dim">
                      {rowRest(h)}
                    </p>
                  )}
                  {/* A row with no server title holds the observations in its
                      objective, so the line would state one twice. */}
                  {!rowRest(h) && leadReason(h) && (
                    <p data-testid="hunt-row-reason" className="mt-0.5 whitespace-normal break-words text-meta text-dim">
                      {leadReason(h)}
                    </p>
                  )}
                  {!statusColumn && <StatusCell row={h} className="mt-1.5" />}
                </div>
              </div>
              <div
                data-testid="hunt-starter"
                className="min-w-0 break-words text-meta text-dim"
                title="Who or what started this hunt."
              >
                {starterText(h)}
              </div>
              <div
                className={findingsCellCounts(h) ? 'text-body tabular-nums text-text-2' : 'text-meta text-faint'}
                title={findingsCellTitle(h)}
              >
                {findingsCellText(h)}
              </div>
              <div data-testid={`hunt-hosts-${h.id}`} className="text-body tabular-nums text-text-2">
                {/* No count under "not counted": the 0 read as a clean answer. */}
                {findingsCellCounts(h) && (h.hostsNamed ?? h.affectedHosts)}
              </div>
              {statusColumn && <StatusCell row={h} />}
              <div className="text-meta text-dim">
                <RelTime testId={`hunt-when-${h.id}`} iso={h.ts} text={h.when} />
              </div>
              {/* The tags, in the one order of every list. Scheduled and
                  catalog-recorded hunts carry a kind chip. A manual hunt is
                  the default and carries none. The synthetic mark keeps a
                  planted attack from reading as real activity. */}
              <RowTags
                testId={`hunt-tags-${h.id}`}
                campaign={h.campaign}
                campaignTestId={`hunt-campaign-${h.id}`}
                huntKind={starterNamesKind(h) ? undefined : h.kind}
                synthetic={h.isSynthEval}
                chatCount={h.chatCount}
              />
              <div className="-my-1.5 flex items-center justify-end gap-2">
                {/* Re-hunt: a clean re-run of this objective as a fresh hunt.
                    Nothing to re-run while still running. Prominent (always
                    visible, accent) on error/interrupted rows — the ones that
                    need it; a quiet hover-reveal on a completed row. */}
                {h.status !== 'running' && (
                  <Button
                    variant="quiet"
                    onClick={() => rehuntOne(h)}
                    loading={rehuntingId === h.id}
                    title="Hunt again: start a new hunt with this objective."
                    aria-label={`Hunt again: ${huntRowName(h)}`}
                    icon={<RotateCw size={13} />}
                    // Visible on each row from the xl width: an act that shows
                    // only on hover is found by chance (review 2026-12-06,
                    // hunt-x7). Under xl the tags column is too narrow for a
                    // campaign chip, which reaches under the button, so the
                    // button shows on hover and on focus there. An error row
                    // always shows it.
                    className={
                      h.status === 'error' || h.status === 'interrupted'
                        ? 'px-1.5'
                        : 'px-1.5 opacity-0 focus-visible:opacity-100 group-hover:opacity-100 xl:opacity-100'
                    }
                  />
                )}
                {pendingDelete === h.id ? (
                  <div className="flex items-center gap-1.5" onKeyDown={deleteFocus.onKeyDown}>
                    <Button
                      variant="danger"
                      onClick={() => { void deleteOne(h.id); }}
                      title="Confirm delete"
                      aria-label={`Confirm delete: ${huntRowName(h)}`}
                      icon={<Check size={14} />}
                      className="px-1.5"
                    />
                    <Button
                      variant="quiet"
                      onClick={deleteFocus.cancel}
                      data-delete-cancel={h.id}
                      title="Cancel"
                      aria-label={`Cancel delete: ${huntRowName(h)}`}
                      icon={<X size={14} />}
                      className="px-1.5"
                    />
                  </div>
                ) : (
                  canDelete && (
                    <Button
                      variant="quiet"
                      data-delete-opener={h.id}
                      onClick={() => { setPendingDelete(h.id); setDeleteMsg(null); }}
                      title="Delete hunt"
                      aria-label={`Delete hunt: ${huntRowName(h)}`}
                      icon={<Trash2 size={13} />}
                      className="px-1.5 opacity-0 focus-visible:opacity-100 group-hover:opacity-100"
                    />
                  )
                )}
              </div>
            </div>
          ))
        )}
        {/* The catalog hunts that could not run sit under one line at the
            end of the table. Sixteen grey rows mixed with the results hid
            the hunts that answered (review 2026-12-06, hunt-13). */}
        {idleFolded && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-border-2 px-4 py-2.5 text-meta text-dim">
            <span data-testid="hunts-idle-catalog">
              {`${idleCatalog.length} catalog ${idleCatalog.length === 1 ? 'hunt' : 'hunts'} could not run in this window.`}
            </span>
            <Button
              variant="quiet"
              aria-expanded={showIdle}
              onClick={() => setShowIdle((v) => !v)}
              title={STATUS_COULD_NOT_RUN}
            >
              {showIdle ? 'Hide them' : 'Show them'}
            </Button>
          </div>
        )}
        </SidewaysScroll>
        </div>
      </Panel>
      {/* The counts above state the window. The table holds the newest page
          of it, so the line says how much of the window the table shows. */}
      {scopedTotals && data && scopedTotals.hunts > visible.length && (
        <div data-testid="hunts-page-note" className="mt-1.5 text-meta text-dim">
          The table shows the {visible.length} newest of {scopedTotals.hunts} hunts in this window.
        </div>
      )}
      </div>
      {/* What a hunt is, after the hunts, in a closed fold as on the hunt
          page: no explainer comes before the first row (review 2026-12-05,
          hunt-15), and the open paragraph stood in the first screen of a
          short list (review 2026-12-06, hunt-x7). */}
      <details data-testid="hunts-what-is" className="mt-2.5 text-meta leading-[1.6] text-dim">
        <summary className="cursor-pointer select-none font-semibold text-text-2 hover:text-text">
          What a hunt is
        </summary>
        <Definition of="hunt" className="mt-1 max-w-[80ch]" />
      </details>

      {/* recurring/scheduled hunts */}
      <ScheduledHunts />

        </div>
      )}

      {/* Mounted only while it is open. `Drawer` registers with the modal
          stack before it renders. The composer sits outside the tabs: New
          hunt is the primary of the page header on every tab, and inside
          the Hunts tab it opened nothing on Leads or Analytics (review
          2026-12-06, shell-x1). */}
      {newHunt && (
        <NewHuntDrawer onClose={() => setNewHunt(false)} initialObjective={newObjective} />
      )}

      {/* The chart sits outside the tabs: each tab carries the link. */}
      {flow && <HowThisFlowsDrawer open onClose={() => setFlow(false)} />}
    </div>
  );
}
