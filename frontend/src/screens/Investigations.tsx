import { usePageScroll } from "../lib/pageScroll";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ChevronRight,
  CornerDownRight,
  RefreshCw,
  Trash2,
  X,
} from "lucide-react";
import { firstSentence, plainReason } from '../lib/alertReason';
import { PageHeader } from '../components/ui/PageHeader';
import { Fragment, type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { useDeleteFocus } from "../lib/useInlineConfirmFocus";
import {
  Link,
  useLocation,
  useNavigate,
  useNavigationType,
  useSearchParams,
} from "react-router-dom";
import { PipelineErrorChip, VerdictPill } from "../components/Badges";
import { isBacktestReplay } from "../components/BacktestReplayChip";
import { FlowBadge } from "../components/FlowBadge";
import { AuthorizedActivityCards, type CardsWindow } from "../components/AuthorizedActivityCards";
import { ImpactChip } from "../components/ConfirmedThreats";
import { MemberImpact } from "../components/campaign/MemberImpact";
import { RowTags, TAGS_COLUMN, TagsHeader } from "../components/RowTags";
import { WaitingActions, waitingKey } from "../components/WaitingActions";
import { MARK_HANDLED_ACTION } from "../components/MarkHandled";
import {
  InvestigationBulkBar,
  investigationMatchFilter,
} from "../components/WaitingActionsBulk";
import { ListToolbar } from "../components/ListToolbar";
import { pressClearsSelection } from "../components/BulkBar";
import { MultiSelect } from "../components/MultiSelect";
import {
  TimeRangeFilter,
  type CustomRange,
} from "../components/TimeRangeFilter";
import { missingCitationsLine } from "../lib/citations";
import { confidenceText, noVerdictText, statusDetail, statusMeta, verdictLabel } from "../lib/labels";
import {
  ago,
  agoFromLabel,
  rangeToSinceUntil,
  utcStamp,
  withLocalTime,
} from "../lib/timeRange";
import { RelTime } from "../components/RelTime";
import { Checkbox } from "../components/Controls";
import {
  EmptyState,
  ErrorState,
  Freshness,
  LoadingState,
  PendingCount,
  SkeletonRows,
  StaleNotice,
} from "../components/States";
import {
  deleteInvestigation,
  listInvestigations,
  rehuntInvestigations,
} from "../lib/api";
import {
  errorStateFromSearch,
  verdictFilterFromSearch,
} from "../lib/investigationFilters";
import { plural } from "../lib/plural";
import { INVESTIGATE_AGAIN } from "../lib/writeWords";
import { ARCHIVED_CHIP, ARCHIVED_CHIP_TITLE } from "../lib/archiveViews";
import { countWaitingInWindow } from "../lib/investigationCounts";
import { DeleteScopeNote } from "../components/DeleteScopeNote";
import { seesAdminControls } from "../lib/adminRead";
import { useSession } from "../shell/Session";
import { rowName } from "../lib/rowName";
import { hostNamesRead } from "../lib/hostNames";
import { partPhrases, partTone } from "../lib/truePositiveParts";
import { CHIP_RUN_CLASS } from "../lib/tooltips";
import { DEMO_ACTION_NOTE, DemoListNote, DemoWindowNote, actionsClosed, demoBlocked, demoRefusal, pageIsDemo, useDemo } from "../lib/demo";
import { useAsync } from "../lib/useAsync";
import { useListSelection } from "../lib/useListSelection";
import { AUTH_OFF, useSavedViews } from "../lib/useSavedViews";
import { Button, ButtonLink } from "../components/ui/Button";
import {
  NEEDS_YOU_PAGE,
  decisionCount,
  decisionFloor,
  investigationsFloor,
  investigationsWaiting,
  useNeedsYouCount,
} from "../lib/needsYou";
import { type SortDir, useSort } from "../lib/useSort";
import { WIDE_TABLE_QUERY, useMediaQuery } from "../lib/useMediaQuery";
import { useOverflowsX } from "../lib/useOverflowsX";
import { cn } from "../lib/cn";
import { TABLE_SCROLL_CUE } from "../components/ui/SidewaysScroll";
import type {
  InvestigationRow,
  RehuntResult,
  RowHandled,
  SavedViewQuery,
  Verdict,
} from "../lib/types";
import type { ThreatImpact } from "../lib/api";
import { useChatActionRefresh } from '../lib/chatActions';
import { useConsoleTimeZone } from "../lib/clock";

/** A line under a row, on the width of the list in view: the waiting actions
 *  and the confirm of a delete. It starts below the text of the row. */
const ROW_LINE =
  'sticky left-0 border-b border-border-faint bg-surface-2/30 py-2 pl-[46px] pr-3.5';

// Raw rehunt skip-reason codes (routes_investigations.py::bulk_rehunt) → friendly
// text. Unknown codes fall through to the raw code so a new backend reason is
// never silently swallowed.
const REHUNT_SKIP_REASONS: Record<string, string> = {
  not_found: "not found",
  no_alert: "no alert to hunt",
  could_not_start: "could not start",
  // Defense in depth — the checkbox for a promoted finding is disabled, so
  // this code should be unreachable from the UI, but a server refusal still
  // deserves a readable reason if it ever fires (e.g. a stale selection).
  hunt_kind: "promoted finding. Use Investigate again on the investigation of the finding",
  // A lead run, or a row over the anchor of a promoted lead. A lead run has
  // no Re-run. Resolve in chat on its page settles the verdict.
  lead_kind: "promoted lead. Use Resolve in chat on the investigation of the lead",
  // A new run can replace the analyst verdict. The page of the run asks
  // first and names the verdict. This list has no confirm.
  analyst_verdict: "an analyst verdict stands on the alert. Use Investigate again on its page",
  // A promotion uses the alert as its anchor, and the grid did not say
  // whether the alert feed holds it. A new run could write to Security Onion.
  anchor_unread: "soc-ai could not read the anchor document. Try again when the grid answers",
  // Another press started an investigation of the alert first.
  hunt_in_progress: "an investigation of the alert is in progress",
};
export const rehuntSkipReason = (code: string): string =>
  REHUNT_SKIP_REASONS[code] ?? code;

/**
 * The per-alert latest-run fields the list endpoint carries (`latestRunId`,
 * `latestRunStatus`, `latestRunWhen` — routes_investigations.py). Declared here
 * because `InvestigationRow` lives in lib/types.ts, which this change does not
 * own; fold them onto the shared interface and drop this widening.
 */
type WithLatestRun = InvestigationRow & {
  latestRunId?: string;
  latestRunStatus?: string;
  latestRunWhen?: string;
};

// How a run that did not finish is described when it is somebody ELSE's
// newest run — the phrasing on the row that outlived it. One word for the
// three stops, the word the Status column uses. The chip title names the
// cause.
const LATEST_RUN_FAILURE: Record<string, string> = {
  error: "newest investigation failed",
  cancelled: "newest investigation failed",
  interrupted: "newest investigation failed",
};

/**
 * What happened to this row's alert AFTER this row, when that is worth saying.
 *
 * A re-investigation that dies leaves the older complete run as the alert's
 * representative one — the right rule, it stops failed retries burying the run
 * that landed a verdict, but it meant a re-run started against a down grid
 * vanished into a bare "N earlier" chip while the row went on showing the old
 * healthy verdict (dogfood D8, 2026-08-14). Three re-runs died and the list
 * read calm.
 *
 * Null in the ordinary case — this run IS its alert's newest — and null on a
 * server that predates the fields, which is not the same as "nothing failed"
 * but is the only honest thing an older payload supports. The newest run can
 * only be a run that did not finish here: a running or complete one would
 * have taken primacy and be this row. It can still hold a verdict: a run can
 * fail after its report, and an analyst can set one. The row carries the
 * status only, so its words state only that the run did not finish.
 */
function latestRunFailure(
  row: InvestigationRow,
): { id: string; label: string; when: string; status: string } | null {
  const r = row as WithLatestRun;
  if (!r.latestRunId || r.latestRunId === row.id) return null;
  const label = LATEST_RUN_FAILURE[r.latestRunStatus ?? ""];
  if (!label) return null;
  return {
    id: r.latestRunId,
    label,
    when: r.latestRunWhen ?? "",
    status: r.latestRunStatus ?? "",
  };
}

// Wide: select | detection (name, headline, flow) | verdict | conf | status |
// when | tags | delete.
// The detection cell takes the free width and holds the flow under the name,
// as the Alerts row does. At a 1440 px window the detection column was 272 px
// and the Source → Dest column 194 px: a name wrapped to two lines, the flow
// wrapped to three, and the Tags and delete columns held a blank band of about
// 190 px (polish review 2026-11-13). The fixed columns now fit their content:
// the detection cell is 472 px wide at 1440 px, so a rule name of 60
// characters and a flow each fit on one line. The chips of a row sit in the
// tags column before the delete gutter, so every name starts at the same x
// (owner, 2026-10-07). The table fits a 1280px window and scrolls sideways
// under the sum of the floors.
// The Event column holds the event time and, under it, "investigated 10d ago"
// when soc-ai investigated the event more than one hour later (owner,
// 2026-11-15). 124 px holds that second line on one line. The narrow row
// gives it 96 px, and the second line wraps after "investigated". The confidence
// column fits its title, "Confidence", with the sort caret (CI2-17).
const GRID = `28px minmax(240px,1fr) 132px 92px 88px 124px ${TAGS_COLUMN} 32px`;
/** The sum of the column floors, the gaps and the row padding. */
const GRID_MIN_WIDTH = 984;
// Under 1280 px the row folds the Tags column into the detection cell and
// shows two lines of a name. At 1100 px the row was 996 px wide in an 866 px
// card: the Escalate button and Dismiss sat off the right edge (prod review
// 2026-11-12, ui-core 12). The row has the rhythm of Needs you: a padding
// of 12 by 16 px and a gap of 8 px. At 1100 px the detection cell was 191 px
// beside a Source and Dest column of 137 px, and a headline wrapped to five
// lines. The detection cell takes two parts of the free width now (review
// round 3, T12). The narrow row needs 748 px.
// The narrow row holds the flow in the detection cell, as the wide row does.
// A Source and Dest column of its own left the detection text 218 px at
// 1100 px, and a headline took five lines (review 2026-12-06, triage-x10).
const GRID_NARROW = "28px minmax(200px,1fr) 124px 92px 88px 104px 32px";
const GRID_NARROW_MIN_WIDTH = 748;
// Under 720 px the row is one column, as the row of Alerts is: the verdict,
// the confidence, the status and the time stand under the name. The narrow
// row was 700 px wide in a list of 340 px, and it cut each verdict.
const GRID_PHONE = "28px minmax(0,1fr) 32px";
const COLUMNS_QUERY = "(min-width: 720px)";

/** The cells of a row after its name. A wide window gives each its column. A
 *  phone puts them on lines under the name. */
function RowFacts({ phone, testId, children }: { phone: boolean; testId?: string; children: ReactNode }) {
  if (!phone) return children;
  return (
    <div data-testid={testId} className="flex w-full min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
      {children}
    </div>
  );
}

/** The limit of a confidence: how many citations of the verdict are not in the
 *  evidence. The list showed the confidence alone (panel 1.6.2, M7). */
function MissingCitations({ r }: { r: InvestigationRow }) {
  const line = r.conf == null ? null : missingCitationsLine(r.citations);
  if (!line) return null;
  return (
    <div data-testid={`inv-citations-${r.id}`} className="break-words font-sans text-meta leading-[1.45] text-text-2">
      <AlertTriangle size={11} className="mr-1 inline-block align-[-1px] text-warn" aria-hidden />
      {line}
    </div>
  );
}

// One SQL page. The server clamps to its own cap and echoes what it used; this
// is only the size the screen ASKS for.
const PAGE_SIZE = 50;

// A typed query is a new result set, so a keystroke can't fire a request.
// Matches the Hosts screen's cadence.
const SEARCH_DEBOUNCE_MS = 250;

type SortKey = "name" | "verdict" | "conf" | "host" | "status" | "when";

const VERDICT_ORDER: Record<Verdict, number> = {
  true_positive: 0,
  false_positive: 1,
  needs_more_info: 2,
  inconclusive: 3,
  untriaged: 4,
};

const STATUS_ORDER: Record<InvestigationRow["status"], number> = {
  running: 0,
  error: 2,
  interrupted: 3,
  cancelled: 4,
  complete: 5,
};

/** The time that the window of the list bounds. `event` is the time of the
 *  event that an investigation judges (owner, 2026-11-15). `investigated` is
 *  the time when soc-ai started it: the Failed view and the false positive
 *  closures of the bell are lists of what soc-ai did. */
export type ListClock = "event" | "investigated";

/** The clock a URL names: `?clock=`, else the Failed view reads the time of
 *  the investigation, and every other list the time of the event. */
export function clockFromSearch(search: string): ListClock {
  const p = new URLSearchParams(search);
  const named = p.get("clock");
  if (named === "investigated" || named === "event") return named;
  const f = filtersFromSearch(search);
  const view = activePreset({
    verdicts: f.verdicts,
    errorState: f.errorState,
    needsYou: presetFromSearch(search) === "needs_you",
    pendingOnly: pendingActionsFromSearch(search),
  });
  return view === "failed" ? "investigated" : "event";
}

/** The time of a row on a clock, as ISO. A row of an older server has no
 *  event time, and its investigation time stands in. */
export function rowTime(r: InvestigationRow, clock: ListClock = "event"): string {
  return clock === "investigated" ? (r.ts ?? "") : (r.eventAt || r.ts || "");
}

function cmpRows(
  a: InvestigationRow,
  b: InvestigationRow,
  key: SortKey,
  dir: SortDir,
  clock: ListClock = "event",
): number {
  let result = 0;
  switch (key) {
    case "name":
      result = a.name.localeCompare(b.name);
      break;
    case "verdict":
      result = VERDICT_ORDER[a.verdict] - VERDICT_ORDER[b.verdict];
      break;
    case "conf":
      result = (a.conf ?? -1) - (b.conf ?? -1);
      break;
    case "host":
      result = (a.host ?? "").localeCompare(b.host ?? "");
      break;
    case "status":
      result = STATUS_ORDER[a.status] - STATUS_ORDER[b.status];
      break;
    case "when":
      // The time of the clock as ISO, so the order is chronological. The
      // server orders the pages by the same time.
      result = rowTime(a, clock).localeCompare(rowTime(b, clock));
      break;
  }
  return dir === "asc" ? result : -result;
}

// ---------------------------------------------------------------------------
// The landing window
// ---------------------------------------------------------------------------

/** The windows the screen may land on, narrowest first, with their spans. */
const LANDING_WINDOWS: ReadonlyArray<readonly [string, number]> = [
  ["24h", 24 * 3_600_000],
  ["7d", 7 * 24 * 3_600_000],
  ["30d", 30 * 24 * 3_600_000],
];

/**
 * The narrowest landing window that still holds the newest run.
 *
 * A real deployment's investigations are days old, so a screen that opens on
 * an empty 24h reads as an empty product on the first click (dogfood
 * 2026-09-17). Null when there is no run to hold: an empty store keeps the
 * default, and its own empty state explains that in different words.
 *
 * A run older than every preset window gets all time. The widest preset left
 * the list empty over a store that holds runs (dogfood 2026-10-06).
 */
export function landingWindow(
  newest: string | null | undefined,
  now = Date.now(),
): string | null {
  if (!newest) return null;
  const age = now - new Date(newest).getTime();
  if (!Number.isFinite(age)) return null;
  for (const [preset, span] of LANDING_WINDOWS) if (age <= span) return preset;
  return ALL_TIME;
}

/** The window with no lower edge. The query sends no `since`. */
export const ALL_TIME = "all";

/** The machine filter a link names: `?entity=` and its `?entity_label=`. */
export function entityFilterFromSearch(
  search: string,
): { value: string; label: string } | null {
  const p = new URLSearchParams(search);
  const value = (p.get("entity") ?? "").trim();
  if (!value) return null;
  return { value, label: (p.get("entity_label") ?? "").trim() || value };
}

/** The authorized activity filter a link names: `?authorization=<id>`. The
 *  card of an authorization links here with the count of its runs. */
export function authorizationFromSearch(search: string): number | null {
  const raw = new URLSearchParams(search).get("authorization");
  const id = raw == null ? Number.NaN : Number(raw);
  return Number.isInteger(id) && id > 0 ? id : null;
}

/** The campaign filter a link names: `?campaign=<id>`. The campaign page
 *  links here with the investigations that the campaign holds (CB5). */
export function campaignFromSearch(search: string): number | null {
  const raw = new URLSearchParams(search).get("campaign");
  const id = raw == null ? Number.NaN : Number(raw);
  return Number.isInteger(id) && id > 0 ? id : null;
}

/** The filter of the true positives that wait, from the link of the
 *  Dashboard tile: `?waits=true` (round "decide once", DC3). */
export function waitsFromSearch(search: string): boolean {
  return new URLSearchParams(search).get("waits") === "true";
}

// ---------------------------------------------------------------------------
// The filters in the URL
// ---------------------------------------------------------------------------

/** The Status filter values a URL may carry. */
const STATUS_FILTER_VALUES: readonly string[] = [
  "complete",
  "running",
  "error",
  "interrupted",
  "cancelled",
];

/** Every status but "running": the landing probe reads the newest
 *  investigation that is not in progress (walk 2026-11-23, Q14). */
const SETTLED_STATUSES = STATUS_FILTER_VALUES.filter((s) => s !== "running");

/** The URL parameters that hold a filter of this screen. */
const FILTER_PARAMS: readonly string[] = [
  "range",
  "from",
  "to",
  "verdict",
  "status",
  "errors",
  "q",
  "group",
  "backtest",
  "actions",
  "entity",
  "authorization",
  "campaign",
  "view",
  "clock",
  "waits",
];

/** The window the list opens on when the URL names none. A verdict link
 *  counted over 30 days, and the demo's seeded runs span more than 24 hours. */
function impliedRange(verdicts: readonly string[], demo: boolean): string {
  return verdicts.length || demo ? "30d" : "24h";
}

/** The filters of the list, as the URL holds them. */
export interface ListFilters {
  /** The window the URL names, or null when it names none. */
  range: string | null;
  custom: CustomRange | null;
  verdicts: string[];
  statuses: string[];
  errorState: string | null;
  q: string;
  groupBy: "none" | "detection";
  showReplays: boolean;
}

/**
 * The filters a URL names.
 *
 * The filters stayed in component state, so a reload returned the list to
 * 24 hours with every filter off (dogfood 2026-10-19, R2-D13). An unknown
 * value is dropped: a mangled link degrades to the broader list. A custom
 * window needs both bounds, because a bare `range=custom` has no window.
 */
export function filtersFromSearch(search: string): ListFilters {
  const p = new URLSearchParams(search);
  // A preset view names the facets it owns. A link may name only the view,
  // and the facets the URL leaves out take the view's own values.
  const preset = presetFromSearch(search);
  const own = preset ? PRESET_FILTERS[preset] : null;
  const wanted = p.get("range") ?? own?.range ?? null;
  const from = p.get("from");
  const to = p.get("to");
  const custom = wanted === "custom" && from && to ? { from, to } : null;
  const range = custom
    ? "custom"
    : wanted && (wanted === ALL_TIME || /^\d+[mhd]$/.test(wanted))
      ? wanted
      : null;
  const statuses = (p.get("status") ?? "")
    .split(",")
    .map((v) => v.trim())
    .filter((v) => STATUS_FILTER_VALUES.includes(v));
  return {
    range,
    custom,
    verdicts:
      own && !p.has("verdict") ? [...own.verdicts] : verdictFilterFromSearch(search),
    statuses,
    errorState:
      own && !p.has("errors") ? own.errorState : errorStateFromSearch(search),
    q: p.get("q") ?? "",
    groupBy: p.get("group") === "detection" ? "detection" : "none",
    showReplays: p.get("backtest") === "1",
  };
}

/** The history state on the entry the screen writes for its own filters.
 *  The link effect reads it to tell the screen's own write from a link. */
const FILTER_WRITE = { investigationsFilterWrite: true } as const;

/** The URL parameters for the filters on screen. A parameter of another
 *  screen part stays. A filter at its default leaves its parameter out, so
 *  the plain list keeps the plain address. */
function writeFilters(params: URLSearchParams, f: ListFilters): URLSearchParams {
  const next = new URLSearchParams(params);
  const put = (k: string, v: string | null) =>
    v ? next.set(k, v) : next.delete(k);
  const custom = f.range === "custom" && f.custom ? f.custom : null;
  put("range", f.range === "custom" && !custom ? null : f.range);
  put("from", custom ? custom.from : null);
  put("to", custom ? custom.to : null);
  put("verdict", f.verdicts.length ? f.verdicts.join(",") : null);
  put("status", f.statuses.length ? f.statuses.join(",") : null);
  put("errors", f.errorState);
  put("q", f.q.trim() || null);
  put("group", f.groupBy === "detection" ? "detection" : null);
  put("backtest", f.showReplays ? "1" : null);
  return next;
}

/** The presets this list offers: the shared ones and all time. */
const PRESETS = ["15m", "1h", "4h", "24h", "3d", "7d", "30d", ALL_TIME];

/** The active window in words, for the count line. A count with no window
 *  beside it is read as a count of everything. */
export function windowPhrase(range: string): string {
  if (range === ALL_TIME) return "all time";
  if (range === "custom") return "the window you chose";
  const parsed = range.match(/^(\d+)([mhd])$/);
  if (!parsed) return "this window";
  const n = Number(parsed[1]);
  const unit =
    parsed[2] === "m" ? "minute" : parsed[2] === "h" ? "hour" : "day";
  return `the last ${n} ${unit}${n === 1 ? "" : "s"}`;
}

/** The hover of the Needs you chip when its count obeys a bounded window of
 *  the page. The hover of the badge says "at any age", and it stood beside a
 *  count of 24 hours (review of lane C, 2026-12-15). `pressRange` is the
 *  window that a press of the chip opens: the window of the badge. */
export function needsYouChipWindowTitle(range: string, pressRange: string): string {
  return `The investigations with an event in ${windowPhrase(range)} that need more info or have a recommended action that waits on you. A press opens the Needs you view for ${windowPhrase(pressRange)}.`;
}

/** The count of the Needs you chip when the window of the page differs from
 *  the window of the badge: both counts, each with its window, for example
 *  "0 in 30 days · 5 at any age". The chip read "Needs you 0" beside a badge
 *  of 5, and only the two hovers named the windows (review N3, range
 *  R2C-04). */
export function needsYouChipBothWords(
  inWindow: number,
  badge: number,
  range: string,
  badgeWindow: string,
  /** The badge count is a minimum: more investigations can wait than soc-ai read. */
  badgeFloor = false,
): string {
  const span = (r: string) => {
    if (r === ALL_TIME) return "at any age";
    const phrase = windowPhrase(r);
    return phrase.startsWith("the last ") ? `in ${phrase.slice("the last ".length)}` : `in ${phrase}`;
  };
  return `${inWindow.toLocaleString()} ${span(range)} · ${badgeFloor ? "at least " : ""}${badge.toLocaleString()} ${span(badgeWindow)}`;
}

/** The figures over the list, with the backtest replays they leave out or
 *  hold. A backtest replay measures the model on an alert an analyst already
 *  closed. The server leaves replays out of the rows and the figures by
 *  default, and the line names how many it left out. With the replays shown,
 *  the line names how many of the counted runs are replays. On the range, 12
 *  of 14 "true positives" in a week were replays (dogfood 2026-10-06). Over all
 *  time the window reads "in total". */
export function countLine(p: {
  total: number;
  running: number;
  truePositives: number;
  range: string;
  replays: number;
  includesReplays: boolean;
  clock?: ListClock;
  /** A search, a verdict, a status or a view narrows the list. The count is
   *  then the count of the matches, not of every investigation (review
   *  2026-12-06, triage-x3): a search read "15 investigations in total". */
  narrowed?: boolean;
  /** The Failed view. The line names the failed investigations: "0
   *  investigations match started in the last 30 days" did not parse
   *  (review 2026-12-06, triage-y4). */
  failed?: boolean;
  /** More true positives can match than soc-ai read, so the total and the count
   *  of the true positives are minimums. */
  floor?: boolean;
}): string {
  const span =
    p.range === ALL_TIME
      ? ""
      : p.clock === "investigated"
        ? `started in ${windowPhrase(p.range)}`
        : `in ${windowPhrase(p.range)}`;
  if (p.failed) {
    const subject = p.total === 0 ? "No failed investigation" : plural(p.total, "failed investigation");
    return `${subject} ${span || "in total"}${p.total === 0 ? "." : ""}`;
  }
  const match = p.total === 1 ? "matches" : "match";
  // "match started in" did not parse: a comma parts the two facts.
  const joint = p.clock === "investigated" ? ", " : " ";
  const window = p.narrowed ? (span ? `${match}${joint}${span}` : match) : span || "in total";
  const base =
    `${p.floor ? "At least " : ""}${plural(p.total, "investigation")} ${window} · ` +
    `${p.running.toLocaleString()} in progress · ${p.floor ? "at least " : ""}${plural(p.truePositives, "true positive")}`;
  if (p.replays <= 0) return base;
  return p.includesReplays
    ? `${base} · includes ${plural(p.replays, "backtest replay")}`
    : `${base} · ${plural(p.replays, "backtest replay")} not counted`;
}

/** What the verdict cell says on a row with no verdict. The words live in
 *  lib/labels.ts, so the host page states a failed run in the words of the
 *  list (walk of production 2026-11-23, P3). */
export { noVerdictText };

/** "A later investigation gave a verdict: false positive." The verdict of a
 *  later investigation of the alert, or a later verdict that the alert
 *  inherits by its rule and its two machines (QU5). */
export function laterVerdictWords(v: { verdict: string; source: string }): string {
  const words = `A later investigation gave a verdict: ${verdictLabel(v.verdict).toLowerCase()}.`;
  return v.source === "pair" ? `${words} The alert inherits it by its rule and its two machines.` : words;
}

/** A host-log alert: a Sigma alert, or any alert on a named machine, with no
 *  destination. Its flow cell read "<address> → " and a dash, which looked
 *  like a lost destination. The cell names the machine. */
export function hostLogMachine(r: InvestigationRow): string | null {
  if (r.dst) return null;
  if (r.kind === "hunt" || r.subjectType === "hunt") return null;
  if (r.hostName) return r.hostName;
  const address = r.host && r.host !== "—" ? r.host : null;
  return r.kind === "sigma" ? address : null;
}

/** The hover of the host list of a finding investigation with no pair. */
export const FINDING_HOSTS_TITLE =
  'The hosts that the finding names. The record holds no source and no target, so the row shows no direction.';

/** The flow cell. A host-log alert names its machine. A finding
 *  investigation with no source names the hosts of its finding with no
 *  arrow, as its page does: a row read "— → <address>" (dogfood N5). A flow
 *  keeps the pair. */
/** The row names a flow, a host-log machine or the hosts of a finding. A
 *  lead row named none and printed a lone dash line (review 2026-12-06,
 *  triage-w12). */
function hasFlow(r: InvestigationRow): boolean {
  // The server writes an empty end as an em dash (U+2014).
  const blank = (v: string | null | undefined) => !v || v.trim() === '' || v === '\u2014';
  return (r.findingHosts ?? []).length > 0 || !!hostLogMachine(r) || !blank(r.host) || !blank(r.dst);
}

/** The row prints its two addresses with the names of their machines. */
function printsFlow(r: InvestigationRow): boolean {
  return (r.findingHosts ?? []).length === 0 && !hostLogMachine(r);
}

function FlowCell({ r, narrow = false }: { r: InvestigationRow; narrow?: boolean }) {
  const findingHosts = r.findingHosts ?? [];
  if (findingHosts.length > 0) {
    return (
      <span
        data-testid={`finding-hosts-${r.id}`}
        title={FINDING_HOSTS_TITLE}
        className="inline-flex min-w-0 max-w-full flex-wrap items-center gap-x-1.5 text-meta"
      >
        <span className="flex-none text-faint">hosts</span>
        {findingHosts.map((h) => (
          <span key={h} className="break-all font-mono text-text-2">
            {h}
          </span>
        ))}
      </span>
    );
  }
  const machine = hostLogMachine(r);
  if (machine) {
    return (
      <span
        data-testid={`host-log-${r.id}`}
        title={`A host-log alert on ${machine}. It has no network flow.`}
        className="inline-flex min-w-0 max-w-full flex-wrap items-center gap-x-1 text-meta"
      >
        <span className="flex-none text-faint">on</span>{" "}
        <span className="break-all font-mono text-text-2">{machine}</span>{" "}
        <span className="flex-none text-faint">· host log</span>
      </span>
    );
  }
  return (
    <span>
      {/* The narrow row shows the addresses. The names and the roles of
          the machines are in the hover (triage-w12). */}
      <FlowBadge src={r.host === "—" ? null : r.host} dst={r.dst} labels={!narrow} />
    </span>
  );
}

/** The longest form of the note over the Needs you view. The note keeps its
 *  height while the count loads. */
const NEEDS_YOU_NOTE_LONGEST =
  "This view lists the investigations that wait on you. The Needs you page lists at least 10,000 decisions.";

/** The impacts a row states with a chip. An unknown or a missing impact
 *  shows no chip: the row states nothing it does not know. */
const STATED_IMPACTS = new Set<string>(["succeeded", "attempted", "none"]);

/** The verdict cell. A row with no verdict says why in words. A row that
 *  states an impact shows its chip beside the verdict chip. */
function VerdictCell({ r }: { r: InvestigationRow }) {
  if (r.fallback) return <PipelineErrorChip />;
  if (r.verdict !== "untriaged") {
    const impact = r.impact && STATED_IMPACTS.has(r.impact) ? (r.impact as ThreatImpact) : null;
    if (!impact) return <VerdictPill verdict={r.verdict} />;
    // The stage of the investigation, as the campaign page reads it. An
    // earlier server sends the stage of the campaign only.
    const stage = r.campaign?.investigationStage === undefined ? r.campaign?.stage : r.campaign.investigationStage;
    return (
      <span className="flex flex-wrap items-center gap-1">
        <VerdictPill verdict={r.verdict} />
        {impact === "succeeded" ? <MemberImpact impact={impact} stage={stage ?? null} /> : <ImpactChip impact={impact} />}
      </span>
    );
  }
  return (
    <span
      data-testid={`no-verdict-${r.id}`}
      title={statusDetail(r.status)}
      className="block text-meta leading-[1.3] text-faint"
    >
      {noVerdictText(r)}
    </span>
  );
}

/** The status cell. Error, cancelled and interrupted read "Failed", and the
 *  title names the cause. */
/** The word of the chip of an applied action, and its hover (review 2 B6).
 *  The list showed no sign that a person escalated, acknowledged or
 *  dismissed an investigation. */
const HANDLED_WORD: Record<string, string> = {
  escalated: "Escalated",
  acknowledged: "Acknowledged",
  commented: "Commented",
  dismissed: "Dismissed",
};
export function handledWords(h: RowHandled): { word: string; title: string } {
  const base = HANDLED_WORD[h.action] ?? h.action;
  const verb = base.toLowerCase();
  // The row names the person who pressed: "Escalated by r.patel" (review 2
  // B6, owner question).
  const word = h.by ? `${base} by ${h.by}` : base;
  const what = h.action === "dismissed" ? "the recommended action of this investigation" : "this investigation";
  const at = h.at ? ` at ${utcStamp(h.at)}` : "";
  const onCase = h.caseId ? ` The case is ${h.caseId}.` : "";
  return { word, title: `${h.by ?? "A person"} ${verb} ${what}${at}.${onCase}` };
}

// The words may wrap in the Status column of 88 px. "Escalated by r.patel"
// kept one line and ran into the Event cell (final review F16).
function HandledChip({ handled }: { handled?: RowHandled | null }) {
  const timeZone = useConsoleTimeZone();
  if (!handled) return null;
  const { word, title } = handledWords(handled);
  return (
    <span
      data-testid="inv-handled"
      title={withLocalTime(title, { timeZone })}
      className="mt-0.5 block break-words text-meta text-text-2"
    >
      {word}
    </span>
  );
}

/** The hover of the status of a fallback report. */
export const FALLBACK_STATUS_TITLE =
  "The model failed before it reached a verdict. soc-ai stored a fallback report, and the investigation counts as failed.";

function StatusCell({
  status,
  small = false,
  fallback = false,
}: {
  status: InvestigationRow["status"];
  small?: boolean;
  /** A complete investigation with a fallback report. The row read "Failed"
   *  in the verdict cell and "Complete" in the status cell (review 2 B6). */
  fallback?: boolean;
}) {
  if (status === "complete" && fallback) {
    return (
      <span
        data-testid="status-cell"
        data-status="fallback"
        className={`${small ? "text-micro" : "text-meta"} text-text-2`}
        title={FALLBACK_STATUS_TITLE}
      >
        Failed
      </span>
    );
  }
  const st = statusMeta(status);
  const pulse = status === "running";
  // A finished investigation is the common case: plain faint words with no
  // dot. A green "Complete" on every row of the list said nothing
  // (triage-20). A status that is not complete keeps its dot and colour.
  if (status === "complete") {
    return (
      <span
        data-testid="status-cell"
        data-status={status}
        className={`${small ? "text-micro" : "text-meta"} text-faint`}
        title={statusDetail(status)}
      >
        {st.label}
      </span>
    );
  }
  return (
    <span
      data-testid="status-cell"
      data-status={status}
      className={`inline-flex items-center gap-1.5 ${small ? "text-micro" : "text-meta"}`}
      style={{ color: st.color }}
      title={statusDetail(status)}
    >
      <span
        className={
          "h-1.5 w-1.5 rounded-full " + (pulse ? "animate-pulseDot" : "")
        }
        style={{ background: st.color }}
      />
      {st.label}
    </span>
  );
}

/** soc-ai investigated the event this much later, or more, before the Event
 *  cell states the time of the investigation on a second line. */
const INVESTIGATED_LATER_MS = 3_600_000;

/** The Event cell: the time of the event, and the time of the investigation
 *  when it is more than one hour later (owner, 2026-11-15). A hunt and a
 *  Re-run judged events of 3 and 17 days ago, and the cell read "1h ago". The
 *  title states both times in UTC. The server's own label is the fallback for
 *  a row with no timestamp. */
export function WhenCell({
  r,
  className,
}: {
  r: InvestigationRow;
  className: string;
}) {
  const event = r.eventAt || r.ts || "";
  if (!event) {
    return (
      <div className={className} data-testid={`when-${r.id}`}>
        {agoFromLabel(r.eventWhen || r.when)}
      </div>
    );
  }
  const gap = r.ts ? new Date(r.ts).getTime() - new Date(event).getTime() : 0;
  const later = Number.isFinite(gap) && gap > INVESTIGATED_LATER_MS;
  // Each relative time states the UTC time and the local time in its
  // tooltip (round 3 part 2, P1). The cell gave the UTC time alone.
  return (
    <div className={className} data-testid={`when-${r.id}`}>
      <div>
        <RelTime iso={event} what="Event" />
      </div>
      {later && r.ts && (
        <div
          data-testid={`investigated-${r.id}`}
          className="whitespace-nowrap font-sans text-micro text-faint"
        >
          {/* The line is one unit: "ago" broke to a line of its own in the
              narrow column (triage-x10), and at 1100 px "investigated" broke
              from "2mo ago" (review 2026-12-06, triage-y12). */}
          investigated <RelTime iso={r.ts} what="Investigated" />
        </div>
      )}
    </div>
  );
}

/** "investigated 2026-12-05 14:02:09 UTC": two investigations of one rule
 *  differ by this time. An earlier investigation can share the event time, and
 *  a bulk start can put two rows in one minute. */
const investigatedAt = (r: InvestigationRow): string | null =>
  r.ts ? `investigated ${utcStamp(r.ts, { seconds: true })}` : null;

/** The name of a row for its controls (lib/rowName.ts). */
const investigationRowName = (r: InvestigationRow): string => rowName(r.name, investigatedAt(r));

/** `?actions=pending`: the runs with a recommended action that waits. */
function pendingActionsFromSearch(search: string): boolean {
  return new URLSearchParams(search).get("actions") === "pending";
}

// ---------------------------------------------------------------------------
// The preset views
// ---------------------------------------------------------------------------

/** The preset views of the list. The badge on the nav entry said 39 and the
 *  list opened on 64 other rows, with no control that showed the 39
 *  (production review 2026-11-12, ui-core 7). Each view is one press, and
 *  `?view=` names the active one, so a link can open it. */
export type PresetView = "needs_you" | "true_positives" | "failed";

const PRESET_IDS: readonly PresetView[] = ["needs_you", "true_positives", "failed"];

/** The facets a preset owns. A facet it does not name keeps the window on
 *  screen (`range` undefined) or goes back to its default. */
const PRESET_FILTERS: Record<
  PresetView,
  { verdicts: readonly string[]; errorState: string | null; range?: string; needsYou: boolean }
> = {
  // The window of the badge. GET /needs-you counts at any age: an item waits
  // until a person decides, also when its event is old. A press takes the
  // window that the server names.
  needs_you: { verdicts: [], errorState: null, range: ALL_TIME, needsYou: true },
  true_positives: { verdicts: ["true_positive"], errorState: null, needsYou: false },
  // The Dashboard pipeline-error tile and its link: the runs that need a
  // retry, over 30 days.
  failed: { verdicts: ["pipeline_error"], errorState: "live", range: "30d", needsYou: false },
};

const PRESET_LABEL: Record<PresetView, { label: string; title: string }> = {
  needs_you: {
    label: "Needs you",
    title:
      "The investigations that need more info or have a recommended action that waits on you, at any age. The badge on Investigations counts these investigations.",
  },
  true_positives: {
    label: "True positives",
    title:
      "The true positives in the window on screen. The rows with a stated impact come first.",
  },
  failed: {
    label: "Failed",
    title:
      "The investigations that produced no usable verdict and need a retry, started in the last 30 days. The Auto-Investigate panel of Status counts these investigations.",
  },
};

/** The preset view a URL names, or null. An unknown value names none. */
export function presetFromSearch(search: string): PresetView | null {
  const raw = new URLSearchParams(search).get("view");
  return PRESET_IDS.find((id) => id === raw) ?? null;
}

/** The preset view the filters on screen form, or null. The chip lights
 *  only when the list is the view's list, so a chip never claims rows the
 *  filters changed. */
export function activePreset(f: {
  verdicts: readonly string[];
  errorState: string | null;
  needsYou: boolean;
  pendingOnly: boolean;
}): PresetView | null {
  if (f.needsYou) return "needs_you";
  if (f.pendingOnly) return null;
  const only = (v: string) => f.verdicts.length === 1 && f.verdicts[0] === v;
  if (only("true_positive") && !f.errorState) return "true_positives";
  if (only("pipeline_error") && f.errorState === "live") return "failed";
  return null;
}

/** Whether the True positives view reads the impact order of the server:
 *  the default time sort of the view. The view sorted each page of 50 rows
 *  by impact under a header that said "When" (study 2026-11-22, B17). The
 *  server now sorts by impact across every page, and the header names the
 *  sort (lab round 2026-11-22, WI7). */
export function impactOrder(view: string | null, sort: { key: string; dir: string }): boolean {
  return view === "true_positives" && sort.key === "when" && sort.dir === "desc";
}

export function Investigations() {
  const navigate = useNavigate();
  const location = useLocation();
  // The demo opens at 30 days: some of its seeded events are older than one day. The
  // server marks the page of the demo, so the first render knows it and the
  // screen sends no read of 24 hours first (outside review 2, A5).
  const demo = useDemo();

  // Every filter starts from the URL and goes back into it on change (see
  // the write effect below). A link from the Dashboard KPI
  // (?verdict=pipeline_error) seeds the Verdict filter, and a reload keeps
  // the list the analyst built (dogfood 2026-10-19, R2-D13).
  const [, setSearchParams] = useSearchParams();
  const [seed] = useState(() => filtersFromSearch(location.search));
  const [filterVerdicts, setFilterVerdicts] = useState<string[]>(
    seed.verdicts,
  );
  const [filterStatuses, setFilterStatuses] = useState<string[]>(
    seed.statuses,
  );
  // Which half of a pipeline-error set is on screen. The Dashboard tile counts
  // the runs that still need a retry and links here saying so, so the list can
  // reproduce its number instead of sitting at twenty beside a tile reading
  // seven, with a run dismissed seconds earlier rendered identically to a
  // counted one (dogfood 2026-09-07, D2). null means the whole set.
  const [errorState, setErrorState] = useState<string | null>(
    seed.errorState,
  );
  // Backtest replays are off by default: a replay measures the model on an
  // alert an analyst already closed, and this list is the live work. The
  // server leaves them out of the rows and the header figures unless asked.
  const [showReplays, setShowReplays] = useState(seed.showReplays);
  // Only the runs with a recommended action that waits for the analyst
  // (`?actions=pending`). The Needs-you line "N recommended actions wait for
  // you" opens the list this way (R1-I1). It opened every true positive.
  const [pendingOnly, setPendingOnly] = useState(() =>
    pendingActionsFromSearch(location.search),
  );
  // The Needs you view (`?view=needs_you`): the runs that need more info or
  // hold a waiting action. The server answers with the query the nav badge
  // counts, so the badge and the list state one number (ui-core 7).
  const [needsYouOnly, setNeedsYouOnly] = useState(
    () => presetFromSearch(location.search) === "needs_you",
  );
  // The time that the window bounds (`?clock=investigated`). The time of the
  // event by default. The Failed view reads the time of the investigation.
  // The Archived view of the list (`?archived=only`): the archived
  // investigations only, with Restore in the bulk bar.
  const [archivedOnly, setArchivedOnly] = useState(
    () => new URLSearchParams(location.search).get("archived") === "only",
  );
  const [clock, setClock] = useState<ListClock>(() =>
    clockFromSearch(location.search),
  );
  const needsYou = useNeedsYouCount();
  // Free text, matched SERVER-side against rule name, source and destination.
  // Alerts had a search box and this screen did not, which is half of why the
  // two never read as the same product (dogfood A3). Client-side filtering was
  // never an option here: it is the exact defect the server-side query
  // replaced.
  const [q, setQ] = useState(seed.q);
  const [debouncedQ, setDebouncedQ] = useState(seed.q.trim());
  // A deep link widens the window to the widest preset: the Dashboard KPI counts
  // its 100 most recent runs with NO time filter, so landing on the default 24h
  // could show an empty list for the very rows the link promised. A link may
  // also name the window it counted over (`?range=30d`), so the page opens on
  // the rows the link promised instead of an empty 24h.
  const [range, setRange] = useState(
    () => seed.range ?? (pageIsDemo() ? "30d" : impliedRange(seed.verdicts, false)),
  );
  // True while the landing window is still the screen's own guess. A link that
  // named a window, and every later pick, owns it instead.
  const [autoWindow] = useState(
    () => seed.range == null && seed.verdicts.length === 0,
  );
  // One machine, from the host page link: every run that names any address
  // or name of the machine. A search for the host name found 1 of the 7
  // runs of a domain controller (dogfood 2026-10-19, R4-D3).
  const [entityFilter, setEntityFilter] = useState(() =>
    entityFilterFromSearch(location.search),
  );
  useEffect(() => {
    const fromUrl = entityFilterFromSearch(location.search);
    if (fromUrl) {
      setEntityFilter(fromUrl);
      setOffset(0);
    }
  }, [location.search]);
  const clearEntityFilter = () => {
    setEntityFilter(null);
    setOffset(0);
    const next = new URLSearchParams(location.search);
    next.delete("entity");
    next.delete("entity_label");
    const qs = next.toString();
    navigate(`${location.pathname}${qs ? `?${qs}` : ""}`, {
      replace: true,
      state: FILTER_WRITE,
    });
  };
  // One authorized activity, from the link of its card: the runs that
  // matched it. The runs stay in every list, and this filter shows them alone.
  const [authorizationFilter, setAuthorizationFilter] = useState(() =>
    authorizationFromSearch(location.search),
  );
  useEffect(() => {
    const fromUrl = authorizationFromSearch(location.search);
    if (fromUrl != null) {
      setAuthorizationFilter(fromUrl);
      setOffset(0);
    }
  }, [location.search]);
  // One campaign, from the link of the campaign page: the investigations
  // that the campaign holds.
  const [campaignFilter, setCampaignFilter] = useState(() =>
    campaignFromSearch(location.search),
  );
  useEffect(() => {
    const fromUrl = campaignFromSearch(location.search);
    if (fromUrl != null) {
      setCampaignFilter(fromUrl);
      setOffset(0);
    }
  }, [location.search]);
  const clearCampaignFilter = () => {
    setCampaignFilter(null);
    setOffset(0);
    const next = new URLSearchParams(location.search);
    next.delete("campaign");
    const qs = next.toString();
    navigate(`${location.pathname}${qs ? `?${qs}` : ""}`, {
      replace: true,
      state: FILTER_WRITE,
    });
  };
  // The true positives that wait, from the link of the Dashboard tile. The
  // server reads the rule of the tile, so the list holds the counted rows.
  const [waitsOnly, setWaitsOnly] = useState(() => waitsFromSearch(location.search));
  useEffect(() => {
    if (waitsFromSearch(location.search)) {
      setWaitsOnly(true);
      setOffset(0);
    }
  }, [location.search]);
  const clearWaitsFilter = () => {
    setWaitsOnly(false);
    setOffset(0);
    const next = new URLSearchParams(location.search);
    next.delete("waits");
    const qs = next.toString();
    navigate(`${location.pathname}${qs ? `?${qs}` : ""}`, {
      replace: true,
      state: FILTER_WRITE,
    });
  };
  const clearAuthorizationFilter = () => {
    setAuthorizationFilter(null);
    setOffset(0);
    const next = new URLSearchParams(location.search);
    next.delete("authorization");
    const qs = next.toString();
    navigate(`${location.pathname}${qs ? `?${qs}` : ""}`, {
      replace: true,
      state: FILTER_WRITE,
    });
  };
  // The start time of the newest run when the screen widened its own window
  // to hold it. The header says why the window is not 24 hours. Cleared when
  // the analyst picks a window.
  const [widenedFor, setWidenedFor] = useState<string | null>(null);
  // True once a link, a saved view, the demo or the analyst picked the
  // window. The URL then names the window, also when it is the default.
  // A window the URL names is the analyst's own. The demo leaves it alone.
  const windowChosen = useRef(seed.range != null || pageIsDemo());
  const [custom, setCustom] = useState<CustomRange | null>(seed.custom);
  // The window of the analyst before a view that owns a window, and the
  // window that the view set. Read by applyPreset only.
  const windowBeforeView = useRef<{ range: string; custom: CustomRange | null; viewRange: string } | null>(null);
  const [groupBy, setGroupBy] = useState<"none" | "detection">(seed.groupBy);
  // SQL paging offset. Every filter change resets it: page 3 of the old query
  // is a meaningless position in the new one.
  const [offset, setOffset] = useState(0);
  useEffect(() => {
    const t = setTimeout(() => setDebouncedQ(q.trim()), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(t);
  }, [q]);
  // A new query is a new result set — page 3 of the old one means nothing under
  // it. Reset with the DEBOUNCED value so offset and query change in one
  // refetch instead of two.
  useEffect(() => {
    setOffset(0);
  }, [debouncedQ]);

  // The filters go back into the URL on every change, with a replace: a
  // filter change, or a key typed in the search box, is not a Back step.
  // The window the screen widened on its own stays out of the URL, so a
  // reload makes the same landing guess and the note says why. The entry
  // carries FILTER_WRITE, so the link effect below can tell the screen's own
  // write from a link.
  // Bumped when the bare nav entry opens the screen. The effect then puts
  // the filters on screen back into the URL.
  const [rewrite, setRewrite] = useState(0);
  // The preset view the filters on screen form, or null.
  const view = activePreset({
    verdicts: filterVerdicts,
    errorState,
    needsYou: needsYouOnly,
    pendingOnly,
  });
  useEffect(() => {
    const implied = impliedRange(filterVerdicts, demo);
    const nameWindow = widenedFor
      ? filterVerdicts.length > 0 && range !== implied
      : range !== implied || windowChosen.current;
    const next = writeFilters(new URLSearchParams(location.search), {
      range: nameWindow ? range : null,
      custom,
      verdicts: filterVerdicts,
      statuses: filterStatuses,
      errorState,
      q,
      groupBy,
      showReplays,
    });
    // The URL names the preset view on screen, so a link opens it. A filter
    // that is off leaves its parameter out, so a preset press clears it.
    if (view) next.set("view", view);
    else next.delete("view");
    if (!pendingOnly) next.delete("actions");
    // The Failed view reads the time of the investigation unless the URL
    // says otherwise, so the time of the event is named there.
    if (clock === "investigated") next.set("clock", "investigated");
    else if (view === "failed") next.set("clock", "event");
    else next.delete("clock");
    if (!entityFilter) {
      next.delete("entity");
      next.delete("entity_label");
    }
    if (authorizationFilter == null) next.delete("authorization");
    if (campaignFilter == null) next.delete("campaign");
    if (!waitsOnly) next.delete("waits");
    if (archivedOnly) next.set("archived", "only");
    else next.delete("archived");
    const search = next.toString() ? `?${next.toString()}` : "";
    if (search !== location.search)
      setSearchParams(next, { replace: true, state: FILTER_WRITE });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    range,
    custom?.from,
    custom?.to,
    filterVerdicts.join(","),
    filterStatuses.join(","),
    errorState,
    q,
    groupBy,
    showReplays,
    widenedFor,
    demo,
    rewrite,
    needsYouOnly,
    pendingOnly,
    clock,
    entityFilter?.value,
    authorizationFilter,
    campaignFilter,
    waitsOnly,
    archivedOnly,
  ]);

  // useAsync captures pauseWhen at setup and can't see `data` there, so track
  // whether any run is still live in a ref and let pauseWhen consult it: stop
  // polling once every run has reached a terminal state. The ref is fed by the
  // server's `active` flag (any running run in the WHOLE store), not by the
  // page: a run outside the current filter can complete INTO it.
  const activeRef = useRef(false);
  // The filters travel to the server and come back as SQL WHERE clauses — the
  // whole point. Filtering the fetched page client-side is how 108 of 109
  // failed runs became unreachable under every filter the operator could set
  // (the newest-100 page was saturated by completed FPs). Array deps are joined
  // so a re-render with equal filters doesn't refetch.
  // Shared sort mechanics; clicking a new column here starts it ascending.
  // Read before the list: the True positives view sends the impact order of
  // the server under the default time sort (WI7).
  const { sort, toggleSort, caret, headerCls, ariaSort, sortName } = useSort<SortKey>(
    { key: "when", dir: "desc" },
    "asc",
  );
  // The number of list reads that started. Each answer carries the number of
  // its read, so the keys of the done actions below know which answer is
  // newer than their write (review 2026-11-23, Y2).
  const reads = useRef(0);
  // The request that the count line answers: every filter and the window,
  // but not the page or the order, which change no count. Each answer
  // carries the key of its request. During a change of view the hook keeps
  // the answer of the old view, and the line joined the words of the new
  // view with the number of the old one (round 7, decide-triage-z1).
  const countKey = JSON.stringify([
    entityFilter?.value ?? "",
    authorizationFilter ?? 0,
    campaignFilter ?? 0,
    waitsOnly,
    view,
    range,
    custom,
    filterVerdicts.join(","),
    filterStatuses.join(","),
    debouncedQ,
    errorState ?? "",
    showReplays,
    pendingOnly,
    needsYouOnly,
    clock,
    archivedOnly,
  ]);
  const numbered = <T extends object>(answer: Promise<T>) => {
    const read = ++reads.current;
    const key = countKey;
    return answer.then((list) => ({ ...list, read, key }));
  };
  const { data, loading, error, lastUpdated, failCount, refetch } = useAsync(
    () =>
      numbered(listInvestigations({
        ...(range === ALL_TIME ? {} : rangeToSinceUntil(range, custom)),
        verdict: filterVerdicts,
        status: filterStatuses,
        q: debouncedQ || undefined,
        errorState: errorState ?? undefined,
        includeBacktest: showReplays || undefined,
        pendingAction: pendingOnly || undefined,
        needsYou: needsYouOnly || undefined,
        clock: clock === "investigated" ? "investigated" : undefined,
        entity: entityFilter?.value,
        authorization: authorizationFilter ?? undefined,
        campaign: campaignFilter ?? undefined,
        waits: waitsOnly || undefined,
        // The true positives view states the parts of its true positives.
        tpParts: view === "true_positives" || undefined,
        sort: impactOrder(view, sort) ? "impact" : undefined,
        limit: PAGE_SIZE,
        offset,
      }, archivedOnly ? { archived: "only" } : undefined).then(async (list) => {
        // The names of the machines are part of the rows (lib/hostNames).
        await hostNamesRead(list.rows.flatMap((r) => (printsFlow(r) ? [r.host, r.dst] : [])));
        return list;
      })),
    [
      entityFilter?.value ?? "",
      authorizationFilter ?? 0,
      campaignFilter ?? 0,
      waitsOnly,
      view,
      range,
      custom,
      filterVerdicts.join(","),
      filterStatuses.join(","),
      debouncedQ,
      errorState ?? "",
      showReplays,
      pendingOnly,
      needsYouOnly,
      clock,
      offset,
      impactOrder(view, sort),
      archivedOnly,
    ],
    {
      refetchInterval: 10000, // live status (running → complete) without a reload
      pauseWhen: () => !activeRef.current,
    },
  );
  // The count of the Needs you chip in the window of the page. The Needs you
  // view and an unbounded window need no read: the list and the badge state it.
  const waitingInWindow = useAsync<number | null>(
    () =>
      view === "needs_you" || range === ALL_TIME
        ? Promise.resolve(null)
        : countWaitingInWindow(rangeToSinceUntil(range, custom)),
    [view === "needs_you", range, custom?.from, custom?.to],
    { refetchInterval: 60_000 },
  );
  // A chat card changed records: read the list and the chip again
  // (lib/chatActions.ts).
  useChatActionRefresh(() => {
    refetch();
    waitingInWindow.refetch();
  });

  // The landing window, decided once and only when the default came back
  // empty over a store that is not. ONE extra read, for the newest run's
  // timestamp, which is all it takes to name the narrowest window holding it.
  // Nothing is probed when the list already has rows, when the store is
  // empty, or when a link or the operator named the window.
  // An investigation in progress does not count as a row here, and the read
  // skips it. A new investigation of an old alert sits in the last 24 hours
  // by its start, and the screen landed on it alone (walk 2026-11-23, Q14).
  const probed = useRef(false);
  useEffect(() => {
    if (!autoWindow || windowChosen.current || probed.current) return;
    if (loading || error || !data) return;
    probed.current = true;
    if (data.total - data.running > 0 || data.totalAll <= data.total) return;
    let alive = true;
    listInvestigations({ limit: 1, offset: 0, status: SETTLED_STATUSES })
      .then((newest) => {
        if (!alive || windowChosen.current) return;
        // The default list bounds the time of the event.
        const first = newest.rows[0];
        const newestTs = first ? rowTime(first) || null : null;
        const wider = landingWindow(newestTs);
        if (wider && wider !== range) {
          setRange(wider);
          setWidenedFor(newestTs);
          setOffset(0);
        }
      })
      .catch(() => {
        // The list's own request reports a failed read. A second error line
        // about a window probe would describe machinery, not the outage.
      });
    return () => {
      alive = false;
    };
  }, [autoWindow, data, loading, error, range]);

  // A run started elsewhere (another tab, auto-triage) won't be reflected while
  // this list is idle — so force one refetch when the tab regains focus.
  useEffect(() => {
    const onFocus = () => refetch();
    const onVisible = () => {
      if (document.visibilityState === "visible") refetch();
    };
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, []);
  // Under 1280 px a row folds its Tags into the detection cell (ui-core 12).
  const wideTable = useMediaQuery(WIDE_TABLE_QUERY);
  const phone = !useMediaQuery(COLUMNS_QUERY);
  const grid = phone ? GRID_PHONE : wideTable ? GRID : GRID_NARROW;
  const gridMinWidth = phone ? undefined : wideTable ? GRID_MIN_WIDTH : GRID_NARROW_MIN_WIDTH;
  const tableRef = useRef<HTMLDivElement>(null);
  const tableOver = useOverflowsX(tableRef);
  // Alert ids whose earlier (non-primary) runs are expanded inline.
  const [expandedAlerts, setExpandedAlerts] = useState<Record<string, boolean>>(
    {},
  );

  const [rehunting, setRehunting] = useState(false);
  const [rehuntMsg, setRehuntMsg] = useState<string | null>(null);
  // The re-investigate / delete status line is a transient toast, not a
  // permanent banner — auto-dismiss it after a few seconds so it doesn't linger
  // over the list. Errors get a little longer to be read.
  useEffect(() => {
    if (!rehuntMsg) return;
    const isError = /failed/i.test(rehuntMsg);
    const t = setTimeout(() => setRehuntMsg(null), isError ? 8000 : 4500);
    return () => clearTimeout(t);
  }, [rehuntMsg]);
  // Structured rehunt outcome (E2.2): the collapsed "Started N · M skipped"
  // header auto-dismisses like the toast, but once the operator expands the
  // per-id detail it PERSISTS until they collapse or dismiss it — so a mixed
  // batch's "which/why" isn't yanked away mid-read.
  const [rehuntResult, setRehuntResult] = useState<RehuntResult | null>(null);
  const [rehuntExpanded, setRehuntExpanded] = useState(false);
  useEffect(() => {
    if (!rehuntResult || rehuntExpanded) return;
    const t = setTimeout(() => setRehuntResult(null), 6000);
    return () => clearTimeout(t);
  }, [rehuntResult, rehuntExpanded]);
  const [deleting, setDeleting] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [pendingDelete, setPendingDelete] = useState<string | null>(null);
  const deleteFocus = useDeleteFocus(pendingDelete, () => setPendingDelete(null));

  // The waiting actions this tab executed or dismissed from the pending-action
  // list, as `run:index`, each with the number of the last list read that
  // started before its write. The row leaves the list at once, and the list
  // asks the server again (dogfood 2026-10-19, R1-I1). A failed read keeps
  // the key. The first answer of a read that started after the write drops
  // the key, and the server then decides whether the action waits. An ack
  // that found no alert writes nothing, and the server lists its action
  // again. The key stayed while the server listed the action, and the row
  // showed no decision control until a reload (review 2026-11-23, Y2). The
  // rule of the Needs you page (X2).
  const [doneActions, setDoneActions] = useState<
    ReadonlyMap<string, number>
  >(() => new Map());
  const actionDone = (key: string) => {
    const before = reads.current;
    setDoneActions((cur) => new Map(cur).set(key, before));
    refetch();
  };
  const actionRestored = (key: string) => {
    setDoneActions((cur) => {
      const next = new Map(cur);
      next.delete(key);
      return next;
    });
    refetch();
  };
  useEffect(() => {
    if (!data) return;
    const { read } = data;
    const listed = new Set(
      data.rows.flatMap((r) =>
        (r.waitingActions ?? []).map((a) => waitingKey(r.id, a.index)),
      ),
    );
    setDoneActions((cur) => {
      const kept = [...cur].filter(
        ([k, before]) => listed.has(k) && read <= before,
      );
      return kept.length === cur.size ? cur : new Map(kept);
    });
  }, [data]);

  // A row whose every waiting action this tab carried out. Hidden until the
  // server stops listing it.
  const actedOn = (r: InvestigationRow): boolean =>
    !!r.waitingActions?.length &&
    r.waitingActions.every((a) => doneActions.has(waitingKey(r.id, a.index)));
  const rows = (data?.rows ?? []).filter((r) => !actedOn(r));
  const actedRows = (data?.rows ?? []).filter(actedOn);
  // Server truth, whole store: keep polling while ANY run is live, even one the
  // current filter (or page) excludes — it can complete into the filter set.
  activeRef.current = data?.active ?? false;

  // invId → detection/rule name, for labelling the rehunt result panel (E2.2).
  // The rehunt targets the SOURCE investigation, whose row is still in the list.
  const nameById = new Map(rows.map((r) => [r.id, r.name]));
  const labelForInv = (invId: string): string => {
    const name = nameById.get(invId);
    return name && name.trim() ? name : invId;
  };

  // Filtering happens in SQL — `rows` IS the filter set's page. Only the sort
  // is applied here, and it orders the current page (the server pages by
  // recency; re-sorting a page by name orders that page, not the query).
  // The True positives view reads the impact order of the server, across
  // every page, while the analyst keeps the default time order. The page
  // keeps that order.
  const impactFirst = impactOrder(view, sort);
  const visible = impactFirst ? rows : [...rows].sort((a, b) => cmpRows(a, b, sort.key, sort.dir, clock));

  // Header figures come from the server's counts over the SAME filter set as
  // the rows. Tallying the page instead would describe up to PAGE_SIZE rows
  // while reading as the query's — the phantom-untriaged defect, again.
  // A row this tab acted on is off the list and off the figures, until the
  // server's next answer leaves it out on its own.
  // The answer belongs to the view and the window on screen.
  const countRead = !!data && data.key === countKey;
  const total = Math.max(0, (data?.total ?? 0) - actedRows.length);
  const totalAll = data?.totalAll ?? 0;
  const running = data?.running ?? 0;
  const tps = Math.max(
    0,
    (data?.truePositives ?? 0) -
      actedRows.filter((r) => r.verdict === "true_positive" && !r.fallback)
        .length,
  );
  const replays = data?.backtestReplays ?? 0;

  // Cluster retries of the SAME alert: surface the canonical (primary) run and
  // tuck earlier/errored/cancelled re-runs under it, so the one that WORKED is
  // never buried under a pile of failed attempts. Retries reveal inline on
  // demand. `isPrimary` is decided by the SERVER over the alert's WHOLE run
  // group (filters change which rows come back, never what primary means) — so
  // a filtered page can hold a retry whose primary is absent. Such a retry is
  // shown TOP-LEVEL: tucking it under a parent that is not here to expand
  // rendered a blank table for the very rows the filter promised (dogfood
  // 2026-07-15 pipeline_error; 2026-08-05 needs_more_info — this rule is those
  // two special cases generalized).
  const primaryAlertsOnPage = new Set(
    visible.filter((r) => r.isPrimary !== false).map((r) => r.alertId ?? ""),
  );
  const promoted = (r: InvestigationRow): boolean =>
    r.isPrimary === false && !primaryAlertsOnPage.has(r.alertId ?? "");
  const retriesByAlert = new Map<string, InvestigationRow[]>();
  for (const r of visible) {
    if (r.isPrimary === false && r.alertId && !promoted(r)) {
      const arr = retriesByAlert.get(r.alertId) ?? [];
      arr.push(r);
      retriesByAlert.set(r.alertId, arr);
    }
  }
  const primaries = visible.filter((r) => r.isPrimary !== false || promoted(r));

  // When grouping, cluster rows by detection name (keeping the user's sort within
  // each group) and precompute per-group counts for the headers.
  //
  // The count is the runs of the group, with the earlier runs tucked under
  // each row. It counted the rows only, so a group of one alert with three
  // runs read "1" (dogfood 2026-10-19, R2-D21). The count covers the page the
  // screen holds, and the header says so when the list has more pages.
  const displayRows =
    groupBy === "detection"
      ? [...primaries].sort(
          (a, b) =>
            (a.name || "").localeCompare(b.name || "") ||
            cmpRows(a, b, sort.key, sort.dir),
        )
      : primaries;
  const groupCounts = new Map<string, number>();
  if (groupBy === "detection") {
    for (const r of displayRows) {
      const k = r.name || "(unnamed detection)";
      const earlier = retriesByAlert.get(r.alertId ?? "")?.length ?? 0;
      groupCounts.set(k, (groupCounts.get(k) ?? 0) + 1 + earlier);
    }
  }
  const groupScope = total > PAGE_SIZE ? "on this page" : "in the list";
  // The first row with a waiting action carries the tour anchor. One anchor
  // per page, so the tour points at one row.
  const firstWaitingId =
    displayRows.find((r) => (r.waitingActions?.length ?? 0) > 0)?.id ?? null;

  // Selection: the shared hook, which IS this screen's logic — the other lists
  // now borrow it from here rather than each keeping their own copy. A
  // promoted finding (kind='hunt') is excluded from the eligible id set, not
  // just from the bulk request: passing only eligible ids means select-all
  // skips those rows and the strip's count can never disagree with what the
  // bulk action actually submits (the server's `hunt_kind` rehunt-skip guard
  // stays a defense in depth, not the only guard).
  const bulkEligible = visible.filter((r) => r.kind !== "hunt");

  // The depth chip shows on a row with a recorded depth. A run from before
  // depths existed shows no chip: "Depth: not recorded" stood on most rows
  // and told the analyst nothing (dogfood 2026-10-19, STE item 29). A run in
  // progress shows "Depth: pending" when another row has a depth.
  const showDepth = visible.some(
    (r) => !!r.runClass && r.runClass in CHIP_RUN_CLASS,
  );
  // The window of the page for the cards of authorized activity: the strip,
  // the counts and the link of each card obey it.
  const cardsKey = `${range}|${custom?.from ?? ""}|${custom?.to ?? ""}`;
  const cardsWindow = useMemo<CardsWindow>(
    () => ({
      key: cardsKey,
      query: () => (range === ALL_TIME ? {} : rangeToSinceUntil(range, custom)),
      linkParams: (range === "custom" && custom
        ? { range: "custom", from: custom.from, to: custom.to }
        : { range }) as Record<string, string>,
    }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [cardsKey],
  );
  // "Select all that match the filter": the filter of the list as the bulk
  // filter can state it, or null for a filter it cannot state.
  const matchFilter = investigationMatchFilter({
    range,
    custom,
    verdicts: filterVerdicts,
    q: debouncedQ,
    archived: archivedOnly,
    needsYou: needsYouOnly,
    pendingOnly,
    other:
      filterStatuses.length > 0 ||
      errorState !== null ||
      showReplays ||
      clock === "investigated" ||
      !!entityFilter ||
      authorizationFilter != null ||
      campaignFilter != null ||
      waitsOnly,
  });
  const matchKey = JSON.stringify(matchFilter);
  const sel = useListSelection(
    bulkEligible.map((r) => r.id),
    matchKey,
  );
  const selCount = sel.count;
  const { me } = useSession();
  // The server holds the admin rule. A session the console cannot read
  // keeps the button. The demo shows it, and the press shows the demo note.
  const canDelete = !me || seesAdminControls(me.role);

  // Saved views. The filter state travels as one object, so a chip restores the
  // whole set at once — half-applying a view is how a "saved" view stops being
  // the thing that was saved.
  const currentQuery: SavedViewQuery = {
    verdict: filterVerdicts,
    status: filterStatuses,
    range,
    custom,
    q,
    groupBy,
  };
  // A TOTAL apply: a facet the view does not name goes back to THIS screen's
  // default, never to whatever happened to be on screen a moment ago. That is
  // also what makes the chip a real toggle — clicking an active chip applies
  // the EMPTY query, which is this screen unfiltered.
  const views = useSavedViews("investigations", currentQuery, (saved) => {
    setFilterVerdicts(
      Array.isArray(saved.verdict) ? (saved.verdict as string[]) : [],
    );
    setFilterStatuses(
      Array.isArray(saved.status) ? (saved.status as string[]) : [],
    );
    // Same widening the demo gets at mount: the seeded runs span a couple of
    // hours, so resetting the demo to a flat 24h would empty the list.
    windowChosen.current = true;
    setWidenedFor(null);
    setRange(
      typeof saved.range === "string" ? saved.range : demo ? "30d" : "24h",
    );
    setCustom((saved.custom as CustomRange | null) ?? null);
    setQ(typeof saved.q === "string" ? saved.q : "");
    setGroupBy(saved.groupBy === "detection" ? "detection" : "none");
    // A view names no replay facet, so the screen default applies: off.
    setShowReplays(false);
    // A saved view names no preset view either.
    setNeedsYouOnly(false);
    setClock("event");
    setOffset(0);
  });

  // A preset press is a total apply, like a saved view: the view sets the
  // facets it owns, and every other facet goes back to its default. The
  // window stays when the view does not own one. "All" clears the view and
  // keeps the window.
  const applyPreset = (id: PresetView | "all") => {
    const own = id === "all" ? null : PRESET_FILTERS[id];
    const owns = id === "needs_you" || own?.range !== undefined;
    // A view that owns a window keeps the window of the analyst, and a view
    // that owns none puts it back. The Failed view moved "all" to "30d",
    // and a press on All kept 30d with no notice (review 2026-12-06,
    // triage-y4). A window that the analyst picked in the view stays.
    const kept = windowBeforeView.current;
    let nextRange: string;
    let nextCustom: CustomRange | null = custom;
    if (owns) {
      nextRange = id === "needs_you" ? (needsYou.data?.verdict_window ?? ALL_TIME) : (own?.range ?? range);
      if (!kept || kept.viewRange !== range) windowBeforeView.current = { range, custom, viewRange: nextRange };
      else windowBeforeView.current = { ...kept, viewRange: nextRange };
    } else if (kept && kept.viewRange === range) {
      nextRange = kept.range;
      nextCustom = kept.custom;
      windowBeforeView.current = null;
    } else {
      nextRange = range;
      windowBeforeView.current = null;
    }
    windowChosen.current = true;
    setWidenedFor(null);
    setRange(nextRange);
    setCustom(nextRange === "custom" ? nextCustom : null);
    setFilterVerdicts(own ? [...own.verdicts] : []);
    setFilterStatuses([]);
    setErrorState(own?.errorState ?? null);
    setQ("");
    setDebouncedQ("");
    setGroupBy("none");
    setShowReplays(false);
    setPendingOnly(false);
    setNeedsYouOnly(own?.needsYou ?? false);
    setClock(id === "failed" ? "investigated" : "event");
    setEntityFilter(null);
    setAuthorizationFilter(null);
    setWaitsOnly(false);
    setArchivedOnly(false);
    setOffset(0);
    views.clearActive();
  };
  // The Needs you chip obeys the window of the page. In the Needs you view
  // the list is the count. With no bound the badge number is the count: the
  // server counts it with the query of the view. Else one read of the view
  // in the window. A dim bar holds its place until the count lands
  // (triage-w5).
  // The list total counts only when the read of the current view is back:
  // useAsync keeps the answer of the old view during a new read, and the
  // chip read "Needs you 4812" for a moment after a press (review of lane C,
  // 2026-12-15).
  const badgeChipCount: number | null | undefined = needsYou.data
    ? (investigationsWaiting(needsYou.data) ?? undefined)
    : needsYou.failed
      ? undefined
      : null;
  const badgeWindow = needsYou.data?.verdict_window ?? ALL_TIME;
  const badgeFloor = investigationsFloor(needsYou.data);
  const needsYouChipCount: number | null | undefined =
    view === "needs_you"
      ? countRead && data
        ? data.total
        : range === ALL_TIME || range === badgeWindow
          ? badgeChipCount
          : null
      : range === ALL_TIME
        ? badgeChipCount
        : waitingInWindow.data !== undefined && waitingInWindow.data !== null
          ? waitingInWindow.data
          : waitingInWindow.error
            ? undefined
            : null;
  // Under a window that differs from the window of the badge, the chip
  // states both counts with their windows on screen. A hover is no help at
  // 390 px (review N3, range R2C-04).
  const windowsDiffer = range !== ALL_TIME && range !== badgeWindow;
  const needsYouChipShown: number | string | null | undefined =
    windowsDiffer && typeof needsYouChipCount === "number" && typeof badgeChipCount === "number"
      ? needsYouChipBothWords(needsYouChipCount, badgeChipCount, range, badgeWindow, badgeFloor)
      : badgeFloor && !windowsDiffer && typeof needsYouChipCount === "number"
        ? `at least ${needsYouChipCount.toLocaleString()}`
        : needsYouChipCount;
  // The list of the Needs you view is that same query, so its total has the
  // limit of the badge.
  const listFloor = badgeFloor && view === "needs_you" && !windowsDiffer;
  // The chip counts the window of the page under a bounded window, and its
  // hover then names that window.
  const needsYouChipTitle =
    range === ALL_TIME || (view === "needs_you" && range === badgeWindow)
      ? PRESET_LABEL.needs_you.title
      : needsYouChipWindowTitle(range, badgeWindow);
  const presetChips = [
    ...PRESET_IDS.map((id) => ({
      id,
      label: PRESET_LABEL[id].label,
      title: id === "needs_you" ? needsYouChipTitle : PRESET_LABEL[id].title,
      active: view === id,
      // The Needs you chip states the badge number: one server query. A dim
      // bar holds its place until the count lands (triage-w5).
      count: id === "needs_you" ? needsYouChipShown : undefined,
    })),
    {
      id: "all",
      label: "All",
      title: "Every investigation in the window on screen.",
      active: view === null && filterVerdicts.length === 0 && !pendingOnly,
      count: undefined,
    },
  ];

  // A link to this screen while it is open: the bell, a Dashboard tile or the
  // nav entry. The mount initializers above do not run again. A link that
  // names a filter applies its whole filter set, so the list is the list the
  // link counted. The bare nav entry names none: the filters on screen stay,
  // and the write effect puts them back into the URL. The screen's own write
  // is a replace that carries FILTER_WRITE, and it is not a link. Back and
  // Forward are links: the entry they open holds the filters it showed.
  const navigationType = useNavigationType();
  const seenSearch = useRef(location.search);
  useEffect(() => {
    if (location.search === seenSearch.current) return;
    seenSearch.current = location.search;
    const own =
      navigationType === "REPLACE" &&
      (location.state as Partial<typeof FILTER_WRITE> | null)
        ?.investigationsFilterWrite === true;
    if (own) return;
    const params = new URLSearchParams(location.search);
    if (!FILTER_PARAMS.some((k) => params.has(k))) {
      setRewrite((n) => n + 1);
      return;
    }
    const f = filtersFromSearch(location.search);
    setPendingOnly(pendingActionsFromSearch(location.search));
    setNeedsYouOnly(presetFromSearch(location.search) === "needs_you");
    setArchivedOnly(params.get("archived") === "only");
    setClock(clockFromSearch(location.search));
    // The link applies its whole filter set. A host or an authorization the
    // link does not name leaves the list, so the list is the one the link
    // counted.
    if (!entityFilterFromSearch(location.search)) setEntityFilter(null);
    if (authorizationFromSearch(location.search) == null) setAuthorizationFilter(null);
    if (campaignFromSearch(location.search) == null) setCampaignFilter(null);
    if (!waitsFromSearch(location.search)) setWaitsOnly(false);
    windowChosen.current = true;
    setWidenedFor(null);
    setRange(f.range ?? impliedRange(f.verdicts, demo));
    setCustom(f.custom);
    setFilterVerdicts(f.verdicts);
    setFilterStatuses(f.statuses);
    setErrorState(f.errorState);
    setQ(f.q);
    setDebouncedQ(f.q.trim());
    setGroupBy(f.groupBy);
    setShowReplays(f.showReplays);
    setOffset(0);
    views.clearActive();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.search]);

  const handleRehunt = async () => {
    const ids = sel.ids;
    if (!ids.length) return;
    const blocked = actionsClosed(demo);
    if (blocked) {
      setRehuntMsg(blocked);
      return;
    } // demo: no doomed write
    setRehunting(true);
    setRehuntMsg(null);
    setRehuntResult(null);
    setRehuntExpanded(false);
    try {
      // Surface the per-id started/skipped detail the API already returns —
      // "Started N · M skipped" alone hides which ids skipped and why (E2.2).
      setRehuntResult(await rehuntInvestigations(ids));
      sel.clear();
      refetch();
    } catch (err) {
      setRehuntMsg(
        demoRefusal(err) ??
          `soc-ai did not start the investigations: ${err instanceof Error ? err.message : String(err)}`,
      );
    } finally {
      setRehunting(false);
    }
  };

  // Per-row delete (the discoverable path): a hover trash icon arms an inline
  // confirm in the row, then deletes just that investigation.
  const deleteOne = async (id: string) => {
    setRehuntMsg(null);
    const blocked = demoBlocked(demo);
    if (blocked) {
      setRehuntMsg(blocked);
      setPendingDelete(null);
      return;
    } // demo: no doomed write
    try {
      await deleteInvestigation(id);
      setRehuntMsg("Investigation deleted");
    } catch {
      setRehuntMsg(
        "Delete failed. Cancel a running investigation first. Only an admin can delete.",
      );
    }
    setPendingDelete(null);
    refetch();
  };

  const handleDelete = async () => {
    const ids = sel.ids;
    if (!ids.length) return;
    const blocked = demoBlocked(demo);
    if (blocked) {
      setRehuntMsg(blocked);
      setConfirmDelete(false);
      return;
    } // demo: no doomed write
    setDeleting(true);
    setRehuntMsg(null);
    let ok = 0;
    let failed = 0;
    for (const id of ids) {
      try {
        await deleteInvestigation(id);
        ok += 1;
      } catch {
        failed += 1; // running (cancel first) or not admin
      }
    }
    setRehuntMsg(
      `Deleted ${ok} investigation${ok !== 1 ? "s" : ""}` +
        (failed
          ? ` · ${failed} failed. Cancel a running investigation first. Only an admin can delete.`
          : ""),
    );
    sel.clear();
    setConfirmDelete(false);
    setDeleting(false);
    refetch();
  };

  // The Source → Dest sort. A wide row holds the flow in the detection cell,
  // so the sort sits in the Detection header. A narrow row keeps its column.
  const flowHeader = (
    <div role="columnheader" aria-sort={ariaSort("host")}>
      <button
        type="button"
        aria-label={sortName("host", "Source → Dest")}
        className={`text-left uppercase ${headerCls("host")}`}
        onClick={() => toggleSort("host")}
      >
        Source → Dest{caret("host")}
      </button>
    </div>
  );

  // The sort controls of the columns after the name.
  const sortHeaders = (
    <>
          <div role="columnheader" aria-sort={ariaSort("verdict")}>
            <button
              type="button"
              aria-label={sortName("verdict", "Verdict")}
              className={`text-left uppercase ${headerCls("verdict")}`}
              onClick={() => toggleSort("verdict")}
            >
              Verdict{caret("verdict")}
            </button>
          </div>
          <div role="columnheader" aria-sort={ariaSort("conf")}>
            <button
              type="button"
              aria-label={sortName("conf", "Confidence")}
              className={`text-left uppercase ${headerCls("conf")}`}
              onClick={() => toggleSort("conf")}
            >
              Confidence{caret("conf")}
            </button>
          </div>
          <div role="columnheader" aria-sort={ariaSort("status")}>
            <button
              type="button"
              aria-label={sortName("status", "Status")}
              className={`text-left uppercase ${headerCls("status")}`}
              onClick={() => toggleSort("status")}
            >
              Status{caret("status")}
            </button>
          </div>
          <div role="columnheader" aria-sort={ariaSort("when")}>
            <button
              type="button"
              aria-label={sortName("when", impactFirst ? "Impact" : "Event")}
              onClick={() => toggleSort("when")}
              title={impactFirst ? "Impact, then event time. The server sorts the true positives by impact, then the newest first, across every page." : undefined}
              className={`whitespace-nowrap text-left uppercase ${headerCls("when")}`}
            >
              {/* The column holds the time of the event. "When" named no time
                  (panel 1.6.2, L4). One line: "Impact, then when" wrapped in its column and the
                  head row grew 16 px. The title holds the full words
                  (review 2026-12-06, triage-x15). */}
              {impactFirst ? "Impact" : "Event"}{caret("when")}
            </button>
          </div>
    </>
  );

  // The place of the page on Back (lib/pageScroll.ts).
  const pageScrollRef = usePageScroll(!!data);
  return (
    <div ref={pageScrollRef} className="px-6 pb-12 pt-5">
      {/* The one title and one sentence with the count and its window
          (design system). Server-side counts over the active filter set,
          never the page's. The window rides with the count, because the
          screen may have chosen it and a number read as the store's is how
          "5" becomes "5 ever". */}
      <PageHeader
        tour="investigations-header"
        className="mb-4"
        title="Investigations"
        note={<Freshness at={countRead ? lastUpdated : null} />}
        sentence={
          <span data-testid="investigations-count">
            {/* No count while the read of the view on screen is in flight:
                the sentence read "0 investigations in total" for the length
                of the load (triage-w5), and the number of the old view
                under the words of the new view (decide-triage-z1). A dim
                bar of fixed width holds its place. */}
            {!countRead && !error ? (
              <PendingCount />
            ) : !countRead ? (
              // A failed first read states no count. The sentence read "0
              // investigations in total" over the error (review 2026-12-06,
              // shell-x4).
              <span data-testid="investigations-count-unread" className="text-dim">
                soc-ai could not read the count.
              </span>
            ) : (
              countLine({
                total,
                running,
                truePositives: tps,
                range,
                replays,
                includesReplays: data?.includesBacktest ?? showReplays,
                clock,
                failed: view === "failed",
                floor: listFloor,
                narrowed:
                  view !== null ||
                  debouncedQ.trim() !== "" ||
                  filterVerdicts.length > 0 ||
                  filterStatuses.length > 0 ||
                  !!errorState ||
                  pendingOnly ||
                  waitsOnly ||
                  entityFilter != null ||
                  authorizationFilter != null ||
                  campaignFilter != null,
              })
            )}
          </span>
        }
      >
        {((view === "true_positives" && data?.truePositiveParts) || widenedFor) && (
          <div className="-mt-2.5 flex flex-col gap-0.5">
            {view === "true_positives" && data?.truePositiveParts && (
              <div data-testid="inv-tp-parts" className="max-w-[80ch] text-body text-text-2">
                {/* The count line above states the total of true positives,
                    so this line states the parts only (review 2026-12-06:
                    "23 true positives" stood in two lines). */}
                {partPhrases(data.truePositiveParts).map((part, i) => (
                  <Fragment key={part.key}>
                    {i > 0 && " "}
                    <span data-part={part.key} className={partTone(part)}>
                      {/* The true positives that wait on the analyst are the
                          true positives of Needs you: the part opens them
                          (triage-x3). */}
                      {part.key === "waiting" &&
                      part.n > 0 &&
                      data.truePositiveParts?.waitingInCampaign !== undefined ? (
                        <Link
                          data-testid="inv-tp-waiting-link"
                          to="/investigations?view=needs_you&verdict=true_positive"
                          className="hover:underline"
                        >
                          {part.text}
                        </Link>
                      ) : (
                        part.text
                      )}
                    </span>
                  </Fragment>
                ))}
              </div>
            )}
            {widenedFor && (
              <div data-testid="window-widened" className="max-w-[80ch] text-meta text-faint">
                No investigation is of an event in the last 24 hours. The newest event was{" "}
                {ago(widenedFor)}, so the list shows {windowPhrase(range)}.
              </div>
            )}
          </div>
        )}
      </PageHeader>
      {failCount >= 2 && (
        <StaleNotice since={lastUpdated} onRefresh={refetch} className="mb-3" />
      )}

      {/* One card for each authorized activity record, with the count of its
          runs. The runs stay in the list below. */}
      <AuthorizedActivityCards className="mb-4" pageWindow={cardsWindow} />

      {/* The shared list toolbar: saved-view chips, the search box, this
          screen's own facets, and the selection strip that takes the facet
          row's slot so the table's top edge stays put. */}
      <ListToolbar
        presets={presetChips}
        onPreset={(id) => applyPreset(id as PresetView | "all")}
        views={views.views}
        activeViewId={views.activeViewId}
        onApplyView={views.onApplyView}
        onDeleteView={views.onDeleteView}
        onSaveView={views.onSaveView}
        viewError={views.error}
        // With authentication off the control and its sentence do not show
        // (triage-13).
        saveViewUnavailable={views.unavailable === AUTH_OFF ? null : views.unavailable}
        search={{
          value: q,
          onChange: (v) => {
            setQ(v);
            views.clearActive();
          },
          placeholder: "Search detection, host or IP",
          label: "Search investigations",
        }}
        note={rehuntMsg}
      >
        <Button
          size="sm"
          variant={archivedOnly ? "secondary" : "quiet"}
          data-testid="inv-archived-chip"
          aria-pressed={archivedOnly}
          title={ARCHIVED_CHIP_TITLE}
          onClick={() => {
            setArchivedOnly((on) => !on);
            setOffset(0);
            sel.clear();
          }}
        >
          {ARCHIVED_CHIP}
        </Button>
        {entityFilter && (
          <span
            data-testid="inv-entity-filter"
            title={
              data?.entityKeys?.length
                ? `The filter reads every key of the machine: ${data.entityKeys.join(", ")}.`
                : "The filter reads every address and name of the machine."
            }
            className="flex items-center gap-1.5 rounded-chip border border-accent/40 bg-accent/10 px-2 py-1 text-meta font-semibold text-accent"
          >
            Host: {entityFilter.label}
            <button
              type="button"
              aria-label="Clear the host filter"
              onClick={clearEntityFilter}
              className="rounded-chip px-0.5 text-accent hover:bg-accent/20"
            >
              ×
            </button>
          </span>
        )}
        {waitsOnly && (
          <span
            data-testid="inv-waits-filter"
            title="The list shows only the true positives that wait on a decision. The Needs you page lists these investigations."
            className="flex items-center gap-1.5 rounded-chip border border-warn/40 bg-warn/10 px-2 py-1 text-meta font-semibold text-warn"
          >
            True positives that wait
            <button
              type="button"
              aria-label="Clear the filter of the true positives that wait"
              onClick={clearWaitsFilter}
              className="rounded-chip px-0.5 text-warn hover:bg-warn/20"
            >
              ×
            </button>
          </span>
        )}
        {authorizationFilter != null && (
          <span
            data-testid="inv-authorization-filter"
            title="The list shows only the investigations that matched this authorized activity."
            className="flex items-center gap-1.5 rounded-chip border border-accent/40 bg-accent/10 px-2 py-1 text-meta font-semibold text-accent"
          >
            Authorized activity:{" "}
            {data?.rows.find((row) => row.authorizationId === authorizationFilter)
              ?.authorization?.label ?? `record ${authorizationFilter}`}
            <button
              type="button"
              aria-label="Clear the authorized activity filter"
              onClick={clearAuthorizationFilter}
              className="rounded-chip px-0.5 text-accent hover:bg-accent/20"
            >
              ×
            </button>
          </span>
        )}
        {campaignFilter != null && (
          <span
            data-testid="inv-campaign-filter"
            title="The list shows only the investigations that this campaign holds."
            className="flex items-center gap-1.5 rounded-chip border border-accent/40 bg-accent/10 px-2 py-1 text-meta font-semibold text-accent"
          >
            Campaign:{" "}
            {data?.rows.find((row) => row.campaign?.id === campaignFilter)?.campaign
              ?.title ?? `campaign ${campaignFilter}`}
            <button
              type="button"
              aria-label="Clear the campaign filter"
              onClick={clearCampaignFilter}
              className="rounded-chip px-0.5 text-accent hover:bg-accent/20"
            >
              ×
            </button>
          </span>
        )}
        <TimeRangeFilter
          utc
          value={range}
          custom={custom}
          presets={PRESETS}
          onChange={(v, r) => {
            windowChosen.current = true;
            setWidenedFor(null);
            setRange(v);
            if (r) setCustom(r);
            setOffset(0);
            views.clearActive();
          }}
        />
        <MultiSelect
          label="Verdict"
          options={[
            { value: "true_positive", label: "True positive" },
            { value: "false_positive", label: "False positive" },
            { value: "needs_more_info", label: "Needs more info" },
            { value: "inconclusive", label: "Inconclusive" },
            // No 'Untriaged' option — see VERDICT_FILTER_VALUES: an
            // uninvestigated group has no row on this list at all.
            { value: "pipeline_error", label: "Failed" },
          ]}
          value={filterVerdicts}
          onChange={(v) => {
            setFilterVerdicts(v);
            setOffset(0);
            views.clearActive();
          }}
        />
        <MultiSelect
          label="Status"
          options={[
            // The rows read "Failed" for all three stops. The filter keeps
            // them apart, and each option starts with the word the row shows.
            { value: "complete", label: statusMeta("complete").label },
            { value: "running", label: statusMeta("running").label },
            { value: "error", label: "Failed: error" },
            { value: "interrupted", label: "Failed: interrupted" },
            { value: "cancelled", label: "Failed: cancelled" },
          ]}
          value={filterStatuses}
          onChange={(v) => {
            setFilterStatuses(v);
            setOffset(0);
            views.clearActive();
          }}
        />
        {/* Which half of a pipeline-error set is on screen. Only shown when the
            list IS about pipeline errors, because that is the only query where
            "handled" means anything. The Dashboard tile links straight to
            "Needs retry", so its number and this list's header now come off the
            same server query (dogfood 2026-09-07, D2). */}
        {filterVerdicts.includes("pipeline_error") && (
          <div className="flex items-center gap-1 rounded-control border border-border-strong p-0.5">
            {(
              [
                [
                  "live",
                  "Needs retry",
                  "These investigations produced no usable verdict. No operator has handled them. The Auto-Investigate panel of Status counts these investigations.",
                ],
                [
                  "handled",
                  "Handled",
                  "An operator dismissed the investigation, or a later investigation reached a verdict.",
                ],
                [
                  null,
                  "All errors",
                  "Every investigation that produced no usable verdict. The list includes the handled investigations.",
                ],
              ] as const
            ).map(([value, label, hint]) => (
              <button
                key={label}
                aria-pressed={errorState === value}
                title={hint}
                onClick={() => {
                  setErrorState(value);
                  setOffset(0);
                  views.clearActive();
                }}
                className={
                  "rounded-chip px-2 py-1 text-meta font-semibold " +
                  (errorState === value
                    ? "bg-surface-3 text-text"
                    : "text-dim hover:text-text")
                }
              >
                {label}
              </button>
            ))}
          </div>
        )}
        {/* Two toggles of the filter row: Button md, 32 px, weight 500, with
            aria-pressed. The on state is the accent border of the Button,
            and the label holds no check mark (review 2026-12-06, shell-x3,
            triage-x15). */}
        <Button
          size="md"
          aria-pressed={groupBy === "detection"}
          onClick={() => {
            setGroupBy((g) => (g === "detection" ? "none" : "detection"));
            views.clearActive();
          }}
          title="Group investigations by detection rule"
        >
          Group by detection
        </Button>
        <Button
          size="md"
          data-testid="show-backtest-replays"
          data-tour="investigations-replays"
          aria-pressed={showReplays}
          onClick={() => {
            setShowReplays((v) => !v);
            setOffset(0);
            views.clearActive();
          }}
          title="Show the investigations that a backtest ran. A replay measures the model on an alert that an analyst closed before. The figures then count the replays."
        >
          Show replays
        </Button>
        {pendingOnly && (
          <button
            data-testid="pending-actions-filter"
            aria-pressed
            onClick={() => {
              setPendingOnly(false);
              setOffset(0);
              const next = new URLSearchParams(location.search);
              next.delete("actions");
              setSearchParams(next, { replace: true, state: FILTER_WRITE });
            }}
            title="The list shows only the investigations with a recommended action that waits on you. Select to show every investigation."
            className="rounded-control border border-accent px-3 py-1.5 text-body font-semibold text-accent"
          >
            Action waits on you
          </button>
        )}
        {clock === "investigated" && (
          <button
            data-testid="investigated-clock-filter"
            aria-pressed
            onClick={() => {
              setClock("event");
              setOffset(0);
            }}
            title="The window and the order read the time when soc-ai started each investigation. Select to read the time of the event."
            className="rounded-control border border-accent px-3 py-1.5 text-body font-semibold text-accent"
          >
            By the time of the investigation
          </button>
        )}
      </ListToolbar>

      {/* The Needs you view holds the investigations. The Needs you page
          holds every decision, the most severe first, and states the number
          of the top bar. The number has its own read. The note waited for it,
          and it pushed each row down by 32 px when that read landed after the
          list. The note now stands from the first paint, at the height of its
          longest form (.stable-block, index.css). */}
      {needsYouOnly && (
        <p
          data-testid="needs-you-page-note"
          data-reserve={NEEDS_YOU_NOTE_LONGEST}
          className="stable-block mb-3 break-words text-body text-dim"
        >
          <span>
            This view lists the investigations that wait on you. The{" "}
            <Link to={NEEDS_YOU_PAGE} className="text-accent hover:underline">
              Needs you page
            </Link>{" "}
            {needsYou.data
              ? `lists ${decisionFloor(needsYou.data) ? "at least" : "all"} ${decisionCount(needsYou.data).toLocaleString()} decisions.`
              : "lists every decision."}
          </span>
        </p>
      )}

      {/* Bulk re-investigate result (E2.2): a collapsed "Started N · M skipped"
          header expands to the per-id detail the API already returns — WHICH
          detections re-ran and WHY each skip happened — so a mixed batch is
          never an opaque count. */}
      {/* The one bar at the bottom of the window: the count, the verbs with
          the counts of the server plan, Re-investigate, Delete and Clear. A
          press opens no dialog, and its toast holds Undo. The bar stays
          mounted with an empty selection, so a press in the background shows
          its progress. The tick moves no row (bulk-chat round 2). */}
      <InvestigationBulkBar
        selection={{
          count: selCount,
          offPageCount: sel.offPageCount,
          onClearOffPage: sel.clearOffPage,
          onClear: sel.clear,
          matching: matchFilter
            ? {
                total: data?.total ?? 0,
                floor: listFloor,
                active: sel.matching,
                allVisibleSelected: sel.allVisibleSelected,
                onSelectAll: sel.selectMatching,
                noun: "investigations",
              }
            : undefined,
        }}
        selectedIds={sel.ids}
        matching={sel.matching ? matchFilter : null}
        total={data?.total ?? 0}
        archivedView={archivedOnly}
        armed={confirmDelete ? { onCancel: () => setConfirmDelete(false) } : null}
        onDone={(press) => {
          if (pressClearsSelection(press)) sel.clear();
          refetch();
          // A press changes what waits in Needs you. The bulk bar announces
          // it to the badge and the other pages. The chip reads it here.
          waitingInWindow.refetch();
        }}
        extra={
          sel.matching ? null : (
            <>
              <Button
                disabled={rehunting}
                onClick={() => {
                  void handleRehunt();
                }}
                icon={<RefreshCw size={12} className={rehunting ? "animate-spin" : ""} />}
              >
                {rehunting ? "Starting" : `${INVESTIGATE_AGAIN} (${selCount})`}
              </Button>
              {canDelete &&
                (confirmDelete ? (
                  <>
                    <Button
                      variant="danger"
                      disabled={deleting}
                      onClick={() => {
                        void handleDelete();
                      }}
                      icon={<Trash2 size={12} />}
                    >
                      {deleting ? "Deleting" : `Confirm delete (${selCount})`}
                    </Button>
                    <Button variant="quiet" onClick={() => setConfirmDelete(false)}>
                      Cancel
                    </Button>
                  </>
                ) : (
                  <Button
                    variant="quiet"
                    onClick={() => setConfirmDelete(true)}
                    title="Delete the selected investigations. Only an admin can delete. A delete has no undo."
                    icon={<Trash2 size={12} />}
                  >
                    Delete
                  </Button>
                ))}
            </>
          )
        }
      />
      {rehuntResult &&
        (() => {
          const started = rehuntResult.started;
          const skipped = rehuntResult.skipped;
          const total = started.length + skipped.length;
          return (
            <div
              className="mb-3.5 overflow-hidden rounded-panel border"
              style={{
                borderColor: "rgba(75,139,245,.30)",
                background: "rgba(75,139,245,.06)",
              }}
            >
              <div className="flex items-center gap-2.5 px-3.5 py-2.5 text-body">
                <RefreshCw size={13} className="flex-none text-accent" />
                <button
                  onClick={() => total > 0 && setRehuntExpanded((v) => !v)}
                  disabled={total === 0}
                  className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
                >
                  <span className="min-w-0 break-words font-semibold text-text-2">
                    Started {started.length} new investigation
                    {started.length !== 1 ? "s" : ""}
                    {skipped.length > 0 ? ` · ${skipped.length} skipped` : ""}
                  </span>
                  {total > 0 && (
                    <span className="flex flex-none items-center gap-1 text-meta text-dim">
                      {rehuntExpanded ? (
                        <ChevronDown size={13} />
                      ) : (
                        <ChevronRight size={13} />
                      )}
                      {rehuntExpanded ? "Hide detail" : "Show detail"}
                    </span>
                  )}
                </button>
                <button
                  onClick={() => {
                    setRehuntResult(null);
                    setRehuntExpanded(false);
                  }}
                  className="flex flex-none text-dim hover:text-text"
                  aria-label="Dismiss"
                >
                  <X size={14} />
                </button>
              </div>
              {rehuntExpanded && total > 0 && (
                <div className="border-t border-border-faint px-3.5 py-2 text-body">
                  {started.map((s) => (
                    <div
                      key={s.invId}
                      className="flex items-center gap-2 py-1"
                    >
                      <Check size={12} className="flex-none text-success" />
                      <span className="min-w-0 break-words text-text-2">
                        {labelForInv(s.invId)}
                      </span>
                      <span className="flex-none text-faint">→ new investigation</span>
                    </div>
                  ))}
                  {skipped.map((s) => (
                    <div
                      key={s.invId}
                      className="flex items-center gap-2 py-1"
                    >
                      <X size={12} className="flex-none text-faint" />
                      <span className="min-w-0 break-words text-dim">
                        {labelForInv(s.invId)}
                      </span>
                      <span className="flex-none text-faint">
                        {rehuntSkipReason(s.reason)}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          );
        })()}

      <div
        data-tour="investigations-list"
        className="overflow-hidden rounded-panel border border-border bg-surface-1"
      >
      {tableOver && (
        <p data-testid="investigations-scroll-cue" className="border-b border-border-faint px-4 py-1.5 text-micro text-dim">
          {TABLE_SCROLL_CUE}
        </p>
      )}
      <div
        ref={tableRef}
        data-testid="investigations-table"
        // A keyboard scrolls the list with the arrow keys when it has the focus.
        tabIndex={tableOver ? 0 : undefined}
        role={tableOver ? "region" : undefined}
        aria-label={tableOver ? "Investigations. Scroll the table sideways." : undefined}
        className="overflow-x-auto overflow-y-hidden"
      >
        <div
          role="row"
          className="grid gap-2 border-b border-border bg-surface-2 px-4 py-2 text-micro font-semibold uppercase tracking-caps text-faint"
          style={{ gridTemplateColumns: grid, minWidth: gridMinWidth }}
        >
          <div
            data-tour="investigations-select"
            className="flex items-center"
            onClick={(e) => e.stopPropagation()}
          >
            <Checkbox
              checked={sel.allVisibleSelected}
              indeterminate={!sel.allVisibleSelected && sel.someVisibleSelected}
              onChange={sel.toggleAll}
              disabled={bulkEligible.length === 0}
              title={
                bulkEligible.length === 0
                  ? "A bulk press skips a promoted finding. Use Investigate again on the investigation of the finding."
                  : "Select all visible"
              }
            />
          </div>
          {/* A wide row holds the flow in the detection cell, so the
              Source → Dest sort sits beside the Detection sort. */}
          <div className="flex min-w-0 flex-wrap items-center gap-x-4">
            <div role="columnheader" aria-sort={ariaSort("name")}>
              <button
                type="button"
                aria-label={sortName("name", "Detection")}
                className={`text-left uppercase ${headerCls("name")}`}
                onClick={() => toggleSort("name")}
              >
                Detection{caret("name")}
              </button>
            </div>
            {flowHeader}
            {phone && sortHeaders}
          </div>
          {!phone && sortHeaders}
          {wideTable && <TagsHeader className="uppercase" />}
          <div />
        </div>

        {/* The rows of the old view do not stay under the chip of the new
            view while its read is in flight: the dim rows of a first read
            hold their place. A poll of the same view keeps its rows
            (round 8, old-rows). */}
        {loading && !countRead ? <SkeletonRows label="Loading investigations" /> : loading && <LoadingState />}
        {error && (
          <div className="p-3">
            <ErrorState
              error={error}
              onRetry={refetch}
              label="investigations"
            />
          </div>
        )}
        {/* `totalAll` (whole store) tells an empty STORE apart from a filter
            that matched nothing — the filtered page alone cannot. */}
        {!loading && !error && displayRows.length === 0 && totalAll === 0 && (
          <EmptyState
            title="No investigations yet"
            action={
              <ButtonLink to="/alerts" variant="quiet">
                Start from Alerts
              </ButtonLink>
            }
          >
            soc-ai runs an investigation on a detection. The investigation reads
            the evidence and reaches a verdict. Select a detection on the Alerts
            screen. Auto-Investigate can also investigate the backlog.
          </EmptyState>
        )}
        {!loading && !error && displayRows.length === 0 && totalAll > 0 && (
          <EmptyState
            action={
              range !== ALL_TIME ? (
                <Button
                  variant="quiet"
                  onClick={() => {
                    windowChosen.current = true;
                    setWidenedFor(null);
                    setRange(ALL_TIME);
                    setOffset(0);
                    views.clearActive();
                  }}
                >
                  {debouncedQ ? "Search all time" : "Show all time"}
                </Button>
              ) : undefined
            }
          >
            {/* Named after the filter in force. "Widen the time range" read as
                the cure also when the cause was the search text (RL13). The
                search names its window too: a search for a run older than the
                window read as a run that does not exist (dogfood 2026-10-06). */}
            {needsYouOnly
              ? range === ALL_TIME
                ? "No investigation waits on you."
                : `No investigation waits on you in ${windowPhrase(range)}.`
              : pendingOnly
              ? range === ALL_TIME
                ? "No recommended action waits on you."
                : `No recommended action waits on you in ${windowPhrase(range)}.`
              : !showReplays && replays > 0
              ? `Only ${plural(replays, "backtest replay")} ${replays === 1 ? "matches" : "match"}. Turn on "Show replays" to see ${replays === 1 ? "it" : "them"}.`
              : debouncedQ
                ? range === ALL_TIME
                  ? "No investigation matches the search."
                  : `No investigation matches the search in ${windowPhrase(range)}.`
                : filterVerdicts.length
                  ? "No investigation matches the verdict filter in this time range."
                  : filterStatuses.length
                    ? "No investigation matches the status filter in this time range."
                    : errorState
                      ? "No failed investigation matches this time range."
                      : range === "30d" && !custom
                        ? "No investigations in the last 30 days."
                        : "No investigations in this time range. Widen the time range above."}
          </EmptyState>
        )}
        {/* The demo window note, once above the rows (outside review 2, A5). */}
        {(countRead || !loading) && <DemoWindowNote className="px-4 py-2" show={demo && seed.range == null && range === "30d"} />}
        {/* The demo note, once above the rows (review 2, finding 3). */}
        {(countRead || !loading) && (
          <DemoListNote
            className="px-4 py-2"
            show={displayRows.some((r) => (r.waitingActions ?? []).some((a) => !a.executable && a.reason === DEMO_ACTION_NOTE))}
          />
        )}
        {(countRead || !loading) && displayRows.map((r, i) => {
          const failedNewer = latestRunFailure(r);
          const retries = retriesByAlert.get(r.alertId ?? "") ?? [];
          const expanded = !!expandedAlerts[r.alertId ?? ""];
          const groupName = r.name || "(unnamed detection)";
          // The tags, in the one order of every list. The type and
          // the hunt subject say what raised the run and what it read.
          // The synthetic mark keeps a planted attack from reading as
          // real activity. A backtest replay is a measurement. The
          // depth shows when the run recorded one. Dismissed and Superseded
          // say why the Dashboard tile does not count the row
          // (dogfood 2026-09-07, D2). The newer-run chip says the row is
          // representative but not current, and opens the run that
          // failed. The "N earlier" chip unfolds the earlier runs.
          const tagsCell = (
            <RowTags
              testId={`inv-tags-${r.id}`}
              kind={r.kind}
              campaign={r.campaign}
              campaignTestId={`inv-campaign-${r.id}`}
              // A hunt run's type chip already says that its subject is
              // the hunt. A second "hunt" chip beside it said it twice
              // (dogfood 2026-10-19, STE item 30).
              subjectHunt={r.subjectType === "hunt" && r.kind !== "hunt"}
              subjectTestId={`subject-type-${r.id}`}
              depth={{
                runClass: r.runClass,
                testId: `run-class-${r.id}`,
                placeholder: showDepth && r.status === "running",
                running: r.status === "running",
              }}
              synthetic={r.isSynthEval}
              authorized={r.authorization}
              replay={isBacktestReplay(r.ranBy)}
              replayTestId={`backtest-replay-${r.id}`}
              dismissed={r.errorDismissed}
              dismissedAt={r.errorDismissedAt}
              dismissedBy={r.errorDismissedBy}
              superseded={
                r.isPrimary === false
                  ? r.status === "complete"
                    ? "A newer investigation of this alert replaced this one. The newer verdict is the current verdict."
                    : "A later investigation of this alert reached a verdict. A new investigation already fixed this one."
                  : null
              }
              links={
                <>
                  {failedNewer && (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        navigate(`/investigation/${failedNewer.id}`, {
                          state: { from: "/investigations" },
                        });
                      }}
                      title={`A newer investigation of this alert did not finish. ${statusDetail(failedNewer.status)} Open the newer investigation.`}
                      // A failed investigation is no threat: dim words with
                      // a warning icon, and no red (triage-11).
                      className="flex flex-none items-center gap-1 text-meta text-dim hover:text-text hover:underline"
                    >
                      <AlertTriangle size={11} className="text-warn" aria-hidden />
                      {failedNewer.label}
                      {failedNewer.when && (
                        <span className="font-mono text-faint">
                          {agoFromLabel(failedNewer.when)}
                        </span>
                      )}
                    </button>
                  )}
                  {retries.length > 0 && (
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setExpandedAlerts((prev) => ({
                          ...prev,
                          [r.alertId ?? ""]: !prev[r.alertId ?? ""],
                        }));
                      }}
                      title={`${retries.length} earlier investigation${retries.length === 1 ? "" : "s"} of this alert`}
                      className="flex flex-none items-center gap-0.5 text-meta text-faint hover:text-text-2"
                    >
                      {expanded ? (
                        <ChevronDown size={11} />
                      ) : (
                        <ChevronRight size={11} />
                      )}
                      {retries.length} earlier
                    </button>
                  )}
                </>
              }
              chatCount={r.chatCount}
            />
          );
          const facts = (
            <RowFacts phone={phone} testId={`inv-facts-${r.id}`}>
              {/* Only a finished run has a verdict. For running/awaiting/error/
                  cancelled/interrupted rows the Status column carries the state —
                  an "untriaged" pill there reads as a contradiction. A pipeline
                  fallback (E1.2) replaces the amber NMI pill with a distinct
                  pipeline-error chip so infra failures aren't mistaken for
                  genuine "needs more info". */}
              <div>
                <VerdictCell r={r} />
              </div>
              <div className={cn("font-mono text-body text-text-2", phone && "empty:hidden")}>
                {confidenceText(r.conf, "")}
                <MissingCitations r={r} />
              </div>
              <div>
                <StatusCell status={r.status} fallback={!!r.fallback} />
                <HandledChip handled={r.handled} />
              </div>
              <WhenCell r={r} className="font-mono text-meta text-dim" />
            </RowFacts>
          );
          // A group of one investigation prints no group line: the line and
          // the row named the detection two times (triage-x10).
          const showHeader =
            groupBy === "detection" &&
            (groupCounts.get(groupName) ?? 0) >= 2 &&
            (i === 0 ||
              (displayRows[i - 1].name || "(unnamed detection)") !== groupName);
          const name = investigationRowName(r);
          return (
            <Fragment key={r.id}>
              {showHeader && (
                <div className="flex items-center gap-2 border-b border-border bg-surface-2 px-3.5 py-2 text-meta font-semibold text-text-2">
                  <span title={groupName} className="min-w-0 break-words">
                    {groupName}
                  </span>
                  <span
                    data-testid={`group-count-${groupName}`}
                    title={`This detection has ${plural(groupCounts.get(groupName) ?? 0, "investigation")} ${groupScope}. The count includes the earlier investigations under each row.`}
                    className="font-mono text-micro text-faint"
                  >
                    {plural(groupCounts.get(groupName) ?? 0, "investigation")}
                    {groupScope === "on this page" ? " on this page" : ""}
                  </span>
                </div>
              )}
              <div
                onClick={() =>
                  navigate(`/investigation/${r.id}`, {
                    state: { from: "/investigations" },
                  })
                }
                className="group grid cursor-pointer items-center gap-2 border-b border-border-faint px-4 py-3 hover:bg-surface-hover"
                style={{ gridTemplateColumns: grid, minWidth: gridMinWidth }}
              >
                <div
                  className="flex items-center"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (r.kind === "hunt") return;
                    sel.toggle(r.id);
                  }}
                >
                  {/* The name of the row is the name of the box. Each box was
                    "Select", so a screen reader heard 25 boxes with one name
                    (review F4). Alerts, Hosts, Leads and Campaigns name the
                    row. */}
                  <Checkbox
                    checked={sel.isSelected(r.id)}
                    disabled={r.kind === "hunt"}
                    aria-label={`Select ${name}`}
                    title={
                      r.kind === "hunt"
                        ? "A bulk press skips a promoted finding. Use Investigate again on the investigation of the finding."
                        : "Select"
                    }
                  />
                </div>
                {/* The name and nothing else. The chips of the row sit in the
                  tags column, so every name starts at the same x.
                  A real link, not a span: the row's onClick serves the
                  mouse, and this is what serves the keyboard, a screen
                  reader, a middle-click and a copied address.
                  The whole name shows and wraps in its cell. A character
                  count cut a rule name in the middle, and the browser cut a
                  finding title at the cell width. Both hid the words that
                  tell two rows apart (owner, 2026-10-07). */}
                <div className="min-w-0" data-testid={`inv-title-cell-${r.id}`}>
                  <Link
                    to={`/investigation/${r.id}`}
                    state={{ from: "/investigations" }}
                    onClick={(e) => e.stopPropagation()}
                    title={r.name}
                    data-testid={`inv-name-${r.id}`}
                    className="block min-w-0 whitespace-normal break-words text-body font-medium leading-[1.4] hover:text-accent"
                  >
                    {r.name}
                  </Link>
                  {/* The headline of the run, quiet, under the name: the
                    sentence the Alerts row and the investigation page state.
                    The first line repeated the verdict chip and the Source →
                    Dest cells of this row (polish review 2026-11-13). The
                    first whole sentence shows and wraps. A headline that
                    held the whole summary printed a paragraph (review 2,
                    finding 3). The hover and the investigation page hold
                    the whole text. */}
                  {r.headline?.trim() && (() => {
                    const reason = plainReason(r.headline);
                    const { line, rest } = firstSentence(reason);
                    return (
                      <div
                        data-testid={`inv-headline-${r.id}`}
                        title={rest ? reason : undefined}
                        className="mt-0.5 min-w-0 whitespace-normal break-words text-meta leading-[1.45] text-faint"
                      >
                        {line}
                      </div>
                    );
                  })()}
                  {/* The cause of a failed investigation, and the verdict
                    of a later investigation of its alert (QU5). */}
                  {r.failureCause && (
                    <div
                      data-testid={`inv-failure-${r.id}`}
                      className="mt-0.5 min-w-0 whitespace-normal break-words text-meta leading-[1.45] text-text-2"
                    >
                      {r.failureCause}
                      {r.laterVerdict && <> {laterVerdictWords(r.laterVerdict)}</>}
                    </div>
                  )}
                  {/* The reason of the impact chip when the guard lowered
                    "succeeded": a title can claim success beside "Attempted"
                    (dogfood 2026-11-17, AA3). */}
                  {r.impactNote && (
                    <div
                      data-testid={`inv-impact-note-${r.id}`}
                      className="mt-0.5 min-w-0 whitespace-normal break-words text-meta leading-[1.45] text-dim"
                    >
                      {r.impactNote}
                    </div>
                  )}
                  {/* The flow under the name, as on the Alerts row, at both
                    widths (triage-x10). */}
                  {hasFlow(r) && (
                    <div data-testid={`inv-flow-${r.id}`} className="mt-1 min-w-0">
                      <FlowCell r={r} narrow={!wideTable} />
                    </div>
                  )}
                  {!wideTable && (
                    <div data-testid={`inv-folded-${r.id}`} className="mt-1 min-w-0">
                      {tagsCell}
                    </div>
                  )}
                  {phone && <div className="mt-1.5">{facts}</div>}
                </div>
                {!phone && facts}
                {wideTable && tagsCell}
                <div
                  className="flex justify-end"
                  onClick={(e) => e.stopPropagation()}
                >
                  {pendingDelete === r.id ? (
                    <div className="flex items-center gap-1.5" onKeyDown={deleteFocus.onKeyDown}>
                      <button
                        onClick={() => {
                          void deleteOne(r.id);
                        }}
                        title="Confirm delete"
                        aria-label={`Confirm delete: ${name}`}
                        aria-describedby={`delete-note-${r.id}`}
                        className="flex text-danger hover:opacity-80"
                      >
                        <Check size={14} />
                      </button>
                      <button
                        onClick={deleteFocus.cancel}
                        data-delete-cancel={r.id}
                        title="Cancel"
                        aria-label={`Cancel delete: ${name}`}
                        className="flex text-faint hover:text-text"
                      >
                        <X size={14} />
                      </button>
                    </div>
                  ) : (
                    canDelete && (
                      <button
                        data-delete-opener={r.id}
                        onClick={() => setPendingDelete(r.id)}
                        title="Delete investigation"
                        aria-label={`Delete investigation: ${name}`}
                        className="flex text-faint opacity-0 transition-opacity hover:text-danger focus-visible:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100"
                      >
                        <Trash2 size={13} />
                      </button>
                    )
                  )}
                </div>
              </div>
              {pendingDelete === r.id && (
                // The line keeps the width of the list in view, as the line of the
                // waiting actions does.
                <DeleteScopeNote
                  invId={r.id}
                  id={`delete-note-${r.id}`}
                  className={`${ROW_LINE} text-meta text-text-2`}
                />
              )}
              {/* The waiting actions of the row, on the pending-action list
                  only. The server fills them under that filter alone. */}
              {r.waitingActions && r.waitingActions.length > 0 && (
                <div
                  data-tour={
                    r.id === firstWaitingId
                      ? "investigations-waiting-actions"
                      : undefined
                  }
                  // The line keeps the width of the list in view and stays in
                  // view when the list scrolls sideways. With the width of
                  // the grid, the rule button and Dismiss lay past the right
                  // edge of a window of 390 px (dogfood round 2, R2-BAR-03).
                  className={ROW_LINE}
                >
                  <WaitingActions
                    row={{
                      ...r,
                      waitingActions: r.waitingActions.filter(
                        (a) => !doneActions.has(waitingKey(r.id, a.index)),
                      ),
                    }}
                    which={investigatedAt(r)}
                    onDone={actionDone}
                    onRestored={actionRestored}
                  />
                </div>
              )}
              {/* A true positive of the Needs you view with no action that
                  waits names its one step. "Lead 3" stood in the view with
                  no line that said what waits (review 2026-12-06,
                  triage-y5). The row proves the step: a true positive in
                  Needs you with a read count of zero actions waits for the
                  decision of the investigation page. */}
              {view === "needs_you" &&
                r.verdict === "true_positive" &&
                r.pendingActions === 0 &&
                !(r.waitingActions && r.waitingActions.length > 0) && (
                  <div
                    data-testid={`needs-you-step-${r.id}`}
                    className="border-b border-border-faint py-2 pl-12 pr-3.5 text-meta text-dim"
                    style={{ minWidth: gridMinWidth }}
                  >
                    {`${MARK_HANDLED_ACTION} on the investigation page.`}
                  </div>
                )}
              {expanded &&
                retries.map((rt) => {
                  const rtName = investigationRowName(rt);
                  const retryTags = (
                    <RowTags
                      testId={`inv-tags-${rt.id}`}
                      depth={{
                        runClass: rt.runClass,
                        testId: `run-class-${rt.id}`,
                        placeholder: showDepth && rt.status === "running",
                        running: rt.status === "running",
                      }}
                      synthetic={rt.isSynthEval}
                    />
                  );
                  const retryFacts = (
                    <RowFacts phone={phone}>
                      <div>
                        <VerdictCell r={rt} />
                      </div>
                      <div className={cn("font-mono text-meta text-faint", phone && "empty:hidden")}>
                        {confidenceText(rt.conf, "")}
                        <MissingCitations r={rt} />
                      </div>
                      <div>
                        <StatusCell status={rt.status} small fallback={!!rt.fallback} />
                      </div>
                      <WhenCell r={rt} className="font-mono text-meta text-faint" />
                    </RowFacts>
                  );
                  return (
                    <Fragment key={rt.id}>
                      <div
                        onClick={() =>
                          navigate(`/investigation/${rt.id}`, {
                            state: { from: "/investigations" },
                          })
                        }
                        className="group grid cursor-pointer items-center gap-2 border-b border-border-faint bg-surface-2/30 px-4 py-2 hover:bg-surface-hover"
                        style={{ gridTemplateColumns: grid, minWidth: gridMinWidth }}
                      >
                        <div />
                        <div className="flex min-w-0 flex-wrap items-center gap-2 pl-3 text-faint">
                          <CornerDownRight size={12} className="flex-none" />
                          <Link
                            to={`/investigation/${rt.id}`}
                            state={{ from: "/investigations" }}
                            onClick={(e) => e.stopPropagation()}
                            title="A newer investigation of this alert replaced this one."
                            className="min-w-0 break-words text-meta hover:text-accent"
                          >
                            superseded investigation
                          </Link>
                          {hasFlow(rt) && <FlowCell r={rt} narrow={!wideTable} />}
                          {!wideTable && retryTags}
                          {phone && retryFacts}
                        </div>
                        {!phone && retryFacts}
                        {wideTable && retryTags}
                        <div
                          className="flex justify-end"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {pendingDelete === rt.id ? (
                            <div className="flex items-center gap-1.5" onKeyDown={deleteFocus.onKeyDown}>
                              <button
                                onClick={() => {
                                  void deleteOne(rt.id);
                                }}
                                title="Confirm delete"
                                aria-label={`Confirm delete: ${rtName}`}
                                aria-describedby={`delete-note-${rt.id}`}
                                className="flex text-danger hover:opacity-80"
                              >
                                <Check size={14} />
                              </button>
                              <button
                                onClick={deleteFocus.cancel}
                                data-delete-cancel={rt.id}
                                title="Cancel"
                                aria-label={`Cancel delete: ${rtName}`}
                                className="flex text-faint hover:text-text"
                              >
                                <X size={14} />
                              </button>
                            </div>
                          ) : (
                            canDelete && (
                              <button
                                data-delete-opener={rt.id}
                                onClick={() => setPendingDelete(rt.id)}
                                title="Delete this investigation"
                                aria-label={`Delete investigation: ${rtName}`}
                                className="flex text-faint opacity-0 transition-opacity hover:text-danger focus-visible:opacity-100 group-hover:opacity-100 [@media(hover:none)]:opacity-100"
                              >
                                <Trash2 size={12} />
                              </button>
                            )
                          )}
                        </div>
                      </div>
                      {pendingDelete === rt.id && (
                        // The line keeps the width of the list in view, as the line of the
                        // waiting actions does.
                        <DeleteScopeNote
                          invId={rt.id}
                          id={`delete-note-${rt.id}`}
                          className={`${ROW_LINE} text-meta text-text-2`}
                        />
                      )}
                    </Fragment>
                  );
                })}
            </Fragment>
          );
        })}

        {/* Real pagination over the SQL page (the /hosts pattern): `total` is
            the whole match set, so the range shown is exact, not inferred. */}
        {!loading && !error && total > PAGE_SIZE && (
          <div className="flex items-center justify-between border-t border-border px-3.5 py-2.5">
            <span className="font-mono text-meta text-faint">
              {`${total === 0 ? 0 : offset + 1} to ${Math.min(offset + PAGE_SIZE, total)} of ${listFloor ? "at least " : ""}${total.toLocaleString()}`}
            </span>
            <div className="flex items-center gap-1.5">
              <Button
                onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                disabled={offset === 0}
              >
                Previous
              </Button>
              <Button
                onClick={() => setOffset(offset + PAGE_SIZE)}
                disabled={Math.min(offset + PAGE_SIZE, total) >= total}
              >
                Next
              </Button>
            </div>
          </div>
        )}
      </div>
      </div>
      {/* The failed view states the retry rule in force (QU5). No surface
          said whether soc-ai retries a failed alert by itself (usability
          study 2026-11-22, B9). The rule is an explainer of four lines, so
          it sits in a closed fold at the end of the page and not above the
          first row (design rule 3, review 2026-12-05, shell-f11). */}
      {data?.retryRule && (
        <details data-testid="inv-retry-fold" className="mt-4 text-body text-dim">
          <summary className="cursor-pointer text-meta font-medium text-dim hover:text-text">
            How soc-ai retries a failed alert
          </summary>
          <p data-testid="inv-retry-rule" className="mt-2 max-w-[80ch]">
            {data.retryRule.sentence}
          </p>
        </details>
      )}
    </div>
  );
}
