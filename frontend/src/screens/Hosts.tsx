import {
  AlertTriangle,
  ArrowUpDown,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Filter,
  RefreshCw,
  Scale,
  Network,
  UserCheck,
  X,
} from 'lucide-react';
import { usePageScroll, scrollBoxOf } from '../lib/pageScroll';
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { StatusTag } from '../components/Badges';
import { Checkbox, Select } from '../components/Controls';
import {
  DOSSIER_CONFIG_HREF,
  HostsSummary,
  ROLE_BUCKETS,
  ROLE_BUCKET_LABELS,
} from '../components/HostsSummary';
import { ListToolbar } from '../components/ListToolbar';
import { Panel, PanelHeader } from '../components/Panel';
import { RoleChoice } from '../components/RoleChoice';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { StateChip } from '../components/ui/Chip';
import { SidewaysScroll } from '../components/ui/SidewaysScroll';
import { EmptyState, ErrorState, Freshness, PendingCount, SkeletonRows, StaleNotice } from '../components/States';
import {
  bulkSetDossierOverride,
  clearDossierOverride,
  getDossier,
  getDossierConflicts,
  getDossierRefreshStatus,
  getDossierSummary,
  getHostLastEvents,
  getMachineSummary,
  getMe,
  getSweepHealth,
  listMachines,
  setDossierOverride,
  startDossierRefresh,
} from '../lib/api';
import { cn } from '../lib/cn';
import { demoBlocked, useDemo } from '../lib/demo';
import {
  fieldLabel,
  machineRoleView,
  nameSourceLabel,
  nameSourceTitle,
  roleLabel,
} from '../lib/hostDossier';
import {
  FIRST_DIR,
  HOSTS_PAGE_SIZE,
  MACHINE_SORT_KEYS,
  agentStaleTitle,
  listHref,
  machineHref,
  machineQuery,
  nextSortDir,
  patchListParams,
  readListState,
  hostsListPlace,
  rememberListScroll,
  rememberListUrl,
  type HostsListState,
  type HostsLocationState,
  type ListSweep,
} from '../lib/hostsList';
import { plural } from '../lib/plural';
import { SHOWN_ERRORS, sweepErrorList, sweepFailureSentence } from '../lib/sweepErrors';
import { absTime, ago, timeTitle, utcStamp, withLocalTime } from '../lib/timeRange';
import { UtcTime } from '../components/UtcTime';
import { useListSelection } from '../lib/useListSelection';
import { useMediaQuery } from '../lib/useMediaQuery';
import { useChatActionRefresh } from '../lib/chatActions';
import { usePageWindow } from '../lib/usePageWindow';
import { TimeRangeFilter } from '../components/TimeRangeFilter';
import { useSavedViews } from '../lib/useSavedViews';
import type {
  DossierConflictKind,
  DossierConflictRow,
  DossierRefreshStatus,
  MachineCampaign,
  MachineRow,
  MachineSortKey,
  MachineSummary,
  Me,
  SavedViewQuery,
  SweepHealth,
} from '../lib/types';
import { useAsync } from '../lib/useAsync';
import { useSettingsLinks } from '../shell/settingsLinks';
import { useConsoleTimeZone } from '../lib/clock';

// ---------------------------------------------------------------------------
// Sweep health for a NON-admin: GET /api/v1/dossiers/sweep-health.
//
// `GET /dossiers/refresh` is admin-gated because its `last_summary` carries the
// sweep's raw failure strings; the projection is the CLOSED four-field record
// (running / degraded / last_run / error count) the backend serves to any
// authenticated caller, so the empty states below work for every role. Before
// it existed, an analyst on a fresh install read "the sweep hasn't run yet"
// over a sweep that ran and died. HostDetail reads it for the same reason. The
// read is getSweepHealth in lib/api.ts. No login redirect on a failure either:
// a failed read leaves the sweep unreadable, and the empty lead says "could
// not check".
// ---------------------------------------------------------------------------

/** One shape for BOTH status reads, so everything below keys off what is known
 *  rather than which route the caller was allowed to ask. `errors` and
 *  `summary` are the admin read's extras; the projection leaves them empty.
 *  `errorCount` is the piece of the verdict that crosses the role boundary. */
interface SweepStatusRead {
  running: boolean;
  last_run: string | null;
  degraded: boolean;
  errors: string[];
  errorCount: number;
  summary: Record<string, unknown> | null;
}

const fromFullStatus = (s: DossierRefreshStatus): SweepStatusRead => {
  const errors = sweepErrorList(s.last_summary);
  return {
    running: s.running,
    last_run: s.last_run,
    degraded: errors.length > 0,
    errors,
    errorCount: errors.length,
    summary: s.last_summary,
  };
};

const fromProjection = (h: SweepHealth): SweepStatusRead => ({
  running: h.running,
  last_run: h.last_run,
  degraded: h.degraded,
  errors: [],
  errorCount: h.error_count,
  summary: null,
});

// A typed query is a new result set, so a keystroke can't fire a request.
const SEARCH_DEBOUNCE_MS = 250;

// The two fields a bulk declare is FOR. Criticality is never inferred at all,
// and a role the sweep guessed is the thing an operator most often corrects
// across a whole subnet at once.
const BULK_FIELDS: Array<{ value: 'role' | 'criticality'; label: string }> = [
  { value: 'criticality', label: 'Criticality' },
  { value: 'role', label: 'Role' },
];

// The criticality vocabulary, worst first.
const CRITICALITIES = ['critical', 'high', 'medium', 'low'];

// How a disagreement undermines the declaration, weakest first.
const CONFLICT_KIND_HELP: Record<DossierConflictKind, string> = {
  mismatch: 'The evidence points to a different value.',
  retracted: 'The evidence for this field is gone.',
  rebound: 'A different host answers on this address now.',
};

/** An absolute time in the one form of the console: UTC with the label
 *  (round 3, T3). It gave the local time with no zone. */
function absolute(iso: string | null): string {
  if (!iso) return 'never seen';
  return absTime(iso);
}

/** One lane's answer as text, for the conflict queue. The structured fields
 *  leave `value` null and carry the answer in `value_json`. */
function laneText(value: string | null, json: unknown): string | null {
  const scalar = value?.trim();
  if (scalar) return scalar;
  if (json == null) return null;
  return typeof json === 'string' ? json : JSON.stringify(json);
}

/** One open disagreement, read-only. Both claims side by side is the whole
 *  argument; the two RESOLUTIONS live on the host page, so this queue is pure
 *  triage. */
function ConflictRow({ c }: { c: DossierConflictRow }) {
  const yours = laneText(c.operator_value, c.operator_value_json);
  const theirs = laneText(c.inferred_value, c.inferred_value_json);
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-border-faint px-3.5 py-2 text-body last:border-0">
      <Link
        // ?field= is the host page's highlight target. The host page resolves
        // the address to its machine and keeps the address in focus.
        to={`/hosts/${encodeURIComponent(c.ip)}?field=${encodeURIComponent(c.field)}`}
        className="flex-none font-mono text-meta font-semibold text-accent hover:underline"
      >
        {`${c.ip} · ${fieldLabel(c.field).toLowerCase()}`}
      </Link>
      {c.kind && (
        <span className="flex-none text-micro text-faint" title={CONFLICT_KIND_HELP[c.kind]}>
          {c.kind}
        </span>
      )}
      <span className="flex min-w-0 items-center gap-1.5">
        <span className="flex-none text-micro text-faint">yours</span>
        <span className="min-w-0 break-all font-mono text-meta text-text-2">{yours ?? 'none'}</span>
      </span>
      <span className="flex min-w-0 items-center gap-1.5">
        <span className="flex-none text-micro text-faint">sweep</span>
        <span className="min-w-0 break-all font-mono text-meta text-text-2">{theirs ?? 'none'}</span>
      </span>
      <span
        className="flex-none text-micro text-faint"
        title="The number of sweeps that reached this conclusion. The count starts at the time the disagreement opened."
      >
        seen {c.observations}x
      </span>
      {c.identity_rebound_at && (
        <span
          className="flex-none text-micro font-semibold text-warn"
          title={`A different host appears to hold this address since ${absolute(c.identity_rebound_at)}. The declaration may describe a host that has moved.`}
        >
          rebound
        </span>
      )}
    </div>
  );
}

// ---- header controls --------------------------------------------------------

interface FilterOption {
  value: string;
  label: string;
  count?: number;
}

interface FilterGroup {
  /** The group heading, when a menu holds more than one group. */
  label?: string;
  /** One line under the heading: the population the counts cover. */
  note?: string;
  value: string;
  /** The first option is the default: the filter is off. */
  options: FilterOption[];
  onChange: (value: string) => void;
}

/**
 * A small filter menu in a column header. The button shows the filter is on;
 * the menu lists each choice with its count where the summary has one.
 */
/** The widest a column filter menu grows, in px. */
const MENU_MAX_W = 320;

function HeaderFilter({
  name,
  groups,
  align = 'left',
}: {
  name: string;
  groups: FilterGroup[];
  /** Which edge of the button the menu lines up with. A right-aligned
   *  column opens its menu leftward, so the menu stays on screen. */
  align?: 'left' | 'right';
}) {
  const [open, setOpen] = useState(false);
  // The menu is position: fixed at the button. The table panel clips its
  // overflow, and a short list (no rows, one row) would cut an absolute menu
  // off exactly when the operator needs to change the filter.
  const [at, setAt] = useState<{ top: number; left?: number; right?: number } | null>(null);
  const ref = useRef<HTMLSpanElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    // A fixed menu does not move with the page, so a scroll closes it.
    const onScroll = (e: Event) => {
      if (ref.current && e.target instanceof Node && ref.current.contains(e.target)) return;
      setOpen(false);
    };
    const onResize = () => setOpen(false);
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    window.addEventListener('scroll', onScroll, true);
    window.addEventListener('resize', onResize);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
      window.removeEventListener('scroll', onScroll, true);
      window.removeEventListener('resize', onResize);
    };
  }, [open]);
  const toggle = () => {
    if (!open) {
      const rect = buttonRef.current?.getBoundingClientRect();
      if (rect) {
        setAt(
          align === 'right'
            ? { top: rect.bottom + 4, right: Math.max(8, window.innerWidth - rect.right) }
            : // The menu stays inside the window: at most MENU_MAX_W wide,
              // and it moves left when the button sits near the right edge.
              { top: rect.bottom + 4, left: Math.max(8, Math.min(rect.left, window.innerWidth - MENU_MAX_W - 8)) },
        );
      }
    }
    setOpen((v) => !v);
  };
  const active = groups.some((g) => g.value !== (g.options[0]?.value ?? ''));
  return (
    <span ref={ref} className="relative inline-flex">
      <button
        ref={buttonRef}
        type="button"
        aria-label={`Filter by ${name.toLowerCase()}`}
        aria-haspopup="menu"
        aria-expanded={open}
        data-active={active ? 'true' : 'false'}
        title={active ? `The ${name.toLowerCase()} filter is on.` : `Filter by ${name.toLowerCase()}.`}
        onClick={toggle}
        className={cn(
          'flex items-center rounded-chip p-1',
          active ? 'bg-accent/15 text-accent' : 'text-faint hover:text-text-2',
        )}
      >
        <Filter size={10} />
      </button>
      {open && (
        <div
          role="menu"
          aria-label={`${name} filter`}
          style={at ? { position: 'fixed', top: at.top, left: at.left, right: at.right } : undefined}
          className={cn(
            // A sensible width (seams Y8): the note of the Role filter set
            // the width of the menu, and the menu reached the right edge of
            // the window at 1440 px. The note and the labels wrap whole.
            'z-50 w-max min-w-[200px] max-w-[min(320px,calc(100vw-16px))] rounded-panel border border-border-strong bg-surface-card p-1 text-left normal-case tracking-normal shadow-palette',
            !at && 'absolute left-0 top-full mt-1',
          )}
        >
          {groups.map((g, gi) => (
            <div key={g.label ?? gi} role="group" aria-label={g.label ?? name}>
              {g.label && (
                <div className="px-2 pb-0.5 pt-1.5 text-micro font-semibold uppercase tracking-caps text-faint">
                  {g.label}
                </div>
              )}
              {g.note && (
                <div data-testid="filter-group-note" className="px-2 pb-1 text-micro text-faint">
                  {g.note}
                </div>
              )}
              {g.options.map((o) => (
                <button
                  key={o.value || 'any'}
                  type="button"
                  role="menuitemradio"
                  aria-checked={g.value === o.value}
                  onClick={() => {
                    g.onChange(o.value);
                    setOpen(false);
                  }}
                  className="flex w-full items-center gap-2 rounded-control px-2 py-1.5 text-left text-meta font-normal text-text-2 hover:bg-surface-hover hover:text-text"
                >
                  <span className="flex w-3 flex-none justify-center text-accent">
                    {g.value === o.value && <Check size={11} />}
                  </span>
                  <span className="min-w-0 flex-1 break-words">{o.label}</span>
                  {o.count != null && (
                    <span className="font-mono text-micro text-faint">{o.count.toLocaleString()}</span>
                  )}
                </button>
              ))}
            </div>
          ))}
        </div>
      )}
    </span>
  );
}

interface Column {
  key: MachineSortKey;
  label: string;
  right?: boolean;
  width: string;
  /** The hover of the header: what the column counts and its window. */
  title?: string;
  /** The window that the header states after its label: "Findings · 7d". */
  scope?: string;
  /** The header states the window on a line under its label. */
  scopeBelow?: boolean;
}

/** The window of the page in words, as `pageWindow(...).label` states it. */
const DEFAULT_WINDOW_WORDS = 'last 7 days';

/** The hover of the Findings header: what each count counts, and its window.
 *  `windowWords` is the window of the page: "last 30 days". The hover said 7
 *  days under each window (review of lane D, finding 4). */
export function findingsHeaderTitle(windowWords: string = DEFAULT_WINDOW_WORDS): string {
  return `The work on this machine. Wait on you: the true positives of this machine that wait on a decision, at any age. Open leads: the leads that name this machine and are open or hunting now, at any age. Departures: the departures from the baseline in the ${windowWords}.`;
}

/** The machines first seen in the window of the request (`new_in_window`).
 *  An older server sends `new_7d` only, which counted 7 days. */
function newInWindow(summary: MachineSummary | null | undefined): number | undefined {
  if (!summary) return undefined;
  const windowed = summary.new_in_window;
  return typeof windowed === 'number' ? windowed : summary.new_7d;
}

/** The window of one count in words: "in 7 days", or "at any age". */
export function countWindowWords(days: number | null | undefined): string {
  return typeof days === 'number' ? `in ${days} ${days === 1 ? 'day' : 'days'}` : 'at any age';
}

/** The order of the attention preset, in one sentence. */
/** The note over the list when the last seen order follows the sweep. */
export const SWEEP_ORDER_NOTE =
  'The order follows the last sweep. Each cell shows the newest grid event of its machine.';

export function attentionOrderTitle(windowWords: string = DEFAULT_WINDOW_WORDS): string {
  return `Sort the machines by the work on them: true positives that wait, then open leads, then a campaign that waits, then departures in the ${windowWords}, then each other campaign.`;
}

/** The one look and the one text of the two show-all controls. The head
 *  read a bold "Show all." in the panel title and the foot a plain "show all
 *  machines" (walk 3, objects-x9). */
const SHOW_ALL_CLASS = 'font-normal normal-case text-accent underline-offset-2 hover:underline';
const SHOW_ALL_WORDS = 'Show all machines.';

const COLUMNS: Column[] = [
  // The table fits the content of a 1100 px window, about 838 px, with no
  // cut cell (review 2026-12-05, objects-19). The widths sum to 95%, so the
  // 38 px select column fits beside them. A percentage resolves against the
  // width of the table, so the Address column holds the longest IPv4 address
  // (15 characters, 120 px) on one line at the narrowest table.
  //
  // The Host column is the link of a machine with no name, its address
  // (objects-10). It takes 1% from Agent and 1% from Work. The Host cell has
  // no right padding, because the Address cell pads its left, so an address
  // of 13 characters holds one line at 1100 px. A right-aligned head has a
  // narrow left padding, so First seen holds its sort and filter buttons
  // (review 2026-12-06, objects-r10). Work at 15% holds "2 true positives
  // wait on you" on one line at 1440 px.
  { key: 'name', label: 'Host', width: 'w-[14%]' },
  { key: 'address', label: 'Address', width: 'w-[17%]' },
  { key: 'agent', label: 'Agent', width: 'w-[10%]' },
  { key: 'role', label: 'Role', width: 'w-[10%]' },
  // L2: the security column. The list had none, and a machine with 27 true
  // positive investigations read like every other row (review 2026-11-12).
  // The two counts of the cell have two windows, so each line states its
  // own window and the header states none (study 2026-11-22, C15).
  // The column sorts on the attention order, so the arrow of the header and
  // the values of the cell agree (study 2026-11-22, C14).
  { key: 'attention', label: 'Work', width: 'w-[15%]', title: findingsHeaderTitle() },
  // First seen takes 1% from Events, so its head holds one line with its
  // sort and filter marks (walk 3, objects-x9).
  { key: 'events', label: 'Events', right: true, width: 'w-[10%]' },
  { key: 'first_seen', label: 'First seen', right: true, width: 'w-[10%]' },
  { key: 'last_seen', label: 'Last seen', right: true, width: 'w-[9%]' },
];

/** The Host column stays at the left edge when the table scrolls sideways: at
 *  390 px a full scroll left no row with a name (WK2-09). It stands over the
 *  other cells, whose controls have a z-index of 1, and a line marks its edge
 *  in a window where the table can scroll. Each use adds an opaque ground. */
const PINNED_COLUMN =
  'sticky left-0 z-[2] max-[1099px]:shadow-[1px_0_0_0_rgb(var(--border))]';

/** The columns of the table, with the window of the Events column in its
 *  header: the events that the last sweep counted, in the days before it
 *  (review 2026-12-05, objects-12). The column read "0" beside a campaign of
 *  903 alerts and stated no window. An older server sends no window, and the
 *  header then names the sweep. */
export function hostColumns(
  lookbackDays: number | null | undefined,
  lastSweepAt: string | null | undefined,
  windowWords: string = DEFAULT_WINDOW_WORDS,
): Column[] {
  const days = typeof lookbackDays === 'number' && lookbackDays > 0 ? lookbackDays : null;
  const when = lastSweepAt ? ` of ${utcStamp(lastSweepAt)}` : '';
  return COLUMNS.map((col) =>
    col.key === 'attention'
      ? { ...col, title: findingsHeaderTitle(windowWords) }
      : col.key === 'events'
      ? {
          ...col,
          scope: days ? `${days} days` : 'sweep window',
          scopeBelow: true,
          title: days
            ? `The events that the sweep${when} counted for this machine, in the ${days} days before it.`
            : `The events that the sweep${when} counted for this machine.`,
        }
      : col,
  );
}

/** The window of the Events column, for the note beside the time filter. An
 *  older server sends no days. */
export function eventsWindowNote(lookbackDays: number | null | undefined): string {
  return typeof lookbackDays === 'number' && lookbackDays > 0
    ? `Events: the ${plural(lookbackDays, 'day')} before the last sweep.`
    : 'Events: the window of the last sweep.';
}

/** The width where the panel of the list shows the Work column. In a narrower
 *  window the column that explains the order was off the screen, so its cell
 *  moves under the host name (HHC-50). */
const WORK_COLUMN_QUERY = '(min-width: 768px)';

/** The Work cell: what waits on the analyst first, then the open leads and
 *  the departures of 7 days. These are the values that the attention order
 *  reads. The lines that wait on the analyst stand first, so a campaign that
 *  waits stands over an open lead. The Host cell names each other campaign,
 *  the last key of the order. Each count states its window.
 *
 *  The cell also stated the true positives of 7 days, in red when none of
 *  them waited (review R17). The order has no key for that count, so a red
 *  row sorted among the rows that read "none". A server that sends `waiting`
 *  sorts on the attention order, and the cell leaves that count out. An
 *  older server sends no `waiting`, and its cell keeps the count.
 *
 *  `underName` is the cell under the host name of a narrow window. It has no
 *  column head, so a machine with no work prints nothing. */
function FindingsCell({
  row,
  windowWords = DEFAULT_WINDOW_WORDS,
  underName = false,
}: {
  row: MachineRow;
  windowWords?: string;
  underName?: boolean;
}) {
  const headerTitle = findingsHeaderTitle(windowWords);
  const f = row.findings;
  if (!f) {
    if (underName) return null;
    return (
      <span className="text-meta text-faint" title="This server sends no findings count.">
        not counted
      </span>
    );
  }
  // Each count with its own window. An older server sends the two counts in
  // `findings` alone, with the window of the true positives.
  const tps = row.waiting
    ? { count: 0, days: null }
    : (row.true_positives ?? { count: f.confirmed, days: f.days });
  const allLeads = row.open_leads ?? { count: f.open_leads, days: null };
  // The leads that wait on a decision, by the rule of Needs you. They are a
  // part of the open leads, so the neutral line counts the rest. The cell
  // named a lead that waits as "1 open lead" while the host page and Needs
  // you said that it waits (walk 2026-12-06, objects-w1). An older server
  // sends no count, and its cell keeps the one line.
  const leadsWaiting = Math.min(row.leads_waiting?.count ?? 0, allLeads.count);
  const leads = { ...allLeads, count: allLeads.count - leadsWaiting };
  const waiting = row.waiting?.count ?? 0;
  const departures = row.departures ?? { count: 0, days: null };
  // The campaign of the machine waits on a decision: the server sends only
  // an active campaign, and one with no decision waits. The true positives
  // that the campaign holds are no part of `waiting`, so the cell named no
  // campaign while the host page and Needs you did (review 2026-12-06,
  // objects-f2). The line counts in the check of "none".
  const campaignWaits = row.campaign && row.campaign.decision === null ? row.campaign : null;
  if (tps.count === 0 && leads.count === 0 && leadsWaiting === 0 && waiting === 0 && departures.count === 0 && !campaignWaits) {
    if (underName) return null;
    return (
      <span className="text-meta text-faint" title={headerTitle}>
        none
      </span>
    );
  }
  return (
    <div data-testid={`machine-findings-${row.key}`} className="text-meta leading-[1.4]" title={headerTitle}>
      {/* Both lines state a wait on the analyst, so both are amber. Red is
          for a threat only, and a wait is no verdict chip (review
          2026-12-06, round 3, O2). */}
      {waiting > 0 && (
        <div data-testid="machine-waiting" className="font-medium text-warn">
          {waiting === 1 ? '1 true positive waits on you' : `${waiting.toLocaleString()} true positives wait on you`}
        </div>
      )}
      {campaignWaits && (
        <div data-testid="machine-campaign-waits" className="font-medium text-warn">
          {`Campaign ${campaignWaits.id} waits on you`}
        </div>
      )}
      {leadsWaiting > 0 && (
        <div data-testid="machine-leads-waiting" className="font-medium text-warn">
          {leadsWaiting === 1 ? '1 lead waits on you' : `${leadsWaiting.toLocaleString()} leads wait on you`}
        </div>
      )}
      {tps.count > 0 && (
        <div className={waiting > 0 ? 'text-text-2' : 'font-semibold text-danger'}>
          {`${plural(tps.count, 'true positive')} ${countWindowWords(tps.days)}`}
        </div>
      )}
      {leads.count > 0 && (
        <div className="text-text-2">{`${plural(leads.count, 'open lead')} ${countWindowWords(leads.days)}`}</div>
      )}
      {departures.count > 0 && (
        <div data-testid="machine-departures" className="text-warn">
          {`${plural(departures.count, 'departure')} ${countWindowWords(departures.days)}`}
        </div>
      )}
    </div>
  );
}

/** The newest of two ISO times, or the one that is set. */
function newestOf(a: string | null | undefined, b: string | null | undefined): string | null {
  if (!a) return b ?? null;
  if (!b) return a;
  return new Date(a).getTime() >= new Date(b).getTime() ? a : b;
}

/** The newest live grid event of a row, over its addresses, or null. */
export function liveLastEvent(row: Pick<MachineRow, 'addresses' | 'primary_ip'>, events: Record<string, string> | null | undefined): string | null {
  if (!events) return null;
  let best: string | null = null;
  for (const ip of new Set([row.primary_ip, ...row.addresses])) best = newestOf(best, events[ip]);
  return best;
}

/** A column header that sorts on click, toggles the direction and shows it. */
function SortHeader({
  col,
  state,
  onSort,
  filter,
}: {
  col: Column;
  state: HostsListState;
  onSort: (key: MachineSortKey) => void;
  filter?: ReactNode;
}) {
  const timeZone = useConsoleTimeZone();
  const active = state.sort === col.key;
  const ariaSort = active ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none';
  const nextDir = nextSortDir(state, col.key);
  return (
    <th
      scope="col"
      aria-sort={ariaSort}
      title={col.title ? withLocalTime(col.title, { timeZone }) : undefined}
      className={cn(
        'py-2 font-semibold',
        col.width,
        col.right ? 'pl-1.5 pr-2.5 text-right' : 'px-2.5 text-left',
        col.key === 'name' && cn(PINNED_COLUMN, 'bg-surface-2'),
      )}
    >
      {/* The label, the sort mark and the filter sit 2 px apart: the filter
          of First seen stood 5 px into Last seen at 1100 px (review
          2026-12-06, objects-r10). */}
      <span className={cn('inline-flex items-center gap-0.5', col.right && 'justify-end')}>
        <button
          type="button"
          onClick={() => onSort(col.key)}
          title={`Sort by ${col.label.toLowerCase()}, ${nextDir === 'asc' ? 'ascending' : 'descending'}.`}
          className={cn(
            // On a wide screen the head keeps one line. FIRST SEEN wrapped on
            // two lines beside its icons at 1440 px (walk 3, objects-x9). At
            // 1100 px a head of one line overran its column, so it wraps.
            'inline-flex items-center gap-0.5 uppercase tracking-caps hover:text-text-2 xl:whitespace-nowrap',
            active && 'text-text-2',
          )}
        >
          {col.label}
          {col.scope && !col.scopeBelow && <span data-testid={`header-scope-${col.key}`}>{` · ${col.scope}`}</span>}
          {active ? (
            state.dir === 'asc' ? (
              <ChevronUp size={11} aria-hidden="true" />
            ) : (
              <ChevronDown size={11} aria-hidden="true" />
            )
          ) : (
            <ArrowUpDown size={10} aria-hidden="true" className="opacity-50" />
          )}
        </button>
        {filter}
      </span>
      {/* A window that does not fit beside a narrow label goes on its own
          line, in plain words (objects-12). */}
      {col.scope && col.scopeBelow && (
        <span data-testid={`header-scope-${col.key}`} className="block font-normal text-faint">
          {col.scope}
        </span>
      )}
    </th>
  );
}

// ---- one machine row --------------------------------------------------------

function hasFlags(row: MachineRow): boolean {
  const f = row.flags;
  return (f.broken && !row.build_error) || f.conflict || f.rebound || f.new || f.declared;
}

function RowFlags({ row, windowWords = DEFAULT_WINDOW_WORDS }: { row: MachineRow; windowWords?: string }) {
  const f = row.flags;
  if (!hasFlags(row)) return null;
  return (
    <span className="flex flex-none items-center gap-1">
      {/* A failed sweep is a fault of the system, not a threat: the mark is
          dim. A row with the sentence of the failure states it once, with
          the mark in front of the sentence (review 2026-12-06, round 3,
          O3). */}
      {f.broken && !row.build_error && (
        <span
          title="The sweep cannot build this machine. The last build failed or never ran."
          aria-label="build failed"
          className="flex items-center text-dim"
        >
          <AlertTriangle size={11} />
        </span>
      )}
      {f.conflict && (
        <span
          title="An operator declaration and the sweep disagree. Open the machine to decide."
          aria-label="disagreement"
          className="flex items-center text-warn"
        >
          <Scale size={11} />
        </span>
      )}
      {/* "rebound" and "new" are facts of the row, not a wait and not a
          thing to press: plain words with no box (design system 2026-12-05,
          the amber rule and the accent rule). */}
      {f.rebound && (
        <span title="A different machine may hold this address now." className="text-micro font-medium text-text-2">
          rebound
        </span>
      )}
      {f.declared && (
        <span
          title="An operator declared a value on this machine."
          aria-label="declared"
          className="flex items-center text-text-2"
        >
          <UserCheck size={11} />
        </span>
      )}
      {f.new && (
        <span title={`First seen in the ${windowWords}.`} className="text-micro font-medium text-text-2">
          new
        </span>
      )}
    </span>
  );
}

function RoleCell({ row }: { row: MachineRow }) {
  const view = machineRoleView(row.role);
  if (view.state === 'unknown') {
    return (
      <span data-testid="role-unknown" className="text-meta text-faint" title={view.title}>
        unknown
      </span>
    );
  }
  if (view.state === 'low_confidence' || view.state === 'stale') {
    // The guess sits whole in the chip and the state words follow it, as the
    // "inferred" note follows an answer. One chip cut "low confidence:
    // security appliance" to "security applianc" in the Role column. The
    // state words are always on the second line: some rows held them beside
    // the role and some under it (HHC-42).
    return (
      <span
        data-testid={`role-${view.state === 'stale' ? 'stale' : 'low-confidence'}`}
        title={view.title}
        className="inline-flex max-w-full flex-col items-start"
      >
        {/* The guess and its words are neutral. Amber is for a wait on the
            analyst, and the Work column holds that (review 2026-12-05,
            objects-9). */}
        <span
          data-testid="role-guess"
          className="max-w-full text-meta font-medium text-text-2 [overflow-wrap:normal]"
        >
          {view.guess ?? view.qualifier ?? view.text}
        </span>
        {view.guess && (
          <span
            data-testid="role-qualifier"
            className="text-meta text-faint"
          >
            {view.qualifier}
          </span>
        )}
      </span>
    );
  }
  return (
    <span className="inline-flex max-w-full flex-col items-start" title={view.title}>
      {/* A role is no condition, so the chip is neutral (design system,
          2026-12-05). The note is on the second line, so the role keeps
          the width of the cell (objects-19). The role is words with no
          chip: a declared role of four words wrapped to a chip of four
          lines at 1100 px (review 2026-12-06). */}
      <span data-testid="role-words" className="max-w-full text-meta font-medium text-text-2 [overflow-wrap:normal]">
        {view.text}
      </span>
      {view.note && <span className="text-micro text-faint">{view.note}</span>}
    </span>
  );
}

/** True when the agent name is the host name, by letter case. */
function sameName(agent: string, host: string | null): boolean {
  return Boolean(host) && agent.trim().toLowerCase() === (host ?? '').trim().toLowerCase();
}

/** A name with a break point after each hyphen and nowhere else:
 *  "fleetserver-securityonion" wraps as "fleetserver-" and "securityonion". */
function hyphenBreaks(name: string): ReactNode {
  const parts = name.split('-');
  return parts.map((part, i) => (
    <Fragment key={i}>
      {part}
      {i < parts.length - 1 && (
        <>
          -<wbr />
        </>
      )}
    </Fragment>
  ));
}

function AddressCell({ row }: { row: MachineRow }) {
  const more = Math.max(0, row.address_count - 1);
  const others = row.addresses.filter((a) => a !== row.primary_ip);
  const unlisted = Math.max(0, more - others.length);
  const tip = `${others.join(', ')}${unlisted > 0 ? `${others.length ? ', ' : ''}and ${plural(unlisted, 'more address', 'more addresses')}` : ''}`;
  // The address stays on one line, and the +N moves under it when the column
  // has no room. The cell broke "10.20.30.254" into "10.20.30.2" and "54"
  // beside its +1 (walk O11).
  return (
    <span className="inline-flex min-w-0 flex-wrap items-baseline gap-x-1.5">
      {/* An IPv6 address of up to 39 characters is wider than the column.
          It breaks after a colon, so it never runs over the Agent cell
          (review 2026-12-06, objects-r4). An IPv4 address stays whole. */}
      <span
        data-testid={`address-primary-${row.key}`}
        className={cn(
          'font-mono text-body text-text',
          row.primary_ip.includes(':') ? 'min-w-0 [overflow-wrap:anywhere]' : 'whitespace-nowrap',
        )}
      >
        {row.primary_ip.includes(':')
          ? row.primary_ip.split(':').map((part, i) => (
              <Fragment key={i}>
                {i > 0 && (
                  <>
                    :<wbr />
                  </>
                )}
                {part}
              </Fragment>
            ))
          : row.primary_ip}
      </span>
      {/* A machine with two addresses shows the second one in full. A
          "+1" hid it, and its press opened the host page (walk 4,
          objects-y8). More addresses keep the count. */}
      {more === 1 && others.length === 1 ? (
        <span
          data-testid="address-second"
          title="The second address of this machine."
          className="basis-full whitespace-nowrap font-mono text-meta text-dim"
        >
          {others[0]}
        </span>
      ) : more > 0 && (
        <span
          data-testid="address-more"
          title={tip}
          aria-label={`${plural(more, 'more address', 'more addresses')}: ${tip}`}
          className="flex-none rounded-chip border border-border-2 px-1 font-mono text-micro text-dim"
        >
          +{more}
        </span>
      )}
    </span>
  );
}

/** " · actor", " · target" or " · actor and target" after the campaign
 *  number of a row. An earlier server sends no role (objects-10). A machine
 *  that is no party reads " · named by an investigation" (walk 3, objects-x3). */
function campaignRoleWords(role: MachineCampaign['role']): string {
  if (role === 'actor') return '· actor';
  if (role === 'target') return '· target';
  if (role === 'both') return '· actor and target';
  if (role === 'named') return '· named by an investigation';
  return '';
}

/** The parts of the campaign chip of a row: "Campaign 1", "· actor",
 *  "· authorized". A narrow cell wraps the chip between two parts, never
 *  inside one, so no line ends on a dot (review 2026-12-06, round 3, O10). */
function campaignChipParts(c: {
  id: number;
  role?: MachineCampaign['role'];
  decision?: string | null;
}): string[] {
  return [`Campaign ${c.id}`, campaignRoleWords(c.role), c.decision === 'authorized' ? '· authorized' : ''].filter(Boolean);
}

function MachineTableRow({
  row,
  selectable,
  selected,
  onToggle,
  onOpen,
  linkState,
  sweep,
  tourAnchor,
  lastEvent,
  sortedOnShown = false,
  windowWords = DEFAULT_WINDOW_WORDS,
  workColumn = true,
}: {
  row: MachineRow;
  /** The window of the page in words, for the hovers of the row: "last 7 days". */
  windowWords?: string;
  /** False in a narrow window: the work stands under the host name. */
  workColumn?: boolean;
  /** The newest grid event of the row, read live for the page. Null when
   *  the read failed or found none in its window. */
  lastEvent?: string | null;
  /** True when the server sorted the list on the last seen it sends. The
   *  cell then shows that value, so the order follows the cell. */
  sortedOnShown?: boolean;
  selectable: boolean;
  selected: boolean;
  onToggle: () => void;
  onOpen: () => void;
  linkState: HostsLocationState;
  /** The sweep the row comes from, for the stale marker. */
  sweep: ListSweep;
  /** The page tour's anchor. The first row carries it. */
  tourAnchor?: string;
}) {
  const navigate = useNavigate();
  const href = machineHref(row.key);
  const source = nameSourceLabel(row.name_source);
  const staleTitle = row.agent ? agentStaleTitle(row.agent.last_report, sweep) : null;
  // One pointer target for the whole row (dogfood 2026-10-06). The name link
  // stretches over its cell, and a second link with no tab stop covers the
  // other cells, because the pinned cell holds the stretch of the first
  // (WK2-09). So a click anywhere opens the machine, and a middle click opens
  // it in a new tab. The few controls with a tooltip or an
  // action of their own sit above the stretch; a click on them still reaches
  // the row handler below.
  return (
    <tr
      data-testid={`machine-row-${row.key}`}
      data-tour={tourAnchor}
      onClick={() => {
        onOpen();
        navigate(href, { state: linkState });
      }}
      className="group relative cursor-pointer border-b border-border-faint last:border-0 hover:bg-surface-hover"
    >
      {selectable && (
        <td
          className="relative z-[1] w-[28px] px-2.5 py-2 align-middle"
          onClick={(e) => {
            e.stopPropagation();
            onToggle();
          }}
        >
          <Checkbox
            checked={selected}
            title="Select this machine."
            aria-label={`Select ${row.name ?? row.primary_ip}`}
          />
        </td>
      )}
      <td className={cn(PINNED_COLUMN, 'min-w-0 bg-surface-1 py-2 pl-2.5 pr-0 align-middle group-hover:bg-surface-hover')}>
        <div className="flex min-w-0 items-center gap-1.5">
          {/* The one tab stop per row. The whole row is a link for a mouse;
              this is the link for a keyboard. */}
          <Link
            to={href}
            state={linkState}
            onClick={(e) => {
              e.stopPropagation();
              onOpen();
            }}
            aria-label={`${row.name ?? 'No name'}, ${row.primary_ip}`}
            data-testid={`machine-link-${row.key}`}
            className="min-w-0 break-words font-mono text-body text-text after:absolute after:inset-0 after:content-[''] hover:text-accent focus-visible:text-accent"
          >
            {/* A machine with no name is its address. The link read the
                italic words "no name" on 30 rows, and the rows could not be
                told apart in the first column (review 2026-12-06,
                objects-10). The words move to the line under it. */}
            {row.name ?? row.primary_ip}
          </Link>
        </div>
        {/* The second line: the source of the name, or "no name", and the
            flags of the machine. The flags sat beside the name, and an
            address of 13 characters then wrapped at 1100 px. */}
        {(source || !row.name || hasFlags(row)) && (
          <div className="flex min-w-0 flex-wrap items-center gap-x-1.5">
            {row.name && source && (
              <span className="text-micro text-faint" title={nameSourceTitle(row.name_source)}>
                {source}
              </span>
            )}
            {!row.name && <span className="text-micro text-faint">no name</span>}
            <span className="relative z-[1] empty:hidden">
              <RowFlags row={row} windowWords={windowWords} />
            </span>
          </div>
        )}
        {!workColumn && (
          <span className="relative z-[1] block pr-2.5 empty:hidden">
            <FindingsCell row={row} windowWords={windowWords} underName />
          </span>
        )}
        {/* The campaign of the machine, so a party of an authorized test
            reads as one (study 2026-11-22, C15). */}
        {row.campaign && (
          <Link
            to={row.campaign.href}
            onClick={(e) => e.stopPropagation()}
            data-testid={`machine-campaign-${row.key}`}
            title={`${row.campaign.title}. The newest active campaign where this machine is a party. Open the campaign.`}
            className="relative z-[1] mt-0.5 inline-flex max-w-full flex-wrap items-center gap-x-1 gap-y-0.5 text-meta text-text-2 transition-colors duration-120 ease-out hover:text-accent"
          >
            {/* One line: the number of the campaign. The title is the hover
                (review 2026-12-05, objects-10). It wrapped to three lines. */}
            {/* The chip stays in its column: at 1100 px "Campaign 1 · actor"
                ran past the Host column into Address on one line that did
                not wrap. The words now wrap inside the chip, and each part
                keeps its words whole (review 2026-12-06, round 3, O10). */}
            {/* The chip is the number of the campaign, whole on one line.
                The role and the decision follow it as dim words, and a wrap
                falls between them and the chip. The chip broke inside
                itself: "· actor" stood on a second line of its wash (walk
                2026-12-06, objects-w10 and round 3, O10). */}
            <span data-testid="machine-campaign-words" className="contents">
              {campaignChipParts(row.campaign).map((part, i) => (
                <Fragment key={part}>
                  {i > 0 && ' '}
                  {i === 0 ? (
                    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-chip bg-surface-3 px-1.5">
                      <Network size={11} aria-hidden className="flex-none text-faint" />
                      {part}
                    </span>
                  ) : (
                    <span className="whitespace-nowrap text-dim">{part}</span>
                  )}
                </Fragment>
              ))}
            </span>
          </Link>
        )}
        {/* The sweep failure, in a sentence. The view printed
            "<address>: TimeoutError:" (dogfood 2026-10-06). */}
        {/* A failed sweep is a fault of the tool, not a threat, so it is
            dim with a mark: red stays for the true positives that wait
            (review 2026-12-05, objects-9). */}
        {row.build_error && (
          <div
            data-testid={`machine-build-error-${row.key}`}
            className="relative z-[1] flex items-start gap-1 text-meta text-dim"
            title={row.build_error}
          >
            <AlertTriangle size={11} aria-label="build failed" className="mt-0.5 flex-none text-dim" />
            <span className="min-w-0 break-words">{sweepFailureSentence(row.build_error)}</span>
          </div>
        )}
      </td>
      <td className="min-w-0 px-2.5 py-2 align-middle">
        <Link
          to={href}
          state={linkState}
          onClick={(e) => {
            e.stopPropagation();
            onOpen();
          }}
          aria-hidden="true"
          tabIndex={-1}
          data-testid="machine-row-cover"
          className="absolute inset-0"
        />
        <span className="relative z-[1]">
          <AddressCell row={row} />
        </span>
      </td>
      <td className="min-w-0 px-2.5 py-2 align-middle">
        {row.agent ? (
          <div
            className="relative z-[1] min-w-0"
            title={`Agent ${row.agent.name}. ${row.agent.os ? `${row.agent.os}. ` : ''}${
              row.agent.last_report
                ? `The agent last reported ${timeTitle(row.agent.last_report)}.`
                : 'The agent has no report time on record.'
            }`}
          >
            {/* The name breaks only after a hyphen, and the stale mark moves
                under a long name. The cell broke "securityonion" into
                "securityonio" and "n" (walk O11). break-words is
                overflow-wrap: break-word, which still breaks inside a word
                that does not fit, so the defect came back at 1100 px (review
                2026-12-06, objects-f9). A name equal to the host name is
                not repeated: the cell says "installed", and its hover names
                the agent. The cell said "same name", and nothing told what
                has the same name (HHC-42). */}
            <div className="flex min-w-0 flex-wrap items-center gap-1">
              {sameName(row.agent.name, row.name) ? (
                <span data-testid={`agent-same-${row.key}`} className="text-meta text-faint">
                  installed
                </span>
              ) : (
                <span className="min-w-0 font-mono text-meta text-text-2 [overflow-wrap:normal]">
                  {hyphenBreaks(row.agent.name)}
                </span>
              )}
              {/* "stale" is a second fact: a neutral state chip, so "installed
                  stale" does not read as one phrase (review
                  2026-12-06, round 3, O4). */}
              {staleTitle && (
                <StateChip
                  tone="neutral"
                  testId={`agent-stale-${row.key}`}
                  className="relative z-[1]"
                  title={staleTitle}
                >
                  stale
                </StateChip>
              )}
            </div>
            {/* The OS name is in the hover of the cell. It stood under the
                agent in up to three lines, and the rows ran from 50 to 110
                px (walk 2026-12-06, objects-w10). A name cannot be cut (no
                cut label), so the line goes. The search reads the OS. */}
          </div>
        ) : (
          <span className="text-meta text-faint" title="No agent reports from this machine.">
            none
          </span>
        )}
      </td>
      <td className="min-w-0 px-2.5 py-2 align-middle">
        <span className="relative z-[1]">
          <RoleCell row={row} />
        </span>
      </td>
      {workColumn && (
        <td className="min-w-0 px-2.5 py-2 align-middle">
          <span className="relative z-[1]">
            <FindingsCell row={row} windowWords={windowWords} />
          </span>
        </td>
      )}
      <td className="px-2.5 py-2 text-right align-middle font-mono text-meta text-dim">
        {row.events.toLocaleString()}
      </td>
      <td className="px-2.5 py-2 text-right align-middle font-mono text-meta text-faint">
        <span className="relative z-[1]" title={row.first_seen ? timeTitle(row.first_seen) : absolute(null)}>
          {ago(row.first_seen)}
        </span>
      </td>
      <td className="px-2.5 py-2 text-right align-middle font-mono text-meta text-faint">
        {/* L2: the time of the last grid event. The stored last seen is the
            newest event the last sweep saw, so every row read the age of the
            sweep while the host page read "last grid event now" (review
            2026-11-12). The page reads the grid once for its rows. */}
        {/* The last seen sort reads the value the server sends, so under that
            sort the cell shows it and reads no second value (study
            2026-11-22, C14). */}
        <span
          className="relative z-[1]"
          data-testid={`machine-last-seen-${row.key}`}
          title={
            sortedOnShown
              ? row.last_seen_from === 'grid'
                ? `The newest grid event of this machine: ${row.last_seen ? timeTitle(row.last_seen) : absolute(null)}. The list read it from the grid and sorts on it.`
                : `The newest grid event that the last sweep saw: ${row.last_seen ? timeTitle(row.last_seen) : absolute(null)}. The list sorts on it.`
              : lastEvent && newestOf(lastEvent, row.last_seen) === lastEvent
                ? `The newest grid event of this machine: ${timeTitle(lastEvent)}. The console read it from the grid with the page.`
                : `The newest grid event that the last sweep saw: ${row.last_seen ? timeTitle(row.last_seen) : absolute(null)}.`
          }
        >
          {ago(sortedOnShown ? row.last_seen : newestOf(lastEvent, row.last_seen))}
        </span>
      </td>
    </tr>
  );
}

function Pager({
  from,
  to,
  total,
  page,
  onPage,
}: {
  from: number;
  to: number;
  total: number;
  page: number;
  onPage: (page: number) => void;
}) {
  return (
    <div className="flex items-center justify-between border-t border-border px-4 py-2.5">
      <span data-testid="hosts-pager" className="font-mono text-meta text-faint">
        {`${from} to ${to} of ${total.toLocaleString()}`}
      </span>
      <div className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={() => onPage(Math.max(1, page - 1))}
          disabled={page <= 1}
          className="rounded-control border border-border-strong px-2.5 py-1 text-meta font-semibold text-dim hover:text-text disabled:opacity-40"
        >
          Previous
        </button>
        <button
          type="button"
          onClick={() => onPage(page + 1)}
          disabled={to >= total}
          className="rounded-control border border-border-strong px-2.5 py-1 text-meta font-semibold text-dim hover:text-text disabled:opacity-40"
        >
          Next
        </button>
      </div>
    </div>
  );
}

// ---- filter vocabulary ------------------------------------------------------

/** The chip of each health filter. Each one is a part of the host records to rebuild.
 *  `broken` lists a failed build and a machine never built, so its chip
 *  names both (dogfood 2026-10-19, R4-D16). */
const HEALTH_CHIPS: Record<'attention' | 'stale' | 'broken', string> = {
  attention: 'Host records to rebuild',
  stale: 'Out of date',
  broken: 'No clean build',
};

/**
 * The panel title: the population the list shows. "37 machines" sat beside
 * "Machines · 18" with nothing to say that the 18 were the active ones
 * (dogfood 2026-10-06).
 *
 * A filter on the default list counts against the machines with events, the
 * base the Role menu counts. "Showing 12 of 37 machines" put 12 active rows
 * over a census that counts quiet machines too (dogfood 2026-10-19, R4-D19).
 */
export function listScope(
  total: number | null,
  machines: number | null,
  scope: {
    /** The list hides quiet machines: the default, with no search. */
    activeOnly: boolean;
    /** A filter other than the activity narrows the list. */
    narrowed: boolean;
    /** The machines with events, or null while unknown. */
    activeMachines: number | null;
  },
): string {
  if (total == null) return 'Machines';
  if (scope.activeOnly && scope.narrowed) {
    const base = scope.activeMachines;
    if (base == null) return `Showing ${plural(total, 'active machine')}.`;
    return `Showing ${total.toLocaleString()} of ${base.toLocaleString()} active ${base === 1 ? 'machine' : 'machines'}.`;
  }
  if (machines == null || total === machines) return `Machines · ${total.toLocaleString()}`;
  if (scope.activeOnly) {
    return `Showing ${total.toLocaleString()} active ${total === 1 ? 'machine' : 'machines'} of ${machines.toLocaleString()}.`;
  }
  return `Showing ${total.toLocaleString()} of ${plural(machines, 'machine')}.`;
}

const BUCKET_LABELS: Record<string, string> = ROLE_BUCKET_LABELS;

/** The filter value of a guessed role: `guess:<slug>`. */
const GUESS_PREFIX = 'guess:';

export function roleFilterLabel(role: string): string {
  if (role.startsWith(GUESS_PREFIX)) return `${roleLabel(role.slice(GUESS_PREFIX.length))} · guess`;
  return BUCKET_LABELS[role] ?? roleLabel(role);
}

/** The line under the Role heading: the population the counts cover, and the
 *  overlap of the guess counts. A guessed role also counts in "weak guess"
 *  or "old guess", and the menu did not say so (dogfood round 2, V2-5). */
export function roleMenuNote(counts: MachineSummary | null, activity: string): string | undefined {
  if (counts == null) return undefined;
  const base =
    activity === 'active'
      ? `Counts in this list of ${plural(counts.machines, 'machine')} with events or open work.`
      : `Counts across all ${plural(counts.machines, 'machine')}.`;
  const guesses = Object.values(counts.role_guesses ?? {}).some((n) => n > 0);
  return guesses ? `${base} A guessed role also counts in "weak guess" or "old guess".` : base;
}

/** A declared value in reading form: a role by its label, a criticality as
 *  is. The bulk note read 'Declared role "domain_controller"' (dogfood round
 *  2, V2-6). */
export function bulkValueLabel(field: string, value: string): string {
  return field === 'role' ? roleLabel(value) : value;
}

/** The role menu: every role a machine holds, with its count, then each
 *  guessed role marked as a guess, then the three buckets. A role with no
 *  machine is not offered. A filter that lists nothing reads as a broken
 *  filter. The three buckets are always offered with their count, 0
 *  included: the count says the bucket is empty.
 *
 *  The guesses sit in the low-confidence and old-guess buckets too. The menu
 *  named the buckets and no guessed role (dogfood 2026-10-19, R4-I6). */
export function roleOptions(summary: MachineSummary | null, current: string): FilterOption[] {
  const roles = summary?.roles ?? {};
  const buckets = new Set<string>(ROLE_BUCKETS);
  const known = Object.entries(roles)
    .filter(([role, count]) => !buckets.has(role) && count > 0)
    .sort(([a], [b]) => roleLabel(a).localeCompare(roleLabel(b)))
    .map(([role, count]) => ({ value: role, label: roleLabel(role), count }));
  const guessed = Object.entries(summary?.role_guesses ?? {})
    .filter(([, count]) => count > 0)
    .sort(([a], [b]) => roleLabel(a).localeCompare(roleLabel(b)))
    .map(([role, count]) => ({ value: `${GUESS_PREFIX}${role}`, label: roleFilterLabel(`${GUESS_PREFIX}${role}`), count }));
  const options: FilterOption[] = [{ value: '', label: 'any role' }, ...known, ...guessed];
  for (const bucket of ROLE_BUCKETS) {
    options.push({ value: bucket, label: BUCKET_LABELS[bucket], count: summary ? roles[bucket] ?? 0 : undefined });
  }
  if (current && !options.some((o) => o.value === current)) {
    options.push({ value: current, label: roleFilterLabel(current) });
  }
  return options;
}

/** A saved view, read into the URL shape. Views saved before the machine list
 *  carry `source` and the old sort keys; each maps to its nearest filter. */
function fromSavedView(saved: SavedViewQuery): Partial<Record<keyof HostsListState, string | null>> {
  const str = (v: unknown) => (typeof v === 'string' ? v : '');
  let role = str(saved.role);
  if (role === '__low_confidence__') role = 'low_confidence';
  if (role === '__stale__') role = 'stale';
  let activity = str(saved.activity);
  let declared = str(saved.declared);
  if (typeof saved.source === 'string') {
    if (saved.source === '') activity = 'all';
    if (saved.source === 'operator') declared = 'yes';
    if (saved.source === 'inferred') declared = 'no';
  }
  const sort = str(saved.sort) as MachineSortKey;
  const known = MACHINE_SORT_KEYS.includes(sort);
  return {
    q: str(saved.q) || null,
    role: role || null,
    agent: str(saved.agent) || null,
    activity: activity || null,
    seen: str(saved.seen) || null,
    declared: declared || null,
    sort: known ? sort : null,
    dir: known ? str(saved.dir) || null : null,
  };
}

// ---- the screen -------------------------------------------------------------

/**
 * The host list: one row per machine.
 *
 * A machine is a set of addresses soc-ai holds to be one device. The server
 * resolves the machine, its name, its role and the state of that role; this
 * screen shows the answer and keeps every control in the URL, so Back, reload
 * and the host page breadcrumb return to the same list.
 */
export function Hosts() {
  const demo = useDemo();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const state = readListState(searchParams);

  // One URL write per change. A change to anything but the page resets the
  // page to 1 in the same write, so a search from page 3 is one request.
  const update = useCallback(
    (patch: Partial<Record<keyof HostsListState, string | number | null>>) => {
      setSearchParams((prev) => patchListParams(prev, patch), { replace: true });
    },
    [setSearchParams],
  );

  // The search box. The input is local so typing stays fast; the URL takes the
  // value after the debounce, and the request follows the URL.
  const [qInput, setQInput] = useState(state.q);
  const urlQ = state.q;
  const lastWritten = useRef(urlQ);
  useEffect(() => {
    // Back, a saved view or a card link changed the URL: show its query.
    if (urlQ !== lastWritten.current) {
      lastWritten.current = urlQ;
      setQInput(urlQ);
    }
  }, [urlQ]);
  useEffect(() => {
    const next = qInput.trim();
    if (next === urlQ) return;
    const t = setTimeout(() => {
      lastWritten.current = next;
      update({ q: next || null });
    }, SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qInput]);

  // The time filter of the page: 7 days by default (bulk plan, decision 45).
  // It bounds the findings, the departures and "new" of each row and of the
  // cards. The waits and the open leads count at any age, and say so.
  const page = usePageWindow('7d');
  const queryKey = JSON.stringify(machineQuery(state));
  const list = useAsync(() => listMachines(machineQuery(state), page.query()), [queryKey, page.window.key]);
  // The newest grid event of each row, in one read for the page. The list
  // reads the store and keeps working with the grid down. A failed read
  // leaves the time the last sweep saw.
  // Under the last seen sort the server sorted on a value it sends, and the
  // cell shows it. The page then reads no second value.
  // Only a grid read gives the value of the cell. A network over the read
  // size, or a grid that did not answer, sorts on the last sweep: every cell
  // then read the age of the sweep, so the page reads the grid for its rows
  // as before and a note states the order.
  const sortedOnShown = list.data?.last_seen_source === 'grid';
  const sweepOrder = list.data?.last_seen_source === 'sweep';
  const pageIps = sortedOnShown
    ? []
    : Array.from(
        new Set((list.data?.rows ?? []).flatMap((r) => [r.primary_ip, ...r.addresses]).filter(Boolean)),
      ).slice(0, 200);
  const pageIpsKey = pageIps.join(',');
  const lastEvents = useAsync(
    () => (pageIps.length > 0 ? getHostLastEvents(pageIps) : Promise.resolve(null)),
    [pageIpsKey],
  );

  // The cards: counts over the whole census, never the page. Each answer
  // keeps the label of the window that it read. The read keeps the last
  // answer while the next read is in work, and the card of the new machines
  // stated the old count under the words of the new window (review of lane H
  // 2026-12-15).
  const kpisRead = useAsync(() => {
    const label = page.window.label;
    return getMachineSummary(undefined, page.query()).then((summary) => ({ label, summary }));
  }, [page.window.key]);
  const kpis = { ...kpisRead, data: kpisRead.data?.summary ?? null };
  const kpisWindowLabel = kpisRead.data?.label ?? page.window.label;
  // The header menus: counts under the activity the list shows, so a menu
  // count is the number of rows its choice lists. A search ignores the
  // activity, and so do its menus.
  const menuActivity = state.activity === 'active' && !state.q ? 'active' : 'all';
  const activeCounts = useAsync(
    () => (menuActivity === 'active' ? getMachineSummary('active', page.query()) : Promise.resolve(null)),
    [menuActivity, page.window.key],
  );
  const menuCounts = menuActivity === 'active' ? activeCounts.data : kpis.data;
  // The address census. It says whether any sweep has built anything (the
  // first-run screen), whether sweeps run on a schedule, and the role
  // vocabulary a bulk declare may write.
  const census = useAsync(() => getDossierSummary(), []);
  // What a row's stale marker says about the sweep the row comes from.
  const listSweep: ListSweep = {
    scheduleEnabled: census.data ? census.data.schedule_enabled : null,
    staleHours: kpis.data?.stale_hours ?? null,
  };

  // The disagreement queue. Its own request because `pending` counts the whole
  // queue, not this page.
  const conflicts = useAsync(() => getDossierConflicts(), []);
  const pending = conflicts.data?.pending ?? 0;
  // A press, an undo or a discard of a chat card changes what waits on a
  // machine. The rows said that true positives wait after an archive of them
  // (HHC2-03). A card can also declare a value, which ends a disagreement.
  useChatActionRefresh(() => {
    list.refetch();
    kpis.refetch();
    activeCounts.refetch();
    conflicts.refetch();
  });
  // The Dashboard nudge deep-links with ?conflicts=1. The Conflicts card
  // filters the list with conflict=yes and opens the queue too.
  const [showConflicts, setShowConflicts] = useState(
    () => searchParams.get('conflicts') === '1' || state.conflict === 'yes',
  );
  const conflictsParam = searchParams.get('conflicts');
  useEffect(() => {
    if (conflictsParam === '1' || state.conflict === 'yes') setShowConflicts(true);
  }, [conflictsParam, state.conflict]);

  // The SPA's only role source. The mutating dossier routes are admin-gated.
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    getMe()
      .then(setMe)
      .catch(() => {
        /* unknown role: the rebuild control stays hidden, reads still work */
      });
  }, []);
  const isAdmin = me?.role === 'admin';
  const settingsLinks = useSettingsLinks();

  // Sweep status. The FULL record is an admin-gated GET; every other role
  // reads the closed sweep-health projection. Polling is armed but SKIPPED
  // unless a sweep is in flight.
  const roleKnown = me !== null;
  const runningRef = useRef(false);
  const refresh = useAsync<SweepStatusRead | null>(
    () =>
      isAdmin
        ? getDossierRefreshStatus().then(fromFullStatus)
        : roleKnown
          ? getSweepHealth().then(fromProjection)
          : Promise.resolve(null),
    [isAdmin, roleKnown],
    { refetchInterval: 4000, pauseWhen: () => !runningRef.current },
  );
  const running = !!refresh.data?.running;
  runningRef.current = running;
  const [starting, setStarting] = useState(false);
  const [note, setNote] = useState<string | null>(null);

  // A finished sweep rewrote every machine it touched. Reload the page the
  // operator is looking at, the cards and the queue.
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !running) {
      list.refetch();
      conflicts.refetch();
      kpis.refetch();
      activeCounts.refetch();
      census.refetch();
    }
    wasRunning.current = running;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  const rebuild = async () => {
    const blocked = demoBlocked(demo);
    if (blocked) {
      setNote(blocked);
      return;
    }
    setStarting(true);
    setNote(null);
    try {
      const status = await startDossierRefresh();
      // 'already running' and 'dossier disabled' both mean THIS click did
      // nothing, and the screen says so.
      if (status.note && status.note !== 'started') setNote(status.note);
      refresh.refetch();
    } catch (err) {
      setNote(err instanceof Error ? err.message : String(err));
    } finally {
      setStarting(false);
    }
  };

  const listData = list.data;
  const rows = useMemo(() => listData?.rows ?? [], [listData]);
  const total = listData?.total ?? 0;
  const offset = (state.page - 1) * HOSTS_PAGE_SIZE;
  const shownFrom = total === 0 ? 0 : offset + 1;
  const shownTo = Math.min(offset + HOSTS_PAGE_SIZE, total);

  // ---- the way back: the list URL and the scroll position ------------------
  // The place of the list is the place of this URL (lib/pageScroll.ts). The
  // store starts with the rows and stops before the machine page takes the
  // pane, so the clamp of the short pane writes no 0 over the place
  // (dogfood 2026-10-02: 1729, then 0 52 ms later).
  const search = location.search;
  useEffect(() => {
    rememberListUrl(search);
  }, [search]);
  const rootRef = usePageScroll(!!listData, hostsListPlace(search));
  // A row click saves the place at the click.
  const saveScroll = () => {
    const box = scrollBoxOf(rootRef.current);
    if (box) rememberListScroll(search, box.scrollTop);
  };
  const linkState: HostsLocationState = { fromList: `/hosts${search}` };

  // ---- bulk declare --------------------------------------------------------
  // Admin only, because the declare is admin-gated server-side. A machine is
  // declared through its primary address: the address the machine page shows
  // and edits.
  const sel = useListSelection(rows.map((r) => r.primary_ip));
  const selecting = isAdmin && sel.count > 0;
  const [bulkField, setBulkField] = useState<'role' | 'criticality'>('criticality');
  const [bulkValue, setBulkValue] = useState('');
  const [bulkBusy, setBulkBusy] = useState(false);
  // The result of the last bulk action. No timer clears it: the operator
  // closes it, or the next bulk action replaces it.
  const [bulkNote, setBulkNote] = useState<string | null>(null);

  // The last bulk declaration, for Undo. Each address carries the operator
  // value it held BEFORE the declaration: Undo restores that value, or removes
  // the declaration when there was none. An address whose earlier value could
  // not be read is left alone, and the note says so.
  const [lastBulk, setLastBulk] = useState<{
    field: 'role' | 'criticality';
    value: string;
    prior: Array<{ ip: string; value: string | null }>;
    unknown: string[];
  } | null>(null);
  const [undoBusy, setUndoBusy] = useState(false);
  const bulkShown = bulkNote != null || lastBulk != null;
  const dismissBulk = () => {
    setBulkNote(null);
    setLastBulk(null);
  };

  const undoBulk = async () => {
    if (!lastBulk) return;
    const blocked = demoBlocked(demo);
    if (blocked) {
      setBulkNote(blocked);
      return;
    }
    setUndoBusy(true);
    const failed: string[] = [];
    for (const { ip, value } of lastBulk.prior) {
      try {
        if (value == null) await clearDossierOverride(ip, lastBulk.field);
        else await setDossierOverride(ip, { field: lastBulk.field, value });
      } catch {
        failed.push(ip);
      }
    }
    const undone = lastBulk.prior.length - failed.length;
    const parts = [
      `Undid ${lastBulk.field} "${bulkValueLabel(lastBulk.field, lastBulk.value)}" on ${plural(undone, 'machine')}.`,
    ];
    if (lastBulk.unknown.length) {
      parts.push(
        `${plural(lastBulk.unknown.length, 'machine')} kept the declaration. This page could not read their earlier value.`,
      );
    }
    if (failed.length) parts.push(`${failed.length} failed: ${failed.slice(0, 3).join(', ')}.`);
    setBulkNote(parts.join(' '));
    setLastBulk(null);
    setUndoBusy(false);
    list.refetch();
    kpis.refetch();
    activeCounts.refetch();
  };

  /** The operator value each address holds now, read off its dossier. An
   *  address whose dossier cannot be read maps to undefined. */
  const readPrior = async (ips: string[], field: 'role' | 'criticality') => {
    const out = new Map<string, string | null | undefined>();
    await Promise.all(
      ips.map((ip) =>
        getDossier(ip)
          .then((d) => {
            const f = d.fields.find((x) => x.field === field);
            out.set(ip, f && f.overridden ? (f.value ?? null) : null);
          })
          .catch(() => {
            out.set(ip, undefined);
          }),
      ),
    );
    return out;
  };

  const declare = async () => {
    const ips = sel.ids;
    const value = bulkValue.trim();
    if (!ips.length || !value) return;
    const blocked = demoBlocked(demo);
    if (blocked) {
      setBulkNote(blocked);
      return;
    }
    setBulkBusy(true);
    setBulkNote(null);
    try {
      const before = await readPrior(ips, bulkField);
      const out = await bulkSetDossierOverride(ips, { field: bulkField, value });
      // Name what did NOT take, per arm.
      const names = (items: string[]) =>
        `${items.slice(0, 3).join(', ')}${items.length > 3 ? `, +${items.length - 3} more` : ''}`;
      const failedIps = (out.failed ?? []).map((f) => f.ip);
      const parts = [
        `Declared ${bulkField} "${bulkValueLabel(bulkField, value)}" on ${out.updated.length} of ${plural(ips.length, 'machine')}.`,
      ];
      if (out.not_found.length) {
        parts.push(`${out.not_found.length} not swept yet: ${names(out.not_found)}.`);
      }
      if (failedIps.length) {
        parts.push(`${failedIps.length} failed: ${names(failedIps)}. Try those again.`);
      }
      setBulkNote(parts.join(' '));
      const known = (ip: string) => before.get(ip) !== undefined;
      setLastBulk(
        out.updated.length
          ? {
              field: bulkField,
              value,
              prior: out.updated
                .filter(known)
                .map((ip) => ({ ip, value: before.get(ip) ?? null })),
              unknown: out.updated.filter((ip) => !known(ip)),
            }
          : null,
      );
      // Keep the ones that did not land selected, so "try those again" is one
      // click.
      const retry = [...out.not_found, ...failedIps];
      if (retry.length) sel.select(retry);
      else sel.clear();
      setBulkValue('');
      list.refetch();
      kpis.refetch();
      activeCounts.refetch();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setBulkNote(/^403\b/.test(msg) ? 'Only an admin can declare host facts.' : msg);
    } finally {
      setBulkBusy(false);
    }
  };

  // What a BULK declare may set a role to: the classifier's closed vocabulary,
  // and nothing else. One typo here would become a role for every machine
  // selected. The server enforces the same list. The control is the one the
  // host page declare uses, without Other (dogfood 2026-10-19, R4-D20).
  const wireRoles = census.data?.role_vocabulary;

  // ---- filters, sort, saved views ------------------------------------------
  const currentQuery: SavedViewQuery = {
    q: state.q,
    role: state.role,
    agent: state.agent,
    activity: state.activity,
    seen: state.seen,
    declared: state.declared,
    sort: state.sort,
    dir: state.dir,
  };
  // A TOTAL apply: a filter the view does not name goes back to the default.
  const views = useSavedViews('hosts', currentQuery, (saved) => {
    const patch = fromSavedView(saved);
    setSearchParams(
      (prev) => {
        const base = new URLSearchParams(prev);
        for (const key of ['q', 'role', 'agent', 'activity', 'seen', 'declared', 'sort', 'dir', 'page']) {
          base.delete(key);
        }
        return patchListParams(base, patch);
      },
      { replace: true },
    );
  });

  const setFilter = (patch: Partial<Record<keyof HostsListState, string | null>>) => {
    update(patch);
    views.clearActive();
  };
  const onSort = (key: MachineSortKey) => {
    const dir = nextSortDir(state, key);
    update({ sort: key, dir });
    views.clearActive();
  };
  const clearFilters = () => {
    setQInput('');
    lastWritten.current = '';
    setFilter({
      q: null,
      role: null,
      agent: null,
      seen: null,
      declared: null,
      health: null,
      conflict: null,
    });
  };

  const summary = refresh.data?.summary ?? null;
  const summaryCount = (key: string): number | null => {
    const v = summary?.[key];
    return typeof v === 'number' ? v : null;
  };
  const sweptCounts: string[] = [];
  const hostsBuilt = summaryCount('hosts_built');
  const fieldsWritten = summaryCount('fields_written');
  if (hostsBuilt != null) sweptCounts.push(`${hostsBuilt.toLocaleString()} hosts built`);
  if (fieldsWritten != null) sweptCounts.push(`${fieldsWritten.toLocaleString()} fields written`);

  // What the sweep could NOT do. `errors` and nothing else: advisory notes are
  // not trouble, and a zero count is not trouble either.
  const sweepErrors = refresh.data?.errors ?? [];
  const sweepErrorCount = refresh.data?.errorCount ?? 0;
  const sweepDegraded = !!refresh.data?.degraded;
  // The screen asked after the sweep and got nothing back. "We could not
  // check" and "no sweep has run" are different sentences. A FOREGROUND
  // failure only: useAsync keeps last-good data through a failed poll.
  const sweepUnreadable = !!refresh.error && !refresh.data;

  // The first run: nothing swept, nothing filtered. Gated on the address
  // CENSUS, never on the page's own total. A census that is swept but quiet is
  // "no machines match", not "the sweep hasn't run". A failed list read is an
  // error with Retry, never the first-run panel.
  const narrowed = !!(
    state.q ||
    state.role ||
    state.agent ||
    state.seen ||
    state.declared ||
    state.health ||
    state.conflict
  );
  const firstRun = !!census.data && census.data.hosts === 0 && !narrowed && !list.error;

  const showSweepErrors = !running && sweepDegraded;
  const showSweptCounts = isAdmin && !note && !running && !firstRun && sweptCounts.length > 0;
  const sweepInFlight = running || starting;

  const activeChips: Array<{ key: keyof HostsListState; label: string }> = [];
  if (state.role) activeChips.push({ key: 'role', label: `Role: ${roleFilterLabel(state.role)}` });
  if (state.agent) activeChips.push({ key: 'agent', label: state.agent === 'yes' ? 'With an agent' : 'Without an agent' });
  if (state.seen) activeChips.push({ key: 'seen', label: `New in the ${page.window.label}` });
  if (state.declared) {
    activeChips.push({ key: 'declared', label: state.declared === 'yes' ? 'Declared by an operator' : 'Not declared' });
  }
  if (state.health) activeChips.push({ key: 'health', label: HEALTH_CHIPS[state.health] });
  if (state.conflict) activeChips.push({ key: 'conflict', label: 'A declaration and the sweep disagree' });

  const machines = kpis.data?.machines;
  // The default list hides a machine only when it counts fewer than all of
  // them (P-12). A filter makes the list short too, so a list with a filter
  // compares the count of the machines with events or work. No count, no note.
  const listed = narrowed ? activeCounts.data?.machines : listData ? total : undefined;
  const hidesQuiet =
    state.activity === 'active' && !state.q && machines != null && listed != null && listed < machines;
  // Without the Work column the Host column holds its lines, so it is wider,
  // about 150 px. It stays in view, so more would hide the other columns.
  // The Attention order chip sorts on them.
  const workColumn = useMediaQuery(WORK_COLUMN_QUERY);
  const allColumns = hostColumns(kpis.data?.lookback_days, kpis.data?.last_sweep_at, page.window.label);
  const columns = workColumn
    ? allColumns
    : allColumns
        .filter((c) => c.key !== 'attention')
        .map((c) => (c.key === 'name' ? { ...c, width: 'w-[15%]' } : c));
  // A link of a census card keeps the window of the page. The card of the
  // new machines counts the window, and its list must read the same window.
  const censusLinkFor = (patch: Record<string, string | null>): string => {
    const href = listHref({ sort: state.sort, dir: state.dir, ...patch });
    const keep = new URLSearchParams(href.split('?')[1] ?? '');
    for (const k of ['range', 'from', 'to']) {
      const v = searchParams.get(k);
      if (v) keep.set(k, v);
    }
    const qs = keep.toString();
    return qs ? `/hosts?${qs}` : '/hosts';
  };
  const lastSweepAt = kpis.data?.last_sweep_at ?? null;
  const sweepAsOf =
    lastSweepAt &&
    (listSweep.scheduleEnabled === false || Date.now() - Date.parse(lastSweepAt) > 48 * 60 * 60 * 1000)
      ? lastSweepAt
      : null;
  const addresses = kpis.data?.addresses;

  return (
    <div ref={rootRef} className="px-6 pb-12 pt-5">
      {/* page header: the title, the count with its scope and the freshness
          (design system, 2026-12-05). The explainer of the list is in the
          closed fold at the end of the page. */}
      <PageHeader
        title="Hosts"
        tour="hosts-header"
        className="mb-4"
        sentence={
          <span data-testid="hosts-count">
            {machines != null && addresses != null ? (
              <>
                <span className="font-mono tabular-nums text-text-2">{machines.toLocaleString()}</span>
                {` ${machines === 1 ? 'machine' : 'machines'} · `}
                <span className="font-mono tabular-nums text-text-2">{addresses.toLocaleString()}</span>
                {` ${addresses === 1 ? 'address' : 'addresses'}`}
              </>
            ) : kpis.error ? (
              // One sentence for a failed count on each list page (walk
              // 4, shell-y5).
              'soc-ai could not read the count.'
            ) : (
              // A dim bar of fixed width until the count lands, as on every
              // list header (review 2026-12-06, triage-w5).
              <PendingCount label="Counting machines" />
            )}
          </span>
        }
        note={
          // The list shows the state of the last sweep. "updated now" named
          // the time of the read beside a sweep two months old (review
          // 2026-12-05, objects-12). An old sweep, or no schedule, names the
          // time of the state.
          sweepAsOf ? (
            <span data-testid="hosts-state-of">
              State of <UtcTime iso={sweepAsOf} seconds={false} />.
              {listSweep.scheduleEnabled === false && ' Automatic sweeps are off.'}
            </span>
          ) : (
            <Freshness at={list.lastUpdated} />
          )
        }
      />

      {/* The time filter. It states its window, and each count of a row
          states its own: "in 7 days" or "at any age". The note names the
          window of Events too, which the filter does not set (HHC-13). */}
      <div data-testid="hosts-window" className="mb-3 flex flex-wrap items-center gap-2">
        <TimeRangeFilter {...page.filterProps} />
        <span className="text-meta text-faint">
          {`Findings, departures and new machines: ${page.window.label}. Waits and open leads: at any age. ${eventsWindowNote(kpis.data?.lookback_days)}`}
        </span>
      </div>
      {list.failCount >= 2 && (
        <StaleNotice since={list.lastUpdated} onRefresh={list.refetch} className="mb-3" />
      )}

      {/* The shared list toolbar. Hidden on first run. The toolbar holds the
          bulk bar and stays on screen while the operator selects rows. The
          sticky form adds no padding: a bottom pad of 4 px moved each row
          under the pointer on the first tick (review 2026-12-06,
          objects-x10). */}
      {!firstRun && (
        <div
          data-testid="hosts-toolbar"
          data-tour="hosts-toolbar"
          className={cn(
            (selecting || bulkShown) && 'sticky top-0 z-20 bg-bg shadow-[0_1px_0_rgba(0,0,0,.4)]',
          )}
        >
          {sweepOrder && state.sort === 'last_seen' && (
            <p data-testid="hosts-sort-note" className="mb-1 text-meta text-faint">
              {SWEEP_ORDER_NOTE}
            </p>
          )}
          <ListToolbar
            presetsLabel="Order"
            presets={[
              {
                id: 'attention',
                label: 'Attention order',
                title: attentionOrderTitle(page.window.label),
                active: state.sort === 'attention',
              },
            ]}
            onPreset={() => {
              // The chip applies the order. It does not turn the order round.
              update({ sort: 'attention', dir: FIRST_DIR.attention });
              views.clearActive();
            }}
            views={views.views}
            activeViewId={views.activeViewId}
            onApplyView={views.onApplyView}
            onDeleteView={views.onDeleteView}
            onSaveView={views.onSaveView}
            viewError={views.error}
            saveViewUnavailable={views.unavailable}
            // The reason sits in the hover of the disabled control: the
            // sentence stood above the first row (review 2026-12-06,
            // objects-r8).
            saveViewNoteInHover
            search={{
              value: qInput,
              onChange: (v) => {
                setQInput(v);
                views.clearActive();
              },
              placeholder: 'Search name, address, MAC, OS, role, agent',
              label: 'Search hosts',
              fitPlaceholder: true,
            }}
            selection={
              selecting
                ? {
                    count: sel.count,
                    noun: sel.count === 1 ? 'machine selected' : 'machines selected',
                    offPageCount: sel.offPageCount,
                    onClearOffPage: sel.clearOffPage,
                    onClear: sel.clear,
                    actions: (
                      <>
                        <Select
                          value={bulkField}
                          options={BULK_FIELDS}
                          label="Field to declare"
                          onChange={(v) => {
                            setBulkField(v as 'role' | 'criticality');
                            setBulkValue('');
                          }}
                        />
                        {bulkField === 'criticality' ? (
                          <Select
                            value={bulkValue}
                            options={[
                              { value: '', label: 'choose' },
                              ...CRITICALITIES.map((c) => ({ value: c, label: c })),
                            ]}
                            onChange={setBulkValue}
                            label="Criticality to declare"
                          />
                        ) : (
                          <RoleChoice
                            value={bulkValue}
                            onChange={setBulkValue}
                            vocabulary={wireRoles}
                            allowOther={false}
                            label="Role to declare"
                            title="A bulk declaration takes a role from this list. Declare a new role on the host page."
                          />
                        )}
                        <Button
                          variant="primary"
                          size="md"
                          disabled={!bulkValue.trim()}
                          loading={bulkBusy}
                          icon={<UserCheck size={14} />}
                          onClick={() => {
                            void declare();
                          }}
                          title="Declare this value on the primary address of every selected machine. Your value replaces the sweep value. The next rebuild keeps it."
                        >
                          {`Declare (${sel.count})`}
                        </Button>
                      </>
                    ),
                  }
                : undefined
            }
            trailing={
              isAdmin ? (
                <Button
                  size="md"
                  onClick={() => {
                    void rebuild();
                  }}
                  disabled={starting || running}
                  icon={<RefreshCw size={14} className={running || starting ? 'animate-spin' : ''} />}
                  title="Start a network sweep now. The sweep runs in the background because it queries hundreds of hosts."
                >
                  {running ? 'Rebuilding' : 'Rebuild now'}
                </Button>
              ) : undefined
            }
          />
          {/* The bulk result and its Undo, in the sticky bar under the
              selection. The line sat at the top of the screen, out of view
              for an operator who scrolled down to select, and a 6 s timer
              took it away (dogfood 2026-10-19, R4-D14). It stays until the
              operator closes it or a new bulk action replaces it. Undo
              does not need the selection. */}
          {bulkShown && (
            <div
              data-testid="bulk-result"
              role="status"
              className="mb-3.5 flex flex-wrap items-center gap-2 rounded-panel border border-accent-deep bg-surface-3 px-3 py-2"
            >
              <span className="min-w-0 flex-1 break-words text-body text-text-2">{bulkNote}</span>
              {lastBulk && (
                <button
                  data-testid="bulk-undo"
                  onClick={() => {
                    void undoBulk();
                  }}
                  disabled={undoBusy}
                  title="Undo the last bulk declaration. Each address gets back the value it held before. Nothing else changes."
                  className="flex items-center gap-1.5 rounded-control border border-warn/40 px-3 py-1.5 text-body font-semibold text-warn hover:bg-warn/10 disabled:opacity-60"
                >
                  {undoBusy
                    ? 'Undoing'
                    : `Undo ${lastBulk.field} "${bulkValueLabel(lastBulk.field, lastBulk.value)}" (${lastBulk.prior.length})`}
                </button>
              )}
              <button
                type="button"
                onClick={dismissBulk}
                disabled={undoBusy}
                aria-label="Close the bulk result"
                title={
                  lastBulk
                    ? 'Close this result. After you close it, you cannot undo the declaration from this page.'
                    : 'Close this result.'
                }
                className="flex flex-none items-center rounded-control p-1 text-faint hover:text-text disabled:opacity-60"
              >
                <X size={13} />
              </button>
            </div>
          )}
          {/* The search reads the whole census. The activity filter does not
              apply to it, and the screen says so while a query is set. */}
          {state.q && (
            <div data-testid="hosts-search-scope" className="-mt-1.5 mb-2 text-meta text-faint">
              Searching all hosts. The activity filter does not apply to a search.
            </div>
          )}
          {activeChips.length > 0 && (
            <div data-testid="hosts-active-filters" className="mb-2.5 flex flex-wrap items-center gap-1.5">
              {activeChips.map((c) => (
                <button
                  key={c.key}
                  type="button"
                  onClick={() => setFilter({ [c.key]: null })}
                  aria-label={`Remove the filter ${c.label}`}
                  className="flex items-center gap-1 rounded-chip border border-accent/40 bg-accent/10 px-2 py-0.5 text-meta font-semibold text-accent hover:bg-accent/20"
                >
                  {c.label}
                  <X size={11} />
                </button>
              ))}
              <button
                type="button"
                onClick={clearFilters}
                className="text-meta text-dim underline hover:text-text"
              >
                Clear filters
              </button>
            </div>
          )}
        </div>
      )}

      {/* Sweep feedback: the note from the POST and the last run's counters. */}
      {note && (
        <div className="mb-3.5 rounded-panel border border-warn/30 bg-warn/[0.06] px-3.5 py-2.5 text-body text-text-2">
          {note === 'dossier disabled' ? (
            <>
              The host dossier is off. The sweep did not run. Turn the host dossier on in{' '}
              <Link to={DOSSIER_CONFIG_HREF} className="font-semibold text-accent hover:underline">
                Settings → Host dossier
              </Link>
              .
            </>
          ) : (
            note
          )}
        </div>
      )}
      {(showSweepErrors || showSweptCounts) && (
        <div className="mb-3.5">
          {showSweepErrors && (
            <div
              data-testid="sweep-degraded"
              className={cn(
                'rounded-panel border border-warn/30 bg-warn/[0.06] px-3.5 py-2.5',
                showSweptCounts && 'mb-2',
              )}
            >
              <StatusTag color="#d29922" label="Sweep degraded" />
              <div className="mt-1 max-w-[760px] text-meta leading-[1.5] text-text-2">
                The last sweep recorded {plural(sweepErrorCount, 'error')}. The sweep did not read
                the whole network. This list is incomplete. A host that is missing below, or that
                shows old answers, may be a host the sweep could not reach.{' '}
                {sweepErrors.length > 0
                  ? 'A new sweep runs the same queries. Fix these errors first:'
                  : 'An admin can read what failed on this screen. An admin can start another sweep.'}
              </div>
              {sweepErrors.length > 0 && (
                <ul className="mt-1.5 max-w-[760px] space-y-0.5 text-meta text-dim">
                  {sweepErrors.slice(0, SHOWN_ERRORS).map((e, i) => (
                    <li key={i} className="break-words" title={e}>
                      {sweepFailureSentence(e)}
                    </li>
                  ))}
                  {sweepErrors.length > SHOWN_ERRORS && (
                    <li className="text-faint">
                      {(sweepErrors.length - SHOWN_ERRORS).toLocaleString()} more errors
                    </li>
                  )}
                </ul>
              )}
            </div>
          )}
          {showSweptCounts && (
            <div
              data-testid="sweep-run-summary"
              title="The most recent sweep wrote these counts. The summary line above gives the age of the data."
              className="text-meta text-faint"
            >
              Last sweep: {sweptCounts.join(' · ')}
            </div>
          )}
        </div>
      )}

      {/* The census of the network: counts of every machine. The tiles sat
          above the list and took the first screen (usability study
          2026-11-22, C14). The fold holds them, closed at first, and its
          head states the count of the machines. */}
      {!firstRun && (
        <details data-testid="hosts-census" data-tour="hosts-summary" className="mb-3 rounded-panel border border-border bg-surface-1">
          <summary className="cursor-pointer select-none px-4 py-2 text-body font-semibold text-text-2 hover:text-text">
            Census of the network
            {/* The head states no count: the page header and the line of
                the table state the machines, and "37 machines" showed three
                times in the first screen (review 2026-12-06, objects-r8). A
                failed count is stated once, in the page header (walk 4,
                shell-y5). */}
          </summary>
          <div className="px-4 pb-1 pt-2">
            <HostsSummary
              summary={kpis.data}
              failed={kpis.error != null}
              linkFor={censusLinkFor}
              scheduleEnabled={census.data ? census.data.schedule_enabled : null}
              searchActive={!!state.q}
              windowLabel={kpisWindowLabel}
            />
          </div>
        </details>
      )}

      {/* The disagreement queue: the single conflict surface on this screen. */}
      {!firstRun && pending > 0 && (
        <div
          data-tour="hosts-conflicts"
          className="mb-3.5 overflow-hidden rounded-panel border border-warn/30 bg-warn/[0.06]"
        >
          <div className="flex items-center gap-2.5 px-3.5 py-2.5 text-body">
            <AlertTriangle size={13} className="flex-none text-warn" />
            <button
              onClick={() => setShowConflicts((v) => !v)}
              className="flex min-w-0 flex-1 items-center gap-2.5 text-left"
            >
              <span className="min-w-0 break-words font-semibold text-text-2">
                {pending} disagreement{pending === 1 ? '' : 's'} need{pending === 1 ? 's' : ''}{' '}
                review
              </span>
              <span className="flex flex-none items-center gap-1 text-meta text-dim">
                {showConflicts ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                {showConflicts ? 'Hide' : 'Show'}
              </span>
            </button>
          </div>
          {showConflicts && (
            <div className="border-t border-border-faint">
              {(conflicts.data?.rows ?? []).map((c) => (
                <ConflictRow key={`${c.ip}:${c.field}`} c={c} />
              ))}
              {pending > (conflicts.data?.rows.length ?? 0) && (
                <div className="px-3.5 py-2 text-meta text-faint">
                  This queue shows the {conflicts.data?.rows.length} oldest disagreements. Resolve
                  these first.
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {firstRun ? (
        <Panel>
          <PanelHeader title="Hosts" />
          <EmptyState>
            <div className="mx-auto max-w-[520px]">
              {/* An empty census has several causes, and the sweep record
                  tells them apart: a sweep in flight, a sweep that died, a
                  status read that failed, and a sweep that never ran.
                  `data-sweep` says what this lead KNOWS. */}
              <div
                data-testid="hosts-empty-lead"
                data-sweep={
                  sweepInFlight
                    ? 'running'
                    : sweepDegraded
                      ? 'blind'
                      : sweepUnreadable
                        ? 'unreadable'
                        : refresh.data
                          ? 'read'
                          : 'unknown'
                }
                className="text-body leading-[1.6] text-dim"
              >
                {sweepInFlight ? (
                  'The network sweep is running now. This list fills in after the sweep finishes. The sweep reads telemetry that Security Onion already holds. The sweep sends no traffic to your network.'
                ) : sweepDegraded ? (
                  'The last sweep could not read the network. The sweep built nothing. This list is empty because the sweep failed. The network may still hold hosts.'
                ) : sweepUnreadable ? (
                  <>
                    This screen could not check the result of the last sweep. This screen cannot
                    tell you why this list is empty. A sweep that never ran leaves an empty list. A
                    sweep that failed leaves the same empty list.
                    <span className="mt-1 block font-mono text-meta text-faint">
                      {refresh.error?.message}
                    </span>
                  </>
                ) : (
                  'The network sweep has not run yet. The sweep builds this list from telemetry that Security Onion already holds. The sweep sends no traffic to your network.'
                )}
              </div>
              {isAdmin ? (
                <button
                  onClick={() => {
                    void rebuild();
                  }}
                  disabled={sweepInFlight}
                  className="mx-auto mt-3 flex items-center gap-1.5 rounded-control border border-accent bg-accent/10 px-3.5 py-1.5 text-body font-semibold text-accent hover:bg-accent/20 disabled:opacity-60"
                >
                  <RefreshCw size={12} className={sweepInFlight ? 'animate-spin' : ''} />
                  {sweepInFlight
                    ? 'Sweeping'
                    : sweepDegraded
                      ? 'Try the sweep again'
                      : sweepUnreadable
                        ? 'Run a sweep'
                        : 'Run the first sweep'}
                </button>
              ) : (
                <div className="mt-2 text-body text-faint">
                  An admin starts it from this screen. An admin can also turn on the schedule.
                </div>
              )}
              {settingsLinks && (
                <div className="mt-2">
                  <Link
                    to={DOSSIER_CONFIG_HREF}
                    className="text-body font-semibold text-accent hover:underline"
                  >
                    Turn on scheduled sweeps
                  </Link>
                </div>
              )}
            </div>
          </EmptyState>
        </Panel>
      ) : (
        <Panel>
          <PanelHeader
            title={
              <span data-testid="hosts-list-scope">
                {listScope(listData ? total : null, machines ?? null, {
                  activeOnly: state.activity === 'active' && !state.q,
                  narrowed,
                  activeMachines: activeCounts.data?.machines ?? null,
                })}
                {listData &&
                  machines != null &&
                  total < machines &&
                  state.activity === 'active' &&
                  !narrowed && (
                    <>
                      {' '}
                      <button
                        type="button"
                        data-testid="hosts-show-all-head"
                        onClick={() => setFilter({ activity: 'all' })}
                        className={SHOW_ALL_CLASS}
                      >
                        {SHOW_ALL_WORDS}
                      </button>
                    </>
                  )}
              </span>
            }
          />
          {/* No size container: the filter menus of the head are fixed to the
              window, and a container can take their place and clip them. */}
          <SidewaysScroll label="Hosts" testId="hosts-table-scroll" sizeContainer={false}>
            {/* The table keeps a width that holds each column whole. A narrow
                window scrolls the table inside its panel. */}
            <table data-testid="hosts-table" className="w-full min-w-[830px] table-fixed border-collapse text-body">
              <thead className="border-b border-border bg-surface-2 text-micro text-faint">
                <tr data-tour="hosts-columns">
                  {isAdmin && (
                    <th scope="col" data-tour="hosts-select" className="w-[38px] px-2.5 py-2 text-left">
                      <Checkbox
                        checked={sel.allVisibleSelected}
                        indeterminate={!sel.allVisibleSelected && sel.someVisibleSelected}
                        onChange={sel.toggleAll}
                        title="Select every machine on this page."
                        aria-label="Select every machine on this page"
                      />
                    </th>
                  )}
                  {columns.map((col) => (
                    <SortHeader
                      key={col.key}
                      col={col}
                      state={state}
                      onSort={onSort}
                      filter={
                        col.key === 'role' ? (
                          <HeaderFilter
                            name="Role"
                            groups={[
                              {
                                label: 'Role',
                                note: roleMenuNote(menuCounts, menuActivity),
                                value: state.role,
                                options: roleOptions(menuCounts, state.role),
                                onChange: (v) => setFilter({ role: v || null }),
                              },
                              {
                                label: 'Declaration',
                                value: state.declared,
                                options: [
                                  { value: '', label: 'any' },
                                  { value: 'yes', label: 'declared by an operator' },
                                  { value: 'no', label: 'not declared' },
                                ],
                                onChange: (v) => setFilter({ declared: v || null }),
                              },
                            ]}
                          />
                        ) : col.key === 'agent' ? (
                          <HeaderFilter
                            name="Agent"
                            groups={[
                              {
                                value: state.agent,
                                options: [
                                  { value: '', label: 'any' },
                                  { value: 'yes', label: 'with an agent', count: menuCounts?.with_agent },
                                  { value: 'no', label: 'without an agent', count: menuCounts?.without_agent },
                                ],
                                onChange: (v) => setFilter({ agent: v || null }),
                              },
                            ]}
                          />
                        ) : col.key === 'events' ? (
                          <HeaderFilter
                            name="Activity"
                            align="right"
                            groups={[
                              {
                                value: state.activity,
                                options: [
                                  { value: 'active', label: 'machines with events or open work' },
                                  { value: 'all', label: 'all machines', count: kpis.data?.machines },
                                ],
                                onChange: (v) => setFilter({ activity: v === 'all' ? 'all' : null }),
                              },
                            ]}
                          />
                        ) : col.key === 'first_seen' ? (
                          <HeaderFilter
                            name="First seen"
                            align="right"
                            groups={[
                              {
                                value: state.seen,
                                options: [
                                  { value: '', label: 'any time' },
                                  {
                                    value: 'new',
                                    label: `in the ${page.window.label}`,
                                    // The machines first seen in the window of the page.
                                    // `new_7d` counts the 7 days to now for the census
                                    // card, and an older server sends only it.
                                    count: newInWindow(menuCounts),
                                  },
                                ],
                                onChange: (v) => setFilter({ seen: v || null }),
                              },
                            ]}
                          />
                        ) : undefined
                      }
                    />
                  ))}
                </tr>
              </thead>
              <tbody>
                {list.loading && !listData ? (
                  <tr>
                    <td colSpan={columns.length + (isAdmin ? 1 : 0)}>
                      <SkeletonRows label="Loading machines" />
                    </td>
                  </tr>
                ) : list.error ? (
                  <tr>
                    <td colSpan={columns.length + (isAdmin ? 1 : 0)} className="p-3.5">
                      <ErrorState error={list.error} onRetry={list.refetch} label="the host list" />
                    </td>
                  </tr>
                ) : rows.length === 0 ? (
                  <tr>
                    <td colSpan={columns.length + (isAdmin ? 1 : 0)}>
                      <EmptyState>
                        {state.q
                          ? `No machine matches "${state.q}". The search reads every name, address, MAC, OS, role and agent name.`
                          : 'No machines match the current filters. Change a filter to see more machines.'}
                      </EmptyState>
                    </td>
                  </tr>
                ) : (
                  rows.map((row, i) => (
                    <MachineTableRow
                      key={row.key}
                      workColumn={workColumn}
                      tourAnchor={i === 0 ? 'hosts-row' : undefined}
                      row={row}
                      selectable={isAdmin}
                      selected={sel.isSelected(row.primary_ip)}
                      onToggle={() => sel.toggle(row.primary_ip)}
                      onOpen={saveScroll}
                      linkState={linkState}
                      sweep={listSweep}
                      lastEvent={liveLastEvent(row, lastEvents.data?.events)}
                      sortedOnShown={sortedOnShown}
                      windowWords={page.window.label}
                    />
                  ))
                )}
              </tbody>
            </table>
          </SidewaysScroll>

          {listData && !list.error && rows.length > 0 && (
            <Pager
              from={shownFrom}
              to={shownTo}
              total={total}
              page={state.page}
              onPage={(page) => update({ page })}
            />
          )}

          {/* The note of a list that hides a quiet machine: it is hidden, not
              gone, and the way back is one click. Not while a search is set:
              the search reads every machine. */}
          {!(list.loading && !listData) && !list.error && hidesQuiet && (
            <div className="px-4 pb-2.5 pt-1 text-meta text-faint">
              This list hides quiet machines. A quiet machine has no events, no open lead, no campaign and no true positive that waits.{' '}
              {/* The look of "Show all." in the head: one action, one look
                  (walk 2026-12-06, objects-w10). */}
              <button
                type="button"
                data-testid="hosts-show-all-foot"
                className={SHOW_ALL_CLASS}
                onClick={() => setFilter({ activity: 'all' })}
              >
                {SHOW_ALL_WORDS}
              </button>
            </div>
          )}
        </Panel>
      )}
      <details data-testid="hosts-about" className="mt-6 text-meta text-dim">
        <summary className="cursor-pointer select-none transition-colors duration-120 ease-out hover:text-text">
          About this list
        </summary>
        <p className="mt-1.5 max-w-[80ch]">
          One row is one machine. A machine holds every address that soc-ai ties to one device. You can declare
          your own answers. Your declaration replaces the sweep answer.
        </p>
      </details>
    </div>
  );
}
