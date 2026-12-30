// ---------------------------------------------------------------------------
// The Hosts list state, in the URL.
//
// The list kept its search, filters, sort and page in component memory, so
// Back, reload and the host page breadcrumb all landed on a reset list
// (dogfood 2026-10-02, U2). The URL now holds every one of them. This module
// owns the URL shape, so the list, the summary cards and the machine page
// breadcrumb read and write one spelling.
//
// Defaults stay out of the URL: `/hosts` is the landing list, and a link
// that names only the filter it applies stays short.
// ---------------------------------------------------------------------------

import type { MachineQuery } from './api';
import type { MachineSortKey, SortDir } from './types';
import type { ScrollPlace } from './pageScroll';

export const HOSTS_PAGE_SIZE = 50;

export const MACHINE_SORT_KEYS: readonly MachineSortKey[] = [
  'name',
  'address',
  'role',
  'agent',
  'events',
  'first_seen',
  'last_seen',
  'findings',
  'attention',
];

/** The default order: the work on a machine first. True positives that
 *  wait, then open leads, then a campaign that waits, then departures in 7
 *  days, then each other campaign. The list opened in the order of the last
 *  seen time, and it did not lead to the machines that need attention
 *  (usability study 2026-11-22, C14; the campaign, E-25). */
export const DEFAULT_MACHINE_SORT: MachineSortKey = 'attention';

/** The first direction a header click applies. Names and addresses read A to
 *  Z; counts and times read biggest and newest first. */
export const FIRST_DIR: Record<MachineSortKey, SortDir> = {
  name: 'asc',
  address: 'asc',
  role: 'asc',
  agent: 'asc',
  events: 'desc',
  first_seen: 'desc',
  last_seen: 'desc',
  findings: 'desc',
  attention: 'desc',
};

/** The sort keys with one direction. The server keeps a machine with no work
 *  last in both directions, so the attention order read ascending put the
 *  open leads first, then the true positives, then no work. That was no
 *  reverse of the attention order (walk O12). */
const ONE_DIRECTION: ReadonlySet<MachineSortKey> = new Set(['attention']);

/** The direction a header click applies: the first direction of a new key,
 *  the other direction of the key in force. A key with one direction keeps it. */
export function nextSortDir(state: Pick<HostsListState, 'sort' | 'dir'>, key: MachineSortKey): SortDir {
  if (state.sort !== key || ONE_DIRECTION.has(key)) return FIRST_DIR[key];
  return state.dir === 'asc' ? 'desc' : 'asc';
}

export interface HostsListState {
  q: string;
  sort: MachineSortKey;
  dir: SortDir;
  /** A role slug, `unknown`, `low_confidence`, `stale`, or '' for any. */
  role: string;
  agent: '' | 'yes' | 'no';
  activity: 'active' | 'all';
  seen: '' | 'new';
  declared: '' | 'yes' | 'no';
  /** `attention`: no clean build, or a clean build past the staleness window.
   *  `stale`: the second part. `broken`: the first part. Each is a filter on
   *  the machine list, so a summary card lists the rows it counts. */
  health: '' | 'attention' | 'stale' | 'broken';
  /** `yes`: an operator declaration and the sweep disagree. */
  conflict: '' | 'yes';
  /** 1-based. */
  page: number;
}

const HEALTH_VALUES = ['attention', 'stale', 'broken'] as const;

/** The sort key that a URL names. A key that the API would refuse reads as
 *  the default. The findings key reads as the attention order: the Work cell
 *  shows the counts of that order, and no header carries the findings key. An
 *  older address with that key sorted on the true positives of 7 days, a
 *  count that no cell showed (review V4). The server keeps the key. */
function readSort(raw: string | null): MachineSortKey {
  if (raw === 'findings') return 'attention';
  return raw && MACHINE_SORT_KEYS.includes(raw as MachineSortKey) ? (raw as MachineSortKey) : DEFAULT_MACHINE_SORT;
}

/** The list state the URL names. A value the API would refuse reads as the
 *  default, so a hand-edited link cannot put the list into an error. */
export function readListState(params: URLSearchParams): HostsListState {
  const sort = readSort(params.get('sort'));
  const dirRaw = params.get('dir');
  const dir: SortDir =
    !ONE_DIRECTION.has(sort) && (dirRaw === 'asc' || dirRaw === 'desc') ? dirRaw : FIRST_DIR[sort];
  const agent = params.get('agent');
  const declared = params.get('declared');
  const health = params.get('health');
  const page = Number.parseInt(params.get('page') ?? '', 10);
  return {
    q: (params.get('q') ?? '').trim(),
    sort,
    dir,
    role: (params.get('role') ?? '').trim(),
    agent: agent === 'yes' || agent === 'no' ? agent : '',
    activity: params.get('activity') === 'all' ? 'all' : 'active',
    seen: params.get('seen') === 'new' ? 'new' : '',
    declared: declared === 'yes' || declared === 'no' ? declared : '',
    health: (HEALTH_VALUES as readonly string[]).includes(health ?? '')
      ? (health as HostsListState['health'])
      : '',
    conflict: params.get('conflict') === 'yes' ? 'yes' : '',
    page: Number.isFinite(page) && page > 1 ? page : 1,
  };
}

/** The keys this module owns. Another param (`conflicts`, the queue the
 *  Dashboard nudge opens) passes through a write untouched. */
const OWNED = [
  'q',
  'sort',
  'dir',
  'role',
  'agent',
  'activity',
  'seen',
  'declared',
  'health',
  'conflict',
  'page',
];

/**
 * Apply a patch to the list URL. A patch that changes anything but `page`
 * resets the page to 1 in the same write, so a new search or filter is one
 * request. A null or empty value removes the key.
 */
export function patchListParams(
  prev: URLSearchParams,
  patch: Partial<Record<keyof HostsListState, string | number | null>>,
): URLSearchParams {
  const next = new URLSearchParams(prev);
  for (const [key, value] of Object.entries(patch)) {
    if (!OWNED.includes(key)) continue;
    if (value == null || value === '') next.delete(key);
    else next.set(key, String(value));
  }
  const pageOnly = Object.keys(patch).every((k) => k === 'page');
  if (!pageOnly) next.delete('page');
  // Defaults stay out of the URL.
  if (next.get('page') === '1') next.delete('page');
  if (next.get('activity') === 'active') next.delete('activity');
  const sort = readSort(next.get('sort'));
  if (next.get('dir') === FIRST_DIR[sort] || ONE_DIRECTION.has(sort)) next.delete('dir');
  if (sort === DEFAULT_MACHINE_SORT) next.delete('sort');
  return next;
}

/** A list link that applies these filters over the default list. */
export function listHref(patch: Partial<Record<keyof HostsListState, string | null>>): string {
  const qs = patchListParams(new URLSearchParams(), patch).toString();
  return qs ? `/hosts?${qs}` : '/hosts';
}

/** The API query for this list state. */
export function machineQuery(state: HostsListState): MachineQuery {
  return {
    q: state.q || undefined,
    sort: state.sort,
    dir: state.dir,
    role: state.role || undefined,
    agent: state.agent || undefined,
    activity: state.activity,
    seen: state.seen || undefined,
    declared: state.declared || undefined,
    health: state.health || undefined,
    conflict: state.conflict || undefined,
    limit: HOSTS_PAGE_SIZE,
    offset: (state.page - 1) * HOSTS_PAGE_SIZE,
  };
}

/** The path a machine page lives at. The key carries a colon, so the segment
 *  is percent-encoded. */
export function machineHref(key: string): string {
  return `/hosts/${encodeURIComponent(key)}`;
}

// ---- the way back -----------------------------------------------------------

/** Router state the list hands a machine page. `fromList` is the list URL,
 *  so the breadcrumb knows the previous history entry is the list. */
export interface HostsLocationState {
  fromList?: string;
  /** The campaign page that opened the host page: its address with the open
   *  folds, and its name. The crumb of the host page names it (review
   *  2026-12-05, objects-5). */
  fromCampaign?: { to: string; label: string };
}

/** The router state of a link from a campaign page to a host page, or
 *  undefined when the page is no campaign page. */
export function fromCampaignState(pathname: string, search: string): HostsLocationState | undefined {
  const m = pathname.match(/\/campaigns\/(\d+)\/?$/);
  if (m) return { fromCampaign: { to: `${pathname}${search}`, label: `Campaign ${m[1]}` } };
  // A party link of a Campaigns row. The host page read "Hosts" and went to
  // the Hosts list (walk 4, objects-y2).
  if (/\/campaigns\/?$/.test(pathname)) return { fromCampaign: { to: `${pathname}${search}`, label: 'Campaigns' } };
  return undefined;
}

const URL_KEY = 'soc-ai:hosts-list:url';
const SCROLL_KEY = 'soc-ai:hosts-list:scroll';

function store(): Storage | null {
  try {
    return typeof sessionStorage === 'undefined' ? null : sessionStorage;
  } catch {
    return null;
  }
}

/** Remember the list URL. The breadcrumb returns here when the history has
 *  no list entry to go back to. */
export function rememberListUrl(search: string): void {
  try {
    store()?.setItem(URL_KEY, `/hosts${search}`);
  } catch {
    /* storage blocked: the breadcrumb falls back to /hosts */
  }
}

export function listUrlToReturnTo(): string {
  try {
    const url = store()?.getItem(URL_KEY);
    return url && url.startsWith('/hosts') && !url.startsWith('/hosts/') ? url : '/hosts';
  } catch {
    return '/hosts';
  }
}

/** Remember how far down the list the operator scrolled, for this URL. */
export function rememberListScroll(search: string, top: number): void {
  try {
    store()?.setItem(SCROLL_KEY, JSON.stringify({ search, top }));
  } catch {
    /* storage blocked */
  }
}

/** The scroll position saved for exactly this list URL, or null. */
export function savedListScroll(search: string): number | null {
  try {
    const raw = store()?.getItem(SCROLL_KEY);
    if (!raw) return null;
    const saved = JSON.parse(raw) as { search?: unknown; top?: unknown };
    return saved.search === search && typeof saved.top === 'number' ? saved.top : null;
  } catch {
    return null;
  }
}

/** The place of the list for the scroll hook of every page
 *  (lib/pageScroll.ts). The list keeps one place, for the URL it held. */
export function hostsListPlace(search: string): ScrollPlace {
  return {
    id: `${SCROLL_KEY}${search}`,
    read: () => savedListScroll(search),
    write: (top) => rememberListScroll(search, top),
  };
}

// ---- the age of a row -------------------------------------------------------

/** An agent report older than this marks a list row stale. */
export const AGENT_STALE_HOURS = 24;

/** What the list knows about the sweep its rows come from. */
export interface ListSweep {
  /** Whether sweeps run on a schedule. null when the screen does not know. */
  scheduleEnabled: boolean | null;
  /** The age of the newest sweep in hours, from the summary. null when no
   *  sweep is on record or the summary is not read. */
  staleHours: number | null;
}

/**
 * The tooltip of the stale marker on one row, or null for no marker.
 *
 * The list reads the agent state and the last-seen time from the last sweep.
 * With the schedule off, the range listed an agent as last seen "3d ago"
 * while its machine page read live activity from 52 minutes before. The
 * marker says the row is old and why.
 */
export function agentStaleTitle(
  lastReport: string | null | undefined,
  sweep: ListSweep,
  now: number = Date.now(),
): string | null {
  if (!lastReport) return null;
  const at = Date.parse(lastReport);
  if (!Number.isFinite(at)) return null;
  const hours = (now - at) / 3_600_000;
  if (hours <= AGENT_STALE_HOURS) return null;
  const parts = [
    `The agent last reported ${Math.floor(hours)} h ago.`,
    'The list shows the state at the last sweep.',
  ];
  if (sweep.scheduleEnabled === false) parts.push('Automatic sweeps are off.');
  parts.push(
    sweep.staleHours != null
      ? `The last sweep ran ${Math.round(sweep.staleHours)} h ago.`
      : 'The time of the last sweep is not known.',
  );
  parts.push('The machine page shows live activity.');
  return parts.join(' ');
}
