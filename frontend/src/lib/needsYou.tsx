import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';

import { emitNeedsYouChanged, getNeedsYouCount, onNeedsYouChanged, type NeedsYouCount } from './api';

// ---------------------------------------------------------------------------
// The needs-you count, read once for the whole shell.
//
// The Dashboard tile, the sidebar badges and the bell state one number. Each
// surface used to count its own part: the Dashboard said "queue clear" while
// 11 leads waited, and the bell said "None need attention". One provider reads
// GET /needs-you and every surface reads the provider, so the three cannot
// state different numbers.
// ---------------------------------------------------------------------------

/** How often the count is read again. A write in the console reads it at once
 *  through onNeedsYouChanged. */
export const NEEDS_YOU_POLL_MS = 60_000;

export interface NeedsYouState {
  /** The last good answer. Null until the first read lands. */
  data: NeedsYouCount | null;
  /** True after a read failed, until the next read lands. */
  failed: boolean;
  /** Read the count again now. */
  refetch: () => void;
  /** When the last good answer landed, in epoch ms. Dismiss all marks the
   *  shadow hits read up to the moment the count it shows was read. */
  loadedAt?: number | null;
  /** Move one part of the count at once, before the next read lands: -1 for
   *  an item that the analyst decided on a page, +1 for its undo. Absent on
   *  a test double. */
  mark?: (part: MarkPart, delta: 1 | -1) => void;
}

/** The parts of the count that one item of the Needs you list moves. The
 *  alert groups are no such part: their item counts the groups. */
export type MarkPart = 'campaigns' | 'investigations_waiting' | 'leads_needing_decision' | 'rules_waiting';

/** One move of the count that no read holds yet. `epoch` is the number of
 *  the changes of the count that the console knew at the move. */
interface CountMark {
  part: MarkPart;
  delta: 1 | -1;
  epoch: number;
}

const THREAT_PARTS: ReadonlySet<MarkPart> = new Set(['campaigns', 'investigations_waiting', 'leads_needing_decision']);

/** The count with the moves that no read holds yet. Each move changes its
 *  part, the sum and the threat or the housekeeping part of the sum. A part
 *  that the server could not read stays unknown, and no number goes below 0. */
export function withMarks(data: NeedsYouCount, marks: ReadonlyArray<Pick<CountMark, 'part' | 'delta'>>): NeedsYouCount {
  if (marks.length === 0) return data;
  const out: NeedsYouCount = { ...data };
  const add = (n: number | null | undefined, d: number) => (typeof n === 'number' ? Math.max(0, n + d) : n);
  for (const { part, delta } of marks) {
    if (typeof out[part] !== 'number') continue;
    out[part] = add(out[part], delta) as number;
    out.decisions = add(out.decisions, delta) as number | undefined;
    if (THREAT_PARTS.has(part)) out.threat_decisions = add(out.threat_decisions, delta) as number | undefined;
    else out.housekeeping_decisions = add(out.housekeeping_decisions, delta) as number | undefined;
  }
  return out;
}

const Ctx = createContext<NeedsYouState | null>(null);

function useNeedsYouPoll(enabled: boolean): NeedsYouState {
  const [read, setRead] = useState<{ data: NeedsYouCount; epoch: number } | null>(null);
  const [loadedAt, setLoadedAt] = useState<number | null>(null);
  const [failed, setFailed] = useState(false);
  const [nonce, setNonce] = useState(0);
  const refetch = useCallback(() => setNonce((n) => n + 1), []);
  // The decide loop of Needs you moved the row at the press, and the
  // sidebar, the bell, the header and the type filters kept the old count
  // for the 1 to 3 s of the read (findings queue-20 and rq-4). A page now
  // marks each decided item, and every surface states the count with the
  // mark. Each write in the console announces a change (onNeedsYouChanged)
  // after the server stored it, and the read that the change starts holds
  // the write. A mark ends when a read that started at its change, or
  // later, lands. A read that started before the write does not end it.
  const epoch = useRef(0);
  const [marks, setMarks] = useState<readonly CountMark[]>([]);
  const mark = useCallback((part: MarkPart, delta: 1 | -1) => {
    // The epoch of the call. React can run the updater after a later change
    // of the count: a mark of a Dismiss then took the epoch of its Undo, and
    // the two marks cancelled each other on the header and the type filters.
    const at = epoch.current;
    setMarks((cur) => [...cur, { part, delta, epoch: at }]);
  }, []);

  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    const readNow = () => {
      const at = epoch.current;
      return getNeedsYouCount()
        .then((answer) => {
          if (!alive) return;
          setRead((cur) => (cur && cur.epoch > at ? cur : { data: answer, epoch: at }));
          setMarks((cur) => (cur.some((m) => m.epoch <= at) ? cur.filter((m) => m.epoch > at) : cur));
          setLoadedAt(Date.now());
          setFailed(false);
        })
        .catch(() => {
          if (alive) setFailed(true);
        });
    };
    void readNow();
    // A parked tab does not poll. It reads once when it is visible again.
    const timer = window.setInterval(() => {
      if (!document.hidden) void readNow();
    }, NEEDS_YOU_POLL_MS);
    const onVisible = () => {
      if (!document.hidden) void readNow();
    };
    document.addEventListener('visibilitychange', onVisible);
    const stop = onNeedsYouChanged(() => {
      epoch.current += 1;
      void readNow();
    });
    return () => {
      alive = false;
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
      stop();
    };
  }, [enabled, nonce]);

  // A mark that the landed read already holds moves nothing: the read
  // started at the change of the mark, or later. An undo can mark after the
  // read of its change landed, and the count then showed one too many.
  const data = useMemo(
    () => (read ? withMarks(read.data, marks.filter((m) => m.epoch > read.epoch)) : null),
    [read, marks],
  );
  return { data, failed, refetch, loadedAt, mark };
}

/** One read of the count for every surface below it. `enabled` holds the read
 *  until the session is known, so a signed-out visit sends no request. */
export function NeedsYouProvider({ enabled, children }: { enabled: boolean; children: ReactNode }) {
  const state = useNeedsYouPoll(enabled);
  return <Ctx.Provider value={state}>{children}</Ctx.Provider>;
}

/** The shared count. A surface mounted outside the provider reads its own. */
export function useNeedsYouCount(): NeedsYouState {
  const shared = useContext(Ctx);
  const own = useNeedsYouPoll(shared === null);
  return shared ?? own;
}

export type PartKey =
  | 'campaigns'
  | 'investigations_waiting'
  | 'leads_needing_decision'
  | 'unread_shadow_hits'
  | 'untriaged_groups'
  | 'needs_more_info'
  | 'pending_actions'
  | 'rules_waiting';

/** The parts of the count that wait on a decision, each decision once, in the
 *  order of the lines. An unread shadow hit is review work: one press of
 *  Dismiss all reads every hit. "Needs you 280" held 233 hits in red
 *  (production review 2026-11-12, ui-core 4). `needs_more_info` and
 *  `pending_actions` are the detail of `investigations_waiting` and no part:
 *  the actions part counted each action, so one investigation with two
 *  actions counted twice, and the number did not match the Needs you page. */
export const DECISION_PART_KEYS: ReadonlyArray<PartKey> = [
  'campaigns',
  'investigations_waiting',
  'leads_needing_decision',
  'untriaged_groups',
  'rules_waiting',
];

/** The parts an older server summed. It sends no `investigations_waiting`. */
const OLDER_DECISION_PART_KEYS: ReadonlyArray<PartKey> = [
  'campaigns',
  'leads_needing_decision',
  'untriaged_groups',
  'needs_more_info',
  'pending_actions',
];

function decisionKeys(data: NeedsYouCount): ReadonlyArray<PartKey> {
  return data.investigations_waiting === undefined ? OLDER_DECISION_PART_KEYS : DECISION_PART_KEYS;
}

/** The decision count: the number every surface states. The server sums it
 *  (`decisions`). An older server sends no such field, and the console sums
 *  the parts of that server. */
export function decisionCount(data: NeedsYouCount): number {
  if (typeof data.decisions === 'number') return data.decisions;
  return decisionKeys(data).reduce((sum, key) => sum + (data[key] ?? 0), 0);
}

/** Read the count and every list of Needs you again. A press of one row,
 *  such as the row button of a rule, calls it. The bulk bar announces the
 *  same change itself when a press or its undo ends. */
export function refreshNeedsYou(): void {
  emitNeedsYouChanged();
}

/** The parts of the threat decisions: the red number (bulk plan, decision
 *  41). The rules and the alert groups are housekeeping, in a neutral badge. */
const THREAT_PART_KEYS: ReadonlyArray<PartKey> = ['campaigns', 'investigations_waiting', 'leads_needing_decision'];

/** The threat decisions: the red number of the sidebar and of the top bar.
 *  The server sums it (`threat_decisions`). An older server sends none, and
 *  the console then states every decision, as before. */
export function threatDecisionCount(data: NeedsYouCount): number {
  if (typeof data.threat_decisions === 'number') return data.threat_decisions;
  return decisionCount(data);
}

/** True when a part of the threat decisions could not be read, or when more
 *  investigations can wait than soc-ai read: the red number is then a floor. */
export function threatDecisionFloor(data: NeedsYouCount): boolean {
  if (typeof data.threat_decisions !== 'number') return decisionFloor(data);
  return investigationsFloor(data) || data.unknown.some((key) => (THREAT_PART_KEYS as ReadonlyArray<string>).includes(key));
}

/** True when a part of the number could not be read: the count is then a
 *  floor. A failed read of a detail of the number is no floor. The alert
 *  part is also a floor when the alert read stopped at the group limit of
 *  the grid. The bell line stated "200+ alert groups", and the badges stated
 *  the sum with no "+" (review 2026-11-23, Y3). */
export function decisionFloor(data: NeedsYouCount): boolean {
  const keys = decisionKeys(data) as ReadonlyArray<string>;
  return data.unknown.some((key) => keys.includes(key)) || alertGroupFloor(data) || investigationsFloor(data);
}

/** True when the count of the investigations that wait is a floor: soc-ai reads
 *  a limited number of true positives, and more can wait. */
export function investigationsFloor(data: NeedsYouCount | null): boolean {
  return data?.investigations_floor === true && typeof data.investigations_waiting === 'number';
}

/** True when the count of the alert groups is a floor: the grid stopped at
 *  its group limit. False when the alert read failed: that count is unknown. */
export function alertGroupFloor(data: NeedsYouCount | null): boolean {
  return data?.alert_floor === true && typeof data.untriaged_groups === 'number';
}

/** True when the count of the alert groups can be too low: the grid stopped at
 *  its group limit, or it left a part out of the read. The Alerts badge and
 *  the alert line of the bell then print a "+". The Needs you page names the
 *  group limit from `alert_floor` alone, so alertGroupFloor stays apart
 *  (dogfood 2026-12-25, AL-34). */
export function alertCountLow(data: NeedsYouCount | null): boolean {
  return alertGroupFloor(data) || (data?.alert_incomplete === true && typeof data.untriaged_groups === 'number');
}

/** The Campaigns badge: the active campaigns with no decision. Null when the
 *  server could not read them. An older server sends no part, and the badge
 *  then shows nothing, never an unknown mark. */
export function campaignsWaiting(data: NeedsYouCount | null): number | null {
  if (!data) return null;
  return data.campaigns === undefined ? 0 : data.campaigns;
}

/** The review count: the unread shadow hits, or null when they were not read. */
export function reviewCount(data: NeedsYouCount): number | null {
  const value = data.review !== undefined ? data.review : data.unread_shadow_hits;
  return value === undefined ? 0 : value;
}

/** The investigations that wait: the Investigations badge and the line of the
 *  tile and the bell. An older server sends no such count, and the console
 *  then sums the two parts that server counted. */
export function investigationsWaiting(data: NeedsYouCount | null): number | null {
  if (!data) return null;
  if (data.investigations_waiting !== undefined) return data.investigations_waiting;
  return needsYouPart(data, 'needs_more_info', 'pending_actions');
}

/** The caption of the number on the Dashboard tile: "The sum of the 3
 *  decision lines below. Each line states its scope." The tile read "113 ·
 *  The sum of the decision lines below." over four lines, and the fourth, the
 *  review of shadow hits, is not in the sum (usability study 2026-11-22, A2).
 *  The number of the lines tells which lines add up. */
export function decisionSumWords(lines: number): string {
  return lines === 1
    ? 'The count of the decision line below. The line states its scope.'
    : `The sum of the ${lines.toLocaleString()} decision lines below. Each line states its scope.`;
}

/** The caption over the review line in the tile and in the bell panel. The
 *  review line is set apart under it. */
export const REVIEW_APART = 'Shadow hits are not in the sum.';

/** "236 shadow hits to review": the words of the review count. */
export function reviewText(n: number): string {
  return `${n.toLocaleString()} shadow ${n === 1 ? 'hit' : 'hits'} to review`;
}

/** The sum of some parts of the count, or null when one of them is unknown. */
export function needsYouPart(data: NeedsYouCount | null, ...keys: PartKey[]): number | null {
  if (!data) return null;
  let sum = 0;
  for (const key of keys) {
    const value = data[key];
    if (typeof value !== 'number') return null;
    sum += value;
  }
  return sum;
}

/** The page that lists every decision that waits, one item each. */
export const NEEDS_YOU_PAGE = '/needs-you';

/** The types of the Needs you list that a link can filter on. */
export type NeedsYouFilter = 'campaign' | 'investigation' | 'lead' | 'alerts' | 'rule';

/** The Needs you page with a type filter. Each line of the Dashboard tile and
 *  of the bell opens it, so a line opens the one list and no other
 *  (dogfood 2026-11-17, NY4). */
export function needsYouTypeLink(type: NeedsYouFilter): string {
  return `${NEEDS_YOU_PAGE}?type=${type}`;
}

/** The page of each part that lists it with its own filter. A line of
 *  a decision part opens the Needs you page (needsYouPartLink). The
 *  review of shadow hits opens `shadowHits`. */
export function needsYouLinks(data: NeedsYouCount | null) {
  const alertWindow = data?.alert_window ?? '7d';
  const verdictWindow = data?.verdict_window ?? '30d';
  return {
    // The campaigns list with the filter "Waits on you": the campaigns the
    // part counts.
    campaigns: '/campaigns?decision=waits',
    leads: '/hunts?leads=needs_decision#leads',
    shadowHits: '/hunts?tab=analytics&hits=unread#analytic-hits',
    untriaged: `/alerts?range=${alertWindow}&verdict=untriaged`,
    needsMoreInfo: `/investigations?range=${verdictWindow}&verdict=needs_more_info`,
    // The runs with a pending action, by the rule of the count. The line
    // opened every true positive, and the list did not match the number.
    pendingActions: `/investigations?range=${verdictWindow}&actions=pending`,
    // The Needs you view of the list: the runs the Investigations badge
    // counts, over the same window.
    investigations: `/investigations?view=needs_you&range=${verdictWindow}`,
  };
}

/** The filter of the Needs you page that holds each decision part. The two
 *  details of the investigations open the investigations. */
const PART_FILTER: Partial<Record<PartKey, NeedsYouFilter>> = {
  campaigns: 'campaign',
  investigations_waiting: 'investigation',
  leads_needing_decision: 'lead',
  untriaged_groups: 'alerts',
  rules_waiting: 'rule',
  needs_more_info: 'investigation',
  pending_actions: 'investigation',
};

/** The list that the count of one part opens (QU3). Each decision
 *  line of the bell opens the Needs you page
 *  with the type filter of the part, so one count opens one list (usability
 *  study 2026-11-22, A3). A count in the sidebar is text of its entry and no
 *  link (panel 1.6.2, O13). The unread shadow hits are review work and no
 *  decision: their count keeps the Hunts page. */
export function needsYouPartLink(key: PartKey, data: NeedsYouCount | null): string {
  const filter = PART_FILTER[key];
  return filter ? needsYouTypeLink(filter) : needsYouLinks(data).shadowHits;
}

/** One part of the count as the bell panel says it. */
export interface NeedsYouLine {
  key: PartKey;
  /** The part, or null when the server could not read it. */
  count: number | null;
  /** The count and its noun: "300 shadow hits". */
  text: string;
  /** What the count covers, in words: "all unread", "last 7 days". */
  scope: string;
  /** What to say when the server could not read the part. */
  unknown: string;
  /** The list that holds the part: the Needs you page with the type filter
   *  of the part. The review line opens the shadow hits. */
  to: string;
}

/** The scope words of a part with no window. */
export const ANY_AGE = 'at any age';

/** A range word ("7d") as a scope: "last 7 days". The window "all" has no
 *  limit: an item stays until a person decides it, so it reads "at any age". */
export function scopeOfWindow(range: string): string {
  if (range === 'all') return ANY_AGE;
  const m = range.match(/^(\d+)([mhd])$/);
  if (!m) return `last ${range}`;
  const n = Number(m[1]);
  const unit = m[2] === 'm' ? 'minute' : m[2] === 'h' ? 'hour' : 'day';
  return `last ${n} ${unit}${n === 1 ? '' : 's'}`;
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

/**
 * Every decision part of the needs-you count that is not zero, with its scope
 * in words: the campaigns, the investigations, the leads and the alert groups.
 *
 * The bell panel listed 12 shadow hits under a count of 309 (production
 * 2026-10-14). These lines add up to the decision count, so the panel accounts
 * for every unit of it. A part the server could not read keeps its line with
 * `count` null, as the "+" of the count does.
 * The backlog parts keep their whole scope, and the scope is said: the leads
 * have no window, the other parts have the window the count uses. The unread
 * shadow hits are not a decision. needsYouReviewLine states them apart.
 *
 * One line states the investigations that wait, each investigation once. Two
 * lines said "verdicts need more info" and "recommended actions wait", and
 * the second counted actions: an investigation with two actions counted
 * twice, and the lines did not add up to the Needs you page.
 *
 * The Dashboard tile and the bell both read these lines.
 */
export function needsYouLines(data: NeedsYouCount | null): NeedsYouLine[] {
  return allNeedsYouLines(data).filter((line) => line.key !== 'unread_shadow_hits');
}

/** The review line: the unread shadow hits, or null when none is unread. A
 *  failed read keeps the line with `count` null. */
export function needsYouReviewLine(data: NeedsYouCount | null): NeedsYouLine | null {
  if (!data) return null;
  const count = reviewCount(data);
  if (count === 0) return null;
  return {
    key: 'unread_shadow_hits',
    count,
    text: count === null ? '' : reviewText(count),
    scope: 'all unread',
    unknown: 'Could not count the shadow hits.',
    to: needsYouPartLink('unread_shadow_hits', data),
  };
}

function allNeedsYouLines(data: NeedsYouCount | null): NeedsYouLine[] {
  if (!data) return [];
  const links = needsYouLinks(data);
  // The defaults of needsYouLinks: an older server sends no window.
  const alerts = scopeOfWindow(data.alert_window ?? '7d');
  const verdicts = scopeOfWindow(data.verdict_window ?? '30d');
  const lines: NeedsYouLine[] = [
    // The campaign is the unit of work, so its line comes first. An older
    // server sends no part, and the line then does not show.
    ...(data.campaigns === undefined
      ? []
      : [
          {
            key: 'campaigns' as const,
            count: data.campaigns,
            text: '',
            scope: ANY_AGE,
            unknown: 'Could not count the campaigns.',
            to: links.campaigns,
          },
        ]),
    {
      key: 'investigations_waiting',
      count: investigationsWaiting(data),
      text: '',
      scope: verdicts,
      unknown: 'Could not count the investigations that wait.',
      to: links.investigations,
    },
    {
      key: 'leads_needing_decision',
      count: data.leads_needing_decision,
      text: '',
      scope: ANY_AGE,
      unknown: 'Could not count the leads.',
      to: links.leads,
    },
    // The rules with open false positives, after the leads and before the
    // alert groups: the order of the list. An older server sends no part,
    // and the line then does not show.
    ...(data.rules_waiting === undefined
      ? []
      : [
          {
            key: 'rules_waiting' as const,
            count: data.rules_waiting,
            text: '',
            scope: ANY_AGE,
            unknown: 'Could not count the rules with open false positives.',
            to: needsYouTypeLink('rule'),
          },
        ]),
    {
      key: 'unread_shadow_hits',
      count: data.unread_shadow_hits,
      text: '',
      scope: 'all unread',
      unknown: 'Could not count the shadow hits.',
      to: links.shadowHits,
    },
    {
      key: 'untriaged_groups',
      count: data.untriaged_groups,
      text: '',
      scope: alerts,
      unknown: 'Could not count the alert groups. The grid did not answer.',
      to: links.untriaged,
    },
  ];
  return lines
    .filter((line) => line.count === null || line.count > 0)
    .map((line) => {
      // A decision part opens the one list. The shadow hits are review work
      // and no item of it: their line keeps the Hunts page.
      return {
        ...line,
        to: needsYouPartLink(line.key, data),
        text: line.count === null ? '' : lineText(line.key, line.count, alertCountLow(data), investigationsFloor(data)),
      };
    });
}

function lineText(key: PartKey, n: number, alertsLow: boolean, investigationsLow: boolean): string {
  switch (key) {
    case 'campaigns':
      return `${n} ${plural(n, 'campaign waits', 'campaigns wait')} on your decision`;
    case 'investigations_waiting':
      return `${investigationsLow ? 'At least ' : ''}${n} ${plural(n, 'investigation waits', 'investigations wait')} on your decision`;
    case 'leads_needing_decision':
      return `${n} ${plural(n, 'lead waits', 'leads wait')} on a decision`;
    case 'unread_shadow_hits':
      return reviewText(n);
    case 'untriaged_groups':
      return `${n}${alertsLow ? '+' : ''} ${plural(n, 'alert group has', 'alert groups have')} no verdict`;
    case 'needs_more_info':
      return `${n} ${plural(n, 'verdict needs', 'verdicts need')} more info`;
    case 'pending_actions':
      return `${n} recommended ${plural(n, 'action waits', 'actions wait')} on you`;
    case 'rules_waiting':
      return `${n} ${plural(n, 'rule waits', 'rules wait')} on your decision`;
  }
}

/** The rules with open false positives: the chip of the Needs you page. An
 *  older server sends no part, and the chip then shows no count. */
export function rulesWaiting(data: NeedsYouCount | null): number | null {
  if (!data || data.rules_waiting === undefined) return null;
  return data.rules_waiting;
}
