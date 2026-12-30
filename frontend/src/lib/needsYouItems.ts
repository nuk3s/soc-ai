// ---------------------------------------------------------------------------
// The Needs you list: one list the analyst works from top to bottom.
//
// The server sends the items of this week first, then the older items
// (soc_ai/api/webui/needs_you_facts.py, order_key, QU2). The page shows two
// parts, threat decisions and housekeeping, and in each part the two age
// groups. Inside an age group the threat decisions sort by severity, impact,
// true positives first, then the newest event. The leads come last, because
// they hold no severity (plan 1.7.0-rc2, P-05). In the housekeeping the rules
// come before the alert groups. The rules sort by the count with checked
// evidence, then by the newest event. The page keeps that order: one rule for
// the order, on the server.
// The list was the oldest first, and the live lead was row 31 of 31 under
// 30 investigations of 134 days (dogfood 2026-11-17, a09).
// ---------------------------------------------------------------------------

import {
  getNeedsYouItems,
  type ListWindowOpts,
  type NeedsYouAutoAckFailed,
  type NeedsYouCountKey,
  type NeedsYouItems,
  type NeedsYouOlder,
  type NeedsYouRuleFacts,
  type LeadObservation,
  withListWindow,
  type NeedsYouItem,
  type NeedsYouItemType,
} from './api';
import type { BulkTarget, Verb } from './bulkApi';
import { closeSigns, isContextKey } from './headline';
import { kindLabel } from './kinds';
import { EVIDENCE_WEAK } from './tooltips';
import { rowName } from './rowName';
import { utcStamp } from './timeRange';

/** The most items the server sends. */
export const NEEDS_YOU_LIMIT = 200;

/** Past this many days the age of an item takes the warning color. */
export const OLD_DAYS = 30;

export const NEEDS_YOU_TYPE_LABEL: Record<NeedsYouItemType, string> = {
  campaign: 'Campaign',
  investigation: 'Investigation',
  lead: 'Lead',
  alerts: 'Alerts',
  rule: 'Rule',
};

/** The words of the one link of a row. */
export const NEEDS_YOU_OPEN: Record<NeedsYouItemType, string> = {
  campaign: 'Open the campaign',
  investigation: 'Open the investigation',
  lead: 'Open the lead',
  alerts: 'Open the alerts',
  rule: 'Open the rule',
};

export const NEEDS_YOU_EMPTY = 'Nothing needs you.';

/** The type filters of the page, in the order of the list. A line of the
 *  Dashboard tile or of the bell opens the page with one of them. */
export const NEEDS_YOU_FILTERS: ReadonlyArray<{ type: NeedsYouItemType; label: string }> = [
  { type: 'campaign', label: 'Campaigns' },
  { type: 'investigation', label: 'Investigations' },
  { type: 'lead', label: 'Leads' },
  { type: 'rule', label: 'Rules' },
  { type: 'alerts', label: 'Alert groups' },
];

/** The type filter of a `?type=` value, or null for every type. */
export function needsYouFilterOf(value: string | null): NeedsYouItemType | null {
  return NEEDS_YOU_FILTERS.find((f) => f.type === value)?.type ?? null;
}

const FILTER_EMPTY: Record<NeedsYouItemType, string> = {
  campaign: 'No campaign waits on you.',
  investigation: 'No investigation waits on you.',
  lead: 'No lead waits on you.',
  alerts: 'No alert group waits for a verdict.',
  rule: 'No rule with open false positives waits on you.',
};

/** The empty list under a type filter. */
export function needsYouFilterEmpty(t: NeedsYouItemType): string {
  return FILTER_EMPTY[t] ?? NEEDS_YOU_EMPTY;
}
/** An item with no machine that soc-ai holds. */
export const NO_MACHINE = 'No machine is on record.';
/** The empty list when a type could not be read: a floor is no "nothing". */
export const NEEDS_YOU_EMPTY_FLOOR = 'The list holds no item that soc-ai could read.';
/** The order of the list, in short steps (QU2). The fold was one paragraph
 *  of nine sentences (walk 3 2026-12-06, decide-x7). */
export const NEEDS_YOU_SCOPE_STEPS: readonly string[] = [
  'The list holds each decision at any age in two parts: threat decisions, then housekeeping.',
  'In each part, the items of this week come first, then the older items. ' +
    'An item of this week has an event in the last 7 days. ' +
    'An item with no event time shows with the older items.',
  'In each age group, the threat decisions stand under their severity, the worst first. ' +
    'The leads come last, because a lead has no severity.',
  'Each severity sorts by impact, then true positives, then newest event.',
  'In the housekeeping, the rules with open false positives come before the alert groups. ' +
    'The rules sort by the count with checked evidence, the largest first, and then by newest event.',
  'Under one severity, three or more investigations with the same result stand in one line, at the place of ' +
    'the first one. A true positive and an investigation beyond its authorization keep their own row, and so does ' +
    'an investigation with a differing verdict on its activity.',
];
/** The order of the threat decisions, beside their heading. */
export const NEEDS_YOU_ORDER = 'Worst first: by severity, then impact, then true positives, then the newest event.';
/** The order of the list in one text. */
export const NEEDS_YOU_SCOPE = NEEDS_YOU_SCOPE_STEPS.join(' ');

/** The tag of an investigation row beyond its authorization, and its hover
 *  (review 2 B4). The tag is the opposite of `AUTHORIZED_TAG`, and it is short
 *  because it shares a line with the confidence. The hover and the detail say
 *  "beyond the authorization". */
export const BEYOND_AUTHORIZATION_TAG = 'Not authorized';
export function beyondAuthorizationTitle(label: string): string {
  return `This investigation is beyond the authorization of ${label}. The authorization does not cover it.`;
}

/** The neutral tag of an investigation row inside its authorization, as
 *  Alerts shows it, and its hover (review 2 B4). */
export const AUTHORIZED_TAG = 'Authorized';
export function authorizedTitle(label: string): string {
  return `The authorization of ${label} covers this investigation.`;
}

/** The type filter in the header sentence: "8 of 20 items, of the type
 *  investigation." */
export function needsYouTypeWords(t: NeedsYouItemType): string {
  return `of the type ${t === 'alerts' ? 'alert group' : needsYouTypeLabel(t).toLowerCase()}`;
}

export function needsYouTypeLabel(t: NeedsYouItemType): string {
  return NEEDS_YOU_TYPE_LABEL[t] ?? String(t);
}

export function needsYouOpenLabel(t: NeedsYouItemType): string {
  return NEEDS_YOU_OPEN[t] ?? 'Open';
}

/** "14 decisions wait on you." A floor reads "At least 14 decisions wait on
 *  you.": the top bar marks the same number with "+". */
export function needsYouTotalWords(n: number, floor = false): string {
  if (floor && n === 0) return 'soc-ai could not count what needs you.';
  const words = n === 1 ? '1 decision waits on you.' : `${n.toLocaleString()} decisions wait on you.`;
  return floor ? `At least ${words}` : words;
}

/** "36 threat decisions and at least 106 housekeeping decisions wait on
 *  you." The header states both parts when both hold items. It stated the
 *  sum only, and the parts stood in the count block (dogfood 2026-12-16). */
export function needsYouHeaderWords(
  threat: number,
  housekeeping: number,
  floors: { threat?: boolean; housekeeping?: boolean } = {},
): string {
  const part = (count: number, floor: boolean | undefined, one: string, many: string) =>
    `${floor ? 'at least ' : ''}${count.toLocaleString()} ${count === 1 ? one : many}`;
  const words =
    `${part(threat, floors.threat, 'threat decision', 'threat decisions')} and ` +
    `${part(housekeeping, floors.housekeeping, 'housekeeping decision', 'housekeeping decisions')} wait on you.`;
  return words[0].toUpperCase() + words.slice(1);
}

/** "51 housekeeping decisions wait on you. No threat decision waits." The menu
 *  counts the threat decisions only, so the total alone read as a contradiction
 *  (visual dogfood, NY-21, and decision D-28). `threatsRead` is false when
 *  soc-ai could not read a threat type: the second sentence is then unknown. */
export function needsYouHousekeepingWords(n: number, floor: boolean, threatsRead: boolean): string {
  const count = `${floor ? 'At least ' : ''}${n.toLocaleString()}`;
  const words = `${count} housekeeping ${n === 1 ? 'decision waits' : 'decisions wait'} on you.`;
  return threatsRead ? `${words} No threat decision waits.` : words;
}

const UNREAD_WORDS: Record<NeedsYouItemType, string> = {
  campaign: 'the campaigns',
  investigation: 'the investigations',
  lead: 'the leads',
  alerts: 'the alert groups',
  rule: 'the rules',
};

/** "soc-ai could not read the campaigns and the alert groups.", or null
 *  when every type was read. */
export function needsYouUnreadWords(unknown: readonly NeedsYouItemType[] | undefined): string | null {
  const words = (unknown ?? []).map((t) => UNREAD_WORDS[t] ?? String(t));
  if (words.length === 0) return null;
  const list = words.length === 1 ? words[0] : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
  return `soc-ai could not read ${list}.`;
}

/** The wait age of an item that waits for less than one minute. */
export const WAIT_UNDER_A_MINUTE = 'Waits under 1 minute';

/** The longest wait age, in characters, that holds one line in the right
 *  column of a row (140 px at 12 px). */
export const WAIT_AGE_MAX_CHARS = 20;

const unit = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** How long an item waits, in words: "Waits for {duration}", the one phrase
 *  of the page. Past 30 days `old` is true, and the page shows the age in the
 *  warning color. The page said "No decision for 134 days" beside "Waits for
 *  3 days" for one state (dogfood 2026-11-17, a09). Null for an item with no
 *  time. */
export function waitAge(since: string | null, now = Date.now()): { text: string; old: boolean } | null {
  const t = since ? Date.parse(since) : Number.NaN;
  if (Number.isNaN(t)) return null;
  const ms = Math.max(0, now - t);
  const minutes = Math.floor(ms / 60_000);
  // The label holds one line in the right column of 140 px. "Waits for less
  // than a minute" wrapped to two lines (walk 2 2026-12-06, decide-w3).
  if (minutes < 1) return { text: WAIT_UNDER_A_MINUTE, old: false };
  if (minutes < 60) return { text: `Waits for ${unit(minutes, 'minute')}`, old: false };
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return { text: `Waits for ${unit(hours, 'hour')}`, old: false };
  const days = Math.floor(hours / 24);
  return { text: `Waits for ${unit(days, 'day')}`, old: days > OLD_DAYS };
}

/** "14 minutes" or "Under 1 minute": the longest wait of the investigations
 *  with the same result, and the start of that wait. The label "Longest wait"
 *  stands on its own line above it (NY2-09). Null when no row holds a time. */
export function longestWait(
  items: readonly Pick<NeedsYouItem, 'since'>[],
  now = Date.now(),
): { text: string; old: boolean; since: string } | null {
  const oldest = items
    .flatMap(({ since }) => (since && !Number.isNaN(Date.parse(since)) ? [since] : []))
    .sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const age = oldest ? waitAge(oldest, now) : null;
  if (!age) return null;
  const text = age.text.replace(/^Waits (?:for )?/, '');
  return { text: text[0].toUpperCase() + text.slice(1), old: age.old, since: oldest };
}

/** The hover text of a machine chip: the name and the address, or what soc-ai
 *  does not hold of them. */
export function machineTitle(m: { name: string | null; address: string | null }): string {
  const name = m.name ? `Name: ${m.name}.` : 'soc-ai holds no name for this machine.';
  const address = m.address ? `Address: ${m.address}.` : 'soc-ai holds no address for this machine.';
  return `${name} ${address}`;
}

// ── The groups of the list (OW5) ────────────────────────────────────────────

/** The groups of the list, in the order of the server (needs_you_facts.order_key):
 *  the severities of the threat decisions, the leads, then the housekeeping. */
const GROUPS = ['critical', 'high', 'medium', 'low', 'info', 'none', 'lead', 'rule', 'alerts'] as const;
export type NeedsYouGroup = (typeof GROUPS)[number];

export const NEEDS_YOU_GROUP_LABEL: Record<NeedsYouGroup, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
  none: 'No severity',
  lead: 'Leads',
  rule: 'Rules with open false positives',
  alerts: 'Alert groups with no verdict',
};

/** The group of an item: its severity, or its type for a lead and for the
 *  housekeeping. */
export function needsYouGroupOf(item: Pick<NeedsYouItem, 'type' | 'severity'>): NeedsYouGroup {
  if (item.type === 'lead' || item.type === 'rule' || item.type === 'alerts') return item.type;
  return GROUPS.find((g) => g === item.severity) ?? 'none';
}

/** "High · 5". No count when it is not known. A
 *  floor reads "200+". `held` counts the decided rows that the page holds:
 *  "High · 0 wait · 1 decided". A colleague can have decided
 *  such a row, so the words name no page (visual dogfood, NY-05). The heading
 *  read "· 0" over the held row (second walk on the range 2026-11-23, K6). */
export function needsYouGroupHeading(group: NeedsYouGroup, n: number | null, floor = false, held = 0): string {
  const label = NEEDS_YOU_GROUP_LABEL[group];
  if (held > 0) {
    const decided = `${held.toLocaleString()} decided`;
    if (n === null) return `${label} · ${decided}`;
    const verb = n === 1 && !floor ? 'waits' : 'wait';
    return `${label} · ${n.toLocaleString()}${floor ? '+' : ''} ${verb} · ${decided}`;
  }
  return n === null ? label : `${label} · ${n.toLocaleString()}${floor ? '+' : ''}`;
}

/** The short label beside the check box of the open rules: the strip above it
 *  holds the title. It also states the decided rows that the page holds. */
export function rulesSelectWords(selectable: boolean, decided: number): string {
  return [selectable && 'Select the rules', decided > 0 && `${decided.toLocaleString()} decided`]
    .filter(Boolean)
    .join(' · ');
}

/** The items in their groups, the order of the server kept inside each. A
 *  decided row that the page holds joins the group of its severity. */
export function needsYouGroups<T extends Pick<NeedsYouItem, 'type' | 'severity'>>(
  items: readonly T[],
): { group: NeedsYouGroup; items: T[] }[] {
  return GROUPS.map((group) => ({ group, items: items.filter((item) => needsYouGroupOf(item) === group) })).filter(
    (g) => g.items.length > 0,
  );
}

// ── The rows with one sentence (panel of 1.6.2, O5) ─────────────────────────

/** The fewest equal sentences that make a fold. */
const FOLD_MIN = 3;

/** The general sentence of a verdict that a check lowered. The server writes it
 *  (_NOT_SUPPORTED in soc_ai/agent/gates.py), and
 *  tests/test_p162_verdict_text_close.py holds the two equal. */
export const LOWERED_LINE = 'The evidence does not support the answer of the model';

/** One place of a group: a row, or a fold of rows that state one sentence. */
export type NeedsYouEntry<T> = { fold: false; item: T } | { fold: true; key: string; line: string; items: T[] };

/** The rows of a group, with the rows that state one sentence in one fold.
 *  After a sweep about 20 investigations led with the same
 *  sentence, and the page was 5 to 7 windows tall (panel of 1.6.2, O5). The
 *  fold stands at the place of its first row, and the order of the server
 *  stays inside it.
 *
 *  A true positive, a campaign, a lead and a rule keep a row of their own, and
 *  so does an investigation beyond its authorization: a closed fold must not
 *  hide it. A row with no line from `lineOf` keeps its own row too. The
 *  verdict is a part of the key, so a fold holds one result. The general
 *  sentence of a lowered verdict states nothing of the alert, so the rule is a
 *  part of the key there: one checkbox held unrelated rules (NY-01). */
export function foldEqualLines<T extends Pick<NeedsYouItem, 'type' | 'title' | 'verdict' | 'authorization'>>(
  items: readonly T[],
  lineOf: (item: T) => string,
): NeedsYouEntry<T>[] {
  const keys = items.map((item) => {
    const folds = item.type === 'investigation' && item.verdict !== 'true_positive' && !item.authorization?.beyond;
    const line = folds ? lineOf(item) : '';
    if (!line) return null;
    const rule = line.includes(LOWERED_LINE) ? `|${item.title}` : '';
    return `${item.verdict ?? ''}|${line}${rule}`;
  });
  const out: NeedsYouEntry<T>[] = [];
  const folded = new Set<string>();
  items.forEach((item, i) => {
    const key = keys[i];
    const equal = key === null ? [] : items.filter((_, j) => keys[j] === key);
    if (key === null || equal.length < FOLD_MIN) return void out.push({ fold: false, item });
    if (folded.has(key)) return;
    folded.add(key);
    out.push({ fold: true, key, line: lineOf(item), items: equal });
  });
  return out;
}

/** "20 investigations with the same result". `decided` counts the
 *  decided rows that the page holds. */
export function foldHeadline(n: number, decided = 0): string {
  const label = `${n.toLocaleString('en-US')} investigations with the same result`;
  return decided > 0 ? `${label} · ${decided.toLocaleString('en-US')} decided` : label;
}

/** "Rules: ET SCAN Nmap (4), ET POLICY curl (3), and 6 more rules". The two
 *  rules with the most rows show whole. */
export function foldRuleWords(items: readonly Pick<NeedsYouItem, 'title'>[]): string {
  const counts = new Map<string, number>();
  for (const { title } of items) counts.set(title, (counts.get(title) ?? 0) + 1);
  const names = [...counts].sort((a, b) => b[1] - a[1]).map(([title, n]) => `${title} (${n.toLocaleString('en-US')})`);
  if (names.length === 1) return `Rule: ${names[0]}`;
  const more = names.length - 2;
  if (more === 0) return `Rules: ${names[0]} and ${names[1]}`;
  return `Rules: ${names[0]}, ${names[1]}, and ${more.toLocaleString('en-US')} more ${more === 1 ? 'rule' : 'rules'}`;
}

// ── The two parts and the two age groups (QU2) ──────────────────────────────

export type NeedsYouPart = 'threat' | 'housekeeping';
export type NeedsYouAge = 'week' | 'older';

export const NEEDS_YOU_PART_LABEL: Record<NeedsYouPart, string> = {
  threat: 'Threat decisions',
  housekeeping: 'Housekeeping',
};

export const NEEDS_YOU_AGE_LABEL: Record<NeedsYouAge, string> = {
  week: 'This week',
  older: 'Older',
};

/** The age of a part with one age group, as a sentence beside the part
 *  heading. The bare word "Older" had no count and no noun, so it read as a
 *  tab or a sort control (review 2026-12-06, decide-f9). */
export const NEEDS_YOU_SINGLE_AGE: Record<NeedsYouAge, string> = {
  week: 'Each item has an event in the last 7 days.',
  older: 'soc-ai holds no event of the last 7 days for these items.',
};

/** The sentence of a part with one age group under the window of the page.
 *  A window of 7 days or less names its own span: in the 24 hour window the
 *  heading read "Each item has an event in the last 7 days." (recheck of
 *  round 2, WALK-21). */
export function needsYouSingleAgeWords(age: NeedsYouAge, range: string): string {
  const m = /^(\d+)([mhd])$/.exec(range);
  if (age === 'week' && m) {
    const ms = Number(m[1]) * (m[2] === 'm' ? 60_000 : m[2] === 'h' ? 3_600_000 : 86_400_000);
    if (ms <= 7 * 86_400_000) return `Each item has an event ${needsYouWindowWords(range)}.`;
  }
  return NEEDS_YOU_SINGLE_AGE[age];
}

const PARTS: readonly NeedsYouPart[] = ['threat', 'housekeeping'];
const AGES: readonly NeedsYouAge[] = ['week', 'older'];
const WEEK_MS = 7 * 24 * 60 * 60 * 1000;

/** The part of an item. An older server sends none: a rule and the alert
 *  groups are housekeeping, every other type is a threat decision. */
export function needsYouPartOf(item: Pick<NeedsYouItem, 'type' | 'part'>): NeedsYouPart {
  if (item.part === 'threat' || item.part === 'housekeeping') return item.part;
  return item.type === 'rule' || item.type === 'alerts' ? 'housekeeping' : 'threat';
}

/** The age group of an item. An older server sends none: the rule of the
 *  server on `eventAt`. The alert groups count the last 7 days. */
export function needsYouAgeOf(
  item: Pick<NeedsYouItem, 'type' | 'ageGroup' | 'eventAt'>,
  now = Date.now(),
): NeedsYouAge {
  if (item.ageGroup === 'week' || item.ageGroup === 'older') return item.ageGroup;
  if (item.type === 'alerts') return 'week';
  const t = item.eventAt ? Date.parse(item.eventAt) : Number.NaN;
  return !Number.isNaN(t) && now - t <= WEEK_MS ? 'week' : 'older';
}

/** "This week · 3". No count when it is not known. A floor reads "3+". */
export function needsYouAgeHeading(age: NeedsYouAge, n: number | null, floor = false): string {
  const label = NEEDS_YOU_AGE_LABEL[age];
  return n === null ? label : `${label} · ${n.toLocaleString()}${floor ? '+' : ''}`;
}

/** "Threat decisions · 12". No count when it is not known. A floor reads "12+". */
export function needsYouPartHeading(part: NeedsYouPart, n: number | null, floor = false): string {
  const label = NEEDS_YOU_PART_LABEL[part];
  return n === null ? label : `${label} · ${n.toLocaleString()}${floor ? '+' : ''}`;
}

/** "Threat decisions: 12 · Housekeeping: 41", from the two counts of the
 *  server. Null when an older server sends no part count. */
export function needsYouPartsWords(
  data: { threat_decisions?: number; housekeeping_decisions?: number } | null,
): string | null {
  if (typeof data?.threat_decisions !== 'number' || typeof data?.housekeeping_decisions !== 'number') {
    return null;
  }
  return (
    `${NEEDS_YOU_PART_LABEL.threat}: ${data.threat_decisions.toLocaleString()} · ` +
    `${NEEDS_YOU_PART_LABEL.housekeeping}: ${data.housekeeping_decisions.toLocaleString()}`
  );
}

type SectionItem = Pick<NeedsYouItem, 'type' | 'part' | 'ageGroup' | 'eventAt'>;

/** The items in their parts, and in each part in the two age groups, the
 *  order of the server kept inside each. A part and an age group with no item
 *  are left out. */
export function needsYouSections<T extends SectionItem>(
  items: readonly T[],
  now = Date.now(),
): { part: NeedsYouPart; ages: { age: NeedsYouAge; items: T[] }[] }[] {
  return PARTS.map((part) => {
    const inPart = items.filter((item) => needsYouPartOf(item) === part);
    return {
      part,
      ages: AGES.map((age) => ({ age, items: inPart.filter((item) => needsYouAgeOf(item, now) === age) })).filter(
        (a) => a.items.length > 0,
      ),
    };
  }).filter((section) => section.ages.length > 0);
}

/** The label of the time of an event, on an investigation row and in the hover. */
export const EVENT_TIME_LABEL = 'Event';

/** The time of the event that the order reads: "Event 2026-11-14 09:00 UTC".
 *  An item with no event time says so. */
export function needsYouEventWords(eventAt: string | null | undefined): string {
  return eventAt ? `${EVENT_TIME_LABEL} ${utcStamp(eventAt)}` : 'Event time unknown';
}

/** The label of the time of a campaign row: the last activity of the
 *  campaign, the later of its last event and its last alert. The row named
 *  it "Event", and its sentence named an earlier event time (walk 4
 *  2026-12-07, decide-y5). */
export const CAMPAIGN_TIME_LABEL = 'Last activity';

/** The label of the time of a lead row: the newest sighting of its
 *  observations, the time that the window of the page reads. The row showed
 *  the wait from a reopen beside an unnamed time, and a lead of "older than
 *  30 days" read "Waits for 7 minutes" (dogfood 2026-12-16). */
export const LEAD_TIME_LABEL = 'Newest observation';

/** The label of the time of a rule row: the newest open event of the rule. */
export const RULE_TIME_LABEL = 'Newest event';

/** The label of the time of a row, on the row and in its hover. A waiting
 *  investigation and a waiting rule showed "Waits under 1 minute" above a bare
 *  time of hours before, and the two times read as a contradiction (visual
 *  dogfood, NY-08, and decision D-29). */
export function needsYouTimeLabel(type: string): string {
  if (type === 'campaign') return CAMPAIGN_TIME_LABEL;
  if (type === 'lead') return LEAD_TIME_LABEL;
  return type === 'rule' ? RULE_TIME_LABEL : EVENT_TIME_LABEL;
}

/** What tells an investigation from another one of the same rule: its first
 *  machine and the time of its event. The other types name themselves. */
export function needsYouRowWhich(item: Pick<NeedsYouItem, 'type' | 'machines' | 'eventAt'>): string | null {
  if (item.type !== 'investigation') return null;
  const machine = item.machines?.[0];
  return (
    rowName(
      machine?.name || machine?.address,
      item.eventAt && `event ${utcStamp(item.eventAt, { seconds: true })}`,
    ) || null
  );
}

/** The name of a row for its controls (lib/rowName.ts). */
export function needsYouRowName(item: Pick<NeedsYouItem, 'type' | 'title' | 'machines' | 'eventAt'>): string {
  return rowName(item.title, needsYouRowWhich(item));
}

export function needsYouTimeWords(item: { type: string; eventAt?: string | null }): string {
  return item.eventAt ? `${needsYouTimeLabel(item.type)} ${utcStamp(item.eventAt)}` : needsYouEventWords(null);
}

/** The impact mark applies to a true positive: one chip, "Impact unknown"
 *  when it states none. Another verdict, a verdict that needs more info
 *  included, reads no impact chip. */
export function needsYouShowsImpact(item: Pick<NeedsYouItem, 'verdict'>): boolean {
  return item.verdict === 'true_positive';
}

// ── The row of two lines (plan 1.7.0-rc2, P-07 to P-09) ─────────────────────

/** The reason on line 2: "Why:" or "Open:" and one whole sentence. `full` is
 *  the text of an older server, which sends no short reason. */
export function rowReason(
  item: Pick<NeedsYouItem, 'reasonShort' | 'reasonShortLabel'>,
  full: string,
): { label: 'Why' | 'Open'; text: string } | null {
  const text = item.reasonShort || full;
  if (!text) return null;
  return { label: item.reasonShort && item.reasonShortLabel === 'open' ? 'Open' : 'Why', text };
}

/** The count that stands alone in the detail of a campaign: "4 alerts". Null
 *  when the detail holds another fact, and the open row then states it. */
export function campaignAlertWords(detail: string): string | null {
  return /^([\d,]+ alerts?(?: between the parties)?)\.$/.exec(detail.trim())?.[1] ?? null;
}

/** The time of a row: the clock alone for a time of today in UTC, else the date
 *  and the clock. The date states its year only when the year is not the present
 *  one, as the time filter does. The hover states the whole date. */
export function rowTime(iso: string, now = Date.now()): string {
  const stamp = utcStamp(iso);
  const today = new Date(now).toISOString().slice(0, 10);
  if (stamp.startsWith(`${today} `)) return stamp.slice(today.length + 1);
  const year = today.slice(0, 5);
  return stamp.startsWith(year) ? stamp.slice(year.length) : stamp;
}

/** The longest reason of a changed verdict on the row. A longer one is in the
 *  open row. */
const CHANGE_REASON_MAX = 72;

/** The lines about a person: who owns the alert group, and who changed the
 *  verdict. Each has a name and a time. `rest` is the reason that is too long
 *  for the row. */
export function personLines(
  item: Pick<NeedsYouItem, 'owner' | 'ownerSince' | 'verdictChange'>,
  verdictWords: (verdict: string) => string,
): { key: string; by: string; text: string; rest: string | null }[] {
  const out: { key: string; by: string; text: string; rest: string | null }[] = [];
  if (item.owner) {
    const since = item.ownerSince ? ` since ${utcStamp(item.ownerSince)}` : '';
    out.push({ key: 'owner', by: item.owner, text: `owns this alert group${since}.`, rest: null });
  }
  const c = item.verdictChange;
  if (c) {
    const from = c.fromVerdict ? ` from ${verdictWords(c.fromVerdict)}` : '';
    const at = c.at ? ` at ${utcStamp(c.at)}` : '';
    const reason = c.reason?.trim() ?? '';
    const fits = reason !== '' && reason.length <= CHANGE_REASON_MAX;
    out.push({
      key: 'verdict',
      by: c.by,
      text: `changed the verdict${from} to ${verdictWords(c.toVerdict)}${at}.${fits ? ` Reason: ${/[.!?]$/.test(reason) ? reason : `${reason}.`}` : ''}`,
      rest: reason && !fits ? reason : null,
    });
  }
  return out;
}

// ── The rule items (rule decisions) ─────────────────────────────────────────

/** "471 investigations: 470 with checked evidence, 1 with weak evidence". The first
 *  number is `count` of the server. A group with none is not named. */
export function ruleCountWords(item: Pick<NeedsYouItem, 'count' | 'confident' | 'weak' | 'heldAlerts'>): string {
  const count = item.count ?? 0;
  const held = item.heldAlerts ?? 0;
  // A rule can wait for its held alerts alone.
  if (count === 0 && held > 0) return nn(held, 'held alert', 'held alerts');
  const head = count === 1 ? '1 investigation' : `${count.toLocaleString()} investigations`;
  const parts: string[] = [];
  if ((item.confident ?? 0) > 0) parts.push(`${(item.confident ?? 0).toLocaleString()} with checked evidence`);
  if ((item.weak ?? 0) > 0) parts.push(`${(item.weak ?? 0).toLocaleString()} with weak evidence`);
  return parts.length > 0 ? `${head}: ${parts.join(', ')}` : head;
}

/** The span of the open events of a rule: "Events from {oldest} to
 *  {newest}". One time when both are the same. Null with no time. */
export function ruleSpanWords(oldest: string | null, eventAt: string | null | undefined): string | null {
  // One event: the right column of the row states its time. The row printed
  // "Event <time>" twice (finding queue-20).
  if (!oldest || !eventAt || oldest === eventAt) return null;
  return `Events from ${utcStamp(oldest)} to ${utcStamp(eventAt)}`;
}

// ── The headline of a row (finding queue-9) ─────────────────────────────────

/** A document id of the grid: 20 characters of base64url with mixed case,
 *  such as `sQlrbKABrLbNECWiIyA5`. A word, a hex hash and a field name fail
 *  the test. */
export function isDocumentId(token: string): boolean {
  const t = token.trim();
  // An id of Elastic often holds no digit ("FwlrbKABrLbNECWiJCVA"), so the
  // test counts the turns from a lower case letter to an upper case letter:
  // a word in camel case has at most two.
  return /^[A-Za-z0-9_-]{20}$/.test(t) && (t.match(/[a-z](?=[A-Z])/g) ?? []).length >= 3;
}

/** An id in a list that the text names as citations. An id can turn from lower
 *  to upper case twice only ("4d6cTp8BwxVkvmc70vqw"), and the word before the
 *  list says what it is, so mixed case and a digit are enough. */
const isCitedId = (t: string) => /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z0-9_-]{20}$/.test(t);

/** The person of a verdict that an analyst set, and the verdict text
 *  without the prefix of the stored form "Verdict set by <name>: <text>".
 *  The prefix led the row in the heaviest type, so the row read the store
 *  format before the verdict (finding queue-9). The row states the person
 *  in its dim line. A text with no such prefix has no person. */
export function verdictSetBy(text: string): { by: string | null; text: string } {
  const m = text.match(/^\s*Verdict set by ([^:\n]{1,64}?):\s+(\S[\s\S]*)$/);
  if (!m) return { by: null, text };
  const rest = m[2].trim();
  return { by: m[1].trim(), text: rest.charAt(0).toUpperCase() + rest.slice(1) };
}

/** The text less each parenthesis that holds only document ids, with "cites",
 *  "citations" or "ids" in front of them. `also` names more words that can
 *  leave. A parenthesis that holds another word stays whole. */
function dropIdLists(text: string, also: (word: string, named: boolean) => boolean = () => false): string {
  return text.replace(/\s*\(([^()]*)\)/g, (whole, inner: string) => {
    const list = inner.replace(/^\s*(?:cites?|citations?|ids?):?\s+/i, '');
    const cited = list !== inner;
    const named = /^\s*ids?\b/i.test(inner);
    const items = list
      .split(/[,;]\s*|\s+and\s+/)
      .map((x) => x.trim())
      .filter(Boolean);
    return items.length > 0 && items.every((x) => isDocumentId(x) || (cited && isCitedId(x)) || also(x, named)) ? '' : whole;
  });
}

const tidy = (text: string) => closeSigns(text.replace(/\s{2,}/g, ' ')).trim();

/** The text of the open evidence with no list of document ids: the chips under
 *  it hold the ids. The text keeps each other word, because the headline rule
 *  took the account names of "(svc_backup, svc_web)" out of the evidence of a
 *  true positive (visual dogfood, NY-10). */
export function evidenceText(text: string): string {
  return tidy(dropIdLists(text));
}

/** A word that needs the id after it: "See ids X", "X and Y", "is in X". */
const NEEDS_OBJECT = /^(?:ids?|and|or|of|in|on|at|to|by|from|for|with|see|the)$/i;

/** A noun that says nothing without its id, after a preposition or "as": "is in
 *  event X", "as event X shows" (visual dogfood, NY-10). "Payload X confirms"
 *  can lose its id. */
const ID_NOUN = /^(?:event|document|payload)$/i;
const LEADS_NOUN = /^(?:as|of|in|on|at|to|by|from|for|with|see)$/i;

/** The text less each bare document id that its sentence can lose, such as
 *  "Payload wJnSaKABrLbNECWi6VwJ confirms". An id of a list, an id that starts
 *  the text, an id after a preposition and an id after "in event" stay: the
 *  sentence is broken without them. */
function dropBareIds(text: string): string {
  const parts = text.split(/(\s+)/);
  return parts
    .map((part, i) => {
      const bare = part.replace(/[.,;:]+$/, '');
      if (!isDocumentId(bare)) return part;
      const before = parts[i - 2] ?? '';
      const after = parts[i + 2] ?? '';
      const stays =
        !/^[\w'-]+$/.test(before) ||
        NEEDS_OBJECT.test(before) ||
        (ID_NOUN.test(before) && LEADS_NOUN.test(parts[i - 4] ?? '')) ||
        part.slice(bare.length).startsWith(',') || /^(?:and|or)$/i.test(after);
      return stays ? part : part.slice(bare.length);
    })
    .join('');
}

/** The headline of a row with no document id and no context key. Row titles
 *  printed the output of the model: "(cites sQlrbKABrLbNECWiIyA5, ...)",
 *  "(citations: 4d6cTp8BwxVkvmc70vqw, ...)", "(id 9d6cTp8BwxVkvmc70vru)",
 *  "Payload wJnSaKABrLbNECWi6VwJ confirms" and "(host_alert_profile)". The
 *  ids are the cited evidence of the expanded row and of the investigation
 *  page. */
export function needsYouHeadline(text: string): string {
  // A context key after "id" can name a record, so it stays. An account such as
  // "(svc_sql_prod)" is no context key, so it stays too (CI2-01).
  return tidy(dropBareIds(dropIdLists(text, (x, named) => !named && isContextKey(x))));
}

/** True when a sentence of the summary says what the line of the row says.
 *  Only document ids can differ. A line that lost another word is no copy, so
 *  the open evidence then shows the whole sentence. */
export function repeatsRowLine(sentence: string, line: string): boolean {
  return tidy(dropBareIds(dropIdLists(sentence))) === tidy(line);
}

/** The sentence of what formed a lead, from its observations: "Formed from 1
 *  alert." or "Formed from 2 observations: rate collapsed and off hours."
 *  The row read "Observations: alert.", and a stranger could not tell what
 *  it meant (walk 4 2026-12-07, decide-y10). Null when the lead holds no
 *  observation. */
export function leadFormedWords(
  observations: readonly Pick<LeadObservation, 'kind' | 'kind_label'>[],
  kinds: readonly string[] = [],
): string | null {
  const n = observations.length;
  if (n === 0) {
    // A record with no observation rows still names their types.
    const types = [...new Set(kinds.map((k) => kindLabel(k)))];
    if (types.length === 0) return null;
    const list = types.length === 1 ? types[0] : `${types.slice(0, -1).join(', ')} and ${types[types.length - 1]}`;
    return `Formed from ${list} observations.`;
  }
  if (observations.every((o) => o.kind === 'alert')) return `Formed from ${n} alert${n === 1 ? '' : 's'}.`;
  const labels = [...new Set(observations.map((o) => kindLabel(o.kind, o.kind_label)))];
  const list = labels.length <= 1 ? (labels[0] ?? '') : `${labels.slice(0, -1).join(', ')} and ${labels[labels.length - 1]}`;
  return `Formed from ${n} observation${n === 1 ? '' : 's'}: ${list}.`;
}

// ---------------------------------------------------------------------------
// The filter of the page (bulk plan, decisions 45 and 46).
//
// GET /needs-you/items takes the window of the page, the reason chips of the
// rule section, a type, a page and the archive. `matching` and
// `counts_by_type` count the items under the filter, and `total` stays the
// whole queue. The page states both: "30 of 137 items, older than 30 days."
// ---------------------------------------------------------------------------

/** The keys of `counts_by_type`, the facts of the rule section and the line
 *  of the old items. lib/api.ts holds the types. */
export type { NeedsYouAutoAckFailed, NeedsYouCountKey, NeedsYouOlder, NeedsYouRuleFacts } from './api';

/** `GET /needs-you/items` with the filter of the page. */
export type NeedsYouList = NeedsYouItems;

/** The query of one read of the list: the window and the filters of the page. */
export type NeedsYouListQuery = ListWindowOpts;

/** The path of one read of the list. Each part of the query that is empty
 *  stays out, so a read with no filter is the read of an older console. */
export function needsYouListPath(q: NeedsYouListQuery = {}): string {
  return withListWindow('/needs-you/items', q);
}

/** One read of the list under the filter of the page, through
 *  `getNeedsYouItems` of lib/api.ts: the read of every other surface. A read
 *  with no filter sends no options, so it is the read of an older console. */
export function getNeedsYouList(q: NeedsYouListQuery = {}): Promise<NeedsYouList> {
  const any =
    q.since || q.until || q.archived || q.reason?.length || q.type?.length || q.limit != null || q.offset;
  return any ? getNeedsYouItems(q) : getNeedsYouItems();
}

/** The key of `counts_by_type` for a type of the list: `alerts` is `alert_group`. */
export function needsYouCountKey(type: NeedsYouItemType): NeedsYouCountKey {
  return type === 'alerts' ? 'alert_group' : type;
}

/** The reason chips of the rule section, in their order. `weak` is the group
 *  of weak evidence. */
export const RULE_REASON_CHIPS: ReadonlyArray<{ value: string; label: string; title?: string }> = [
  // The reason also holds each malware and exploit alert (HOLD_LABELS of
  // rule_decisions.py). "High or critical" listed rules of Low severity
  // (visual dogfood, NY-02).
  { value: 'high_stakes', label: 'High, critical, malware or exploit' },
  { value: 'auto_ack_failed', label: 'Automatic acknowledge failed' },
  { value: 'weak', label: 'Weak evidence', title: EVIDENCE_WEAK },
  // A fact of the time when the investigation ended, not the setting of now.
  { value: 'auto_ack_off', label: 'Automatic acknowledge was off' },
];

/** The unit of the counts of the reason chips, one time before them. */
export const RULE_REASON_UNIT = 'Open false positives by hold reason';

/** The words of a reason chip value, for the header sentence. */
export function ruleReasonLabel(value: string): string {
  return RULE_REASON_CHIPS.find((c) => c.value === value)?.label ?? value;
}

const n = (v: number) => v.toLocaleString('en-US');
const nn = (v: number, one: string, many: string) => `${n(v)} ${v === 1 ? one : many}`;

/** The window of the page in words, for the header: "older than 30 days",
 *  "in the last 7 days", or "from 2026-11-01 00:00 UTC to ...". Empty for all
 *  time. */
export function needsYouWindowWords(range: string, custom?: { from: string; to: string } | null): string {
  if (range === 'all' || !range) return '';
  if (range === 'custom') {
    return custom ? `from ${utcStamp(custom.from)} to ${utcStamp(custom.to)}` : '';
  }
  const older = /^older:(\d+)([mhd])$/.exec(range);
  const m = older ?? /^(\d+)([mhd])$/.exec(range);
  if (!m) return range;
  const count = Number(m[1]);
  const unit = m[2] === 'm' ? 'minute' : m[2] === 'h' ? 'hour' : 'day';
  const span = `${count} ${unit}${count === 1 ? '' : 's'}`;
  return older ? `older than ${span}` : `in the last ${span}`;
}

/** The range of the counts line before the server states it: "Last 24 hours".
 *  At all time the counts hold 7 days, as the Alert groups filter does. */
export function countsRangeLabel(range: string, custom?: { from: string; to: string } | null): string {
  const words = needsYouWindowWords(range === 'all' ? '7d' : range, custom).replace(/^in the /, '');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** The header under a filter: "30 of 137 items, older than 30 days." With a
 *  type that soc-ai could not read, both numbers are floors: "At least 9 of
 *  at least 106 items, older than 30 days." */
export function needsYouFilterSentence(matching: number, total: number, scope: string, floor = false): string {
  const head = floor
    ? `At least ${n(matching)} of at least ${nn(total, 'item', 'items')}`
    : `${n(matching)} of ${nn(total, 'item', 'items')}`;
  return scope ? `${head}, ${scope}.` : `${head}.`;
}

/** The empty list under a time filter or a reason: items can wait outside
 *  the filter, so the page does not say that nothing waits. */
export const NEEDS_YOU_FILTER_EMPTY = 'No item matches the filter.';
/** The control of the empty list under a filter. */
export const NEEDS_YOU_FILTER_CLEAR = 'Show every item';

/** The old records that the line names under a type filter. */
function olderCounts(older: NeedsYouOlder, filter: NeedsYouItemType | null) {
  return {
    investigations: filter === null || filter === 'investigation' ? older.investigations : 0,
    falsePositives: filter === null || filter === 'rule' ? older.false_positives : 0,
  };
}

/** The control of the line of the old records: "Show it." for one record. */
export function olderShowWords(
  older: NeedsYouOlder | null | undefined,
  filter: NeedsYouItemType | null = null,
): string {
  if (!older) return 'Show them.';
  const { investigations, falsePositives } = olderCounts(older, filter);
  return investigations + falsePositives === 1 ? 'Show it.' : 'Show them.';
}

/** The line under the header at all time: "21 investigations and 1,207 open
 *  false positives are older than 30 days." Null when nothing is older.
 *  Under a type filter the line names only the part of that type, because
 *  "Show them." keeps the type: the investigations for Investigations, the
 *  open false positives for Rules, and nothing for another type. `floor` marks
 *  the investigations as a minimum: soc-ai reads the newest true positives, so
 *  its limit leaves out the oldest ones. */
export function olderLineWords(
  older: NeedsYouOlder | null | undefined,
  filter: NeedsYouItemType | null = null,
  floor = false,
): string | null {
  if (!older) return null;
  const { investigations, falsePositives } = olderCounts(older, filter);
  const parts = [
    investigations > 0 ? `${floor ? 'At least ' : ''}${nn(investigations, 'investigation', 'investigations')}` : null,
    falsePositives > 0 ? nn(falsePositives, 'open false positive', 'open false positives') : null,
  ].filter((p): p is string => p !== null);
  if (parts.length === 0) return null;
  const one = parts.length === 1 && (investigations || falsePositives) === 1;
  return `${parts.join(' and ')} ${one ? 'is' : 'are'} older than ${older.days} days.`;
}

/** The summary row of the closed rule section: "106 rules, 1,993 open false
 *  positives. 5 rules hold 56% of the open false positives." The second
 *  sentence stands only when more rules than the top ones wait. */
export function ruleSummaryWords(facts: NeedsYouRuleFacts): string {
  const held = facts.held_alerts ?? 0;
  const parts = [
    facts.false_positives > 0 || held === 0
      ? nn(facts.false_positives, 'open false positive', 'open false positives')
      : null,
    held > 0 ? nn(held, 'held alert', 'held alerts') : null,
  ].filter(Boolean);
  const head = `${nn(facts.rules, 'rule', 'rules')}, ${parts.join(' and ')}.`;
  if (facts.rules <= facts.top_rules || facts.top_rules === 0) return head;
  return `${head} ${nn(facts.top_rules, 'rule holds', 'rules hold')} ${facts.top_share}% of the open false positives.`;
}

function day(iso: string | null): string {
  return iso ? utcStamp(iso).slice(0, 10) : '';
}

/** The banner of the failed automatic acknowledges: "387 automatic
 *  acknowledges failed from 2026-12-08 to 2026-12-13. The writes to Security
 *  Onion failed, and nothing tries them again." */
export function autoAckFailedWords(f: NeedsYouAutoAckFailed): string {
  const first = day(f.first);
  const last = day(f.last);
  const when = !first ? '' : first === last || !last ? ` on ${first}` : ` from ${first} to ${last}`;
  const them = f.alerts === 1 ? 'it' : 'them';
  return `${nn(f.alerts, 'automatic acknowledge', 'automatic acknowledges')} failed${when}. soc-ai does not try ${them} again.`;
}

/** The row button of a rule: "Acknowledge 523 alerts". The row counts the
 *  false positives of the store, and the grid can hold more open alerts of
 *  the same machines. The label says "alerts" only for a count of the grid. */
export function ruleAckLabel(count: number, alertsKnown = true): string {
  // A count of the store is a count of false positives, as the label of the
  // bulk bar states it (dogfood 2026-12-16).
  return alertsKnown
    ? `Acknowledge ${nn(count, 'alert', 'alerts')}`
    : `Acknowledge ${nn(count, 'false positive', 'false positives')}`;
}

/** The alerts that one press of the row button of a rule takes: the count
 *  of the plan of the server (`acknowledges`). An older server sends none,
 *  and the row then states the false positives with checked evidence. */
export function ruleAckCount(item: Pick<NeedsYouItem, 'confident' | 'count' | 'acknowledges'>): number {
  const sent = item.acknowledges;
  return typeof sent === 'number' ? sent : (item.confident ?? item.count ?? 0);
}

/** The line of a press that wrote nothing, because its plan takes a count
 *  that the label did not state. The line said "One press acknowledges" and
 *  asked for a second one (visual dogfood, NY-04). */
export function ruleCountChangedWords(alerts: number): string {
  return `soc-ai wrote nothing. The rule has ${nn(alerts, 'alert', 'alerts')} to acknowledge. Press again to acknowledge ${alerts === 1 ? 'it' : 'them'} in Security Onion.`;
}

/** The two labels of the button that opens and closes the rules. */
export const SHOW_RULES = 'Show the rules';
export const HIDE_RULES = 'Hide the rules';

/** The line under the bulk bar when the selection holds a rule. */
export const RULE_ALERTS_STAY_OPEN = 'Archive and Dismiss of a rule write nothing to Security Onion. Its alerts stay open there.';

/** The heading of the rule section. */
export const RULE_SECTION_LABEL = 'Rules with open false positives';

// ---------------------------------------------------------------------------
// The selection of the page and the bulk bar (bulk plan, decision 19).
// ---------------------------------------------------------------------------

/** The verbs of the bulk bar of Needs you, in the order of the buttons. */
export const NEEDS_YOU_BULK_VERBS: readonly Verb[] = ['acknowledge', 'dismiss', 'archive'];

/** The `seen` of a rule row: the window and the reason filter of the page,
 *  as the rule handler of the server reads it (soc_ai/webui/bulk_handlers/
 *  rule.py, window_seen). A press on the row then acts on the false
 *  positives that the row states. */
export function ruleSeen(query: { since?: string; until?: string }, reasons: readonly string[] = []): string {
  return ['w', query.since ?? '', query.until ?? '', reasons.join(',')].join('|').slice(0, 128);
}

/** The target of one row of the list, or null for a row that no bulk verb
 *  takes: the one item of the alert groups names no group. A rule target is
 *  the rule name, with the window of the page in `seen`. */
export function needsYouTarget(item: Pick<NeedsYouItem, 'type' | 'id' | 'title'>, seen: string): BulkTarget | null {
  switch (item.type) {
    case 'investigation':
    case 'lead':
    case 'campaign':
      return { type: item.type, id: item.id };
    case 'rule':
      return { type: 'rule', id: item.title, seen };
    default:
      return null;
  }
}
