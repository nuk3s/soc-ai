// ---------------------------------------------------------------------------
// The Needs you list: one list the analyst works from top to bottom.
//
// The server sends the items of this week first, then the older items
// (soc_ai/api/webui/needs_you_facts.py, order_key, QU2). The page shows two
// parts, threat decisions and housekeeping, and in each part the two age
// groups. Inside an age group the order is campaigns, true positive
// investigations, leads, other investigations, rules, then the alert
// groups. Inside each group the impact, the severity and the newest event
// decide. Inside the group of the rules the count with checked evidence
// decides, then the newest event: a rule states no impact (D11). The page
// keeps that order: one rule for the order, on the server.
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
import { closeSigns } from './headline';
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
  'An investigation with another verdict shows after the true positive of its activity. ' +
    'When that true positive is older, the investigation shows in the older items.',
  'In each age group, the most important come first: campaigns, true positives, ' +
    'leads, other investigations, rules with open false positives, then alert groups.',
  'Each group sorts by impact, severity and newest event. The rules sort by the count with checked ' +
    'evidence, the largest first, and then by newest event.',
  'Three or more other investigations with the same result stand in one line, at the place of the first one. ' +
    'An investigation beyond its authorization keeps its own row, and so does an investigation ' +
    'with a differing verdict on its activity.',
];
/** Why a campaign stands above a true positive with a high confidence. The
 *  fold stated the order and no reason, and it stands below the list (panel
 *  1.6.2, M10). */
export const CAMPAIGN_FIRST_REASON =
  'In each age group, a campaign comes first because one decision covers its investigations.';
/** The first age group of the list that holds a campaign and another item: the
 *  reason stands under its heading "Campaigns", one time. It was the first line
 *  of the list, above the first item (visual dogfood, NY-13). */
export function campaignLeads<T extends { items: readonly Pick<NeedsYouItem, 'type'>[] }>(ages: readonly T[]): T | undefined {
  return ages.find(
    ({ items }) => items.some((i) => i.type === 'campaign') && items.some((i) => i.type !== 'campaign'),
  );
}
/** The order of the list in one text. */
export const NEEDS_YOU_SCOPE = NEEDS_YOU_SCOPE_STEPS.join(' ');

/** The tag of an investigation row beyond its authorization, and its hover
 *  (review 2 B4). The row showed no tag, and only its hidden detail named the
 *  fact. */
export const BEYOND_AUTHORIZATION_TAG = 'Beyond the authorization';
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

/** "Longest wait: 14 minutes", for the line of the investigations with the
 *  same result, and the start of that wait. Null when no row holds a time. */
export function longestWait(
  items: readonly Pick<NeedsYouItem, 'since'>[],
  now = Date.now(),
): { text: string; old: boolean; since: string } | null {
  const oldest = items
    .flatMap(({ since }) => (since && !Number.isNaN(Date.parse(since)) ? [since] : []))
    .sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const age = oldest ? waitAge(oldest, now) : null;
  return age && { text: age.text.replace(/^Waits (?:for )?/, 'Longest wait: '), old: age.old, since: oldest };
}

/** The hover text of a machine chip: the name and the address, or what soc-ai
 *  does not hold of them. */
export function machineTitle(m: { name: string | null; address: string | null }): string {
  const name = m.name ? `Name: ${m.name}.` : 'soc-ai holds no name for this machine.';
  const address = m.address ? `Address: ${m.address}.` : 'soc-ai holds no address for this machine.';
  return `${name} ${address}`;
}

// ── The groups of the list (OW5) ────────────────────────────────────────────

/** The groups of the list, in the order of the server (needs_you_facts.group_of). */
export type NeedsYouGroup = 'campaign' | 'true_positive' | 'lead' | 'other' | 'alerts' | 'rule';

export const NEEDS_YOU_GROUP_LABEL: Record<NeedsYouGroup, string> = {
  campaign: 'Campaigns',
  true_positive: 'True positive investigations',
  lead: 'Leads',
  other: 'Other investigations',
  alerts: 'Alert groups with no verdict',
  rule: 'Rules with open false positives',
};

/** The group of an item: a true positive investigation is a group of its own. */
export function needsYouGroupOf(item: Pick<NeedsYouItem, 'type' | 'verdict'>): NeedsYouGroup {
  if (item.type === 'investigation') return item.verdict === 'true_positive' ? 'true_positive' : 'other';
  return item.type;
}

/** "True positive investigations · 13". No count when it is not known. A
 *  floor reads "200+". `held` counts the decided rows that the page holds:
 *  "Other investigations · 0 wait · 1 decided". A colleague can have decided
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

/** The items in their groups, the order of the server kept. */
export function needsYouGroups<T extends Pick<NeedsYouItem, 'type' | 'verdict'>>(
  items: readonly T[],
): { group: NeedsYouGroup; items: T[] }[] {
  const out: { group: NeedsYouGroup; items: T[] }[] = [];
  for (const item of items) {
    const group = needsYouGroupOf(item);
    const last = out[out.length - 1];
    if (last && last.group === group) last.items.push(item);
    else out.push({ group, items: [item] });
  }
  return out;
}

// ── The rows with one sentence (panel of 1.6.2, O5) ─────────────────────────

/** The fewest equal sentences that make a fold. */
const FOLD_MIN = 3;

/** The general sentence of a verdict that a check lowered. The server writes it
 *  (_NOT_SUPPORTED in soc_ai/agent/gates.py), and
 *  tests/test_p162_verdict_text_close.py holds the two equal. */
const LOWERED_LINE = 'The evidence does not support the answer of the model';

/** One place of a group: a row, or a fold of rows that state one sentence. */
export type NeedsYouEntry<T> = { fold: false; item: T } | { fold: true; key: string; line: string; items: T[] };

/** The rows of a group, with the rows that state one sentence in one fold.
 *  After a sweep about 20 rows of "Other investigations" led with the same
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
    const line = needsYouGroupOf(item) === 'other' && !item.authorization?.beyond ? lineOf(item) : '';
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

const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

/** The highest severity of the rows, or null when no row holds one. */
export function foldSeverity(items: readonly Pick<NeedsYouItem, 'severity'>[]): (typeof SEVERITIES)[number] | null {
  return SEVERITIES.find((sev) => items.some((item) => item.severity === sev)) ?? null;
}

/** What the sweeps added to the investigations that wait. The count of the page
 *  rose while an analyst worked, and nothing named the cause (panel of 1.6.2,
 *  O5). `waiting` is the count of the investigations that wait, or null when it
 *  is not known: "these investigations" pointed at no noun (visual dogfood,
 *  NY-22). Null when no sweep added one. */
export function sweepAddedWords(n: number, waiting: number | null, floor = false): string | null {
  if (n <= 0) return null;
  const count = `${floor ? 'at least ' : ''}${n.toLocaleString('en-US')}`;
  const of = (total: number) => (total === 1 ? 'investigation that waits' : 'investigations that wait');
  const added =
    waiting === null ? `${count} ${of(n)}` : waiting === 1 ? `the 1 ${of(1)}` : `${count} of the ${waiting.toLocaleString('en-US')} ${of(waiting)}`;
  return `In the last 24 hours, sweeps of Alerts added ${added}.`;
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

/** The order of the groups inside an age group: the order of the server
 *  (needs_you_facts.group_of). */
const GROUP_RANK: Record<NeedsYouGroup, number> = {
  campaign: 0,
  true_positive: 1,
  lead: 2,
  other: 3,
  rule: 4,
  alerts: 5,
};

type SectionItem = Pick<NeedsYouItem, 'type' | 'part' | 'ageGroup' | 'eventAt'> &
  Partial<Pick<NeedsYouItem, 'verdict' | 'relatedGroupId'>>;

/** The age group that each item shows in. The server sorts by the age group
 *  first, so a "needs more info" verdict of this week led the older true
 *  positive of its activity. An investigation with another verdict shows in
 *  the older items when each true positive of its activity is older: the
 *  worst verdict of an activity leads (review 2026-11-23, R44). */
function shownAges<T extends SectionItem>(items: readonly T[], now: number): Map<T, NeedsYouAge> {
  const own = new Map(items.map((item) => [item, needsYouAgeOf(item, now)]));
  // For each activity with a true positive: true when one is of this week.
  const tpThisWeek = new Map<string, boolean>();
  for (const item of items) {
    if (item.type !== 'investigation' || item.verdict !== 'true_positive' || !item.relatedGroupId) continue;
    tpThisWeek.set(item.relatedGroupId, !!tpThisWeek.get(item.relatedGroupId) || own.get(item) === 'week');
  }
  return new Map(
    items.map((item) => {
      const lead =
        item.type === 'investigation' && item.verdict !== 'true_positive' && item.relatedGroupId
          ? tpThisWeek.get(item.relatedGroupId)
          : undefined;
      return [item, lead === false ? 'older' : (own.get(item) ?? 'older')];
    }),
  );
}

/** The items in their parts, and in each part in the two age groups, the
 *  order of the server kept inside each. A part with no item is left out.
 *  A part that holds items shows both age groups, an empty one included.
 *  An item that shows with the older true positive of its activity takes
 *  the place of its group in the older items. */
export function needsYouSections<T extends SectionItem>(
  items: readonly T[],
  now = Date.now(),
): { part: NeedsYouPart; ages: { age: NeedsYouAge; items: T[] }[] }[] {
  return PARTS.map((part) => {
    const inPart = items.filter((item) => needsYouPartOf(item) === part);
    const shown = shownAges(inPart, now);
    return {
      part,
      ages: AGES.map((age) => {
        const aged = inPart.filter((item) => shown.get(item) === age);
        const moved = aged.some((item) => needsYouAgeOf(item, now) !== age);
        return {
          age,
          items: moved
            ? [...aged].sort((a, b) => GROUP_RANK[needsYouGroupOf(a)] - GROUP_RANK[needsYouGroupOf(b)])
            : aged,
        };
      }).filter((a) => a.items.length > 0),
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

/** A bare context key of the model, such as `host_alert_profile`. It has three
 *  words or more, as in plainHeadline. A name such as svc_backup has two, and
 *  stays. */
const CONTEXT_KEY = /^[a-z][a-z0-9]*(?:_[a-z0-9]+){2,}$/;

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
  // "(id svc_sql_prod)" can name an account, so a context key after "id" stays.
  return tidy(dropBareIds(dropIdLists(text, (x, named) => !named && CONTEXT_KEY.test(x))));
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
 *  open false positives for Rules, and nothing for another type. */
export function olderLineWords(
  older: NeedsYouOlder | null | undefined,
  filter: NeedsYouItemType | null = null,
): string | null {
  if (!older) return null;
  const { investigations, falsePositives } = olderCounts(older, filter);
  const parts = [
    investigations > 0 ? nn(investigations, 'investigation', 'investigations') : null,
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
