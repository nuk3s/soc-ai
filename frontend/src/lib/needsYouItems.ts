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

import type { LeadObservation, NeedsYouItem, NeedsYouItemType } from './api';
import { kindLabel } from './kinds';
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
];
/** The order of the list in one text. */
export const NEEDS_YOU_SCOPE = NEEDS_YOU_SCOPE_STEPS.join(' ');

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
 *  floor reads "200+". `held` counts the rows that the page holds after a
 *  close or a Dismiss of this page: "Other investigations · 0 wait · 1
 *  decided on this page". The heading read "· 0" over the held row (second
 *  walk on the range 2026-11-23, K6). */
export function needsYouGroupHeading(group: NeedsYouGroup, n: number | null, floor = false, held = 0): string {
  const label = NEEDS_YOU_GROUP_LABEL[group];
  if (held > 0) {
    const decided = `${held.toLocaleString()} decided on this page`;
    if (n === null) return `${label} · ${decided}`;
    const verb = n === 1 && !floor ? 'waits' : 'wait';
    return `${label} · ${n.toLocaleString()}${floor ? '+' : ''} ${verb} · ${decided}`;
  }
  return n === null ? label : `${label} · ${n.toLocaleString()}${floor ? '+' : ''}`;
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

/** The time of the event that the order reads: "Event 2026-11-14 09:00 UTC".
 *  An item with no event time says so. */
export function needsYouEventWords(eventAt: string | null | undefined): string {
  return eventAt ? `Event ${utcStamp(eventAt)}` : 'Event time unknown';
}

/** The label of the time of a campaign row: the last activity of the
 *  campaign, the later of its last event and its last alert. The row named
 *  it "Event", and its sentence named an earlier event time (walk 4
 *  2026-12-07, decide-y5). */
export const CAMPAIGN_TIME_LABEL = 'Last activity';
export function needsYouTimeWords(item: { type: string; eventAt?: string | null }): string {
  if (item.type === 'campaign' && item.eventAt) return `${CAMPAIGN_TIME_LABEL} ${utcStamp(item.eventAt)}`;
  return needsYouEventWords(item.eventAt);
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
export function ruleCountWords(item: Pick<NeedsYouItem, 'count' | 'confident' | 'weak'>): string {
  const count = item.count ?? 0;
  const head = count === 1 ? '1 investigation' : `${count.toLocaleString()} investigations`;
  const parts: string[] = [];
  if ((item.confident ?? 0) > 0) parts.push(`${(item.confident ?? 0).toLocaleString()} with checked evidence`);
  if ((item.weak ?? 0) > 0) parts.push(`${(item.weak ?? 0).toLocaleString()} with weak evidence`);
  return parts.length > 0 ? `${head}: ${parts.join(', ')}` : head;
}

/** The span of the open events of a rule: "Events from {oldest} to
 *  {newest}". One time when both are the same. Null with no time. */
export function ruleSpanWords(since: string | null, eventAt: string | null | undefined): string | null {
  // One event: the right column of the row states its time. The row printed
  // "Event <time>" twice (finding queue-20).
  if (!since || !eventAt || since === eventAt) return null;
  return `Events from ${utcStamp(since)} to ${utcStamp(eventAt)}`;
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

/** A bare context key of the model, such as `host_alert_profile`. */
const CONTEXT_KEY = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;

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

/** The headline of a row with no document id and no context key. Row titles
 *  printed the output of the model: "(cites sQlrbKABrLbNECWiIyA5, ...)",
 *  "Payload wJnSaKABrLbNECWi6VwJ confirms" and "(host_alert_profile)". The
 *  ids are the cited evidence of the expanded row and of the investigation
 *  page. A parenthesis that holds another word stays whole. */
export function needsYouHeadline(text: string): string {
  const out = text
    .replace(/\s*\(([^()]*)\)/g, (whole, inner: string) => {
      const items = inner
        .replace(/^\s*cites?:?\s+/i, '')
        .split(/[,;]\s*|\s+and\s+/)
        .map((x) => x.trim())
        .filter(Boolean);
      return items.length > 0 && items.every((x) => isDocumentId(x) || CONTEXT_KEY.test(x)) ? '' : whole;
    })
    .split(/(\s+)/)
    .map((part) => {
      const bare = part.replace(/[.,;:]+$/, '');
      return isDocumentId(bare) ? part.slice(bare.length) : part;
    })
    .join('');
  return out.replace(/\s{2,}/g, ' ').replace(/\s+([.,;:])/g, '$1').trim();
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
