// ---------------------------------------------------------------------------
// The words and the helpers of the rule decisions.
//
// soc-ai gives a false positive verdict, and a guard holds the automatic
// acknowledge. The alert stays open on the grid. A rule decision lets the
// analyst acknowledge the open false positives of one rule at once. Every
// surface of a rule decision reads its words here: the row of Needs you, the
// rule page, the decision bar, the action card and the command palette.
// ---------------------------------------------------------------------------

import {
  getNeedsYouItems,
  getRuleDecisions,
  ruleDecisionHref,
  ruleKeyOf,
  type RuleDecisionDay,
  type RuleDecisionDetail,
  type RuleDecisionGroup,
  type RuleDecisionGroupName,
  type RuleDecisionListEntry,
  type RuleDecisionPlan,
  type RuleDecisionSample,
} from './api';
import { localInput, utcStamp } from './timeRange';

/** One rule that the command palette can open. */
export interface RuleTarget {
  key: string;
  name: string;
  href: string;
  /** The second line of the hit. */
  detail: string;
}

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);

/** "471 open false positives". */
export function openFalsePositivesWords(n: number): string {
  return `${n.toLocaleString()} open false ${plural(n, 'positive', 'positives')}`;
}

/** The key and the name of a list entry. An entry with no key takes the key
 *  of its name. Null when the entry names no rule. */
function entryRule(entry: RuleDecisionListEntry): { key: string; name: string } | null {
  const name = entry.ruleName?.trim() ?? '';
  const key = entry.ruleKey?.trim() || (name ? ruleKeyOf(name) : '');
  if (!key) return null;
  return { key, name: name || key };
}

/** The rules that the command palette finds: each rule with open false
 *  positives in Needs you, then each standing decision in force. One hit for
 *  each rule. A source that does not answer gives no hit. */
export async function paletteRules(): Promise<RuleTarget[]> {
  const [items, decisions] = await Promise.allSettled([
    Promise.resolve().then(() => getNeedsYouItems()),
    Promise.resolve().then(() => getRuleDecisions()),
  ]);
  const out = new Map<string, RuleTarget>();
  if (items.status === 'fulfilled') {
    for (const item of items.value?.items ?? []) {
      if (item.type !== 'rule' || out.has(item.id)) continue;
      out.set(item.id, {
        key: item.id,
        name: item.title,
        href: item.href || ruleDecisionHref(item.id),
        detail: `Rule decision. ${openFalsePositivesWords(item.count ?? 0)}.`,
      });
    }
  }
  if (decisions.status === 'fulfilled') {
    for (const entry of decisions.value?.standing ?? []) {
      const rule = entryRule(entry);
      if (!rule || out.has(rule.key)) continue;
      out.set(rule.key, {
        key: rule.key,
        name: rule.name,
        href: ruleDecisionHref(rule.key),
        detail: entry.endsAt
          ? `Rule decision. A standing decision is in force until ${utcStamp(entry.endsAt)}.`
          : 'Rule decision. A standing decision is in force.',
      });
    }
    // A rule that an analyst left open is in no row of Needs you.
    for (const entry of decisions.value?.leftOpen ?? []) {
      const rule = entryRule(entry);
      if (!rule || out.has(rule.key)) continue;
      out.set(rule.key, {
        key: rule.key,
        name: rule.name,
        href: ruleDecisionHref(rule.key),
        detail: `Rule decision. ${leftOpenEntryWords(entry)}`,
      });
    }
  }
  return [...out.values()];
}

/** The rules of `rules` whose name or detail holds the query. */
export function matchRules(rules: readonly RuleTarget[], q: string): RuleTarget[] {
  const query = q.trim().toLowerCase();
  if (query.length < 2) return [];
  return rules.filter((r) => r.name.toLowerCase().includes(query) || r.key.toLowerCase() === query);
}

// ── The rule page ───────────────────────────────────────────────────────────

/** The label above the rule name, and the title of a page with no name. */
export const RULE_PAGE_LABEL = 'Rule decision';

/** The heading of each group on the page. */
export const RULE_GROUP_TITLE: Record<RuleDecisionGroupName, string> = {
  confident: 'False positives with checked evidence',
  weak: 'False positives with weak evidence',
};

/** What each group is, in one or two sentences. */
export const RULE_GROUP_ABOUT: Record<RuleDecisionGroupName, string> = {
  confident: 'The evidence guards passed. A guard held the automatic acknowledge for the reasons below.',
  weak: 'soc-ai is not sure of these verdicts. Read the samples before you acknowledge them.',
};

/** A group with no open false positive. */
export const RULE_GROUP_EMPTY: Record<RuleDecisionGroupName, string> = {
  confident: 'No open false positive of this rule has checked evidence.',
  weak: 'No open false positive of this rule has weak evidence.',
};

/** The label of a hold reason when the server sends no label. The server
 *  gives the label of each reason. The console keeps these for a sample whose
 *  reason the group does not list. The words of the blocklist and flow holds,
 *  and of the unread earlier investigations, are the words of the server
 *  (HOLD_LABELS in soc_ai/webui/rule_decisions.py). */
const REASON_WORDS: Record<string, string> = {
  high_stakes: 'The rule is high stakes',
  below_threshold: 'The confidence is under the limit',
  no_investigation: 'The investigation retrieved no evidence',
  uncited: 'The report cites no evidence',
  ioc_hit: 'An indicator of the alert matched a blocklist or a MISP event',
  ioc_unread: 'soc-ai could not read the blocklist and MISP results of the alert',
  flow_unread: 'soc-ai could not read the records of the connection of the alert. Investigate the alert again',
  oracle_dissent: 'The Oracle disagrees with the verdict',
  oracle_other_verdict: 'The Oracle gave a verdict that is not a false positive',
  earlier_true_positive: 'An earlier investigation of the alert is a true positive',
  earlier_runs_unread: 'soc-ai could not read the earlier investigations of the alert',
  auto_ack_failed: 'The automatic acknowledge failed',
  auto_ack_off: 'The automatic acknowledge was off',
};

/** The words of a hold reason: the label of the group, else the label of
 *  the console, else the reason as the server sent it. */
export function reasonLabel(code: string | null | undefined, groups: readonly RuleDecisionGroup[]): string | null {
  if (!code) return null;
  for (const group of groups) {
    const found = group.reasons.find((r) => r.code === code);
    if (found?.label) return found.label;
  }
  return REASON_WORDS[code] ?? code;
}

const HOUR_MS = 3_600_000;

/** The Alerts page on one held alert, in the hour before and after its
 *  event. Null with no event time, and for an id that cannot sit in the
 *  quoted clause. */
export function heldAlertHref(alertId: string, eventAt: string | null): string | null {
  const at = eventAt ? Date.parse(eventAt) : NaN;
  if (!Number.isFinite(at) || !/^[^"\\\s]+$/.test(alertId)) return null;
  const p = new URLSearchParams();
  p.set('range', 'custom');
  p.set('from', localInput(at - HOUR_MS));
  p.set('to', localInput(at + HOUR_MS));
  p.set('hide_acked', 'false');
  p.set('q', `_id:"${alertId}"`);
  return `/alerts?${p}`;
}

/** A count of machines: the server sends a number, or the list itself. */
export function machineCount(value: number | readonly unknown[] | null | undefined): number | null {
  if (Array.isArray(value)) return value.length;
  return typeof value === 'number' ? value : null;
}

/** "471 open false positives of this rule: 470 with checked evidence, 1 with weak evidence." */
export function ruleSummaryWords(confident: number, weak: number): string {
  const total = confident + weak;
  if (total === 0) return 'No open false positive of this rule waits on you.';
  const parts = [`${confident.toLocaleString()} with checked evidence`];
  if (weak > 0) parts.push(`${weak.toLocaleString()} with weak evidence`);
  return `${openFalsePositivesWords(total)} of this rule: ${parts.join(', ')}.`;
}

/** The facts of a group in one line: the machines at each end and the span. */
export function groupFactsWords(group: RuleDecisionGroup): string {
  const sources = machineCount(group.sources);
  const destinations = machineCount(group.destinations);
  const out: string[] = [];
  if (sources !== null && destinations !== null) {
    out.push(
      `${sources.toLocaleString()} source ${plural(sources, 'machine', 'machines')} and ` +
        `${destinations.toLocaleString()} destination ${plural(destinations, 'machine', 'machines')}.`,
    );
  }
  if (group.firstEvent && group.lastEvent && group.firstEvent !== group.lastEvent) {
    out.push(`Events from ${utcStamp(group.firstEvent)} to ${utcStamp(group.lastEvent)}.`);
  } else if (group.firstEvent || group.lastEvent) {
    out.push(`Event ${utcStamp(group.firstEvent ?? group.lastEvent)}.`);
  }
  return out.join(' ');
}

/** The read of the grid, when the grid did not answer or soc-ai did not
 *  read it yet. Null when the last read is good. */
export function gridReadWords(gridAnswered: boolean, readAt: string | null): string | null {
  if (!readAt) {
    return 'soc-ai did not read the grid for these alerts yet. Each alert counts as open.';
  }
  if (gridAnswered) return null;
  return `The grid did not answer. The counts are from the read of ${utcStamp(readAt)}.`;
}

/** "The grid holds 1,204 open alerts of this rule in the last 30 days." Null
 *  when not counted. The window comes from the server. */
export function openAlertsWords(n: number | null | undefined, days?: number | null): string | null {
  if (typeof n !== 'number') return null;
  const window = typeof days === 'number' && days > 0 ? ` in the last ${days} ${plural(days, 'day', 'days')}` : '';
  return `The grid holds ${n.toLocaleString()} open ${plural(n, 'alert', 'alerts')} of this rule${window}.`;
}

/** The alarm of a rule that also holds a true positive verdict. */
export function truePositiveAlarmWords(n: number): string {
  return n === 1
    ? 'This rule also holds 1 true positive verdict. Read it before a decision.'
    : `This rule also holds ${n.toLocaleString()} true positive verdicts. Read them before a decision.`;
}

/** The words of one bar of the chart. */
export function dayWords(day: RuleDecisionDay): string {
  const parts = [`${day.confident.toLocaleString()} with checked evidence`];
  if (day.weak > 0) parts.push(`${day.weak.toLocaleString()} with weak evidence`);
  const total = day.confident + day.weak;
  return `${day.day} UTC: ${total.toLocaleString()} ${plural(total, 'investigation', 'investigations')}, ${parts.join(', ')}.`;
}

const DAY_MS = 86_400_000;
/** The most days the chart draws. An older day is outside the chart. */
export const MAX_CHART_DAYS = 400;

/** The days of the chart from the first to the last, with each day that the
 *  server does not send as zero. The axis is then linear in time. */
export function fillDays(days: readonly RuleDecisionDay[]): RuleDecisionDay[] {
  const parsed = days
    .map((d) => ({ d, t: Date.parse(`${d.day}T00:00:00Z`) }))
    .filter((p) => !Number.isNaN(p.t))
    .sort((a, b) => a.t - b.t);
  if (parsed.length === 0) return [];
  const byDay = new Map<number, RuleDecisionDay>();
  for (const p of parsed) {
    const was = byDay.get(p.t);
    byDay.set(
      p.t,
      was ? { day: was.day, confident: was.confident + p.d.confident, weak: was.weak + p.d.weak } : p.d,
    );
  }
  const last = parsed[parsed.length - 1].t;
  const first = Math.max(parsed[0].t, last - (MAX_CHART_DAYS - 1) * DAY_MS);
  const out: RuleDecisionDay[] = [];
  for (let t = first; t <= last; t += DAY_MS) {
    out.push(byDay.get(t) ?? { day: new Date(t).toISOString().slice(0, 10), confident: 0, weak: 0 });
  }
  return out;
}

/** The samples of one group, in the order of the server. */
export function samplesOf(samples: readonly RuleDecisionSample[], group: RuleDecisionGroupName): RuleDecisionSample[] {
  return samples.filter((s) => s.group === group);
}

// ── The decision bar ────────────────────────────────────────────────────────

/** The days of a standing decision when the server states none. The server
 *  reads the setting `rule_decision_days`, 30 by default, and sends the value
 *  as `standingDays`. */
export const STANDING_DAYS = 30;

/** The term of a standing decision in words: "30 days", "1 day". A value that
 *  is no whole number of 1 or more reads as the default. */
export function standingTerm(days?: number | null): string {
  const n = typeof days === 'number' && Number.isInteger(days) && days >= 1 ? days : STANDING_DAYS;
  return n === 1 ? '1 day' : `${n.toLocaleString()} days`;
}

/** The false positives that the main button takes: "the 470 false positives
 *  with checked evidence". With the weak ones it names the whole count. A rule
 *  with none that has checked evidence offers the group with weak evidence. */
function selectionWords(confident: number, weak: number, includeWeak: boolean): string {
  // Each open false positive is on the machines of a true positive: the
  // button waits for the third choice, and it names no count of 0.
  if (confident + weak === 0) return 'the false positives';
  if (confident === 0 && weak > 0) {
    return weak === 1
      ? 'the 1 false positive with weak evidence'
      : `the ${weak.toLocaleString()} false positives with weak evidence`;
  }
  if (includeWeak && weak > 0) {
    const n = confident + weak;
    return n === 1 ? 'the 1 false positive' : `the ${n.toLocaleString()} false positives`;
  }
  return confident === 1
    ? 'the 1 false positive with checked evidence'
    : `the ${confident.toLocaleString()} false positives with checked evidence`;
}

/** The count of the write of a plan: the alerts of the selected
 *  investigations and the alerts that inherit their verdict. 0 with no plan. */
export function planWrites(plan: RuleDecisionPlan | null | undefined): number {
  return plan ? plan.alerts + plan.inherit : 0;
}

/** The main button. With a plan the label states the full count of the write:
 *  "Acknowledge 34 alerts in Security Onion" (RU3a). The label named the 15
 *  investigations before, and a line below added 19 alerts. With no plan the
 *  count of the alerts is unknown, and the label names the false positives. */
export function acknowledgeLabel(
  confident: number,
  weak: number,
  includeWeak: boolean,
  plan: RuleDecisionPlan | null = null,
): string {
  const writes = planWrites(plan);
  if (writes > 0 && confident + weak > 0) return `Acknowledge ${alertsWords(writes)} in Security Onion`;
  return `Acknowledge ${selectionWords(confident, weak, includeWeak)}`;
}

/** The false positives that the press takes, in words: "the 1 false
 *  positive with checked evidence". */
export function acknowledgeSelection(confident: number, weak: number, includeWeak: boolean): string {
  return selectionWords(confident, weak, includeWeak);
}

/** The check box of the weak group. */
export function includeWeakLabel(weak: number): string {
  return `Also the ${weak.toLocaleString()} with weak evidence`;
}

export const WEAK_NOT_SURE = 'soc-ai is not sure of these verdicts.';
/** The link of the rule page to the samples of the weak group. */
export const READ_SAMPLES_FIRST = 'Read the samples first.';
export const INCLUDE_WEAK_HINT = `${WEAK_NOT_SURE} ${READ_SAMPLES_FIRST}`;

/** The place of the samples of one group on the rule page. */
export function samplesId(group: RuleDecisionGroupName): string {
  return `rule-samples-${group}`;
}

const alertsWords = (n: number) => `${n.toLocaleString()} ${plural(n, 'alert', 'alerts')}`;

/** The plan of the choice that the bar offers, or null. */
export function planFor(
  plans: readonly RuleDecisionPlan[] | null | undefined,
  includeWeak: boolean,
  includeTruePositivePairs = false,
): RuleDecisionPlan | null {
  return (
    (plans ?? []).find(
      (p) => p.includeWeak === includeWeak && (p.includeTruePositivePairs ?? false) === includeTruePositivePairs,
    ) ?? null
  );
}

/** The way out of a rule whose every choice acknowledges no alert. The rule
 *  waited in Needs you, and its page offered no way to finish it (review 2
 *  B3). */
export const RULE_WAY_OUT =
  'No choice on this page acknowledges an alert. Open an investigation of this rule and change its verdict, or archive the investigation.';

/** The same way out when a feed hit holds alerts open. The words of the server
 *  follow it, and they name the Alerts page. */
export const RULE_NO_WRITE = 'No choice on this page acknowledges an alert.';

/** The false positives that each choice of the bar takes, by group. `tp` marks
 *  the ones on the machines of a true positive. */
export interface OpenCounts {
  confident: number;
  weak: number;
  tpConfident: number;
  tpWeak: number;
}

/** The counts of the choices. No decision takes a false positive that a feed
 *  lists, so with such an alert the counts come from the plans. The counts of
 *  the groups hold the listed ones too, and the check box then offered a false
 *  positive that the press leaves out. */
export function openCounts(d: RuleDecisionDetail): OpenCounts {
  const tpConfident = Math.min(d.confident.count, d.truePositivePairs?.confident ?? 0);
  const tpWeak = Math.min(d.weak.count, d.truePositivePairs?.weak ?? 0);
  const stored = {
    confident: d.confident.count - tpConfident,
    weak: d.weak.count - tpWeak,
    tpConfident,
    tpWeak,
  };
  if (!d.planKnown || !(d.plans ?? []).some((p) => (p.heldFeed ?? 0) > 0)) return stored;
  const taken = (weak: boolean, tp: boolean) => planFor(d.plans, weak, tp)?.investigations;
  const confident = taken(false, false);
  const every = taken(true, false);
  if (confident === undefined || every === undefined) return stored;
  const onPairs = (taken(false, true) ?? confident) - confident;
  const everyOnPairs = (taken(true, true) ?? every) - every;
  return {
    confident,
    weak: Math.max(0, every - confident),
    tpConfident: Math.max(0, onPairs),
    tpWeak: Math.max(0, everyOnPairs - onPairs),
  };
}

/** The open false positives on the machines of a true positive, and what the
 *  main button does with them. */
export function truePositivePairsWords(n: number): string {
  return n === 1
    ? '1 of the open false positives is on the machines of a true positive. The main button leaves it out.'
    : `${n.toLocaleString()} of the open false positives are on the machines of a true positive. ` +
        'The main button leaves them out.';
}

/** The third choice: the false positives on the machines of the true positive. */
export function includeTruePositivePairsLabel(n: number): string {
  return `Also the ${n.toLocaleString()} on the machines of the true positive`;
}

export const INCLUDE_TRUE_POSITIVE_PAIRS_HINT =
  'A true positive verdict stands on these machines. Read it before you acknowledge them.';

/** The mark of a day of a true positive on the chart. */
export const TRUE_POSITIVE_DAY_WORDS = 'A true positive of this rule is on this day.';

/** What the main button writes, before the press: the alerts of the
 *  investigations, the alerts that inherit, and the alerts that stay open.
 *  With no plan the count of the alerts is unknown. */
export function acknowledgeWrites(
  n: number,
  plan: RuleDecisionPlan | null = null,
  opts: {
    known?: boolean;
    scanMax?: number | null;
    days?: number | null;
    /** The false positives that the press takes, such as "the 1 false
     *  positive with checked evidence". The sentence then names them in
     *  place of "these investigations": the bar had a line of its own for
     *  them, and five numbers stood in 100 px (finding queue-15). */
    selection?: string;
  } = {},
): string {
  const tail = 'Each investigation records this decision. No verdict changes.';
  if (!plan) {
    const what = n === 1 ? '1 investigation' : `${n.toLocaleString()} investigations`;
    const unknown = opts.known === false ? ' The grid did not answer, so the count of the alerts is unknown.' : '';
    return (
      `Writes: soc-ai acknowledges the alerts of ${what} and the alerts that inherit their verdict in Security Onion.` +
      `${unknown} ${tail}`
    );
  }
  const parts = [
    `Writes: soc-ai acknowledges ${alertsWords(plan.alerts)} of ${opts.selection ?? 'these investigations'} and ` +
      `${alertsWords(plan.inherit)} that inherit their verdict in Security Onion.`,
  ];
  const older = plan.older ?? 0;
  if (older > 0 && typeof opts.days === 'number' && opts.days > 0) {
    // Why the write can exceed the count of the grid on the same page (RU3a).
    const window = `${opts.days} ${plural(opts.days, 'day', 'days')}`;
    parts.push(
      older === 1
        ? `1 of these alerts is older than ${window}. The count of the grid reads the last ${window} and leaves it out.`
        : `${older.toLocaleString()} of these alerts are older than ${window}. ` +
            `The count of the grid reads the last ${window} and leaves them out.`,
    );
  }
  if (plan.held > 0) {
    parts.push(
      plan.held === 1
        ? '1 alert of this rule stays open: a verdict of its own holds it.'
        : `${plan.held.toLocaleString()} alerts of this rule stay open: a verdict of their own holds them.`,
    );
  }
  if (plan.capped) {
    const max = typeof opts.scanMax === 'number' ? ` at ${alertsWords(opts.scanMax)}` : '';
    parts.push(`The scan of the grid stopped${max}. More alerts can inherit the verdict.`);
  }
  parts.push(tail);
  return parts.join(' ');
}

/** The second choice. It states the term that the server sends. The line
 *  under the button states the scope: the label was a sentence (finding
 *  queue-15). */
export function standingLabel(days?: number | null): string {
  return `Acknowledge for ${standingTerm(days)}`;
}

/** What the second choice writes, and what stays guarded. With no investigation
 *  to take, the decision acknowledges no alert now. */
export function standingWrites(n: number, days?: number | null): string {
  const what =
    n === 0 ? 'no alert' : `the alerts of ${n === 1 ? '1 investigation' : `${n.toLocaleString()} investigations`}`;
  return (
    `Writes: soc-ai acknowledges ${what} now. For ${standingTerm(days)}, soc-ai also acknowledges each later ` +
    'false positive of this rule. A later verdict with weak evidence still waits on you. ' +
    'A true positive verdict on the rule ends the decision.'
  );
}

// ── Leave open: the decision that writes nothing ────────────────────────────

/** The third choice. The label states the write, with the term that the
 *  server sends. */
export function leaveOpenLabel(days?: number | null): string {
  return `Leave open for ${standingTerm(days)}`;
}

/** What the third choice does, and when the rule returns. */
export function leaveOpenWrites(days?: number | null): string {
  return (
    `Writes nothing to Security Onion. soc-ai takes this rule out of Needs you for ${standingTerm(days)}. ` +
    'Each alert stays open, and no verdict changes. ' +
    'The rule returns at the end of the term, or when it gets a true positive verdict.'
  );
}

/** Why the console offers no "Leave open". */
export function leaveOpenRefusedWords(why: string | null | undefined): string {
  return `soc-ai offers no "Leave open" for this rule. ${why?.trim() || 'The server gives no reason.'}`;
}

/** The decision in force. */
export function leftOpenInForceWords(s: { by: string; at: string; endsAt: string }): string {
  return (
    `${s.by} left this rule open at ${utcStamp(s.at)}. The rule is out of Needs you until ${utcStamp(s.endsAt)}. ` +
    'soc-ai wrote nothing to Security Onion.'
  );
}

export const END_LEAVE_OPEN_LABEL = 'Put the rule back in Needs you';
export const END_LEAVE_OPEN_WRITES =
  'soc-ai ends the decision, and the rule waits in Needs you again. This writes nothing to Security Onion.';

/** The result of the press of "Leave open". */
export const LEFT_OPEN_RESULT = 'The rule is out of Needs you. soc-ai wrote nothing to Security Onion.';

// ── Mute: the rule decision page states and changes it ──────────────────────

/** Where "Tune rule" on an Alerts row opens: the decision page of the rule,
 *  which holds the decision and the mute. A group with no rule name has no
 *  rule to decide on, so its link opens Detection tuning. */
export function tuneRule(name: string, kind?: string | null): { href: string; title: string } {
  if (kind === 'unnamed' || !name.trim()) return { href: '/config#detection-tuning', title: 'Open Detection tuning' };
  return { href: ruleDecisionHref(ruleKeyOf(name)), title: 'Open the rule decision' };
}

/** The words of the rule link of an Alerts row. A true positive row reads
 *  "Rule": "Tune rule" asked to tune a rule that caught a threat (review
 *  D6). Each other row reads "Tune rule". */
export function ruleLinkLabel(verdict: string | null | undefined): string {
  return verdict === 'true_positive' ? 'Rule' : 'Tune rule';
}

/** The hover of the rule link of a true positive row. */
export const RULE_LINK_TP_TITLE = 'Open the page of the rule. A true positive of this rule stands.';

/** What a mute does. Every surface of a mute reads this sentence. */
export const MUTE_ABOUT = 'Mute hides the alerts of this rule in soc-ai. Mute writes nothing to Security Onion.';

/** What a muted rule still gets. */
export const MUTED_EFFECT =
  'A muted rule gives no item in Needs you, and this page counts no false positive of it. ' +
  'soc-ai still investigates the alerts of the rule.';

export const MUTE_LABEL = 'Mute';
export const UNMUTE_LABEL = 'Unmute';
export const MUTE_ADMIN_ONLY = 'Only an admin can mute or unmute a rule.';

/** The mute state of the rule in one sentence. */
export function muteStateWords(mute: { by: string; at: string | null } | null | undefined): string {
  if (!mute) return 'This rule is not muted.';
  return mute.at ? `${mute.by} muted this rule at ${utcStamp(mute.at)}.` : `${mute.by} muted this rule.`;
}

/** "Held: {reason}." with one period. A label of the server ends with a
 *  period, and the sample read "alert.." (dogfood 2026-11-19, D17). */
export function heldWords(reason: string): string {
  return `Held: ${reason.trim().replace(/\.+$/, '')}.`;
}

/** Why the console offers no standing decision. */
export function standingRefusedWords(why: string | null): string {
  return `soc-ai offers no standing decision for this rule. ${why?.trim() || 'The server gives no reason.'}`;
}

export const NOTE_LABEL = 'Note';
export const NOTE_HINT = 'The note is optional. The record of the decision keeps it.';

/** A standing decision in force. */
export function standingInForceWords(s: { by: string; at: string; endsAt: string; acknowledged: number }): string {
  return (
    `A standing decision is in force until ${utcStamp(s.endsAt)}. ${s.by} made it at ${utcStamp(s.at)}. ` +
    `soc-ai acknowledged ${s.acknowledged.toLocaleString()} later false ${plural(s.acknowledged, 'positive', 'positives')} under it.`
  );
}

export const END_STANDING_LABEL = 'End the standing decision';
export const END_STANDING_WRITES =
  'Writes: soc-ai ends the standing decision. Each later false positive of this rule waits on you again.';

/** The progress of a decision that soc-ai still writes. */
export function progressWords(alerts: number | null): string {
  const so = typeof alerts === 'number' && alerts > 0 ? ` ${alerts.toLocaleString()} acknowledged so far.` : '';
  return `soc-ai acknowledges the alerts in Security Onion.${so}`;
}

/** The result of a decision: "Acknowledged 1,204 alerts." A failed
 *  decision states the failure first. */
export function resultWords(r: { state: string; alerts: number | null; failed: number | null }): string {
  const alerts = r.alerts ?? 0;
  const failed = r.failed ?? 0;
  // A count of failed writes shows only when one failed (finding rq-8).
  const counts =
    `Acknowledged ${alerts.toLocaleString()} ${plural(alerts, 'alert', 'alerts')}.` +
    (failed > 0 || r.state === 'failed' ? ` ${failed.toLocaleString()} failed.` : '');
  return r.state === 'failed' ? `The decision failed. ${counts} Press a button to try again.` : counts;
}

/** The receipt of a decision that soc-ai finished: who, what and when, in
 *  UTC. "ana acknowledged 1,204 alerts in Security Onion at 2026-11-14 12:00
 *  UTC." The result read "Acknowledged 4 alerts. 0 failed." with no person
 *  and no time (finding rq-8). A count of failed writes shows only when one
 *  failed. */
export function doneReceiptWords(r: {
  decision: string;
  by: string;
  at: string;
  alerts: number | null;
  failed: number | null;
}): string {
  const alerts = r.alerts ?? 0;
  const failed = r.failed ?? 0;
  const acked = `${alerts.toLocaleString()} ${plural(alerts, 'alert', 'alerts')}`;
  const head =
    r.decision === 'standing'
      ? `${r.by} made a standing decision at ${utcStamp(r.at)}. soc-ai acknowledged ${acked} in Security Onion.`
      : `${r.by} acknowledged ${acked} in Security Onion at ${utcStamp(r.at)}.`;
  return failed > 0 ? `${head} ${failed.toLocaleString()} ${plural(failed, 'write', 'writes')} failed.` : head;
}

/** Why a standing decision ended, in words. */
export function endCauseWords(cause: string | null | undefined): string | null {
  if (!cause) return null;
  switch (cause) {
    case 'expired':
      // A record does not hold its term, and the setting can change later.
      return 'The term of the decision ended.';
    case 'analyst':
    case 'ended':
    case 'ended_by_analyst':
      return 'An analyst ended it.';
    case 'true_positive':
      return 'A true positive verdict on the rule ended it.';
    case 'undone':
      // The Undo of the bulk Dismiss that left the rule open (dogfood round 2, U-7).
      return 'The Undo of the bulk press ended it.';
    default:
      return cause;
  }
}

/** One record of the history of the rule, in words. */
/** The words of a group of the reason filter of a decision. */
const GROUP_WORDS: Record<string, string> = {
  confident: 'Checked evidence',
  weak: 'Weak evidence',
};

/** The window of an acknowledge from a bulk press, in one or two sentences:
 *  "It took the false positives with an event time from 2026-12-01 00:00 UTC
 *  to 2026-12-08 00:00 UTC. It took only these hold reasons: Weak evidence."
 *  Empty for a decision on the whole rule. */
export function decisionWindowWords(r: { since?: string | null; until?: string | null; reasons?: readonly string[] }): string {
  const parts: string[] = [];
  if (r.since && r.until) {
    parts.push(`It took the false positives with an event time from ${utcStamp(r.since)} to ${utcStamp(r.until)}.`);
  } else if (r.since) {
    parts.push(`It took the false positives with an event time from ${utcStamp(r.since)} on.`);
  } else if (r.until) {
    parts.push(`It took the false positives with an event time up to ${utcStamp(r.until)}.`);
  }
  const reasons = (r.reasons ?? []).filter(Boolean);
  if (reasons.length > 0) {
    const words = reasons.map((code) => GROUP_WORDS[code] ?? REASON_WORDS[code] ?? code);
    parts.push(`It took only these hold reasons: ${words.join('; ')}.`);
  }
  return parts.join(' ');
}

/** The alerts that a decision on record left open for a feed hit. Empty for none. */
function leftForFeedWords(n: number | null | undefined): string {
  if (!n) return '';
  return n === 1
    ? ' It left 1 alert open, because a blocklist or a MISP event lists an indicator of the alert.'
    : ` It left ${n.toLocaleString()} alerts open, because a blocklist or a MISP event lists an indicator of each one.`;
}

/** The open alerts that a decision on record did not count. Empty for none. */
function leftNotCountedWords(n: number | null | undefined): string {
  if (!n) return '';
  return n === 1
    ? ' It left 1 more alert open, because the button did not count it.'
    : ` It left ${n.toLocaleString()} more alerts open, because the button did not count them.`;
}

export function historyWords(r: {
  decision: string;
  by: string;
  at: string;
  state: string;
  alerts: number | null;
  failed: number | null;
  endedAt: string | null;
  endCause: string | null;
  since?: string | null;
  until?: string | null;
  reasons?: readonly string[];
  heldFeed?: number;
  notCounted?: number;
}): string {
  const cause = endCauseWords(r.endCause);
  const ended = r.endedAt ? ` It ended at ${utcStamp(r.endedAt)}.${cause ? ` ${cause}` : ''}` : '';
  // A mute and an unmute are lines of the record (range walk 2026-11-22, w9).
  // Neither writes to Security Onion.
  if (r.decision === 'mute') {
    return `${r.by} muted the rule at ${utcStamp(r.at)}. soc-ai hides its alerts and writes nothing to Security Onion.`;
  }
  if (r.decision === 'unmute') {
    return `${r.by} unmuted the rule at ${utcStamp(r.at)}. The Alerts list shows its alerts again.`;
  }
  if (r.decision === 'leave_open') {
    // The decision acknowledged nothing: the record states no count of alerts.
    return `${r.by} left the rule open at ${utcStamp(r.at)}. soc-ai wrote nothing to Security Onion.${ended}`;
  }
  const window = r.decision === 'acknowledge' ? decisionWindowWords(r) : '';
  // A failed decision states the failed try first. The line read "admin
  // acknowledged the false positives", then "The decision failed" and "0
  // failed" together (recheck of round 2, WALK-14). A count of failed writes
  // shows only when one failed.
  if (r.state === 'failed') {
    const tried =
      r.decision === 'standing'
        ? `${r.by} tried to make a standing decision at ${utcStamp(r.at)}.`
        : `${r.by} tried to acknowledge the false positives at ${utcStamp(r.at)}.`;
    const alerts = r.alerts ?? 0;
    const failed = r.failed ?? 0;
    const counts =
      `Acknowledged ${alerts.toLocaleString()} ${plural(alerts, 'alert', 'alerts')}.` +
      (failed > 0 ? ` ${failed.toLocaleString()} ${plural(failed, 'write', 'writes')} failed.` : '');
    return `${tried} The try failed.${window ? ` ${window}` : ''} ${counts} Press a button to try again.${ended}`;
  }
  const what =
    r.decision === 'standing'
      ? `${r.by} made a standing decision at ${utcStamp(r.at)}.`
      : `${r.by} acknowledged the false positives at ${utcStamp(r.at)}.`;
  const result =
    r.state === 'acknowledging'
      ? progressWords(r.alerts)
      : `${resultWords(r)}${leftNotCountedWords(r.notCounted)}${leftForFeedWords(r.heldFeed)}`;
  return `${what}${window ? ` ${window}` : ''} ${result}${ended}`;
}

/** The count of the muted rules that the Alerts list hides (w9). */
export function mutedHiddenWords(n: number): string {
  return n === 1 ? '1 muted rule hidden.' : `${n.toLocaleString()} muted rules hidden.`;
}

// ── The action card of an investigation ─────────────────────────────────────

/** The line beside the open Acknowledge of an open false positive. */
export function ruleOpenWords(n: number): string {
  return `This rule has ${openFalsePositivesWords(n)}.`;
}

/** The link of that line. */
export const DECIDE_ON_RULE = 'Decide on the rule';

/** The head of the actions of an open false positive: "This false positive is
 *  1 of 29 open on its rule." The link names the step. */
export function ruleDecisionHeadWords(n: number): string {
  return `This false positive is 1 of ${n.toLocaleString()} open on its rule.`;
}

/** The receipt of an acknowledge that a rule decision wrote. */
export function ruleReceiptWords(at: string | null | undefined): string {
  return at
    ? `The analyst acknowledged this with the rule decision of ${utcStamp(at)}.`
    : 'The analyst acknowledged this with a rule decision.';
}

/** The link of the receipt. */
export const OPEN_RULE_DECISION = 'Open the rule decision';

// ── The standing decisions on Needs you ─────────────────────────────────────

export const STANDING_FOLD_TITLE = 'Standing rule decisions';

/** One standing decision in force, in words. */
export function standingEntryWords(e: Pick<RuleDecisionListEntry, 'endsAt' | 'acknowledged' | 'by' | 'at'>): string {
  const parts: string[] = [];
  parts.push(e.endsAt ? `In force until ${utcStamp(e.endsAt)}.` : 'In force.');
  if (typeof e.acknowledged === 'number') {
    parts.push(
      `soc-ai acknowledged ${e.acknowledged.toLocaleString()} later false ${plural(e.acknowledged, 'positive', 'positives')} under it.`,
    );
  }
  if (e.by && e.at) parts.push(`${e.by} made it at ${utcStamp(e.at)}.`);
  return parts.join(' ');
}

export const LEFT_OPEN_FOLD_TITLE = 'Rules left open';

/** One rule that an analyst left open, in words. */
export function leftOpenEntryWords(e: Pick<RuleDecisionListEntry, 'endsAt' | 'by' | 'at'>): string {
  const parts: string[] = [];
  parts.push(e.endsAt ? `Out of Needs you until ${utcStamp(e.endsAt)}.` : 'Out of Needs you.');
  if (e.by && e.at) parts.push(`${e.by} left it open at ${utcStamp(e.at)}.`);
  return parts.join(' ');
}

/** The rule of a list entry for the fold: its name and its page. */
export function standingEntryRule(e: RuleDecisionListEntry): { name: string; href: string } | null {
  const rule = entryRule(e);
  return rule ? { name: rule.name, href: ruleDecisionHref(rule.key) } : null;
}
