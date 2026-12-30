// The words of the bulk verbs. The bulk bar and the chat card read them, so
// both state the same label for one plan of the server.
//
//   bulkLabel        the button: "Acknowledge 5 rules · 1,121 alerts"
//   bulkEffectLine   the line under the button: what one press writes, for
//                    each type of a Dismiss (dismissEffects)
//   bulkResultLine   the toast after the press, and the progress line
//
// Every number is a count of the server. The console never counts targets
// itself.

import type { BulkPlan, BulkPress, ItemType, Verb } from './bulkApi';

const VERB_WORD: Record<Verb, string> = {
  acknowledge: 'Acknowledge',
  dismiss: 'Dismiss',
  archive: 'Archive',
  restore: 'Restore',
};

const PAST_WORD: Record<string, string> = {
  acknowledge: 'Acknowledged',
  dismiss: 'Dismissed',
  archive: 'Archived',
  restore: 'Restored',
};

const NOUNS: Record<ItemType, [string, string]> = {
  investigation: ['investigation', 'investigations'],
  rule: ['rule', 'rules'],
  lead: ['lead', 'leads'],
  campaign: ['campaign', 'campaigns'],
  alert_group: ['group', 'groups'],
  hunt: ['hunt', 'hunts'],
  notification: ['notification', 'notifications'],
};

/** A count as the console prints it: "1,121". */
export function bulkCount(n: number): string {
  return Math.max(0, Math.round(n)).toLocaleString('en-US');
}

/** "1 rule", "5 rules". */
export function countNoun(n: number, singular: string, plural: string): string {
  return `${bulkCount(n)} ${n === 1 ? singular : plural}`;
}

/** The noun of a selection: the noun of its one type, or "item" for a mix. */
export function bulkNoun(n: number, byType?: Partial<Record<ItemType, number>> | null): string {
  const types = Object.entries(byType ?? {})
    .filter(([, c]) => (c ?? 0) > 0)
    .map(([t]) => t as ItemType);
  const [singular, plural] = types.length === 1 ? NOUNS[types[0]] : ['item', 'items'];
  return countNoun(n, singular, plural);
}

/** The skip of a record past the cap of one press: the Acknowledge of 200
 *  investigations, of 200 rules, or the cap of the inner calls. */
const OVER_CAP = 'over_cap';

/** The records of a plan past the cap of one press. A second press takes them. */
function overCap(plan: BulkPlan): number {
  return (plan.skips ?? []).find((s) => s.reason === OVER_CAP)?.count ?? 0;
}

/** The sentence after the effect of a plan that the cap cut. */
export const PRESS_AGAIN = 'Press again for the rest.';

/** What a label knows of the selection beside the plan: the types, and the
 *  records that matched before the cap. */
export interface BulkLabelContext {
  byType?: Partial<Record<ItemType, number>> | null;
  /** The records that matched before the cap of the press. */
  total?: number | null;
  /** The records that the press froze: at most the cap. The label states
   *  "N of total" only when the total is over this count. */
  count?: number | null;
}

/**
 * The label of a verb button: "Acknowledge 5 rules · 1,121 alerts", "Archive
 * 21 investigations", or "Archive 2,000 of 3,410 investigations" over the cap.
 * With no answer of the grid, an Acknowledge counts the false positives of the
 * store: "Acknowledge 5 rules · 1,121 false positives".
 */
export function bulkLabel(verb: Verb, plan: BulkPlan, ctx: BulkLabelContext = {}): string {
  const total = ctx.total ?? null;
  const frozen = ctx.count ?? plan.applies;
  // The cap of the freeze cuts the selection, and the cap of one press cuts
  // the plan: "Acknowledge 200 of 463 investigations" (decision 30, dogfood
  // 2026-12-16).
  const over = overCap(plan);
  const items =
    total != null && total > frozen
      ? `${bulkCount(plan.applies)} of ${bulkNoun(total, ctx.byType)}`
      : over > 0
        ? `${bulkCount(plan.applies)} of ${bulkNoun(plan.applies + over, ctx.byType)}`
        : bulkNoun(plan.applies, ctx.byType);
  const head = `${VERB_WORD[verb]} ${items}`;
  if (verb !== 'acknowledge' || plan.alerts == null) return head;
  // Over the cap of the alerts, the label states the part: "2,000 of 2,400
  // alerts" (decision 30).
  const cut = plan.alerts_total != null && plan.alerts_total > plan.alerts;
  const many = cut ? (plan.alerts_total ?? 0) : plan.alerts;
  const unit = plan.alerts_known
    ? many === 1
      ? 'alert'
      : 'alerts'
    : many === 1
      ? 'false positive'
      : 'false positives';
  const count = cut ? `${bulkCount(plan.alerts)} of ${bulkCount(many)}` : bulkCount(plan.alerts);
  return `${head} · ${count} ${unit}`;
}

/** The sentence of the inherited alerts of an Acknowledge of rules. A row
 *  counts the investigations of a rule, and the button counts the alerts that
 *  the press writes. The rows add up to less (panel 1.6.2, L17). */
export const RULE_ACK_CAP_LINE =
  'The count includes the alerts that inherit the verdict of a rule, up to 2,000 alerts.';

/** The same fact when the grid did not answer: the count is then the count of
 *  the store, and it holds no inherited alert. */
export const RULE_ACK_CAP_UNKNOWN_LINE =
  'The press also takes the alerts that inherit the verdict of a rule, up to 2,000 alerts.';

/** The sentence of the false positives that an Acknowledge of rules leaves
 *  out because they are on the machines of a true positive. The rule page
 *  states the same fact. The banner and the rule row read two counts with no
 *  reason before (dogfood 2026-12-16). */
export function onTruePositiveWords(n: number): string {
  return n === 1
    ? '1 false positive with checked evidence is on the machines of a true positive. This button leaves it out.'
    : `${bulkCount(n)} false positives with checked evidence are on the machines of a true positive. This button leaves them out.`;
}

/** The skip reason of a rule whose open false positives all have a feed hit. */
const FEED_HOLD = 'rule_feed_hold';

/** The sentence of the alerts that an Acknowledge of rules leaves open for a
 *  feed hit. The chat card states the same words
 *  (`held_feed_words` of catalog_bulk.py). */
export function heldFeedWords(n: number): string {
  return n === 1
    ? 'A blocklist or a MISP event lists an indicator of 1 alert. This button leaves it open. Acknowledge it on the Alerts page.'
    : `A blocklist or a MISP event lists an indicator of each of ${bulkCount(n)} alerts. This button leaves them open. Acknowledge one on the Alerts page.`;
}

/** The line under a verb button: what one press writes, and where. With the
 *  types of the selection, an Acknowledge of rules states the cap of the
 *  inherited alerts too. */
export function bulkEffectLine(
  verb: Verb,
  plan: BulkPlan,
  byType?: Partial<Record<ItemType, number>> | null,
): string {
  const effect = verbEffect(verb, plan, byType);
  return overCap(plan) > 0 ? `${effect} ${PRESS_AGAIN}` : effect;
}

/** The effect of an Acknowledge of rules whose alerts Security Onion holds
 *  closed already. `NO_OPEN_ALERT_LINE` of the chat catalog states the same. */
export const NO_OPEN_ALERT_LINE =
  'Security Onion holds no open alert of these false positives. The press takes them out of Needs you.';

/** The line of an Acknowledge of rules that writes no alert. Security Onion
 *  holds each alert as acknowledged, or a feed hit holds it open. The chat
 *  catalog states the same words (`no_write_line` of catalog_bulk.py). */
export function noWriteLine(plan: Pick<BulkPlan, 'held_feed'>): string {
  const listed = plan.held_feed ?? 0;
  return listed > 0
    ? `The press writes no alert. It takes each false positive that Security Onion holds as acknowledged out of Needs you. ${heldFeedWords(listed)}`
    : NO_OPEN_ALERT_LINE;
}

/** True when an Acknowledge of rules writes no alert, with every option on. */
function closesOnly(plan: BulkPlan, byType?: Partial<Record<ItemType, number>> | null): boolean {
  const held = typesOf(byType);
  const weak = plan.options?.include_weak as { adds_alerts?: number } | undefined;
  return (
    held.length === 1 &&
    held[0] === 'rule' &&
    plan.applies > 0 &&
    plan.alerts === 0 &&
    plan.alerts_known &&
    (weak?.adds_alerts ?? 0) === 0
  );
}

/** The rules that a Dismiss leaves out, for each reason: one rule, and more.
 *  The words follow `_SKIP_SENTENCES` of catalog_bulk.py. */
const LEFT_OUT_RULES: Record<string, [string, string]> = {
  rule_has_true_positive: [
    'that holds a true positive verdict that stands',
    'that hold a true positive verdict that stands',
  ],
  rule_left_open: ['that is left open already', 'that are left open already'],
};

/** One sentence for each reason of a rule that the Dismiss leaves out. The
 *  bar read "Dismiss 9 rules" beside 11 selected rules, with no reason
 *  (visual dogfood, NY-29). */
function leftOutRules(plan: BulkPlan): string {
  return (plan.skips ?? [])
    .filter((s) => s.count > 0 && s.reason in LEFT_OUT_RULES)
    .map((s) => ` This button leaves out ${countNoun(s.count, 'rule', 'rules')} ${LEFT_OUT_RULES[s.reason][s.count === 1 ? 0 : 1]}.`)
    .join('');
}

function verbEffect(verb: Verb, plan: BulkPlan, byType?: Partial<Record<ItemType, number>> | null): string {
  const n = plan.applies;
  switch (verb) {
    case 'acknowledge': {
      const head = 'This writes the acknowledge to Security Onion. No undo exists.';
      if (closesOnly(plan, byType)) return `${noWriteLine(plan)} No undo exists.`;
      const rules = (byType?.rule ?? 0) > 0 ? ` ${plan.alerts_known ? RULE_ACK_CAP_LINE : RULE_ACK_CAP_UNKNOWN_LINE}` : '';
      const held = plan.on_true_positive ?? 0;
      const listed = plan.held_feed ?? 0;
      const tp =
        (held > 0 ? ` ${onTruePositiveWords(held)}` : '') + (listed > 0 ? ` ${heldFeedWords(listed)}` : '');
      return plan.alerts_known
        ? `${head}${rules}${tp}`
        : `${head} The grid did not answer. The alert count is not known.${rules}${tp}`;
    }
    case 'dismiss':
      return `${dismissEffects(plan, byType)} Writes nothing to Security Onion.${leftOutRules(plan)}`;
    case 'archive': {
      // The line names the true positives, as the line of a Dismiss does
      // (visual dogfood, HHC-24).
      const rawTps = plan.options?.true_positives;
      const tps = typeof rawTps === 'number' ? Math.min(rawTps, n) : 0;
      if (tps > 0) {
        const what = bulkNoun(n, plan.by_type ?? byType);
        const out = 'out of the lists';
        const words = tps === 1 ? 'a true positive' : 'true positives';
        const line = tps < n ? `${what} ${out}, ${bulkCount(tps)} of them ${words}` : `${what}, ${n === 1 ? words : `all ${words}`}, ${out}`;
        return `Takes ${line}. ${leavesNeedsYou(n)} Writes nothing to Security Onion.`;
      }
      return outsideNeedsYou(byType)
        ? `Takes ${countNoun(n, 'item', 'items')} out of the lists. Writes nothing to Security Onion.`
        : `Takes ${countNoun(n, 'item', 'items')} out of the lists. ${leavesNeedsYou(n)} Writes nothing to Security Onion.`;
    }
    case 'restore':
      return outsideNeedsYou(byType)
        ? `Puts ${countNoun(n, 'item', 'items')} back in the lists. Writes nothing to Security Onion.`
        : `Puts ${countNoun(n, 'item', 'items')} back in the lists. ${comesToNeedsYou(n)} Writes nothing to Security Onion.`;
  }
}

/** The part of an Archive that leaves Needs you. The line said that each
 *  archived record leaves Needs you, and most of them did not wait there
 *  (visual dogfood, HHC-24). `_leaves_needs_you` of catalog_bulk.py states
 *  the same words. */
function leavesNeedsYou(n: number): string {
  return n === 1 ? 'If it waits, it leaves Needs you too.' : 'Those that wait leave Needs you too.';
}

/** The part of a Restore that comes back to Needs you. A record that did not
 *  wait before its archive does not go there. `_comes_to_needs_you` of
 *  catalog_bulk.py states the same words. */
function comesToNeedsYou(n: number): string {
  return n === 1 ? 'If it waits, it comes back to Needs you too.' : 'Those that wait come back to Needs you too.';
}

/** The order of the sentences of a Dismiss line: the order of the types. */
const DISMISS_ORDER: ItemType[] = ['investigation', 'rule', 'lead', 'campaign', 'notification'];

/** The effect of a Dismiss on `n` records of one type, or null for a type
 *  with no Dismiss. */
function dismissSentence(
  type: ItemType,
  n: number,
  days: number | null,
  fps: number | null,
  waiting: number,
  truePositives: number,
): string | null {
  const its = n === 1 ? 'its' : 'their';
  switch (type) {
    case 'investigation': {
      const what = countNoun(n, 'investigation', 'investigations');
      // The line names the true positives (panel 1.6.2, M1).
      if (truePositives > 0 && truePositives < n) {
        const tps = truePositives === 1 ? 'a true positive' : 'true positives';
        return `Takes ${what} out of Needs you, ${bulkCount(truePositives)} of them ${tps}, and declines ${its} waiting actions.`;
      }
      const all = truePositives < n ? '' : n === 1 ? ', a true positive,' : ', all true positives,';
      return `Takes ${what}${all} out of Needs you and declines ${its} waiting actions.`;
    }
    case 'rule': {
      const term = days ? `${bulkCount(days)} days` : 'the term of the decision';
      // The decision takes the whole rule out of Needs you, so the line
      // counts the open false positives of each age that leave with it. In
      // the 24 hour window a row stated 1, and 247 left (recheck of round 2,
      // WALK-06). A plan of an older server has no count.
      if (fps != null) {
        const Its = n === 1 ? 'Its' : 'Their';
        // A rule can wait for its held alerts alone.
        const took = [
          ...(fps > 0 || waiting === 0 ? [countNoun(fps, 'open false positive', 'open false positives')] : []),
          ...(waiting > 0 ? [countNoun(waiting, 'held alert', 'held alerts')] : []),
        ].join(' and ');
        const later = waiting > 0 ? 'false positives and held alerts' : 'false positives';
        return (
          `Takes ${countNoun(n, 'rule', 'rules')} out of Needs you for ${term} with ${its} ${took} of any age. ` +
          `${Its} later ${later} leave Needs you too.`
        );
      }
      return `Takes ${countNoun(n, 'rule', 'rules')} and ${its} later false positives out of Needs you for ${term}.`;
    }
    case 'lead':
      return `Sets ${countNoun(n, 'lead', 'leads')} to dismissed with the reason.`;
    case 'campaign':
      return `Closes ${countNoun(n, 'campaign', 'campaigns')} with the reason.`;
    case 'notification':
      return `Hides ${countNoun(n, 'notification', 'notifications')} for you.`;
    default:
      return null;
  }
}

/**
 * The effect of a Dismiss for each type: "Closes 2 campaigns with the reason.
 * Takes 3 rules and their later false positives out of Needs you for 30 days."
 * The counts come from `by_type` of the plan: the records that the Dismiss
 * changes. A plan of an older server has no such counts, so a selection of
 * one type takes `applies` for that type, and a mix states the effect with no
 * count by type. `dismiss_effects` of the chat catalog states the same line.
 */
export function dismissEffects(plan: BulkPlan, byType?: Partial<Record<ItemType, number>> | null): string {
  let counts: Partial<Record<ItemType, number>> = plan.by_type ?? {};
  if (typesOf(counts).length === 0) {
    const held = typesOf(byType);
    counts = held.length === 1 ? { [held[0]]: plan.applies } : {};
  }
  const raw = plan.options?.leave_open_days;
  const days = typeof raw === 'number' && raw > 0 ? raw : null;
  const rawFps = plan.options?.open_false_positives;
  const fps = typeof rawFps === 'number' && rawFps >= 0 ? rawFps : null;
  const rawHeld = plan.options?.held_alerts;
  const waiting = typeof rawHeld === 'number' && rawHeld > 0 ? rawHeld : 0;
  const rawTps = plan.options?.true_positives;
  const tps = typeof rawTps === 'number' ? rawTps : 0;
  const sentences = DISMISS_ORDER.filter((t) => (counts[t] ?? 0) > 0)
    .map((t) => dismissSentence(t, counts[t] ?? 0, days, fps, waiting, tps))
    .filter((s): s is string => s !== null);
  if (sentences.length === 0) return `Declines what soc-ai asks for on ${countNoun(plan.applies, 'item', 'items')}.`;
  return sentences.join(' ');
}

/** The types of a selection: the types with one or more records. */
function typesOf(byType?: Partial<Record<ItemType, number>> | null): ItemType[] {
  return Object.entries(byType ?? {})
    .filter(([, c]) => (c ?? 0) > 0)
    .map(([t]) => t as ItemType);
}

/** The types that are items of Needs you (`SCOPE_TYPES.needs_you` of the server). */
const NEEDS_YOU_TYPES: ItemType[] = ['investigation', 'rule', 'lead', 'campaign', 'alert_group'];

/** True when no record of the selection can be an item of Needs you: a hunt
 *  or a notification. The effect line then leaves Needs you out. */
function outsideNeedsYou(byType?: Partial<Record<ItemType, number>> | null): boolean {
  const held = typesOf(byType);
  return held.length > 0 && !held.some((t) => NEEDS_YOU_TYPES.includes(t));
}

/** The sentence of a known cause of a press that ended before its end, or
 *  null. A restart, the cap of the writes and an error read as a full
 *  success (integrated review 2026-12-15). */
function knownCause(cause: string | null, answered = false): string | null {
  if (!cause) return null;
  if (cause === 'grid') {
    // An HTTP 502 is an answer. The toast said "did not answer" for it.
    return answered ? ' Security Onion did not accept the write.' : ' Security Onion did not answer.';
  }
  if (cause === 'audit' || cause === 'audit_stopped') return ' soc-ai cannot write the audit trail.';
  if (cause === 'stopped') return ' The press stopped.';
  if (cause === 'restart') return ' soc-ai restarted before the end of the press.';
  if (cause === 'inner_call_cap') return ' The press reached its cap of writes. Press again for the rest.';
  if (cause === 'error') return ' An error stopped the press.';
  const status = /^http_(\d{3})$/.exec(cause);
  if (status) return ` The server refused a write with the status ${status[1]}.`;
  return null;
}

/** The two forms of the refusal hint of the server (`refused_hint` of
 *  soc_ai/webui/bulk_writes.py): one refused write, and more. */
const REFUSED_WRITE = 'Security Onion did not accept the write.';
const REFUSED_WRITES = 'Security Onion did not accept the writes.';

/** The hint that each failed record of an Acknowledge shares, or null. The
 *  toast counts the failed alerts of the whole press, so the hint of one
 *  record would claim a cause for the others. */
function sharedHint(press: BulkPress): string | null {
  const hints = new Set(press.failed.map((f) => (f.hint === REFUSED_WRITES ? REFUSED_WRITE : f.hint) || null));
  if (hints.size !== 1) return null;
  const [hint] = hints;
  return hint === REFUSED_WRITE && (press.alerts_failed ?? 0) > 1 ? REFUSED_WRITES : hint;
}

/** The last sentence of a toast: the cause of the press, else the hint of
 *  the failed records, else that the press stopped early. An Acknowledge
 *  that states its alerts gives a hint only when each failed record has it. A failed
 *  Acknowledge read "1 item failed." with no reason (dogfood 2026-12-16). */
function causeSentence(press: BulkPress): string {
  const known = knownCause(press.cause, press.cause_answered);
  if (known) return known;
  const hint =
    press.verb === 'acknowledge' && press.undo_of == null && alertParts(press)
      ? sharedHint(press)
      : press.failed.find((f) => f.hint)?.hint;
  if (hint) return ` ${hint}`;
  return press.cause ? ' The press stopped before its end.' : '';
}

/** The tone of the toast of a press: a failed press is danger, a press that
 *  stopped or left records is a warning, and a full press is a success. */
export function bulkTone(press: BulkPress): 'danger' | 'warn' | 'success' | 'info' {
  if (press.state === 'failed') return 'danger';
  if (press.state === 'partial' || press.state === 'stopped') return 'warn';
  // Alerts that the button did not count stay open.
  if (press.not_counted) return 'warn';
  // A press that found no open alert wrote nothing: no success (final
  // review F8). The row press of a group says the same in the info tone.
  if (noOpenAlerts(press)) return 'info';
  // A record that the press left still waits, and a success closes by itself
  // (panel 1.6.2, O12). A record with no open alert was handled before.
  const left = press.skipped.some((s) => s.reason !== NO_OPEN_ALERTS);
  return left || press.held_feed ? 'warn' : 'success';
}

/** The skip reason of a group or a campaign with no open alert. */
const NO_OPEN_ALERTS = 'no_open_alerts';

/** True when an Acknowledge ended with no write: each record held no open
 *  alert, and nothing failed or waits. */
function noOpenAlerts(press: BulkPress): boolean {
  return (
    press.verb === 'acknowledge' &&
    press.undo_of == null &&
    press.state !== 'running' &&
    press.alerts === 0 &&
    press.done === 0 &&
    press.failed.length === 0 &&
    press.held_back === 0 &&
    press.unconfirmed === 0 &&
    !press.cause &&
    press.skipped.length > 0 &&
    press.skipped.every((s) => s.reason === NO_OPEN_ALERTS)
  );
}

/** The noun of the skipped records when they share one type. */
function skippedNoun(press: BulkPress, fallback: [string, string]): [string, string] {
  const first = press.skipped[0]?.type;
  return first && first in NOUNS && press.skipped.every((s) => s.type === first) ? NOUNS[first] : fallback;
}

/** "Security Onion holds no open alert of those groups in the window." The
 *  hint of the server names one record, and the line read "soc-ai left 4
 *  groups. ... of the group" (final review F8). */
function noOpenSentence(n: number, noun: [string, string], hint: string | null | undefined): string {
  if (n === 1 && hint) return hint;
  return `Security Onion holds no open alert of ${n === 1 ? `the ${noun[0]}` : `those ${noun[1]}`} in the window.`;
}

/** The four parts of the alerts of an Acknowledge press, or null for a server
 *  that does not state them. */
function alertParts(press: BulkPress): { failed: number; unconfirmed: number; noWrite: number } | null {
  const { alerts_failed: failed, alerts_unconfirmed: unconfirmed, alerts_no_write: noWrite } = press;
  if (typeof failed !== 'number' || typeof unconfirmed !== 'number' || typeof noWrite !== 'number') return null;
  return { failed, unconfirmed, noWrite };
}

/** The alert sentences of an ended Acknowledge press. The four counts add up to
 *  the alerts of the plan: "Acknowledged 2 of 6 alerts. 1 alert failed. 3
 *  alerts got no write." The line counted items for the trouble, and the
 *  numbers did not add up (dogfood 2026-12-16, F13). */
function ackAlertSentences(press: BulkPress, parts: { failed: number; unconfirmed: number; noWrite: number }): string[] {
  const planned = press.alerts_planned;
  const out = [
    planned != null && press.alerts < planned
      ? `Acknowledged ${bulkCount(press.alerts)} of ${countNoun(planned, 'alert', 'alerts')}.`
      : `Acknowledged ${countNoun(press.alerts, 'alert', 'alerts')}.`,
  ];
  if (parts.failed > 0) out.push(`${countNoun(parts.failed, 'alert', 'alerts')} failed.`);
  if (parts.unconfirmed > 0) {
    out.push(`Security Onion did not confirm the acknowledge of ${countNoun(parts.unconfirmed, 'alert', 'alerts')}.`);
  }
  if (parts.noWrite > 0) out.push(`${countNoun(parts.noWrite, 'alert', 'alerts')} got no write.`);
  return out;
}

/**
 * The toast after a press, or the progress line of a press that still works.
 * "Archived 21 items.", "Acknowledged 640 of 1,121 alerts.",
 * "Acknowledged 2 of 6 alerts. 1 alert failed. 3 alerts got no write. Security
 * Onion did not answer."
 *
 * `undone` is the verb of the press that an undo takes back. The glossary gives
 * Restore to the Archive, so the undo of a Dismiss reads "Undid the dismissal
 * of 2 items." (visual dogfood, NY2-14).
 */
export function bulkResultLine(press: BulkPress, itemType?: string | null, undone?: string | null): string {
  // The noun of the one type of a chat card: "Dismissed 2 leads." The card of
  // leads read "Dismissed 2 items." (range test of 2026-12-21, CHAT2-10).
  const [one, many] = itemType && itemType in NOUNS ? NOUNS[itemType as ItemType] : ['item', 'items'];
  const ack = press.verb === 'acknowledge';
  const undoWord = undone === 'dismiss' ? 'Undid the dismissal of' : 'Restored';
  const verb = press.undo_of != null ? undoWord : (PAST_WORD[press.verb] ?? 'Changed');
  const parts: string[] = [];
  if (press.state === 'running') {
    if (ack && press.alerts_planned != null) {
      parts.push(`${verb} ${bulkCount(press.alerts)} of ${countNoun(press.alerts_planned, 'alert', 'alerts')}.`);
    } else {
      parts.push(`${verb} ${bulkCount(press.done)} of ${countNoun(press.count, one, many)}.`);
    }
    return parts.join(' ');
  }
  if (noOpenAlerts(press)) {
    // The row press says the same of one group: no alert waits, and soc-ai
    // wrote nothing (final review F8, walker D6).
    const noun = skippedNoun(press, [one, many]);
    const n = press.skipped.length;
    const of = n === 1 ? `the ${noun[0]}` : `the ${countNoun(n, noun[0], noun[1])}`;
    return [
      `No alert of ${of} waits for an acknowledge.`,
      'soc-ai wrote nothing.',
      noOpenSentence(n, noun, press.skipped[0].hint),
    ].join(' ');
  }
  // Each record that the press left held no open alert, and nothing failed.
  // The planned alerts with no write are the alerts of those records: they
  // were handled before the press. The line read "Acknowledged 1 of 6 alerts.
  // 5 alerts got no write." beside the reason, and "2 items" beside "those
  // groups" (final review F8).
  const others = press.skipped.filter((s) => s.reason !== 'changed');
  const leftHandled = ack && others.length > 0 && others.every((s) => s.reason === NO_OPEN_ALERTS);
  const allHandled =
    leftHandled &&
    others.length === press.skipped.length &&
    press.failed.length === 0 &&
    press.held_back === 0 &&
    press.unconfirmed === 0 &&
    !press.cause &&
    press.state === 'done';
  const leftNoun: [string, string] = allHandled ? skippedNoun(press, [one, many]) : [one, many];
  // An Acknowledge states its alerts in four parts. The items that it left
  // keep their own sentence below, and the trouble counts no item.
  const alertsOf = ack && press.undo_of == null ? alertParts(press) : null;
  if (alertsOf && allHandled && alertsOf.failed === 0 && alertsOf.unconfirmed === 0) {
    parts.push(`Acknowledged ${countNoun(press.alerts, 'alert', 'alerts')}.`);
  } else if (alertsOf) {
    parts.push(...ackAlertSentences(press, alertsOf));
  } else {
    parts.push(
      ack
        ? `${verb} ${countNoun(press.alerts, 'alert', 'alerts')}.`
        : `${verb} ${countNoun(press.done, one, many)}.`,
    );
  }
  const changed = press.skipped.filter((s) => s.reason === 'changed').length;
  const otherSkips = press.skipped.length - changed;
  if (changed > 0) {
    // An undo compares each record with the state that its press wrote, so a
    // record that it leaves changed after that press. The page did not load
    // again (dogfood round 2, U-9).
    const since = press.undo_of != null ? 'the press' : 'the page loaded';
    parts.push(
      `${countNoun(changed, one, many)} changed after ${since}. soc-ai left ${changed === 1 ? 'it' : 'them'}.`,
    );
  }
  if (otherSkips > 0) {
    // One reason for each skip: the toast states its hint. A Dismiss that
    // soc-ai refused read "soc-ai left 1 item." with no reason (dogfood
    // 2026-12-16).
    const same = others.every((s) => s.reason === others[0].reason);
    const hint =
      same && others[0].reason === NO_OPEN_ALERTS
        ? noOpenSentence(otherSkips, skippedNoun(press, [one, many]), others[0].hint)
        : same
          ? others[0].hint
          : null;
    parts.push(`soc-ai left ${countNoun(otherSkips, leftNoun[0], leftNoun[1])}.${hint ? ` ${hint}` : ''}`);
  }
  // The alerts that a feed hit holds open. When each skip is such a rule, the
  // hint of the skip above states the fact already.
  const saidByHint = others.length > 0 && others.every((s) => s.reason === FEED_HOLD);
  if (press.held_feed && press.held_feed_note && !saidByHint) parts.push(press.held_feed_note);
  // The alerts that opened after the count of the button, and the alerts past
  // the cap. The press wrote each counted alert and left these open.
  if (press.not_counted && press.not_counted_note) parts.push(press.not_counted_note);
  // A part of the grid did not answer the read of an alert group, so the press
  // ends as partial. The note gives the reason of that end.
  if (press.read_incomplete_note) parts.push(press.read_incomplete_note);
  if (alertsOf) return parts.join(' ') + causeSentence(press);
  if (press.failed.length > 0) {
    parts.push(`${countNoun(press.failed.length, one, many)} failed.`);
  }
  // A press that ended early: the targets that the work never reached got no
  // write too. A restart leaves them with no result of their own.
  const reached = press.done + press.skipped.length + press.failed.length + press.held_back + press.unconfirmed;
  const unreached = press.state === 'stopped' || press.cause ? Math.max(0, press.count - reached) : 0;
  const noWrite = press.held_back + unreached;
  if (noWrite > 0) {
    parts.push(`${countNoun(noWrite, one, many)} got no write.`);
  }
  // ``unconfirmed`` counts items, for example alert groups, and one item can
  // hold many writes. The line read "did not confirm 1 write" for a group of
  // 6 writes (recheck 2026-12-16, finding 21).
  if (press.unconfirmed > 0) {
    parts.push(
      `Security Onion did not confirm the writes of ${countNoun(press.unconfirmed, one, many)}.`,
    );
  }
  return parts.join(' ') + causeSentence(press);
}
