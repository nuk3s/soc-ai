import type { AckGroupResult, EscalateGroupResult } from './api';
import { utcClock } from './clock';
import { plural } from './plural';
import { GRID_CHECK, NO_SECOND_CASE, failedCauseWords } from './writeWords';

// ---------------------------------------------------------------------------
// What a group ack or a group escalate is allowed to claim it did.
//
// These live here rather than in Alerts.tsx because they have two callers, and
// for a while only one of them knew that. The Alerts console's strip was
// rewritten as the write path learned to distinguish its outcomes — a case
// withheld from a duplicate, an alert Security Onion had merely acknowledged,
// a claim from an earlier escalate whose outcome is unknown, a case created
// with nothing attached. The investigation drawer's settled-action bar calls
// the SAME two endpoints and kept reporting "Escalated N of M events to a
// case", which is the pre-1.5 story: it read `escalated` and `total` and threw
// the rest away.
//
// So the drawer would call an empty case a successful escalate, and never
// named the case id an operator has to go and close. Alerts.tsx cannot be the
// home for the shared version — it renders the drawer, so importing back the
// other way is a cycle.
//
// The rule every clause below follows: one fact, one source, one sentence, or
// nothing at all. Four outcomes arriving as one number is what produced the
// original defect, where "17 already escalated" counted seventeen alerts that
// had no case while the one alert that really did collect a second case was
// reported as a clean escalate.
// ---------------------------------------------------------------------------

/** The tail both ack surfaces share: what is left, and what will never leave.
 *
 * Two different facts, and conflating them was the defect. `remaining` is work
 * this press did not get to, and another press will do it. `already_acked` is
 * work Security Onion has already recorded that its own index cannot hide from
 * a query, so those rows stay on screen no matter how many times the button is
 * pressed — an operator who is not told that reads a working button as a broken
 * one. */
export function ackTail(r: {
  capped: boolean;
  remaining?: number;
  already_acked?: number;
}): string {
  const parts = ackTailParts(r);
  return parts.length ? ` · ${parts.join(' · ')}` : '';
}

/** The facts of the tail, each one a clause with no full stop. A message of
 *  whole sentences adds the stop to each part. */
export function ackTailParts(r: { capped: boolean; remaining?: number; already_acked?: number }): string[] {
  const parts: string[] = [];
  const remaining = r.remaining ?? 0;
  const already = r.already_acked ?? 0;
  if (already > 0) {
    parts.push(
      `${plural(already, 'alert')} already acknowledged in Security Onion. This index cannot hide them, so they stay listed`,
    );
  }
  if (remaining > 0) {
    parts.push(
      r.capped
        ? `${plural(remaining, 'alert')} left. Press again to continue`
        : `${plural(remaining, 'alert')} left`,
    );
  }
  return parts;
}

/** True when an ack press wrote to no alert: nothing acknowledged and no
 *  write failed. Such a press must not wear the success check
 *  (dogfood 2026-10-19, R2-D15). */
export function ackWroteNothing(r: Pick<AckGroupResult, 'acked' | 'failed'>): boolean {
  return r.acked === 0 && r.failed === 0;
}

/** What a press says when a part of the grid did not answer its read. The card
 *  "No automatic action" says it before the press too, and the server states
 *  the same words (_READ_INCOMPLETE of routes_alert_actions.py). The
 *  answer read as a complete acknowledge, and the rule left the list while
 *  alerts of the part with no answer stayed open (X-05). */
export const READ_INCOMPLETE =
  'soc-ai did not read every alert of this alert group. Some alerts can still be open.';

/** The mark of a group row after an acknowledge answered. The mark shows only
 *  what Security Onion acknowledged (walk 2026-12-12, state C): `done` when
 *  each write landed, `partial` when some writes failed, and no mark when no
 *  write landed. The green check "Acknowledged" stood on a row where every
 *  write failed, because a press with failures did not count as "wrote
 *  nothing". */
export function ackMarkState(
  r: Pick<AckGroupResult, 'acked' | 'failed' | 'remaining' | 'read_incomplete'>,
): 'done' | 'partial' | null {
  if (r.acked === 0) return null;
  // A capped press left alerts of the group open. The green check said that
  // the group was done (final review F7). A press with an incomplete read can
  // leave alerts open with no count of them (X-05).
  return r.failed > 0 || (r.remaining ?? 0) > 0 || r.read_incomplete ? 'partial' : 'done';
}

/** What a press wrote, for the mark of its row: the alerts that Security
 *  Onion acknowledged, the alerts that the press tried, and the alerts of the
 *  group that the press did not reach. */
export interface AckMarkWrote {
  acked: number;
  tried: number;
  left: number;
}

/** The text, the hover and the tone of the mark of an acknowledged row. */
export function ackMarkWords(
  state: 'pending' | 'done' | 'partial',
  wrote: AckMarkWrote | undefined,
): { text: string; title: string; tone: 'pending' | 'success' | 'warn' } {
  if (state === 'pending') {
    // Neutral: green said that the write landed before Security Onion answered (AL-32).
    return { text: 'Acknowledging', title: 'Security Onion has not answered the acknowledge yet.', tone: 'pending' };
  }
  if (state !== 'partial' || !wrote) {
    return {
      text: 'Acknowledged',
      title: 'Security Onion acknowledged the alerts of this alert group. The list shows the change at its next read.',
      tone: 'success',
    };
  }
  const failed = wrote.tried > wrote.acked;
  const count = failed
    ? `Acknowledged ${wrote.acked.toLocaleString()} of ${wrote.tried.toLocaleString()}`
    : `Acknowledged ${wrote.acked.toLocaleString()}`;
  // Each write landed and no count is left, so the read was incomplete.
  const unread = !failed && wrote.left <= 0;
  const left =
    wrote.left > 0 ? `${count}. ${wrote.left.toLocaleString()} left.` : unread ? `${count}. Some can still be open.` : count;
  const title = [
    failed
      ? `Security Onion acknowledged ${wrote.acked.toLocaleString()} of the ${plural(wrote.tried, 'alert')} of this press. The acknowledge of the others failed.`
      : `Security Onion acknowledged ${plural(wrote.acked, 'alert')} of this alert group.`,
    wrote.left > 0
      ? `${plural(wrote.left, 'alert')} ${wrote.left === 1 ? 'is' : 'are'} left. Press Acknowledge again to continue.`
      : '',
    unread ? READ_INCOMPLETE : '',
  ]
    .filter(Boolean)
    .join(' ');
  return { text: left, title, tone: 'warn' };
}

/** The next step of a failed write: the reason with its step, or a press
 *  again when the answer names no shared cause. */
export function failedNextWords(
  cause: AckGroupResult['failed_cause'],
  write: 'acknowledge' | 'escalation',
  press: string,
  noAnswer = false,
): string {
  return failedCauseWords(cause, write, noAnswer) || `Press ${press} to try again.`;
}

/** What to say after an acknowledge with a failed write. The sentence states
 *  the count that Security Onion acknowledged, the reason that the server
 *  gave and the next step. "Acknowledged 0 alerts in X · 5 events failed"
 *  stood under a red icon with no reason (walk 2026-12-12, state C). */
function ackFailedMessage(r: AckGroupResult, groupName: string): string {
  const tried = r.acked + r.failed;
  const sentences = [
    r.acked === 0
      ? `soc-ai acknowledged no alert of ${groupName}.`
      : `soc-ai acknowledged ${r.acked.toLocaleString()} of ${plural(tried, 'alert')} of ${groupName}.`,
    `The acknowledge of ${plural(r.failed, 'alert')} failed.`,
    failedNextWords(r.failed_cause, 'acknowledge', 'Acknowledge', r.failed_no_answer ?? false),
    ...ackTailParts(r).map((p) => `${p}.`),
    ...(r.read_incomplete ? [READ_INCOMPLETE] : []),
  ];
  return sentences.join(' ');
}

/** True when an escalate press opened no case and no write failed. An empty
 *  case counts in `failed`, so it is a failure here. */
export function escalateWroteNothing(r: Pick<EscalateGroupResult, 'escalated' | 'failed'>): boolean {
  return r.escalated === 0 && r.failed === 0;
}

/** "The alert of X is", "The 3 alerts of X are", or, when the count is not
 *  the whole group, "3 alerts of X are". */
function subject(n: number, groupName: string, whole: boolean): string {
  if (whole) {
    return n === 1
      ? `The alert of ${groupName} is`
      : `The ${n.toLocaleString()} alerts of ${groupName} are`;
  }
  return `${plural(n, 'alert')} of ${groupName} ${n === 1 ? 'is' : 'are'}`;
}

/** The sentence for more alerts than one press reached. */
function leftSentence(remaining: number): string {
  return `${plural(remaining, 'alert')} left. Press again to continue.`;
}

/** What to say after acknowledging ONE group, wherever the button lives.
 *
 *  `unhidable` is the caller's knowledge that the index of the detection
 *  cannot search the acknowledged flag (the group row shows no counts), so an
 *  acknowledged alert stays listed under Hide acknowledged. */
export function ackMessage(
  r: AckGroupResult,
  groupName: string,
  opts: { unhidable?: boolean } = {},
): string {
  if (ackWroteNothing(r)) {
    // A second press. Before 2026-10-19 this read "Acknowledged 0 alerts in X"
    // under a green check, and said nothing of what the group still held.
    const already = r.already_acked ?? 0;
    const remaining = r.remaining ?? 0;
    const sentences =
      already > 0
        ? [`${subject(already, groupName, remaining === 0 && !r.read_incomplete)} already acknowledged.`]
        : r.read_incomplete
          ? [`soc-ai found no alert of ${groupName} to acknowledge.`]
          : [`No alert of ${groupName} waits for an acknowledge.`];
    sentences.push('soc-ai wrote nothing.');
    if (already > 0 && opts.unhidable) {
      sentences.push(
        already === 1
          ? 'The index of this alert cannot hide it. It stays listed.'
          : 'The index of these alerts cannot hide them. They stay listed.',
      );
    }
    if (remaining > 0) sentences.push(leftSentence(remaining));
    if (r.read_incomplete) sentences.push(READ_INCOMPLETE);
    return sentences.join(' ');
  }
  if (r.failed > 0) return ackFailedMessage(r, groupName);
  const wrote = `Acknowledged ${plural(r.acked, 'alert')} in ${groupName}${ackTail(r)}`;
  return r.read_incomplete ? `${wrote}. ${READ_INCOMPLETE}` : wrote;
}

/** The sentences of the alerts that a press skipped: the alerts already on a
 *  case, the alerts already acknowledged and the alerts of an earlier escalate
 *  with an unknown outcome. Each skip is its own sentence, and the case ids of
 *  the answer are named (dogfood 2026-10-19, R2-D15, R2-I2). An id comes from
 *  the ledger or from the case links of Security Onion, and an alert can have a
 *  case with no id here, so the text claims neither. `opened` is true
 *  when the same press opened a case: the reader then learns that the skipped
 *  alerts got no second case. */
function skipSentences(r: EscalateGroupResult, groupName: string, whole: boolean, opened: boolean): string[] {
  const onCase = r.already_escalated ?? 0;
  const acked = r.already_acked ?? 0;
  const held = r.held ?? 0;
  const unresolved = Math.max(0, (r.unresolved ?? 0) - held);
  const ids = (r.existing_cases ?? []).map((c) => c.id);
  const sentences: string[] = [];
  if (onCase > 0) {
    if (onCase === 1 && ids.length === 1) {
      sentences.push(`${subject(1, groupName, whole)} already on case ${ids[0]}.`);
    } else {
      sentences.push(`${subject(onCase, groupName, whole)} already on a case.`);
      if (ids.length === 1) sentences.push(`soc-ai found case ${ids[0]}.`);
      if (ids.length > 1) sentences.push(`soc-ai found cases ${ids.join(', ')}.`);
    }
    if (opened) sentences.push(NO_SECOND_CASE);
  }
  if (acked > 0) sentences.push(`${subject(acked, groupName, whole)} already acknowledged.`);
  // The campaign opens the one case. The note of the server names the campaign
  // and the next step (panel 1.6.2, M8).
  const campaign = r.campaign_held ?? 0;
  if (campaign > 0) {
    sentences.push(`${subject(campaign, groupName, whole)} in a campaign.`, ...(r.campaigns ?? []).map((c) => c.note));
  }
  if (unresolved > 0) {
    sentences.push(
      `${plural(unresolved, 'alert')} of ${groupName} ${unresolved === 1 ? 'has' : 'have'} an earlier escalate with an unknown outcome. soc-ai left ${unresolved === 1 ? 'it' : 'them'} alone.`,
    );
  }
  if (held > 0) sentences.push(...heldSentences(r, held, groupName));
  sentences.push(
    ...unreadCaseSentences(r, groupName),
    ...caseWaitSentences(r, groupName),
    ...unsureCaseSentences(r, groupName),
  );
  // The press waited on the claim of another press, and that press freed
  // the claim or ended with no case id (cloud review 3, Q6). A new press
  // escalates these alerts at once.
  const retry = r.retry_now ?? 0;
  if (retry > 0) {
    sentences.push(
      `The other escalate of ${plural(retry, 'alert')} of ${groupName} ended with no case id. Press Escalate again for ${retry === 1 ? 'it' : 'them'}.`,
    );
  }
  return sentences;
}

/** The sentences of the alerts whose earlier case soc-ai could not read. The case
 *  can be open, so the press opened no second one. */
function unreadCaseSentences(r: EscalateGroupResult, groupName: string): string[] {
  const n = r.case_unread ?? 0;
  if (n === 0) return [];
  const ids = r.unread_cases ?? [];
  const cases = `${ids.length === 1 ? 'case' : 'cases'} ${ids.join(', ')}`;
  const them = n === 1 ? 'it' : 'them';
  return [
    `soc-ai could not read ${ids.length ? cases : 'the earlier cases of the same machines'}. It opened no new case for ${plural(n, 'alert')} of ${groupName}.`,
    ids.length
      ? `Press Escalate again, or attach ${them} to ${cases} in Security Onion.`
      : `Press Escalate again for ${them}.`,
  ];
}

/** The sentences of the alerts that wait for an earlier escalate on the same
 *  machines. No read failed, and a press before the end of the hold gives the
 *  same answer, so the text states the time. */
function caseWaitSentences(r: EscalateGroupResult, groupName: string): string[] {
  const n = r.case_waits ?? 0;
  if (n === 0) return [];
  const none = `soc-ai opened no new case for ${plural(n, 'alert')} of ${groupName}.`;
  if (!r.case_wait_until) {
    return [
      `An earlier escalate on the same machines has no result yet. ${none}`,
      `Press Escalate again for ${n === 1 ? 'it' : 'them'}.`,
    ];
  }
  return [
    `Security Onion did not confirm the case of an earlier escalate on the same machines. ${none}`,
    ...(r.case_wait_titles?.length ? [lookFor(r.case_wait_titles)] : []),
    `${n === 1 ? 'Attach the alert to that case' : 'Attach each alert to the case of its machines'}, or press Escalate again after ${utcClock(new Date(r.case_wait_until))}.`,
  ];
}

/** The sentences of the cases that soc-ai matched by their title only, and of
 *  the alerts with no new case for that. Such a case can be for other machines,
 *  so the text gives no plain order to attach an alert to it. The chat card
 *  states the same words (soc_ai/webui/chat_actions/escalate_result.py). */
function unsureCaseSentences(r: EscalateGroupResult, groupName: string): string[] {
  const n = r.case_unsure ?? 0;
  const ids = r.unsure_cases ?? [];
  const none = n > 0 ? [`soc-ai opened no new case for ${plural(n, 'alert')} of ${groupName}.`] : [];
  if (ids.length === 0) return none;
  if (ids.length > 1) {
    return [
      ...none,
      `soc-ai matched cases ${ids.join(', ')} to earlier escalates by their titles only.`,
      'Attach each alert to the case of its machines in Security Onion.',
      'If no case is for its machines, open one in Security Onion.',
      'soc-ai opens none while the matched cases are open.',
    ];
  }
  const one = n + (r.held ?? 0) === 1;
  return [
    ...none,
    `soc-ai matched case ${ids[0]} to an earlier escalate by its title only.`,
    `If the case is for the same machines, attach the ${one ? 'alert' : 'alerts'} to it in Security Onion.`,
    `If it is not, open a case for ${one ? 'it' : 'them'} in Security Onion.`,
    `soc-ai opens none while case ${ids[0]} is open.`,
  ];
}

/** Where the reader looks for a case that soc-ai cannot name by its id. The
 *  server states the same words on the card (soc_ai/webui/no_answer.py). */
function lookFor(titles: readonly string[]): string {
  return titles.map((t) => `Look in the Cases page of Security Onion for the title "${t}".`).join(' ');
}

/** The sentences of the alerts that an earlier escalate with no answer holds.
 *  soc-ai opens no case for them, because a case can exist
 *  (audit 2026-12-22, sem-writes-2). */
function heldSentences(r: EscalateGroupResult, held: number, groupName: string): string[] {
  const cases = r.held_cases ?? [];
  const sentences = [
    `An earlier escalate of ${plural(held, 'alert')} of ${groupName} got no answer from Security Onion. soc-ai opened no second case for ${held === 1 ? 'it' : 'them'}.`,
  ];
  if (cases.length === 1) {
    sentences.push(`Open case ${cases[0]} in Security Onion to check for the ${held === 1 ? 'alert' : 'alerts'}.`);
  } else if (cases.length > 1) {
    sentences.push(`Open the cases ${cases.join(', ')} in Security Onion to check for the alerts.`);
  }
  // The open case that soc-ai found after the hold does not hold the alert, and
  // only the analyst can settle it (S-escalate-6).
  for (const id of (r.found_cases ?? []).filter((f) => !r.unsure_cases?.includes(f))) {
    sentences.push(`Attach ${held > (r.found_cases?.length ?? 0) ? 'its alerts' : 'the alert'} to case ${id} in Security Onion, or close that case. Then escalate again.`);
  }
  if (r.held_titles?.length) sentences.push('A case can exist.', lookFor(r.held_titles));
  return sentences;
}

/** The sentences of `n` case creates that got a 5xx or no answer. The case can
 *  exist, so the toast asks for a look and for no new press. */
function unconfirmedCreateSentences(r: EscalateGroupResult, n: number, groupName: string): string[] {
  const whose = n === 1 ? groupName : `${plural(n, 'alert')} of ${groupName}`;
  return [
    `Security Onion did not confirm a case for ${whose}. A case can exist.`,
    ...(r.case_title ? [lookFor([r.case_title])] : []),
  ];
}

/** What to say after an escalate press that opened no case and had no
 *  failure. */
function escalateNothingMessage(r: EscalateGroupResult, groupName: string): string {
  const remaining = r.remaining ?? 0;
  // A count is the whole group only when it is the one skip and no press is
  // left to make.
  const kinds = [
    r.already_escalated ?? 0,
    r.already_acked ?? 0,
    r.unresolved ?? 0,
    r.retry_now ?? 0,
    r.case_unread ?? 0,
    r.case_waits ?? 0,
    r.case_unsure ?? 0,
    r.campaign_held ?? 0,
  ].filter((n) => n > 0).length;
  const whole = kinds === 1 && remaining === 0 && !r.read_incomplete;
  const sentences = skipSentences(r, groupName, whole, false);
  if (!sentences.length) {
    sentences.push(
      r.read_incomplete ? `soc-ai found no alert of ${groupName} for a case.` : `No alert of ${groupName} waits for a case.`,
    );
  }
  // The sentence of the held alerts states "soc-ai opened no second case", and
  // the sentences of a pair with an earlier case state "no new case". A press
  // with one of these kinds only does not state the result again.
  const heldOnly = (r.held ?? 0) > 0 && (r.held ?? 0) >= (r.unresolved ?? 0);
  const pairOnly = (r.case_unread ?? 0) + (r.case_waits ?? 0) + (r.case_unsure ?? 0) > 0;
  if (kinds !== 1 || !(heldOnly || pairOnly)) sentences.push('soc-ai opened no case.');
  if (remaining > 0) sentences.push(leftSentence(remaining));
  if (r.read_incomplete) sentences.push(READ_INCOMPLETE);
  return sentences.join(' ');
}

/** The sentences of the cases that Security Onion created with no alert on
 *  them. Security Onion made the case and attached nothing, so the alert is
 *  on no case and an empty one is now in the queue. Name it: closing or
 *  reusing it is a thing only the operator can do. */
function emptyCaseSentences(empty: readonly string[]): string[] {
  if (!empty.length) return [];
  if (empty.length === 1) {
    return [`Security Onion opened the case ${empty[0]} with no alert on it. The empty case stays in Security Onion.`];
  }
  return [
    `Security Onion opened ${empty.length} cases with no alert on them: ${empty.join(', ')}. The empty cases stay in Security Onion.`,
  ];
}

/** The sentences of the cases where the attach of the alert got no answer
 *  (cloud review 3, Q16c). The attach can still land, so the case is not
 *  called empty and gets no order to close it. The reader checks it. */
function unconfirmedCaseSentences(cases: readonly string[], alerts: number): string[] {
  if (!cases.length) return [];
  if (cases.length === 1 && alerts > 1) {
    return [
      `Security Onion opened the case ${cases[0]}, and the attach of ${plural(alerts, 'alert')} got no answer. Open case ${cases[0]} in Security Onion to check for the alerts.`,
    ];
  }
  if (cases.length === 1) {
    return [
      `Security Onion opened the case ${cases[0]}, and the attach of the alert got no answer. Open case ${cases[0]} in Security Onion to check for the alert.`,
    ];
  }
  return [
    `Security Onion opened ${cases.length} cases, and the attach of each alert got no answer: ${cases.join(', ')}. Open each case in Security Onion to check for its ${alerts > cases.length ? 'alerts' : 'alert'}.`,
  ];
}

/** The cases that a press opened. An older server opened one for each alert. */
function openedCases(r: EscalateGroupResult): number {
  return r.escalated > (r.joined ?? 0) ? r.cases?.length || r.escalated : 0;
}

/** The sentences of the alerts that a press put on a case. One case holds the
 *  alerts of one rule and machine pair (panel 1.6.2, M8). `links` is true for a
 *  toast that shows {@link escalateLinks}: those name the cases, so the sentence
 *  names an id only when one case has no link (visual dogfood, AL-36). The
 *  investigation page makes a link of each id in the sentence and needs them. */
function doneSentences(r: EscalateGroupResult, groupName: string, links: boolean): string[] {
  const idsToName = (cases: ReadonlyArray<{ id: string; url: string | null }>): string =>
    links && cases.every((c) => !!c.url) ? '' : cases.map((c) => c.id).join(', ');
  const ids = idsToName(r.cases ?? []);
  const joined = r.joined ?? 0;
  const opened = openedCases(r);
  const held = r.escalated - joined;
  const sentences: string[] = [];
  if (opened > 0) {
    sentences.push(`soc-ai opened ${plural(opened, 'case')} for ${groupName}${ids ? `: ${ids}` : ''}.`);
    if (held > opened) sentences.push(`${opened === 1 ? 'The case holds' : 'The cases hold'} ${plural(held, 'alert')}.`);
  }
  if (joined > 0) {
    const on = r.joined_cases ?? [];
    const onIds = idsToName(on);
    const where = onIds
      ? `open ${on.length === 1 ? 'case' : 'cases'} ${onIds}`
      : on.length
        ? plural(on.length, 'open case')
        : 'an open case';
    sentences.push(`soc-ai added ${plural(joined, 'alert')} of ${groupName} to ${where}.`);
  }
  return sentences;
}

/** What to say after escalating ONE group, wherever the button lives.
 *
 * Four different outcomes used to arrive as one number. "N events already
 * escalated, not opening a second case" counted every alert the press skipped,
 * including the ones Security Onion had merely acknowledged, so on the group
 * that produced this fix it claimed seventeen duplicate cases prevented where
 * not one of the seventeen had a case, while the single alert that really did
 * collect a second case was reported as a clean escalate.
 *
 * Each clause below is a separate fact with a separate source, so each gets its
 * own sentence or none at all. The message has the form of the acknowledge
 * message: what soc-ai opened, the failure, the cause with its next step, then
 * the skips and the alerts left. The red toast read "Opened no cases for X ·
 * 5 alerts failed. soc-ai cannot write the audit trail." It started with the
 * done word in an error and joined fragments with a middle dot (walk
 * 2026-12-12, round 4, state C). */
export function escalateMessage(r: EscalateGroupResult, groupName: string, opts: { links?: boolean } = {}): string {
  if (escalateWroteNothing(r)) return escalateNothingMessage(r, groupName);
  const remaining = r.remaining ?? 0;
  // Security Onion can hold a case for a create with no answer. The toast
  // states no failure and no "no case" for its alert (sem-writes-2).
  const creates = Math.min(r.unconfirmed_creates ?? 0, r.failed);
  const failed = r.failed - creates;
  const sentences: string[] = [];
  if (r.escalated > 0) {
    sentences.push(...doneSentences(r, groupName, !!opts.links));
  } else if (creates === 0) {
    sentences.push(`soc-ai opened no case for ${groupName}.`);
  }
  if (creates > 0) sentences.push(...unconfirmedCreateSentences(r, creates, groupName));
  if (failed > 0) sentences.push(`The escalation of ${plural(failed, 'alert')} failed.`);
  sentences.push(...emptyCaseSentences(r.empty_cases ?? []));
  sentences.push(...unconfirmedCaseSentences(r.unconfirmed_cases ?? [], r.unconfirmed_attaches ?? 0));
  // A failed write states its reason and the next step (walk 2026-12-12).
  // An alert whose attach got no answer keeps its claim for 15 minutes, so a
  // new press opens no case for it. The toast asks for no press when such
  // alerts are all the failed ones (review 2026-12-22, ESC-2).
  // A create with no answer holds its alert for the same time (sem-writes-2).
  const toRetry = failed - (r.unconfirmed_attaches ?? r.unconfirmed_cases?.length ?? 0);
  if (toRetry > 0) {
    sentences.push(failedNextWords(r.failed_cause, 'escalation', 'Escalate'));
  } else if (r.failed_cause === 'grid') {
    sentences.push(GRID_CHECK);
  }
  sentences.push(...skipSentences(r, groupName, false, r.escalated > 0));
  if (remaining > 0) {
    sentences.push(r.capped ? leftSentence(remaining) : `${plural(remaining, 'alert')} left.`);
  }
  if (r.read_incomplete) sentences.push(READ_INCOMPLETE);
  return sentences.join(' ');
}

/** The toast links for the cases an escalate opened, then for the cases its
 *  skipped alerts are already on. A case with no console URL is named in the
 *  message and gets no link. */
export function escalateLinks(r: EscalateGroupResult): Array<{ label: string; href: string }> {
  const seen = new Set<string>();
  return [...(r.cases ?? []), ...(r.joined_cases ?? []), ...(r.existing_cases ?? [])]
    .filter((c): c is { id: string; url: string } => !!c.url)
    .filter((c) => !seen.has(c.id) && !!seen.add(c.id))
    .map((c) => ({ label: `Open case ${c.id}`, href: c.url }));
}

/** True when the escalate answer names a case id. The toast then stays until
 *  it is dismissed: a case id is something to copy. */
export function escalateNamesCase(r: EscalateGroupResult): boolean {
  return (
    (r.cases?.length ?? 0) > 0 ||
    (r.joined_cases?.length ?? 0) > 0 ||
    (r.existing_cases?.length ?? 0) > 0 ||
    (r.unconfirmed_cases?.length ?? 0) > 0 ||
    (r.held_cases?.length ?? 0) > 0 ||
    (r.found_cases?.length ?? 0) > 0 ||
    (r.unread_cases?.length ?? 0) > 0 ||
    (r.unsure_cases?.length ?? 0) > 0 ||
    // The title of a case to look for is something to copy too.
    (r.unconfirmed_creates ?? 0) > 0 ||
    (r.held_titles?.length ?? 0) > 0 ||
    (r.case_wait_titles?.length ?? 0) > 0
  );
}

/** The answer of one group of an escalate press on more than one group. */
export type EscalateOutcome =
  | { name: string; result: EscalateGroupResult }
  | { name: string; error: string }
  /** The console stopped waiting for the answer: the write can still land. */
  | { name: string; pending: string };

/** The one toast of an escalate press on more than one group. Each group sent
 *  its own toast, and the console shows one toast at a time: after "Open 3
 *  cases" the page named 1 case, and a failure hid a case that opened (walk
 *  2026-12-22). The message states the total first, then each alert group with
 *  a failure, a skip or alerts left, with the words of the press on one
 *  group. A case with no console URL has no link, so the message names it. */
export function escalateManyToast(outcomes: readonly EscalateOutcome[]): {
  message: string;
  tone: 'success' | 'info' | 'danger';
  links: Array<{ label: string; href: string }>;
  failedCause: boolean;
  /** True when the toast must stay until it is closed. */
  stays: boolean;
} {
  const results = outcomes.flatMap((o) => ('result' in o ? [o] : []));
  const opened = results.reduce((n, o) => n + openedCases(o.result), 0);
  const onCase = results.some((o) => o.result.escalated > 0);
  const withCase = results.filter((o) => openedCases(o.result) > 0);
  const pending = outcomes.some((o) => 'pending' in o);
  const failed = outcomes.some((o) => 'error' in o || ('result' in o && o.result.failed > 0));
  const sentences: string[] = [];
  if (opened > 0) {
    sentences.push(`soc-ai opened ${plural(opened, 'case')} for ${plural(withCase.length, 'alert group')}.`);
  }
  const unlinked = withCase.flatMap((o) => (o.result.cases ?? []).filter((c) => !c.url).map((c) => c.id));
  if (unlinked.length > 0) {
    sentences.push(`Security Onion holds ${unlinked.length === 1 ? 'case' : 'cases'} ${unlinked.join(', ')}.`);
  }
  for (const o of outcomes) {
    if ('error' in o) {
      sentences.push(`Could not escalate ${o.name}. ${o.error}`.trim());
      continue;
    }
    if ('pending' in o) {
      sentences.push(`No answer yet for the escalation of ${o.name}. ${o.pending}`);
      continue;
    }
    const r = o.result;
    const rest =
      r.failed +
      (r.remaining ?? 0) +
      (r.already_escalated ?? 0) +
      (r.already_acked ?? 0) +
      (r.unresolved ?? 0) +
      (r.retry_now ?? 0) +
      (r.case_unread ?? 0) +
      (r.case_waits ?? 0) +
      (r.case_unsure ?? 0) +
      (r.campaign_held ?? 0) +
      (r.joined ?? 0);
    // A detection with no case, or with a part that got no case. The words of
    // the press on one group name its failure, its skips and its alerts left.
    if (r.escalated === 0 || rest > 0 || r.read_incomplete) sentences.push(escalateMessage(r, o.name, { links: true }));
  }
  return {
    message: sentences.join(' '),
    tone: failed ? 'danger' : onCase && !pending ? 'success' : 'info',
    links: results.flatMap((o) => escalateLinks(o.result)),
    failedCause: results.some((o) => o.result.failed > 0 && !!o.result.failed_cause),
    stays: pending || results.some((o) => escalateNamesCase(o.result)),
  };
}
