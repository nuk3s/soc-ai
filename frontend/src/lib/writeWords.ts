// ---------------------------------------------------------------------------
// The words that every write form shares (RU3).
//
// No route of soc-ai removes an acknowledge, and no route closes a case. A
// form that writes to Security Onion states that once, in the same words.
// ---------------------------------------------------------------------------

/** The undo of a write to Security Onion: soc-ai has none. */
export const NO_UNDO = 'soc-ai has no undo for this write. Change it in Security Onion.';

/** The control that starts a new investigation of the same alert or finding.
 *  The console had four names for it: "Re-run investigation", "Re-run it",
 *  "Deep re-run" and "focused re-investigation" (CI-03). A hunt keeps "Hunt
 *  again". */
export const INVESTIGATE_AGAIN = 'Investigate again';

/** The same start with the recorded open questions as its focus. A page with
 *  no recorded question shows INVESTIGATE_AGAIN (CI-05). */
export const INVESTIGATE_WITH_QUESTIONS = `${INVESTIGATE_AGAIN} with these questions`;

/** The same start with the whole tool loop, for a verdict that the model wrote
 *  with no tool call. */
export const INVESTIGATE_WITH_TOOLS = `${INVESTIGATE_AGAIN} with the read tools`;

/** The label of the button while the start is in flight. */
export const STARTING_INVESTIGATION = 'Starting the investigation';

// The words of a write that fails or waits. The walk of 2026-12-12 found one
// fact in several forms: the situation strip said "Acknowledge, escalate and
// comment can stop.", the bell said "Each acknowledge, escalation and comment
// stops until an audit write succeeds.", and the jobs row said "The audit
// trail cannot be written." One fact has one sentence, so each surface reads
// it from here.

// The server keeps the same sentences in soc_ai/audit/write_health.py, for
// the bell row, the push, the doctor and the log lines. The merge of
// 2026-12-12 found "Audit writes fail." in the bell beside the sentence of
// the strip. tests/test_audit_one_wording.py holds the two files equal.

/** The audit trail fails: the one sentence of the fact. */
export const AUDIT_FAILING = 'soc-ai cannot write the audit trail.';

/** What a failing audit trail stops. The bell of the server states the same
 *  sentence (soc_ai/api/webui/routes_meta.py). */
export const AUDIT_STOPS = 'Each acknowledge, escalation and comment stops until an audit write succeeds.';

/** What a failing audit trail does with audit_fail_closed off. No write
 *  stops. The bell of the server states the same sentence. */
export const AUDIT_LOSES = 'soc-ai keeps up to 20,000 audit records until an audit write succeeds.';

/** The shard-limit fallback. The health leg says the same words and names
 *  the index. */
export const AUDIT_FALLBACK = 'soc-ai writes the audit records to an older index.';

/** The state of now after a recent failed audit write. The Dependencies row
 *  and the situation strip state it. The log line of the server at the end
 *  of an alarm states the same sentence. */
export const AUDIT_RECOVERED = 'The audit writes succeed again.';

/** The state of the audit trail before its first write, when soc-ai cannot
 *  read the facts of the grid. The detail of the server states the same
 *  sentence when it has no facts. */
export const AUDIT_NOT_KNOWN = 'soc-ai does not know yet whether the grid takes the next audit record.';

/** The next step of a write that the audit trail stopped. The text of the
 *  server for one stopped write gives the same step. */
export const AUDIT_CHECK = 'Check the Audit trail row on the Status page.';

/** The cause of the failed writes of one press, as the server names it in
 *  `failed_cause`: the audit trail, or Security Onion. */
export type WriteCause = 'audit' | 'grid';

/** The Status page. Its Dependencies panel names the cause of a failing
 *  dependency. */
export const STATUS_HREF = '/operate';

/** The next step of a write that Security Onion did not accept, for a cause
 *  that every next write meets too. The text of the server for one refused
 *  write gives the same step. */
export const GRID_CHECK = 'Open Status to see the state of Security Onion.';

/** The sentence of an escalate that found an alert on a case already. The
 *  server states the same sentence on the action card
 *  (soc_ai/tools/write_exec.py, held by tests/test_write_one_wording.py). */
export const NO_SECOND_CASE = 'soc-ai opened no second case.';

/** The reason of the failed writes of one press, in plain words, with the next
 *  step. `write` names the write: "acknowledge" or "escalation". Empty when
 *  the answer names no shared cause: each failure then belongs to its alert.
 *  The audit cause states no AUDIT_STOPS: the situation strip and the bell
 *  state it, and the toast of a failed acknowledge wrapped to 11 lines with
 *  it (review 2026-12-12, round 3). The text of the server for one stopped
 *  write holds no such sentence either. `noAnswer` is the `failed_no_answer`
 *  of the answer: the write that stopped the press got no answer. The text of
 *  the server for one write with no answer states the same sentence
 *  (recheck of round 2, RC-CON-05). */
export function failedCauseWords(
  cause: WriteCause | null | undefined,
  write: 'acknowledge' | 'escalation',
  noAnswer = false,
): string {
  if (cause === 'audit') return `${AUDIT_FAILING} ${AUDIT_CHECK}`;
  if (cause === 'grid') {
    return `Security Onion did not ${noAnswer ? 'answer' : 'accept'} the ${write}. ${GRID_CHECK}`;
  }
  return '';
}

/** The cause that a toast names for several answers. The audit cause goes
 *  first: a failed audit write stops each write before it reaches Security
 *  Onion. */
export function firstCause(causes: Array<WriteCause | null | undefined>): WriteCause | null {
  if (causes.includes('audit')) return 'audit';
  if (causes.includes('grid')) return 'grid';
  return null;
}
