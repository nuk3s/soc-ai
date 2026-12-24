// The words of the demo with private copies that no page of the entry chunk
// shows (lib/entryBudget.ts). lib/demo.tsx is in the entry chunk.
import { demoCopy } from './demoCopy';

/** The line after the result of an Escalate in the demo with private copies. */
export const DEMO_CASE_NOTE =
  'The demo opened a sample case in your copy. A live deployment opens the case in Security Onion.';

/** The intro of the dialog "Open one case" of a campaign, before the press. */
export const DEMO_CASE_INTRO =
  'The press opens one sample case in your copy. A live deployment opens the case in Security Onion. The box shows the sample case.';

/** The intro when the visitor opened the sample case before. */
export const DEMO_CASE_INTRO_EXISTING =
  'The box shows the sample case of this campaign. The press opens no second case.';

/** The line of a campaign with a case: the start of its sentence, and the sentence after it. */
export const DEMO_CASE_OPEN = 'A sample case is open in your copy';
export const DEMO_CASE_LIVE = 'A live deployment opens the case in Security Onion.';

/** The sample case after a reopen, before the id, and what a reopen of the decision writes. */
export const DEMO_KNOWN_CASE_LEAD = 'Your copy holds the sample case';
export const DEMO_CASE_REOPEN_CONFIRM =
  'The press clears the decision. The sample case stays in your copy, and a later Record the case records it again. The campaign then waits on your decision. soc-ai writes an audit record.';

/** The case that the campaign holds already. */
export const demoCaseExisting = (id: string): string => `Case ${id} is the sample case of this campaign.`;

/** The heading of the box of that dialog, for a new case and for one that is open. */
export const DEMO_CASE_HEADING = 'The sample case';

/** The result of a press, with the line above after an Escalate in that demo. An
 *  Escalate of an alert that is on a case opens none, and gets no line. */
export function withCaseNote(detail: string, escalated: boolean): string {
  return demoCopy().mode === 'open' && escalated && /\b(created|opened)\b/i.test(detail) ? `${detail} ${DEMO_CASE_NOTE}` : detail;
}

/** The note above a hunt that the New hunt drawer opened. The drawer lists
 *  questions, and each one opens its own hunt. */
export const DEMO_QUESTION_HUNT_NOTE =
  'The demo starts no new hunt. This page shows the sample hunt for this question.';
