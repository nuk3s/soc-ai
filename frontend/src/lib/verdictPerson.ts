// The person who set a verdict of an Alerts row (AL-01, decision D-40).
//
// The row printed the reason of a person and the number 1.00 under the title
// "soc-ai verdict", and it named nobody. No model gave that number. A row with
// such a verdict names the person and prints "analyst" for the confidence.
import { outcomeOf } from './alertFilters';
import { personWords } from './personWords';
import type { AlertEvent, AlertGroup } from './types';

/** The text and the hover in the place of a confidence. */
export const SET_BY_ANALYST = 'analyst';
export const SET_BY_ANALYST_TITLE = 'A person set this verdict. It has no model confidence.';

/** The person who set the verdict of one investigation of the group, in words.
 *  Null for a verdict of soc-ai and for an investigation that the group does not
 *  name. An older server names the person of `analystInvId` only. */
export function personOfInvestigation(g: AlertGroup, invId: string | null | undefined): string | null {
  if (!invId) return null;
  const by =
    (invId === g.windowInvId ? g.windowBy : null) ??
    (invId === g.invId ? g.verdictBy : null) ??
    (invId === g.analystInvId ? g.analystBy : null);
  return by ? personWords(by) : null;
}

/** The person who set the verdict of an event, in words, or null for a verdict
 *  of soc-ai. The event states its own person, because the group names two or
 *  three investigations only. An older server states none, so the group answers. */
export function personOfEvent(g: AlertGroup, ev: AlertEvent): string | null {
  if (ev.verdictBy === undefined) return personOfInvestigation(g, ev.invId);
  return ev.verdictBy ? personWords(ev.verdictBy) : null;
}

/** The person who set the verdict of the investigation that the group counts
 *  under, in words, or null for a verdict of soc-ai. */
export function verdictPerson(g: AlertGroup): string | null {
  if (g.triaging) return null;
  const { verdict, invId } = outcomeOf(g);
  return !verdict || verdict === 'untriaged' ? null : personOfInvestigation(g, invId);
}

/** The words in front of a reason: "analyst2 set the verdict: ". Empty when
 *  the server already wrote the person into the sentence, as it does for an
 *  override with no reason. */
export function setByLead(person: string | null, reason: string): string {
  if (!person) return '';
  const named =
    /^Before .+? set the verdict, soc-ai wrote:/.test(reason) || / set the verdict( and gave no reason)?\.$/.test(reason);
  return named ? '' : `${person} set the verdict: `;
}
