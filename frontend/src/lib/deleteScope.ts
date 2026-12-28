// What the confirm of a delete names (panel of 1.6.2, F6): the verdict that
// the delete removes, the person who set it, and the case that stays.

import { apiRequest } from './api';
import { verdictWords } from './leadWords';

/** `GET /investigations/{id}/delete-scope`. `setBy` is null for a verdict of
 *  soc-ai. `verdict` is null for an investigation with no verdict. */
export interface DeleteScope {
  verdict: string | null;
  setBy: string | null;
  cases: string[];
}

export function getDeleteScope(id: string): Promise<DeleteScope> {
  return apiRequest<DeleteScope>(`/investigations/${encodeURIComponent(id)}/delete-scope`);
}

/** What the delete removes. The route removes the investigation, its events
 *  and its chat messages from the store (walk 2026-11-23, Q9). */
export const DELETE_NOTE =
  'This deletes the investigation, its timeline and its chat from soc-ai. soc-ai has no undo for this delete.';

export const DELETE_SCOPE_UNREAD = 'soc-ai could not read the verdict and the case of the investigation.';

/** "The verdict is true positive, set by admin. The case X stays in Security
 *  Onion." */
export function deleteScopeWords(s: DeleteScope): string {
  const verdict = s.verdict
    ? `The verdict is ${verdictWords(s.verdict, null)}, set by ${s.setBy?.trim() || 'soc-ai'}.`
    : 'The investigation has no verdict.';
  if (s.cases.length === 0) return verdict;
  if (s.cases.length === 1) return `${verdict} The case ${s.cases[0]} stays in Security Onion.`;
  const last = s.cases[s.cases.length - 1];
  return `${verdict} The cases ${s.cases.slice(0, -1).join(', ')} and ${last} stay in Security Onion.`;
}
