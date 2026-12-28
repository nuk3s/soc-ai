import type { Investigation } from './types';

/** The gap of an unsettled verdict that stored no question, with its source.
 *  The server reads it out of the reasoning by its words (`openQuestionGap`),
 *  so it can be a plain statement and is no question of the investigation. The
 *  row of Needs you, its expanded row and the page state the same words. */
export function gapLine(inv: Pick<Investigation, 'openQuestions' | 'openQuestionGap'>): string | null {
  if ((inv.openQuestions?.length ?? 0) > 0 || !inv.openQuestionGap) return null;
  return `The reasoning says: ${inv.openQuestionGap}`;
}
