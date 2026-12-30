// The answer of the server to a press that found its work done. soc-ai wrote
// nothing, so a receipt does not name the person of this press (NY-06).
import type { ExecuteActionResult } from './api';

/** The start of the answer of an older server to a press that repeats a stored
 *  write. A server of now sends `repeated`, because the answer to a repeated
 *  escalate names its case (NY2-04). */
const REPEAT_LINE = 'Already executed.';

export const isRepeat = (res: Pick<ExecuteActionResult, 'detail' | 'repeated'>): boolean =>
  res.repeated ?? (res.detail ?? '').startsWith(REPEAT_LINE);

/** True when the press wrote to Security Onion. The server answers `executed`
 *  also for a repeat, for an alert that is acknowledged already and for an
 *  alert that is on a case already. An escalate and an acknowledge count their
 *  write. A comment has no count. */
export const pressWrote = (type: string, res: Pick<ExecuteActionResult, 'detail' | 'count' | 'repeated'>): boolean =>
  !isRepeat(res) && (type === 'comment' || (res.count ?? 0) > 0);

/** The `appliedNote` of a stored press that found its work done. Its
 *  `appliedBy` wrote nothing either. */
export const FOUND_ACKNOWLEDGED = 'Already acknowledged';
export const FOUND_ON_CASE = 'Already on a case';
