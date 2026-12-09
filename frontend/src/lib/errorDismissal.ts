import { utcStamp } from './timeRange';

// The words of the Dismiss of a failed investigation (owner, 2026-11-24). The
// server stores the actor beside the time (migration 0077): a user name,
// "token:<name>" or "anonymous". A row dismissed before that change has the
// time and no actor. The dismissed line of the investigation page and the
// title of the "Dismissed" chip of the Investigations list state one fact
// with one sentence.

const COUNT = 'Status does not count this investigation.';

/** The time of the Dismiss as "2026-11-24 10:02 UTC", or null with no time. */
function dismissedStamp(at: string | null | undefined): string | null {
  if (!at) return null;
  if (Number.isNaN(new Date(at).getTime())) return null;
  return utcStamp(at);
}

/** The first sentence: the actor and the time, the time alone, or neither. */
function dismissedSentence(at: string | null | undefined, by: string | null | undefined): string | null {
  const stamp = dismissedStamp(at);
  if (!stamp) return null;
  const actor = (by ?? '').trim();
  return actor ? `Dismissed by ${actor} at ${stamp}.` : `Dismissed at ${stamp}.`;
}

/** The dismissed line of the investigation page and of the drawer. A page
 *  with no time states the line of before: "Dismissed." */
export function errorDismissedLine(at: string | null | undefined, by: string | null | undefined): string {
  return `${dismissedSentence(at, by) ?? 'Dismissed.'} ${COUNT}`;
}

/** The title of the "Dismissed" chip of a list row. A row with no time keeps
 *  the title of before. */
export function errorDismissedTitle(at: string | null | undefined, by: string | null | undefined): string {
  const sentence = dismissedSentence(at, by);
  if (!sentence) {
    return 'An operator dismissed this failure. Status does not count it. The investigation page offers Undo.';
  }
  return `${sentence} ${COUNT} The investigation page offers Undo.`;
}
