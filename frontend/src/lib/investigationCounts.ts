// The counts of the Investigations page that obey the page window (bulk
// plan, decision 45).
//
// The chip "Needs you" of the list stated the badge number, the count at
// any age, under a list of 24 hours. The chip now states the investigations
// that wait in the window of the page: one read of the Needs you view of
// the list with `limit=1`, and the answer `total`.

import { apiRequest } from './api';

/** The count of the Needs you view of the list inside a window. */
export function countWaitingInWindow(query: { since?: string; until?: string }): Promise<number> {
  const p = new URLSearchParams({ needs_you: 'true', limit: '1' });
  if (query.since) p.set('since', query.since);
  if (query.until) p.set('until', query.until);
  return apiRequest<{ total: number }>(`/investigations?${p.toString()}`).then((list) => list.total);
}
