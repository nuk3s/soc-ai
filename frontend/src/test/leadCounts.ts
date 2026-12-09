// A GET /leads/counts answer for a test, from the count of each status.
import type { LeadCount, LeadCounts, LeadQuery, LeadStatusFilter } from '../lib/api';

const STATUSES: LeadStatusFilter[] = [
  'open',
  'hunting',
  'dismissed',
  'promoted',
  'fleet_condition',
  'all',
  'new',
  'closed',
  'needs_decision',
  'in_progress',
  'open_or_hunting',
];

/** The answer for `query`. A status for which `total` gives no number has no
 *  entry, as a count the server did not answer. */
export function leadCountsOf(
  total: (status: LeadStatusFilter) => number | undefined,
  query: Pick<LeadQuery, 'entity' | 'since' | 'until'> = {},
  inCampaign: Partial<Record<LeadStatusFilter, number>> = {},
): LeadCounts {
  const counts: Partial<Record<LeadStatusFilter, LeadCount>> = {};
  for (const status of STATUSES) {
    const n = total(status);
    if (n === undefined) continue;
    counts[status] = {
      status,
      entity: query.entity ?? null,
      total: n,
      in_campaign: inCampaign[status] ?? 0,
      since: query.since ?? null,
      until: query.until ?? null,
    };
  }
  return { entity: query.entity ?? null, since: query.since ?? null, until: query.until ?? null, counts };
}
