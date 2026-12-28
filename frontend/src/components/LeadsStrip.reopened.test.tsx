import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead, type LeadHunt } from '../lib/api';
import { huntOnRecordWords, leadHuntResult } from '../lib/leadWords';
import { LeadsStrip } from './LeadsStrip';

// ---------------------------------------------------------------------------
// LE3 of the lab round of 2026-11-22. Lead 12 read "Hunt result: not hunted"
// and "New" on the list, while its page said "The newest lead hunt ran 49 days
// ago and found no threat." The reopen of soc-ai clears the hunt of the lead.
// The server now sends the newest hunt of the lead and the flag `reopened`.
// ---------------------------------------------------------------------------

const DAY = 86_400_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const earlierHunt = (over: Partial<LeadHunt> = {}): LeadHunt => ({
  id: 'H12',
  status: 'complete',
  outcome: 'clean',
  outcome_label: 'No threat found',
  threat_findings: 0,
  steps: 9,
  elapsed_sec: 300,
  started_at: iso(49 * DAY + 3_600_000),
  started_by: 'auto-hunt',
  answer: '',
  not_checked: [],
  ...over,
});

const lead = (over: Partial<Lead>): Lead => ({
  id: 12,
  status: 'open',
  formed_at: iso(50 * DAY),
  updated_at: iso(4 * 3_600_000),
  entities: [['host', '10.20.30.9']],
  kinds: ['catalog_match', 'off_hours'],
  weight_at_formation: 1.1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  hunt_count: 1,
  hunt_threat_count: 0,
  ...over,
});

const mount = async (row: Lead) => {
  vi.mocked(getLeads).mockResolvedValue([row]);
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
  const card = await screen.findByTestId(`lead-${row.id}`);
  return {
    pill: within(card).getByTestId('lead-status'),
    result: within(card).getByTestId(`lead-hunt-result-${row.id}`),
  };
};

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockRejectedValue(new Error('not asked'));
  vi.mocked(getNeedsYou).mockReset().mockResolvedValue({
    unread_shadow_hits: 0,
    leads_needing_decision: 0,
    total: 0,
    lead_auto_hunt: false,
  });
});

describe('a lead that soc-ai reopened', () => {
  it('reads Reopened and states the earlier hunt and its age', async () => {
    const { pill, result } = await mount(lead({ reopened: true, newest_hunt: earlierHunt() }));
    expect(pill).toHaveTextContent(/^Reopened$/);
    expect(pill).toHaveAttribute('data-lead-state', 'new');
    expect(pill).toHaveAttribute('data-reopened', 'true');
    expect(result).toHaveTextContent(
      'Hunt result: not hunted since the reopen. The earlier lead hunt ran 49 days ago and found no threat.',
    );
  });

  it('keeps an earlier threat on the record', () => {
    const words = leadHuntResult(
      lead({ reopened: true, hunt_threat_count: 1, newest_hunt: earlierHunt({ outcome: 'threats' }) }),
    );
    expect(words.key).toBe('threat');
    expect(words.words).toMatch(/^not hunted since the reopen\. The earlier lead hunt ran 49 days ago and found a threat\. /);
  });

  it('names a hunt that stopped or could not run without a claim of a result', () => {
    expect(huntOnRecordWords(earlierHunt({ status: 'error', outcome: 'failed' }), 'earlier')).toBe(
      'The earlier lead hunt of 49 days ago stopped before it finished',
    );
    expect(huntOnRecordWords(earlierHunt({ status: 'error', outcome: 'failed', steps: 0 }), 'earlier')).toBe(
      'The earlier lead hunt of 49 days ago could not run',
    );
    expect(huntOnRecordWords(earlierHunt({ started_at: null }), 'newest')).toBe(
      'The newest lead hunt found no threat',
    );
  });
});

// NEGATIVE CONTROLS: a lead with no hunt on record, and a lead whose hunt is
// attached, keep their words.
describe('the leads beside it', () => {
  it('reads New and not hunted for a lead with no hunt on record', async () => {
    const { pill, result } = await mount(lead({ hunt_count: 0, newest_hunt: null, reopened: false }));
    expect(pill).toHaveTextContent(/^New$/);
    // A lead with no hunt states what soc-ai saw (review 2026-12-05, hunt-2).
    expect(result.textContent).toMatch(/^(soc-ai saw|This lead formed from) /);
    expect(result).toHaveAttribute('data-hunt-result', 'not_hunted');
  });

  it('reads the attached hunt for a lead that names one', async () => {
    const { pill, result } = await mount(
      lead({
        status: 'hunting',
        hunt_id: 'H13',
        hunt_status: 'complete',
        hunt_outcome: 'clean',
        hunt_outcome_label: 'No threat found',
        reopened: true,
        newest_hunt: earlierHunt({ id: 'H13' }),
      }),
    );
    expect(pill.getAttribute('data-label')).toMatch(/^Hunted/);
    expect(pill).not.toHaveAttribute('data-reopened');
    expect(result).toHaveTextContent('Hunt result: found no threat.');
  });
});
