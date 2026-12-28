import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  keepLeadOpen: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, keepLeadOpen, type Lead } from '../lib/api';
import { LeadsStrip } from './LeadsStrip';
import { LINK } from '../test/campaign';

// ---------------------------------------------------------------------------
// hunt-f2 (review 2026-12-05): the lead page of Lead 16 asked "Close the lead
// on this investigation?", and its row in the list offered Read hunt. The row
// now asks the question of the lead page, from the verdict the list route
// sends. Every address is a documentation address.
// ---------------------------------------------------------------------------

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const hunted = (over: Partial<Lead>): Lead => ({
  id: 16,
  status: 'hunting',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 0.93,
  scope_count: 1,
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 4,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const ASK = {
  investigation_id: 'inv-f2',
  hunt_id: 'H16',
  finding_ordinal: 1,
  finding_title: 'HTTP service runs id as root',
  promoted_by: 'avery',
  promoted_at: iso(3_600_000),
  status: 'complete',
  verdict: 'true_positive',
  confidence: 0.75,
};

const mount = (rows: Lead[]) => {
  vi.mocked(getLeads).mockResolvedValue(rows);
  return render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );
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

describe('the verdict question on a lead row', () => {
  it('asks the question of the lead page, with Close the lead and Keep open', async () => {
    vi.mocked(keepLeadOpen).mockResolvedValue({} as never);
    mount([hunted({ verdict_to_decide: ASK })]);
    const row = await screen.findByTestId('lead-16');
    expect(within(row).getByTestId('lead-verdict-ask-16').textContent).toBe(
      "An investigation holds this lead's evidence. Verdict: true positive 0.75. Close the lead on this investigation?",
    );
    expect(within(row).getByRole('button', { name: /^Close the lead: / })).toBeTruthy();
    expect(within(row).getByRole('button', { name: /^Dismiss: / })).toBeTruthy();
    expect(within(row).getByRole('link', { name: /View investigation/ }).getAttribute('href')).toBe(
      '/investigation/inv-f2',
    );
    // The row names the way to the hunt, and Hunt again left the row: the
    // h key and the lead page keep it (review 2026-12-06, hunt-x6).
    expect(within(row).getByRole('link', { name: /^Read hunt: / }).getAttribute('href')).toBe('/hunts/H16');
    expect(within(row).queryByRole('button', { name: /^Hunt again\b/ })).toBeNull();
    fireEvent.click(within(row).getByRole('button', { name: /^Keep open: / }));
    await waitFor(() => expect(keepLeadOpen).toHaveBeenCalledWith(16, 'inv-f2'));
  });

  it('NEGATIVE CONTROL: a row with no verdict to answer offers Read hunt', async () => {
    mount([hunted({ verdict_to_decide: null })]);
    const row = await screen.findByTestId('lead-16');
    expect(within(row).queryByTestId('lead-verdict-ask-16')).toBeNull();
    expect(within(row).queryByRole('button', { name: /^Close the lead\b/ })).toBeNull();
    expect(within(row).getByRole('link', { name: /^Read hunt: / })).toBeTruthy();
  });

  // Review hunt-r7: a campaign that holds the lead owns the decision. The
  // row asked for a close that the hunt page and leadPrimary do not ask.
  it('a lead that a campaign holds asks no close, even when the field is set', async () => {
    mount([hunted({ campaign: LINK, verdict_to_decide: ASK })]);
    const row = await screen.findByTestId('lead-16');
    expect(within(row).queryByTestId('lead-verdict-ask-16')).toBeNull();
    expect(within(row).queryByRole('button', { name: /^Close the lead\b/ })).toBeNull();
  });

  it('NEGATIVE CONTROL: a closed lead asks nothing, even when the field is set', async () => {
    mount([hunted({ status: 'dismissed', verdict_to_decide: ASK })]);
    const row = await screen.findByTestId('lead-16');
    expect(within(row).queryByTestId('lead-verdict-ask-16')).toBeNull();
  });
});
