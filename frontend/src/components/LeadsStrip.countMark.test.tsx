// hunt-f13 (review 2026-12-05): after a Dismiss on the Leads list the receipt
// showed at 350 ms, and the sidebar, the Hunts tab and Needs you kept the old
// count for some seconds. The strip now marks the count of leads at the
// press, as Needs you does, and the undo marks it back.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { mark } = vi.hoisted(() => ({ mark: vi.fn() }));
vi.mock('../lib/needsYou', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/needsYou')>()),
  useNeedsYouCount: () => ({ data: null, loading: false, error: false, mark }),
}));
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
  dismissLead: vi.fn(),
  reopenLead: vi.fn(),
  closeLeadAsPromoted: vi.fn(),
}));

import { closeLeadAsPromoted, dismissLead, getLeadCounts, getLeads, getNeedsYou, reopenLead, type Lead } from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { LEAD_ACTION, LeadsStrip } from './LeadsStrip';
import { onRow } from '../test/rowNames';

const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();
const HUNTED: Lead = {
  id: 16,
  status: 'hunting',
  formed_at: iso(3_600_000),
  updated_at: iso(3_600_000),
  entities: [['host', '192.0.2.30']],
  kinds: ['alert'],
  weight_at_formation: 1.0,
  scope_count: 1,
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_outcome: 'clean',
  hunt_count: 1,
  shadow: false,
  single_signal: false,
  observations: [],
};

const mount = () =>
  render(
    <MemoryRouter>
      <LeadsStrip status="all" />
    </MemoryRouter>,
  );

async function dismiss() {
  const row = await screen.findByTestId('lead-16');
  fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
  fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: 'lab_host' } });
  fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
}

beforeEach(() => {
  mark.mockReset();
  vi.mocked(getLeadCounts).mockReset().mockImplementation(async () => leadCountsOf(() => 1));
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(dismissLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(reopenLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(closeLeadAsPromoted).mockReset().mockResolvedValue({} as never);
});

describe('the count of leads after a Dismiss on the list', () => {
  it('marks the count down at the dismiss and up at the undo', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([HUNTED]);
    mount();
    await dismiss();
    await waitFor(() => expect(mark).toHaveBeenCalledWith('leads_needing_decision', -1));
    expect(mark).toHaveBeenCalledTimes(1);
    const receipt = await screen.findByTestId('lead-receipt-16');
    fireEvent.click(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(mark).toHaveBeenCalledWith('leads_needing_decision', 1));
    expect(mark).toHaveBeenCalledTimes(2);
  });

  it('NEGATIVE CONTROL: a lead that waits on auto-hunt is not in the count, and the strip marks nothing', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([
      { ...HUNTED, status: 'open', hunt_id: null, hunt_status: null, hunt_outcome: null, hunt_count: 0, hunt_queued: true },
    ]);
    mount();
    await dismiss();
    await waitFor(() => expect(dismissLead).toHaveBeenCalled());
    await screen.findByTestId('lead-receipt-16');
    expect(mark).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a failed dismiss marks nothing', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([HUNTED]);
    vi.mocked(dismissLead).mockRejectedValue(new Error('The lead was not dismissed.'));
    mount();
    await dismiss();
    await waitFor(() => expect(dismissLead).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(mark).not.toHaveBeenCalled();
  });
});

// Skeptic round 4, hunt-r5: no test guarded the count after Close the lead
// on a row and after its undo.
describe('the count of leads after Close the lead on the list', () => {
  const ASK = {
    investigation_id: 'inv-16',
    hunt_id: 'H16',
    finding_ordinal: 1,
    finding_title: 'HTTP service runs id as root',
    promoted_by: 'avery',
    promoted_at: iso(86_400_000),
    status: 'complete',
    verdict: 'true_positive',
    confidence: 0.75,
  };
  const ASKS = { ...HUNTED, hunt_outcome: 'threats', hunt_threat_count: 1, verdict_to_decide: ASK } as Lead;

  it('marks the count down at the close and up at the undo', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([ASKS]);
    mount();
    const row = await screen.findByTestId('lead-16');
    fireEvent.click(within(row).getByRole('button', { name: /^Close the lead: / }));
    await waitFor(() => expect(closeLeadAsPromoted).toHaveBeenCalledWith(16, 'inv-16'));
    await waitFor(() => expect(mark).toHaveBeenCalledWith('leads_needing_decision', -1));
    expect(mark).toHaveBeenCalledTimes(1);
    const receipt = await screen.findByTestId('lead-receipt-16');
    fireEvent.click(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(16));
    await waitFor(() => expect(mark).toHaveBeenCalledWith('leads_needing_decision', 1));
    expect(mark).toHaveBeenCalledTimes(2);
  });

  it('NEGATIVE CONTROL: a failed close marks nothing', async () => {
    vi.mocked(getLeads).mockReset().mockResolvedValue([ASKS]);
    vi.mocked(closeLeadAsPromoted).mockRejectedValue(new Error('The lead was not closed.'));
    mount();
    const row = await screen.findByTestId('lead-16');
    fireEvent.click(within(row).getByRole('button', { name: /^Close the lead: / }));
    await waitFor(() => expect(closeLeadAsPromoted).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 20));
    expect(mark).not.toHaveBeenCalled();
  });
});
