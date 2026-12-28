// The receipts of a lead row after a close and a reopen, and the bulk set
// beside a receipt. A dismissal kept its row with a receipt and an undo, but
// Close the lead (review hunt-r5) and Reopen on the Closed tab (review
// 2026-12-06, hunt-w6) removed the row at once with no way back. Select-all
// took a row that held a receipt, while its box read clear (review
// parity-r6). Every address is a documentation address.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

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
import { ToastProvider } from '../lib/toast';
import { DISMISS_AGAIN_LABEL, LEAD_ACTION, LeadsStrip, REOPEN_UNDO_LABEL } from './LeadsStrip';
import { onRow } from '../test/rowNames';

const DAY = 86_400_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const lead = (over: Partial<Lead> = {}): Lead => ({
  id: 16,
  status: 'open',
  formed_at: iso(2 * DAY),
  updated_at: iso(2 * DAY),
  entities: [['host', '192.0.2.16']],
  kinds: ['alert'],
  weight_at_formation: 1,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
  ...over,
});

const DISMISSED = lead({
  status: 'dismissed',
  dismissed_reason: 'lab_host',
  dismissed_note: 'the lab box',
  dismissed_at: iso(DAY),
} as Partial<Lead>);

const ASK = {
  investigation_id: 'inv-16',
  hunt_id: 'H16',
  finding_ordinal: 1,
  finding_title: 'HTTP service runs id as root',
  promoted_by: 'avery',
  promoted_at: iso(DAY),
  status: 'complete',
  verdict: 'true_positive',
  confidence: 0.75,
};

const HUNTED = lead({
  status: 'hunting',
  hunt_id: 'H16',
  hunt_status: 'complete',
  hunt_count: 1,
  hunt_outcome: 'threats',
  hunt_threat_count: 1,
  verdict_to_decide: ASK,
} as Partial<Lead>);

const mount = (path: string) =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/hunts" element={<LeadsStrip paramBound />} />
        </Routes>
      </MemoryRouter>
    </ToastProvider>,
  );

beforeEach(() => {
  vi.mocked(getLeads).mockReset();
  vi.mocked(getLeadCounts).mockReset().mockImplementation(async () => leadCountsOf(() => 1));
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(dismissLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(reopenLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(closeLeadAsPromoted).mockReset().mockResolvedValue({} as never);
});

describe('the receipt of a Reopen on the Closed tab (hunt-w6)', () => {
  it('keeps the row with a receipt, and its undo dismisses again with the old reason and note', async () => {
    vi.mocked(getLeads).mockResolvedValue([DISMISSED]);
    mount('/hunts?leads=closed');
    const row = await screen.findByTestId('lead-16');
    // The list reads the leads again after the reopen, and the lead has left
    // the Closed tab. The row stays with its receipt.
    vi.mocked(getLeads).mockResolvedValue([]);
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(16));
    const receipt = await screen.findByTestId('lead-receipt-16');
    expect(receipt.textContent).toMatch(/You reopened lead 16 at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\./);
    expect(screen.getByTestId('lead-16')).toHaveAttribute('data-decided', 'true');
    fireEvent.click(within(receipt).getByRole('button', { name: onRow(DISMISS_AGAIN_LABEL) }));
    await waitFor(() => expect(dismissLead).toHaveBeenCalledWith(16, 'lab_host', 'the lab box'));
    await waitFor(() => expect(screen.queryByTestId('lead-receipt-16')).toBeNull());
  });

  // The dismiss route refuses the reasons that soc-ai writes, so an undo with
  // one of them always failed.
  it.each(['hunt_clean', 'campaign_closed', 'campaign_authorized'])('NEGATIVE CONTROL: a lead that soc-ai closed (%s) has no dismissal to restore, and its receipt has no undo', async (reason) => {
    vi.mocked(getLeads).mockResolvedValue([
      lead({ status: 'dismissed', dismissed_reason: reason, hunt_id: 'H16', hunt_status: 'complete' } as Partial<Lead>),
    ]);
    mount('/hunts?leads=closed');
    const row = await screen.findByTestId('lead-16');
    vi.mocked(getLeads).mockResolvedValue([]);
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.reopen) }));
    const receipt = await screen.findByTestId('lead-receipt-16');
    expect(receipt.textContent).toMatch(/You reopened lead 16 at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\./);
    expect(within(receipt).queryByRole('button')).toBeNull();
  });
});

describe('the receipt of Close the lead on a row (hunt-r5)', () => {
  it('keeps the row with the close words and the reopen undo', async () => {
    vi.mocked(getLeads).mockResolvedValue([HUNTED]);
    mount('/hunts');
    const row = await screen.findByTestId('lead-16');
    vi.mocked(getLeads).mockResolvedValue([]);
    fireEvent.click(within(row).getByRole('button', { name: /^Close the lead: / }));
    await waitFor(() => expect(closeLeadAsPromoted).toHaveBeenCalledWith(16, 'inv-16'));
    const receipt = await screen.findByTestId('lead-receipt-16');
    expect(receipt.textContent).toMatch(/You closed lead 16 on the verdict of its investigation at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\./);
    fireEvent.click(within(receipt).getByRole('button', { name: onRow(REOPEN_UNDO_LABEL) }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(16));
    await waitFor(() => expect(screen.queryByTestId('lead-receipt-16')).toBeNull());
  });
});

describe('the bulk set beside a receipt (parity-r6)', () => {
  it('select-all leaves out a row that holds a receipt', async () => {
    const other = lead({ id: 17, entities: [['host', '192.0.2.17']] });
    vi.mocked(getLeads).mockResolvedValue([lead(), other]);
    mount('/hunts?leads=all');
    const row = await screen.findByTestId('lead-16');
    fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
    fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: 'lab_host' } });
    fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
    // The All tab keeps the dismissed lead in the list.
    vi.mocked(getLeads).mockResolvedValue([{ ...lead(), status: 'dismissed', dismissed_reason: 'lab_host' } as Lead, other]);
    await screen.findByTestId('lead-receipt-16');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select the 1 lead on this list' }));
    const bar = await screen.findByTestId('leads-bulk-bar');
    expect(bar.textContent).toContain('1 selected');
    expect(bar.textContent).not.toContain('2 selected');
  });

  it('NEGATIVE CONTROL: with no receipt, select-all takes both rows', async () => {
    const other = lead({ id: 17, entities: [['host', '192.0.2.17']] });
    vi.mocked(getLeads).mockResolvedValue([lead(), other]);
    mount('/hunts?leads=all');
    await screen.findByTestId('lead-16');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select the 2 leads on this list' }));
    expect((await screen.findByTestId('leads-bulk-bar')).textContent).toContain('2 selected');
  });
});
