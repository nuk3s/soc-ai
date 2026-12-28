// A dismissed lead left every tab of the Leads list, and nothing offered the
// way back (browser walk of the merged console, 2026-11-23, O6). Lead 16
// vanished within 0.6 s with no toast. "Closed 0" and "All 0" stood beside
// "Needs decision 5" at 7 days: the window reads the newest observation of a
// lead, so a lead closed a minute ago was in no tab. The only way back was the
// Reopen of the lead page. Review 2026-12-05, hunt-3: the window of the
// Closed tab reads the dismissal time too, and the row keeps a receipt.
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
}));

import { ApiError, dismissLead, getLeadCounts, getLeads, getNeedsYou, reopenLead, type Lead, type LeadQuery } from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import type { PageWindow } from '../lib/timeRange';
import { ToastProvider } from '../lib/toast';
import { LEAD_ACTION, LeadsStrip } from './LeadsStrip';
import { onRow } from '../test/rowNames';

const DAY = 86_400_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

const LEAD: Lead = {
  id: 16,
  status: 'open',
  formed_at: iso(20 * DAY),
  updated_at: iso(20 * DAY),
  entities: [['host', '10.20.30.5']],
  kinds: ['novel_destination', 'off_hours'],
  weight_at_formation: 1.0,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
};

const WEEK: PageWindow = { key: '7d', label: 'last 7 days', bounds: () => ({ since: iso(7 * DAY) }) };

const mount = (path = '/hunts', win: PageWindow | undefined = WEEK) =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path="/hunts" element={<LeadsStrip paramBound window={win} />} />
        </Routes>
      </MemoryRouter>
    </ToastProvider>,
  );

/** The counts of the walk: 5 leads need a decision at any age, and no lead
 *  has an observation in the last 7 days. 8 leads exist at any age. */
function countsOfTheWalk() {
  vi.mocked(getLeadCounts).mockImplementation(async (q?: Pick<LeadQuery, 'since'>) => {
    const windowed = Boolean(q?.since);
    const total: Record<string, number> = windowed
      ? { needs_decision: 0, in_progress: 0, closed: 0, fleet_condition: 0, all: 0 }
      : { needs_decision: 5, in_progress: 0, closed: 3, fleet_condition: 0, all: 8 };
    return leadCountsOf((status) => total[status] ?? 0, q);
  });
}

beforeEach(() => {
  vi.mocked(getLeads).mockReset().mockResolvedValue([LEAD]);
  vi.mocked(getLeadCounts).mockReset().mockImplementation(async () => leadCountsOf(() => 1));
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(dismissLead).mockReset().mockResolvedValue({} as never);
  vi.mocked(reopenLead).mockReset().mockResolvedValue({} as never);
});

async function dismiss(reason = 'lab_host') {
  const row = await screen.findByTestId('lead-16');
  fireEvent.click(within(row).getByRole('button', { name: onRow(LEAD_ACTION.dismiss) }));
  fireEvent.change(within(row).getByLabelText('Reason'), { target: { value: reason } });
  fireEvent.click(within(row).getByRole('button', { name: onRow('Confirm dismiss') }));
}

// Review 2026-12-05, hunt-3: the toast faded and nothing stayed on the page.
// The row now stays in place with its receipt and the way back, and the list
// pushes no toast (spec: Receipt).
describe('the receipt after a Dismiss on the Leads list', () => {
  it('keeps the row in place with the receipt, and its undo calls the reopen route of the lead page', async () => {
    mount();
    await dismiss();
    await waitFor(() => expect(dismissLead).toHaveBeenCalledWith(16, 'lab_host', undefined));
    // The list reads the leads again, and the lead has left the tab. The row
    // stays with its receipt.
    vi.mocked(getLeads).mockResolvedValue([]);
    const receipt = await screen.findByTestId('lead-receipt-16');
    expect(receipt).toHaveTextContent(/You dismissed lead 16 at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\. Reason: Lab or test host\./);
    expect(screen.getByTestId('lead-16')).toHaveAttribute('data-decided', 'true');
    expect(screen.queryByRole('region', { name: 'Notifications' })).toBeNull();
    const reads = vi.mocked(getLeads).mock.calls.length;
    fireEvent.click(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(reopenLead).toHaveBeenCalledWith(16));
    // The receipt leaves, and the list reads the leads again.
    await waitFor(() => expect(screen.queryByTestId('lead-receipt-16')).toBeNull());
    await waitFor(() => expect(vi.mocked(getLeads).mock.calls.length).toBeGreaterThan(reads));
  });

  it('states the refusal of the reopen route under the receipt', async () => {
    vi.mocked(reopenLead).mockRejectedValue(new ApiError('The lead changed. Read it again.', 409, 'conflict'));
    mount();
    await dismiss();
    const receipt = await screen.findByTestId('lead-receipt-16');
    fireEvent.click(within(receipt).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(within(receipt).getByRole('alert')).toHaveTextContent('The lead changed. Read it again.'));
    expect(screen.getByTestId('lead-receipt-16')).toBeInTheDocument();
  });

  it('shows no receipt when the dismiss fails', async () => {
    // NEGATIVE CONTROL: the form states the failure, and nothing offers a Reopen.
    vi.mocked(dismissLead).mockRejectedValue(new Error('The lead was not dismissed.'));
    mount();
    await dismiss();
    await waitFor(() => expect(screen.getByText('The lead was not dismissed.')).toBeInTheDocument());
    expect(screen.queryByTestId('lead-receipt-16')).toBeNull();
    expect(reopenLead).not.toHaveBeenCalled();
  });
});

describe('the counts of the Leads tabs under a page window', () => {
  it('reads the window on the All tab, and states "at any age" on the tabs of open work', async () => {
    // Bulk plan, decision 45: the All tab obeys the window of the page. The
    // two tabs of open work count every age, and each states it on screen, so
    // the All count beside them reads as a count of the window.
    countsOfTheWalk();
    mount('/hunts?leads=all');
    await waitFor(() => expect(screen.getByTestId('leads-tab-count-needs_decision')).toHaveTextContent('5'));
    await waitFor(() => expect(getLeads).toHaveBeenCalled());
    expect(vi.mocked(getLeads).mock.calls[0][0]).toBe('all');
    expect(vi.mocked(getLeads).mock.calls[0][1]?.since).toBeTruthy();
    await waitFor(() => expect(screen.getByTestId('leads-scope').textContent).toBe('last 7 days'));
    expect(screen.getByTestId('leads-tab-anyage-needs_decision')).toHaveTextContent('at any age');
    expect(screen.getByTestId('leads-tab-anyage-in_progress')).toHaveTextContent('at any age');
  });

  it('keeps the window on the tabs Closed and Fleet condition', async () => {
    // NEGATIVE CONTROL: the tabs of history keep the window of the page.
    countsOfTheWalk();
    mount('/hunts?leads=closed');
    await waitFor(() => expect(getLeads).toHaveBeenCalled());
    expect(vi.mocked(getLeads).mock.calls[0][0]).toBe('closed');
    expect(vi.mocked(getLeads).mock.calls[0][1]?.since).toBeTruthy();
    // The tabs of history read the counts of the window: one read at any age
    // and one read in the window.
    await waitFor(() => expect(getLeadCounts).toHaveBeenCalledTimes(2));
    expect(vi.mocked(getLeadCounts).mock.calls.filter(([q]) => q?.since)).toHaveLength(1);
    await waitFor(() => expect(screen.getByTestId('leads-tab-count-closed')).toHaveTextContent('0'));
    await waitFor(() => expect(screen.getByTestId('leads-scope').textContent).toBe('last 7 days'));
  });

  // Review 2026-12-06, hunt-x2: three pills counted every age and two the
  // last 7 days, and no pill named its window.
  it('names the window on the pills that read it, and on no other pill', async () => {
    countsOfTheWalk();
    mount('/hunts');
    await waitFor(() => expect(screen.getByTestId('leads-tab-count-closed')).toBeInTheDocument());
    expect(screen.getByTestId('leads-tab-window-closed')).toHaveTextContent('· 7d');
    expect(screen.getByTestId('leads-tab-window-fleet_condition')).toHaveTextContent('· 7d');
    expect(screen.getByTestId('leads-tab-window-all')).toHaveTextContent('· 7d');
    // NEGATIVE CONTROL: the pills of open work read every age, and say so.
    for (const t of ['needs_decision', 'in_progress']) {
      expect(screen.queryByTestId(`leads-tab-window-${t}`)).toBeNull();
      expect(screen.getByTestId(`leads-tab-anyage-${t}`)).toHaveTextContent('· at any age');
    }
    const pill = (label: string) =>
      screen.getAllByRole('button').find((b) => b.getAttribute('aria-pressed') !== null && b.textContent?.startsWith(label))!;
    expect(pill('Closed').title).toMatch(/The count reads the last 7 days\.$/);
    expect(pill('All').title).toMatch(/The count reads the last 7 days\.$/);
    expect(pill('Needs decision').title).toMatch(/The count holds leads at any age\.$/);
  });

  it('states the closed leads at any age under an empty Closed tab', async () => {
    vi.mocked(getLeads).mockResolvedValue([]);
    vi.mocked(getLeadCounts).mockImplementation(async (q) =>
      leadCountsOf((status) => (status === 'closed' ? (q?.since ? 0 : 16) : 0), q),
    );
    mount('/hunts?leads=closed');
    await waitFor(() =>
      expect(screen.getByText(/^No lead closed in the last 7 days\./)).toHaveTextContent(
        'No lead closed in the last 7 days. At any age, 16 leads are closed. A wider window on the time filter shows the older closed leads.',
      ),
    );
  });

  it('states the rule of the window when the Closed tab is empty', async () => {
    vi.mocked(getLeads).mockResolvedValue([]);
    mount('/hunts?leads=closed');
    await waitFor(() =>
      expect(screen.getByText(/^No lead closed in the last 7 days\./)).toHaveTextContent(
        // The rule of the window is in the hover of the time filter (N8).
        // The count at any age follows when the read holds one (hunt-x2).
        /^No lead closed in the last 7 days\.( At any age, \d+ leads? (is|are) closed\.)? A wider window on the time filter shows the older closed leads\.$/,
      ),
    );
  });
});

// Round 3, H6: after Dismiss the header read "7 need a decision" for up to
// 3 s while the tab, the sidebar and the bell read 6. The header moves at the
// press.
describe('the header count after a Dismiss', () => {
  const SECOND: Lead = { ...LEAD, id: 17, entities: [['host', '10.20.30.6']] };
  const counts = (n: number) =>
    vi.mocked(getLeadCounts).mockImplementation(async (q) =>
      leadCountsOf((status) => (({ needs_decision: n, closed: 2 - n, all: 2 }) as Record<string, number>)[status] ?? 0, q),
    );

  it('takes the lead off the count at the press, and reads the server count after it moves', async () => {
    vi.mocked(getLeads).mockResolvedValue([LEAD, SECOND]);
    counts(2);
    mount('/hunts', undefined);
    await waitFor(() => expect(screen.getByTestId('leads-heading')).toHaveTextContent('2 need a decision'));
    await dismiss();
    await screen.findByTestId('lead-receipt-16');
    // The server still counts 2: the header reads 1 at once.
    expect(screen.getByTestId('leads-heading')).toHaveTextContent('1 needs a decision');
    // The Closed pill takes the lead in at the same press (hunt-x2).
    expect(screen.getByTestId('leads-tab-count-closed')).toHaveTextContent('1');
    // After the undo the header reads the count of the server again.
    counts(1);
    vi.mocked(getLeads).mockResolvedValue([SECOND]);
    fireEvent.click(within(screen.getByTestId('lead-receipt-16')).getByRole('button', { name: onRow('Reopen the lead') }));
    await waitFor(() => expect(screen.queryByTestId('lead-receipt-16')).toBeNull());
    await waitFor(() => expect(screen.getByTestId('leads-heading')).toHaveTextContent('1 needs a decision'));
  });

  it('NEGATIVE CONTROL: the All tab keeps the dismissed lead in its count', async () => {
    vi.mocked(getLeads).mockResolvedValue([LEAD, SECOND]);
    counts(2);
    mount('/hunts?leads=all', undefined);
    await waitFor(() => expect(screen.getByTestId('leads-heading')).toHaveTextContent('2 leads'));
    await dismiss();
    await screen.findByTestId('lead-receipt-16');
    expect(screen.getByTestId('leads-heading')).toHaveTextContent('2 leads');
  });
});
