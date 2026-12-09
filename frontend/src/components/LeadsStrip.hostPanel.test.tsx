import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// Review 2026-12-06, objects-x1. The panel "Leads on this host" hid itself
// when the tab on screen held no row, so a press on "Needs decision 0" took
// the panel and its tabs away until a reload. The panel now hides only when
// the host holds no lead at all. A failed read offers a Retry.
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getLeads: vi.fn(),
  getLeadCounts: vi.fn(),
  getNeedsYou: vi.fn(),
}));

import { getLeadCounts, getLeads, getNeedsYou, type Lead, type LeadStatusFilter } from '../lib/api';
import { leadCountsOf } from '../test/leadCounts';
import { LeadsStrip } from './LeadsStrip';

const iso = new Date(Date.now() - 3_600_000).toISOString();

const CLOSED: Lead = {
  id: 7,
  status: 'dismissed',
  formed_at: iso,
  updated_at: iso,
  entities: [['host', '192.0.2.10']],
  kinds: ['novel_destination', 'off_hours'],
  weight_at_formation: 1.0,
  scope_count: 1,
  hunt_id: null,
  shadow: false,
  single_signal: false,
  observations: [],
};

const mountHost = () =>
  render(
    <MemoryRouter>
      <LeadsStrip entityKey="192.0.2.10" status="all" />
    </MemoryRouter>,
  );

const tabButton = (label: string) =>
  screen.getAllByRole('button').find((b) => b.getAttribute('aria-pressed') !== null && b.textContent?.startsWith(label))!;

beforeEach(() => {
  vi.mocked(getNeedsYou).mockReset().mockRejectedValue(new Error('offline'));
  vi.mocked(getLeadCounts).mockReset();
  vi.mocked(getLeads).mockReset();
});

describe('the leads panel of a host page', () => {
  it('keeps the head and the tabs when the pressed tab is empty', async () => {
    // The host holds one closed lead: All 1, Needs decision 0.
    vi.mocked(getLeadCounts).mockResolvedValue(
      leadCountsOf((s) => (s === 'all' || s === 'closed' ? 1 : 0), { entity: '192.0.2.10' }),
    );
    vi.mocked(getLeads).mockImplementation(async (status?: LeadStatusFilter) =>
      status === 'all' || status === 'closed' ? [CLOSED] : [],
    );
    mountHost();
    await screen.findByTestId('leads-heading');
    await waitFor(() => expect(screen.getByTestId('leads-tab-count-needs_decision').textContent).toBe('0'));

    fireEvent.click(tabButton('Needs decision'));
    await waitFor(() => expect(getLeads).toHaveBeenCalledWith('needs_decision', { entity: '192.0.2.10' }));
    // The empty sentence of the tab shows, and the panel stays.
    expect(await screen.findByText(/No lead waits on a decision/)).toBeTruthy();
    expect(screen.getByTestId('leads-strip')).toBeTruthy();
    expect(tabButton('All')).toBeTruthy();

    // The way back is on the panel.
    fireEvent.click(tabButton('All'));
    await waitFor(() => expect(screen.queryByText(/No lead waits on a decision/)).toBeNull());
    expect(screen.getByTestId('leads-strip')).toBeTruthy();
  });

  // Review 2026-12-07, objects-y3: after a zero tab, a press on All showed
  // "No leads." under the head of 5 leads until the read of All answered.
  it('states no empty sentence while the read of the pressed tab is pending', async () => {
    vi.mocked(getLeadCounts).mockResolvedValue(
      leadCountsOf((s) => (s === 'all' || s === 'closed' ? 1 : 0), { entity: '192.0.2.10' }),
    );
    let answerAll: (rows: Lead[]) => void = () => {};
    let allReads = 0;
    vi.mocked(getLeads).mockImplementation((status?: LeadStatusFilter) => {
      if (status !== 'all') return Promise.resolve([]);
      allReads += 1;
      if (allReads === 1) return Promise.resolve([CLOSED]);
      return new Promise<Lead[]>((resolve) => {
        answerAll = resolve;
      });
    });
    mountHost();
    await screen.findByTestId('leads-heading');
    fireEvent.click(tabButton('Needs decision'));
    expect(await screen.findByText(/No lead waits on a decision/)).toBeTruthy();

    fireEvent.click(tabButton('All'));
    await waitFor(() => expect(allReads).toBe(2));
    // The read of All is pending: skeleton rows, and no empty sentence.
    expect(await screen.findByText('Reading the leads')).toBeTruthy();
    expect(screen.queryByText(/^No leads\./)).toBeNull();
    expect(screen.queryByText(/No lead waits on a decision/)).toBeNull();

    answerAll([CLOSED]);
    await waitFor(() => expect(screen.queryByText('Reading the leads')).toBeNull());
    expect(screen.queryByText(/^No leads\./)).toBeNull();
  });

  // Review 2026-12-07, stale-key: a slow answer for an older tab wrote its key
  // over the key of the newer tab that had answered. The panel then showed the
  // skeleton rows over an empty list until the next poll, 60 s later.
  it('keeps the empty sentence of the newer tab when a slow older read answers', async () => {
    vi.mocked(getLeadCounts).mockResolvedValue(
      leadCountsOf((s) => (s === 'all' || s === 'closed' ? 1 : 0), { entity: '192.0.2.10' }),
    );
    let answerClosed: (rows: Lead[]) => void = () => {};
    let closedReads = 0;
    vi.mocked(getLeads).mockImplementation((status?: LeadStatusFilter) => {
      if (status === 'all') return Promise.resolve([CLOSED]);
      if (status !== 'closed') return Promise.resolve([]);
      closedReads += 1;
      return new Promise<Lead[]>((resolve) => {
        answerClosed = resolve;
      });
    });
    const view = mountHost();
    await screen.findByTestId('leads-heading');
    // Tab A, slow: its read stays pending.
    fireEvent.click(tabButton('Closed'));
    await waitFor(() => expect(closedReads).toBe(1));
    // Tab B, fast: it answers with no row.
    fireEvent.click(tabButton('Needs decision'));
    expect(await screen.findByText(/No lead waits on a decision/)).toBeTruthy();
    await waitFor(() => expect(screen.queryByText('Reading the leads')).toBeNull());

    // The read of A answers after B.
    await act(async () => {
      answerClosed([CLOSED]);
      await new Promise((r) => setTimeout(r, 50));
    });
    // A render with the same props. The dropped answer of A must not count.
    view.rerender(
      <MemoryRouter>
        <LeadsStrip entityKey="192.0.2.10" status="all" />
      </MemoryRouter>,
    );
    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(screen.queryByText('Reading the leads')).toBeNull();
    expect(screen.getByText(/No lead waits on a decision/)).toBeTruthy();
  });

  it('NEGATIVE CONTROL: an answered empty tab states its empty sentence', async () => {
    vi.mocked(getLeadCounts).mockResolvedValue(
      leadCountsOf((s) => (s === 'all' || s === 'closed' ? 1 : 0), { entity: '192.0.2.10' }),
    );
    vi.mocked(getLeads).mockImplementation(async (status?: LeadStatusFilter) => (status === 'all' ? [CLOSED] : []));
    mountHost();
    await screen.findByTestId('leads-heading');
    fireEvent.click(tabButton('Needs decision'));
    expect(await screen.findByText(/No lead waits on a decision/)).toBeTruthy();
    expect(screen.queryByText('Reading the leads')).toBeNull();
  });

  it('shows no panel when the host holds no lead at all', async () => {
    // Negative control: the All count is 0.
    vi.mocked(getLeadCounts).mockResolvedValue(leadCountsOf(() => 0, { entity: '192.0.2.10' }));
    vi.mocked(getLeads).mockResolvedValue([]);
    mountHost();
    await waitFor(() => expect(getLeadCounts).toHaveBeenCalled());
    await waitFor(() => expect(getLeads).toHaveBeenCalled());
    await waitFor(() => expect(screen.queryByTestId('leads-strip')).toBeNull());
  });

  it('offers a Retry when the read of the leads fails', async () => {
    vi.mocked(getLeadCounts).mockResolvedValue(leadCountsOf(() => 1, { entity: '192.0.2.10' }));
    vi.mocked(getLeads).mockRejectedValueOnce(new Error('HTTP 500')).mockResolvedValue([CLOSED]);
    mountHost();
    const retry = await screen.findByRole('button', { name: 'Retry' });
    expect(screen.getByText('Could not load the leads')).toBeTruthy();
    fireEvent.click(retry);
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull());
    expect(getLeads).toHaveBeenCalledTimes(2);
  });
});
