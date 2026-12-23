// The Campaigns page under the bulk plan (lane C): the page window on the
// last event, the selection, the bulk bar and the chip "Archived".
//
// The window defaults to all time and stays in the address. Each button of
// the bar states the count of the server plan. Dismiss closes with a reason
// and is off until a reason is picked. The Archived view offers Restore.
// The negative controls: the default window sends no bound, and Dismiss
// sends no press before a reason.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { emitChatActionDone } from '../lib/chatActions';
import { ToastProvider } from '../lib/toast';
import { onNeedsYouChanged, type CampaignList, type CampaignRow } from '../lib/api';
import type { BulkPlan } from '../lib/bulkApi';

const getCampaigns = vi.hoisted(() => vi.fn());
vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getCampaigns,
}));
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import { Campaigns } from './Campaigns';

const ROW: CampaignRow = {
  id: 7,
  title: 'actor-a against web-1',
  status: 'open',
  stage: 'action',
  actors: [{ machineKey: 'agent:actor-a', name: 'actor-a', address: '192.0.2.10' }],
  targets: [{ machineKey: 'agent:web-1', name: 'web-1', address: '192.0.2.20' }],
  targetsMore: 0,
  firstEvent: '2026-12-10T01:11:00Z',
  lastEvent: '2026-12-14T22:44:56Z',
  members: 3,
  alerts: 61,
  decision: null,
};
const LIST: CampaignList = { rows: [ROW], total: 1, stale: false };

const plan = (verb: BulkPlan['verb'], applies: number, extra: Partial<BulkPlan> = {}): BulkPlan => ({
  verb,
  applies,
  alerts: null,
  alerts_known: true,
  writes_so: verb === 'acknowledge',
  can_undo: verb !== 'acknowledge',
  skips: [],
  options: {},
  ...extra,
});

const REASONS = [
  { value: 'handled_outside', label: 'Handled outside soc-ai' },
  { value: 'test_over', label: 'Test that is over' },
];

function Probe() {
  const location = useLocation();
  return <div data-testid="loc">{location.search}</div>;
}

function mount(at = '/campaigns') {
  return render(
    <MemoryRouter initialEntries={[at]}>
      <ToastProvider>
        <Routes>
          <Route path="/campaigns" element={<Campaigns />} />
        </Routes>
        <Probe />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  getCampaigns.mockReset().mockResolvedValue(LIST);
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockResolvedValue({
    proposal_id: 1,
    token: 'tok-c',
    expires_at: '2026-12-15T10:15:00Z',
    count: 1,
    total: 1,
    cap: 2000,
    by_type: { campaign: 1 },
    digest: 'd',
    sample: [],
    plans: [
      plan('acknowledge', 1, { alerts: 61 }),
      plan('dismiss', 1, { options: { reasons: REASONS } }),
      plan('archive', 1),
    ],
  });
  bulk.executeBulk.mockResolvedValue({
    press_id: 4,
    state: 'done',
    verb: 'dismiss',
    done: 1,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    count: 1,
    total: 1,
    alerts: 0,
    can_undo: true,
    undo_of: null,
  });
});

// Lane F, edit 8 (integration 2026-12-15): a chat card changed records.
describe('the Campaigns page after a chat card', () => {
  it('reads its list again', async () => {
    mount();
    await waitFor(() => expect(getCampaigns).toHaveBeenCalled());
    const before = getCampaigns.mock.calls.length;
    emitChatActionDone();
    await waitFor(() => expect(getCampaigns.mock.calls.length).toBeGreaterThan(before));
  });
});

describe('the window of the Campaigns page', () => {
  it('reads all time by default and a preset as a bound on the last event', async () => {
    mount();
    await screen.findByTestId('campaign-row-7');
    // NEGATIVE CONTROL: the default window sends no bound.
    expect(getCampaigns.mock.calls[0][0]).toEqual({});
    expect(screen.getByTestId('campaigns-header').textContent).toContain('1 campaign at any age.');
    fireEvent.click(screen.getByRole('button', { name: '7d' }));
    await waitFor(() => expect(getCampaigns.mock.calls.some(([q]) => !!q?.since)).toBe(true));
    const since = getCampaigns.mock.calls.find(([q]) => !!q?.since)![0].since as string;
    expect((Date.now() - Date.parse(since)) / 86_400_000).toBeCloseTo(7, 0);
    await waitFor(() => expect(screen.getByTestId('loc').textContent).toContain('range=7d'));
    await waitFor(() =>
      expect(screen.getByTestId('campaigns-header').textContent).toContain(
        '1 campaign with a last event in the last 7 days.',
      ),
    );
  });
});

describe('the bulk bar of the Campaigns page', () => {
  it('states the counts of the server and closes with the picked reason', async () => {
    mount();
    const box = await screen.findByRole('checkbox', { name: 'Select the campaign actor-a against web-1' });
    fireEvent.click(box);
    await waitFor(() => expect(bulk.previewBulk).toHaveBeenCalled());
    expect(bulk.previewBulk.mock.calls[0][0]).toEqual({
      scope: 'campaigns',
      ids: [{ type: 'campaign', id: '7' }],
    });
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() =>
      expect(within(bar).getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 1 campaign · 61 alerts'),
    );
    expect(within(bar).getByTestId('bulk-archive').textContent).toBe('Archive 1 campaign');
    const dismiss = within(bar).getByTestId('bulk-dismiss') as HTMLButtonElement;
    // NEGATIVE CONTROL: no press before a reason.
    expect(dismiss.disabled).toBe(true);
    const select = within(bar).getByTestId('bulk-dismiss-reason') as HTMLSelectElement;
    expect([...select.options].map((o) => o.textContent)).toEqual([
      'Pick a reason',
      'Handled outside soc-ai',
      'Test that is over',
    ]);
    fireEvent.change(select, { target: { value: 'test_over' } });
    await waitFor(() => expect(dismiss.disabled).toBe(false));
    fireEvent.click(dismiss);
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    expect(bulk.executeBulk.mock.calls[0][0]).toMatchObject({
      token: 'tok-c',
      verb: 'dismiss',
      expected: 1,
      reason: 'test_over',
    });
  });

  it('shows the archived campaigns under the chip "Archived", with the archive line and Restore', async () => {
    getCampaigns.mockResolvedValue({
      rows: [{ ...ROW, archived: { at: '2026-12-15T10:00:00Z', by: 'casey', reason: 'duplicate' } }],
      total: 1,
      stale: false,
    });
    bulk.previewBulk.mockResolvedValue({
      proposal_id: 2,
      token: 'tok-r',
      expires_at: '2026-12-15T10:15:00Z',
      count: 1,
      total: 1,
      cap: 2000,
      by_type: { campaign: 1 },
      digest: 'd',
      sample: [],
      plans: [plan('restore', 1)],
    });
    mount();
    await screen.findByTestId('campaign-row-7');
    fireEvent.click(screen.getByTestId('campaigns-archived-chip'));
    await waitFor(() => expect(getCampaigns.mock.calls.some(([q]) => q?.archived === 'only')).toBe(true));
    expect(screen.getByTestId('loc').textContent).toContain('archived=only');
    expect(await screen.findByTestId('campaign-row-archived')).toBeTruthy();
    expect(screen.getByTestId('campaign-row-archived').textContent).toContain(
      'casey archived this campaign on 2026-12-15 10:00 UTC. Reason: Duplicate.',
    );
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select the campaign actor-a against web-1' }));
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() => expect(within(bar).getByTestId('bulk-restore').textContent).toBe('Restore 1 campaign'));
    expect(within(bar).queryByTestId('bulk-archive')).toBeNull();
  });
});

describe('the review of lane C (2026-12-15)', () => {
  const ROW_B: CampaignRow = { ...ROW, id: 8, title: 'actor-b against web-2' };

  it('selects all campaigns that match the filter from the head of the list', async () => {
    getCampaigns.mockResolvedValue({ rows: [ROW, ROW_B], total: 2, stale: false });
    mount('/campaigns?range=7d');
    await screen.findByTestId('campaign-row-8');
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all campaigns' }));
    await waitFor(() => expect(bulk.previewBulk).toHaveBeenCalled());
    const req = bulk.previewBulk.mock.calls[bulk.previewBulk.mock.calls.length - 1][0];
    expect(req.ids).toBeUndefined();
    expect(req).toMatchObject({ scope: 'campaigns', filter: { types: ['campaign'], archived: false } });
    expect(req.filter.newer_than_minutes).toBe(7 * 24 * 60);
    expect(screen.getByTestId('list-toolbar-selection').textContent).toContain(
      'All 2 campaigns that match the filter are selected.',
    );
    // A second press on the head clears the selection.
    fireEvent.click(screen.getByRole('checkbox', { name: 'Select all campaigns' }));
    await waitFor(() => expect(screen.queryByTestId('list-toolbar-selection')).toBeNull());
  });

  it('states no wait for an archived campaign', async () => {
    getCampaigns.mockResolvedValue({
      rows: [
        {
          ...ROW,
          waitsSince: '2026-12-14T22:50:00Z',
          archived: { at: '2026-12-15T09:00:00Z', by: 'casey', reason: 'old_no_action' },
        },
      ],
      total: 1,
      stale: false,
    });
    mount('/campaigns?archived=only');
    const row = await screen.findByTestId('campaign-row-7');
    expect(screen.getByTestId('campaigns-header').textContent).toContain('1 archived campaign.');
    expect(screen.getByTestId('campaigns-header').textContent).not.toContain('waits on you');
    expect(within(row).queryByTestId('campaign-row-decide')).toBeNull();
    expect(within(row).getByTestId('campaign-state').textContent).not.toBe('Waits');
    expect(row.textContent).not.toContain('Waits for');
    const filter = screen.getByTestId('campaigns-filter');
    expect(within(filter).getByRole('button', { name: /Waits on you/ }).textContent).toContain('0');
  });

  it('announces a change of Needs you after a press', async () => {
    const heard = vi.fn();
    const off = onNeedsYouChanged(heard);
    try {
      mount();
      fireEvent.click(await screen.findByRole('checkbox', { name: 'Select the campaign actor-a against web-1' }));
      const bar = await screen.findByTestId('bulk-bar');
      await waitFor(() => expect(within(bar).getByTestId('bulk-archive').textContent).toBe('Archive 1 campaign'));
      fireEvent.click(within(bar).getByTestId('bulk-archive'));
      await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(heard).toHaveBeenCalled());
    } finally {
      off();
    }
  });
});
