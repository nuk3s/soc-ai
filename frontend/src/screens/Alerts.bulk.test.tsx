// The acknowledge of the selected groups on the Alerts page goes through the
// bulk path (bulk plan, lane C). The console sends the selection as a filter:
// the group ids `type|rule_name`, the window of the page as a span that the
// server freezes, and the text of the page. The button states the plan of
// the server: "Acknowledge 12 groups · 1,531 alerts". The press opens no
// dialog. Over 2,000 alerts a line states the cap of one press.
//
// The negative controls: the client loop of one request for each group is
// gone, and the selection strip holds no acknowledge of the groups. The
// button of one group keeps its label and its step of 199: the tests of the
// `a` key in Alerts.dogfood1019.test.tsx pin it.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ToastProvider } from '../lib/toast';
import type { BulkPlan } from '../lib/bulkApi';
import type { AlertGroup } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../lib/api')>();
  return {
    ...orig,
    getAlerts: vi.fn(),
    getMe: vi.fn(),
    getAlertGroupEvents: vi.fn(),
    getInvestigation: vi.fn(() => new Promise(() => {})),
    getInvestigations: vi.fn(),
    getRepresentative: vi.fn(),
    ackGroup: vi.fn(),
    ackEvents: vi.fn(),
    escalateGroup: vi.fn(),
    assignAlert: vi.fn(),
    startAutoTriage: vi.fn(),
    getAutoTriageStatus: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
  };
});
const bulk = vi.hoisted(() => ({
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
  getBulkPress: vi.fn(),
  undoBulkPress: vi.fn(),
  stopBulkPress: vi.fn(),
}));
vi.mock('../lib/bulkApi', () => bulk);

import {
  ackGroup,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getHealth,
  getInvestigations,
  getMe,
  getNotifications,
  getRepresentative,
  getWorkspaces,
  listSavedViews,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { Alerts, GROUP_PRESS_ALERT_CAP, groupPressCapLine } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const mkGroup = (o: Partial<AlertGroup> & Pick<AlertGroup, 'id' | 'name'>): AlertGroup => ({
  kind: 'suricata',
  sev: 'high',
  count: 1,
  verdict: 'untriaged',
  conf: null,
  latest: '1m ago',
  inherited: false,
  events: [],
  ...o,
});

const ackPlan = (applies: number, alerts: number): BulkPlan => ({
  verb: 'acknowledge',
  applies,
  alerts,
  alerts_known: true,
  writes_so: true,
  can_undo: false,
  skips: [],
  options: {},
});

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({ es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
  for (const fn of Object.values(bulk)) fn.mockReset();
  bulk.previewBulk.mockResolvedValue({
    proposal_id: 1,
    token: 'tok-a',
    expires_at: '2026-12-15T10:15:00Z',
    count: 2,
    total: 2,
    cap: 2000,
    by_type: { alert_group: 2 },
    digest: 'd',
    sample: [],
    plans: [ackPlan(2, 1531)],
  });
  bulk.executeBulk.mockResolvedValue({
    press_id: 9,
    state: 'running',
    verb: 'acknowledge',
    done: 0,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    count: 2,
    total: 2,
    alerts: 0,
    alerts_planned: 1531,
    can_undo: false,
    undo_of: null,
  });
  bulk.getBulkPress.mockResolvedValue({
    press_id: 9,
    state: 'done',
    verb: 'acknowledge',
    done: 2,
    skipped: [],
    failed: [],
    held_back: 0,
    unconfirmed: 0,
    cause: null,
    count: 2,
    total: 2,
    alerts: 1531,
    alerts_planned: 1531,
    can_undo: false,
    undo_of: null,
  });
});

function renderAlerts(groups: AlertGroup[], url = '/alerts') {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  return render(
    <ToastProvider>
      <MemoryRouter initialEntries={[url]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
}

const A = mkGroup({ id: 'es-1', name: 'ET SCAN Noisy', count: 1200 });
const B = mkGroup({ id: 'es-2', name: 'ET POLICY Curl', count: 331, kind: 'sigma' });

/** Tick the box of each group row. The first box selects every row. */
async function selectGroups(n: number) {
  await screen.findByText('ET SCAN Noisy');
  const boxes = screen.getAllByRole('checkbox');
  for (let i = 1; i <= n; i += 1) fireEvent.click(boxes[i]);
}

describe('the bulk acknowledge of the selected groups', () => {
  it('sends the groups, the window and the text as a filter, and states the plan of the server', async () => {
    renderAlerts([A, B], '/alerts?range=24h');
    await selectGroups(2);
    await waitFor(() => expect(bulk.previewBulk).toHaveBeenCalled());
    const req = bulk.previewBulk.mock.calls[bulk.previewBulk.mock.calls.length - 1][0];
    expect(req.scope).toBe('alerts');
    expect(req.ids).toBeUndefined();
    expect(req.filter.types).toEqual(['alert_group']);
    expect([...req.filter.rules].sort()).toEqual(['sigma|ET POLICY Curl', 'suricata|ET SCAN Noisy']);
    expect(req.filter.newer_than_minutes).toBe(24 * 60);
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() =>
      expect(within(bar).getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 2 groups · 1,531 alerts'),
    );
    // Acknowledge is the only verb of a group.
    expect(within(bar).queryByTestId('bulk-dismiss')).toBeNull();
    expect(within(bar).queryByTestId('bulk-archive')).toBeNull();
  });

  it('presses once with no dialog, follows the press in the background, and writes no group request', async () => {
    renderAlerts([A, B]);
    await selectGroups(2);
    const button = (await screen.findByTestId('bulk-acknowledge')) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    expect(bulk.executeBulk.mock.calls[0][0]).toMatchObject({ token: 'tok-a', verb: 'acknowledge', expected: 2 });
    expect(screen.queryByRole('dialog')).toBeNull();
    await waitFor(() => expect(bulk.getBulkPress).toHaveBeenCalledWith(9), { timeout: 4000 });
    expect(await screen.findByText(/Acknowledged 1,531 alerts\./, undefined, { timeout: 4000 })).toBeTruthy();
    // NEGATIVE CONTROL: the client loop of one request for each group is gone.
    expect(ackGroup).not.toHaveBeenCalled();
  });

  /** The plan of the server for one group: the cap of a press and the open
   *  alerts before it. */
  function planOver(total: number) {
    bulk.previewBulk.mockResolvedValue({
      proposal_id: 1,
      token: 'tok-a',
      expires_at: '2026-12-15T10:15:00Z',
      count: 1,
      total: 1,
      cap: 2000,
      by_type: { alert_group: 1 },
      digest: 'd',
      sample: [],
      plans: [{ ...ackPlan(1, Math.min(total, 2000)), alerts_total: total > 2000 ? total : null }],
    });
  }

  async function planRead() {
    const bar = await screen.findByTestId('bulk-bar');
    await waitFor(() => expect(within(bar).getByTestId('bulk-acknowledge').textContent).toContain('alerts'));
  }

  it('states the cap of one press when the selected groups hold more than 2,000 alerts', async () => {
    planOver(7210);
    renderAlerts([mkGroup({ id: 'es-9', name: 'ET SCAN Noisy', count: 7210 })]);
    await selectGroups(1);
    await planRead();
    const line = await screen.findByTestId('alerts-bulk-cap');
    expect(line.textContent).toBe(groupPressCapLine(7210));
    expect(line.textContent).toContain(`at most ${GROUP_PRESS_ALERT_CAP.toLocaleString('en-US')} alerts`);
  });

  it('counts the open alerts against the cap: a group of handled alerts states no cap', async () => {
    // 7,210 alerts in the window, 7,200 of them acknowledged: one press
    // takes the 10 open alerts (review of lane C, 2026-12-15).
    planOver(10);
    renderAlerts([mkGroup({ id: 'es-9', name: 'ET SCAN Noisy', count: 7210, ackedCount: 7200, escalatedCount: 0 })]);
    await selectGroups(1);
    await planRead();
    expect(screen.queryByTestId('alerts-bulk-cap')).toBeNull();
  });

  it('states the open alerts in the line of the cap', async () => {
    planOver(7000);
    renderAlerts([mkGroup({ id: 'es-9', name: 'ET SCAN Noisy', count: 7210, ackedCount: 210, escalatedCount: 0 })]);
    await selectGroups(1);
    await planRead();
    const line = await screen.findByTestId('alerts-bulk-cap');
    expect(line.textContent).toBe(groupPressCapLine(7000));
    expect(line.textContent).toContain('7,000 open alerts');
  });

  // Lane C, edit 13 (integration 2026-12-15): the plan of the server is the
  // fact. The rows of the page count 7,210 alerts, and the server counts 1,500
  // open alerts: the press takes them all, so the page states no cap.
  it('reads the count of the server plan over the count of the rows', async () => {
    planOver(1500);
    renderAlerts([mkGroup({ id: 'es-9', name: 'ET SCAN Noisy', count: 7210 })]);
    await selectGroups(1);
    await planRead();
    await waitFor(() => expect(screen.queryByTestId('alerts-bulk-cap')).toBeNull());
  });

  it('states the open alerts of the server plan over the cap', async () => {
    planOver(2400);
    renderAlerts([mkGroup({ id: 'es-9', name: 'ET SCAN Noisy', count: 7210 })]);
    await selectGroups(1);
    await planRead();
    await waitFor(() => expect(screen.getByTestId('alerts-bulk-cap').textContent).toBe(groupPressCapLine(2400)));
    expect(screen.getByTestId('bulk-acknowledge').textContent).toBe('Acknowledge 1 group · 2,000 of 2,400 alerts');
  });

  // Dogfood 2026-12-16 (blocker): the selection strip lay over the bulk bar,
  // so "Acknowledge 1 group" was hidden and took no click. The fix gave the
  // strip its own row, and the first tick moved each row down (recheck
  // finding 16). The count, the writes and Clear are now one bar at the
  // bottom of the window (bulk-chat round 2).
  it('states the groups, the writes of the selection and Clear in the one bar', async () => {
    renderAlerts([A, B]);
    await selectGroups(1);
    const bar = await screen.findByTestId('alerts-bulk');
    expect(bar.hasAttribute('data-selection-bar')).toBe(true);
    const strip = within(bar).getByTestId('list-toolbar-selection');
    expect(strip.textContent).toContain('1 selected · ');
    expect(within(strip).getByRole('button', { name: 'Escalate to cases' })).toBeTruthy();
    expect(within(strip).getByRole('button', { name: 'Clear' })).toBeTruthy();
    expect(screen.queryByTestId('list-toolbar-selection-holder')).toBeNull();
  });

  it('NEGATIVE CONTROL: the bar holds one acknowledge of the groups', async () => {
    renderAlerts([A, B]);
    await selectGroups(1);
    const bar = await screen.findByTestId('alerts-bulk');
    // The fake plan of the server counts two groups.
    await waitFor(() => expect(within(bar).getByTestId('bulk-acknowledge').textContent).toMatch(/^Acknowledge 2 groups/));
    expect(within(bar).getAllByRole('button', { name: /^Acknowledge \d+ groups?/ })).toHaveLength(1);
  });
});
