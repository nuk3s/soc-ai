// The question before an acknowledge on Alerts (panel 1.6.2, F1, decision 1 of
// 2026-12-24). An acknowledge has no undo, and testers acknowledged a true
// positive that nobody chose. The page asks for a true positive and for more
// than 20 groups. Each other acknowledge stays one press with no question.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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
  ackEvents,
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
import { Alerts } from './Alerts';
import { flushEffects } from '../test/flushEffects';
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

async function renderAlerts(groups: AlertGroup[]) {
  vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={['/alerts']}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );
  await screen.findAllByText(groups[0].name);
  flushEffects();
}

const FP = mkGroup({ id: 'es-1', name: 'ET SCAN Noisy', count: 12, verdict: 'false_positive', conf: 0.9, invId: 'inv-1' });
const TP = mkGroup({ id: 'es-2', name: 'ET MALWARE Beacon', count: 3, verdict: 'true_positive', conf: 0.9, invId: 'inv-2' });
const OK = { acked: 3, failed: 0, total: 3, capped: false, remaining: 0 };

const key = async (k: string) => {
  await act(async () => {
    fireEvent.keyDown(document.activeElement ?? document.body, { key: k });
  });
  flushEffects();
};
const box = () => screen.queryByTestId('ack-confirm');
const cancel = () => within(box()!).getByRole('button', { name: 'Cancel' });
const write = () => within(box()!).getByRole('button', { name: 'Acknowledge' });
const pressBulk = async () => {
  const button = await screen.findByRole('button', { name: /^Acknowledge \d+ groups? · / });
  await waitFor(() => expect(button).toBeEnabled());
  button.focus();
  fireEvent.click(button);
  flushEffects();
  return button;
};
const tick = (name: string) => fireEvent.click(screen.getByRole('checkbox', { name: `Select ${name}` }));

describe('the key a', () => {
  beforeEach(() => vi.mocked(ackGroup).mockResolvedValue(OK));

  it('asks first on a true positive, with the focus on Cancel', async () => {
    await renderAlerts([TP]);
    await key('j');
    const row = document.activeElement;
    await key('a');
    expect(box()).toHaveTextContent('Acknowledge a true positive');
    expect(box()).toHaveTextContent(
      'This writes to Security Onion. The press acknowledges 3 alerts of ET MALWARE Beacon. The alert group has a true positive verdict. soc-ai has no undo for this write.',
    );
    expect(cancel()).toHaveFocus();
    // The keys of the page do nothing behind the question.
    await key('a');
    expect(ackGroup).not.toHaveBeenCalled();
    fireEvent.click(cancel());
    expect(box()).toBeNull();
    expect(row).toHaveFocus();
    expect(ackGroup).not.toHaveBeenCalled();
  });

  it('writes one time after the question', async () => {
    await renderAlerts([TP]);
    await key('j');
    await key('a');
    fireEvent.click(write());
    await waitFor(() => expect(ackGroup).toHaveBeenCalledTimes(1));
    expect(vi.mocked(ackGroup).mock.calls[0][0].name).toBe(TP.name);
    expect(box()).toBeNull();
  });

  it('asks while a new investigation of the true positive runs', async () => {
    await renderAlerts([{ ...TP, triaging: true }]);
    await key('j');
    await key('a');
    expect(box()).not.toBeNull();
  });

  // The question of the bulk press named the owner, and this one did not (AL-16).
  it('names the other owner of the group', async () => {
    await renderAlerts([{ ...TP, owner: 'analyst2' }]);
    await key('j');
    await key('a');
    expect(box()).toHaveTextContent(
      'The alert group has a true positive verdict. The alert group has another owner: analyst2. soc-ai has no undo for this write.',
    );
  });

  // P-11: the row named the analyst verdict, and the key a wrote with no question.
  const REVERSED = {
    ...FP,
    windowVerdict: 'false_positive',
    windowInvId: 'inv-1',
    analystVerdict: 'true_positive',
    analystBy: 'analyst2',
    analystInvId: 'inv-0',
  };

  it('asks when a newer investigation reverses the true positive of an analyst', async () => {
    await renderAlerts([REVERSED]);
    await key('j');
    await key('a');
    expect(box()).toHaveTextContent(
      'analyst2 set the verdict to true positive. Another investigation of the alert group gives false positive.',
    );
    expect(cancel()).toHaveFocus();
    expect(ackGroup).not.toHaveBeenCalled();
  });

  it.each([
    ['an analyst false positive', { ...REVERSED, analystVerdict: 'false_positive' }],
    ['an untriaged High group', mkGroup({ id: 'es-4', name: 'ET INFO High', sev: 'high', count: 2 })],
  ])('NEGATIVE CONTROL: %s asks nothing', async (_what, g) => {
    await renderAlerts([g]);
    await key('j');
    await key('a');
    expect(box()).toBeNull();
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['the own name', 'me'],
    ['no owner', undefined],
  ])('NEGATIVE CONTROL: %s adds no sentence', async (_what, owner) => {
    await renderAlerts([{ ...TP, owner }]);
    await key('j');
    await key('a');
    expect(box()).toHaveTextContent('The alert group has a true positive verdict. soc-ai has no undo for this write.');
  });

  it('NEGATIVE CONTROL: another owner opens no question', async () => {
    await renderAlerts([{ ...FP, owner: 'analyst2' }]);
    await key('j');
    await key('a');
    expect(box()).toBeNull();
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  it.each([
    ['a false positive', FP],
    ['an untriaged group', mkGroup({ id: 'es-3', name: 'ET INFO New', count: 40 })],
    ['a needs more info verdict', { ...FP, verdict: 'needs_more_info' as const }],
  ])('NEGATIVE CONTROL: writes at once on %s', async (_what, g) => {
    await renderAlerts([g]);
    await key('j');
    await key('a');
    expect(box()).toBeNull();
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });
});

describe('the Acknowledge of one event', () => {
  const event = (id: string, verdict: string) => ({
    id, src: '192.0.2.10', dst: '192.0.2.20', host: 'wks-1', verdict, conf: 0.9, invId: `inv-${id}`, ts: new Date().toISOString(),
  });

  it.each([
    ['true_positive', true],
    ['false_positive', false],
  ])('on a %s event asks: %s', async (verdict, asks) => {
    vi.mocked(ackEvents).mockResolvedValue({ ...OK, acked: 1, total: 1 });
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event('ev-1', verdict)]);
    await renderAlerts([TP]);
    fireEvent.click(screen.getByRole('button', { name: `Show the events of ${TP.name}` }));
    fireEvent.click(await screen.findByRole('button', { name: /^Acknowledge the event/ }));
    flushEffects();
    expect(!!box()).toBe(asks);
    if (asks) {
      expect(ackEvents).not.toHaveBeenCalled();
      fireEvent.click(write());
    }
    await waitFor(() => expect(ackEvents).toHaveBeenCalledTimes(1));
  });
});

describe('the bulk Acknowledge', () => {
  it('asks when the selection holds a true positive, and Cancel writes nothing', async () => {
    await renderAlerts([FP, TP]);
    tick(FP.name);
    tick(TP.name);
    const opener = await pressBulk();
    expect(box()).toHaveTextContent('The press acknowledges 2 alert groups with 1,531 alerts.');
    expect(box()).toHaveTextContent('1 alert group has a true positive verdict: ET MALWARE Beacon.');
    expect(cancel()).toHaveFocus();
    fireEvent.click(cancel());
    expect(opener).toHaveFocus();
    expect(bulk.executeBulk).not.toHaveBeenCalled();
    // The selection stays, and the second press can go on.
    await pressBulk();
    fireEvent.click(write());
    await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
    expect(bulk.executeBulk.mock.calls[0][0]).toMatchObject({ token: 'tok-a', verb: 'acknowledge' });
  });

  // The question read the copy of the plan that the page holds. The copy comes
  // after the plan of the button, so the question could state no count.
  it('counts the alerts from the button, with an option that is on', async () => {
    bulk.previewBulk.mockResolvedValue({
      proposal_id: 1, token: 'tok-a', expires_at: '2026-12-15T10:15:00Z', count: 2, total: 2, cap: 2000,
      by_type: { alert_group: 2 }, digest: 'd', sample: [],
      plans: [{ ...ackPlan(2, 10), options: { include_standing: { adds_items: 0, adds_alerts: 5 } } }],
    });
    await renderAlerts([FP, TP]);
    tick(FP.name);
    tick(TP.name);
    fireEvent.click(await within(await screen.findByTestId('alerts-bulk')).findByRole('checkbox'));
    const button = await pressBulk();
    expect(button).toHaveTextContent('15 alerts');
    expect(box()).toHaveTextContent('The press acknowledges 2 alert groups with 15 alerts.');
  });

  const many = (n: number) =>
    Array.from({ length: n }, (_, i) => mkGroup({ id: `es-${i}`, name: `ET RULE ${i}`, verdict: 'false_positive', conf: 0.9 }));

  it.each([
    [21, true],
    [20, false],
  ])('with %i false positive groups asks: %s', async (n, asks) => {
    await renderAlerts(many(n));
    fireEvent.click(screen.getAllByRole('checkbox')[0]);
    await pressBulk();
    expect(!!box()).toBe(asks);
    if (asks) {
      expect(box()).toHaveTextContent('Acknowledge 21 groups');
      expect(box()).not.toHaveTextContent('true positive');
      expect(bulk.executeBulk).not.toHaveBeenCalled();
    } else await waitFor(() => expect(bulk.executeBulk).toHaveBeenCalledTimes(1));
  });
});

// The bar wrote the groups, and the key a sent a second request for a row that
// reads "Acknowledged" (AL-07).
describe('the key a after a bulk Acknowledge', () => {
  const OTHER = mkGroup({ id: 'es-4', name: 'ET INFO Other', count: 5, verdict: 'false_positive', conf: 0.9 });
  beforeEach(() => vi.mocked(ackGroup).mockResolvedValue(OK));

  /** Acknowledge FP and OTHER with the bar. The list still holds both rows after it. */
  const bulkBoth = async (after: AlertGroup[] = [FP, OTHER]) => {
    await renderAlerts([FP, OTHER]);
    tick(FP.name);
    tick(OTHER.name);
    const reads = vi.mocked(getAlerts).mock.calls.length;
    vi.mocked(getAlerts).mockResolvedValue(queueOf(after));
    await pressBulk();
    await waitFor(() => expect(vi.mocked(getAlerts).mock.calls.length).toBeGreaterThan(reads), { timeout: 4000 });
    await act(async () => {});
    flushEffects();
    await key('j');
  };

  it('sends no second request', async () => {
    await bulkBoth();
    await key('a');
    expect(await screen.findByText(/^soc-ai already acknowledged ET (SCAN Noisy|INFO Other)\.$/)).toBeInTheDocument();
    expect(ackGroup).not.toHaveBeenCalled();
  });

  it('NEGATIVE CONTROL: a press that left alerts open sends one', async () => {
    const press = await bulk.getBulkPress();
    bulk.getBulkPress.mockResolvedValue({ ...press, done: 1, failed: [{ id: 'suricata|ET SCAN Noisy', reason: 'x' }] });
    await bulkBoth();
    await key('a');
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });

  it('NEGATIVE CONTROL: a group with a new alert sends one', async () => {
    await bulkBoth([{ ...FP, count: 13 }, { ...OTHER, count: 6 }]);
    await key('a');
    expect(ackGroup).toHaveBeenCalledTimes(1);
  });
});
