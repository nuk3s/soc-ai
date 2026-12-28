// The next-alert control in the drawer (dogfood 2026-10-06, first hour W1).
// Each alert took two clicks: close the drawer, then Open report on the next
// row. The drawer now has "Next" and the j and down arrow keys. The list
// stays as it is. The negative control: at the end of the list Next is off.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertEvent, AlertGroup, Investigation as Inv } from '../lib/types';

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
    getAutoTriageStatus: vi.fn(),
    getWorkspaces: vi.fn(),
    getNotifications: vi.fn(),
    getHealth: vi.fn(),
    listSavedViews: vi.fn(),
    cancelHunt: vi.fn(),
  };
});
vi.mock('../lib/notifications', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/notifications')>()),
  getDismissed: () => new Set<string>(),
  dismissNotification: vi.fn(),
  dismissMany: vi.fn(),
  formatNotificationTitle: (t: string) => t,
}));

import {
  cancelHunt,
  getAlertGroupEvents,
  getAlerts,
  getAutoTriageStatus,
  getHealth,
  getInvestigation,
  getInvestigations,
  getMe,
  getNotifications,
  getRepresentative,
  getWorkspaces,
  listSavedViews,
} from '../lib/api';
import { queueOf } from '../test/alertQueue';
import { flushEffects } from '../test/flushEffects';
import { Alerts, nextReportAfter } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const group = (n: number, invId: string | undefined, count = 10 - n): AlertGroup => ({
  id: `es-${n}`,
  name: `Rule ${n}`,
  kind: 'suricata',
  sev: 'high',
  count,
  verdict: invId ? 'false_positive' : 'untriaged',
  conf: invId ? 0.9 : null,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId,
});

const GROUPS = [group(1, 'inv-1'), group(2, undefined), group(3, 'inv-3')];

beforeEach(() => {
  vi.clearAllMocks();
  vi.mocked(getAlerts).mockResolvedValue(queueOf(GROUPS));
  vi.mocked(getAlertGroupEvents).mockResolvedValue([]);
  vi.mocked(getMe).mockResolvedValue({ username: 'me', role: 'analyst', status: '' });
  vi.mocked(getInvestigations).mockResolvedValue([]);
  vi.mocked(getRepresentative).mockResolvedValue({ alert_id: 'rep', reason: 'x' } as never);
  vi.mocked(getAutoTriageStatus).mockResolvedValue({ active: false, total: 0, hunted: 0, skipped: 0, failed: 0 } as never);
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getNotifications).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({ es: { ok: true, detail: '' }, llm: { ok: true, detail: '' } } as never);
  vi.mocked(listSavedViews).mockResolvedValue([]);
});

const mount = (drawer: string) =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[`/alerts?drawer=${drawer}`]}>
        <ShellProvider>
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

describe('the next-alert control', () => {
  it('skips a row with no report and opens the next report', () => {
    expect(nextReportAfter(GROUPS, 'inv-1', null)?.invId).toBe('inv-3');
    expect(nextReportAfter(GROUPS, 'inv-3', null)).toBeNull();
    expect(nextReportAfter(GROUPS, 'other', null)).toBeNull();
  });

  // triage-5: Next and Previous walk every row. The list sorts the
  // untriaged Rule 2 first, so it is the row before Rule 1. A row with no
  // investigation shows as a group in the drawer, and nothing starts until
  // Investigate.
  it('walks onto a row with no investigation, and back onto the report', async () => {
    mount('inv-1');
    await screen.findByText('Rule 3');
    const prev = await screen.findByTestId('drawer-prev');
    expect(prev.getAttribute('title')).toContain('Open the previous alert: Rule 2.');
    expect(screen.getByTestId('drawer-position').textContent).toBe('2 of 3');
    fireEvent.click(prev);
    const peek = await screen.findByTestId('group-peek');
    expect(within(peek).getByTestId('group-peek-title').textContent).toBe('Rule 2');
    expect(within(peek).getByText('soc-ai has not investigated this alert group.')).toBeTruthy();
    expect(screen.getByTestId('drawer-position').textContent).toBe('1 of 3');
    expect(screen.getByTestId('drawer-prev')).toBeDisabled();
    // Negative control: the walk starts nothing.
    expect(getRepresentative).not.toHaveBeenCalled();
    vi.mocked(getInvestigation).mockClear();
    fireEvent.click(screen.getByTestId('drawer-next'));
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('inv-1'));
    // The list stays: every row is still on screen.
    expect(screen.getAllByText('Rule 3').length).toBeGreaterThan(0);
  });

  it('starts the investigation of the group from its Investigate', async () => {
    vi.mocked(getRepresentative).mockReturnValue(new Promise(() => {}));
    mount('inv-1');
    await screen.findByText('Rule 3');
    fireEvent.click(await screen.findByTestId('drawer-prev'));
    fireEvent.click(await screen.findByTestId('group-peek-investigate'));
    await waitFor(() => expect(getRepresentative).toHaveBeenCalledTimes(1));
    expect(vi.mocked(getRepresentative).mock.calls[0][0].name).toBe('Rule 2');
  });

  it('opens the next report from the Next button', async () => {
    mount('inv-1');
    await screen.findByText('Rule 3');
    const next = await screen.findByTestId('drawer-next');
    expect(next.getAttribute('title')).toContain('Open the next alert: Rule 3.');
    fireEvent.click(next);
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('inv-3'));
  });

  it('control: at the end of the list Next is off and j does nothing', async () => {
    mount('inv-3');
    // The row, and the head of the drawer while its read runs (triage-x12).
    await screen.findAllByText('Rule 3');
    const next = await screen.findByTestId('drawer-next');
    expect(next).toBeDisabled();
    // One term for one thing: the row control reads "Open investigation", so
    // the hover text names an investigation too (review of the design
    // refresh, R36).
    expect(next).toHaveAttribute('title', 'This is the last alert group of the list.');
    expect(next.getAttribute('title')).not.toMatch(/report/i);
    vi.mocked(getInvestigation).mockClear();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'j' });
    });
    expect(getInvestigation).not.toHaveBeenCalled();
  });

  it('walks with the arrow keys onto the group and back', async () => {
    mount('inv-1');
    await screen.findByText('Rule 3');
    await screen.findByTestId('drawer-next');
    // The drawer's key listener attaches in an effect of the report render.
    flushEffects();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'ArrowUp' });
    });
    expect(await screen.findByTestId('group-peek')).toBeTruthy();
    flushEffects();
    vi.mocked(getInvestigation).mockClear();
    await act(async () => {
      fireEvent.keyDown(window, { key: 'ArrowDown' });
    });
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('inv-1'));
  });
});

// Review of the design refresh, X5. The busy state of the drawer Cancel named
// no investigation. After Next, the Cancel of B read "Cancelling" and took no
// press until the cancel of A answered.
describe('the drawer Cancel after Next', () => {
  const running = (id: string): Inv =>
    ({
      id,
      groupId: `ev-${id}`,
      name: id === 'inv-1' ? 'Rule 1' : 'Rule 3',
      kind: 'suricata',
      host: '192.0.2.1',
      ip: '198.51.100.7',
      verdict: 'untriaged',
      conf: 0,
      rationale: '',
      summary: [],
      status: 'investigating',
      elapsedLabel: '10s',
      actions: [],
      timeline: [],
      nodes: [],
      edges: [],
      seedChat: [],
    }) as Inv;
  type Waiting = { resolve: (v: unknown) => void; reject: (e: unknown) => void };
  let cancels: Waiting[] = [];
  // The Cancel moved from the strip of the drawer to the running block of
  // the brief (triage-1), and names what it stops.
  const cancel = () => screen.getByRole('button', { name: /^(Cancel the investigation|Cancelling)$/ });

  beforeEach(() => {
    cancels = [];
    vi.mocked(getInvestigation).mockImplementation((id: string) => Promise.resolve(running(id)));
    vi.mocked(cancelHunt).mockImplementation(
      () => new Promise((resolve, reject) => { cancels.push({ resolve, reject }); }) as never,
    );
  });

  it('frees the Cancel of B while the cancel of A is on its way', async () => {
    mount('inv-1');
    await waitFor(() => expect(cancel()).toBeEnabled());
    fireEvent.click(cancel());
    expect(cancelHunt).toHaveBeenCalledWith('inv-1');
    expect(cancel()).toHaveTextContent('Cancelling');
    await act(async () => { fireEvent.click(screen.getByTestId('drawer-next')); });
    await waitFor(() => expect(getInvestigation).toHaveBeenCalledWith('inv-3'));
    await waitFor(() => expect(cancel()).toHaveTextContent(/^Cancel the investigation$/));
    expect(cancel()).toBeEnabled();
    fireEvent.click(cancel());
    expect(vi.mocked(cancelHunt).mock.calls.map((c) => c[0])).toEqual(['inv-1', 'inv-3']);
  });

  it('NEGATIVE CONTROL: the Cancel of the shown investigation waits on its answer', async () => {
    mount('inv-1');
    await waitFor(() => expect(cancel()).toBeEnabled());
    fireEvent.click(cancel());
    expect(cancel()).toHaveTextContent('Cancelling');
    expect(cancel()).toBeDisabled();
    await act(async () => cancels[0].resolve({ ok: true }));
    await waitFor(() => expect(cancel()).toHaveTextContent(/^Cancel the investigation$/));
    expect(cancel()).toBeEnabled();
  });
});

// Panel 1.6.2, M21: the peek reads the events of its group.
describe('the events of the peek on the walk', () => {
  const PEEKS = [group(1, undefined), group(2, undefined), group(3, undefined)];
  const list = () =>
    render(
      <ToastProvider>
        <MemoryRouter initialEntries={['/alerts']}>
          <ShellProvider>
            <Alerts />
          </ShellProvider>
        </MemoryRouter>
      </ToastProvider>,
    );
  const key = async (k: string) => {
    await act(async () => {
      fireEvent.keyDown(window, { key: k });
    });
    flushEffects();
  };
  const wait = (ms: number) => act(async () => { await new Promise((r) => setTimeout(r, ms)); });
  const event = (o: Partial<AlertEvent> = {}): AlertEvent =>
    ({ id: 'ev-1', src: '192.0.2.10', dst: '198.51.100.7', port: 8443, host: 'sensor-a', ts: '2026-12-20T10:00:00Z', ...o });
  let intervals: { mock: { calls: unknown[][] }; mockRestore: () => void };
  beforeEach(() => {
    intervals = vi.spyOn(window, 'setInterval');
    vi.mocked(getAlerts).mockResolvedValue(queueOf(PEEKS));
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event()]);
  });
  afterEach(() => intervals.mockRestore());
  /** One poll of the list that finds `groups`. */
  const poll = async (groups: AlertGroup[]) => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf(groups));
    const tick = intervals.mock.calls.filter((c) => c[1] === 10000).pop();
    await act(async () => { (tick![0] as () => void)(); });
    flushEffects();
  };

  it('sends one read for a fast walk over three groups', async () => {
    list();
    await screen.findByText('Rule 3');
    flushEffects();
    await key('j');
    await key('o');
    await key('j');
    await key('j');
    expect(screen.getByTestId('drawer-position').textContent).toBe('3 of 3');
    await screen.findByTestId('peek-event');
    await wait(350);
    expect(getAlertGroupEvents).toHaveBeenCalledTimes(1);
    expect(vi.mocked(getAlertGroupEvents).mock.calls[0][0].name).toBe(screen.getByTestId('group-peek-title').textContent);
  });

  it('does not open again when the group leaves the list and returns', async () => {
    list();
    await screen.findByText('Rule 1');
    flushEffects();
    await key('j');
    await key('o');
    const name = screen.getByTestId('group-peek-title').textContent;
    await poll(PEEKS.filter((g) => g.name !== name));
    expect(screen.queryByTestId('group-peek')).toBeNull();
    await poll(PEEKS);
    expect(await screen.findByText(name!)).toBeTruthy();
    expect(screen.queryByTestId('group-peek')).toBeNull();
  });

  it('reads the events again when the list shows a write on the group', async () => {
    list();
    await screen.findByText('Rule 1');
    flushEffects();
    await key('j');
    await key('o');
    const name = screen.getByTestId('group-peek-title').textContent;
    expect((await screen.findByTestId('peek-event')).textContent).not.toContain('Acknowledged');
    vi.mocked(getAlertGroupEvents).mockResolvedValue([event({ acknowledged: true })]);
    await poll(PEEKS.map((g) => (g.name === name ? { ...g, ackedCount: 1, escalatedCount: 0 } : g)));
    await waitFor(() => expect(screen.getByTestId('peek-event').textContent).toContain('Acknowledged'));
    // NEGATIVE CONTROL: a poll with no change sends no read.
    const reads = vi.mocked(getAlertGroupEvents).mock.calls.length;
    await poll(PEEKS.map((g) => (g.name === name ? { ...g, ackedCount: 1, escalatedCount: 0 } : g)));
    await wait(350);
    expect(getAlertGroupEvents).toHaveBeenCalledTimes(reads);
  });
});
