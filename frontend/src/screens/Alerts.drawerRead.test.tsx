// Review of the design refresh, Y1. The Alerts drawer kept the investigation
// of the last alert through the read of the next alert and through its
// failure. After Next, the drawer showed A on its way to B: the name of A,
// the report of A and the Escalate of A. A failed read of B showed the error
// card next to the report of A. The drawer shows only the investigation that
// the read of its address returned.
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { ToastProvider } from '../lib/toast';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { AlertGroup, Investigation as Inv } from '../lib/types';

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
    getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
    getAbout: vi.fn().mockResolvedValue({}),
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
  ApiError,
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
import { utcStamp } from '../lib/timeRange';
import { Alerts, WHO_ABSENT } from './Alerts';
import { ShellProvider } from '../shell/ShellContext';

const group = (n: number, invId: string | undefined): AlertGroup => ({
  id: `es-${n}`,
  name: `Rule ${n}`,
  kind: 'suricata',
  sev: 'high',
  count: 10 - n,
  verdict: invId ? 'true_positive' : 'untriaged',
  conf: invId ? 0.9 : null,
  latest: '1m ago',
  inherited: false,
  events: [],
  invId,
});

const GROUPS = [group(1, 'inv-1'), group(2, undefined), group(3, 'inv-3')];

const report = (id: string, over: Partial<Inv> = {}): Inv =>
  ({
    id,
    groupId: `ev-${id}`,
    name: id === 'inv-1' ? 'Rule 1' : 'Rule 3',
    kind: 'suricata',
    host: '192.0.2.1',
    ip: '198.51.100.7',
    verdict: 'true_positive',
    conf: 0.9,
    rationale: id === 'inv-1' ? 'The first host beaconed to a known C2 address.' : 'The third host sent a port scan.',
    summary: [{ t: 'text', v: 'evidence' }],
    status: 'complete',
    elapsedLabel: '1m',
    actions: [{ id: 'a0', title: `Escalate the case of ${id}`, tag: 'escalate', rationale: 'r' }],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
    ...over,
  }) as Inv;
const A = report('inv-1');
const B = report('inv-3');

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

afterEach(() => {
  vi.useRealTimers();
});

// The browser Back button: the drawer of the previous alert.
function Back() {
  const navigate = useNavigate();
  return <button onClick={() => navigate(-1)}>Browser back</button>;
}

const mount = (path = '/alerts?drawer=inv-1') =>
  render(
    <ToastProvider>
      <MemoryRouter initialEntries={[path]}>
        <ShellProvider>
          <Back />
          <Alerts />
        </ShellProvider>
      </MemoryRouter>
    </ToastProvider>,
  );

const drawer = () => screen.getByRole('dialog');
const answer = (b: () => Promise<Inv>) =>
  vi.mocked(getInvestigation).mockImplementation((id: string) => (id === B.id ? b() : Promise.resolve(A)));
const showsA = async () => {
  await waitFor(() => expect(within(drawer()).getByText(A.rationale)).toBeInTheDocument());
  expect(drawer()).toHaveAttribute('aria-label', 'Rule 1');
  expect(within(drawer()).getByTestId('drawer-escalate')).toBeEnabled();
  expect(within(drawer()).getByText(`Escalate the case of ${A.id}`)).toBeInTheDocument();
};
const showsNothingOfA = () => {
  expect(drawer()).not.toHaveAttribute('aria-label', 'Rule 1');
  expect(within(drawer()).queryByText(A.rationale)).toBeNull();
  expect(within(drawer()).queryByText(`Escalate the case of ${A.id}`)).toBeNull();
  // No write of A: the header Escalate and the action card are gone.
  expect(within(drawer()).queryByTestId('drawer-escalate')).toBeNull();
  expect(within(drawer()).queryByRole('button', { name: /Permalink/ })).toBeNull();
  expect(within(drawer()).queryByText(/Refresh failed/)).toBeNull();
};
const next = () => act(async () => { fireEvent.click(within(drawer()).getByTestId('drawer-next')); });

describe('the drawer after Next', () => {
  it('shows the read of B on its way, and nothing of A', async () => {
    let land: (v: Inv) => void = () => {};
    answer(() => new Promise<Inv>((resolve) => { land = resolve; }));
    mount();
    await showsA();
    await next();
    expect(getInvestigation).toHaveBeenCalledWith(B.id);
    expect(within(drawer()).getByText('Loading investigation')).toBeInTheDocument();
    // The head of the drawer comes from the row of the walk while the read
    // runs: the name and the verdict of B (review 2026-12-06, triage-x12).
    const head = within(drawer()).getByTestId('drawer-loading-head');
    expect(head).toHaveTextContent('Rule 3');
    expect(head).toHaveTextContent('True positive');
    expect(head).not.toHaveTextContent('Rule 1');
    showsNothingOfA();
    // Next stays on the drawer while the read is on its way.
    expect(within(drawer()).getByTestId('drawer-next')).toBeInTheDocument();
    await act(async () => land(B));
    await waitFor(() => expect(within(drawer()).getByText(B.rationale)).toBeInTheDocument());
    expect(drawer()).toHaveAttribute('aria-label', 'Rule 3');
    expect(within(drawer()).getByTestId('drawer-escalate')).toBeEnabled();
    expect(within(drawer()).queryByText(A.rationale)).toBeNull();
  });

  it('states that the read of B failed, with a Retry, and shows nothing of A', async () => {
    let reads = 0;
    answer(() => (++reads === 1 ? Promise.reject(new ApiError('The grid is down.', 503)) : Promise.resolve(B)));
    mount();
    await showsA();
    await next();
    expect(await within(drawer()).findByText(/Could not load/)).toBeInTheDocument();
    showsNothingOfA();
    await act(async () => { fireEvent.click(within(drawer()).getByRole('button', { name: 'Retry' })); });
    await waitFor(() => expect(within(drawer()).getByText(B.rationale)).toBeInTheDocument());
    expect(within(drawer()).queryByText(/Could not load/)).toBeNull();
  });

  it('NEGATIVE CONTROL: Back after the failed read of B shows A with its writes', async () => {
    answer(() => Promise.reject(new ApiError('The grid is down.', 503)));
    mount();
    await showsA();
    await next();
    await within(drawer()).findByText(/Could not load/);
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: 'Browser back' })); });
    await showsA();
    expect(within(drawer()).queryByText(/Could not load/)).toBeNull();
  });

  it('NEGATIVE CONTROL: a failed refresh of A keeps A with its writes, and states that the refresh failed', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const running = report('inv-1', { status: 'investigating', verdict: 'untriaged', conf: 0, actions: [] });
    let reads = 0;
    vi.mocked(getInvestigation).mockImplementation(() =>
      ++reads === 1 ? Promise.resolve(running) : Promise.reject(new ApiError('The grid is down.', 503)),
    );
    mount();
    await waitFor(() => expect(drawer()).toHaveAttribute('aria-label', 'Rule 1'));
    expect(within(drawer()).getByTestId('drawer-escalate')).toBeEnabled();
    // The drawer reads a running investigation again after 2.5 s.
    await act(() => vi.advanceTimersByTimeAsync(2600));
    expect(reads).toBe(2);
    expect(await within(drawer()).findByText(/Refresh failed/)).toBeInTheDocument();
    expect(drawer()).toHaveAttribute('aria-label', 'Rule 1');
    expect(within(drawer()).getByTestId('drawer-escalate')).toBeEnabled();
    expect(within(drawer()).getByRole('button', { name: /^Cancel the investigation$/ })).toBeEnabled();
    expect(within(drawer()).queryByText(/Could not load/)).toBeNull();
  });
});

describe('the drawer of an investigation in progress', () => {
  it('sends the next read 2.5 s after the last answer, also with a slow server', async () => {
    const running = report('inv-1', { status: 'investigating' });
    const land: Array<(v: Inv) => void> = [];
    const read = vi.mocked(getInvestigation);
    read.mockImplementation(() => new Promise<Inv>((resolve) => { land.push(resolve); }));
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mount();
    await waitFor(() => expect(land).toHaveLength(1));
    await act(async () => land[0](running));
    await act(async () => { await vi.advanceTimersByTimeAsync(2_600); });
    expect(land).toHaveLength(2);
    // The second answer takes 10 s. No other read starts, and the answer counts.
    await act(async () => { await vi.advanceTimersByTimeAsync(10_000); });
    expect(land).toHaveLength(2);
    await act(async () => land[1](A));
    await waitFor(() => expect(within(drawer()).getByText(A.rationale)).toBeInTheDocument());
    await act(async () => { await vi.advanceTimersByTimeAsync(5_000); });
    expect(land).toHaveLength(2);
  });

  it('goes on after a read that failed', async () => {
    const running = report('inv-1', { status: 'investigating' });
    let reads = 0;
    vi.mocked(getInvestigation).mockImplementation(() =>
      ++reads === 2 ? Promise.reject(new ApiError('Busy.', 429)) : Promise.resolve(reads === 1 ? running : A),
    );
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mount();
    await waitFor(() => expect(reads).toBe(1));
    // The clock also moves on its own here, so a slow machine can be ahead.
    for (let step = 0; step < 20 && reads < 3; step += 1) {
      await act(async () => { await vi.advanceTimersByTimeAsync(1_000); });
    }
    expect(reads).toBe(3);
    await waitFor(() => expect(within(drawer()).getByText(A.rationale)).toBeInTheDocument());
  });
});

// The drawer named no person of the alert group, and the row named them with no
// time (P-09).
describe('who acted on the alert group of the drawer', () => {
  const ownedAt = new Date(Date.now() - 2 * 3_600_000).toISOString();
  const words = `analyst2 owns this alert group since ${utcStamp(ownedAt)}.`;

  it('states the owner and the time over the report', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...GROUPS[0], owner: 'analyst2', ownedAt }, GROUPS[2]]));
    answer(() => Promise.resolve(B));
    mount();
    await showsA();
    expect(await within(drawer()).findByTestId('drawer-who')).toHaveTextContent(words);
  });

  it('states them for a group with no investigation', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUPS[0], { ...GROUPS[1], owner: 'analyst2', ownedAt }]));
    answer(() => Promise.resolve(B));
    mount();
    await showsA();
    await waitFor(() => expect(screen.getByTestId('drawer-next')).toBeEnabled());
    fireEvent.click(screen.getByTestId('drawer-next'));
    expect(within(await screen.findByTestId('group-peek')).getByTestId('group-acts')).toHaveTextContent(words);
  });

  const setAt = new Date(Date.now() - 3_600_000).toISOString();
  const byPerson = { ...GROUPS[0], owner: 'analyst2', ownedAt, verdictBy: 'analyst3', verdictSetAt: setAt };

  it('leaves the verdict of a person to the report, which states it one time', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([byPerson]));
    vi.mocked(getInvestigation).mockResolvedValue({
      ...A,
      resolution: { resolved_via: 'manual', resolved_by: 'analyst3', resolved_at: setAt, original_verdict: 'needs_more_info' },
    } as unknown as Inv);
    mount();
    expect(await within(await screen.findByRole('dialog')).findByTestId('drawer-who')).toHaveTextContent(words);
    expect(within(drawer()).getByTestId('override-receipt')).toHaveTextContent('analyst3');
    expect(within(drawer()).queryByTestId('group-act-verdict')).toBeNull();
    expect(within(drawer()).getAllByText(/set the verdict to true positive/)).toHaveLength(1);
  });

  it('NEGATIVE CONTROL: keeps the verdict of a person that the report does not state', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([byPerson]));
    answer(() => Promise.resolve(B));
    mount();
    await showsA();
    expect(await within(drawer()).findByTestId('group-act-verdict')).toHaveTextContent(
      `analyst3 set the verdict to true positive at ${utcStamp(setAt)}.`,
    );
  });

  it('states them for a group that a filter of the page hides', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([{ ...GROUPS[0], owner: 'analyst2', ownedAt }, GROUPS[2]]));
    answer(() => Promise.resolve(B));
    mount('/alerts?drawer=inv-1&sev=low');
    await showsA();
    expect(await within(drawer()).findByTestId('drawer-who')).toHaveTextContent(words);
    // The list shows no row of the group.
    expect(screen.queryByRole('button', { name: 'Show the events of Rule 1' })).toBeNull();
  });

  it('says why they are absent for a group that the list read does not hold', async () => {
    vi.mocked(getAlerts).mockResolvedValue(queueOf([GROUPS[2]]));
    answer(() => Promise.resolve(B));
    mount();
    await showsA();
    expect(await within(drawer()).findByTestId('drawer-who')).toHaveTextContent(WHO_ABSENT);
  });

  it('NEGATIVE CONTROL: shows no block when no person acted', async () => {
    answer(() => Promise.resolve(B));
    mount();
    await showsA();
    expect(screen.queryByTestId('drawer-who')).toBeNull();
  });
});
