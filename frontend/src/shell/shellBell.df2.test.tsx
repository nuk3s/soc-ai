// The second visual dogfood of 2026-12-27: the faults in the panel of the bell
// (SS2-01, WK2-02), a failed health read (SS-18) and the count line (SS-04).
import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const UP = { ok: true, detail: 'ok' };
const NO_ANSWER = { ok: false, state: 'down', detail: 'ConnectError' };

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNeedsYouCount: vi.fn(),
  getMe: vi.fn().mockResolvedValue({ username: 'ana', role: 'admin', status: '' }),
  getAbout: vi.fn().mockRejectedValue(new Error('no about')),
  getWorkspaces: vi.fn().mockResolvedValue([]),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
  getPreflight: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import {
  emitHealthChanged,
  emitNeedsYouChanged,
  getHealth,
  getNeedsYouCount,
  getNotifications,
  getPreflight,
  type NeedsYouCount,
} from '../lib/api';
import { executeBulk, previewBulk } from '../lib/bulkApi';
import { NeedsYouProvider } from '../lib/needsYou';
import { resetNotificationSession } from '../lib/notifications';
import { HEALTH_RETRY_MS, HEALTH_POLL_MS, SystemStateProvider } from '../lib/systemState';
import type { Notification } from '../lib/types';
import { ShellProvider } from './ShellContext';
import { Sidebar } from './Sidebar';
import { Topbar } from './Topbar';

const COUNT: NeedsYouCount = {
  campaigns: 1,
  leads_needing_decision: 2,
  unread_shadow_hits: 3,
  untriaged_groups: 9,
  needs_more_info: 0,
  pending_actions: 0,
  decisions: 27,
  threat_decisions: 18,
  housekeeping_decisions: 9,
  review: 3,
  investigations_waiting: 15,
  total: 30,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

const row = (id: string, title = id, href: string | null = null): Notification =>
  ({ id, tone: 'danger', title, when: '5m', href, at: new Date(Date.now() - 300_000).toISOString() }) as Notification;
const FIRST = Array.from({ length: 12 }, (_, i) => row(`inv-done:T${i}`, `Verdict true_positive: T${i}`));
const failed = (n: number) =>
  Array.from({ length: n }, (_, i) => row(`inv-failed:F${i}`, `Triage failed, no verdict: F${i}`, `/investigation/F${i}`));

/** The server: the threats come before the faults, and each answer states the faults of the window. */
let faults: Notification[] = [];
const serve = () =>
  vi.mocked(getNotifications).mockImplementation((query) => {
    const rows = [...FIRST, ...faults];
    const limit = query?.limit ?? 12;
    return Promise.resolve(
      Object.assign(rows.slice(0, limit), { more: rows.length > limit, faults: faults.length, faultsFloor: false }),
    );
  });

function Path() {
  return <span data-testid="path">{useLocation().pathname}</span>;
}
function mount() {
  return render(
    <MemoryRouter initialEntries={['/alerts']}>
      <ShellProvider>
        <SystemStateProvider enabled>
          <NeedsYouProvider enabled>
            <Sidebar />
            <Routes>
              <Route path="*" element={<><Topbar /><Path /></>} />
            </Routes>
          </NeedsYouProvider>
        </SystemStateProvider>
      </ShellProvider>
    </MemoryRouter>,
  );
}

const bell = () => screen.getByRole('button', { name: /^Notifications/ });
const mark = () => screen.queryByTestId('notif-badge');
const panel = () => screen.getByRole('dialog', { name: 'Notifications' });
const section = () => within(panel()).getByTestId('bell-faults');
/** The count of the server sets the mark before the read of the window lands. */
const openFaults = async () => {
  await waitFor(() => expect(mark()).not.toBeNull());
  fireEvent.click(bell());
  await within(panel()).findByTestId('bell-faults');
};
const flush = (ms = 0) => act(() => vi.advanceTimersByTimeAsync(ms));

beforeEach(() => {
  localStorage.clear();
  resetNotificationSession();
  faults = [];
  vi.mocked(getNotifications).mockReset();
  serve();
  vi.mocked(previewBulk).mockReset().mockRejectedValue(new Error('500'));
  vi.mocked(executeBulk).mockReset();
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue(COUNT);
  vi.mocked(getHealth).mockReset().mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
  vi.mocked(getPreflight)
    .mockReset()
    .mockResolvedValue({ status: 'green', failing: 0, warned: 0, checked_at: '2026-12-25T00:00:00+00:00' });
});
afterEach(() => {
  vi.useRealTimers();
  localStorage.clear();
});

// SS2-01: the bell had a red "!", and the panel had one sentence and no fault.
describe('the faults of the panel', () => {
  it('shows the fault above the other rows, and a press opens its page', async () => {
    faults = failed(1);
    mount();
    await openFaults();
    expect(within(section()).getByRole('heading', { name: 'Faults' })).toBeInTheDocument();
    // First in the scroll area, so Show more and the link stay in view.
    expect(screen.getByTestId('bell-list').firstElementChild).toBe(section());
    expect(within(panel()).queryByTestId('bell-faults-below')).toBeNull();
    fireEvent.click(within(section()).getByRole('button', { name: /Triage failed, no verdict: F0/ }));
    expect(screen.getByTestId('path').textContent).toBe('/investigation/F0');
    expect(screen.queryByRole('dialog', { name: 'Notifications' })).toBeNull();
  });

  it.each([
    [4, '1 more fault is lower in the list. Select Show more to see it.'],
    [5, '2 more faults are lower in the list. Select Show more to see them.'],
  ])('shows three of %s faults in the order of the server, and counts the rest', async (n, line) => {
    faults = failed(n);
    mount();
    await openFaults();
    expect(within(section()).getAllByTestId('bell-title').map((t) => t.textContent)).toEqual([
      'Triage failed, no verdict: F0',
      'Triage failed, no verdict: F1',
      'Triage failed, no verdict: F2',
    ]);
    expect(within(panel()).getByTestId('bell-faults-below').textContent).toBe(line);
  });

  it('takes a dismissed fault away at once, and the mark after the server stored it', async () => {
    faults = failed(1);
    let stored = () => {};
    const plan = { verb: 'dismiss', applies: 1, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} };
    vi.mocked(previewBulk).mockResolvedValue({ token: 'tok', count: 1, total: 1, by_type: { notification: 1 }, plans: [plan] } as never);
    vi.mocked(executeBulk).mockImplementation(
      () =>
        new Promise((resolve) => {
          stored = () => {
            faults = [];
            resolve({ press_id: 4, state: 'done' } as never);
          };
        }),
    );
    mount();
    await openFaults();
    fireEvent.click(within(section()).getByRole('button', { name: 'Dismiss' }));
    expect(within(panel()).queryByTestId('bell-faults')).toBeNull();
    await waitFor(() => expect(executeBulk).toHaveBeenCalled());
    await act(async () => stored());
    // No poll: the store of the dismissal starts the read.
    await waitFor(() => expect(mark()).toBeNull(), { timeout: 3000 });
  });

  it('NEGATIVE CONTROL: a fault that the list holds stands in the list only', async () => {
    vi.mocked(getNotifications).mockResolvedValue(Object.assign(failed(1), { more: false, faults: 1 }));
    mount();
    await waitFor(() => expect(mark()).not.toBeNull());
    fireEvent.click(bell());
    expect(within(panel()).queryByTestId('bell-faults')).toBeNull();
    expect(within(screen.getByTestId('bell-list')).getByText('Triage failed, no verdict: F0')).toBeInTheDocument();
  });
});

// WK2-02: the grid answered again, and the bell kept its mark for 60 seconds.
describe('a fault that ends', () => {
  const DOWN = [row('dep-down:es:1', 'Elasticsearch does not answer.')];

  it('takes the mark away with the next read of the list', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    faults = DOWN;
    mount();
    await flush();
    expect(mark()).not.toBeNull();
    faults = [];
    await flush(15_000);
    expect(mark()).toBeNull();
  });

  it('reads the bell at once when the state of a dependency changes', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    faults = DOWN;
    vi.mocked(getHealth).mockResolvedValue({ es: NO_ANSWER, llm: UP, so: UP, pcap: null } as never);
    mount();
    await flush();
    expect(mark()).not.toBeNull();
    // The model gateway goes down when the grid answers: the count stays 1.
    faults = [row('dep-down:llm:1', 'The model gateway does not answer.')];
    vi.mocked(getHealth).mockResolvedValue({ es: UP, llm: NO_ANSWER, so: UP, pcap: null } as never);
    fireEvent.click(bell());
    act(() => emitHealthChanged());
    await flush();
    await flush();
    expect(section()).toHaveTextContent('The model gateway does not answer.');
    expect(section()).not.toHaveTextContent('Elasticsearch');
  });

  it('reads the count of the alert groups again when Elasticsearch answers again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    vi.mocked(getHealth).mockResolvedValue({ es: NO_ANSWER, llm: UP, so: UP, pcap: null } as never);
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, untriaged_groups: null, unknown: ['untriaged_groups'] });
    mount();
    await flush();
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('?');
    expect(getNeedsYouCount).toHaveBeenCalledTimes(1);
    vi.mocked(getHealth).mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
    vi.mocked(getNeedsYouCount).mockResolvedValue(COUNT);
    act(() => emitHealthChanged());
    await flush();
    await flush();
    expect(screen.getByTestId('sidebar-needs-you-alerts').textContent).toBe('9');
  });

  it('NEGATIVE CONTROL: the first health read, and one with no change, read nothing', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mount();
    await flush();
    const reads = vi.mocked(getNotifications).mock.calls.length;
    // The list and the whole window.
    expect(reads).toBe(2);
    act(() => emitHealthChanged());
    await flush();
    expect(getHealth).toHaveBeenCalledTimes(2);
    expect(getNotifications).toHaveBeenCalledTimes(reads);
  });

  it('keeps the newer list when an older read answers late', async () => {
    faults = DOWN;
    mount();
    await waitFor(() => expect(mark()).not.toBeNull());
    const old = Object.assign([...DOWN], { more: false, faults: 1 });
    let late = (_: Notification[]) => {};
    vi.mocked(getNotifications).mockImplementationOnce(() => new Promise((r) => (late = r)));
    act(() => emitNeedsYouChanged());
    vi.mocked(getNotifications).mockResolvedValue(Object.assign([], { more: false, faults: 0 }));
    act(() => emitNeedsYouChanged());
    await waitFor(() => expect(mark()).toBeNull());
    await act(async () => late(old));
    expect(mark()).toBeNull();
  });
});

// SS-18: the server stopped, and the menu and the bell kept their marks.
describe('a failed health read', () => {
  const total = () => screen.getByTestId('sidebar-needs-you-total');
  /** Two failed health reads in a row make a failure. */
  const failHealth = async () => {
    vi.mocked(getHealth).mockRejectedValue(new Error('Failed to fetch'));
    await flush(HEALTH_POLL_MS);
    await flush(HEALTH_RETRY_MS);
    await flush();
  };

  it('shows "?" on the menu and no mark on the bell when the counts fail too', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    faults = failed(1);
    mount();
    await flush();
    expect(total().textContent).toBe('18');
    expect(mark()).not.toBeNull();
    vi.mocked(getNotifications).mockRejectedValue(new Error('Failed to fetch'));
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('Failed to fetch'));
    await failHealth();
    expect(total().textContent).toBe('?');
    expect(total().dataset.tone).toBe('neutral');
    expect(total().closest('a')!.title).toBe('Needs you. Could not read what needs you. Open the page to try again.');
    expect(mark()).toBeNull();
    expect(bell()).toHaveAccessibleName('Notifications, could not read what needs you');
    fireEvent.click(bell());
    expect(screen.queryByTestId('needs-you-block')).toBeNull();
    expect(screen.getByTestId('notif-summary')).toHaveTextContent('Could not read what needs you');
  });

  it('reads the count again at once when the health read fails, and when it answers again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mount();
    await flush();
    vi.mocked(getHealth).mockRejectedValue(new Error('Failed to fetch'));
    await flush(HEALTH_POLL_MS);
    const before = vi.mocked(getNeedsYouCount).mock.calls.length;
    await flush(HEALTH_RETRY_MS);
    expect(getNeedsYouCount).toHaveBeenCalledTimes(before + 1);
    vi.mocked(getHealth).mockResolvedValue({ es: UP, llm: UP, so: UP, pcap: null } as never);
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...COUNT, threat_decisions: 4 });
    act(() => emitHealthChanged());
    await flush();
    await flush();
    expect(total().textContent).toBe('4');
  });

  it('NEGATIVE CONTROL: keeps the numbers while only the health read fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    faults = failed(1);
    mount();
    await flush();
    await failHealth();
    expect(screen.getByText('soc-ai does not answer')).toBeInTheDocument();
    expect(total().textContent).toBe('18');
    expect(mark()?.textContent).toBe('!');
  });

  it('NEGATIVE CONTROL: keeps the numbers when only one read of the count fails', async () => {
    mount();
    await waitFor(() => expect(total().textContent).toBe('18'));
    vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('500'));
    await act(async () => emitNeedsYouChanged());
    await waitFor(() => expect(getNeedsYouCount).toHaveBeenCalledTimes(2));
    expect(total().textContent).toBe('18');
    expect(bell()).toHaveAccessibleName(/^Notifications, 18 need you/);
  });
});
