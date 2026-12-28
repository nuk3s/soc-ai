// The Notifications page (dogfood 2026-12-25: SS-04, SS-05, SS-34, SS-35,
// SS-36, obs-5).
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn(),
  getNeedsYouCount: vi.fn(),
  markAllShadowHitsRead: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import { dismissAllLabel, markHitsLabel } from '../components/NotificationDismissControls';
import { ApiError, getNeedsYouCount, getNotifications, markAllShadowHitsRead } from '../lib/api';
import { executeBulk, previewBulk } from '../lib/bulkApi';
import { REVIEW_APART } from '../lib/needsYou';
import { dismissAllInWindow, resetNotificationSession } from '../lib/notifications';
import { pageWindow } from '../lib/timeRange';
import { ToastProvider } from '../lib/toast';
import type { Notification } from '../lib/types';
import { Notifications } from './Notifications';

const runs = (n: number): Notification[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `inv-done:R${i}`,
    tone: i === 0 ? 'danger' : 'accent',
    title: `Verdict false_positive: ET RUN ${i}`,
    when: '10m',
    href: `/investigation/R${i}`,
    at: new Date(Date.now() - (10 + i) * 60_000).toISOString(),
  }));

const preview = (applies: number) =>
  ({
    proposal_id: 1, token: 'tok', expires_at: '2099-01-01T00:00:00Z', count: applies, total: applies, cap: 2000,
    by_type: { notification: applies }, digest: 'd', sample: [],
    plans: [
      { verb: 'dismiss', applies, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} },
    ],
  }) as never;
const PRESS = {
  press_id: 7, state: 'done', verb: 'dismiss', by: 'ana', at: '2026-12-25T09:00:00Z', reason: '', note: '',
  done: 25, count: 25, skipped: [], failed: [], held_back: 0, unconfirmed: 0, cause: null, can_undo: true,
  undo_of: null, alerts: 0, alerts_planned: null,
} as never;

const mount = (path = '/notifications') =>
  render(
    <MemoryRouter initialEntries={[path]}>
      <ToastProvider>
        <main tabIndex={-1}>
          <Notifications />
        </main>
        <button type="button">Outside</button>
      </ToastProvider>
    </MemoryRouter>,
  );

const enabled = async (name: string) => {
  const button = await screen.findByRole<HTMLButtonElement>('button', { name });
  await waitFor(() => expect(button.disabled).toBe(false));
  button.focus();
  return button;
};
const DISMISS = 'Dismiss all 25 of the last 24 hours';
const MARK = 'Mark 3 shadow hits read';

beforeEach(() => {
  localStorage.clear();
  resetNotificationSession();
  vi.mocked(getNotifications).mockReset().mockResolvedValue(runs(12));
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue({
    leads_needing_decision: 7, unread_shadow_hits: 3, untriaged_groups: 0, needs_more_info: 0, pending_actions: 0,
    decisions: 7, review: 3, total: 10, unknown: [], alert_window: '7d', verdict_window: 'all', alert_floor: false,
  });
  vi.mocked(markAllShadowHitsRead).mockReset().mockResolvedValue({ read: 3 });
  vi.mocked(previewBulk).mockReset().mockResolvedValue(preview(25));
  vi.mocked(executeBulk).mockReset().mockResolvedValue(PRESS);
});

describe('SS-04: the count of the tab "All" beside "Dismiss all 25"', () => {
  it('states the loaded rows and the rows of the window', async () => {
    mount();
    expect(await screen.findByRole('button', { name: /^All\s*12 of 25$/ })).toBeInTheDocument();
    expect(document.body).toHaveTextContent(
      '12 loaded of 25 notifications: 12 completed investigations. Select Show more to load the others.',
    );
  });

  it('counts a loaded notification that nobody can dismiss', async () => {
    const tamper: Notification = { ...runs(1)[0], id: 'audit-chain-break:x', title: 'Audit trail broken', dismissible: false };
    vi.mocked(getNotifications).mockResolvedValue([tamper, ...runs(12)]);
    mount();
    expect(await screen.findByRole('button', { name: /^All\s*13 of 26$/ })).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: a whole list states one number', async () => {
    vi.mocked(previewBulk).mockResolvedValue(preview(12));
    mount();
    await screen.findByRole('button', { name: 'Dismiss all 12 of the last 24 hours' });
    expect(screen.getByRole('button', { name: /^All\s*12$/ })).toBeInTheDocument();
  });

  it('NEGATIVE CONTROL: under an Urgency filter the tab counts the loaded rows that match', async () => {
    mount('/notifications?urgency=danger');
    await screen.findByRole('button', { name: DISMISS });
    expect(screen.getByRole('button', { name: /^All\s*1$/ })).toBeInTheDocument();
  });
});

// Review of the lane: the count of the server stops at 200 rows, and each type
// has a limit of its own under it. The page stated "12 loaded of 200" for 260.
describe('SS-04: the total of a window that the server cut', () => {
  const list = (rows: Notification[], more: boolean) => Object.assign([...rows], { more });
  const serve = (whole: () => Promise<Notification[]>) =>
    vi.mocked(getNotifications).mockImplementation((query) =>
      query?.limit === 200 ? whole() : Promise.resolve(list(runs(query?.limit ?? 12), true)),
    );
  const header = () => screen.getByText(/completed investigations/);

  it.each([
    [200, 200, '200+'],
    // 80 failed investigations, and the server lists 50 at most.
    [90, 90, '90+'],
  ])('states a minimum for a count of %s', async (count, held, words) => {
    vi.mocked(previewBulk).mockResolvedValue(preview(count));
    serve(() => Promise.resolve(list(runs(held), true)));
    mount('/notifications?range=30d');
    expect(await screen.findByRole('button', { name: new RegExp(`^All\\s*12 of ${words.replace('+', '\\+')}$`) })).toBeInTheDocument();
    expect(header()).toHaveTextContent(
      `12 loaded of ${words} notifications: 12 completed investigations. Select Show more to load more.`,
    );
    // The press takes the counted rows only.
    expect(screen.getByRole('button', { name: `Dismiss ${count} of the last 30 days` })).toBeInTheDocument();
  });

  it('states a minimum when the page holds its 200 rows', async () => {
    vi.mocked(previewBulk).mockResolvedValue(preview(200));
    vi.mocked(getNotifications).mockImplementation((query) => Promise.resolve(list(runs(query?.limit ?? 12), true)));
    mount();
    for (let i = 0; i < 10; i += 1) {
      const n = Math.min(12 + 20 * (i + 1), 200);
      fireEvent.click(await screen.findByRole('button', { name: 'Show more' }));
      await waitFor(() => expect(screen.getAllByTestId('notification-row')).toHaveLength(n));
    }
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
    expect(header()).toHaveTextContent(
      '200 loaded of 200+ notifications: 200 completed investigations. The page loads 200 notifications at most.',
    );
    expect(screen.getByRole('button', { name: /^All\s*200 of 200\+$/ })).toBeInTheDocument();
  });

  it('states no total before the read of the window, and after a failed one', async () => {
    serve(() => Promise.reject(new Error('500')));
    mount();
    await screen.findByRole('button', { name: DISMISS });
    expect(screen.getByRole('button', { name: /^All\s*12$/ })).toBeInTheDocument();
    expect(header()).toHaveTextContent('12 notifications loaded: 12 completed investigations. More notifications exist.');
  });

  it('takes the larger count: the server counts 200 rows before it leaves out the dismissed ones', async () => {
    vi.mocked(previewBulk).mockResolvedValue(preview(20));
    serve(() => Promise.resolve(list(runs(40), false)));
    mount();
    expect(await screen.findByRole('button', { name: /^All\s*12 of 40$/ })).toBeInTheDocument();
  });

  it.each([
    ['before the read of the window', () => new Promise<Notification[]>(() => {})],
    ['after a failed read', () => Promise.reject(new Error('500'))],
  ])('names no "all" for 200 notifications %s', async (_when, whole) => {
    vi.mocked(previewBulk).mockResolvedValue(preview(200));
    serve(whole);
    mount();
    expect(await screen.findByRole('button', { name: 'Dismiss 200 of the last 24 hours' })).toHaveAttribute(
      'title',
      'Dismiss up to 200 notifications of the last 24 hours for you. The dismissal follows you to each browser. Undo takes it back.',
    );
  });

  // Review 2: the press took 200 of the window, and it hid each row on screen.
  // A failed investigation that it did not take was gone until a reload.
  it.each([
    ['of a cut window', 200, () => Promise.resolve(list(runs(200), true))],
    ['of a window that is not read', 90, () => Promise.reject(new Error('500'))],
  ])('hides no notification that the press did not take, %s', async (_which, count, whole) => {
    vi.mocked(previewBulk).mockResolvedValue(preview(count));
    serve(whole);
    mount();
    const button = await enabled(count === 200 ? 'Dismiss 200 of the last 24 hours' : 'Dismiss all 90 of the last 24 hours');
    vi.mocked(getNotifications).mockResolvedValue(list(runs(12).slice(10), false));
    fireEvent.click(button);
    await waitFor(() => expect(screen.getAllByTestId('notification-row')).toHaveLength(2));
  });

  it('reads the list again after a press of the bell on a cut window', async () => {
    serve(() => Promise.resolve(list(runs(200), true)));
    mount();
    await screen.findByRole('button', { name: /^All\s*12 of 200\+$/ });
    vi.mocked(getNotifications).mockResolvedValue(list(runs(2), false));
    await act(async () => {
      await dismissAllInWindow(pageWindow('24h', null), ['inv-done:R0'], null, true);
    });
    await waitFor(() => expect(screen.getAllByTestId('notification-row')).toHaveLength(2));
  });

  const LIMIT_TEXT =
    'More notifications can exist, but the page cannot load them. Select a custom time window that ends earlier to look for them.';

  // The server gives 3 rows with each limit, and states that it left rows out.
  it('offers no Show more that loads nothing, and names no limit of 200 over 3 rows', async () => {
    vi.mocked(previewBulk).mockResolvedValue(preview(0));
    vi.mocked(getNotifications).mockResolvedValue(list(runs(3), true));
    mount();
    expect(await screen.findByRole('button', { name: /^All\s*3 of 3\+$/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
    expect(header()).toHaveTextContent(`3 loaded of 3+ notifications: 3 completed investigations. ${LIMIT_TEXT}`);
    expect(document.body).not.toHaveTextContent('200 notifications at most');
  });

  it('does not call a window empty when the server left rows out', async () => {
    vi.mocked(getNotifications).mockResolvedValue(list([], true));
    mount();
    expect(await screen.findByText(`No notification is loaded. ${LIMIT_TEXT}`)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('does not say that nothing more can load while the read after a press is open', async () => {
    serve(() => Promise.resolve(list(runs(20), true)));
    mount();
    await screen.findByRole('button', { name: /^All\s*12 of 25\+$/ });
    vi.mocked(getNotifications).mockImplementation(() => new Promise(() => {}));
    await act(async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    });
    expect(header()).toHaveTextContent('Select Show more to load more.');
    expect(document.body).not.toHaveTextContent('cannot load them');
  });

  it('states a minimum when the first rows are all dismissed and the server left rows out', async () => {
    vi.mocked(getNotifications).mockImplementation((query) =>
      Promise.resolve(list(query?.limit === 200 ? runs(2) : [], true)),
    );
    mount();
    expect(await screen.findByText('0 of 2+ notifications are loaded. Select Show more to load more.')).toBeInTheDocument();
  });

  it('says that Show more loads the others when the first rows are all dismissed', async () => {
    vi.mocked(getNotifications).mockImplementation((query) =>
      Promise.resolve(query?.limit === 200 ? list(runs(10), false) : list([], true)),
    );
    mount();
    expect(await screen.findByText('0 of 10 notifications are loaded. Select Show more to load the others.')).toBeInTheDocument();
    // One press loads them: 20 more places under the limit held dismissed rows.
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(screen.getAllByTestId('notification-row')).toHaveLength(10));
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  it('NEGATIVE CONTROL: an empty window with nothing left out says so, with no Show more', async () => {
    vi.mocked(getNotifications).mockImplementation((query) => Promise.resolve(list([], query?.limit !== 200)));
    mount();
    expect(await screen.findByText(/^No notification\. Finished/)).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull());
  });
});

it('SS-05: shows no count of Needs you, which obeys no time of the page', async () => {
  mount();
  // The count did land: the button of the shadow hits reads it.
  await screen.findByRole('button', { name: MARK });
  expect(screen.queryByTestId('needs-you-block')).toBeNull();
  expect(screen.queryByText(/lead/)).toBeNull();
});

describe('SS-34: the labels of the two presses', () => {
  it.each([
    [25, '24h', 'Dismiss all 25 of the last 24 hours'],
    [1, '24h', 'Dismiss 1 of the last 24 hours'],
    [null, '24h', 'Dismiss all of the last 24 hours'],
    [1200, '7d', 'Dismiss all 1,200 of the last 7 days'],
    [25, 'all', 'Dismiss all 25 in this window'],
    [25, 'older:30d', 'Dismiss all 25 in this window'],
  ])('names the window: %s at %s', (n, range, label) => {
    expect(dismissAllLabel(n, pageWindow(range, null).label)).toBe(label);
  });

  it('keeps the short words for a custom window', () => {
    const win = pageWindow('custom', { from: '2026-12-20T00:00', to: '2026-12-21T00:00' });
    expect(dismissAllLabel(25, win.label)).toBe('Dismiss all 25 in this window');
    expect(dismissAllLabel(null, win.label)).toBe('Dismiss all in this window');
  });

  it('drops "all" when the server left a part of the window out', () => {
    expect(dismissAllLabel(200, 'last 30 days', true)).toBe('Dismiss 200 of the last 30 days');
    expect(dismissAllLabel(null, 'last 30 days', true)).toBe('Dismiss all of the last 30 days');
  });

  it('names the shadow hit', () => {
    expect(markHitsLabel(1)).toBe('Mark 1 shadow hit read');
    expect(markHitsLabel(14)).toBe('Mark 14 shadow hits read');
    expect(REVIEW_APART).toBe('Shadow hits are not in the sum.');
  });
});

it('SS-35: names the notifications in the result, and the time of the check', async () => {
  mount();
  vi.mocked(getNotifications).mockResolvedValue([]);
  fireEvent.click(await enabled(DISMISS));
  expect(await screen.findByText('Dismissed 25 notifications.')).toBeInTheDocument();
  await waitFor(() =>
    expect(screen.getByTestId('notifications-empty-read')).toHaveTextContent(
      /^Checked at \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC\.$/,
    ),
  );
});

it('SS-36: names the type of the hunts as the menu does', async () => {
  vi.mocked(getNotifications).mockResolvedValue([
    ...runs(1),
    { ...runs(1)[0], id: 'hunt-done:1', title: 'Hunt finished. Sweep' },
  ]);
  mount();
  expect(await screen.findByRole('button', { name: /^Hunts\s*1$/ })).toBeInTheDocument();
  expect(screen.getAllByTestId('notification-group').map((g) => g.textContent)).toEqual(['Investigations', 'Hunts']);
});

describe('obs-5: the focus after a press', () => {
  it('goes to the page after Dismiss all', async () => {
    mount();
    fireEvent.click(await enabled(DISMISS));
    await waitFor(() => expect(screen.getByRole('main')).toHaveFocus());
  });

  it('goes to the page after the mark of the shadow hits', async () => {
    mount();
    fireEvent.click(await enabled(MARK));
    await waitFor(() => expect(screen.getByRole('main')).toHaveFocus());
  });

  // The count changed, so the control previews the window again and is off
  // for that time.
  it('goes back to the button after a refused press', async () => {
    vi.mocked(executeBulk).mockRejectedValue(new ApiError('The count changed.', 409));
    mount();
    fireEvent.click(await enabled(DISMISS));
    // A browser takes the focus from a button that goes off.
    act(() => screen.getByRole('main').focus());
    act(() => screen.getByRole('main').blur());
    expect(document.body).toHaveFocus();
    await screen.findByText('The count changed.');
    await waitFor(() => expect(previewBulk).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(screen.getByRole('button', { name: DISMISS })).toHaveFocus());
  });

  it('NEGATIVE CONTROL: stays on a control that the person moved it to', async () => {
    let answer!: (v: never) => void;
    vi.mocked(executeBulk).mockReturnValue(new Promise((resolve) => (answer = resolve)));
    mount();
    fireEvent.click(await enabled(DISMISS));
    await waitFor(() => expect(executeBulk).toHaveBeenCalled());
    const outside = screen.getByRole('button', { name: 'Outside' });
    outside.focus();
    await act(async () => answer(PRESS));
    await screen.findByText('Dismissed 25 notifications.');
    expect(outside).toHaveFocus();
  });
});
