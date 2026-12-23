// The Notifications screen: the same Needs-you block, the same paging and the
// same two presses as the bell panel: "Dismiss all N in this window" and
// "Mark N hits read".
//
// Production 2026-10-14: "Clear all" dismissed the 12 rows the screen had
// loaded, the header said "the 10 newest", and nothing could load the rest or
// clear the 300 unread shadow hits behind the badge. A dismissal is server
// state for each operator now (bulk plan, decision 19): the press goes through
// the bulk preview and the bulk execute.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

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
  undoBulkPress: vi.fn(),
}));

import { ApiError, getNeedsYouCount, getNotifications, markAllShadowHitsRead, type NeedsYouCount } from '../lib/api';
import { executeBulk, previewBulk, undoBulkPress, type BulkPress, type BulkPreview } from '../lib/bulkApi';
import { DEMO_ACTION_NOTE } from '../lib/demo';
import { resetNotificationSession } from '../lib/notifications';
import { ToastProvider } from '../lib/toast';
import type { Notification } from '../lib/types';
import { Notifications } from './Notifications';

const PROD: NeedsYouCount = {
  leads_needing_decision: 7,
  unread_shadow_hits: 300,
  untriaged_groups: 0,
  needs_more_info: 2,
  pending_actions: 0,
  // The two investigations behind the verdicts that need more info.
  investigations_waiting: 2,
  decisions: 9,
  review: 300,
  total: 309,
  unknown: [],
  alert_window: '7d',
  verdict_window: 'all',
  alert_floor: false,
};

const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();

const runs = (n: number, from = 0): Notification[] =>
  Array.from({ length: n }, (_, i) => ({
    id: `inv-done:R${from + i}`,
    tone: 'accent' as const,
    title: `Verdict false_positive: ET RUN ${from + i}`,
    when: '10m',
    href: `/investigation/R${from + i}`,
    at: ago(10 + i),
  }));

const tamper: Notification = {
  id: 'audit-chain-break:content_altered|x|1',
  tone: 'danger',
  title: 'Audit trail broken (content_altered): 1 record no longer matches its own hash',
  when: '10h',
  href: '/config',
  dismissible: false,
  at: ago(600),
};

const rows = () => screen.queryAllByTestId('notification-row');

const renderScreen = () =>
  render(
    <MemoryRouter>
      <Notifications />
    </MemoryRouter>,
  );

// The button carries this name while the preview loads, too, and it is disabled
// until the preview ends. A click on the disabled button does nothing.
const pressDismissWithNoCount = async () => {
  const name = 'Dismiss all in this window';
  await waitFor(() =>
    expect(screen.getByRole<HTMLButtonElement>('button', { name }).disabled).toBe(false),
  );
  fireEvent.click(screen.getByRole('button', { name }));
};

beforeEach(() => {
  localStorage.clear();
  resetNotificationSession();
  vi.mocked(getNotifications).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
  vi.mocked(markAllShadowHitsRead).mockReset();
  vi.mocked(getNeedsYouCount).mockResolvedValue(PROD);
  vi.mocked(markAllShadowHitsRead).mockResolvedValue({ read: 300 });
  vi.mocked(previewBulk).mockReset().mockResolvedValue(PREVIEW);
});
afterEach(() => localStorage.clear());

describe('Notifications: the Needs-you block', () => {
  it('states every part of the count with its scope and its list', async () => {
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    renderScreen();
    const block = await screen.findByTestId('needs-you-block');
    await waitFor(() =>
      expect(within(block).getAllByTestId(/^needs-you-part-/).map((p) => p.textContent)).toEqual([
        '2 investigations wait on your decision, at any age',
        '7 leads wait on a decision, all open',
      ]),
    );
    // The hits are review work, on their own line (production review
    // 2026-11-12, ui-core 4).
    expect(within(block).getByTestId('needs-you-review').textContent).toBe(
      '300 shadow hits to review, all unread',
    );
    // The read sends the window of the page: 24 hours by default.
    expect(getNotifications).toHaveBeenCalledWith(
      { limit: 12, eventsOnly: true, after: null },
      { since: expect.any(String) },
    );
  });
});

describe('Notifications: paging', () => {
  it('says the loaded count, that more exist, and loads 20 more', async () => {
    vi.mocked(getNotifications).mockResolvedValueOnce(runs(12)).mockResolvedValueOnce(runs(15));
    const { container } = renderScreen();
    await screen.findByText(/ET RUN 0$/);
    expect(container.textContent).toContain(
      '12 notifications loaded: 12 completed investigations. More notifications exist. Select Show more to load them.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(rows()).toHaveLength(15));
    expect(getNotifications).toHaveBeenLastCalledWith(
      { limit: 32, eventsOnly: true, after: null },
      { since: expect.any(String) },
    );
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
    expect(container.textContent).toContain('15 notifications: 15 completed investigations.');
  });

  // Range 2026-12-21, R2C-01: a cap of one source cut a hunt, and the folded
  // list held 7 rows under a limit of 12. The page read "7 notifications"
  // with no Show more, and the Dismiss counted 8.
  it('says that more exist when the server states a cut under the limit', async () => {
    vi.mocked(getNotifications)
      .mockResolvedValueOnce(Object.assign(runs(7), { more: true }))
      .mockResolvedValueOnce(Object.assign(runs(8), { more: false }));
    const { container } = renderScreen();
    await screen.findByText(/ET RUN 0$/);
    expect(container.textContent).toContain(
      '7 notifications loaded: 7 completed investigations. More notifications exist. Select Show more to load them.',
    );
    fireEvent.click(screen.getByRole('button', { name: 'Show more' }));
    await waitFor(() => expect(rows()).toHaveLength(8));
    expect(screen.queryByRole('button', { name: 'Show more' })).toBeNull();
    expect(container.textContent).toContain('8 notifications: 8 completed investigations.');
  });
});

const PREVIEW: BulkPreview = {
  proposal_id: 1,
  token: 'tok',
  // The token lives 15 minutes from now: a fixed moment ends while the
  // suite runs, and the press then previews again.
  expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
  count: 2,
  total: 2,
  cap: 2000,
  by_type: { notification: 2 },
  digest: 'd',
  sample: [],
  plans: [
    {
      verb: 'dismiss',
      applies: 2,
      alerts: null,
      alerts_known: true,
      writes_so: false,
      can_undo: true,
      skips: [],
      options: {},
    },
  ],
};

const PRESS: BulkPress = {
  press_id: 7,
  state: 'done',
  verb: 'dismiss',
  by: 'casey',
  at: '2026-12-15T10:00:00Z',
  reason: '',
  note: '',
  done: 2,
  skipped: [],
  failed: [],
  held_back: 0,
  unconfirmed: 0,
  cause: null,
  remaining: 0,
  count: 2,
  total: 2,
  alerts: 0,
  alerts_planned: null,
  can_undo: true,
  undo_of: null,
  undone_at: null,
  undone_by: null,
};

const renderWithToasts = () =>
  render(
    <MemoryRouter>
      <ToastProvider>
        <Notifications />
      </ToastProvider>
    </MemoryRouter>,
  );

describe('Notifications: Dismiss all in this window', () => {
  beforeEach(() => {
    vi.mocked(previewBulk).mockReset().mockResolvedValue(PREVIEW);
    vi.mocked(executeBulk).mockReset().mockResolvedValue(PRESS);
    vi.mocked(undoBulkPress).mockReset().mockResolvedValue({ ...PRESS, press_id: 8, verb: 'restore', undo_of: 7 });
  });

  it('states the count of the window and opens no confirm', async () => {
    vi.mocked(getNotifications).mockResolvedValue([...runs(2), tamper]);
    renderScreen();
    await screen.findByText(/ET RUN 0$/);
    expect(screen.queryByRole('button', { name: /clear all/i })).toBeNull();
    // The tamper finding is no part of the count. The count is the plan of a
    // preview of the window.
    expect(await screen.findByRole('button', { name: 'Dismiss all 2 in this window' })).toBeTruthy();
    expect(previewBulk).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('group', { name: 'Confirm dismiss all' })).toBeNull();
  });

  it('presses the window on the server, hides its rows and offers Undo in a toast', async () => {
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    renderWithToasts();
    await screen.findByText(/ET RUN 0$/);
    fireEvent.click(await screen.findByRole('button', { name: 'Dismiss all 2 in this window' }));
    await waitFor(() => expect(executeBulk).toHaveBeenCalledTimes(1));
    // The press takes the token of the preview that the label counted.
    expect(previewBulk).toHaveBeenCalledTimes(1);
    const asked = vi.mocked(previewBulk).mock.calls[0][0];
    expect(asked.scope).toBe('notifications');
    expect(asked.ids).toBeUndefined();
    expect(asked.filter?.types).toEqual(['notification']);
    expect(Date.parse(asked.filter?.since ?? '')).toBeGreaterThan(Date.now() - 25 * 3600_000);
    expect(executeBulk).toHaveBeenCalledWith({ token: 'tok', verb: 'dismiss', expected: 2 });
    await waitFor(() => expect(rows()).toHaveLength(0));
    // No shadow hit is read by this press.
    expect(markAllShadowHitsRead).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(undoBulkPress).toHaveBeenCalledWith(7));
    // The rows return on the page. The Undo restored them on the server, and
    // the hide of the page kept them off until a reload (review of lane D,
    // finding 1).
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(await screen.findByRole('button', { name: 'Dismiss all 2 in this window' })).toBeTruthy();
  });

  it('states the count of the server when the list holds fewer rows', async () => {
    // The list holds the first 12 rows, and the window holds 40 on the
    // server. The label counted the 12 rows on screen, and the press sent 40
    // (review of lane D, finding 2).
    vi.mocked(previewBulk).mockResolvedValue({
      ...PREVIEW,
      count: 40,
      total: 40,
      plans: [{ ...PREVIEW.plans[0], applies: 40 }],
    });
    vi.mocked(getNotifications).mockResolvedValue(runs(12));
    renderWithToasts();
    await screen.findByText(/ET RUN 0$/);
    fireEvent.click(await screen.findByRole('button', { name: 'Dismiss all 40 in this window' }));
    await waitFor(() => expect(executeBulk).toHaveBeenCalledTimes(1));
    expect(executeBulk).toHaveBeenCalledWith({ token: 'tok', verb: 'dismiss', expected: 40 });
    expect(previewBulk).toHaveBeenCalledTimes(1);
  });

  it('offers no press when the server finds no row of the window to dismiss', async () => {
    // NEGATIVE CONTROL: the rows on screen were dismissed before.
    vi.mocked(previewBulk).mockResolvedValue({
      ...PREVIEW,
      plans: [{ ...PREVIEW.plans[0], applies: 0, skips: [{ reason: 'dismissed', count: 2 }] }],
    });
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    renderWithToasts();
    await screen.findByText(/ET RUN 0$/);
    await waitFor(() => expect(previewBulk).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.queryByTestId('notifications-dismiss-window')).toBeNull());
  });

  it('states no count when the preview fails, and the press previews again', async () => {
    vi.mocked(previewBulk).mockRejectedValueOnce(new Error('The request failed. Try again.'));
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    renderWithToasts();
    await screen.findByText(/ET RUN 0$/);
    await pressDismissWithNoCount();
    await waitFor(() => expect(executeBulk).toHaveBeenCalledTimes(1));
    expect(previewBulk).toHaveBeenCalledTimes(2);
    expect(executeBulk).toHaveBeenCalledWith({ token: 'tok', verb: 'dismiss', expected: 2 });
  });

  it('marks the shadow hits read with a press of its own', async () => {
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    renderWithToasts();
    await screen.findByText(/ET RUN 0$/);
    fireEvent.click(await screen.findByRole('button', { name: 'Mark 300 hits read' }));
    await waitFor(() => expect(markAllShadowHitsRead).toHaveBeenCalledTimes(1));
    expect(vi.mocked(markAllShadowHitsRead).mock.calls[0][1]).toBe(300);
    expect(executeBulk).not.toHaveBeenCalled();
    expect(await screen.findByText('300 shadow hits are read.')).toBeTruthy();
  });

  it('sends the selected rows to the bulk bar as one Dismiss', async () => {
    vi.mocked(getNotifications).mockResolvedValue([...runs(2), tamper]);
    renderScreen();
    await screen.findByText(/ET RUN 0$/);
    const boxes = screen.getAllByRole('checkbox', { name: 'Select this notification' });
    // The tamper finding has no box.
    expect(boxes).toHaveLength(2);
    fireEvent.click(boxes[0]);
    // The bar previews the ids. The window control previews the window.
    const byIds = () => vi.mocked(previewBulk).mock.calls.map(([req]) => req).filter((req) => req.ids);
    await waitFor(() => expect(byIds()).toHaveLength(1));
    expect(byIds()[0]).toEqual({
      scope: 'notifications',
      ids: [{ type: 'notification', id: 'inv-done:R0' }],
    });
  });
});

describe('the two presses in the demo', () => {
  it('state a refusal once, as a status and no alert', async () => {
    const hint = 'The demo is read-only. It replays stored investigations. This action is off.';
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    vi.mocked(previewBulk).mockReset().mockRejectedValue(new ApiError('The demo is read-only.', 403, 'demo_mode'));
    vi.mocked(markAllShadowHitsRead).mockReset().mockRejectedValue(new ApiError(hint, 403, 'demo_mode'));
    renderScreen();
    await pressDismissWithNoCount();
    expect((await screen.findByTestId('demo-refusal')).textContent).toBe(DEMO_ACTION_NOTE);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(rows()).toHaveLength(2);
    fireEvent.click(screen.getByRole('button', { name: 'Mark 300 hits read' }));
    await waitFor(() => expect(screen.getByTestId('demo-refusal').textContent).toBe(hint));
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('the dismissals of the local storage', () => {
  beforeEach(() => {
    vi.mocked(previewBulk).mockReset().mockResolvedValue(PREVIEW);
    vi.mocked(executeBulk).mockReset().mockResolvedValue(PRESS);
  });

  it('go to the server once, and the keys go', async () => {
    localStorage.setItem('soc-ai:dismissed-notifications', JSON.stringify(['inv-done:R0', 'inv-done:R1']));
    vi.mocked(getNotifications).mockResolvedValue(runs(3));
    renderScreen();
    await screen.findByText(/ET RUN 2$/);
    // The two rows stay hidden while the move runs.
    expect(rows()).toHaveLength(1);
    await waitFor(() => expect(executeBulk).toHaveBeenCalledTimes(1));
    expect(vi.mocked(previewBulk).mock.calls[0][0]).toEqual({
      scope: 'notifications',
      ids: [
        { type: 'notification', id: 'inv-done:R0' },
        { type: 'notification', id: 'inv-done:R1' },
      ],
    });
    await waitFor(() => expect(localStorage.getItem('soc-ai:dismissed-notifications')).toBeNull());
    expect(localStorage.getItem('soc-ai:notifications-cleared-at')).toBeNull();
  });
});
