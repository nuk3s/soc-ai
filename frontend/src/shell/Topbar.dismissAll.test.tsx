// The bell panel accounts for every unit of its badge, pages, and dismisses all.
//
// Production 2026-10-14: the badge read 309 (7 leads, 300 unread shadow hits,
// 2 runs that need more info) and the panel listed 12 rows, all shadow hits.
// A shadow hit has no dismiss control, so nothing in the bell could clear them.
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getWorkspaces: vi.fn(),
  getNotifications: vi.fn(),
  getHealth: vi.fn(),
  getNeedsYouCount: vi.fn(),
  markAllShadowHitsRead: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import {
  ApiError,
  getHealth,
  getNeedsYouCount,
  getNotifications,
  getWorkspaces,
  markAllShadowHitsRead,
  type NeedsYouCount,
} from '../lib/api';
import { executeBulk, previewBulk } from '../lib/bulkApi';
import { resetNotificationSession } from '../lib/notifications';
import type { Notification } from '../lib/types';
import { ShellProvider } from './ShellContext';
import { Topbar } from './Topbar';

const NOW = new Date('2026-10-14T09:00:00Z');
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

const minutesAgo = (m: number) => new Date(NOW.getTime() - m * 60_000).toISOString();

const event = (id: string, title: string, at: string | null, extra: Partial<Notification> = {}): Notification => ({
  id,
  tone: 'accent',
  title,
  when: '5m',
  href: `/x/${id}`,
  at,
  ...extra,
});

const runs = (n: number, from = 0): Notification[] =>
  Array.from({ length: n }, (_, i) => event(`inv-done:R${from + i}`, `Verdict false_positive: ET RUN ${from + i}`, minutesAgo(10 + i)));

const tick = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
const flush = () => tick(0);
const bell = () => screen.getByRole('button', { name: /^Notifications/ });
const panel = () => screen.getByRole('dialog', { name: 'Notifications' });
/** The number of the panel heading "Needs you". The bell shows none (D-30). */
const total = () => within(panel()).getByTestId('needs-you-page-link').textContent?.replace('Needs you', '');
const titles = () => within(panel()).queryAllByTestId('bell-title').map((t) => t.textContent);

const mount = async () => {
  render(
    <MemoryRouter>
      <ShellProvider>
        <Topbar />
      </ShellProvider>
    </MemoryRouter>,
  );
  await flush();
  act(() => bell().click());
};

beforeEach(() => {
  vi.clearAllMocks();
  vi.useFakeTimers();
  vi.setSystemTime(NOW);
  localStorage.clear();
  vi.mocked(getWorkspaces).mockResolvedValue([]);
  vi.mocked(getHealth).mockResolvedValue({
    es: { ok: true, detail: 'ok' },
    llm: { ok: true, detail: 'ok' },
  } as never);
  vi.mocked(getNeedsYouCount).mockResolvedValue(PROD);
  vi.mocked(markAllShadowHitsRead).mockResolvedValue({ read: 300 });
  // The window control of the panel previews the window. A case of its own
  // gives the answer.
  vi.mocked(previewBulk).mockRejectedValue(new Error('No preview in this case.'));
});

afterEach(() => {
  vi.useRealTimers();
  localStorage.clear();
});

describe('the bell panel accounts for every unit of its number', () => {
  it('lists each decision part with its scope, and the parts add up to the number', async () => {
    vi.mocked(getNotifications).mockResolvedValue([
      event('inv-done:A', 'Verdict false_positive: ET A', minutesAgo(5)),
      event('hunt-done:B', 'Hunt finished: no threat found. Sweep', minutesAgo(6)),
    ]);
    await mount();
    // The number counts decisions. 300 unread hits are review work
    // (production review 2026-11-12, ui-core 4).
    expect(total()).toBe('9');
    const block = within(panel()).getByTestId('needs-you-block');
    const parts = within(block).getAllByTestId(/^needs-you-part-/).map((p) => p.textContent);
    expect(parts).toEqual([
      '2 investigations wait on your decision, at any age',
      '7 leads wait on a decision, at any age',
    ]);
    const sum = parts.reduce((s, p) => s + Number(p!.split(' ')[0]), 0);
    expect(String(sum)).toBe(total());
    expect(within(block).getByTestId('needs-you-review').textContent).toBe(
      '300 shadow hits to review, all unread',
    );
    // The block states the count: the header states the other rows only.
    expect(screen.getByTestId('notif-summary').textContent).toBe('2 notifications');
    expect(bell().getAttribute('aria-label')).toBe('Notifications, 9 need you. 300 shadow hits to review');
  });

  it('asks the server for the events only, and leaves the hit and lead rows to the block', async () => {
    // An older server sends the rows anyway. The block counts them already.
    vi.mocked(getNotifications).mockResolvedValue([
      event('shadow-hit:1', 'Shadow hit: a rare thing on 10.0.0.1', minutesAgo(3), { dismissible: false, group: 'hunting' }),
      event('lead:18', 'Lead 18 formed on host-a: rare process', minutesAgo(4), { group: 'hunting' }),
      event('inv-done:A', 'Verdict false_positive: ET A', minutesAgo(5)),
    ]);
    await mount();
    // The bell reads the window of the Notifications page: the last 24 hours.
    expect(getNotifications).toHaveBeenCalledWith(
      { limit: 12, eventsOnly: true, after: null },
      { since: '2026-10-13T09:00:00.000Z' },
    );
    expect(titles()).toEqual(['False positive: ET A']);
  });

  it('says a part it could not read, as the "+" of the number does', async () => {
    vi.mocked(getNeedsYouCount).mockResolvedValue({
      ...PROD,
      untriaged_groups: null,
      unknown: ['untriaged_groups'],
    });
    vi.mocked(getNotifications).mockResolvedValue([]);
    await mount();
    expect(total()).toBe('9+');
    expect(within(panel()).getByTestId('needs-you-part-untriaged_groups').textContent).toBe(
      'Could not count the alert groups. The grid did not answer.',
    );
  });
});

/** Answer the list by its limit. The read of the whole window of a cut list
 *  (lib/useWholeWindow) stays open, so the list states no total. */
const answerByLimit = (first: Notification[], second: Notification[]) =>
  vi.mocked(getNotifications).mockImplementation((query) => {
    if (query?.limit === 200) return new Promise(() => {});
    return Promise.resolve(query?.limit === 12 ? first : second);
  });

describe('Show more in the bell panel', () => {
  it('loads 20 more rows, and hides the control when the answer is not full', async () => {
    answerByLimit(runs(12), runs(20));
    await mount();
    expect(titles()).toHaveLength(12);
    fireEvent.click(within(panel()).getByRole('button', { name: 'Show more' }));
    await flush();
    expect(getNotifications).toHaveBeenLastCalledWith(
      { limit: 32, eventsOnly: true, after: null },
      { since: expect.any(String) },
    );
    expect(titles()).toHaveLength(20);
    expect(within(panel()).queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  // NEGATIVE CONTROL: a short answer has nothing more to show.
  it('offers no Show more under a short list', async () => {
    vi.mocked(getNotifications).mockResolvedValue(runs(3));
    await mount();
    expect(within(panel()).queryByRole('button', { name: 'Show more' })).toBeNull();
  });

  // Range 2026-12-21, R2C-01: the cap of one source cut a row, so a short
  // answer had more behind it, and the bell offered no Show more.
  it('offers Show more under a short list when the server states a cut', async () => {
    answerByLimit(Object.assign(runs(7), { more: true }), Object.assign(runs(8), { more: false }));
    await mount();
    expect(titles()).toHaveLength(7);
    fireEvent.click(within(panel()).getByRole('button', { name: 'Show more' }));
    await flush();
    expect(getNotifications).toHaveBeenLastCalledWith(
      { limit: 32, eventsOnly: true, after: null },
      { since: expect.any(String) },
    );
    expect(titles()).toHaveLength(8);
    expect(within(panel()).queryByRole('button', { name: 'Show more' })).toBeNull();
  });
});

// The bell holds the two presses of the Notifications page (bulk plan,
// decision 19): "Dismiss all N of the last 24 hours" dismisses on the server for
// the operator, and "Mark N shadow hits read" is a press of its own. No press opens
// a confirm.
describe('Dismiss all in the bell panel', () => {
  const tamper = event(
    'audit-chain-break:content_altered|x|1',
    'Audit trail broken (content_altered): 1 record no longer matches its own hash',
    minutesAgo(600),
    { dismissible: false, tone: 'danger' },
  );
  const plan = {
    verb: 'dismiss' as const,
    applies: 2,
    alerts: null,
    alerts_known: true,
    writes_so: false,
    can_undo: true,
    skips: [],
    options: {},
  };

  beforeEach(() => {
    resetNotificationSession();
    vi.mocked(previewBulk).mockResolvedValue({
      proposal_id: 1,
      token: 'tok',
      expires_at: '2026-10-14T09:15:00Z',
      count: 2,
      total: 2,
      cap: 2000,
      by_type: { notification: 2 },
      digest: 'd',
      sample: [],
      plans: [plan],
    });
    vi.mocked(executeBulk).mockResolvedValue({
      press_id: 4,
      state: 'done',
      verb: 'dismiss',
      by: 'casey',
      at: '2026-10-14T09:00:00Z',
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
    });
  });

  it('dismisses the window on the server in one press and keeps the tamper finding', async () => {
    vi.mocked(getNotifications).mockResolvedValue([...runs(2), tamper]);
    await mount();
    // The label reads the count of a preview of the window.
    await flush();
    fireEvent.click(within(panel()).getByRole('button', { name: 'Dismiss all 2 of the last 24 hours' }));
    await flush();
    // The press takes the token of that preview.
    expect(previewBulk).toHaveBeenCalledTimes(1);
    expect(within(panel()).queryByRole('group', { name: 'Confirm dismiss all' })).toBeNull();
    expect(previewBulk).toHaveBeenCalledWith({
      scope: 'notifications',
      filter: { types: ['notification'], since: '2026-10-13T09:00:00.000Z', until: null },
    });
    expect(executeBulk).toHaveBeenCalledWith({ token: 'tok', verb: 'dismiss', expected: 2 });
    // The dismissal reads no shadow hit.
    expect(markAllShadowHitsRead).not.toHaveBeenCalled();
    // The tamper finding is never hidden.
    expect(titles()).toEqual([tamper.title]);
  });

  it('marks the hits read with a press of its own and leaves the decisions', async () => {
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    await mount();
    vi.mocked(getNeedsYouCount).mockResolvedValue({ ...PROD, unread_shadow_hits: 0, review: 0, total: 9 });
    fireEvent.click(within(panel()).getByRole('button', { name: 'Mark 300 shadow hits read' }));
    await flush();
    // The count the button named travels with the call, so the server refuses
    // to mark a hit that arrived after it.
    expect(markAllShadowHitsRead).toHaveBeenCalledWith(NOW.toISOString(), 300);
    expect(executeBulk).not.toHaveBeenCalled();
    expect(titles()).toHaveLength(2);
    expect(total()).toBe('9');
  });

  it('states a failed mark and keeps the press', async () => {
    vi.mocked(markAllShadowHitsRead).mockRejectedValue(
      new ApiError('New shadow hits arrived.', 409, 'shadow_hits_changed'),
    );
    vi.mocked(getNotifications).mockResolvedValue(runs(2));
    await mount();
    fireEvent.click(within(panel()).getByRole('button', { name: 'Mark 300 shadow hits read' }));
    await flush();
    expect(within(panel()).getByRole('alert').textContent).toBe('New shadow hits arrived.');
    expect(within(panel()).getByRole('button', { name: 'Mark 300 shadow hits read' })).toBeTruthy();
  });
});
