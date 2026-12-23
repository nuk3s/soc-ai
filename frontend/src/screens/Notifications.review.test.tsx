import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn().mockResolvedValue([
    { id: 'inv:1', tone: 'accent', title: 'Investigation A running', href: '/investigation/1', when: '2m' },
    { id: 'inv:2', tone: 'warn', title: 'Investigation B needs info', href: '/investigation/2', when: '5m' },
  ]),
  // Nothing waits on the analyst, so Dismiss all has only the two events.
  getNeedsYouCount: vi.fn().mockResolvedValue({
    leads_needing_decision: 0,
    unread_shadow_hits: 0,
    untriaged_groups: 0,
    needs_more_info: 0,
    pending_actions: 0,
    total: 0,
    unknown: [],
    alert_window: '7d',
    verdict_window: '30d',
    alert_floor: false,
  }),
  markAllShadowHitsRead: vi.fn().mockResolvedValue({ read: 0 }),
}));

vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
  executeBulk: vi.fn(),
}));

import { markAllShadowHitsRead } from '../lib/api';
import { executeBulk, previewBulk } from '../lib/bulkApi';
import { resetNotificationSession } from '../lib/notifications';
import { Notifications } from './Notifications';

function renderNotifications() {
  return render(
    <MemoryRouter>
      <Notifications />
    </MemoryRouter>,
  );
}


// "Clear all" became "Dismiss all" on 2026-10-14. It shares the bell's helper,
// so the two surfaces do one thing under one name.
describe('Notifications: Dismiss all in this window', () => {
  beforeEach(() => {
    localStorage.clear();
    resetNotificationSession();
    vi.mocked(previewBulk).mockReset().mockResolvedValue({
      proposal_id: 1,
      token: 'tok',
      expires_at: '2026-12-15T10:15:00Z',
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
    });
    vi.mocked(executeBulk).mockReset().mockResolvedValue({
      press_id: 3,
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
    });
  });
  afterEach(() => localStorage.clear());

  // The press is the confirm: Dismiss has an undo in its toast, and only
  // Escalate opens a confirm (owner rule).
  it('dismisses every notification of the window in one press and shows the empty state', async () => {
    renderNotifications();
    await screen.findByText('Investigation A running');
    expect(screen.queryByText('Investigation B needs info')).toBeTruthy();
    fireEvent.click(await screen.findByRole('button', { name: 'Dismiss all 2 in this window' }));
    expect(screen.queryByRole('group', { name: 'Confirm dismiss all' })).toBeNull();
    await waitFor(() => {
      expect(screen.queryByText('Investigation A running')).toBeNull();
      expect(screen.queryByText('Investigation B needs info')).toBeNull();
    });
    expect(await screen.findByTestId('notifications-empty-read')).toHaveTextContent(/^Read at .* UTC\.$/);
    expect(screen.getByTestId('notifications-empty-read').querySelector('time')?.title).toMatch(/^Local time: \d{4}-/);
    // No shadow hit was unread, so the server was not asked to read any.
    expect(markAllShadowHitsRead).not.toHaveBeenCalled();
    // With nothing left to dismiss, the press goes.
    expect(screen.queryByRole('button', { name: /in this window/ })).toBeNull();
  });
});
