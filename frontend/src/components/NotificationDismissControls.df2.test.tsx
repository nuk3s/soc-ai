// The press "Mark N shadow hits read". The panel of the bell offers it, and the
// Notifications page does not (dogfood 2026-12-27, SS2-02). The tests of the
// press stood in the tests of the page.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  markAllShadowHitsRead: vi.fn(),
}));

import { ApiError, markAllShadowHitsRead, type NeedsYouCount } from '../lib/api';
import { pageWindow } from '../lib/timeRange';
import { ToastProvider } from '../lib/toast';
import { NotificationDismissControls } from './NotificationDismissControls';

const DATA = { unread_shadow_hits: 300, review: 300 } as NeedsYouCount;
const mount = (needsYou = true) =>
  render(
    <ToastProvider>
      <div role="dialog" tabIndex={-1}>
        <NotificationDismissControls
          compact
          rows={[]}
          window={pageWindow('24h', null)}
          needsYou={needsYou ? { data: DATA, failed: false, refetch: () => {} } : undefined}
        />
      </div>
    </ToastProvider>,
  );
const mark = () => screen.getByRole('button', { name: 'Mark 300 shadow hits read' });

beforeEach(() => {
  vi.mocked(markAllShadowHitsRead).mockReset().mockResolvedValue({ read: 300 });
});

it('marks the shadow hits read, says so, and keeps the focus in the panel', async () => {
  mount();
  mark().focus();
  fireEvent.click(mark());
  expect(await screen.findByText('300 shadow hits are read.')).toBeInTheDocument();
  expect(vi.mocked(markAllShadowHitsRead).mock.calls).toEqual([[expect.any(String), 300]]);
  await waitFor(() => expect(screen.getByRole('dialog')).toHaveFocus());
});

it('states the refusal of the demo as a status and no alert', async () => {
  const hint = 'The demo is read-only. It replays stored investigations. This action is off.';
  vi.mocked(markAllShadowHitsRead).mockRejectedValue(new ApiError(hint, 403, 'demo_mode'));
  mount();
  fireEvent.click(mark());
  expect((await screen.findByTestId('demo-refusal')).textContent).toBe(hint);
  expect(screen.queryByRole('alert')).toBeNull();
});

it('offers no such press without the count', () => {
  mount(false);
  expect(screen.queryByRole('button')).toBeNull();
});
