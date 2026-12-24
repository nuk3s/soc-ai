// The notifications in the demo with private copies. A preview makes the copy
// of a visitor, so a page load sends none, and the press does.
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const api = vi.hoisted(() => ({ getMe: vi.fn(), previewBulk: vi.fn() }));
vi.mock('../lib/api', async (importOriginal) => ({ ...(await importOriginal<typeof import('../lib/api')>()), getMe: api.getMe }));
vi.mock('../lib/bulkApi', async (importOriginal) => ({ ...(await importOriginal<typeof import('../lib/bulkApi')>()), previewBulk: api.previewBulk }));

import { NO_COPY, setDemoCopy } from '../lib/demoCopy';
import type { NeedsYouState } from '../lib/needsYou';
import type { PageWindow } from '../lib/timeRange';
import { ToastProvider } from '../lib/toast';
import type { Notification } from '../lib/types';
import { NotificationDismissControls } from './NotificationDismissControls';

const ROW: Notification = { id: 'inv-done:R1', tone: 'accent', title: 'A verdict', when: '10m', href: '/investigation/R1' };
const WINDOW: PageWindow = { key: '24h', label: 'last 24 hours', bounds: () => ({ since: 'now-24h' }) };

const mount = () =>
  render(
    <ToastProvider>
      <NotificationDismissControls rows={[ROW]} window={WINDOW} needsYou={{ data: null } as unknown as NeedsYouState} />
    </ToastProvider>,
  );
const button = () => screen.getByTestId('notifications-dismiss-window');

beforeEach(() => {
  // The test ends at the preview: the refusal keeps the press from a write.
  api.previewBulk.mockReset().mockRejectedValue(new Error('No answer.'));
  setDemoCopy({ mode: 'open', copy: 'none', endsAt: null });
});
afterEach(() => {
  cleanup();
  setDemoCopy(NO_COPY);
});

describe('the notifications in the demo with private copies', () => {
  it('send no preview at a page load, and one after the press', async () => {
    api.getMe.mockResolvedValue({ role: 'demo' });
    mount();
    await waitFor(() => expect(button()).toBeEnabled());
    expect(api.previewBulk).not.toHaveBeenCalled();
    fireEvent.click(button());
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(1));
  });

  it('NEGATIVE CONTROL: send the preview at a page load for an operator', async () => {
    setDemoCopy(NO_COPY);
    api.getMe.mockResolvedValue({ role: 'admin' });
    mount();
    await waitFor(() => expect(api.previewBulk).toHaveBeenCalledTimes(1));
  });
});
