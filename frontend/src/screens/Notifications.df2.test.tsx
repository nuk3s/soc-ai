// The presses of the Notifications page (dogfood 2026-12-27, SS2-02 and
// SS2-05).
import { act, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getNotifications: vi.fn(),
  getNeedsYouCount: vi.fn(),
}));
vi.mock('../lib/bulkApi', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/bulkApi')>()),
  previewBulk: vi.fn(),
}));

import { getNeedsYouCount, getNotifications } from '../lib/api';
import { previewBulk } from '../lib/bulkApi';
import { resetNotificationSession } from '../lib/notifications';
import { Notifications } from './Notifications';

const DISMISS = 'Dismiss all 2 of the last 24 hours';
const ROWS = ['a', 'b'].map((id) => ({
  id: `inv-done:${id}`, tone: 'warn', title: `ET TEST ${id}`, when: '5m', href: null,
  at: new Date(Date.now() - 300_000).toISOString(),
}));

/** The width of the window, for the queries of the page. */
let width = 1440;
const listeners = new Set<() => void>();
const resize = (w: number) => {
  width = w;
  for (const listener of [...listeners]) listener();
};
const mount = () => render(<MemoryRouter><Notifications /></MemoryRouter>);
const sentence = () => screen.getByText(/^The list shows 2 notifications/);
const after = (a: Node, b: Node) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) > 0;

beforeEach(() => {
  width = 1440;
  resetNotificationSession();
  vi.stubGlobal('matchMedia', (query: string) => ({
    get matches() {
      return width >= Number(/min-width: (\d+)px/.exec(query)?.[1]);
    },
    addEventListener: (_: string, listener: () => void) => listeners.add(listener),
    removeEventListener: (_: string, listener: () => void) => listeners.delete(listener),
  }));
  vi.mocked(getNotifications).mockReset().mockResolvedValue(ROWS as never);
  vi.mocked(getNeedsYouCount).mockReset().mockResolvedValue({
    leads_needing_decision: 0, unread_shadow_hits: 1, untriaged_groups: 0, needs_more_info: 0, pending_actions: 0,
    decisions: 0, review: 1, total: 1, unknown: [], alert_window: '7d', verdict_window: 'all', alert_floor: false,
  });
  const plan = { verb: 'dismiss', applies: 2, alerts: null, alerts_known: true, writes_so: false, can_undo: true, skips: [], options: {} };
  vi.mocked(previewBulk).mockReset().mockResolvedValue({ token: 'tok', count: 2, total: 2, by_type: { notification: 2 }, plans: [plan] } as never);
});
afterEach(() => vi.unstubAllGlobals());

// D-31 took the line that names the shadow hit off the page, and the button
// stayed. The panel of the bell has the line and the button.
it('SS2-02: offers no press on a shadow hit that the page does not list', async () => {
  mount();
  await screen.findByRole('button', { name: DISMISS });
  await act(async () => {});
  expect(screen.queryByRole('button', { name: /shadow hit/ })).toBeNull();
});

it('SS2-05: draws Dismiss all one time, under the sentence on a phone and above it on a desk', async () => {
  mount();
  expect(after(await screen.findByRole('button', { name: DISMISS }), sentence())).toBe(true);
  act(() => resize(390));
  const button = await screen.findByRole('button', { name: DISMISS });
  expect(after(sentence(), button)).toBe(true);
  // The tour points at the button in both places.
  expect(button.closest('[data-tour="notifications-dismiss-all"]')).not.toBeNull();
  expect(document.querySelectorAll('[data-tour="notifications-dismiss-all"]')).toHaveLength(1);
  // The time filter keeps its place.
  expect(after(screen.getByRole('button', { name: '24h' }), sentence())).toBe(true);
});
