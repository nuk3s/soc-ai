// Skeptic round 4, queue-r2: the receipts of Needs you belong to the analyst
// of the session. The claim ran only in the sign-in form. A sign-in of
// another analyst in a second tab changed the cookie of the first tab, and
// the first tab still showed the receipts of the analyst before, with live
// undo buttons. The page now claims the receipts for the user that /me
// names, and a sign-in in another tab of the browser claims them too.
import { act, cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NeedsYou } from './NeedsYou';

const session = vi.hoisted(() => ({ me: null as { username: string } | null }));
vi.mock('../shell/Session', async () => {
  const actual = await vi.importActual<typeof import('../shell/Session')>('../shell/Session');
  return { ...actual, useSession: () => ({ status: 'ready', me: session.me, refresh: () => {} }) };
});
vi.mock('../lib/api', async () => {
  const actual = await vi.importActual<typeof import('../lib/api')>('../lib/api');
  return { ...actual, getNeedsYouItems: vi.fn(), getNeedsYouCount: vi.fn() };
});
import { getNeedsYouCount, getNeedsYouItems } from '../lib/api';
import {
  SIGNED_IN_KEY,
  claimReceipts,
  readReceipts,
  writeReceipts,
  type StoredReceipt,
} from '../lib/sessionReceipts';
import { ToastProvider } from '../lib/toast';

const STORED: StoredReceipt = {
  key: 'investigation:run-tp',
  row: 'investigation:run-tp',
  headline: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  sentence: 'casey marked this investigation as handled at 2026-11-23 08:37 UTC.',
  at: new Date().toISOString(),
  undo: { kind: 'handled', id: 'run-tp' },
};

function mount() {
  return render(
    <MemoryRouter initialEntries={['/needs-you']}>
      <ToastProvider>
        <NeedsYou />
      </ToastProvider>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  vi.mocked(getNeedsYouCount).mockRejectedValue(new Error('not read'));
  vi.mocked(getNeedsYouItems).mockResolvedValue({ items: [], total: 0 });
  claimReceipts('casey');
  writeReceipts([STORED]);
});

afterEach(() => {
  cleanup();
  session.me = null;
  vi.mocked(getNeedsYouItems).mockReset();
  vi.mocked(getNeedsYouCount).mockReset();
});

describe('the owner of the receipts on the page', () => {
  it('removes the receipts of another analyst when /me names the user of the session', async () => {
    session.me = { username: 'robin' };
    mount();
    await screen.findByRole('heading', { level: 1 });
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    expect(readReceipts()).toEqual([]);
  });

  it('NEGATIVE CONTROL: the analyst of the receipts keeps them', async () => {
    session.me = { username: 'casey' };
    mount();
    expect(await screen.findByTestId('needs-you-decided')).toBeInTheDocument();
    expect(readReceipts()).toEqual([STORED]);
  });

  it('removes the receipts when another analyst signs in on another tab', async () => {
    session.me = { username: 'casey' };
    mount();
    expect(await screen.findByTestId('needs-you-decided')).toBeInTheDocument();
    const value = JSON.stringify({ user: 'robin', at: Date.now() });
    localStorage.setItem(SIGNED_IN_KEY, value);
    act(() => void window.dispatchEvent(new StorageEvent('storage', { key: SIGNED_IN_KEY, newValue: value })));
    expect(screen.queryByTestId('needs-you-decided')).toBeNull();
    expect(readReceipts()).toEqual([]);
  });
});
