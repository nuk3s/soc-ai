// An address that is no page redirected to the landing page and said nothing
// (dogfood 2026-10-06). It now says "No page at this address." inside the
// shell, with a link to the home page.
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { ShellProvider } from './shell/ShellContext';

vi.mock('./lib/api', async () => {
  const actual = await vi.importActual<typeof import('./lib/api')>('./lib/api');
  return {
    ...actual,
    getMe: vi.fn(),
    getAbout: vi.fn(() => new Promise(() => {})),
    getNeedsYouCount: vi.fn(() => new Promise(() => {})),
    getWorkspaces: vi.fn(() => Promise.resolve([])),
    getNotifications: vi.fn(() => Promise.resolve([])),
    getHealth: vi.fn(() => new Promise(() => {})),
  };
});
import { getMe } from './lib/api';

vi.mock('./screens/NeedsYou', () => ({ NeedsYou: () => <div data-testid="queue-screen" /> }));

function mount(path: string) {
  return render(
    <ShellProvider>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </ShellProvider>,
  );
}

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('offline'))));
  vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role: 'admin', status: '', signed_in: false });
});

describe('an address that is no page', () => {
  it('says so and links to the home page', async () => {
    mount('/no-such-page');
    const page = await screen.findByTestId('unknown-route');
    // The page title is the one h1, as on every page (round 4, shell-w13).
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('No page at this address');
    expect(page.textContent).toContain('/no-such-page');
    expect(screen.getByRole('link', { name: 'Open Needs you' }).getAttribute('href')).toBe('/needs-you');
    // No silent redirect.
    expect(screen.queryByTestId('queue-screen')).toBeNull();
  });

  // NEGATIVE CONTROL. A real page is not an unknown address.
  it('leaves a real page alone', async () => {
    mount('/needs-you');
    await waitFor(() => expect(screen.getByTestId('queue-screen')).toBeTruthy());
    expect(screen.queryByTestId('unknown-route')).toBeNull();
  });

  // The Dashboard is gone (design refresh 2026-11-22). A stored link to it
  // opens the home page, and no page says that the address is unknown.
  it('opens the home page for a stored Dashboard link', async () => {
    mount('/dashboard');
    await waitFor(() => expect(screen.getByTestId('queue-screen')).toBeTruthy());
    expect(screen.queryByTestId('unknown-route')).toBeNull();
  });
});
