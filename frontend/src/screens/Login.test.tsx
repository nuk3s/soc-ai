// Login routes OUTSIDE AppShell (App.tsx), so it carries its own honesty
// banner. Demo mode does not force auth off — if a demo deployment ever runs
// with auth required, the FIRST screen a visitor sees must already say the
// results are recorded. Same fail-soft contract as the shell's banner.
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// Sign-in navigates; the destination IS the thing under test in the second
// describe, so useNavigate is stubbed rather than inspected via a router.
const navigateMock = vi.fn();
vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return { ...actual, useNavigate: () => navigateMock };
});

import { POST_LOGIN_REDIRECT_KEY } from '../lib/api';
import { claimReceipts, readReceipts, writeReceipts, type StoredReceipt } from '../lib/sessionReceipts';
import { Login } from './Login';

const RECEIPT: StoredReceipt = {
  key: 'investigation:run-tp',
  row: 'investigation:run-tp',
  headline: 'ET EXPLOIT Example Upload Request',
  href: '/investigation/run-tp',
  sentence: 'casey marked this investigation as handled.',
  at: new Date().toISOString(),
  undo: { kind: 'handled', id: 'run-tp' },
};

// Pinned literally (not imported) so a copy edit can't silently self-approve.
const BANNER_COPY =
  'Demo. Some investigations are recordings from a test grid, with corrections. A person or a script wrote the rest. Nothing here is live.';

let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal('fetch', fetchMock);
  sessionStorage.clear();
  navigateMock.mockReset();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function mockDemoStatus(demo: boolean) {
  fetchMock.mockImplementation((input: RequestInfo | URL) => {
    if (String(input).endsWith('/demo-status')) {
      return Promise.resolve({
        ok: true,
        json: () => Promise.resolve({ demo }),
      } as Response);
    }
    return Promise.reject(new TypeError('offline'));
  });
}

function renderLogin() {
  return render(
    <MemoryRouter>
      <Login />
    </MemoryRouter>,
  );
}

describe('Login demo banner', () => {
  it('pins the honesty banner pre-auth when the backend reports demo mode', async () => {
    mockDemoStatus(true);
    renderLogin();
    const banner = await screen.findByRole('status');
    expect(banner).toHaveTextContent(BANNER_COPY);
  });

  // The demo refuses each sign-in, with authentication on or off, and no
  // visitor has the role of an admin.
  it.each([true, false])('offers the console and no sign-in in the demo, auth_required %s', async (auth_required) => {
    fetchMock.mockImplementation((input: RequestInfo | URL) =>
      Promise.resolve({
        ok: true,
        status: 200,
        json: () => Promise.resolve(String(input).endsWith('/demo-status') ? { demo: true } : { auth_required }),
      } as Response),
    );
    renderLogin();
    expect(await screen.findByRole('heading', { name: 'The demo has no accounts' })).toBeInTheDocument();
    expect(document.body.textContent).not.toMatch(/admin|authentication|Sign in/);
    expect(screen.queryByLabelText('Username')).toBeNull();
    expect(screen.getAllByRole('button')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Open the console' }));
    expect(navigateMock).toHaveBeenCalledWith('/needs-you', { replace: true });
  });

  it('renders no banner on a real (non-demo) deployment', async () => {
    mockDemoStatus(false);
    renderLogin();
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith('/api/v1/demo-status', expect.anything()),
    );
    expect(screen.queryByText(BANNER_COPY)).toBeNull();
    expect(screen.getByText('Sign in to the console')).toBeInTheDocument();
  });
});

// A 401 mid-session stashes where the analyst was (api.ts::redirectToLogin) so
// sign-in can put them back. Login used to navigate to /dashboard flatly and
// never read the key, so following a colleague's link to a host page while
// signed out silently became "here is the home page" (#84).
describe('Login post-login redirect', () => {
  function mockSignIn() {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/demo-status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ demo: false }) } as Response);
      }
      if (url.endsWith('/login')) {
        return Promise.resolve({
          ok: true,
          status: 200,
          json: () => Promise.resolve({ username: 'ana', role: 'analyst' }),
        } as Response);
      }
      return Promise.reject(new TypeError('offline'));
    });
  }

  async function signIn() {
    mockSignIn();
    renderLogin();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'ana' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
    await waitFor(() => expect(navigateMock).toHaveBeenCalled());
    return navigateMock.mock.calls[0][0] as string;
  }

  // Skeptic round 4, queue-r2: the claim of the receipts had no test.
  it('removes the Needs you receipts of another analyst at the sign in', async () => {
    claimReceipts('casey');
    writeReceipts([RECEIPT]);
    await signIn();
    expect(readReceipts()).toEqual([]);
  });

  it('NEGATIVE CONTROL: the analyst of the receipts keeps them at the sign in', async () => {
    claimReceipts('ana');
    writeReceipts([RECEIPT]);
    await signIn();
    expect(readReceipts()).toEqual([RECEIPT]);
  });

  it('returns the analyst to the deep link the 401 captured, and consumes it', async () => {
    sessionStorage.setItem(POST_LOGIN_REDIRECT_KEY, '/app/hosts/198.51.100.5?field=role');
    expect(await signIn()).toBe('/hosts/198.51.100.5?field=role');
    // One sign-in per destination — a stale one must not hijack the next login.
    expect(sessionStorage.getItem(POST_LOGIN_REDIRECT_KEY)).toBeNull();
  });

  it('lands on the home page when nothing was captured', async () => {
    expect(await signIn()).toBe('/needs-you');
  });

  it.each([
    ['an absolute URL', 'https://evil.example/app/hosts'],
    ['a protocol-relative URL', '//evil.example/app/hosts'],
    ['a javascript: URL', 'javascript:alert(1)'],
    ['a backslash-smuggled authority', '/\\evil.example/app/hosts'],
    ['a path outside the SPA', '/api/v1/whoami'],
    ['the login screen itself', '/app/login'],
    // react-router matches routes case-insensitively and never sees the
    // fragment, so both of these ARE the login route. A guard that knows only
    // one spelling of it drops the analyst back on the screen they just signed
    // in from — which reads as a sign-in that failed.
    ['the login screen in another case', '/app/LOGIN'],
    ['the login screen with a fragment', '/app/login#back'],
  ])('refuses %s and falls back to the home page', async (_label, hostile) => {
    // Both sources of this value (sessionStorage, ?next=) are writable by
    // anyone who can hand the analyst a link, so the guard is an allow-list:
    // an in-app path under the SPA's own prefix, or nothing.
    sessionStorage.setItem(POST_LOGIN_REDIRECT_KEY, hostile);
    expect(await signIn()).toBe('/needs-you');
    // Cleared even when refused — it must not linger for the next sign-in.
    expect(sessionStorage.getItem(POST_LOGIN_REDIRECT_KEY)).toBeNull();
  });
});

// A failed sign-in must reach a screen reader. The error box had no role, so
// the reader announced nothing and the form looked unchanged (D13).
describe('Login error', () => {
  it('announces a refused sign-in as an alert', async () => {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/demo-status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ demo: false }) } as Response);
      }
      if (url.endsWith('/login')) {
        return Promise.resolve({ ok: false, status: 401, json: () => Promise.resolve({}) } as Response);
      }
      return Promise.reject(new TypeError('offline'));
    });
    renderLogin();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'ana' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'wrong' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toMatch(/The username or the password is wrong\./);
  });

  it('shows the server hint, with the lock warning, on a refused sign-in', async () => {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/demo-status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ demo: false }) } as Response);
      }
      if (url.endsWith('/login')) {
        const hint =
          'The username or the password is wrong. 2 more failed sign-ins lock this username for 5 minutes.';
        return Promise.resolve({
          ok: false,
          status: 401,
          json: () => Promise.resolve({ detail: { reason: 'invalid_credentials', hint } }),
        } as Response);
      }
      return Promise.reject(new TypeError('offline'));
    });
    renderLogin();
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'ana' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'wrong' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('2 more failed sign-ins lock this username for 5 minutes.');
  });

  it('asks for the missing field in plain words and sends nothing', async () => {
    // An empty submit showed "username is empty. Send a value. soc-ai got ''."
    // (dogfood 2026-10-19, H1-D16).
    mockDemoStatus(false);
    renderLogin();
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter a username.');
    fireEvent.change(screen.getByLabelText('Username'), { target: { value: 'ana' } });
    fireEvent.click(screen.getByRole('button', { name: /sign in/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Enter your password.');
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/login'))).toBe(false);
  });
});

// The form claimed "TLS 1.3 · self-hosted" with a green dot over plain HTTP,
// and offered a full form on a server with sign-in off (dogfood 2026-10-19,
// H1-D3, R1-D20).
describe('Login transport and sign-in state', () => {
  function mockAuthStatus(authRequired: boolean | 'offline') {
    fetchMock.mockImplementation((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/demo-status')) {
        return Promise.resolve({ ok: true, json: () => Promise.resolve({ demo: false }) } as Response);
      }
      if (url.endsWith('/auth-status') && authRequired !== 'offline') {
        return Promise.resolve({
          ok: true,
          json: () => Promise.resolve({ auth_required: authRequired }),
        } as Response);
      }
      return Promise.reject(new TypeError('offline'));
    });
  }

  it('names plain HTTP as unencrypted and claims no TLS version', async () => {
    mockAuthStatus(true);
    renderLogin();
    // jsdom serves the page over http://localhost.
    expect(await screen.findByTestId('login-transport')).toHaveTextContent(
      'HTTP. The connection is not encrypted.',
    );
    expect(screen.queryByText(/TLS 1\.3/)).toBeNull();
  });

  it('says sign-in is off, offers the console, and hides the form until asked', async () => {
    mockAuthStatus(false);
    renderLogin();
    expect(await screen.findByText('Sign-in is off')).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Open the console' }));
    expect(navigateMock).toHaveBeenCalledWith('/needs-you', { replace: true });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in with an account' }));
    expect(screen.getByLabelText('Password')).toBeInTheDocument();
  });

  it('shows the form when the sign-in state cannot be read', async () => {
    mockAuthStatus('offline');
    renderLogin();
    expect(await screen.findByLabelText('Password')).toBeInTheDocument();
    expect(screen.queryByText('Sign-in is off')).toBeNull();
  });
});
